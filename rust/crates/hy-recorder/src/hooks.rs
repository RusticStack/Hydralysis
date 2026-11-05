//! Observe and break probes, patch checks and snapshots of a session (`runtime_actions`, `ObserveScript` of `rust_frida`, the hub, and
//! the probe half of `runtime_capture`). Each probe owns one site of the agent, 48..63; the recorder owns the sites below.
//!
//! The lock order is state, then hooks, then the session. A message goes to the log with no hooks lock held.

use crate::agent::Agent;
use crate::capture;
use crate::decode;
use crate::error::{Result, RunnerError};
use crate::pe::{Export, resolve_export};
use crate::py;
use crate::snapshot;
use crate::target::{Arch, Control, OBSERVE_BASE};
use hy_runtime::proto;
use hy_runtime::session::SiteSpec;
use hy_store::config::{py_str, py_truthy};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const OBSERVE_SITES: usize = 16;
/// Past the hit limit a site keeps one record in a million: hits stay counted, nothing parks.
const STRIDE_OFF: u32 = 1 << 20;
const ARG_REGS: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
/// A 32-bit record's registers, in the order they follow its `MAX_ARGS` arguments (`proto::F_REGS`).
const IA32_REGS: [&str; proto::REG_WORDS] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
/// The names a 32-bit context shows, in Python's order (`captureContext`).
const IA32_CONTEXT: [&str; 11] = ["pc", "sp", "eip", "esp", "ebp", "eax", "ebx", "ecx", "edx", "esi", "edi"];
const NUMBER_KINDS: [&str; 12] = ["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64", "pointer", "bool"];
const PAUSE_DEADLINE: Duration = Duration::from_secs(30);
const HUB_EVERY: Duration = Duration::from_millis(4);
const WATCHDOG_EVERY: Duration = Duration::from_millis(100);
/// `PUBLISH_EVERY_S`: state.json is rewritten after a message at most this often.
const PUBLISH_EVERY: Duration = Duration::from_millis(250);
/// How far ahead `published` is set while a publish runs. No fsync takes this long; if `published` were left there, publishing would stop.
const PUBLISHING: Duration = Duration::from_secs(3600);
const MAX_REGIONS: usize = 32;
const MAX_REGION_BYTES: i64 = 4096;
const MAX_SNAPSHOT_BYTES: usize = 131_072;
const SNAPSHOT_OPTIONS: [&str; 9] =
    ["op", "session", "name", "regions", "hash_modules", "threads", "keep_bytes", "modules_limit", "sha256"];
const REGION_FIELDS: [&str; 9] = ["name", "module", "rva", "address", "size", "layout", "type_name", "layout_source", "sha256"];

fn spaced_upper(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

fn class_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `_expect`: the exact bytes a live probe must find.
fn expected_bytes(text: &str) -> Result<Vec<u8>> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let good = (5..=64).contains(&words.len()) && words.iter().all(|w| w.len() == 2 && w.bytes().all(|b| b.is_ascii_hexdigit()));
    if !good {
        return Err(RunnerError::value("runtime probe requires 5..64 exact expected bytes; wildcards cannot validate a live hook"));
    }
    Ok(words.iter().filter_map(|w| u8::from_str_radix(w, 16).ok()).collect())
}

/// What a sampling probe has seen in its window.
#[derive(Clone, Default)]
struct Aggregate {
    count: u64,
    min: Option<(f64, Value)>,
    max: Option<(f64, Value)>,
    last: Value,
}

/// `{window_s, capture, as}`.
#[derive(Clone)]
struct Sample {
    window_s: i64,
    capture: i64,
    kind: String,
}

/// One probe (`scripts[hook_id]` and its `ObserveScript`).
struct Hook {
    id: String,
    kind: &'static str,
    module: Value,
    rva: u64,
    pointer: u64,
    instruction: bool,
    pause: bool,
    limit: i64,
    captures: Vec<Value>,
    sample: Option<Sample>,
    export: Option<Export>,
    source_sha256: String,
    site: Option<usize>,
    removed: bool,
    /// The first capture is read by the agent at hit time.
    plain: bool,
    emitted: i64,
    thinned: bool,
    agg: Aggregate,
    next_window: Option<Instant>,
}

impl Hook {
    /// `_hook_meta`.
    fn meta(&self) -> Value {
        json!({"hook_id": self.id, "kind": self.kind, "module": self.module.get("name"), "rva": py::hex(self.rva),
            "export": self.export.as_ref().map(|e| e.name.clone()), "limit": self.limit, "sampled": self.sample.is_some(),
            "script_sha256": self.source_sha256})
    }
}

/// The probes of one session, and the threads parked at one of them.
pub(crate) struct Hooks {
    rows: Vec<Hook>,
    pauses: Vec<(String, Instant)>,
    free: Vec<usize>,
    hub: bool,
    last_watchdog: Option<Instant>,
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            pauses: Vec::new(),
            free: (OBSERVE_BASE..OBSERVE_BASE + OBSERVE_SITES).collect(),
            hub: false,
            last_watchdog: None,
        }
    }
}

impl Hooks {
    pub(crate) fn ids(&self) -> Vec<String> {
        self.rows.iter().map(|hook| hook.id.clone()).collect()
    }

    pub(crate) fn paused_ids(&self) -> Vec<String> {
        self.pauses.iter().map(|(id, _)| id.clone()).collect()
    }

    fn get_mut(&mut self, id: &str) -> Option<&mut Hook> {
        self.rows.iter_mut().find(|hook| hook.id == id)
    }

    fn get(&self, id: &str) -> Option<&Hook> {
        self.rows.iter().find(|hook| hook.id == id)
    }

    pub(crate) fn clear(&mut self) {
        self.rows.clear();
        self.pauses.clear();
    }
}

/// The value a register held at a hit of a 32-bit target, by any name its context shows.
fn ia32_register(pointer: u64, hit: &proto::Hit, name: &str) -> Option<u64> {
    let name = match name {
        "pc" | "eip" => return Some(pointer),
        "sp" => "esp",
        other => other,
    };
    let index = IA32_REGS.iter().position(|known| *known == name)?;
    Some(hit.args.get(proto::MAX_ARGS + index).copied().unwrap_or(0))
}

/// `_capture`: a capture the agent did not read at hit time.
fn read_capture(control: &Control, pointer: u64, spec: &Value, hit: &proto::Hit) -> Value {
    let field = |key: &str| spec.get(key);
    let arch = control.arch();
    let reg = field("reg").filter(|r| !r.is_null()).and_then(Value::as_str);
    let mut value = if let Some(reg) = reg {
        let held = match arch {
            Arch::X64 => ARG_REGS.iter().position(|name| *name == reg).map(|index| hit.args.get(index).copied().unwrap_or(0)),
            Arch::Ia32 => ia32_register(pointer, hit, reg),
        };
        let Some(held) = held else {
            return json!({"error": format!("no register {reg} on {}", arch.name())});
        };
        held
    } else {
        let arg = field("arg").and_then(Value::as_u64).unwrap_or(0) as usize;
        hit.args.get(arg).copied().unwrap_or(0)
    };
    let is_pointer = field("as").and_then(Value::as_str) == Some("pointer");
    let width = if is_pointer { arch.pointer_size() } else { field("size").and_then(Value::as_u64).unwrap_or(0) as usize };
    if field("value_only") == Some(&json!(true)) {
        let bytes = value.to_le_bytes();
        let mut kept = bytes[..width.min(8)].to_vec();
        kept.resize(width, 0);
        return json!({"pointer": py::hex(value), "hex": hy_trace::wire::hex(&kept)});
    }
    let session = control.lock();
    for offset in field("deref").and_then(Value::as_array).into_iter().flatten() {
        let at = value.wrapping_add(offset.as_u64().unwrap_or(0));
        match session.read_memory(at, arch.pointer_size()) {
            Ok(data) if data.len() == arch.pointer_size() => {
                let mut wide = [0u8; 8];
                wide[..data.len()].copy_from_slice(&data);
                value = u64::from_le_bytes(wide);
            }
            _ => return json!({"error": format!("unreadable pointer at {}", py::hex(value))}),
        }
    }
    match session.read_memory(value, width) {
        Ok(data) => json!({"pointer": py::hex(value), "hex": hy_trace::wire::hex(&data)}),
        Err(_) => json!({"pointer": py::hex(value), "error": format!("unreadable {width} bytes")}),
    }
}

fn captures_of(control: &Control, hook: &Hook, hit: &proto::Hit) -> Vec<Value> {
    hook.captures
        .iter()
        .enumerate()
        .map(|(index, spec)| {
            if index == 0 && hook.plain {
                let arg = spec.get("arg").and_then(Value::as_u64).unwrap_or(0) as usize;
                let pointer = py::hex(hit.args.get(arg).copied().unwrap_or(0));
                if hit.flags & proto::RF_BUF_FAILED != 0 || hit.buf.is_empty() {
                    json!({"pointer": pointer, "error": format!("unreadable {} bytes", hit.buf.len())})
                } else {
                    json!({"pointer": pointer, "hex": hy_trace::wire::hex(&hit.buf)})
                }
            } else {
                read_capture(control, hook.pointer, spec, hit)
            }
        })
        .collect()
}

/// `_scalar`: the number a sampled capture holds. None when its bytes are too short for it.
fn sampled_value(hexed: &str, kind: &str) -> Option<(f64, Value)> {
    let raw = hy_runtime::decode::from_hex(hexed)?;
    let word = |n: usize| -> Option<u64> {
        let mut wide = [0u8; 8];
        wide[..n].copy_from_slice(raw.get(..n)?);
        Some(u64::from_le_bytes(wide))
    };
    Some(match kind {
        "f32" => {
            let v = f64::from(f32::from_bits(word(4)? as u32));
            (v, json!(v))
        }
        "f64" => {
            let v = f64::from_bits(word(8)?);
            (v, json!(v))
        }
        "i32" => {
            let v = word(4)? as u32 as i32;
            (f64::from(v), json!(v))
        }
        "u32" => {
            let v = word(4)? as u32;
            (f64::from(v), json!(v))
        }
        "i16" => {
            let v = word(2)? as u16 as i16;
            (f64::from(v), json!(v))
        }
        "u16" => {
            let v = word(2)? as u16;
            (f64::from(v), json!(v))
        }
        "u8" => {
            let v = word(1)? as u8;
            (f64::from(v), json!(v))
        }
        _ => {
            let v = if raw.len() >= 8 { word(8)? } else { word(raw.len().min(4))? };
            (v as f64, json!(v))
        }
    })
}

/// `dispatch`: the events one hit raises, with the probe's state moved on.
fn dispatch(control: &Control, hook: &mut Hook, hit: &proto::Hit) -> Vec<Value> {
    if let Some(sample) = hook.sample.clone() {
        hook.agg.count += 1;
        let captures = captures_of(control, hook, hit);
        let chosen = usize::try_from(sample.capture).ok().and_then(|at| captures.get(at));
        if let Some(found) = chosen.and_then(|c| c.get("hex")).and_then(Value::as_str).filter(|text| !text.is_empty())
            && let Some((number, value)) = sampled_value(found, &sample.kind)
        {
            hook.agg.last = value.clone();
            if hook.agg.min.as_ref().is_none_or(|(low, _)| number < *low) {
                hook.agg.min = Some((number, value.clone()));
            }
            if hook.agg.max.as_ref().is_none_or(|(high, _)| number > *high) {
                hook.agg.max = Some((number, value));
            }
        }
        return Vec::new();
    }
    if hook.emitted >= hook.limit {
        return Vec::new();
    }
    hook.emitted += 1;
    let mut args = hit.args.clone();
    args.resize(args.len().max(8), 0);
    let mut context = Map::new();
    match control.arch() {
        Arch::X64 => {
            context.insert("pc".into(), json!(py::hex(hook.pointer)));
            for (name, value) in ARG_REGS.iter().zip(&args) {
                context.insert((*name).to_owned(), json!(py::hex(*value)));
            }
        }
        Arch::Ia32 => {
            for name in IA32_CONTEXT {
                context.insert(name.to_owned(), json!(py::hex(ia32_register(hook.pointer, hit, name).unwrap_or(0))));
            }
        }
    }
    let arguments: Vec<String> = args.iter().take(8).map(|a| py::hex(*a)).collect();
    let backtrace: Vec<String> = hit.stack.iter().take(16).map(|a| py::hex(*a)).collect();
    let return_address = if hook.instruction { Value::Null } else { json!(py::hex(hit.ret_addr)) };
    let mut out =
        vec![json!({"event": if hook.pause { "break" } else { "enter" }, "hook_id": hook.id, "hit": hook.emitted, "thread": hit.tid,
        "address": py::hex(hook.pointer), "return_address": return_address, "context": context, "arguments": arguments,
        "backtrace": backtrace, "captures": captures_of(control, hook, hit)})];
    if hit.flags & proto::RF_RETURNED != 0 {
        out.push(json!({"event": "return", "hook_id": hook.id, "thread": hit.tid, "value": py::hex(hit.retval)}));
    }
    if hook.emitted >= hook.limit && !hook.thinned {
        hook.thinned = true;
        if let Some(site) = hook.site {
            control.lock().set_stride(site, STRIDE_OFF);
        }
    }
    out
}

/// `tick`: the sample window that has closed, if any.
fn tick(hook: &mut Hook) -> Option<Value> {
    let sample = hook.sample.clone()?;
    let due = hook.next_window?;
    if Instant::now() < due {
        return None;
    }
    let window = sample.window_s;
    let agg = &hook.agg;
    let shown = |entry: &Option<(f64, Value)>| entry.as_ref().map_or(Value::Null, |(_, value)| value.clone());
    let message = json!({"event": "sample", "hook_id": hook.id, "window_s": window, "count": agg.count,
        "rate": agg.count as f64 / window as f64, "min": shown(&agg.min), "max": shown(&agg.max), "last": agg.last});
    hook.agg = Aggregate { last: agg.last.clone(), ..Aggregate::default() };
    hook.next_window = Some(due + Duration::from_secs(window as u64));
    Some(message)
}

impl Agent {
    /// `message`: one event of a probe, kept in the session's log with its captures decoded.
    pub(crate) fn message(&self, script_id: &str, payload: Value) {
        let original = json!({"type": "send", "payload": payload});
        let encoded = hy_core::json::dumps(
            &original,
            hy_core::json::Options { layout: hy_core::json::Layout::Spaced, sort_keys: false, ensure_ascii: false },
        );
        let clipped = encoded.len() > 8192;
        self.log.count_message(script_id, &original, clipped);
        let mut message = if clipped {
            json!({"type": "truncated", "original_bytes": encoded.len(), "head": String::from_utf8_lossy(&encoded[..4096])})
        } else {
            original
        };
        let specs = lock(&self.hooks).get(script_id).map(|hook| hook.captures.clone()).unwrap_or_default();
        let is_break = message.pointer("/payload/event").and_then(Value::as_str) == Some("break");
        if !specs.is_empty()
            && let Some(payload) = message.get_mut("payload").and_then(Value::as_object_mut)
            && payload.get("captures").is_some_and(|c| !c.is_null())
        {
            let captured = payload.get("captures").cloned().unwrap_or(Value::Null);
            payload.retain(|key, _| key != "captures"); // `Map::remove` would move the last key into its place
            let rows = captured.as_array().map_or(&[][..], Vec::as_slice);
            payload.insert("decoded".into(), Value::Array(decode::decode_event(&specs, rows)));
        }
        self.log.record(script_id, &message);
        if is_break && let Some(hook_id) = message.pointer("/payload/hook_id").and_then(Value::as_str) {
            let mut hooks = lock(&self.hooks);
            let started = Instant::now();
            match hooks.pauses.iter_mut().find(|(id, _)| id == hook_id) {
                Some(entry) => entry.1 = started,
                None => hooks.pauses.push((hook_id.to_owned(), started)),
            }
        }
        self.publish_soon();
    }

    /// `_publish_soon`: at most every PUBLISH_EVERY: a sealed, fsynced write per message cannot keep up with a busy probe. The hub
    /// makes the publish a message left due. The interval counts from the end of a publish: from its start, a disk whose fsync takes
    /// longer than the interval publishes per message.
    fn publish_soon(&self) {
        let mut published = lock(&self.published);
        if published.is_none_or(|at| at.elapsed() >= PUBLISH_EVERY) {
            // publishing: a time ahead of now has no elapsed time, so nothing is due until the end of this publish sets the real one
            *published = Instant::now().checked_add(PUBLISHING);
            drop(published);
            self.publish_due.store(false, Ordering::SeqCst);
            let done = self.publish();
            *lock(&self.published) = Some(Instant::now());
            if let Err(error) = done {
                println!("state publish failed: {error}");
            }
        } else {
            self.publish_due.store(true, Ordering::SeqCst);
        }
    }

    /// The hub of a session: one thread that moves the agent's side channels into the probes and the memory agent, closes the sample
    /// windows, releases what the pause deadline has passed, and makes the publish a message left due.
    pub(crate) fn start_hub(&self) {
        {
            let mut hooks = lock(&self.hooks);
            if hooks.hub {
                return;
            }
            hooks.hub = true;
        }
        let Some(me) = self.me.get().cloned() else {
            return;
        };
        let spawned = std::thread::Builder::new().name("runtime-hub".into()).spawn(move || {
            loop {
                std::thread::sleep(HUB_EVERY);
                let Some(agent) = me.upgrade() else {
                    return;
                };
                if agent.closed() {
                    return;
                }
                let exited = agent.session_done.load(Ordering::SeqCst);
                agent.hub_step();
                if exited {
                    return; // this last step read what the target wrote before it went
                }
            }
        });
        if let Err(error) = spawned {
            println!("runtime hub did not start: {error}");
        }
    }

    fn hub_step(&self) {
        let Some(control) = self.lock().control.clone() else {
            return;
        };
        let drain = self.lock().recorder.is_none();
        let hits = control.take_observe_hits(drain);
        let mut messages: Vec<(String, Value)> = Vec::new();
        {
            let mut hooks = lock(&self.hooks);
            let sites: HashMap<usize, usize> =
                hooks.rows.iter().enumerate().filter_map(|(index, hook)| hook.site.map(|site| (site, index))).collect();
            for hit in &hits {
                if let Some(index) = sites.get(&usize::from(hit.site)) {
                    let hook = &mut hooks.rows[*index];
                    let id = hook.id.clone();
                    messages.extend(dispatch(&control, hook, hit).into_iter().map(|m| (id.clone(), m)));
                }
            }
            for hook in &mut hooks.rows {
                if let Some(message) = tick(hook) {
                    messages.push((hook.id.clone(), message));
                }
            }
        }
        for (id, message) in messages {
            self.message(&id, message);
        }
        self.memory_events(&control);
        self.pause_watchdog();
        let late = lock(&self.published).is_none_or(|at| at.elapsed() >= PUBLISH_EVERY);
        if late && self.publish_due.swap(false, Ordering::SeqCst) {
            *lock(&self.published) = Instant::now().checked_add(PUBLISHING);
            let done = self.publish();
            *lock(&self.published) = Some(Instant::now());
            if let Err(error) = done {
                println!("deferred state publish failed: {error}");
            }
        }
    }

    /// `watchdog`: a breakpoint is released when its deadline has passed.
    fn pause_watchdog(&self) {
        let expired: Vec<String> = {
            let mut hooks = lock(&self.hooks);
            if hooks.pauses.is_empty() || hooks.last_watchdog.is_some_and(|at| at.elapsed() < WATCHDOG_EVERY) {
                return;
            }
            hooks.last_watchdog = Some(Instant::now());
            hooks.pauses.iter().filter(|(_, started)| started.elapsed() >= PAUSE_DEADLINE).map(|(id, _)| id.clone()).collect()
        };
        for hook in expired {
            self.continue_hook(&hook);
            self.message(&hook, json!({"event": "auto_continue", "hook_id": hook, "reason": "30s pause deadline"}));
        }
    }

    /// `_continue` with `post`: the longest-parked thread of this probe runs, and the hook is no longer paused.
    fn continue_hook(&self, id: &str) {
        let control = self.lock().control.clone();
        let mut hooks = lock(&self.hooks);
        if let (Some(site), Some(control)) = (hooks.get(id).and_then(|hook| hook.site), control) {
            let mut session = control.lock();
            let mut parked: Vec<_> = session.paused().into_iter().filter(|p| p.site as usize == site).collect();
            parked.sort_by_key(|p| std::cmp::Reverse(p.parked_for));
            if let Some(first) = parked.first() {
                session.continue_breakpoint(first.slot, false);
            }
        }
        hooks.pauses.retain(|(hook, _)| hook != id);
    }

    /// The `continue` action.
    pub(crate) fn continue_action(&self, args: &Map<String, Value>) -> Result<Value> {
        let hook_id = py::text(args, "hook_id");
        let targets = {
            let hooks = lock(&self.hooks);
            if !hook_id.is_empty() && !hooks.pauses.iter().any(|(id, _)| *id == hook_id) {
                return Err(RunnerError::value("hook is not currently paused"));
            }
            if hook_id.is_empty() { hooks.paused_ids() } else { vec![hook_id.clone()] }
        };
        for target in &targets {
            self.continue_hook(target);
        }
        self.publish()?;
        let state = self.lock().state.clone();
        Ok(json!({"continued": if hook_id.is_empty() { "all".to_owned() } else { hook_id }, "state": state}))
    }

    /// `_site`: a module, an RVA inside it, its address.
    fn site_of(&self, control: &Control, args: &Map<String, Value>) -> Result<(Map<String, Value>, i64, u64)> {
        let module = self.module(control, &py::text(args, "module"), &py::text(args, "sha256"))?;
        let rva = args.get("rva").map_or_else(|| py::int_base0(&json!("")), py::int_base0)?;
        if !(0..module.get("size").and_then(Value::as_i64).unwrap_or(0)).contains(&rva) {
            return Err(RunnerError::value("RVA is outside selected module"));
        }
        let base = module.get("base").map_or(Ok(0), py::int_base0)?;
        Ok((module, rva, (base + rva) as u64))
    }

    /// `patches`: file bytes against live bytes.
    pub(crate) fn patches(&self, args: &Map<String, Value>) -> Result<Value> {
        let control = self.control()?;
        let rows = args.get("rows").and_then(Value::as_array).filter(|rows| (1..=200).contains(&rows.len()));
        let Some(rows) = rows else {
            return Err(RunnerError::value("patches needs rows=[{module, rva, size?}], 1..200"));
        };
        let mut results = Vec::with_capacity(rows.len());
        let mut patched = 0;
        for row in rows {
            let Some(row) = row.as_object() else {
                return Err(RunnerError::new("TypeError", format!("'{}' object is not a mapping", class_of(row))));
            };
            let mut selected = row.clone();
            let digest = row.get("sha256").or_else(|| args.get("sha256")).cloned().unwrap_or(Value::Null);
            selected.insert("sha256".into(), digest);
            let (module, rva, address) = self.site_of(&control, &selected)?;
            let size = py::int_or(row, "size", 16)?;
            if !(1..=64).contains(&size) || rva + size > module.get("size").and_then(Value::as_i64).unwrap_or(0) {
                return Err(RunnerError::value("patch check size must be 1..64 bytes inside the module"));
            }
            let live = control.read(address, size as usize)?;
            // The loader's base relocations are not patches: compare with the bytes as loaded.
            let path = PathBuf::from(module.get("path").and_then(Value::as_str).unwrap_or_default());
            let base = module.get("base").map_or(Ok(0), py::int_base0)? as u64;
            let original = self.images.loaded_bytes(&path, rva as u64, size as usize, base)?;
            let mut item = json!({"name": row.get("name").cloned().unwrap_or(json!("")), "module": module.get("name"), "rva": py::hex(rva as u64),
                "address": py::hex(address), "file_bytes": spaced_upper(&original), "live_bytes": spaced_upper(&live), "patched": live != original});
            if live != original {
                patched += 1;
                let patch = self.patcher(&control, address)?;
                if let Some(object) = item.as_object_mut() {
                    object.insert("patch".into(), patch.unwrap_or(Value::Null));
                }
            }
            results.push(item);
        }
        let checked = results.len();
        Ok(json!({"rows": results, "checked": checked, "patched": patched,
            "provenance": "file bytes from the module's file on disk; live bytes read now; detours decoded, not executed"}))
    }

    /// `_relocated`: expect is the file's bytes and the live ones differ only by the loader's base relocations.
    fn relocated(&self, path: &Path, rva: u64, base: u64, expected: &[u8], actual: &[u8]) -> bool {
        self.images.read_rva(path, rva, expected.len()).is_ok_and(|file| file == expected)
            && self.images.loaded_bytes(path, rva, expected.len(), base).is_ok_and(|loaded| loaded == actual)
    }

    /// `observe` and `break`: every check, then one probe.
    pub(crate) fn observe(&self, action: &str, args: &Map<String, Value>) -> Result<Value> {
        let control = self.control()?;
        let module = self.module(&control, &py::text(args, "module"), &py::text(args, "sha256"))?;
        let path = PathBuf::from(module.get("path").and_then(Value::as_str).unwrap_or_default());
        let base = module.get("base").map_or(Ok(0), py::int_base0)?;
        let module_size = module.get("size").and_then(Value::as_i64).unwrap_or(0);
        // `_export`: looked up in the module FILE's export table; naming both is allowed only when they agree.
        let export = match args.get("export").filter(|e| !e.is_null()) {
            None => None,
            Some(named) => {
                let name = py_str(named);
                let row = resolve_export(&self.images.exports(&path)?, &name)?;
                if !py::none_or_empty(args.get("rva")) && args.get("rva").map(py::int_base0).transpose()? != Some(i64::from(row.rva)) {
                    return Err(RunnerError::value(format!(
                        "export {name} is at rva {:#x} in the module's file, not {}",
                        row.rva,
                        args.get("rva").map(py_str).unwrap_or_default()
                    )));
                }
                Some(row)
            }
        };
        let rva = match &export {
            Some(row) => i64::from(row.rva),
            None => args.get("rva").map_or_else(|| py::int_base0(&json!("")), py::int_base0)?,
        };
        if !(0..module_size).contains(&rva) {
            return Err(RunnerError::value("RVA is outside selected module"));
        }
        let digest = py::text(args, "sha256").to_lowercase();
        if !(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
            return Err(RunnerError::value(
                "live probes require options.sha256: the full SHA-256 of the selected module's file (for the main executable, the same hash as spawn/attach)",
            ));
        }
        let address = (base + rva) as u64;
        let mut expect_source = "caller";
        let expect_text = if export.is_some() && !py::truthy(args, "expect") {
            // A hook by export name may leave expect out: it is then the file's own bytes as the loader leaves them, so the live site
            // is still checked against the build the hash names.
            expect_source = "file";
            spaced_upper(&self.images.loaded_bytes(&path, rva as u64, 8, base as u64)?)
        } else {
            py::text(args, "expect")
        };
        let mut expected = expected_bytes(&expect_text)?;
        if rva + expected.len() as i64 > module_size {
            return Err(RunnerError::value("expected bytes extend outside selected module"));
        }
        let actual = control.read(address, expected.len())?;
        // expect is the file's bytes; a relocated module holds them with the loader's fixups.
        if actual != expected && self.relocated(&path, rva as u64, base as u64, &expected, &actual) {
            expected.clone_from(&actual);
        }
        let mut patch = None;
        if actual != expected {
            patch = self.patcher(&control, address)?;
            // accept_patch: expect is the original prologue; the live bytes may differ only by a detour another tool wrote, and the
            // module's file must still hold expect exactly.
            let Some(found) = patch.as_ref().filter(|_| py::truthy(args, "accept_patch")) else {
                let detail = patch.as_ref().map_or_else(String::new, |p| {
                    let by = p["patcher_module"].as_str().filter(|m| !m.is_empty()).unwrap_or("no module");
                    format!(
                        "; live detour {} to {} ({by}); pass accept_patch=true with the original prologue to probe past it",
                        py_str(&p["jump"]),
                        py_str(&p["detour"])
                    )
                });
                return Err(RunnerError::value(format!("PROLOGUE MISMATCH; hook refused: got {}{detail}", spaced_upper(&actual))));
            };
            let _ = found;
            let original = self.images.read_rva(&path, rva as u64, expected.len())?;
            if original != expected {
                return Err(RunnerError::value(format!(
                    "accept_patch needs expect to be the module file's original prologue; the file holds {}",
                    spaced_upper(&original)
                )));
            }
            expected.clone_from(&actual);
        }
        let limit = py::int_or(args, "limit", 20)?;
        if !(1..=200).contains(&limit) {
            return Err(RunnerError::value("probe limit must be 1..200"));
        }
        let captures = decode::normalize(args.get("capture"))?;
        let sample = self.sample_of(action, args, &captures)?;
        let convention = args.get("convention").filter(|c| py_truthy(c)).map_or_else(|| "native".to_owned(), py_str);
        if !["native", "thiscall", "fastcall"].contains(&convention.as_str()) {
            return Err(RunnerError::value("convention is native, thiscall or fastcall (the last two for 32-bit x86)"));
        }
        if let Some(call) = self.images.call_in_span(&path, rva as u64) {
            return Err(RunnerError::value(format!(
                "probe refused: the bytes it would overwrite hold a call ({call}), which the instrumentation cannot release again; probe the call's target, or an instruction after the call"
            )));
        }
        // A probe inside a function (a store, a call site) must not hook the return: say so with instruction=true; on x64 a site that
        // is not the start of a pdata function is one. A 32-bit image has no pdata: there only the caller can say so.
        let instruction = py::truthy(args, "instruction") || self.images.inside_function(&path, rva as u64);
        let hook = HookPlan {
            kind: if action == "break" { "break" } else { "observe" },
            rva: rva as u64,
            address,
            expected: expected.clone(),
            limit,
            captures,
            sample,
            convention,
            instruction,
            export,
        };
        let hook_id = self.load_hook(&control, &module, &path, hook)?;
        let source_sha256 = lock(&self.hooks).get(&hook_id).map(|hook| hook.source_sha256.clone()).unwrap_or_default();
        let export = lock(&self.hooks).get(&hook_id).and_then(|hook| hook.export.clone());
        let mut reply = Map::new();
        reply.insert("hook_id".into(), json!(hook_id));
        reply.insert("verified".into(), json!(true));
        reply.insert("module".into(), Value::Object(module.clone()));
        reply.insert("rva".into(), json!(py::hex(rva as u64)));
        reply.insert("instruction".into(), json!(instruction));
        reply.insert("address".into(), json!(py::hex(address)));
        reply.insert("script_sha256".into(), json!(source_sha256));
        reply.insert("pause_deadline_s".into(), if action == "break" { json!(30) } else { Value::Null });
        reply.insert("expect_source".into(), json!(expect_source));
        if let Some(row) = export {
            let hash = module.get("file_sha256").and_then(Value::as_str).unwrap_or_default();
            reply.insert(
                "export".into(),
                json!({"name": row.name, "ordinal": row.ordinal, "rva": py::hex(u64::from(row.rva)),
                "checked_against": format!("the module file's export table (build hash {})", hash.get(..16).unwrap_or(hash))}),
            );
        }
        if let Some(patch) = patch {
            reply.insert("past_patch".into(), patch);
        }
        Ok(Value::Object(reply))
    }

    fn sample_of(&self, action: &str, args: &Map<String, Value>, captures: &[Value]) -> Result<Option<Sample>> {
        let Some(sample) = args.get("sample").filter(|s| !s.is_null()) else {
            return Ok(None);
        };
        let table = sample.as_object().filter(|map| action == "observe" && map.keys().all(|k| k == "window_s" || k == "capture"));
        let Some(table) = table else {
            return Err(RunnerError::value("sample is for observe: {window_s 1..300, capture: index of a numeric capture}"));
        };
        let (window, index) = (py::int_or(table, "window_s", 10)?, py::int_or(table, "capture", 0)?);
        let kind = usize::try_from(index).ok().and_then(|at| captures.get(at)).and_then(|c| c.get("as")).and_then(Value::as_str);
        match kind.filter(|kind| (1..=300).contains(&window) && NUMBER_KINDS.contains(kind)) {
            Some(kind) => Ok(Some(Sample { window_s: window, capture: index, kind: kind.to_owned() })),
            None => Err(RunnerError::value("sample needs window_s 1..300 and a capture index whose decoder is a number")),
        }
    }

    /// `ObserveScript.load` with `_load`: the agent hooks the site, or says why not.
    fn load_hook(&self, control: &Control, module: &Map<String, Value>, path: &Path, plan: HookPlan) -> Result<String> {
        let path_text = path.to_string_lossy().into_owned();
        let base_text = module.get("base").and_then(Value::as_str).unwrap_or_default().to_owned();
        let arch = control.arch();
        if plan.convention != "native" && arch != Arch::Ia32 {
            return Err(RunnerError::runtime(format!("convention {} is for 32-bit x86 targets", plan.convention)));
        }
        let listed = control.lock().modules().map_err(|e| RunnerError::new("OSError", e.to_string()))?;
        let found: Vec<_> = listed.iter().filter(|m| m.path == path_text).collect();
        let [only] = found[..] else {
            return Err(RunnerError::runtime("module mapping changed before probe installation"));
        };
        if py::hex(only.base) != base_text {
            return Err(RunnerError::runtime("module mapping changed before probe installation"));
        }
        let base = only.base;
        let mut spec = SiteSpec::new(plan.rva, plan.expected.clone());
        spec.module = only.name.clone();
        spec.module_base = base;
        spec.export = plan.export.as_ref().and_then(|e| e.name.clone());
        spec.nargs = 8;
        spec.stride = 1;
        spec.stack_depth = if plan.sample.is_some() { 1 } else { 15 };
        if !(plan.instruction || plan.kind == "break" || plan.sample.is_some()) {
            spec.flags |= proto::F_RETURN;
        }
        if spec.stack_depth > 1 {
            spec.flags |= proto::F_STACK;
        }
        if plan.kind == "break" {
            spec.flags |= proto::F_PAUSE;
        }
        if arch == Arch::Ia32 {
            spec.convention = match plan.convention.as_str() {
                "thiscall" => proto::CONV_THISCALL,
                "fastcall" => proto::CONV_FASTCALL,
                _ => proto::CONV_NATIVE,
            };
            // The arguments of a 32-bit function are on the stack: a record of them says nothing of the registers. A sampled probe
            // pays for them only when a capture reads one.
            let reads_register = plan.captures.iter().any(|capture| capture.get("reg").is_some_and(|reg| !reg.is_null()));
            if plan.sample.is_none() || reads_register {
                spec.flags |= proto::F_REGS;
            }
            if plan.instruction {
                spec.flags |= proto::F_INSTRUCTION;
            }
        }
        let mut plain = false;
        if let Some(first) = plan.captures.first() {
            let reg_free = first.get("reg").is_none_or(Value::is_null);
            let direct = first.get("deref").and_then(Value::as_array).is_some_and(Vec::is_empty);
            let value_only = first.get("value_only") == Some(&json!(true));
            let arg = first.get("arg").and_then(Value::as_i64).unwrap_or(99);
            if reg_free && direct && !value_only && arg < 8 {
                let is_pointer = first.get("as").and_then(Value::as_str) == Some("pointer");
                let size = if is_pointer { arch.pointer_size() as i64 } else { first.get("size").and_then(Value::as_i64).unwrap_or(0) };
                if (1..=256).contains(&size) {
                    spec.buf_ptr_arg = arg as i32;
                    spec.buf_len_arg = -1;
                    spec.buf_fixed = size as u32;
                    spec.buf_max = size as u32;
                    plain = true;
                }
            }
        }
        let hook_id = uuid::Uuid::new_v4().simple().to_string();
        let parameters = json!({"module": path_text, "base": base_text, "rva": plan.rva, "expect": plan.expected, "limit": plan.limit, "pause": plan.kind == "break",
            "captures": plan.captures, "sample": plan.sample.as_ref().map(|s| json!({"window_s": s.window_s, "capture": s.capture, "as": s.kind})),
            "convention": plan.convention, "instruction": plan.instruction, "export": plan.export.as_ref().map(|e| e.name.clone())});
        let source_sha256 = hy_trace::wire::hex(&Sha256::digest(snapshot::finite_text(&parameters)?.as_bytes()));
        let site = {
            let mut hooks = lock(&self.hooks);
            if hooks.free.is_empty() {
                return Err(RunnerError::runtime(format!("at most {OBSERVE_SITES} observe/break probes at once on the Rust runtime")));
            }
            hooks.free.remove(0)
        };
        // Registered first, so an event of the first hit finds its capture specs.
        let next_window = plan.sample.as_ref().map(|s| Instant::now() + Duration::from_secs(s.window_s as u64));
        let hook = Hook {
            id: hook_id.clone(),
            kind: plan.kind,
            module: Value::Object(module.clone()),
            rva: plan.rva,
            pointer: plan.address,
            instruction: plan.instruction,
            pause: plan.kind == "break",
            limit: plan.limit,
            captures: plan.captures,
            sample: plan.sample,
            export: plan.export,
            source_sha256,
            site: Some(site),
            removed: false,
            plain,
            emitted: 0,
            thinned: false,
            agg: Aggregate::default(),
            next_window,
        };
        lock(&self.hooks).rows.push(hook);
        let armed = control.lock().arm_site(site, &spec);
        let refusal = match armed {
            Ok(Ok(())) => None,
            Ok(Err(proto::ERR_BYTES_MISMATCH)) => Some(RunnerError::runtime("PROLOGUE MISMATCH; probe refused")),
            Ok(Err(proto::ERR_EXPORT_MISMATCH)) => Some(RunnerError::runtime("EXPORT MISMATCH; probe refused")),
            Ok(Err(code)) => Some(RunnerError::runtime(format!("PROBE REFUSED by the agent: {hook_id} (error {code})"))),
            Err(error) => Some(RunnerError::new("OSError", error.to_string())),
        };
        if let Some(error) = refusal {
            let mut hooks = lock(&self.hooks);
            hooks.rows.retain(|hook| hook.id != hook_id);
            hooks.free.insert(0, site);
            return Err(error);
        }
        self.start_hub();
        self.message(
            &hook_id,
            json!({"event": "probe_installed", "hook_id": hook_id, "address": py::hex(plan.address), "verified_bytes": plan.expected}),
        );
        self.publish()?;
        Ok(hook_id)
    }

    /// `_counters_of`: a probe's own count of how often it fired. A paused probe says so, as Frida's script thread could not answer.
    fn counters_of(&self, control: Option<&Control>, hooks: &Hooks, hook: &Hook) -> Value {
        if hooks.pauses.iter().any(|(id, _)| *id == hook.id) {
            return json!({"unavailable": "the probe is paused at a breakpoint"});
        }
        let Some(control) = control else {
            return json!({"unavailable": "RuntimeError: target session is not attached"});
        };
        let seen = hook.site.map_or(0, |site| control.lock().counters().sites[site].hits);
        json!({"seen": seen, "hits": seen.min(hook.limit as u64), "limit": hook.limit})
    }

    /// `_hooks`.
    pub(crate) fn hook_rows(&self) -> Vec<Value> {
        lock(&self.hooks).rows.iter().map(Hook::meta).collect()
    }

    /// `_all_counters`.
    pub(crate) fn all_counters(&self) -> Map<String, Value> {
        let control = self.lock().control.clone();
        let hooks = lock(&self.hooks);
        hooks.rows.iter().map(|hook| (hook.id.clone(), self.counters_of(control.as_ref(), &hooks, hook))).collect()
    }

    /// `_unload`: keep the probe's last counters for an open capture, let a parked thread go, retire the site.
    pub(crate) fn unload_hook(&self, id: &str) -> Result<()> {
        let control = self.lock().control.clone();
        let retired = {
            let hooks = lock(&self.hooks);
            hooks.get(id).map(|hook| json!({"meta": hook.meta(), "counters": self.counters_of(control.as_ref(), &hooks, hook)}))
        };
        if let Some(retired) = retired {
            let mut state = self.lock();
            if let Some(open) = state.open_capture.as_mut().and_then(Value::as_object_mut)
                && let Some(table) = open.entry("_retired").or_insert_with(|| json!({})).as_object_mut()
            {
                table.insert(id.to_owned(), retired);
            }
        }
        if lock(&self.hooks).pauses.iter().any(|(hook, _)| hook == id) {
            self.continue_hook(id);
        }
        let mut hooks = lock(&self.hooks);
        let Some(hook) = hooks.get_mut(id) else {
            return Ok(());
        };
        let site = hook.site.filter(|_| !hook.removed);
        hook.removed = true;
        if let Some(site) = site {
            hook.site = None;
            hooks.free.insert(0, site);
            if let Some(control) = control.filter(|c| !c.exited()) {
                let mut session = control.lock();
                for parked in session.paused() {
                    if parked.site as usize == site {
                        session.continue_breakpoint(parked.slot, false);
                    }
                }
                match session.retire_site(site) {
                    Ok(Ok(())) => {}
                    Ok(Err(code)) => return Err(RunnerError::runtime(format!("the probe could not be retired (error {code})"))),
                    // It went after the check above. Nothing is left to retire, the same as if it had gone before.
                    Err(_) if !session.running() => {}
                    Err(error) => return Err(RunnerError::new("OSError", error.to_string())),
                }
            }
        }
        hooks.rows.retain(|hook| hook.id != id);
        Ok(())
    }

    /// The `unload` action: a probe, or the recorder by its script id.
    pub(crate) fn unload_action(&self, args: &Map<String, Value>) -> Result<Value> {
        let script_id = args
            .get("script_id")
            .filter(|s| py_truthy(s))
            .or_else(|| args.get("hook_id").filter(|s| py_truthy(s)))
            .map_or_else(String::new, py_str);
        let recorder = {
            let mut state = self.lock();
            if state.recorder.as_ref().is_some_and(|(id, _)| *id == script_id) { state.recorder.take() } else { None }
        };
        if let Some((_, recorder)) = recorder {
            recorder.unload();
        } else if lock(&self.hooks).get(&script_id).is_some() {
            self.unload_hook(&script_id)?;
        } else {
            return Err(RunnerError::value("script_id/hook_id is not owned by this session"));
        }
        self.publish()?;
        Ok(json!({"unloaded": script_id}))
    }

    // ---- snapshot ----------------------------------------------------------------------------------------------------------

    /// `snapshot_take`.
    pub(crate) fn snapshot_take(&self, args: &Map<String, Value>) -> Result<Value> {
        let mut unknown: Vec<&str> = args.keys().map(String::as_str).filter(|key| !SNAPSHOT_OPTIONS.contains(key)).collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            return Err(RunnerError::value(format!(
                "unknown snapshot options: {}; accepted: name, regions, hash_modules, threads, keep_bytes, modules_limit",
                unknown.join(", ")
            )));
        }
        let op = args.get("op");
        if op.and_then(Value::as_str) == Some("list") {
            return snapshot::list_snapshots(&self.directory);
        }
        if !(op.is_none_or(Value::is_null) || matches!(op.and_then(Value::as_str), Some("" | "take"))) {
            return Err(RunnerError::value("snapshot op is take (the default) or list"));
        }
        let name = capture::capture_name(args.get("name"))?;
        let empty = Vec::new();
        let regions = match args.get("regions").filter(|r| py_truthy(r)) {
            None => &empty,
            Some(found) => found.as_array().filter(|rows| rows.len() <= MAX_REGIONS).ok_or_else(|| {
                RunnerError::value(format!("regions is a list of at most {MAX_REGIONS} {{name, module+rva | address, size, layout?}}"))
            })?,
        };
        let limit = py::int_or(args, "modules_limit", 200)?;
        if !(1..=200).contains(&limit) {
            return Err(RunnerError::value("modules_limit is 1..200"));
        }
        let keep = args.get("keep_bytes") != Some(&json!(false));
        let control = self.control()?;
        let (pid, created, exe, sha256) = {
            let state = self.lock();
            (state.pid, state.target_created_ms, state.target_exe.clone(), state.target_sha256.clone())
        };
        let info = control.info(Some(&exe))?;
        let modules = control.modules(limit as usize)?;
        let wanted: Vec<String> = match args.get("hash_modules").filter(|w| !w.is_null()) {
            None => vec![Path::new(&exe).file_name().map_or_else(String::new, |n| n.to_string_lossy().to_lowercase())],
            Some(listed) => {
                let rows = listed.as_array().filter(|rows| rows.iter().all(Value::is_string));
                let Some(rows) = rows else {
                    return Err(RunnerError::value("hash_modules is a list of module names"));
                };
                rows.iter().map(|row| py_str(row).to_lowercase()).collect()
            }
        };
        let mut rows = Vec::new();
        for module in modules.get("modules").and_then(Value::as_array).into_iter().flatten() {
            let mut row = module.clone();
            let module_name = module.get("name").and_then(Value::as_str).unwrap_or_default().to_lowercase();
            if wanted.contains(&module_name) {
                let path = module.get("path").and_then(Value::as_str).unwrap_or_default();
                let digest = if crate::target::same_path(path, &exe) {
                    json!(sha256)
                } else {
                    crate::agent::sha256_file(Path::new(path)).map_or(Value::Null, |d| json!(d))
                };
                if let Some(object) = row.as_object_mut() {
                    object.insert("file_sha256".into(), digest);
                }
            }
            rows.push(row);
        }
        let total_threads = control.threads(1).get("total").cloned().unwrap_or(Value::Null);
        let counters = self.log.counters_copy();
        let count = |key: &str| counters.get(key).cloned().unwrap_or(json!(0));
        let mut threads = Map::new();
        threads.insert("count".into(), total_threads);
        if py::truthy(args, "threads") {
            let listing = control.threads(200);
            let items: Vec<Value> = listing
                .get("threads")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
                .map(|(index, item)| json!({"name": format!("t{index}"), "id": item.get("id"), "state": item.get("state")}))
                .collect();
            threads.insert("items".into(), Value::Array(items));
        }
        let mut region_rows = Vec::with_capacity(regions.len());
        let mut seen = Vec::new();
        let mut total = 0;
        for (index, row) in regions.iter().enumerate() {
            let region = self.snapshot_region(row, keep, index)?;
            let region_name = region.get("name").map(py_str).unwrap_or_default();
            if seen.contains(&region_name) {
                return Err(RunnerError::value(format!("region name {region_name} is used twice")));
            }
            seen.push(region_name);
            total += region.get("bytes").and_then(Value::as_str).map_or(0, str::len) / 2;
            if total > MAX_SNAPSHOT_BYTES {
                return Err(RunnerError::value(format!("the regions hold more than {MAX_SNAPSHOT_BYTES} bytes together")));
            }
            region_rows.push(region);
        }
        let regions_complete = region_rows.iter().all(|region| region.get("ok").is_some_and(py_truthy));
        let hooks: Vec<Value> = self
            .hook_rows()
            .iter()
            .map(|hook| json!({"hook_id": hook.get("hook_id"), "kind": hook.get("kind"), "module": hook.get("module"), "rva": hook.get("rva"), "export": hook.get("export")}))
            .collect();
        let mut record = json!({"version": 1, "name": name, "session": self.name, "taken_at_ms": (hy_store::config::unix_now() * 1000.0) as i64,
            "sequence": self.log.sequence(), "log_head": self.log.head_hash(),
            "target": {"pid": pid, "created_ms": created, "exe": exe, "exe_sha256": sha256, "arch": info.get("arch"), "pointer_size": info.get("pointer_size")},
            "modules": rows, "modules_complete": !modules.get("truncated").is_some_and(py_truthy), "threads": threads, "regions": region_rows, "hooks": hooks,
            "counters": {"messages": count("messages"), "clipped": count("clipped"), "recorded": count("recorded"), "ring_evicted": count("ring_evicted")},
            "regions_complete": regions_complete});
        let id = snapshot::finite_id(&record)?;
        if let Some(object) = record.as_object_mut() {
            object.insert("snapshot".into(), json!(id));
        }
        snapshot::store(&self.directory, &id, &record)?;
        let stable = snapshot::stable_sha256(&record)?;
        if let Some(object) = record.as_object_mut() {
            object.insert("stable_sha256".into(), json!(stable));
        }
        Ok(record)
    }

    fn snapshot_region(&self, row: &Value, keep: bool, index: usize) -> Result<Value> {
        let Some(row) = row.as_object() else {
            return Err(RunnerError::value("a region is {name, module+rva | address, size, layout?}"));
        };
        let mut unknown: Vec<&str> = row.keys().map(String::as_str).filter(|key| !REGION_FIELDS.contains(key)).collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            return Err(RunnerError::value(format!("unknown region fields: {}", unknown.join(", "))));
        }
        let name = py::text(row, "name");
        let good = name.len() <= 40 && !name.is_empty() && capture::capture_name(Some(&json!(name))).is_ok();
        if !good {
            return Err(RunnerError::value(format!("region {index} needs a name: 1..40 letters, digits, `_`, `.` or `-`")));
        }
        let mut request: Map<String, Value> = ["module", "rva", "address", "layout", "type_name"]
            .iter()
            .filter_map(|key| row.get(*key).map(|v| ((*key).to_owned(), v.clone())))
            .collect();
        let size = py::int_or(row, "size", 64)?;
        if !(1..=MAX_REGION_BYTES).contains(&size) {
            return Err(RunnerError::value(format!("a region is 1..{MAX_REGION_BYTES} bytes")));
        }
        request.insert("size".into(), json!(size));
        if request.contains_key("module") {
            request.insert("sha256".into(), json!(py::text(row, "sha256")));
        }
        let read = match self.handle("read", &request) {
            Ok(read) => read,
            // One unreadable region does not stop the snapshot; the record says so.
            Err(error) => {
                let detail: String = error.message.chars().take(300).collect();
                return Ok(json!({"name": name, "ok": false, "error": format!("{}: {detail}", error.kind)}));
            }
        };
        let text = read.get("bytes").and_then(Value::as_str).unwrap_or_default().replace(' ', "");
        let data = hy_runtime::decode::from_hex(&text).unwrap_or_default();
        let range = read.get("range");
        let mut region = json!({"name": name, "ok": true, "address": read.get("address"), "size": data.len(),
            "module": read.get("module").and_then(|m| m.get("name")), "rva": read.get("rva"), "sha256": hy_trace::wire::hex(&Sha256::digest(&data)),
            "range": {"base": range.and_then(|r| r.get("base")), "protection": range.and_then(|r| r.get("protection"))}});
        let Some(object) = region.as_object_mut() else {
            return Ok(region);
        };
        if keep {
            object.insert("bytes".into(), json!(hy_trace::wire::hex(&data)));
        }
        if let Some(fields) = read.get("fields").and_then(Value::as_array) {
            let layout = request.get("layout").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            object.insert("type".into(), read.get("type").cloned().unwrap_or(Value::Null));
            let rows: Vec<Value> = fields
                .iter()
                .enumerate()
                .map(|(at, item)| {
                    let declared = layout.get(at).and_then(|l| l.get("name"));
                    let mut out = Map::new();
                    out.insert(
                        "name".into(),
                        if layout.get(at).is_some() {
                            declared.cloned().unwrap_or(Value::Null)
                        } else {
                            item.get("name").cloned().unwrap_or(Value::Null)
                        },
                    );
                    out.insert("offset".into(), item.get("offset").cloned().unwrap_or(Value::Null));
                    out.insert("type".into(), item.get("type").cloned().unwrap_or(Value::Null));
                    match item.get("value") {
                        Some(value) => out.insert("value".into(), value.clone()),
                        None => out.insert("bytes".into(), item.get("bytes").cloned().unwrap_or(Value::Null)),
                    };
                    if layout.get(at).is_some() && item.get("name") != declared {
                        out.insert("member".into(), item.get("name").cloned().unwrap_or(Value::Null));
                    }
                    Value::Object(out)
                })
                .collect();
            object.insert("fields".into(), Value::Array(rows));
        }
        if py::truthy(row, "layout_source") {
            object.insert("layout_source".into(), row.get("layout_source").cloned().unwrap_or(Value::Null));
        }
        Ok(region)
    }
}

/// What `observe` decided, on its way to `load_hook`.
struct HookPlan {
    kind: &'static str,
    rva: u64,
    address: u64,
    expected: Vec<u8>,
    limit: i64,
    captures: Vec<Value>,
    sample: Option<Sample>,
    convention: String,
    instruction: bool,
    export: Option<Export>,
}

pub(crate) fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn agent(name: &str) -> Arc<Agent> {
        let d = std::env::temp_dir().join("hy-recorder-hooks").join(format!("{name}{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Arc::new(Agent::new(&d))
    }

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn expected_bytes_are_exact() {
        assert_eq!(expected_bytes("48 89 5c 24 08").unwrap(), [0x48, 0x89, 0x5c, 0x24, 0x08]);
        for text in ["", "48 89", "48 89 ?? 24 08", "48 89 5c 24 0"] {
            assert!(expected_bytes(text).unwrap_err().message.starts_with("runtime probe requires 5..64 exact expected bytes"), "{text}");
        }
    }

    #[test]
    fn sampled_numbers_read_as_their_kind() {
        assert_eq!(sampled_value("2a000000", "u32").unwrap().1, json!(42));
        assert_eq!(sampled_value("ffffffff", "i32").unwrap().1, json!(-1));
        assert_eq!(sampled_value("0000803f", "f32").unwrap().1, json!(1.0));
        assert_eq!(sampled_value("0100000000000000", "u64").unwrap().1, json!(1));
        assert!(sampled_value("01", "u32").is_none());
    }

    #[test]
    fn the_session_actions_need_their_arguments_or_a_paused_hook() {
        let a = agent("args");
        assert_eq!(a.handle("continue", &map(json!({"hook_id": "x"}))).unwrap_err().message, "hook is not currently paused");
        assert_eq!(
            a.handle("unload", &map(json!({"hook_id": "x"}))).unwrap_err().message,
            "script_id/hook_id is not owned by this session"
        );
        assert_eq!(a.handle("unload", &Map::new()).unwrap_err().message, "script_id/hook_id is not owned by this session");
        assert_eq!(a.handle("observe", &Map::new()).unwrap_err().message, "target session is not attached");
        assert_eq!(a.handle("continue", &Map::new()).unwrap()["continued"], "all");
    }

    #[test]
    fn snapshot_options_are_checked_before_the_target_is_asked() {
        let a = agent("snap");
        assert_eq!(
            a.handle("snapshot", &map(json!({"nope": 1}))).unwrap_err().message,
            "unknown snapshot options: nope; accepted: name, regions, hash_modules, threads, keep_bytes, modules_limit"
        );
        assert_eq!(a.handle("snapshot", &map(json!({"op": "x"}))).unwrap_err().message, "snapshot op is take (the default) or list");
        assert_eq!(
            a.handle("snapshot", &map(json!({"name": ".x"}))).unwrap_err().message,
            "name is 1..40 letters, digits, `_`, `.` or `-`"
        );
        assert_eq!(
            a.handle("snapshot", &map(json!({"regions": 1}))).unwrap_err().message,
            "regions is a list of at most 32 {name, module+rva | address, size, layout?}"
        );
        assert_eq!(a.handle("snapshot", &map(json!({"modules_limit": 0}))).unwrap_err().message, "modules_limit is 1..200");
        assert_eq!(a.handle("snapshot", &map(json!({"op": "list"}))).unwrap(), json!({"snapshots": []}));
    }

    #[test]
    fn a_probe_row_says_what_python_says() {
        let hook = Hook {
            id: "h".into(),
            kind: "observe",
            module: json!({"name": "m.exe"}),
            rva: 16,
            pointer: 0,
            instruction: false,
            pause: false,
            limit: 3,
            captures: Vec::new(),
            sample: None,
            export: None,
            source_sha256: "s".into(),
            site: None,
            removed: false,
            plain: false,
            emitted: 0,
            thinned: false,
            agg: Aggregate::default(),
            next_window: None,
        };
        assert_eq!(
            hook.meta(),
            json!({"hook_id": "h", "kind": "observe", "module": "m.exe", "rva": "0x10", "export": null, "limit": 3, "sampled": false, "script_sha256": "s"})
        );
    }
}
