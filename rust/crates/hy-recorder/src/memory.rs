//! Runtime memory write and hardware watchpoints (`runtime_memory.py` and `MemoryScript` of `rust_frida`): FIXTURE-ONLY by default, or
//! owner-authorized per build. The gate is the one the client adds; the session's own gate behind it is the fixture gate, as the policy has
//! been applied here. A `watch` is a state machine whose only way to `clear` is a debug-register readback of every thread.
//!
//! The lock order is state, then memory, then the session. Nothing publishes with the memory lock held.

use crate::agent::Agent;
use crate::error::{Result, RunnerError};
use crate::hooks::lock;
use crate::mailbox;
use crate::py;
use crate::target::{self, Control};
use hy_runtime::memory::{Gate, MemError};
use hy_runtime::watch::{Kind, Phase};
use hy_store::config::{py_str, py_truthy, unix_now};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

pub const FIXTURE_MARKER: &[u8] = b"HYDRALYSIS_FIXTURE_ONLY";
const SLOTS: i64 = 4;
const MAX_WRITE: usize = 64;
const MIN_REASON: usize = 8;
const STAMP_ITERATIONS: i64 = 100;
const DISARM_ATTEMPTS: u32 = 5;
const DISARM_PAUSE: Duration = Duration::from_millis(20);
/// What the session's own gate asks of a call the worker has already gated.
const MEMORY_REASON: &str = "memory agent call (the worker has applied its own gate)";
/// Python's AuthorizationRefused, a PermissionError with a `[code] detail` text: the class that crosses the wire.
const AUTHORIZATION_REFUSED: &str = "PermissionError";

fn refused(code: &str, detail: String) -> RunnerError {
    RunnerError::new(AUTHORIZATION_REFUSED, format!("[{code}] {detail}"))
}

fn now_ms() -> i64 {
    (unix_now() * 1000.0) as i64
}

/// `parse_hex`.
fn parse_hex(text: Option<&Value>, what: &str) -> Result<Vec<u8>> {
    let text = text.filter(|t| py_truthy(t)).map(py_str).unwrap_or_default();
    let words: Vec<&str> = text.split_whitespace().collect();
    let good = (1..=MAX_WRITE).contains(&words.len()) && words.iter().all(|w| w.len() == 2 && w.bytes().all(|b| b.is_ascii_hexdigit()));
    if !good {
        return Err(RunnerError::value(format!("{what} must be 1..{MAX_WRITE} hex bytes such as '02 00 00 00'")));
    }
    Ok(words.iter().filter_map(|w| u8::from_str_radix(w, 16).ok()).collect())
}

/// `hexed`.
fn hexed(values: &[u8]) -> String {
    values.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

/// `fixture_marked`: the target's own file carries the fixture marker (only the verification fixtures do).
fn fixture_marked(path: &str) -> bool {
    std::fs::read(path).is_ok_and(|data| data.windows(FIXTURE_MARKER.len()).any(|window| window == FIXTURE_MARKER))
}

/// `_pid_gone`: the process is absent, or its pid was reused. Any doubt (access denied, odd error) means not gone.
fn pid_gone(pid: u32, created_ms: i64) -> bool {
    match target::created_ms(pid) {
        Ok(now) => now != created_ms,
        Err(failure) => failure.code == 87,
    }
}

/// What the session's runtime knows of one armed watch.
#[derive(Clone, Copy)]
struct Armed {
    /// The runtime's debug-register slot.
    slot: usize,
    /// The slot this worker's records name.
    shown_slot: i64,
    limit: i64,
    sent: i64,
}

/// `init_memory`: the writes, the watches and whether the session is tainted.
#[derive(Default)]
pub(crate) struct Memory {
    ready: bool,
    writes: Vec<Value>,
    watches: Vec<Value>,
    armed: HashMap<String, Armed>,
    tainted: String,
    force_detach: bool,
}

impl Memory {
    /// `memory_state`.
    pub(crate) fn state(&self) -> Map<String, Value> {
        let mut out = Map::new();
        if !self.writes.is_empty() {
            out.insert("writes".into(), json!(self.writes.len()));
        }
        if !self.watches.is_empty() {
            let rows: Map<String, Value> = self
                .watches
                .iter()
                .map(|w| (py_str(&w["id"]), json!({"state": w["state"], "slot": w["slot"], "hits": w["hits"]})))
                .collect();
            out.insert("watches".into(), Value::Object(rows));
        }
        if !self.tainted.is_empty() {
            out.insert("tainted".into(), json!(self.tainted));
        }
        out
    }

    pub(crate) fn tainted(&self) -> bool {
        !self.tainted.is_empty()
    }

    pub(crate) fn set_force(&mut self, force: bool) {
        self.force_detach = force;
    }

    fn watch_mut(&mut self, id: &str) -> Option<&mut Value> {
        self.watches.iter_mut().find(|w| w["id"].as_str() == Some(id))
    }

    fn refresh_taint(&mut self) {
        let bad: Vec<String> = self.watches.iter().filter(|w| w["state"] == "tainted").map(|w| py_str(&w["id"])).collect();
        self.tainted = if bad.is_empty() {
            String::new()
        } else {
            format!("watch {} not verified clear: a debug register may still be armed", bad.join(", "))
        };
    }
}

/// What the client's gate admitted.
struct Admitted {
    gate: Map<String, Value>,
    mode: &'static str,
    authorized: Option<Value>,
}

/// `runtime_authorize.check`, over the gate's normalized JSON.
fn check_authorized(auth: &Value, action: &str, address: u64, size: u64, module: Option<&Value>) -> Result<()> {
    let actions: Vec<String> = auth["actions"].as_array().into_iter().flatten().map(py_str).collect();
    if !actions.iter().any(|a| a == action) {
        let shown: Vec<String> = actions.iter().map(|a| format!("'{a}'")).collect();
        return Err(refused("action_not_authorized", format!("{action} is not in this build's authorized actions [{}]", shown.join(", "))));
    }
    let max_size = auth["max_size"].as_u64().unwrap_or(0);
    let cap = if action == "watch" { max_size.min(8) } else { max_size };
    if size > cap {
        return Err(refused("size_exceeds_authorization", format!("{size} bytes exceeds the authorized {cap} for {action}")));
    }
    let name = module.and_then(|m| m.get("name")).and_then(Value::as_str).unwrap_or_default().to_lowercase();
    let base = module.and_then(|m| m.get("base")).filter(|b| !b.is_null()).and_then(|b| py::int_base0(b).ok()).map(|b| b as u64);
    for range in auth["ranges"].as_array().into_iter().flatten() {
        let (start, end) = (range["start"].as_u64().unwrap_or(0), range["end"].as_u64().unwrap_or(0));
        let bounds = match range["module"].as_str() {
            None => Some((start, end)),
            Some(wanted) if wanted == name => base.map(|b| (b + start, b + end)),
            Some(_) => None,
        };
        if let Some((low, high)) = bounds
            && low <= address
            && address + size <= high
        {
            return Ok(());
        }
    }
    Err(refused("outside_authorized_range", format!("span {address:#x}+{size} is not inside any declared range of this build")))
}

/// The fields of a stamp `_stamp` compares; `int(stamp.get("iterations", 0))`.
fn stamp_iterations(stamp: &Value) -> i64 {
    stamp.get("iterations").map_or(Ok(0), py::int).unwrap_or(-1)
}

impl Agent {
    /// `_gate`: admit the request as `fixture` (default) or `authorized` (owner allow-list), else refuse with a coded reason.
    fn gate(&self, action: &str, args: &Map<String, Value>) -> Result<Admitted> {
        let (exe, sha256) = {
            let state = self.lock();
            (state.target_exe.clone(), state.target_sha256.clone())
        };
        let gate = args.get("_gate").and_then(Value::as_object).cloned().unwrap_or_default();
        let auth =
            gate.get("authorized").filter(|a| a.is_object() && py::text(a.as_object().unwrap_or(&Map::new()), "sha256") == sha256).cloned();
        if !sha256.is_empty() && py::text(&gate, "fixture_sha256") == sha256 {
            if fixture_marked(&exe) {
                return Ok(Admitted { gate, mode: "fixture", authorized: None });
            }
            if auth.is_none() {
                return Err(refused(
                    "fixture_marker_missing",
                    format!("{action} is fixture-only: the target file does not carry the fixture marker; refused"),
                ));
            }
        }
        if auth.is_some() {
            return Ok(Admitted { gate, mode: "authorized", authorized: auth });
        }
        let why = gate
            .get("authorization_error")
            .filter(|e| py_truthy(e))
            .map_or_else(|| "this build is not in runtime_authorized_targets".to_owned(), py_str);
        Err(refused(
            "not_authorized",
            format!(
                "{action} is fixture-only by default: the target's SHA-256 must be listed in the setting runtime_fixture_sha256 (verification fixtures) or authorized by the owner in runtime_authorized_targets ({why}); neither applies. Fallback for an unverified build: static `writes` plus a live store probe"
            ),
        ))
    }

    /// `_stamp`: a watch needs the conformance stamp of its architecture, or of this exact build when authorized.
    fn stamp(&self, admitted: &Admitted, control: &Control) -> Result<()> {
        let gate = &admitted.gate;
        if gate.get("conformance").is_some_and(py_truthy) && admitted.mode != "authorized" {
            return Ok(()); // the run that produces the stamp
        }
        let sha256 = self.lock().target_sha256.clone();
        let arch = control.arch().stamp_name().to_owned();
        let version = py::text(gate, "frida");
        if admitted.mode == "authorized" {
            let stamp = gate.get("authorized_stamp").cloned().unwrap_or(Value::Null);
            if !hy_runtime::authorize::valid_stamp(&stamp, &sha256, &arch, &version, STAMP_ITERATIONS as u64) {
                return Err(refused(
                    "conformance_stamp_missing",
                    format!(
                        "watch needs a passing per-build conformance stamp for this exact build ({arch}, frida {version}): run tools/watch_conformance.py --bind-build <exe>; none matches"
                    ),
                ));
            }
            return Ok(());
        }
        let stamp = gate.get("stamps").and_then(|s| s.get(&arch));
        let good = stamp.is_some_and(|s| {
            s.is_object()
                && s["result"] == "pass"
                && s["arch"] == json!(arch)
                && s["fixture_sha256"] == json!(sha256)
                && s["frida"] == json!(version)
                && stamp_iterations(s) >= STAMP_ITERATIONS
        });
        if !good {
            return Err(RunnerError::permission(format!(
                "watch needs a passing conformance stamp for {arch} (frida {version}) on this fixture build: run tools/watch_conformance.py; none matches"
            )));
        }
        Ok(())
    }

    fn persist_memory(&self, memory: &Memory) -> Result<()> {
        mailbox::write(
            &self.directory.join("memory.json"),
            &json!({"writes": memory.writes, "watches": memory.watches, "tainted": memory.tainted}),
        )
    }

    /// `_memory`: the memory agent is there from the first use; its ready message goes to the log once.
    fn memory_ready(&self, control: &Control) {
        {
            let mut memory = lock(&self.memory);
            if memory.ready {
                return;
            }
            memory.ready = true;
        }
        self.start_hub();
        self.message("memory", json!({"event": "memory_agent_ready", "arch": control.arch().name()}));
    }

    /// `_target_span`: the address of a request, its module and the range that holds the whole span.
    fn target_span(&self, control: &Control, args: &Map<String, Value>, size: u64) -> Result<(u64, Option<Value>, Value)> {
        let value: i128 = if py::truthy(args, "address") {
            if py::truthy(args, "module") || args.contains_key("rva") {
                return Err(RunnerError::value("give address or module+rva, not both"));
            }
            let text = py::text(args, "address");
            let bare = text.strip_prefix("va:").unwrap_or(&text).to_owned();
            hy_runtime::decode::parse_int_base0(&bare).ok_or_else(|| {
                RunnerError::value(format!("invalid literal for int() with base 0: {}", hy_store::config::py_repr(&json!(bare))))
            })?
        } else {
            let module = self.module(control, &py::text(args, "module"), &py::text(args, "sha256"))?;
            let rva = args.get("rva").map_or_else(|| py::int_base0(&json!("")), py::int_base0)?;
            if !(0..module.get("size").and_then(Value::as_i64).unwrap_or(0)).contains(&rva) {
                return Err(RunnerError::value("RVA is outside selected module"));
            }
            i128::from(module.get("base").map_or(Ok(0), py::int_base0)? + rva)
        };
        let limit = 1i128 << 64;
        if value <= 0 || value >= limit || value + i128::from(size) > limit {
            return Err(RunnerError::value("address overflows the target pointer width"));
        }
        let address = value as u64;
        let located = control.locate(address)?;
        let range = located
            .get("range")
            .filter(|r| !r.is_null())
            .cloned()
            .ok_or_else(|| RunnerError::value("address is not mapped in the target"))?;
        let base = range.get("base").map_or(Ok(0), py::int_base0)? as u64;
        let length = range.get("size").and_then(Value::as_u64).unwrap_or(0);
        if address < base || address + size > base + length {
            return Err(RunnerError::value("the span crosses the end of its memory range; refused"));
        }
        Ok((address, located.get("module").filter(|m| !m.is_null()).cloned(), range))
    }

    /// `rpc_writeCas`: `Ok(Err(actual))` when memory did not hold `expect`.
    fn write_cas(&self, control: &Control, address: u64, expect: &[u8], value: &[u8]) -> Result<std::result::Result<(), Vec<u8>>> {
        let os = |e: std::io::Error| RunnerError::new("OSError", e.to_string());
        let mut session = control.lock();
        let actual = session.read_memory(address, expect.len()).map_err(os)?;
        if actual != expect {
            return Ok(Err(actual));
        }
        match session.write_cas(&Gate::Fixture, address, expect, value, MEMORY_REASON) {
            Ok(_) => Ok(Ok(())),
            // a racing writer changed it between the read and the swap
            Err(MemError::CasMismatch { found }) => Ok(Err(found)),
            Err(error) => Err(RunnerError::runtime(error.to_string())),
        }
    }

    /// The `write` action.
    pub(crate) fn memory_write(&self, args: &Map<String, Value>) -> Result<Value> {
        let admitted = self.gate("write", args)?;
        let op = args.get("op").filter(|o| py_truthy(o)).map_or_else(|| "write".to_owned(), py_str);
        match op.as_str() {
            "log" => {
                let memory = lock(&self.memory);
                return Ok(json!({"writes": memory.writes, "count": memory.writes.len()}));
            }
            "undo" => return self.undo(args, &admitted),
            "write" => {}
            _ => return Err(RunnerError::value("write op is write, undo or log")),
        }
        let reason = py::text(args, "reason").trim().to_owned();
        if !(MIN_REASON..=300).contains(&reason.chars().count()) {
            return Err(RunnerError::value(format!(
                "write requires options.reason: {MIN_REASON}..300 characters saying why this memory is changed"
            )));
        }
        let (expect, value) = (parse_hex(args.get("expect"), "expect")?, parse_hex(args.get("bytes"), "bytes")?);
        if expect.len() != value.len() {
            return Err(RunnerError::value("expect and bytes must have the same length"));
        }
        let control = self.control()?;
        let (address, module, range) = self.target_span(&control, args, value.len() as u64)?;
        let protection = range.get("protection").map(py_str).unwrap_or_default();
        if protection.contains('x') {
            return Err(RunnerError::value(format!(
                "EXECUTABLE RANGE ({protection}); write refused: this tool changes data on fixtures, not code"
            )));
        }
        if !protection.contains('w') {
            return Err(RunnerError::value(format!("range {protection} is not writable; write refused")));
        }
        if let Some(auth) = &admitted.authorized {
            check_authorized(auth, "write", address, value.len() as u64, module.as_ref())?;
        }
        self.memory_ready(&control);
        if let Err(actual) = self.write_cas(&control, address, &expect, &value)? {
            return Err(RunnerError::value(format!(
                "CAS MISMATCH; nothing written: expected {}, found {}",
                hexed(&expect),
                hexed(&actual)
            )));
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        let entry = json!({"id": id[..12], "address": py::hex(address), "size": value.len(), "before": hexed(&expect), "after": hexed(&value), "reason": reason,
            "at_ms": now_ms(), "status": "applied", "module": module.as_ref().and_then(|m| m.get("name")), "mode": admitted.mode});
        {
            let mut memory = lock(&self.memory);
            memory.writes.push(entry.clone());
            self.persist_memory(&memory)?;
        }
        self.log.marker("memory_write", &json!({"entry": entry}));
        self.publish()?;
        Ok(
            json!({"written": true, "entry": entry, "atomicity": "compare and write in one agent call; the target's own threads are not stopped, so a racing writer can still win after the write"}),
        )
    }

    fn undo(&self, args: &Map<String, Value>, admitted: &Admitted) -> Result<Value> {
        let wanted = py::text(args, "id");
        let entry = lock(&self.memory)
            .writes
            .iter()
            .rev()
            .find(|e| e["status"] == "applied" && (wanted.is_empty() || e["id"].as_str() == Some(&wanted)))
            .cloned();
        let Some(mut entry) = entry else {
            let suffix = if wanted.is_empty() { String::new() } else { format!(" with id {wanted}") };
            return Err(RunnerError::value(format!("no applied write to undo{suffix}")));
        };
        let id = py_str(&entry["id"]);
        let size = entry["size"].as_u64().unwrap_or(0);
        let control = self.control()?;
        let span = json!({"address": entry["address"]});
        let (address, module, range) = self.target_span(&control, span.as_object().unwrap_or(&Map::new()), size)?;
        let protection = range.get("protection").map(py_str).unwrap_or_default();
        if protection.contains('x') || !protection.contains('w') {
            return Err(RunnerError::value("the range is no longer a writable data range; undo refused"));
        }
        if let Some(auth) = &admitted.authorized {
            check_authorized(auth, "write", address, size, module.as_ref())?;
        }
        let (after, before) = (parse_hex(entry.get("after"), "after")?, parse_hex(entry.get("before"), "before")?);
        self.memory_ready(&control);
        let outcome = self.write_cas(&control, address, &after, &before)?;
        let store = |entry: &Value| -> Result<()> {
            let mut memory = lock(&self.memory);
            if let Some(slot) = memory.writes.iter_mut().find(|e| e["id"] == entry["id"]) {
                slot.clone_from(entry);
            }
            self.persist_memory(&memory)
        };
        if let Err(actual) = outcome {
            let found = hexed(&actual);
            entry["status"] = json!("diverged");
            entry["found"] = json!(found);
            store(&entry)?;
            self.log.marker("memory_undo", &json!({"entry": id, "status": "diverged"}));
            return Ok(json!({"undone": false, "status": "DIVERGED", "entry": entry, "expected": entry["after"], "found": found,
                "note": "the memory changed since this write; nothing was written"}));
        }
        entry["status"] = json!("undone");
        store(&entry)?;
        self.log.marker("memory_undo", &json!({"entry": id, "status": "undone"}));
        Ok(json!({"undone": true, "status": "UNDONE", "entry": entry}))
    }

    /// The `watch` action.
    pub(crate) fn memory_watch(&self, args: &Map<String, Value>) -> Result<Value> {
        let admitted = self.gate("watch", args)?;
        match args.get("op").filter(|o| py_truthy(o)).map_or_else(|| "list".to_owned(), py_str).as_str() {
            "list" => {
                self.watch_counters();
                let memory = lock(&self.memory);
                let tainted = if memory.tainted.is_empty() { Value::Null } else { json!(memory.tainted) };
                Ok(json!({"watches": memory.watches, "tainted": tainted}))
            }
            "arm" => self.arm(args, &admitted),
            "disarm" => {
                let id = self.watch_id(args, None)?;
                self.disarm(&id, false)
            }
            "rearm" => self.rearm(args),
            _ => Err(RunnerError::value("watch op is arm, disarm, rearm or list")),
        }
    }

    /// `_watch_id`.
    fn watch_id(&self, args: &Map<String, Value>, state: Option<&str>) -> Result<String> {
        let id = py::text(args, "watch");
        let memory = lock(&self.memory);
        let found = memory.watches.iter().find(|w| w["id"].as_str() == Some(&id));
        if found.is_none_or(|w| state.is_some_and(|s| w["state"] != s)) {
            return Err(RunnerError::value(format!(
                "watch {} is not a {} watch of this session",
                hy_store::config::py_repr(&json!(id)),
                state.unwrap_or("known")
            )));
        }
        Ok(id)
    }

    /// `_counters`: the seen count of each armed watch; the list still answers when it cannot be read.
    fn watch_counters(&self) {
        let control = self.lock().control.clone();
        let mut memory = lock(&self.memory);
        let armed = memory.armed.clone();
        let Some(control) = control else {
            return;
        };
        for watch in &mut memory.watches {
            if watch["state"] == "armed"
                && let Some(entry) = armed.get(watch["id"].as_str().unwrap_or_default())
            {
                watch["seen"] = json!(control.lock().watch_hits(entry.slot));
            }
        }
    }

    /// `_move`: the only way a watch changes state.
    fn move_watch(&self, memory: &mut Memory, id: &str, to: &str) -> Result<()> {
        let Some(watch) = memory.watch_mut(id) else {
            return Err(RunnerError::new("KeyError", format!("'{id}'")));
        };
        let from = watch["state"].as_str().unwrap_or_default().to_owned();
        let allowed: &[&str] = match from.as_str() {
            "arming" => &["armed", "disarming"],
            "armed" => &["disarming"],
            "disarming" => &["clear", "tainted"],
            "tainted" => &["disarming"],
            _ => &[],
        };
        if !allowed.contains(&to) {
            return Err(RunnerError::runtime(format!("watch {id} cannot go from {from} to {to}")));
        }
        watch["state"] = json!(to);
        self.persist_memory(memory)
    }

    fn arm(&self, args: &Map<String, Value>, admitted: &Admitted) -> Result<Value> {
        {
            let memory = lock(&self.memory);
            if memory.tainted() {
                return Err(RunnerError::runtime(format!(
                    "session is tainted ({}); disarm and verify first, no new watch",
                    memory.tainted
                )));
            }
        }
        let control = self.control()?;
        self.stamp(admitted, &control)?;
        let reason = py::text(args, "reason").trim().to_owned();
        if reason.chars().count() < MIN_REASON {
            return Err(RunnerError::value(format!("watch requires options.reason ({MIN_REASON} characters or more)")));
        }
        let size = py::int_or(args, "size", 4)?;
        let access = args.get("access").filter(|a| py_truthy(a)).map_or_else(|| "write".to_owned(), py_str);
        let limit = py::int_or(args, "limit", 20)?;
        if ![1, 2, 4, 8].contains(&size) || !["write", "readwrite"].contains(&access.as_str()) || !(1..=200).contains(&limit) {
            return Err(RunnerError::value("watch size is 1, 2, 4 or 8; access is write or readwrite; limit 1..200"));
        }
        let (address, module, range) = self.target_span(&control, args, size as u64)?;
        if address % size as u64 != 0 {
            return Err(RunnerError::value("a hardware watch must be aligned to its size"));
        }
        if range.get("protection").map(py_str).unwrap_or_default().contains('x') {
            return Err(RunnerError::value("EXECUTABLE RANGE; watch refused"));
        }
        if let Some(auth) = &admitted.authorized {
            check_authorized(auth, "watch", address, size as u64, module.as_ref())?;
        }
        let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_owned();
        let slot = {
            let mut memory = lock(&self.memory);
            let used: Vec<i64> = memory.watches.iter().filter(|w| w["state"] != "clear").filter_map(|w| w["slot"].as_i64()).collect();
            let Some(slot) = (0..SLOTS).find(|s| !used.contains(s)) else {
                return Err(RunnerError::value(format!("all {SLOTS} debug-register slots are in use; disarm one")));
            };
            memory.watches.push(json!({"id": id, "state": "arming", "slot": slot, "address": py::hex(address), "size": size, "access": access, "limit": limit,
                "reason": reason, "mode": admitted.mode, "hits": 0, "threads": [], "failed": [], "coverage": "the threads that existed at arm time; rearm adds later ones"}));
            self.persist_memory(&memory)?;
            slot
        };
        self.memory_ready(&control);
        let kind = if access == "write" { Kind::Write } else { Kind::ReadWrite };
        let problem = self.arm_session(&control, &id, slot, address, size as u32, kind, limit);
        if let Err(problem) = problem {
            let outcome = self.disarm(&id, true)?;
            return Err(RunnerError::runtime(format!("{problem}; rolled back: {}", py_str(&outcome["state"]))));
        }
        let (watch, marker) = {
            let mut memory = lock(&self.memory);
            self.move_watch(&mut memory, &id, "armed")?;
            let watch = memory.watch_mut(&id).map(|w| w.clone()).unwrap_or(Value::Null);
            let marker = json!({"watch": id, "slot": slot, "address": watch["address"]});
            (watch, marker)
        };
        self.log.marker("watch_armed", &marker);
        self.publish()?;
        Ok(json!({"watch": watch}))
    }

    /// `rpc_arm`, `rpc_limit` and the readback that proves the watch is on every armed thread.
    #[expect(clippy::too_many_arguments, reason = "the fields of one watch, private to `arm`")]
    fn arm_session(
        &self,
        control: &Control,
        id: &str,
        slot: i64,
        address: u64,
        size: u32,
        kind: Kind,
        limit: i64,
    ) -> std::result::Result<(), String> {
        let (runtime_slot, threads) = {
            let mut session = control.lock();
            let runtime_slot = session.arm_watch(&Gate::Fixture, address, size, kind, 200).map_err(|e| format!("arming failed: {e}"))?;
            (runtime_slot, session.watch_threads(runtime_slot))
        };
        {
            let mut memory = lock(&self.memory);
            memory.armed.insert(id.to_owned(), Armed { slot: runtime_slot, shown_slot: slot, limit, sent: 0 });
            if let Some(watch) = memory.watch_mut(id) {
                watch["threads"] = json!(threads);
                watch["failed"] = json!([]);
            }
        }
        let seen = self.readback(control);
        let on: Vec<u64> = seen["threads"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|t| t["enabled_slots"].as_array().is_some_and(|slots| slots.contains(&json!(slot))))
            .filter_map(|t| t["id"].as_u64())
            .collect();
        let mut wanted: Vec<u64> = threads.iter().map(|t| u64::from(*t)).collect();
        let mut found = on;
        wanted.sort_unstable();
        found.sort_unstable();
        if wanted != found || seen["unreadable"].as_array().is_some_and(|rows| !rows.is_empty()) {
            return Err("debug-register readback does not show the watch on every armed thread".to_owned());
        }
        Ok(())
    }

    /// `rpc_readback`: the debug registers of every thread, with the slots named as this worker names them.
    fn readback(&self, control: &Control) -> Value {
        let (rows, unreadable) = control.lock().read_dr7();
        let names: HashMap<usize, i64> = lock(&self.memory).armed.values().map(|a| (a.slot, a.shown_slot)).collect();
        let threads: Vec<Value> = rows
            .into_iter()
            .map(|(tid, dr7)| {
                let enabled: Vec<i64> = (0..4usize)
                    .filter(|slot| (dr7 >> (2 * slot)) & 3 != 0)
                    .map(|slot| names.get(&slot).copied().unwrap_or(slot as i64))
                    .collect();
                json!({"id": tid, "dr7": dr7, "enabled_slots": enabled})
            })
            .collect();
        json!({"threads": threads, "unreadable": unreadable})
    }

    fn rearm(&self, args: &Map<String, Value>) -> Result<Value> {
        let id = self.watch_id(args, Some("armed"))?;
        let control = self.control()?;
        self.memory_ready(&control);
        let runtime_slot = lock(&self.memory).armed.get(&id).map(|a| a.slot);
        let added: Vec<u32> = match runtime_slot {
            None => Vec::new(),
            Some(slot) => {
                let mut session = control.lock();
                let before = session.watch_threads(slot);
                session.sync_watch_threads();
                let mut added: Vec<u32> = session.watch_threads(slot).into_iter().filter(|t| !before.contains(t)).collect();
                added.sort_unstable();
                added
            }
        };
        let mut memory = lock(&self.memory);
        let Some(watch) = memory.watch_mut(&id) else {
            return Err(RunnerError::new("KeyError", format!("'{id}'")));
        };
        let mut threads: Vec<u64> = watch["threads"].as_array().into_iter().flatten().filter_map(Value::as_u64).collect();
        threads.extend(added.iter().map(|t| u64::from(*t)));
        threads.sort_unstable();
        threads.dedup();
        watch["threads"] = json!(threads);
        watch["failed"] = json!([]);
        let reply = json!({"watch": watch, "added": added, "failed": []});
        self.persist_memory(&memory)?;
        Ok(reply)
    }

    /// `_disarm_id`. An unverified readback is retried a few times: a thread inside the exception handler when its register is cleared
    /// gets the old one back when the handler returns; one more unset after it has left clears it.
    pub(crate) fn disarm(&self, id: &str, rolling_back: bool) -> Result<Value> {
        {
            let mut memory = lock(&self.memory);
            let Some(state) = memory.watch_mut(id).map(|w| w["state"].clone()) else {
                return Err(RunnerError::new("KeyError", format!("'{id}'")));
            };
            if state == "clear" {
                let watch = memory.watch_mut(id).map(|w| w.clone()).unwrap_or(Value::Null);
                return Ok(json!({"watch": watch, "state": "clear"}));
            }
            if state != "disarming" {
                self.move_watch(&mut memory, id, "disarming")?;
            }
        }
        let slot_shown = lock(&self.memory).watch_mut(id).and_then(|w| w["slot"].as_i64()).unwrap_or(0);
        let mut evidence = Map::new();
        let mut error = String::new();
        for attempt in 1..=DISARM_ATTEMPTS {
            error = match self.disarm_once(id, slot_shown, &mut evidence) {
                Ok(problem) => problem,
                Err(failure) => format!("disarm failed: {}", failure.message),
            };
            evidence.insert("attempts".into(), json!(attempt));
            if error.is_empty() {
                break;
            }
            std::thread::sleep(DISARM_PAUSE);
        }
        let mut verified = evidence;
        verified.insert("at_ms".into(), json!(now_ms()));
        let verified = Value::Object(verified);
        let (watch, tainted) = {
            let mut memory = lock(&self.memory);
            if let Some(watch) = memory.watch_mut(id) {
                watch["verified"] = verified.clone();
            }
            self.move_watch(&mut memory, id, if error.is_empty() { "clear" } else { "tainted" })?;
            if let Some(watch) = memory.watch_mut(id).and_then(Value::as_object_mut) {
                if error.is_empty() {
                    watch.retain(|key, _| key != "error"); // `Map::remove` would move the last key into its place
                } else {
                    watch.insert("error".into(), json!(error));
                }
            }
            memory.refresh_taint();
            (memory.watch_mut(id).map(|w| w.clone()).unwrap_or(Value::Null), memory.tainted.clone())
        };
        self.log.marker(if error.is_empty() { "watch_clear" } else { "watch_tainted" }, &json!({"watch": id, "evidence": verified}));
        self.publish()?;
        if !error.is_empty() && !rolling_back {
            return Ok(json!({"watch": watch, "state": "tainted", "error": error, "tainted": tainted}));
        }
        let mut reply = json!({"state": watch["state"], "watch": watch});
        if !error.is_empty()
            && let Some(object) = reply.as_object_mut()
        {
            object.insert("error".into(), json!(error));
        }
        Ok(reply)
    }

    /// One attempt of `_disarm_id`: `rpc_disarm` and the readback. The problem found, or nothing.
    fn disarm_once(&self, id: &str, slot_shown: i64, evidence: &mut Map<String, Value>) -> Result<String> {
        let control = self.control()?;
        let armed = lock(&self.memory).armed.get(id).copied();
        let (unset, failed, seen) = match armed {
            None => (json!([]), Vec::new(), None),
            Some(entry) => {
                let mut session = control.lock();
                let covered = session.watch_threads(entry.slot);
                match session.disarm_watch(entry.slot) {
                    Ok(Phase::Clear) => (json!(covered), Vec::new(), Some(session.watch_hits(entry.slot))),
                    Ok(_) => {
                        let hits = session.watch_hits(entry.slot);
                        (json!(covered), covered, Some(hits))
                    }
                    // already clear: nothing left to unset
                    Err(_) => (json!([]), Vec::new(), Some(session.watch_hits(entry.slot))),
                }
            }
        };
        evidence.insert("unset".into(), unset);
        let mut problem = if failed.is_empty() { String::new() } else { format!("could not unset on thread(s) {failed:?}") };
        if let Some(seen) = seen {
            let mut memory = lock(&self.memory);
            if let Some(watch) = memory.watch_mut(id) {
                watch["seen"] = json!(seen);
            }
        }
        let back = self.readback(&control);
        // `slot_clear`
        let still: Vec<u64> = back["threads"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|t| t["enabled_slots"].as_array().is_some_and(|slots| slots.contains(&json!(slot_shown))))
            .filter_map(|t| t["id"].as_u64())
            .collect();
        let unreadable = back["unreadable"].clone();
        let clear = still.is_empty() && unreadable.as_array().is_some_and(Vec::is_empty);
        evidence.insert("threads_read".into(), json!(back["threads"].as_array().map_or(0, Vec::len)));
        evidence.insert("still_enabled".into(), json!(still));
        evidence.insert("unreadable".into(), unreadable);
        if !clear && problem.is_empty() {
            problem = "debug-register readback: slot still enabled or thread unreadable".to_owned();
        }
        Ok(problem)
    }

    /// `on_event`: the watch hits the agent has signalled, each counted and, up to its limit, sent.
    pub(crate) fn memory_events(&self, control: &Control) {
        let events = control.take_watch_events();
        for event in events {
            if event.kind != 3 {
                continue;
            }
            let (rip, bitmap) = (event.data[0], event.data[3]);
            let mut sends = Vec::new();
            {
                let mut memory = lock(&self.memory);
                let ids: Vec<String> = memory.armed.keys().cloned().collect();
                for id in ids {
                    let Some(entry) = memory.armed.get_mut(&id) else {
                        continue;
                    };
                    if bitmap & (1 << entry.slot) != 0 && entry.sent < entry.limit {
                        entry.sent += 1;
                        sends.push(id);
                    }
                }
                for id in &sends {
                    if let Some(watch) = memory.watch_mut(id) {
                        watch["hits"] = json!(watch["hits"].as_i64().unwrap_or(0) + 1);
                    }
                }
            }
            for id in sends {
                self.message(
                    "memory",
                    json!({"event": "watch_hit", "watch": id, "thread": event.tid, "pc": py::hex(rip), "ctx": {"pc": py::hex(rip)}}),
                );
            }
        }
    }

    /// `_target_gone`: only when the target process itself is known to be gone. A session that detached for another reason leaves a live
    /// process that may still hold an armed debug register.
    /// The target no longer exists, whether or not the exit watcher has seen that yet. While the session holds the process handle a gone pid
    /// still opens, so the handle is asked first. No pid means no target was ever selected, which is not a gone one.
    fn target_gone(&self) -> bool {
        let (reason_known, control, pid, created) = {
            let state = self.lock();
            (state.detached && state.detach_reason == "process-terminated", state.control.clone(), state.pid, state.target_created_ms)
        };
        reason_known || control.is_some_and(|control| control.exited()) || (pid != 0 && pid_gone(pid, created))
    }

    /// `memory_before_cleanup`: disarm every live watch and prove it clear before the worker lets go of the target.
    pub(crate) fn memory_before_cleanup(&self) -> Result<()> {
        let live: Vec<String> = lock(&self.memory)
            .watches
            .iter()
            .filter(|w| matches!(w["state"].as_str(), Some("armed" | "arming" | "disarming" | "tainted")))
            .map(|w| py_str(&w["id"]))
            .collect();
        for id in live {
            if self.target_gone() {
                // The process is gone: a debug register cannot kill a process that no longer exists.
                let mut memory = lock(&self.memory);
                if let Some(watch) = memory.watch_mut(&id) {
                    watch["state"] = json!("clear");
                    watch["verified"] = json!({"evidence": "target gone", "at_ms": now_ms()});
                    if let Some(object) = watch.as_object_mut() {
                        object.retain(|key, _| key != "error");
                    }
                }
                self.persist_memory(&memory)?;
                memory.refresh_taint();
                continue;
            }
            if let Err(error) = self.disarm(&id, true) {
                let mut memory = lock(&self.memory);
                if let Some(watch) = memory.watch_mut(&id) {
                    watch["state"] = json!("tainted");
                    watch["error"] = json!(error.message.chars().take(300).collect::<String>());
                }
                memory.refresh_taint();
            }
        }
        let memory = lock(&self.memory);
        if memory.tainted() && !memory.force_detach {
            return Err(RunnerError::runtime(format!(
                "cleanup refused: {}. Detaching now could leave the target with an armed debug register and no handler (it would exit 0x80000004). Retry watch op=disarm, or detach with force_tainted=true and accept the risk",
                memory.tainted
            )));
        }
        Ok(())
    }

    /// `memory_cleanup_report`.
    pub(crate) fn memory_cleanup_report(&self) -> Map<String, Value> {
        let memory = lock(&self.memory);
        let mut out = Map::new();
        if memory.tainted() {
            out.insert("target_state".into(), json!("tainted: may exit 0x80000004"));
            out.insert("tainted".into(), json!(memory.tainted));
        }
        out
    }

    /// Whether this worker has to stay for its target. A debug register cannot kill a process that no longer exists, so a gone target holds
    /// nobody here and the idle limit applies again.
    pub(crate) fn tainted(&self) -> bool {
        lock(&self.memory).tainted() && !self.target_gone()
    }
}

/// True when `path` holds the fixture marker: `tools` and tests name the same bytes.
pub fn marked(path: &Path) -> bool {
    fixture_marked(&path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn agent(name: &str, exe: &str, digest: &str) -> Arc<Agent> {
        let d = std::env::temp_dir().join("hy-recorder-memory").join(format!("{name}{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let a = Arc::new(Agent::new(&d));
        {
            let mut state = a.lock();
            state.target_exe = exe.to_owned();
            state.target_sha256 = digest.to_owned();
        }
        a
    }

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    const DIGEST: &str = "abc";

    #[test]
    fn parse_hex_is_exact() {
        assert_eq!(parse_hex(Some(&json!("02 00")), "x").unwrap(), [2, 0]);
        assert_eq!(parse_hex(Some(&json!("zz")), "bytes").unwrap_err().message, "bytes must be 1..64 hex bytes such as '02 00 00 00'");
        assert_eq!(parse_hex(None, "expect").unwrap_err().message, "expect must be 1..64 hex bytes such as '02 00 00 00'");
    }

    #[test]
    fn an_unlisted_build_is_refused_with_a_code_that_crosses_as_permission() {
        let a = agent("gate", "no-such.exe", DIGEST);
        let error = a.handle("write", &Map::new()).unwrap_err();
        assert_eq!(error.kind, "PermissionError");
        assert!(error.message.starts_with("[not_authorized] write is fixture-only by default: "), "{}", error.message);
        assert!(error.message.contains("(this build is not in runtime_authorized_targets)"), "{}", error.message);
        let listed = map(json!({"_gate": {"fixture_sha256": DIGEST}}));
        let error = a.handle("watch", &listed).unwrap_err();
        assert!(error.message.starts_with("[fixture_marker_missing] watch is fixture-only: "), "{}", error.message);
        let why = map(json!({"_gate": {"authorization_error": "this build's SHA-256 is not in runtime_authorized_targets"}}));
        assert!(a.handle("write", &why).unwrap_err().message.contains("(this build's SHA-256 is not in runtime_authorized_targets)"));
    }

    #[test]
    fn write_and_watch_arguments_are_checked_in_the_python_order() {
        let path = std::env::current_exe().unwrap().parent().unwrap().join(format!("marked-{}.bin", std::process::id()));
        std::fs::write(&path, b"xxHYDRALYSIS_FIXTURE_ONLYxx").unwrap();
        assert!(marked(&path));
        let a = agent("order", &path.to_string_lossy(), DIGEST);
        let refuse = |action: &str, args: Value| {
            let mut args = map(args);
            args.insert("_gate".into(), json!({"fixture_sha256": DIGEST, "frida": "17.24.3", "conformance": true}));
            a.handle(action, &args).unwrap_err().message
        };
        assert_eq!(refuse("write", json!({"op": "x"})), "write op is write, undo or log");
        assert_eq!(
            refuse("write", json!({"reason": "short"})),
            "write requires options.reason: 8..300 characters saying why this memory is changed"
        );
        assert_eq!(
            refuse("write", json!({"reason": "long enough", "expect": "00", "bytes": "00 00"})),
            "expect and bytes must have the same length"
        );
        assert_eq!(refuse("write", json!({"op": "undo"})), "no applied write to undo");
        assert_eq!(refuse("write", json!({"op": "undo", "id": "x"})), "no applied write to undo with id x");
        assert_eq!(refuse("watch", json!({"op": "x"})), "watch op is arm, disarm, rearm or list");
        assert_eq!(refuse("watch", json!({"op": "disarm", "watch": "x"})), "watch 'x' is not a known watch of this session");
        assert_eq!(refuse("watch", json!({"op": "rearm", "watch": "x"})), "watch 'x' is not a armed watch of this session");
        let gated = map(json!({"op": "log", "_gate": {"fixture_sha256": DIGEST}}));
        assert_eq!(a.handle("write", &gated).unwrap(), json!({"writes": [], "count": 0}));
        let gated = map(json!({"_gate": {"fixture_sha256": DIGEST}}));
        assert_eq!(a.handle("watch", &gated).unwrap(), json!({"watches": [], "tainted": null}));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn an_authorization_refuses_outside_its_action_size_and_ranges() {
        let auth = json!({"sha256": DIGEST, "actions": ["write"], "max_size": 8, "ranges": [{"module": "game.exe", "start": 16, "end": 32}, {"module": null, "start": 4096, "end": 8192}]});
        let module = json!({"name": "Game.exe", "base": "0x1000"});
        assert!(check_authorized(&auth, "write", 0x1010, 8, Some(&module)).is_ok());
        assert!(check_authorized(&auth, "write", 0x1800, 8, None).is_ok());
        let code = |error: RunnerError| error.message.split(']').next().unwrap().to_owned();
        assert_eq!(code(check_authorized(&auth, "watch", 0x1010, 8, Some(&module)).unwrap_err()), "[action_not_authorized");
        assert_eq!(code(check_authorized(&auth, "write", 0x1010, 9, Some(&module)).unwrap_err()), "[size_exceeds_authorization");
        assert_eq!(code(check_authorized(&auth, "write", 0x3000, 8, Some(&module)).unwrap_err()), "[outside_authorized_range");
        assert_eq!(
            check_authorized(&auth, "watch", 0, 0, None).unwrap_err().message,
            "[action_not_authorized] watch is not in this build's authorized actions ['write']"
        );
    }

    #[test]
    fn a_watch_moves_only_along_the_state_machine() {
        let a = agent("edges", "x", DIGEST);
        let mut memory = Memory::default();
        memory.watches.push(json!({"id": "w", "state": "armed", "slot": 0, "hits": 0}));
        assert_eq!(a.move_watch(&mut memory, "w", "clear").unwrap_err().message, "watch w cannot go from armed to clear");
        a.move_watch(&mut memory, "w", "disarming").unwrap();
        a.move_watch(&mut memory, "w", "tainted").unwrap();
        a.move_watch(&mut memory, "w", "disarming").unwrap();
        a.move_watch(&mut memory, "w", "clear").unwrap();
        assert_eq!(a.move_watch(&mut memory, "w", "disarming").unwrap_err().message, "watch w cannot go from clear to disarming");
    }

    #[test]
    fn a_watch_not_proved_clear_refuses_the_detach_until_forced() {
        // No session to read: the disarm fails, the watch is tainted, and the worker must keep the target.
        let a = agent("taint", "x", DIGEST);
        {
            let mut memory = lock(&a.memory);
            memory.watches.push(json!({"id": "w", "state": "armed", "slot": 0, "hits": 0}));
        }
        let error = a.handle("detach", &Map::new()).unwrap_err();
        assert!(
            error.message.starts_with("cleanup refused: watch w not verified clear: a debug register may still be armed. Detaching now"),
            "{}",
            error.message
        );
        assert!(!a.closed());
        assert!(a.tainted());
        let status = a.handle("status", &Map::new()).unwrap();
        assert_eq!(status["watches"]["w"]["state"], "tainted");
        assert!(status["tainted"].as_str().unwrap().starts_with("watch w not verified clear"));
        let gated = map(json!({"op": "arm", "_gate": {"fixture_sha256": "other", "authorized": {"sha256": DIGEST}}}));
        assert!(a.handle("watch", &gated).unwrap_err().message.starts_with("session is tainted (watch w not verified clear"));
        let forced = a.handle("detach", &map(json!({"force_tainted": true}))).unwrap();
        assert_eq!(forced["target_state"], "tainted: may exit 0x80000004");
        assert!(a.closed());
    }

    /// A process of this test that has ended, with nothing holding it open.
    fn ended_process() -> (u32, i64) {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--list", "--format=terse"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let identity = (child.id(), target::created_ms(child.id()).unwrap());
        child.wait().unwrap();
        identity
    }

    /// The exit watcher has not seen the exit yet: `detached` is still false. The watch is gone with the process, so the detach goes through
    /// and nothing keeps the worker, in both states a watch can be in.
    #[test]
    fn a_target_gone_before_the_exit_watcher_saw_it_holds_nothing_back() {
        for (name, watch_state) in [("window-armed", "armed"), ("window-tainted", "tainted")] {
            let a = agent(name, "x", DIGEST);
            let (pid, created) = ended_process();
            {
                let mut state = a.lock();
                state.pid = pid;
                state.target_created_ms = created;
                assert!(!state.detached);
            }
            {
                let mut memory = lock(&a.memory);
                memory.watches.push(json!({"id": "w", "state": watch_state, "slot": 0, "hits": 0}));
                memory.refresh_taint();
            }
            assert!(!a.tainted(), "{watch_state}: nothing to stay for");
            let reply = a.handle("detach", &Map::new()).unwrap();
            assert_eq!(reply["state"], "detached", "{watch_state}: {reply}");
            assert!(a.closed());
            assert_eq!(lock(&a.memory).watch_mut("w").unwrap()["verified"]["evidence"], "target gone", "{watch_state}");
        }
    }

    #[test]
    fn a_gone_target_clears_its_watches_with_that_evidence() {
        let a = agent("gone", "x", DIGEST);
        {
            let mut state = a.lock();
            state.detached = true;
            state.detach_reason = "process-terminated".to_owned();
        }
        lock(&a.memory).watches.push(json!({"id": "w", "state": "armed", "slot": 0, "hits": 0}));
        a.memory_before_cleanup().unwrap();
        let memory = lock(&a.memory);
        assert_eq!(memory.watches[0]["state"], "clear");
        assert_eq!(memory.watches[0]["verified"]["evidence"], "target gone");
    }
}
