//! Planning a trace start (`runtime_trace.trace_plan`): which probes run, which are refused and why, the sampling policy. Each
//! probe is verified by the agent; this module owns the request's validation, so it can be tested without a process.

use crate::error::{Result, RunnerError};
use crate::py;
use crate::source::{FAULT_POLICIES, check_probe_policy};
use hy_store::config::py_str;
use hy_trace::wire::Site;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

pub const RING_BYTES: (i64, i64) = (1 << 16, 1 << 24);
pub const DEFAULT_RING_BYTES: i64 = 1 << 20;
pub const DEFAULT_RINGS: i64 = 32;
pub const BATCH_MS: i64 = 10;
pub const BACKPRESSURE_MS: f64 = 2.0;
pub const ACK_WINDOW: i64 = 16;
pub const MAX_PROBES: usize = 48;
pub const MAX_STACK: i64 = 15;
const SAMPLING_MODES: [&str; 3] = ["adaptive", "exact", "fixed"];
const DEFAULT_RATE_BUDGET: i64 = 120_000;

fn refused(message: impl Into<String>) -> RunnerError {
    RunnerError::new("TraceRefused", message)
}

fn driver_boundary() -> Value {
    json!([
        {"name": "CreateFileW", "module": "KernelBase.dll", "export": "CreateFileW", "kind": "open", "nargs": 7, "with_leave": true,
         "buf": {"ptr_arg": 0, "wide": true, "max": 256}, "required": true},
        {"name": "DeviceIoControl", "module": "KernelBase.dll", "export": "DeviceIoControl", "kind": "ioctl", "nargs": 8,
         "with_leave": true, "buf": null, "required": true, "payload_buf": {"ptr_arg": 2, "len_arg": 3, "max": 256}},
        {"name": "SetupDiGetClassDevsW", "module": "setupapi.dll", "export": "SetupDiGetClassDevsW", "kind": "devquery", "nargs": 4,
         "with_leave": true, "buf": {"ptr_arg": 0, "fixed": 16, "max": 16}},
        {"name": "SetupDiEnumDeviceInterfaces", "module": "setupapi.dll", "export": "SetupDiEnumDeviceInterfaces", "kind": "devquery",
         "nargs": 5, "with_leave": true, "buf": {"ptr_arg": 2, "fixed": 16, "max": 16}},
        {"name": "CM_Locate_DevNodeW", "module": "cfgmgr32.dll", "export": "CM_Locate_DevNodeW", "kind": "devquery", "nargs": 3,
         "with_leave": true, "buf": {"ptr_arg": 1, "wide": true, "max": 256}},
        {"name": "CM_Get_Device_IDW", "module": "cfgmgr32.dll", "export": "CM_Get_Device_IDW", "kind": "devquery", "nargs": 4,
         "with_leave": true, "buf": null},
    ])
}

fn handle_lifetime() -> Value {
    json!([
        {"name": "CreateFileW", "module": "KernelBase.dll", "export": "CreateFileW", "kind": "open", "nargs": 7, "with_leave": true,
         "buf": {"ptr_arg": 0, "wide": true, "max": 256}, "required": true},
        {"name": "CloseHandle", "module": "KernelBase.dll", "export": "CloseHandle", "kind": "close", "nargs": 1, "with_leave": true,
         "buf": null, "required": true},
    ])
}

/// A probe's recorded buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BufSpec {
    pub ptr_arg: i32,
    pub len_arg: Option<i32>,
    pub fixed: u32,
    pub max: u32,
    pub wide: bool,
    pub cstr: bool,
}

/// One verified probe.
#[derive(Clone, Debug)]
pub struct Probe {
    pub id: u32,
    pub name: String,
    pub kind: String,
    pub module: String,
    pub module_name: String,
    pub base: u64,
    pub rva: u64,
    pub expect: Vec<u8>,
    pub nargs: u32,
    pub with_leave: bool,
    pub buf: Option<BufSpec>,
    pub va: u64,
    pub module_sha256: String,
    pub payload: bool,
    pub stack: u32,
    pub event: Option<String>,
    pub hook: Option<String>,
    pub fields: Vec<(String, String, String)>,
    pub consts: Vec<(String, Value)>,
    pub preview: usize,
}

impl Probe {
    /// The checks of `_trace_probe` that need no process: the name and the fault policy. The name, or the refusal.
    pub fn name_of(spec: &Map<String, Value>, policy: &str) -> Result<String> {
        let name = {
            let named = py::text(spec, "name");
            if named.is_empty() { py::text(spec, "export") } else { named }
        };
        if !is_site_id(&name) {
            return Err(refused("a probe needs a name (1..96 characters)"));
        }
        if let Some(reason) = check_probe_policy(policy, spec) {
            return Err(refused(format!("{name}: {reason}")));
        }
        Ok(name)
    }

    /// What the encoder knows of this probe (the `sites` row of `trace_start`).
    pub fn site(&self) -> Site {
        let is_event = self.kind == "event";
        Site {
            name: self.name.clone(),
            kind: self.kind.clone(),
            module: Some(self.module_name.clone()),
            va: self.va,
            payload_mode: self.payload,
            preview: self.preview,
            buf_arg: self.buf.as_ref().map_or(-1, |b| i64::from(b.ptr_arg)),
            event: self.event.clone().filter(|_| is_event),
            hook: is_event.then(|| self.hook.clone().unwrap_or_else(|| self.name.clone())),
            fields: if is_event { self.fields.clone() } else { Vec::new() },
            consts: if is_event { self.consts.clone() } else { Vec::new() },
        }
    }

    /// The row of `trace_info.probes`.
    pub fn summary(&self) -> Value {
        json!({"id": self.id, "name": self.name, "kind": self.kind, "module_name": self.module_name, "rva": self.rva, "module_sha256": self.module_sha256})
    }
}

/// The encoder's site table of a plan.
pub fn site_table(probes: &[Probe]) -> HashMap<u16, Arc<Site>> {
    probes.iter().map(|p| (p.id as u16, Arc::new(p.site()))).collect()
}

/// `SITE_ID`: `^[A-Za-z_][A-Za-z0-9_.:<>~$@?-]{0,95}$`.
pub fn is_site_id(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    name.len() <= 96
        && (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"_.:<>~$@?-".contains(&b))
}

/// `_expect`: 5..64 exact bytes in spaced hex.
pub fn expected_bytes(text: &str) -> Result<Vec<u8>> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let parse = |word: &&str| (word.len() == 2).then(|| u8::from_str_radix(word, 16).ok()).flatten();
    let bytes: Option<Vec<u8>> = words.iter().map(parse).collect();
    match bytes {
        Some(bytes) if (5..=64).contains(&bytes.len()) => Ok(bytes),
        _ => Err(RunnerError::value("runtime probe requires 5..64 exact expected bytes; wildcards cannot validate a live hook")),
    }
}

/// `_hooking`.
pub fn check_hooking(value: Option<&Value>) -> Result<String> {
    match value {
        None | Some(Value::Null) => Ok("inline".to_owned()),
        Some(Value::String(text)) if text == "inline" || text == "interceptor" => Ok(text.clone()),
        _ => Err(RunnerError::value("hooking is inline (plain call sites patched directly, the default) or interceptor")),
    }
}

/// `normalize_sampling`: the declared sampling policy. `None` is the default: adaptive, exact below the rate budget.
pub fn normalize_sampling(value: Option<&Value>) -> Result<Value> {
    const SHAPE: &str = "sampling is {mode: adaptive|exact|fixed, rate_budget, stride, exact: [probe names]}";
    let holder;
    let table = match value {
        None | Some(Value::Null) => {
            holder = Map::new();
            &holder
        }
        Some(Value::String(mode)) => {
            let mut one = Map::new();
            one.insert("mode".into(), json!(mode));
            holder = one;
            &holder
        }
        Some(Value::Object(table)) => table,
        Some(_) => return Err(RunnerError::value(SHAPE)),
    };
    if table.keys().any(|k| !["mode", "rate_budget", "stride", "exact", "interval_ms"].contains(&k.as_str())) {
        return Err(RunnerError::value(SHAPE));
    }
    let mode = table.get("mode").map_or_else(|| "adaptive".to_owned(), py_str);
    if !SAMPLING_MODES.contains(&mode.as_str()) {
        return Err(RunnerError::value(format!("sampling mode is one of {}", SAMPLING_MODES.join(", "))));
    }
    let mut numbers = [DEFAULT_RATE_BUDGET, 1, 25];
    let limits = [("rate_budget", 1000.0, 50_000_000.0), ("stride", 1.0, 65536.0), ("interval_ms", 5.0, 5000.0)];
    for (slot, (name, low, high)) in numbers.iter_mut().zip(limits) {
        if let Some(item) = table.get(name) {
            let number = item.as_f64().filter(|n| !item.is_boolean() && (low..=high).contains(n));
            let Some(number) = number else {
                return Err(RunnerError::value(format!("sampling {name} is {}..{}", low as i64, high as i64)));
            };
            *slot = number.trunc() as i64;
        }
    }
    let exact = match table.get("exact") {
        Some(item) if hy_store::config::py_truthy(item) => item,
        _ => &json!([]),
    };
    if !exact.as_array().is_some_and(|rows| rows.iter().all(Value::is_string)) {
        return Err(RunnerError::value("sampling exact is a list of probe names"));
    }
    Ok(json!({"mode": mode, "rate_budget": numbers[0], "stride": numbers[1], "exact": exact, "interval_ms": numbers[2]}))
}

/// `_shared_scope`: an explicitly shared correlation scope: `(key, scope)`, or None. Without it every session has its own key
/// and its ids cannot be linked to any other session's.
pub fn shared_scope(args: &Map<String, Value>) -> Result<Option<(Vec<u8>, String)>> {
    if py::none_or_empty(args.get("scope_key")) {
        return Ok(None);
    }
    let key = args.get("scope_key").map(py_str).and_then(|text| hy_runtime::decode::from_hex(&text)).unwrap_or_default();
    let scope = py::text(args, "scope");
    if key.len() != 32 || scope.is_empty() {
        return Err(RunnerError::value("a shared scope is scope (a name) with scope_key (64 hex digits)"));
    }
    Ok(Some((key, scope)))
}

/// The recorder's settings of a start request, validated before any probe is planned.
pub struct RecorderDefaults {
    pub rings: i64,
    pub ring_bytes: i64,
    pub batch_ms: i64,
    pub counter_ms: i64,
    pub batch_bytes: i64,
    pub bp_us: i64,
    pub window: i64,
    pub sampling: Value,
}

impl RecorderDefaults {
    /// The ring checks at the head of `trace_start` and the rest of its `parameters`. Python checks the latter after the plan; a
    /// request wrong in both says a different thing first here (`PORTING.md`).
    pub fn read(args: &Map<String, Value>) -> Result<Self> {
        let ring_bytes = py::int_or(args, "ring_bytes", DEFAULT_RING_BYTES)?;
        if !(RING_BYTES.0..=RING_BYTES.1).contains(&ring_bytes) || ring_bytes & (ring_bytes - 1) != 0 {
            return Err(RunnerError::value("ring_bytes is a power of two between 64 KiB and 16 MiB"));
        }
        let rings = py::int_or(args, "rings", DEFAULT_RINGS)?;
        if !(1..=128).contains(&rings) {
            return Err(RunnerError::value("rings is 1..128 (one per thread that hits a probe)"));
        }
        check_hooking(args.get("hooking"))?;
        Ok(Self {
            rings,
            ring_bytes,
            batch_ms: py::int_or(args, "batch_ms", BATCH_MS)?,
            counter_ms: py::int_or(args, "counter_ms", 250)?,
            batch_bytes: py::int_or(args, "batch_bytes", 1 << 20)?,
            bp_us: (py::float_or(args, "bp_ms", BACKPRESSURE_MS)? * 1000.0) as i64,
            window: py::int_or(args, "window", ACK_WINDOW)?,
            sampling: normalize_sampling(args.get("sampling"))?,
        })
    }
}

/// What `trace_plan` returns.
#[derive(Debug)]
pub struct Plan {
    pub probes: Vec<Probe>,
    pub refusals: Vec<Value>,
    pub policy: String,
    pub max_payload: i64,
    pub authorized: bool,
}

/// `(probes, refusals)` for a start request. A refused required probe fails the start; an optional one is a coverage
/// limitation. `resolve` verifies one probe spec under the policy, with its 1-based id.
pub fn trace_plan(args: &Map<String, Value>, mut resolve: impl FnMut(&Map<String, Value>, &str, u32) -> Result<Probe>) -> Result<Plan> {
    let policy = {
        let text = py::text(args, "fault_policy");
        if text.is_empty() { "fatal".to_owned() } else { text }
    };
    if !FAULT_POLICIES.contains(&policy.as_str()) {
        return Err(RunnerError::value(format!("fault_policy is one of {}", FAULT_POLICIES.join(", "))));
    }
    let mut specs: Vec<Map<String, Value>> = Vec::new();
    if let Some(rows) = args.get("probes").filter(|v| hy_store::config::py_truthy(v)) {
        for row in rows.as_array().ok_or_else(|| RunnerError::new("TypeError", "probes must be a list"))? {
            specs.push(row.as_object().cloned().ok_or_else(|| RunnerError::new("TypeError", "a probe is an object"))?);
        }
    }
    for extra in args.get("builtin").filter(|v| hy_store::config::py_truthy(v)).and_then(Value::as_array).into_iter().flatten() {
        let set = match extra.as_str() {
            Some("driver-boundary") => driver_boundary(),
            Some("handle-lifetime") => handle_lifetime(),
            _ => return Err(RunnerError::value("builtin probe set must be one of driver-boundary, handle-lifetime")),
        };
        for item in set.as_array().into_iter().flatten().filter_map(Value::as_object) {
            if specs.iter().all(|have| have.get("name") != item.get("name")) {
                specs.push(item.clone());
            }
        }
    }
    if !(1..=MAX_PROBES).contains(&specs.len()) {
        return Err(RunnerError::value(format!("trace_start needs 1..{MAX_PROBES} probes (probes=[...] or builtin=['driver-boundary'])")));
    }
    let preview = args.get("authorize_preview").filter(|v| !v.is_null());
    let mut preview_sites = BTreeSet::new();
    let mut preview_bytes = 128;
    if let Some(preview) = preview {
        let table = preview.as_object();
        let bytes = table.and_then(|t| t.get("max_bytes"));
        let bytes_ok = bytes.is_none_or(|b| !b.is_boolean() && b.as_i64().is_some_and(|n| (1..=256).contains(&n)));
        let sites = table.and_then(|t| t.get("sites")).and_then(Value::as_array);
        let (Some(table), Some(sites), true) = (table, sites, bytes_ok) else {
            return Err(RunnerError::value("authorize_preview is {scope, sites: [probe names], max_bytes: 1..256}"));
        };
        if py::text(table, "scope").is_empty() {
            return Err(RunnerError::value("authorize_preview is {scope, sites: [probe names], max_bytes: 1..256}"));
        }
        preview_sites = sites.iter().map(py_str).collect();
        preview_bytes = bytes.and_then(Value::as_i64).unwrap_or(128);
    }
    let auth = args.get("authorize_payload").filter(|v| !v.is_null());
    let mut payload_sites = BTreeSet::new();
    let mut max_payload = 0;
    if let Some(auth) = auth {
        let table = auth.as_object();
        let sites = table.and_then(|t| t.get("sites")).and_then(Value::as_array);
        let (Some(table), Some(sites)) = (table, sites) else {
            return Err(RunnerError::value("authorize_payload is {scope, sites: [probe names], max_bytes}"));
        };
        if py::text(table, "scope").is_empty() {
            return Err(RunnerError::value("authorize_payload is {scope, sites: [probe names], max_bytes}"));
        }
        payload_sites = sites.iter().map(py_str).collect();
        max_payload = py::int_or(table, "max_bytes", 256)?;
    }
    let mut probes: Vec<Probe> = Vec::new();
    let mut refusals = Vec::new();
    for mut spec in specs {
        let name_value = spec.get("name").cloned().unwrap_or(Value::Null);
        let named = spec.get("name").map(py_str).is_some_and(|n| payload_sites.contains(&n));
        if spec.get("payload_buf").is_some_and(hy_store::config::py_truthy) && named {
            let buf = spec.get("payload_buf").cloned().unwrap_or(Value::Null);
            spec.insert("buf".into(), buf);
            spec.insert("payload".into(), json!(true));
        } else if py::truthy(&spec, "payload") && !named {
            refusals.push(json!({"probe": name_value, "reason": "payload mode needs a separate authorization naming this probe",
                "limitation": "payload-not-authorized", "required": false}));
            spec.insert("payload".into(), json!(false));
            spec.insert("buf".into(), Value::Null);
        }
        match resolve(&spec, &policy, probes.len() as u32 + 1) {
            Ok(probe) => probes.push(probe),
            Err(error) => {
                if py::truthy(&spec, "required") {
                    return Err(refused(format!("required probe refused: {}", error.message)));
                }
                let reason: String = error.message.chars().take(300).collect();
                refusals
                    .push(json!({"probe": spec.get("name"), "reason": reason, "limitation": "optional-hook-refused", "required": false}));
            }
        }
    }
    if probes.is_empty() {
        let reasons: Vec<&str> = refusals.iter().filter_map(|r| r.get("reason").and_then(Value::as_str)).collect();
        return Err(refused(format!("every probe was refused: {}", reasons.join("; "))));
    }
    for probe in &mut probes {
        probe.preview = if preview_sites.contains(&probe.name) && probe.buf.is_some() { preview_bytes as usize } else { 0 };
    }
    for name in &preview_sites {
        if !probes.iter().any(|p| p.buf.is_some() && &p.name == name) {
            refusals.push(json!({"probe": name, "reason": "a preview needs a probe that records a buffer", "limitation": "preview-not-possible", "required": false}));
        }
    }
    Ok(Plan { probes, refusals, policy, max_payload, authorized: auth.is_some() })
}

/// The buffer, argument counts and fields of `_trace_probe`: the part that reads only the spec. The name is for the refusals.
pub fn probe_shape(spec: &Map<String, Value>, name: &str) -> Result<ProbeShape> {
    let buf = match spec.get("buf").filter(|b| !b.is_null()) {
        None => None,
        Some(buf) => {
            let table = buf.as_object().ok_or_else(|| RunnerError::new("TypeError", "buf must be an object"))?;
            let ptr_arg = py::int(table.get("ptr_arg").ok_or_else(|| RunnerError::new("KeyError", "'ptr_arg'"))?)?;
            let len_arg = table.get("len_arg").filter(|v| !v.is_null()).map(py::int).transpose()?;
            if !(0..8).contains(&ptr_arg) || len_arg.is_some_and(|l| !(0..8).contains(&l)) {
                return Err(refused(format!("{name}: buffer argument index must be 0..7")));
            }
            Some(BufSpec {
                ptr_arg: ptr_arg as i32,
                len_arg: len_arg.map(|l| l as i32),
                fixed: py::int_or(table, "fixed", 0)? as u32,
                max: py::int_or(table, "max", 64)?.min(256) as u32,
                wide: py::truthy(table, "wide"),
                cstr: py::truthy(table, "cstr"),
            })
        }
    };
    let nargs = py::int_or(spec, "nargs", 0)?;
    if !(0..=8).contains(&nargs) {
        return Err(refused(format!("{name}: nargs must be 0..8")));
    }
    let stack = py::int_or(spec, "stack", 1)?;
    if !(1..=MAX_STACK).contains(&stack) {
        return Err(refused(format!("{name}: stack depth is 1..{MAX_STACK}")));
    }
    let mut fields = Vec::new();
    for field in spec.get("fields").and_then(Value::as_array).into_iter().flatten() {
        let part = |key: &str| field.get(key).map(py_str).ok_or_else(|| RunnerError::new("KeyError", format!("'{key}'")));
        fields.push((part("name")?, part("type")?, part("source")?));
    }
    let mut kind = {
        let text = py::text(spec, "kind");
        if text.is_empty() { "call".to_owned() } else { text }
    };
    if py::truthy(spec, "event") && !["open", "ioctl", "devquery", "close"].contains(&kind.as_str()) {
        kind = "event".to_owned();
    }
    let mut consts: Vec<(String, Value)> =
        spec.get("const").and_then(Value::as_object).map(|t| t.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
    consts.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(ProbeShape {
        buf,
        nargs: nargs as u32,
        stack: stack as u32,
        with_leave: py::truthy(spec, "with_leave") || fields.iter().any(|f| f.2 == "ret"),
        fields,
        kind,
        consts,
        payload: py::truthy(spec, "payload"),
        event: spec.get("event").filter(|v| hy_store::config::py_truthy(v)).map(py_str),
        hook: spec.get("hook").filter(|v| hy_store::config::py_truthy(v)).map(py_str),
    })
}

/// See [`probe_shape`].
pub struct ProbeShape {
    pub buf: Option<BufSpec>,
    pub nargs: u32,
    pub stack: u32,
    pub with_leave: bool,
    pub fields: Vec<(String, String, String)>,
    pub kind: String,
    pub consts: Vec<(String, Value)>,
    pub payload: bool,
    pub event: Option<String>,
    pub hook: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    fn probe(name: &str, id: u32, buf: bool) -> Probe {
        Probe {
            id,
            name: name.into(),
            kind: "call".into(),
            module: "C:\\m.dll".into(),
            module_name: "m.dll".into(),
            base: 0x1000,
            rva: 0x10,
            expect: vec![0; 8],
            nargs: 0,
            with_leave: false,
            buf: buf.then_some(BufSpec { ptr_arg: 0, len_arg: None, fixed: 0, max: 64, wide: false, cstr: false }),
            va: 0x1010,
            module_sha256: "ab".into(),
            payload: false,
            stack: 1,
            event: None,
            hook: None,
            fields: Vec::new(),
            consts: Vec::new(),
            preview: 0,
        }
    }

    fn accept(spec: &Map<String, Value>, _: &str, id: u32) -> Result<Probe> {
        let shape = probe_shape(spec, "x")?;
        Ok(probe(&py::text(spec, "name"), id, shape.buf.is_some()))
    }

    // TracePlanTests of tests/test_trace_capture.py

    #[test]
    fn the_probe_count_is_bounded() {
        let none = trace_plan(&Map::new(), accept).unwrap_err();
        assert_eq!(none.message, "trace_start needs 1..48 probes (probes=[...] or builtin=['driver-boundary'])");
        let many: Vec<Value> = (0..49).map(|i| json!({"name": format!("p{i}")})).collect();
        assert_eq!(trace_plan(&map(json!({"probes": many})), accept).unwrap_err().kind, "ValueError");
    }

    #[test]
    fn an_unknown_policy_or_set_is_refused() {
        assert_eq!(
            trace_plan(&map(json!({"fault_policy": "x", "probes": [{"name": "a"}]})), accept).unwrap_err().message,
            "fault_policy is one of tolerant, fatal, freezes"
        );
        assert_eq!(
            trace_plan(&map(json!({"builtin": ["nope"]})), accept).unwrap_err().message,
            "builtin probe set must be one of driver-boundary, handle-lifetime"
        );
    }

    #[test]
    fn a_builtin_set_is_added_and_does_not_repeat_a_named_probe() {
        let plan = trace_plan(&map(json!({"probes": [{"name": "CreateFileW"}], "builtin": ["handle-lifetime"]})), accept).unwrap();
        let names: Vec<&str> = plan.probes.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["CreateFileW", "CloseHandle"]);
        assert_eq!(plan.probes[1].id, 2);
        assert_eq!(plan.policy, "fatal");
        let plan = trace_plan(&map(json!({"builtin": ["driver-boundary"]})), accept).unwrap();
        assert_eq!(plan.probes.len(), 6);
    }

    #[test]
    fn a_refused_required_probe_fails_and_an_optional_one_is_a_limitation() {
        let fail = |spec: &Map<String, Value>, _: &str, id: u32| {
            if py::text(spec, "name") == "bad" { Err(RunnerError::value("no export")) } else { accept(spec, "", id) }
        };
        let required = trace_plan(&map(json!({"probes": [{"name": "bad", "required": true}, {"name": "ok"}]})), fail).unwrap_err();
        assert_eq!(required.kind, "TraceRefused");
        assert_eq!(required.message, "required probe refused: no export");
        let plan = trace_plan(&map(json!({"probes": [{"name": "bad"}, {"name": "ok"}]})), fail).unwrap();
        assert_eq!(plan.probes[0].id, 1);
        assert_eq!(plan.refusals[0]["limitation"], "optional-hook-refused");
        assert_eq!(plan.refusals[0]["reason"], "no export");
        let all = trace_plan(&map(json!({"probes": [{"name": "bad"}]})), fail).unwrap_err();
        assert_eq!(all.message, "every probe was refused: no export");
    }

    #[test]
    fn payload_needs_its_own_authorization() {
        let plan = trace_plan(&map(json!({"probes": [{"name": "a", "payload": true, "buf": {"ptr_arg": 0}}]})), accept).unwrap();
        assert_eq!(plan.refusals[0]["limitation"], "payload-not-authorized");
        assert!(plan.probes[0].buf.is_none());
        assert!(!plan.authorized);
        let plan = trace_plan(
            &map(json!({"authorize_payload": {"scope": "s", "sites": ["a"], "max_bytes": 64},
                "probes": [{"name": "a", "payload_buf": {"ptr_arg": 2, "len_arg": 3}}]})),
            accept,
        )
        .unwrap();
        assert!(plan.refusals.is_empty());
        assert!(plan.probes[0].buf.is_some());
        assert!(plan.authorized);
        assert_eq!(plan.max_payload, 64);
        let bad = trace_plan(&map(json!({"authorize_payload": {"sites": ["a"]}, "probes": [{"name": "a"}]})), accept).unwrap_err();
        assert_eq!(bad.message, "authorize_payload is {scope, sites: [probe names], max_bytes}");
    }

    #[test]
    fn a_preview_needs_a_probe_with_a_buffer() {
        let args = map(json!({"authorize_preview": {"scope": "s", "sites": ["a", "b"], "max_bytes": 32},
            "probes": [{"name": "a", "buf": {"ptr_arg": 0}}, {"name": "b"}]}));
        let plan = trace_plan(&args, accept).unwrap();
        assert_eq!(plan.probes[0].preview, 32);
        assert_eq!(plan.probes[1].preview, 0);
        assert_eq!(plan.refusals[0]["probe"], "b");
        assert_eq!(plan.refusals[0]["limitation"], "preview-not-possible");
        let bad = map(json!({"authorize_preview": {"scope": "s", "sites": [], "max_bytes": 999}, "probes": [{"name": "a"}]}));
        assert_eq!(trace_plan(&bad, accept).unwrap_err().message, "authorize_preview is {scope, sites: [probe names], max_bytes: 1..256}");
    }

    #[test]
    fn names_and_policy_are_checked_before_the_process_is_touched() {
        assert_eq!(Probe::name_of(&map(json!({"name": "9x"})), "fatal").unwrap_err().message, "a probe needs a name (1..96 characters)");
        assert_eq!(Probe::name_of(&map(json!({"export": "Sleep"})), "fatal").unwrap(), "Sleep");
        let error = Probe::name_of(&map(json!({"name": "a", "pause": true})), "fatal").unwrap_err();
        assert_eq!(error.kind, "TraceRefused");
        assert_eq!(error.message, "a: a pausing probe stops the thread inside the host's fault machinery; refused under fatal");
        assert!(Probe::name_of(&map(json!({"name": "a", "pause": true})), "tolerant").is_ok());
    }

    #[test]
    fn the_shape_refuses_what_the_recorder_cannot_hold() {
        let refuse = |spec: Value| probe_shape(&map(spec), "p").err().unwrap().message;
        assert_eq!(refuse(json!({"buf": {"ptr_arg": 8}})), "p: buffer argument index must be 0..7");
        assert_eq!(refuse(json!({"buf": {"ptr_arg": 0, "len_arg": 9}})), "p: buffer argument index must be 0..7");
        assert_eq!(refuse(json!({"nargs": 9})), "p: nargs must be 0..8");
        assert_eq!(refuse(json!({"stack": 16})), "p: stack depth is 1..15");
        let shape = probe_shape(
            &map(json!({"buf": {"ptr_arg": 1, "max": 999}, "fields": [{"name": "n", "type": "u64", "source": "ret"}], "event": "e"})),
            "p",
        )
        .unwrap();
        assert_eq!(shape.buf.unwrap().max, 256);
        assert!(shape.with_leave);
        assert_eq!(shape.kind, "event");
        let open = probe_shape(&map(json!({"kind": "open", "event": "e"})), "p").unwrap();
        assert_eq!(open.kind, "open");
    }

    #[test]
    fn expected_bytes_are_exact() {
        assert_eq!(expected_bytes("48 89 5C 24 08").unwrap(), [0x48, 0x89, 0x5C, 0x24, 0x08]);
        assert!(expected_bytes("48 89").is_err());
        assert!(expected_bytes("48 ?? 5C 24 08").is_err());
    }

    #[test]
    fn sampling_normalizes_as_the_python() {
        let default = normalize_sampling(None).unwrap();
        assert_eq!(default, json!({"mode": "adaptive", "rate_budget": 120000, "stride": 1, "exact": [], "interval_ms": 25}));
        assert_eq!(normalize_sampling(Some(&json!("exact"))).unwrap()["mode"], "exact");
        assert_eq!(normalize_sampling(Some(&json!({"mode": "x"}))).unwrap_err().message, "sampling mode is one of adaptive, exact, fixed");
        assert_eq!(normalize_sampling(Some(&json!({"rate_budget": 1}))).unwrap_err().message, "sampling rate_budget is 1000..50000000");
        assert_eq!(normalize_sampling(Some(&json!({"stride": true}))).unwrap_err().message, "sampling stride is 1..65536");
        assert_eq!(normalize_sampling(Some(&json!({"exact": "a"}))).unwrap_err().message, "sampling exact is a list of probe names");
        assert!(normalize_sampling(Some(&json!({"other": 1}))).unwrap_err().message.starts_with("sampling is {mode"));
    }

    #[test]
    fn a_shared_scope_needs_both_parts() {
        assert_eq!(shared_scope(&Map::new()).unwrap(), None);
        let key = "ab".repeat(32);
        let (raw, name) = shared_scope(&map(json!({"scope_key": key, "scope": "run"}))).unwrap().unwrap();
        assert_eq!((raw.len(), name.as_str()), (32, "run"));
        let bad = "a shared scope is scope (a name) with scope_key (64 hex digits)";
        assert_eq!(shared_scope(&map(json!({"scope_key": "ab", "scope": "run"}))).unwrap_err().message, bad);
        assert_eq!(shared_scope(&map(json!({"scope_key": "ab".repeat(32)}))).unwrap_err().message, bad);
    }

    #[test]
    fn hooking_is_inline_or_interceptor() {
        assert_eq!(check_hooking(None).unwrap(), "inline");
        assert_eq!(check_hooking(Some(&json!("interceptor"))).unwrap(), "interceptor");
        assert!(check_hooking(Some(&json!("x"))).is_err());
    }

    #[test]
    fn the_site_row_carries_event_fields_only_for_an_event_probe() {
        let mut p = probe("a", 1, false);
        assert_eq!(p.site().hook, None);
        p.kind = "event".into();
        p.event = Some("my.event".into());
        assert_eq!(p.site().hook.as_deref(), Some("a"));
        assert_eq!(p.site().event.as_deref(), Some("my.event"));
    }
}
