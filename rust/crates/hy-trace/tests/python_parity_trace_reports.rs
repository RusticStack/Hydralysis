//! The report builders of `hy_trace::reports` against the Python implementation's recorded answers
//! (`rust/tests-data/python-parity/trace_reports.json`, recorded by `tools/record_python_parity.py` from
//! `hydralysis.trace_reports`; replaces `tests/test_trace_reports_native.py`).
//!
//! Each case's inputs are read the way the pyo3 binding read the Python objects (`native/src/trace/reports.rs`): only the
//! fields and payload keys a report needs, and only from the rows it can use; a shape the binding did not model is a
//! fallback (the Python then answered), which is allowed. An answer must equal Python's `json.dumps(..., default=repr)` text
//! byte for byte (key order, int versus float, escapes). Inputs are `_tagged` JSON: `{"$tuple": [...]}` is a tuple,
//! `{"$bigint": ...}` an integer beyond 64 bits; a dict with non-text keys is a list of `[key, value]` pairs.

use hy_core::json::{self, Layout, Options};
use hy_trace::pyfmt::{IntParse, parse_int_radix};
use hy_trace::reports::{self, DispatchSite, Event, FieldSpan, Gap, Key, Payload, StaticSite, WriterOptions};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// `json.dumps(value)` with Python's defaults.
const DUMPS: Options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true };

fn fixture() -> &'static Value {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_reports.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
        assert_eq!(document["fixture"], "trace_reports");
        document["value"].take()
    })
}

fn dumps(value: &Value) -> String {
    String::from_utf8(json::dumps(value, DUMPS)).expect("ASCII")
}

// ---- the Python objects the binding saw, from the tagged fixture ------------------------------------------------------

/// The binding declined the input (`TraceFallback`); the Python answers instead.
#[derive(Debug)]
struct Fallback;

type Read<T> = Result<T, Fallback>;

fn special<'a>(value: &'a Value, tag: &str) -> Option<&'a Value> {
    value.as_object().filter(|map| map.len() == 1).and_then(|map| map.get(tag))
}

fn tuple(value: &Value) -> Option<&Vec<Value>> {
    special(value, "$tuple").and_then(Value::as_array)
}

fn is_tagged(value: &Value) -> bool {
    ["$tuple", "$bigint", "$float", "$hex"].iter().any(|tag| special(value, tag).is_some())
}

/// A Python dict (a plain object, not a tagged tuple, integer, float or bytes).
fn dict(value: &Value) -> Option<&Map<String, Value>> {
    if is_tagged(value) { None } else { value.as_object() }
}

fn as_dict(value: &Value) -> Read<&Map<String, Value>> {
    dict(value).ok_or(Fallback)
}

/// `isinstance(value, int)`: bool included, as `is_instance_of::<PyInt>` includes it.
fn is_py_int(value: &Value) -> bool {
    value.is_boolean() || value.is_i64() || value.is_u64() || special(value, "$bigint").is_some()
}

/// `bool(value)`.
fn truthy(value: &Value) -> bool {
    if let Some(items) = tuple(value) {
        return !items.is_empty();
    }
    if special(value, "$bigint").is_some() || special(value, "$float").is_some() {
        return true;
    }
    if let Some(hex) = special(value, "$hex") {
        return hex.as_str().is_some_and(|h| !h.is_empty());
    }
    hy_trace::reports::truthy(value)
}

/// `to_value` of the binding: plain JSON, a tuple read as an array; anything else declines.
fn to_value(value: &Value) -> Read<Value> {
    if let Some(items) = tuple(value) {
        return items.iter().map(to_value).collect::<Read<Vec<_>>>().map(Value::Array);
    }
    if is_tagged(value) {
        return Err(Fallback);
    }
    Ok(match value {
        Value::Array(items) => Value::Array(items.iter().map(to_value).collect::<Read<_>>()?),
        Value::Object(map) => Value::Object(map.iter().map(|(k, v)| Ok((k.clone(), to_value(v)?))).collect::<Read<_>>()?),
        other => other.clone(),
    })
}

fn key_of(value: &Value) -> Read<Key> {
    if let Some(items) = tuple(value) {
        return items.iter().map(key_of).collect::<Read<Vec<_>>>().map(Key::Tuple);
    }
    match value {
        Value::Null => Ok(Key::Null),
        Value::String(text) => Ok(Key::Str(text.clone())),
        Value::Number(n) if value.is_i64() || value.is_u64() => n.as_i64().map(Key::Int).ok_or(Fallback),
        _ => Err(Fallback),
    }
}

fn opt_text(value: &Value) -> Read<Option<String>> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text.clone())),
        _ => Err(Fallback),
    }
}

fn text_list(value: &Value) -> Read<Vec<String>> {
    let items = match tuple(value) {
        Some(items) => items,
        None if !is_tagged(value) => value.as_array().ok_or(Fallback)?,
        None => return Err(Fallback),
    };
    items.iter().map(|item| opt_text(item)?.ok_or(Fallback)).collect()
}

/// A list or a tuple (`isinstance(stack, (list, tuple))`).
fn is_sequence(value: &Value) -> bool {
    tuple(value).is_some() || (value.is_array())
}

fn nonneg(value: &Value) -> Read<usize> {
    value.as_i64().and_then(|n| usize::try_from(n).ok()).ok_or(Fallback)
}

fn json_object(value: &Value) -> Read<Option<Map<String, Value>>> {
    match value {
        Value::Null => Ok(None),
        other => match to_value(other)? {
            Value::Object(map) => Ok(Some(map)),
            _ => Err(Fallback),
        },
    }
}

/// `_entry(value)`: an int is itself, anything else `int(str(value), 16)` or None.
fn entry_of(value: &Value) -> Read<Option<i128>> {
    if value.is_null() || value.is_f64() || special(value, "$float").is_some() {
        return Ok(None);
    }
    if value.is_boolean() || special(value, "$bigint").is_some() {
        return Err(Fallback);
    }
    if value.is_i64() || value.is_u64() {
        return value.as_i64().map(|n| Some(i128::from(n))).ok_or(Fallback);
    }
    if let Value::String(text) = value {
        return match parse_int_radix(text, 16) {
            IntParse::Value(v) => Ok(Some(v)),
            IntParse::Invalid => Ok(None),
            IntParse::NotAscii => Err(Fallback),
        };
    }
    Err(Fallback)
}

// ---- the binding's reading of event rows ------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct Fields {
    kind: bool,
    seq: bool,
    phase: bool,
    role: bool,
    thread_gen: bool,
    function: bool,
    stack: bool,
    va: bool,
    ours: bool,
}

enum Rows<'a> {
    All,
    StateOf(&'a str),
    WritesOf(&'a str),
    Edges,
    Objects,
}

fn static_dict(row: &Map<String, Value>) -> Read<Option<&Map<String, Value>>> {
    match row.get("static") {
        Some(s) if truthy(s) => as_dict(s).map(Some),
        _ => Ok(None),
    }
}

fn stack_of<'a>(row: &'a Map<String, Value>, static_row: Option<&'a Map<String, Value>>) -> Option<&'a Value> {
    match row.get("stack") {
        Some(stack) if !stack.is_null() => Some(stack),
        _ => static_row.and_then(|s| s.get("stack")).filter(|v| truthy(v)),
    }
}

/// What `normalize_event` raises on, for any row: returns the payload.
fn checked_row(row: &Map<String, Value>) -> Read<Option<&Map<String, Value>>> {
    let static_row = static_dict(row)?;
    if stack_of(row, static_row).is_some_and(|s| !is_sequence(s)) {
        return Err(Fallback);
    }
    match row.get("payload") {
        Some(p) if truthy(p) => as_dict(p).map(Some),
        _ => Ok(None),
    }
}

fn key_is(payload: Option<&Map<String, Value>>, field: &str) -> bool {
    let Some(payload) = payload else { return false };
    let key = payload.get("state_key").or_else(|| payload.get("key"));
    matches!(key, Some(Value::String(text)) if text == field)
}

fn kind_is(row: &Map<String, Value>, wanted: &[&str]) -> bool {
    matches!(row.get("kind"), Some(Value::String(text)) if wanted.contains(&text.as_str()))
}

fn usable(row: &Map<String, Value>, payload: Option<&Map<String, Value>>, rows: &Rows<'_>) -> bool {
    match rows {
        Rows::All => true,
        Rows::StateOf(field) => {
            key_is(payload, field)
                && kind_is(row, &["core.state.write", "core.state.read"])
                && row.get("frame").is_some_and(|frame| !frame.is_null())
        }
        Rows::WritesOf(field) => kind_is(row, &["core.state.write"]) && key_is(payload, field),
        Rows::Edges => payload.is_some_and(|p| p.contains_key("site") && p.contains_key("target")),
        Rows::Objects => payload.and_then(|p| p.get("object")).is_some_and(is_py_int),
    }
}

fn text_of(value: &Value) -> Read<Option<Arc<str>>> {
    Ok(opt_text(value)?.map(Arc::from))
}

fn int_field(row: &Map<String, Value>, key: &str, unsigned: bool) -> Read<Option<i128>> {
    match row.get(key).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) if v.is_i64() || v.is_u64() => {
            let n = if unsigned { v.as_u64().map(i128::from) } else { v.as_i64().map(i128::from) };
            n.map(Some).ok_or(Fallback)
        }
        Some(_) => Err(Fallback),
    }
}

/// `normalize_event(row)`, reading only FIELDS of the row and the WANTED keys of the payload.
fn extract_event(
    row: &Map<String, Value>,
    payload: Option<&Map<String, Value>>,
    wanted: &[&'static str],
    fields: Fields,
    of_field: bool,
) -> Read<Event> {
    let mut copied = Payload::with_capacity(wanted.len());
    if of_field {
        copied.set_of_field();
    }
    if let Some(payload) = payload {
        for name in wanted {
            if let Some(value) = payload.get(*name) {
                copied.insert(name, to_value(value)?);
            }
        }
    }
    let static_row = if fields.stack || fields.function { static_dict(row)? } else { None };
    let stack = match stack_of(row, static_row) {
        Some(s) if fields.stack => text_list(s)?,
        _ => Vec::new(),
    };
    let function = if fields.function {
        match row.get("function") {
            Some(f) if truthy(f) => text_of(f)?,
            _ => match static_row.and_then(|s| s.get("function")) {
                Some(f) => text_of(f)?,
                None => None,
            },
        }
    } else {
        None
    };
    let role = if fields.role {
        match row.get("role") {
            Some(r) if truthy(r) => to_value(r)?,
            _ => match row.get("thread_role") {
                Some(r) => to_value(r)?,
                None => Value::Null,
            },
        }
    } else {
        Value::Null
    };
    let seq = if fields.seq { int_field(row, "seq", false)?.map(|n| n as i64) } else { None };
    let va = if fields.va { int_field(row, "va", true)?.map(|n| n as u64) } else { None };
    let ours = if fields.ours {
        match row.get("ours") {
            Some(o) => truthy(o),
            None => payload.and_then(|p| p.get("ours")).is_some_and(truthy),
        }
    } else {
        false
    };
    let key_field = |name: &str| row.get(name).map_or(Ok(Key::Null), key_of);
    let frame = key_field("frame")?;
    if matches!(frame, Key::Tuple(_)) {
        return Err(Fallback);
    }
    let text_field = |name: &str| row.get(name).map_or(Ok(None), text_of);
    Ok(Event {
        event_id: row.get("event_id").map_or(Ok(Value::Null), to_value)?,
        kind: if fields.kind { text_field("kind")? } else { None },
        seq,
        frame,
        phase: if fields.phase { text_field("phase")? } else { None },
        role: Arc::new(role),
        thread_gen: Arc::new(if fields.thread_gen { key_field("thread_gen")? } else { Key::Null }),
        function,
        stack,
        va,
        ours,
        payload: copied,
    })
}

fn extract_events(events: &Value, wanted: &[&'static str], rows: &Rows<'_>, fields: Fields) -> Read<Vec<Event>> {
    let of_field = matches!(rows, Rows::StateOf(_) | Rows::WritesOf(_));
    let mut out = Vec::new();
    for row in events.as_array().ok_or(Fallback)? {
        let row = as_dict(row)?;
        let payload = checked_row(row)?;
        if usable(row, payload, rows) {
            out.push(extract_event(row, payload, wanted, fields, of_field)?);
        }
    }
    Ok(out)
}

/// A builder's error: `Unsupported` is the binding's `TraceFallback`; any other would have been raised to the caller.
fn built(result: hy_trace::Result<Value>) -> Read<Result<Value, String>> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(hy_trace::Error::Unsupported(_)) => Err(Fallback),
        Err(hy_trace::Error::Hash { .. }) => Ok(Err("TraceHashError".into())),
        Err(hy_trace::Error::Encode { .. }) => Ok(Err("UnicodeEncodeError".into())),
    }
}

type Answer = Read<Result<Value, String>>;

// ---- the five builders, as the binding called them ----------------------------------------------------------------------

fn events_of(case: &Value) -> &'static Value {
    static EMPTY: Value = Value::Array(Vec::new());
    match &case["events"] {
        Value::String(name) => &fixture()["events"][name.as_str()],
        Value::Null => &EMPTY,
        other => panic!("events: {other}"),
    }
}

fn write_survival(case: &Value) -> Answer {
    let field = case["field"].as_str().unwrap();
    let phases = if case["phases"].is_null() { Vec::new() } else { text_list(&case["phases"])? };
    let mut gaps = Vec::new();
    if !case["gaps"].is_null() {
        let list = if is_tagged(&case["gaps"]) { None } else { case["gaps"].as_array() };
        for gap in list.ok_or(Fallback)? {
            let gap = as_dict(gap)?;
            if let Some(frame) = gap.get("frame") {
                let key = key_of(frame)?;
                if matches!(key, Key::Tuple(_)) {
                    return Err(Fallback);
                }
                gaps.push(Gap::Frame(key));
            } else if let Some(first) = gap.get("first_frame") {
                let int = |v: &Value| match key_of(v)? {
                    Key::Int(n) => Ok(n),
                    _ => Err(Fallback),
                };
                let last = match gap.get("last_frame") {
                    Some(l) => int(l)?,
                    None => int(first)?,
                };
                gaps.push(Gap::Range(int(first)?, last));
            }
        }
    }
    let fields =
        Fields { kind: true, seq: true, phase: true, role: true, thread_gen: true, function: true, va: true, ours: true, stack: false };
    let events = extract_events(events_of(case), &["value"], &Rows::StateOf(field), fields)?;
    let representatives = nonneg(&case["representatives"])?;
    built(reports::write_survival(&events, field, case["consumer"].as_str().unwrap(), &phases, &gaps, representatives))
}

fn observed_edges(case: &Value) -> Answer {
    let candidates = json_object(&case["static_candidates"])?;
    let frames_per_edge = nonneg(&case["frames_per_edge"])?;
    let events = extract_events(events_of(case), &["site", "target", "receiver_class", "slot"], &Rows::Edges, Fields::default())?;
    built(reports::observed_edges(&events, candidates.as_ref(), frames_per_edge))
}

fn hook_bypass(case: &Value) -> Answer {
    let field = case["field"].as_str().unwrap();
    let siblings = if case["siblings"].is_null() { Vec::new() } else { text_list(&case["siblings"])? };
    let observed = match &case["observed"] {
        Value::Null => Vec::new(),
        other => match to_value(other)? {
            Value::Array(items) if items.iter().all(Value::is_object) => items,
            _ => return Err(Fallback),
        },
    };
    let per_class = nonneg(&case["per_class"])?;
    let fields = Fields { kind: true, function: true, stack: true, va: true, ..Fields::default() };
    let events = extract_events(events_of(case), &[], &Rows::WritesOf(field), fields)?;
    built(reports::hook_bypass(&events, case["hook"].as_str().unwrap(), field, &siblings, &observed, per_class))
}

fn field_writers(case: &Value) -> Answer {
    let mut sites = Vec::new();
    for row in case["static_sites"].as_array().ok_or(Fallback)? {
        let row = as_dict(row)?;
        let get = |key: &str| row.get(key).map_or(Ok(Value::Null), to_value);
        sites.push(StaticSite {
            function: get("function")?,
            function_name: get("function_name")?,
            site: get("site")?,
            instruction: get("instruction")?,
            entry: match row.get("function") {
                Some(f) => entry_of(f)?,
                None => None,
            },
        });
    }
    let mut table: HashMap<Option<i128>, String> = HashMap::new();
    if let Some(pairs) = case["names"].as_array() {
        for pair in pairs {
            table.insert(entry_of(&pair[0])?, opt_text(&pair[1])?.ok_or(Fallback)?);
        }
    }
    let write_kinds = text_list(&case["write_kinds"])?;
    let options = WriterOptions {
        escape_kind: case["escape_kind"].as_str().unwrap(),
        write_kinds: &write_kinds,
        per_site: nonneg(&case["per_site"])?,
    };
    let span = FieldSpan {
        object: case["object_addr"].as_i64().unwrap(),
        offset: case["offset"].as_i64().unwrap(),
        size: case["size"].as_i64().unwrap(),
    };
    let fields = Fields { kind: true, function: true, ..Fields::default() };
    let events = extract_events(events_of(case), &["object", "offset", "size", "site", "callee"], &Rows::Objects, fields)?;
    built(reports::field_writers(&sites, &events, span, &table, &options))
}

fn edges_from_dispatch(case: &Value) -> Answer {
    let mut sites = HashMap::new();
    for (site, info) in as_dict(&case["dispatch_sites"])? {
        let slot = as_dict(info)?.get("slot").map_or(Ok(Value::Null), to_value)?;
        sites.insert(site.clone(), DispatchSite { slot });
    }
    let ignore = text_list(&case["ignore"])?;
    let candidates = json_object(&case["candidates"])?;
    let fields = Fields { seq: true, thread_gen: true, function: true, ..Fields::default() };
    let events = extract_events(events_of(case), &["receiver"], &Rows::All, fields)?;
    // `receiver_class` was `lambda address: receivers.get(address)`: the recorded map; an unhashable key raised.
    let receivers = case["receiver_class"].as_array();
    let mut class = |receiver: &Value| -> hy_trace::Result<Value> {
        let Some(receivers) = receivers else { return Ok(Value::Null) };
        if receiver.is_array() || receiver.is_object() {
            return Err(hy_trace::Error::unsupported("receiver_class: unhashable"));
        }
        let found = receivers.iter().find(|pair| match (pair[0].as_f64(), receiver.as_f64()) {
            (Some(a), Some(b)) => a == b && !receiver.is_boolean(),
            _ => false,
        });
        Ok(found.map_or(Value::Null, |pair| pair[1].clone()))
    };
    built(reports::edges_from_dispatch(&events, &sites, &ignore, candidates.as_ref(), &mut class).map(Value::Array))
}

fn discovery(case: &Value) -> Answer {
    let list = |value: &Value| -> Read<Vec<Value>> {
        match value {
            Value::Array(items) => items.iter().map(to_value).collect(),
            _ => Err(Fallback),
        }
    };
    built(reports::discovery_report(&list(&case["exercised"])?, &list(&case["candidates"])?, &list(&case["observation_gaps"])?))
}

fn run(report: &str, case: &Value) -> Answer {
    match report {
        "write_survival" => write_survival(case),
        "observed_edges" => observed_edges(case),
        "hook_bypass" => hook_bypass(case),
        "field_writers" => field_writers(case),
        "edges_from_dispatch" => edges_from_dispatch(case),
        "discovery_report" => discovery(case),
        other => panic!("unknown report {other}"),
    }
}

/// Every case of SECTION through REPORT (or the case's own `report`): an answer equals Python's text, a raise matches the
/// type Python raised; a fallback is counted. Returns (cases, fallbacks).
fn check(section: &str, report: Option<&str>) -> (usize, usize) {
    let cases = fixture()[section].as_array().unwrap_or_else(|| panic!("no section {section}"));
    let (mut fallbacks, mut mismatches) = (0, Vec::new());
    for (index, case) in cases.iter().enumerate() {
        let name = report.unwrap_or_else(|| case["report"].as_str().unwrap());
        let python = &case["python"];
        match run(name, case) {
            Err(Fallback) => fallbacks += 1,
            Ok(Ok(value)) => {
                let text = dumps(&value);
                if python["ok"].as_str() != Some(text.as_str()) {
                    mismatches.push(format!("{section}[{index}] {name}: python {python}\n  rust {text}"));
                }
            }
            Ok(Err(raised)) => {
                if python["error"][0].as_str() != Some(raised.as_str()) {
                    mismatches.push(format!("{section}[{index}] {name}: python {python}, rust raised {raised}"));
                }
            }
        }
    }
    assert!(mismatches.is_empty(), "{} of {} cases differ from Python:\n{}", mismatches.len(), cases.len(), mismatches.join("\n"));
    eprintln!("{section}: {} cases, {fallbacks} fell back to Python", cases.len());
    (cases.len(), fallbacks)
}

#[test]
fn generated_pages_really_take_the_native_path() {
    let (cases, fallbacks) = check("native_path", None);
    assert_eq!((cases, fallbacks), (5, 0), "every builder must answer a page of the producers' shapes");
}

#[test]
fn write_survival_agrees_on_generated_pages() {
    let (cases, fallbacks) = check("survival", Some("write_survival"));
    assert_eq!(cases, 90);
    assert_eq!(fallbacks, 0, "generated pages are modelled");
}

#[test]
fn the_engine_rows_to_survival_chain_agrees() {
    let (cases, fallbacks) = check("chain", None);
    assert_eq!((cases, fallbacks), (2, 0));
}

#[test]
fn edges_and_bypass_agree() {
    let (cases, fallbacks) = check("edges", None);
    assert_eq!((cases, fallbacks), (100, 0));
}

#[test]
fn dispatch_edges_agree() {
    let (cases, fallbacks) = check("dispatch", Some("edges_from_dispatch"));
    assert_eq!((cases, fallbacks), (240, 0));
}

#[test]
fn field_writers_agree() {
    let (cases, fallbacks) = check("writers", Some("field_writers"));
    assert_eq!((cases, fallbacks), (61, 0));
}

#[test]
fn the_discovery_report_agrees() {
    let (cases, fallbacks) = check("discovery", Some("discovery_report"));
    assert_eq!((cases, fallbacks), (1, 0));
}

#[test]
fn shapes_the_port_does_not_model_give_the_python_answer() {
    // A fallback is the Python answer; what must never happen is a different answer (checked inside).
    let (cases, fallbacks) = check("weird", None);
    assert_eq!(cases, 6);
    assert!(fallbacks <= 5, "no more fallbacks than the port had when Python was recorded (5 of 6: the observed_edges page answers)");
}
