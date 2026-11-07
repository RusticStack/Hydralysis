//! `hy_trace::pairing::pair_report` against the Python implementation's recorded answers
//! (`rust/tests-data/python-parity/trace_pairing.json`, recorded by `tools/record_python_parity.py` from
//! `hydralysis.trace_pairing._pair_report_py`; replaces `tests/test_rust_parity_pairing.py`).
//!
//! Each case's events are read the way the pyo3 binding `pairing_pair_report` read the Python objects
//! (`native/src/trace/pairing.rs`), with the spec it received (`merged_spec`, the Python `DEFAULT_SPEC` overlaid with the
//! case's spec). `Error::Unsupported` and any shape the binding did not model are a fallback, which is allowed; an answer
//! must equal Python's `json.dumps` text byte for byte (key order, int versus float, float digits).

use hy_core::json::{self, Layout, Options};
use hy_trace::pairing::{EventId, Key, PairEvent, Reading, Time, pair_report};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

/// `json.dumps(value)` with Python's defaults.
const DUMPS: Options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true };
/// Integers beyond this are not exactly representable as `f64` (the binding's `EXACT`).
const EXACT: u64 = 1 << 53;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_pairing.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "trace_pairing");
    document["value"].clone()
}

/// The binding declined the input (`TraceFallback`); the Python answers instead.
#[derive(Debug)]
struct Fallback;

type Read<T> = Result<T, Fallback>;

/// The binding's `to_value_exact`: plain JSON only; the fixture's tags (`{"$tuple"}`, `{"$bigint"}`, ...) are the Python
/// values it declined.
fn exact(value: &Value) -> Read<Value> {
    match value {
        Value::Array(items) => items.iter().map(exact).collect::<Read<Vec<_>>>().map(Value::Array),
        Value::Object(map) if map.len() == 1 && map.keys().all(|k| k.starts_with('$')) => Err(Fallback),
        Value::Object(map) => map.iter().map(|(k, v)| Ok((k.clone(), exact(v)?))).collect::<Read<_>>().map(Value::Object),
        other => Ok(other.clone()),
    }
}

/// A number as the binding read `t_mono_ns` or a payload value: `Some((float, is_int))`, or `None` when not modelled
/// (a bool, an integer beyond 2^53, beyond 64 bits).
fn number(value: &Value) -> Option<Option<(f64, bool)>> {
    match value {
        Value::Bool(_) => Some(None),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.as_i64().filter(|v| v.unsigned_abs() <= EXACT).map(|v| (v as f64, true))),
        Value::Number(n) => Some(n.as_f64().filter(|v| v.is_finite()).map(|v| (v, false))),
        _ => None,
    }
}

fn key_at(payload: Option<&serde_json::Map<String, Value>>, name: &str) -> Read<Key> {
    match payload.and_then(|p| p.get(name)) {
        None => Ok(Key::Null),
        Some(item) => Key::from_value(&exact(item)?).map_err(|_| Fallback),
    }
}

fn truthy(value: &Value) -> bool {
    hy_trace::pyvalue::truthy(value)
}

fn read_event(event: &Value, keys: &[String]) -> Read<PairEvent> {
    let event = event.as_object().ok_or(Fallback)?;
    let payload = match event.get("payload") {
        Some(payload) if truthy(payload) => Some(payload.as_object().ok_or(Fallback)?),
        _ => None,
    };
    let value = match payload.and_then(|p| p.get(&keys[3])) {
        None | Some(Value::Null) => Reading::Skipped,
        Some(item) => match number(item) {
            Some(Some((v, is_int))) => Reading::Number(v, is_int),
            Some(None) => Reading::Unmodelled,
            None => Reading::Skipped,
        },
    };
    let t_mono_ns = match event.get("t_mono_ns") {
        None => Time::Missing,
        Some(t) => match number(t) {
            Some(Some((v, _))) => Time::At(v),
            _ => Time::Unmodelled,
        },
    };
    Ok(PairEvent {
        kind: event.get("kind").and_then(Value::as_str).map(Arc::from),
        event_id: EventId::of(event.get("event_id").map(exact).transpose()?),
        t_mono_ns,
        sync_key: key_at(payload, &keys[0])?,
        object: key_at(payload, &keys[1])?,
        seq: key_at(payload, &keys[2])?,
        value,
    })
}

/// `pairing_pair_report(owner, replica, merged_spec)`, as the binding answered it.
fn report(owner: &Value, replica: &Value, spec: &Value) -> Read<Value> {
    let keys = ["sync_key", "key", "seq", "value"]
        .iter()
        .map(|name| spec.as_object().ok_or(Fallback)?.get(*name).and_then(Value::as_str).map(str::to_owned).ok_or(Fallback))
        .collect::<Read<Vec<_>>>()?;
    let events = |list: &Value| -> Read<Vec<PairEvent>> {
        list.as_array().expect("the binding takes lists of events").iter().map(|e| read_event(e, &keys)).collect()
    };
    let (owner, replica) = (events(owner)?, events(replica)?);
    match pair_report(&owner, &replica, &exact(spec)?) {
        Ok(answer) => Ok(answer),
        Err(hy_trace::Error::Unsupported(_)) => Err(Fallback),
        Err(other) => panic!("the port raised where the binding would have raised {other:?}"),
    }
}

/// Runs one case; `true` when Rust answered (and the answer equals Python's), `false` on a fallback.
fn check(section: &str, number: usize, case: &Value) -> bool {
    match report(&case["owner"], &case["replica"], &case["merged_spec"]) {
        Ok(answer) => {
            let text = String::from_utf8(json::dumps(&answer, DUMPS)).expect("UTF-8");
            assert_eq!(json!({"ok": text}), case["python"], "{section} case {number}: Rust answered differently from Python");
            assert_ne!(case["must_fall_back"], true, "{section} case {number}: the port must decline this shape");
            true
        }
        Err(Fallback) => {
            assert_ne!(case["must_answer"], true, "{section} case {number}: the port must answer this shape");
            false
        }
    }
}

fn run(name: &str, value: &Value, count: usize) -> usize {
    let cases = value[name].as_array().unwrap_or_else(|| panic!("no section {name}"));
    assert_eq!(cases.len(), count, "{name}");
    let answered = cases.iter().enumerate().filter(|(n, case)| check(name, *n, case)).count();
    println!("{name}: {answered} of {} answered by Rust, {} fell back", cases.len(), cases.len() - answered);
    answered
}

#[test]
fn synthetic_sessions_match_byte_for_byte() {
    let value = fixture();
    let answered = run("synthetic", &value, 120);
    let least = value["synthetic_min_answered"].as_u64().unwrap() as usize;
    assert!(answered >= least, "the port must model the shapes the producers emit: {answered} answered, at least {least} needed");
}

#[test]
fn uncalibrated_and_empty_sessions() {
    assert_eq!(run("uncalibrated", &fixture(), 2), 2);
}

#[test]
fn a_missing_field_is_a_fallback_never_a_different_answer() {
    let value = fixture();
    let count = value["missing_field"].as_array().map_or(0, Vec::len);
    assert!(count > 1);
    run("missing_field", &value, count);
}

#[test]
fn exotic_values_never_answer_differently() {
    run("exotic_values", &fixture(), 20);
}

#[test]
fn the_inputs_of_the_routing_test_never_answer_differently() {
    run("routing_inputs", &fixture(), 2);
}
