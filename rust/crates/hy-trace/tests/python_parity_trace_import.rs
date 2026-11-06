//! The trace tool's import and reply logic (`hy_trace::schema`, `hy_trace::jsonl`, `hy_trace::shape`) against the Python
//! implementation's recorded answers (`rust/tests-data/python-parity/trace_import.json`, recorded by
//! `tools/record_python_parity.py`; replaces `tests/test_trace_import_native.py`).
//!
//! The Python wrappers took the Rust answer only where it had one and otherwise ran their own code, which stays the
//! specification:
//! * `trace_schema.validate_event`: a schema the Rust side accepts means "no errors"; a refusal (or a shape it does not judge)
//!   sent the event to the Python validator, which words the reasons. So Rust's yes must be Python's empty list, and Rust's
//!   no must be a non-empty one.
//! * `trace.read_jsonl`: a blank file is answered by Python alone; otherwise `jsonl::read_clean` answers a clean file and
//!   Python builds `{"outcome": "clean", ...}` around it (the producer-loss count included, reproduced here), and a `None` is
//!   the Python scan. A Rust answer must give Python's `json.dumps` text byte for byte.
//! * `trace.shape`: a reply of plain JSON values is shaped in Rust; the text must be Python's (an integer beyond 64 bits or a
//!   tuple went to Python: such a reply must not be modelled here either).

use hy_core::json::{self, Layout, Options};
use hy_trace::jsonl::read_clean;
use hy_trace::schema::Schema;
use hy_trace::shape::shape;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

/// `json.dumps(value)` with Python's defaults.
const DUMPS: Options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true };

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_import.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "trace_import");
    document["value"].clone()
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value["$hex"].as_str().unwrap_or_else(|| panic!("not bytes: {value}"));
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn dumps(value: &Value) -> String {
    String::from_utf8(json::dumps(value, DUMPS)).unwrap()
}

fn schema(value: &Value) -> Schema {
    let parsed: Value = serde_json::from_str(value["schema"].as_str().unwrap()).unwrap();
    Schema::compile(&parsed).expect("the event schema compiles")
}

/// The binding declined the input (`TraceFallback` / `OverflowError`): the Python implementation answered instead.
#[derive(Debug)]
struct Fallback;

/// The tagged input as a JSON value; an integer beyond 64 bits or a tuple is not one (the binding declined both).
fn untag(value: &Value) -> Result<Value, Fallback> {
    Ok(match value {
        Value::Array(items) => Value::Array(items.iter().map(untag).collect::<Result<_, _>>()?),
        Value::Object(map) => {
            if map.keys().any(|k| k.starts_with('$')) {
                assert!(map.contains_key("$bigint") || map.contains_key("$tuple"), "an input this test does not model: {value}");
                return Err(Fallback);
            }
            Value::Object(map.iter().map(|(k, v)| Ok((k.clone(), untag(v)?))).collect::<Result<Map<_, _>, Fallback>>()?)
        }
        other => other.clone(),
    })
}

/// A recorded answer: the text itself, or `{"sha256", "chars"}` of a long one.
fn same_text(got: &str, want: &Value) -> bool {
    match want {
        Value::String(text) => got == text,
        Value::Object(digest) => {
            let hash: String = Sha256::digest(got.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
            Some(hash.as_str()) == digest["sha256"].as_str() && Some(got.chars().count() as u64) == digest["chars"].as_u64()
        }
        other => panic!("not an answer: {other}"),
    }
}

/// test_schema_acceptance_agrees_on_generated_and_mutated_events and test_kind_pattern_edges: whenever the Rust schema
/// accepts an event Python found no fault with it, and whenever it refuses one Python found a fault.
#[test]
fn the_schema_accepts_exactly_what_python_accepts() {
    let value = fixture();
    let schema = schema(&value);
    let events = value["events"].as_array().unwrap();
    assert_eq!(events.len(), 1500 + 19);
    let (mut accepted, mut refused, mut fallbacks) = (0, 0, 0);
    for case in events {
        let python_ok = case["errors"].as_array().unwrap().is_empty();
        let Ok(event) = untag(&case["event"]) else {
            fallbacks += 1;
            continue;
        };
        match schema.accepts(&event) {
            Ok(rust_ok) => {
                assert_eq!(rust_ok, python_ok, "{event}: Python's errors {}", case["errors"]);
                if rust_ok {
                    accepted += 1;
                } else {
                    refused += 1;
                }
            }
            Err(_) => fallbacks += 1,
        }
    }
    assert!(accepted > 300 && refused > 300, "accepted {accepted}, refused {refused}");
    // 77 with the current port (integers beyond 64 bits, and shapes the schema port does not judge): never more
    assert!(fallbacks <= 77, "{fallbacks} events fell back to Python");
}

fn is_int(value: &Value) -> bool {
    value.is_i64() || value.is_u64()
}

/// Python's `int` of a JSON integer or bool.
fn int(value: &Value) -> Option<i128> {
    match value {
        Value::Bool(flag) => Some(i128::from(*flag)),
        Value::Number(n) => n.as_i64().map(i128::from).or_else(|| n.as_u64().map(i128::from)),
        _ => None,
    }
}

/// The part of `trace.read_jsonl` around a clean read: the producer-loss count and the answer dict.
fn clean_answer(events: Vec<Value>, lines: usize) -> Value {
    let (mut lost, mut last_seq, mut gap_next) = (0u64, HashMap::<String, Value>::new(), HashMap::<String, i128>::new());
    for event in &events {
        let key = serde_json::to_string(&json!([event["source_id"], event["producer_gen"]])).unwrap();
        if event["kind"] == "core.capture.gap" {
            let last = event.get("payload").and_then(|p| p.get("last_missing_source_seq"));
            if let Some(last) = last.filter(|v| is_int(v) || v.is_boolean()) {
                gap_next.insert(key.clone(), int(last).unwrap() + 1);
            }
        }
        let seq = &event["source_seq"];
        if let Some(previous) = last_seq.get(&key) {
            let follows = int(seq).is_some() && int(seq) == int(previous).map(|p| p + 1);
            let explained = gap_next.get(&key).is_some_and(|next| int(seq) == Some(*next));
            if !follows && !explained {
                lost += 1;
            }
        }
        last_seq.insert(key, seq.clone());
    }
    json!({"outcome": "clean", "events": events, "lines": lines, "damage": null, "lost_producers": lost})
}

/// `bytes.strip()` is empty.
fn blank(data: &[u8]) -> bool {
    data.iter().all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
}

/// test_read_jsonl_agrees_on_clean_and_damaged_files: a file the Rust reader answers gives Python's text; the others (damage,
/// a line it does not judge) are read by Python.
#[test]
fn read_jsonl_answers_clean_files_as_python_does() {
    let value = fixture();
    let schema = schema(&value);
    let files = value["files"].as_array().unwrap();
    assert_eq!(files.len(), 16 * 3 + 4);
    let (mut answered, mut python_only, mut fallbacks) = (0, 0, 0);
    for case in files {
        let data = bytes(&case["data"]);
        let at = format!("{} (max_events {})", case["name"], case["max_events"]);
        if blank(&data) {
            python_only += 1; // `empty`, answered before any Rust is asked
            continue;
        }
        let max_events = usize::try_from(case["max_events"].as_u64().unwrap()).unwrap();
        match read_clean(&data, max_events, &schema) {
            Ok(Some(clean)) => {
                let text = dumps(&clean_answer(clean.events, clean.lines));
                assert_eq!(text, case["python"].as_str().unwrap(), "{at}");
                answered += 1;
            }
            Ok(None) | Err(_) => fallbacks += 1, // the Python scan reads it
        }
    }
    // 9 answered and 37 read by Python with the current port: never fewer answered
    assert!(answered >= 9 && fallbacks <= 37, "only {answered} files were answered in Rust, {fallbacks} fell back");
    eprintln!("read_jsonl: {answered} answered in Rust, {fallbacks} read by Python, {python_only} blank");
}

/// test_a_clean_file_really_takes_the_native_path and test_events_come_back_with_python_key_order_and_types.
#[test]
fn a_clean_file_is_read_in_rust_with_pythons_key_order_and_types() {
    let value = fixture();
    let schema = schema(&value);
    let path = &value["native_path"];
    let clean = read_clean(&bytes(&path["clean"]), 100_000, &schema).unwrap().expect("a clean file is read in Rust");
    assert_eq!(clean.events.len() as u64, path["clean_events"].as_u64().unwrap());
    assert_eq!(clean.lines as u64, path["clean_events"].as_u64().unwrap());
    assert!(read_clean(&bytes(&path["broken"]), 100_000, &schema).unwrap().is_none());
    let max = usize::try_from(path["ordered_max_events"].as_u64().unwrap()).unwrap();
    let ordered = read_clean(&bytes(&path["ordered"]), max, &schema).unwrap().expect("a clean file is read in Rust");
    let want = path["ordered_events"].as_array().unwrap();
    assert_eq!(ordered.events.len(), want.len());
    for (got, want) in ordered.events.iter().zip(want) {
        assert_eq!(dumps(got), want.as_str().unwrap());
    }
}

fn shaped(reply: &Value, session: Option<&str>, command: &str, limit: usize, requested_revision: Option<&Value>) -> String {
    dumps(&shape(reply, session, command, limit, requested_revision))
}

/// test_shape_agrees_on_generated_replies: 400 replies x 2 sessions x 4 limits, Python's text exactly.
#[test]
fn shape_gives_pythons_text_on_generated_replies() {
    let value = fixture();
    let replies = value["replies"].as_array().unwrap();
    assert_eq!(replies.len(), 400);
    let mut compared = 0;
    for (number, case) in replies.iter().enumerate() {
        let reply = untag(&serde_json::from_str(case["reply"].as_str().unwrap()).unwrap()).expect("a plain JSON reply");
        for answer in case["answers"].as_array().unwrap() {
            let session = answer["session"].as_str();
            let limit = usize::try_from(answer["limit"].as_u64().unwrap()).unwrap();
            let revision = Some(&answer["requested_revision"]).filter(|r| !r.is_null());
            let text = shaped(&reply, session, "trace_query", limit, revision);
            assert!(same_text(&text, &answer["python"]), "reply {number}, session {session:?}, limit {limit}: {text:.400}");
            compared += 1;
        }
    }
    assert_eq!(compared, 3200);
}

/// test_shape_agrees_on_non_object_and_oversized_replies, and the replies of
/// test_shape_takes_the_native_path_and_falls_back_on_shapes_it_does_not_model that a fixture can hold.
#[test]
fn shape_gives_pythons_text_on_odd_replies_and_declines_what_python_shaped() {
    let value = fixture();
    let odd = value["odd_replies"].as_array().unwrap();
    assert_eq!(odd.len(), 8);
    for case in odd {
        let reply = untag(&serde_json::from_str(case["reply"].as_str().unwrap()).unwrap()).expect("a plain JSON reply");
        let text = shaped(&reply, Some("s"), "trace_diff", 200, None);
        assert!(same_text(&text, &case["python"]), "{text:.400}");
    }
    let declined = value["fallback_replies"].as_array().unwrap();
    assert_eq!(declined.len(), 2);
    for case in declined {
        assert!(untag(&case["reply"]).is_err(), "{}: the binding declined this reply, Python shaped it", case["reply"]);
    }
}
