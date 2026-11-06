//! `hy_trace::bindings::link_events` against the Python implementation's recorded answers
//! (`rust/tests-data/python-parity/trace_bindings.json`, recorded by `tools/record_python_parity.py` from
//! `hydralysis.trace_bindings._link_events_py`; replaces `tests/test_rust_parity_bindings.py`).
//!
//! Each case's events and table are read the way the pyo3 binding `bindings_link_events` read the Python objects
//! (`native/src/trace/bindings.rs`): any shape it did not model is a fallback, which is allowed; an answer must equal
//! Python's `json.dumps` text byte for byte (key order, int versus float, escapes).

use hy_core::json::{self, Layout, Options};
use hy_trace::bindings::{BindingTable, Link, LinkEvent, NO_SCRIPT, UNBOUND, link_events};
use hy_trace::pyfmt::{IntParse, parse_int_radix};
use hy_trace::pyvalue::truthy;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::Path;

/// `json.dumps(value)` with Python's defaults.
const DUMPS: Options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true };
const FUNCTION_ENTER: &str = "core.function.enter";

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_bindings.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "trace_bindings");
    document["value"].clone()
}

/// The fixture's tagged input as the binding saw it. A tuple (`{"$tuple": [...]}`) reads as a list: the binding hands an
/// `event_id` back untouched (and `json.dumps` writes a tuple as a list), and it treats a tuple like a list everywhere
/// else (neither is a dict, an int or text).
fn untag(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(untag).collect()),
        Value::Object(map) => {
            if let Some(items) = map.get("$tuple").filter(|_| map.len() == 1) {
                return untag(items);
            }
            assert!(!map.keys().any(|k| k.starts_with('$')), "an input this binding test does not model: {value}");
            Value::Object(map.iter().map(|(k, v)| (k.clone(), untag(v))).collect())
        }
        other => other.clone(),
    }
}

/// The binding declined the input (`TraceFallback`); the Python answers instead.
struct Fallback;

type Read<T> = Result<T, Fallback>;

fn is_int(value: &Value) -> bool {
    value.is_i64() || value.is_u64()
}

/// `int(value)` for an exact `int` of at most 64 bits signed; anything else is not modelled.
fn int64(value: &Value) -> Read<i64> {
    value.as_i64().ok_or(Fallback)
}

#[derive(Default)]
struct Threads {
    none: Option<u32>,
    ints: HashMap<i64, u32>,
    texts: HashMap<String, u32>,
    spelled: Vec<String>,
}

impl Threads {
    fn id_of(&mut self, thread_gen: Option<&Value>) -> Read<u32> {
        let next = u32::try_from(self.spelled.len()).map_err(|_| Fallback)?;
        let existing = match thread_gen {
            None | Some(Value::Null) => self.none,
            Some(Value::Bool(_)) => return Err(Fallback),
            Some(value) if is_int(value) => {
                let n = int64(value)?;
                if let Some(id) = self.ints.get(&n) {
                    Some(*id)
                } else {
                    self.ints.insert(n, next);
                    self.spelled.push(n.to_string());
                    return Ok(next);
                }
            }
            Some(Value::String(text)) => {
                if let Some(id) = self.texts.get(text) {
                    Some(*id)
                } else {
                    self.texts.insert(text.clone(), next);
                    self.spelled.push(text.clone());
                    return Ok(next);
                }
            }
            Some(_) => return Err(Fallback),
        };
        Ok(existing.unwrap_or_else(|| {
            self.none = Some(next);
            self.spelled.push("None".to_owned());
            next
        }))
    }

    fn ranks(&self) -> Vec<u32> {
        let mut order: Vec<usize> = (0..self.spelled.len()).collect();
        order.sort_by(|a, b| self.spelled[*a].cmp(&self.spelled[*b]));
        let mut ranks = vec![0u32; order.len()];
        let mut rank = 0u32;
        for (place, id) in order.iter().enumerate() {
            if place > 0 && self.spelled[*id] != self.spelled[order[place - 1]] {
                rank += 1;
            }
            ranks[*id] = rank;
        }
        ranks
    }
}

/// `int(rva_text[4:], 16)`.
fn rva_of(value: &Value) -> Read<i64> {
    let text = value.as_str().ok_or(Fallback)?;
    let digits: String = text.chars().skip(4).collect();
    match parse_int_radix(&digits, 16) {
        IntParse::Value(v) => i64::try_from(v).map_err(|_| Fallback),
        IntParse::Invalid | IntParse::NotAscii => Err(Fallback),
    }
}

fn read_table(table: &Value) -> Read<BindingTable> {
    let rows = table.as_object().ok_or(Fallback)?.get("rows").ok_or(Fallback)?.as_array().ok_or(Fallback)?;
    let mut out = BindingTable::default();
    for row in rows {
        let row = row.as_object().ok_or(Fallback)?;
        let status = row.get("status").ok_or(Fallback)?;
        if status != "resolved" {
            continue;
        }
        let script_name = row.get("script_name").ok_or(Fallback)?.as_str().ok_or(Fallback)?;
        let native = row.get("native_rva").ok_or(Fallback)?;
        let implementation = match row.get("implementation_rva") {
            Some(value) if truthy(value) => value,
            _ => native,
        };
        out.insert(script_name, rva_of(native)?, rva_of(implementation)?);
    }
    Ok(out)
}

fn read_events(events: &[Value], table: &BindingTable) -> Read<Vec<LinkEvent>> {
    let mut threads = Threads::default();
    let mut out = Vec::with_capacity(events.len());
    for (index, event) in events.iter().enumerate() {
        let event = event.as_object().ok_or(Fallback)?;
        let seq = match event.get("seq") {
            None | Some(Value::Null) => continue,
            Some(seq) if is_int(seq) => int64(seq)?,
            Some(_) => return Err(Fallback),
        };
        let thread = threads.id_of(event.get("thread_gen"))?;
        let entry_rva = match event.get("kind") {
            Some(Value::String(kind)) if kind == FUNCTION_ENTER => match event.get("rva") {
                None | Some(Value::Null | Value::String(_)) => None,
                Some(rva) if is_int(rva) => Some(int64(rva)?),
                Some(_) => return Err(Fallback),
            },
            _ => None,
        };
        let script = match event.get("payload") {
            Some(payload) if truthy(payload) => match payload.as_object().ok_or(Fallback)?.get("script_function") {
                Some(name) if truthy(name) => table.slot(name.as_str().ok_or(Fallback)?).unwrap_or(UNBOUND),
                _ => NO_SCRIPT,
            },
            _ => NO_SCRIPT,
        };
        out.push(LinkEvent { seq, entry_rva, index: u32::try_from(index).map_err(|_| Fallback)?, thread, rank: 0, script });
    }
    let ranks = threads.ranks();
    for event in &mut out {
        event.rank = ranks[event.thread as usize];
    }
    Ok(out)
}

fn event_id(events: &[Value], index: u32) -> Value {
    events[index as usize].get("event_id").cloned().unwrap_or(Value::Null)
}

fn script_function(events: &[Value], index: u32) -> Read<Value> {
    events[index as usize].get("payload").and_then(|p| p.get("script_function")).cloned().ok_or(Fallback)
}

/// `bindings_link_events(events, table, window)`, as the binding answered it.
fn link(events: &[Value], table: &Value, window: i64) -> Read<Value> {
    let window = usize::try_from(window).map_err(|_| Fallback)?;
    let table_read = read_table(table)?;
    let linkable = read_events(events, &table_read)?;
    let not_seen = format!("no matching native entry within {window} events on the same thread (not observed, or not instrumented)");
    let (mut links, mut unlinked) = (Vec::new(), Vec::new());
    for outcome in link_events(linkable, &table_read, window) {
        match outcome {
            Link::Linked { from, to } => {
                let mut row = Map::new();
                row.insert("relation".into(), json!("observed-call"));
                row.insert("status".into(), json!("supported"));
                row.insert("from".into(), event_id(events, from));
                row.insert("to".into(), event_id(events, to));
                row.insert("script_function".into(), script_function(events, from)?);
                row.insert("basis".into(), json!(["binding-table", "same thread order"]));
                links.push(Value::Object(row));
            }
            Link::NotBound { from } | Link::NotSeen { from } => {
                let reason = if matches!(outcome, Link::NotBound { .. }) { "not in the binding table" } else { not_seen.as_str() };
                let mut row = Map::new();
                row.insert("event_id".into(), event_id(events, from));
                row.insert("script_function".into(), script_function(events, from)?);
                row.insert("reason".into(), json!(reason));
                unlinked.push(Value::Object(row));
            }
        }
    }
    let mut answer = Map::new();
    answer.insert("links".into(), Value::Array(links));
    answer.insert("unlinked".into(), Value::Array(unlinked));
    Ok(Value::Object(answer))
}

/// Runs one case; `true` when Rust answered (and the answer equals Python's), `false` on a fallback.
fn check(section: &str, number: usize, case: &Value) -> bool {
    let events = untag(&case["events"]);
    let events = events.as_array().unwrap_or_else(|| panic!("{section} {number}: the binding takes a list of events"));
    let table = untag(&case["table"]);
    let window = case["window"].as_i64().expect("an integer window");
    match link(events, &table, window) {
        Ok(answer) => {
            let text = String::from_utf8(json::dumps(&answer, DUMPS)).expect("UTF-8");
            assert_eq!(json!({"ok": text}), case["python"], "{section} case {number}: Rust answered differently from Python");
            true
        }
        Err(Fallback) => {
            assert_ne!(case["must_answer"], true, "{section} case {number}: the port must answer this shape");
            false
        }
    }
}

fn section<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value[name].as_array().unwrap_or_else(|| panic!("no section {name}"))
}

/// Answers in each section, printed for the record (`--nocapture`).
fn run(name: &str, value: &Value) -> usize {
    let cases = section(value, name);
    let answered = cases.iter().enumerate().filter(|(n, case)| check(name, *n, case)).count();
    println!("{name}: {answered} of {} answered by Rust, {} fell back", cases.len(), cases.len() - answered);
    answered
}

#[test]
fn synthetic_traces_match_byte_for_byte() {
    let value = fixture();
    assert_eq!(section(&value, "synthetic").len(), 150);
    let answered = run("synthetic", &value);
    let least = value["synthetic_min_answered"].as_u64().unwrap() as usize;
    assert!(answered >= least, "the port must model the shapes the producers emit: {answered} answered, at least {least} needed");
}

#[test]
fn shapes_outside_the_port_never_answer_differently() {
    let value = fixture();
    assert_eq!(section(&value, "shapes").len(), 19);
    run("shapes", &value);
}

#[test]
fn an_rva_with_python_int_syntax_is_read_like_int() {
    let value = fixture();
    assert_eq!(section(&value, "rva_syntax").len(), 5);
    run("rva_syntax", &value);
}

#[test]
fn the_inputs_of_the_routing_test_never_answer_differently() {
    let value = fixture();
    assert_eq!(section(&value, "routing_inputs").len(), 2);
    run("routing_inputs", &value);
}

#[test]
fn thread_generations_that_share_text_or_sort_by_text() {
    let value = fixture();
    assert_eq!(section(&value, "thread_texts").len(), 60);
    assert_eq!(run("thread_texts", &value), 60, "every case must be answered");
}

#[test]
fn event_ids_and_names_are_returned_as_given() {
    let value = fixture();
    assert_eq!(run("returned_objects", &value), 1);
    let answer = &value["returned_objects"][0]["python"]["ok"];
    let answer: Value = serde_json::from_str(answer.as_str().unwrap()).unwrap();
    assert_eq!(answer["links"][0]["from"], json!(["an", "id"]));
    assert_eq!(answer["links"][0]["to"], Value::Null);
}
