//! The exe's own path for what the pyo3 bindings of `link_events` and `pair_report` declined, against Python
//! (`rust/tests-data/python-parity/trace_tool_paths.json`, recorded by `tools/record_python_parity.py`).
//!
//! In the product those functions were reached only through the trace tool: `query` with `options.report = "links"` and
//! `diff` with `options.mode = "pair"`. The exe answers both in [`Tool::handle`] from engine rows; Python answered them in
//! `trace.handle_action` with the same rows. Here a fake engine serves the recorded rows (one page, filtered by session
//! and kinds, as `trace_query` answers) and the shaped reply must equal Python's `json.dumps` text, or Python's exception
//! type and text. The exe has no fallback: a `Stop::Delegate` is a refusal the exe answers instead of Python's answer.

use hy_core::json::{self, Layout, Options};
use hy_trace::action::{Engine, EngineFailure, Runtime, State, Stop, Tool};
use serde_json::{Map, Value, json};
use std::path::Path;

const DUMPS: Options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true };

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_tool_paths.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "trace_tool_paths");
    document["value"].clone()
}

/// An engine serving fixed rows per session.
struct FakeEngine {
    sessions: Map<String, Value>,
}

impl Engine for FakeEngine {
    fn capabilities(&self) -> Option<Map<String, Value>> {
        json!({"trace": 1}).as_object().cloned()
    }

    fn call(&self, command: &str, fields: Map<String, Value>) -> Result<Value, EngineFailure> {
        let session = fields.get("session").cloned().unwrap_or(Value::Null);
        match command {
            "trace_info" => Ok(json!({"session": session, "revision": 7, "gaps": []})),
            "trace_query" => {
                let kinds = fields.get("kinds").and_then(Value::as_array);
                let rows: Vec<Value> = session
                    .as_str()
                    .and_then(|name| self.sessions.get(name))
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|row| kinds.is_none_or(|kinds| kinds.contains(&row["kind"])))
                    .cloned()
                    .collect();
                Ok(json!({"rows": rows, "next": null, "up_to": 1}))
            }
            other => Err(EngineFailure::Other { kind: "AssertionError".into(), message: format!("unexpected engine call {other}") }),
        }
    }
}

struct NoRuntime;

impl Runtime for NoRuntime {
    fn serves(&self, _launch: &Map<String, Value>) -> bool {
        false
    }

    fn call(&self, action: &str, _args: Map<String, Value>) -> Result<Value, Stop> {
        panic!("unexpected runtime call {action}")
    }
}

/// What the exe answers: `{"ok": text}`, `{"error": [type, text]}`, or `{"refused": why}` for a `Stop::Delegate`.
fn exe(action: &str, session: &str, options: &Value, sessions: Map<String, Value>) -> Value {
    let engine = FakeEngine { sessions };
    let state = State::default();
    let settings = json!({});
    let tool = Tool { engine: &engine, runtime: &NoRuntime, state: &state, settings: &settings, python: None };
    match tool.handle(action, Some(&json!(session)), options.as_object().expect("options").clone()) {
        Ok(reply) => json!({"ok": String::from_utf8(json::dumps(&reply, DUMPS)).expect("UTF-8")}),
        Err(Stop::Raise { kind, message }) => json!({"error": [kind, message]}),
        Err(Stop::Answer(value)) => json!({"answer": value}),
        Err(Stop::Delegate(why)) => json!({"refused": why}),
    }
}

fn links(case: &Value) -> Value {
    let sessions: Map<String, Value> = [("s1".to_owned(), case["rows"].clone())].into_iter().collect();
    exe("query", "s1", &case["options"], sessions)
}

fn pair(case: &Value) -> Value {
    let sessions: Map<String, Value> =
        [("owner".to_owned(), case["owner"].clone()), ("replica".to_owned(), case["replica"].clone())].into_iter().collect();
    exe("diff", "owner", &case["options"], sessions)
}

/// The cases of a section where the exe differs from Python: `(index, Python, exe)`.
fn differences(value: &Value, name: &str, count: usize, run: fn(&Value) -> Value) -> Vec<(usize, Value, Value)> {
    let cases = value[name].as_array().unwrap_or_else(|| panic!("no section {name}"));
    assert_eq!(cases.len(), count, "{name}");
    cases
        .iter()
        .enumerate()
        .filter_map(|(index, case)| {
            let got = run(case);
            (got != case["python"]).then(|| (index, case["python"].clone(), got))
        })
        .collect()
}

fn all_equal(value: &Value, name: &str, count: usize, run: fn(&Value) -> Value) {
    let found = differences(value, name, count, run);
    assert!(found.is_empty(), "{name}: the exe differs from Python in {} of {count} cases: {found:#?}", found.len());
}

#[test]
fn links_reports_over_engine_rows_match_python() {
    let value = fixture();
    all_equal(&value, "links_synthetic", 150, links);
    all_equal(&value, "links_threads", 60, links);
}

/// `options.params.window = -1`: Python answers (`events[i + 1:i]` is empty, so every call is unlinked), and so does the exe.
#[test]
fn links_reports_with_odd_windows_match_python() {
    all_equal(&fixture(), "links_windows", 5, links);
}

/// A producer payload whose `script_function` is a list (Python raises `TypeError: cannot use 'list' as a dict key ...`)
/// or an integer (Python answers the report).
#[test]
fn links_reports_with_non_text_script_names_match_python() {
    all_equal(&fixture(), "links_payloads", 4, links);
}

/// Malformed `options.params.table` rows (`script_name` a list, `native_rva` "rva:zz", "r" or 5, `rows` not a list, no
/// `rows`): the exe raises the TypeError / ValueError / KeyError Python raises, with its text.
#[test]
fn links_reports_with_malformed_tables_raise_like_python() {
    all_equal(&fixture(), "links_tables", 8, links);
}

#[test]
fn pair_reports_over_engine_rows_match_python() {
    let value = fixture();
    all_equal(&value, "pair_synthetic", 120, pair);
    let count = value["pair_missing_id"].as_array().map_or(0, Vec::len);
    all_equal(&value, "pair_missing_id", count, pair);
}

/// Producer payloads with `value` true, `seq` 1.5 or `obj` 2.5 on every third truth or mirror event (owner side and
/// replica side): Python answers the report, and so does the exe.
#[test]
fn pair_reports_with_exotic_payload_values_match_python() {
    all_equal(&fixture(), "pair_values", 20, pair);
}
