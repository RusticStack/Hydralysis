//! The `trace` tool's report path, as the single exe serves it (`native/hydralysis-mcp/src/trace_tool.rs` ->
//! [`hy_trace::action::Tool::handle`] -> `action_reports.rs`), against Python's `trace.handle_action` on the same engine rows
//! (`rust/tests-data/python-parity/trace_reports_exe.json`, recorded by `tools/python_parity/trace_reports_exe.py`).
//!
//! These are the inputs the in-process test (`python_parity_trace_reports.rs`) let fall back to Python, in the forms an
//! engine can hold. A stand-in engine answers `trace_info` and one `trace_query` page from the recorded rows. The exe's answer
//! is the reply (compared as Python's `json.dumps` text), an exception (`Stop::Raise`: type and text) or, for an input the
//! port does not model, a refusal: `Stop::Delegate`, which the exe answers as `NotImplementedError: the native host has no
//! exact answer for ...`. Every case must give Python's answer.

use hy_core::json::{self, Layout, Options};
use hy_trace::action::{Engine, EngineFailure, Runtime, State, Stop, Tool};
use serde_json::{Map, Value, json};
use std::path::Path;
use std::sync::OnceLock;

const DUMPS: Options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true };

fn fixture() -> &'static Value {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_reports_exe.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
        assert_eq!(document["fixture"], "trace_reports_exe");
        document["value"].take()
    })
}

/// The engine of one case: the trace capability, `trace_info`, and one `trace_query` page.
struct Recorded<'a> {
    case: &'a Value,
}

impl Engine for Recorded<'_> {
    fn capabilities(&self) -> Option<Map<String, Value>> {
        Some(Map::from_iter([("trace".to_owned(), json!({}))]))
    }

    fn call(&self, command: &str, _fields: Map<String, Value>) -> Result<Value, EngineFailure> {
        match command {
            "trace_info" => Ok(self.case["info"].clone()),
            "trace_query" => Ok(json!({"rows": self.case["rows"], "symbols": {"rows": self.case["symbols"]}, "next": null, "up_to": null})),
            other => panic!("unexpected engine call {other}"),
        }
    }
}

/// A report never reaches the runtime.
struct NoRuntime;

impl Runtime for NoRuntime {
    fn serves(&self, _launch: &Map<String, Value>) -> bool {
        false
    }

    fn call(&self, action: &str, _args: Map<String, Value>) -> Result<Value, Stop> {
        panic!("unexpected runtime call {action}")
    }
}

/// What the exe answers for NAME: `{"ok": text}` or `{"error": [type, text]}` (a refusal is `NotImplementedError`).
fn exe(name: &str) -> (Value, &'static Value) {
    let case = fixture()["cases"].as_array().unwrap().iter().find(|case| case["name"] == name).unwrap_or_else(|| panic!("no case {name}"));
    let engine = Recorded { case };
    let state = State::default();
    let settings = json!({});
    let tool = Tool { engine: &engine, runtime: &NoRuntime, state: &state, settings: &settings, python: None };
    let session = &fixture()["session"];
    let options = case["options"].as_object().unwrap().clone();
    let answer = match tool.handle("query", Some(session), options) {
        Ok(reply) | Err(Stop::Answer(reply)) => json!({"ok": String::from_utf8(json::dumps(&reply, DUMPS)).unwrap()}),
        Err(Stop::Raise { kind, message }) => json!({"error": [kind, message]}),
        Err(Stop::Delegate(why)) => json!({"error": ["NotImplementedError", format!("the native host has no exact answer for {why}")]}),
    };
    (answer, &case["python"])
}

fn same(name: &str) {
    let (exe, python) = exe(name);
    assert_eq!(&exe, python, "{name}: the exe answers differently from Python");
}

/// (a) The rows of the chain test: the exe reads them (`event_of_row`) and answers as Python does.
#[test]
fn the_chain_rows_answer_as_python() {
    same("chain_survival");
    same("chain_bypass");
}

/// A payload frame that is `true` (or a list) anywhere in the session: Python's `edges_from_dispatch` / `hook_bypass` only
/// carry the frame through and answer, and so does the exe. Rows: `generated(1, weird=True)`.
#[test]
fn the_weird_rows_bypass_answers_as_python() {
    same("weird_bypass");
}

/// A payload frame `true` is the frame `1` to Python (`True == 1` as a dict key), so the survival report answers with one
/// frame, spelled as it was first seen.
#[test]
fn a_bool_frame_survival_answers_as_python() {
    same("frame_bool");
}

/// A list payload frame makes Python raise `TypeError` (a list is not hashable), and the exe raises the same.
#[test]
fn a_list_frame_survival_raises_as_python() {
    same("frame_list");
    same("frame_list_one");
    same("weird_survival");
}

/// A payload `rva` that is not an integer literal makes Python's `from_engine_rows` raise
/// `ValueError: invalid literal for int() with base 0: 'zz'`, and the exe's `event_of_row` raises the same.
#[test]
fn a_bad_rva_raises_as_python() {
    same("rva_bad");
}

/// (a) A payload `rva` in hex text is read as Python reads it.
#[test]
fn a_hex_rva_answers_as_python() {
    same("rva_hex");
}

/// Prints every case's exe and Python answer (for the porting notes).
#[test]
#[ignore = "diagnostic: prints the outcomes"]
fn outcomes() {
    for case in fixture()["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (exe, python) = exe(name);
        let cut = |v: &Value| v.to_string().chars().take(200).collect::<String>();
        eprintln!("{name}\n  exe    {}\n  python {}", cut(&exe), cut(python));
    }
}
