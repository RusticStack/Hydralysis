//! The exe's path for the files `trace.read_jsonl` reads: the trace tool's `action=import`, which the host serves with
//! `hy_trace::action::Tool::handle` (native/hydralysis-mcp/src/trace_tool.rs). Python's answers are those of
//! `shape(trace._import(...))` for the same files with the same stand-in engine (`tool_import`, `over_bound` in
//! `rust/tests-data/python-parity/trace_import.json`).
//!
//! The pyo3 binding read only clean files and handed every other file to Python's line scan. Once Python is gone the exe
//! has no such fallback: what `import` does not model it refuses (`Stop::Delegate`, which the host words as
//! `NotImplementedError: the native host has no exact answer for an import file that is not clean`). The files it answers
//! must give Python's text; the damaged and over-the-bound files are the port gap, kept here as ignored tests.

use hy_core::json::{self, Layout, Options};
use hy_trace::action::{Engine, EngineFailure, Runtime, State, Stop, Tool};
use serde_json::{Map, Value, json};
use std::cell::Cell;
use std::path::{Path, PathBuf};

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

/// The recorder's stand-in engine: the session opens as s1 with cap-1, every batch is accepted whole, the close answers.
#[derive(Default)]
struct FakeEngine {
    appended: Cell<usize>,
}

impl Engine for FakeEngine {
    fn capabilities(&self) -> Option<Map<String, Value>> {
        Some(json!({"trace": {}}).as_object().unwrap().clone())
    }

    fn call(&self, command: &str, fields: Map<String, Value>) -> Result<Value, EngineFailure> {
        Ok(match command {
            "trace_open" => {
                let session = fields.get("session").filter(|s| !s.is_null()).cloned().unwrap_or_else(|| json!("s1"));
                json!({"session": session, "lease": {"cap": "cap-1"}})
            }
            "trace_append" => {
                let count = fields["events"].as_array().unwrap().len();
                self.appended.set(self.appended.get() + count);
                json!({"accepted": count, "total": self.appended.get()})
            }
            "trace_close" => json!({"closed": true, "events": self.appended.get()}),
            other => panic!("the import made an unexpected engine call {other}"),
        })
    }
}

struct NoRuntime;

impl Runtime for NoRuntime {
    fn serves(&self, _launch: &Map<String, Value>) -> bool {
        false
    }

    fn call(&self, action: &str, _args: Map<String, Value>) -> Result<Value, Stop> {
        panic!("the import made a runtime call {action}")
    }
}

/// A scratch folder for the file under import, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("hy-parity-import-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `trace(action="import", session="s1", options={"input": FILE})` on the exe's path: the shaped reply's `json.dumps`
/// text, or the refusal.
fn import(scratch: &Scratch, data: &[u8]) -> Result<String, String> {
    let file = scratch.0.join("events.jsonl");
    std::fs::write(&file, data).unwrap();
    let (engine, state, settings) = (FakeEngine::default(), State::default(), json!({}));
    let tool = Tool { engine: &engine, runtime: &NoRuntime, state: &state, settings: &settings, python: Path::new("python") };
    let mut options = Map::new();
    options.insert("input".into(), json!(file.to_string_lossy()));
    match tool.handle("import", Some(&json!("s1")), options) {
        Ok(reply) => Ok(String::from_utf8(json::dumps(&reply, DUMPS)).unwrap()),
        Err(Stop::Delegate(why)) => Err(format!("NotImplementedError: the native host has no exact answer for {why}")),
        Err(other) => Err(format!("{other:?}")),
    }
}

/// The files the Rust reader could not read while Python existed, and the exe still cannot (Python answered them).
const DAMAGED: [&str; 12] = [
    "torn tail",
    "corrupt middle",
    "bad kind last",
    "bad kind unterminated",
    "float",
    "big int",
    "array line",
    "null line",
    "nan",
    "bom",
    "invalid utf8",
    "surrogate escape",
];

/// Every file the exe's import answers is answered with Python's text: the clean ones (read in Rust with the binding too)
/// and the blank ones (`empty`, which Python answered alone before any Rust was asked: the fallback group closed here).
#[test]
fn the_exe_import_answers_clean_and_blank_files_as_python() {
    let value = fixture();
    let scratch = Scratch::new("answered");
    let mut answered = Vec::new();
    for case in value["tool_import"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        match import(&scratch, &bytes(&case["data"])) {
            Ok(text) => {
                assert_eq!(text, case["python"].as_str().unwrap(), "{name}");
                answered.push(name);
            }
            Err(refusal) => assert!(DAMAGED.contains(&name), "{name}: the exe refused a file it answered before: {refusal}"),
        }
    }
    assert_eq!(
        answered,
        ["clean", "no final newline", "crlf", "blank lines", "only blanks", "empty", "duplicate keys", "vertical tab"],
        "the files the exe answers"
    );
}

/// PORT GAP: a damaged file (torn tail, corrupt line, schema refusal, a line that is not canonical) is imported up to the
/// damage by Python, which says where and why; the exe refuses the whole call.
#[test]
#[ignore = "port gap: action=import of a damaged JSONL file is refused (Stop::Delegate), Python imports the valid prefix and reports the damage"]
fn port_gap_the_exe_import_of_damaged_files() {
    let value = fixture();
    let scratch = Scratch::new("damaged");
    let mut gaps = Vec::new();
    for case in value["tool_import"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if !DAMAGED.contains(&name) {
            continue;
        }
        let got = import(&scratch, &bytes(&case["data"]));
        if got.as_deref() != Ok(case["python"].as_str().unwrap()) {
            gaps.push(format!("{name}:\n  python: {:.300}\n  exe:    {:.300}", case["python"].as_str().unwrap(), format!("{got:?}")));
        }
    }
    assert!(gaps.is_empty(), "{} of {} damaged files differ:\n{}", gaps.len(), DAMAGED.len(), gaps.join("\n"));
}

/// PORT GAP: a file of more than MAX_IMPORT_EVENTS events: Python imports the first 100000 and reports `over_bound`; the
/// exe refuses the call.
#[test]
#[ignore = "port gap: action=import of a file over MAX_IMPORT_EVENTS is refused (Stop::Delegate), Python imports 100000 events and reports over_bound"]
fn port_gap_the_exe_import_over_the_event_bound() {
    let value = fixture();
    let over = &value["over_bound"];
    let line = over["line"].as_str().unwrap();
    let mut data = Vec::new();
    for n in 0..over["count"].as_u64().unwrap() {
        data.extend_from_slice(line.replacen("%d", &n.to_string(), 2).as_bytes());
        data.push(b'\n');
    }
    let scratch = Scratch::new("over");
    let got = import(&scratch, &data);
    assert_eq!(got.as_deref(), Ok(over["python"].as_str().unwrap()));
}
