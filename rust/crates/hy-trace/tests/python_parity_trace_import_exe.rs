//! The exe's path for the files `trace.read_jsonl` reads: the trace tool's `action=import`, which the host serves with
//! `hy_trace::action::Tool::handle` (native/hydralysis-mcp/src/trace_tool.rs). Python's answers are those of
//! `shape(trace._import(...))` for the same files with the same stand-in engine (`tool_import`, `over_bound` in
//! `rust/tests-data/python-parity/trace_import.json`).
//!
//! Every file is answered with Python's text: a clean one whole, a damaged one up to the damage (`hy_trace::jsonl::read_jsonl`
//! words it as `json`, the schema validator and `trace_canon` do), one over the event bound up to the bound.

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
    let tool = Tool { engine: &engine, runtime: &NoRuntime, state: &state, settings: &settings, python: None };
    let mut options = Map::new();
    options.insert("input".into(), json!(file.to_string_lossy()));
    match tool.handle("import", Some(&json!("s1")), options) {
        Ok(reply) => Ok(String::from_utf8(json::dumps(&reply, DUMPS)).unwrap()),
        Err(Stop::Delegate(why)) => Err(format!("NotImplementedError: the native host has no exact answer for {why}")),
        Err(other) => Err(format!("{other:?}")),
    }
}

/// Every file of the recording is answered with Python's text: clean, blank and damaged ones.
#[test]
fn the_exe_import_answers_every_file_as_python() {
    let value = fixture();
    let scratch = Scratch::new("answered");
    let mut differ = Vec::new();
    let cases = value["tool_import"].as_array().unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = import(&scratch, &bytes(&case["data"]));
        if got.as_deref() != Ok(case["python"].as_str().unwrap()) {
            differ.push(format!("{name}:\n  python: {:.300}\n  exe:    {:.300}", case["python"].as_str().unwrap(), format!("{got:?}")));
        }
    }
    assert!(differ.is_empty(), "{} of {} files differ:\n{}", differ.len(), cases.len(), differ.join("\n"));
    assert_eq!(cases.len(), 20, "the recorded files");
}

/// A file of more than MAX_IMPORT_EVENTS events: Python imports the first 100000 and reports `over_bound`, and so does the
/// exe.
#[test]
fn the_exe_import_over_the_event_bound_answers_as_python() {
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
