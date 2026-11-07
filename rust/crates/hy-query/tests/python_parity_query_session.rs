//! Python parity of `session::{accepted, public, reader_lanes, engine_decompile, windows_path}` and
//! `decompile_job::job_path`, against the answers of the Python implementation recorded in
//! `rust/tests-data/python-parity/query_session.json` (`tools/python_parity/query_session.py`).
//!
//! Replaces the in-process comparison of `tests/test_rust_parity_session.py`; same inputs (its RESPONSES, REQUESTS and
//! ENGINES, the full engine_decompile grid and the 300 option mutations of seed 7). The Python stand-in engine becomes
//! [`Stub`]: it answers the recorded reply or raises the recorded `hydra.EngineError` (code, message, details, command
//! and its `str()`, as the pyo3 adapter read them) and logs every call, and the log is compared with Python's.

use hy_query::decompile_job::job_path;
use hy_query::session::{self, DecompileError, Engine, EngineError};
use serde_json::{Map, Value, json};
use std::path::Path;
use std::sync::Mutex;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/query_session.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).expect("fixture JSON");
    document["value"].take()
}

/// Same JSON text: values, key order and number spelling (int vs float) all agree.
#[track_caller]
fn assert_same(actual: &Value, expected: &Value, context: &dyn std::fmt::Display) {
    let (a, e) = (actual.to_string(), expected.to_string());
    assert!(a == e, "{context}\n rust:   {a}\n python: {e}");
}

/// The Python test's stand-in `Engine`: one fixed reply or one fixed error, every call logged as `[command, fields]`.
struct Stub {
    spec: Value,
    calls: Mutex<Vec<Value>>,
}

impl Engine for Stub {
    /// The stand-in has no `key` attribute: the adapter read "".
    fn key(&self) -> &str {
        ""
    }
    fn call(&self, command: &str, fields: &Map<String, Value>) -> Result<Value, EngineError> {
        self.calls.lock().unwrap().push(json!([command, fields]));
        if let Some(reply) = self.spec.get("reply") {
            return Ok(reply.clone());
        }
        let e = &self.spec["error"];
        let text = |name: &str| e[name].as_str().expect("error field").to_string();
        Err(EngineError {
            code: text("code"),
            message: text("message"),
            details: e["details"].as_object().cloned().unwrap_or_default(),
            command: text("command"),
            text: text("text"),
        })
    }
}

#[test]
fn accepted_and_public() {
    let value = fixture();
    let responses = value["responses"].as_array().unwrap();
    let cases = value["accepted"].as_array().unwrap();
    assert_eq!(cases.len(), 45);
    for case in cases {
        let action = case["action"].as_str().unwrap();
        let response = &responses[case["response"].as_u64().unwrap() as usize];
        let actual = match session::accepted(action, response) {
            Ok(v) => json!({"ok": v}),
            Err(message) => json!({"error": ["RuntimeError", message]}),
        };
        assert_same(&actual, &case["answer"], &format_args!("accepted({action:?}, {response})"));
    }
    let public = value["public"].as_array().unwrap();
    assert_eq!(public.len(), responses.len());
    for (response, expected) in responses.iter().zip(public) {
        assert_same(&json!({"ok": session::public(response)}), expected, &format_args!("_public({response})"));
    }
}

#[test]
fn accepted_with_the_decompile_merge_shapes() {
    let value = fixture();
    let cases = value["accepted_merged"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for case in cases {
        let actual = match session::accepted("decompile", &case["response"]) {
            Ok(v) => json!({"ok": v}),
            Err(message) => json!({"error": ["RuntimeError", message]}),
        };
        assert_same(&actual, &case["answer"], &format_args!("accepted(\"decompile\", {})", case["response"]));
    }
}

#[test]
fn reader_lanes() {
    let value = fixture();
    let cases = value["reader_lanes"].as_array().unwrap();
    assert_eq!(cases.len(), 30);
    for case in cases {
        let actual = json!({"ok": session::reader_lanes(&case["settings"])});
        assert_same(&actual, &case["answer"], &format_args!("reader_lanes({})", case["settings"]));
    }
}

/// One engine_decompile run as the Python test's `run_decompile` + `normalise` saw it; None when the binding handed the
/// call back to Python (`Unsupported`).
fn run(spec: &Value, program_key: &str, request: &Value, timeout_s: i64, response: &Value, inline: bool) -> Option<Value> {
    let stub = Stub { spec: spec.clone(), calls: Mutex::new(Vec::new()) };
    let outcome = session::engine_decompile(&stub, program_key, request, timeout_s, response, inline);
    let calls = Value::Array(stub.calls.into_inner().unwrap());
    Some(match outcome {
        Ok(mut answer) => {
            if let Some(fallback) = answer.get_mut("fallback").and_then(Value::as_object_mut) {
                fallback.shift_remove("engine_s"); // the measured seconds, dropped by `normalise`
            }
            json!(["ok", answer, calls])
        }
        Err(DecompileError::Defer(d)) => json!(["defer", d.reason, calls]),
        Err(DecompileError::Type(m)) => json!(["raised", "TypeError", m, calls]),
        Err(DecompileError::Value(m)) => json!(["raised", "ValueError", m, calls]),
        Err(DecompileError::Unsupported(_)) => return None,
    })
}

fn decompile_cases(value: &Value, name: &str, expected_cases: usize) -> usize {
    let responses = value["responses"].as_array().unwrap();
    let (requests, engines) = (value["requests"].as_array().unwrap(), value["engines"].as_array().unwrap());
    let (key, timeout) = (value["program_key"].as_str().unwrap(), value["timeout_s"].as_i64().unwrap());
    let cases = value[name].as_array().unwrap();
    assert_eq!(cases.len(), expected_cases);
    let mut fallbacks = 0;
    for (index, case) in cases.iter().enumerate() {
        let request = match &case["request"] {
            Value::Number(n) => &requests[n.as_u64().unwrap() as usize],
            inline => inline,
        };
        let response = &responses[case["response"].as_u64().unwrap() as usize];
        let engine = &engines[case["engine"].as_u64().unwrap() as usize];
        let inline = case["inline"].as_bool().unwrap();
        let mut expected = case["answer"].clone();
        if expected[1] == "unchanged" {
            expected[1] = response.clone();
        }
        match run(engine, key, request, timeout, response, inline) {
            Some(actual) => assert_same(
                &actual,
                &expected,
                &format_args!("{name} #{index}: engine {engine}, request {request}, response {response}, inline {inline}"),
            ),
            None => fallbacks += 1,
        }
    }
    fallbacks
}

#[test]
fn engine_decompile_grid() {
    let fallbacks = decompile_cases(&fixture(), "engine_decompile_grid", 1800);
    eprintln!("engine_decompile grid: {fallbacks} of 1800 cases handed back to Python (Unsupported)");
    assert_eq!(fallbacks, 0, "the port answered every grid case before");
}

#[test]
fn engine_decompile_random_option_mutations() {
    let fallbacks = decompile_cases(&fixture(), "engine_decompile_mutations", 300);
    eprintln!("engine_decompile mutations: {fallbacks} of 300 cases handed back to Python (Unsupported)");
    assert_eq!(fallbacks, 0, "the port answered every mutation before");
}

#[test]
fn job_path_matches() {
    let value = fixture();
    let root = Path::new(value["job_path_root"].as_str().unwrap());
    let cases = value["job_path"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let job_id = case["job_id"].as_str().unwrap();
        let expected = &case["answer"];
        match job_path(root, job_id) {
            // the Python test compared `Path(str(...))`
            Ok(path) => assert_eq!(Some(path.as_path()), expected["ok"].as_str().map(Path::new), "job_path({job_id:?})"),
            Err(e) => assert_same(&json!({"error": ["ValueError", e.to_string()]}), expected, &format_args!("job_path({job_id:?})")),
        }
    }
}

#[test]
fn windows_path_spelling_of_the_cache_key() {
    let value = fixture();
    let cases = value["windows_path"].as_array().unwrap();
    assert_eq!(cases.len(), 20);
    for case in cases {
        let text = case["text"].as_str().unwrap();
        assert_eq!(session::windows_path(text), case["answer"].as_str().unwrap(), "PureWindowsPath({text:?})");
    }
}
