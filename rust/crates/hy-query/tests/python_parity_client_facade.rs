//! Python parity of `client::Client` (the facade over the tool dispatch), against the answers of the Python `Client`
//! recorded in `rust/tests-data/python-parity/client_facade.json` (`tools/python_parity/client_facade.py`).
//!
//! Replaces the in-process comparison of `tests/test_rust_parity_client.py` (Python `Client` vs `NativeClient`); same 42
//! cases. The scripted dispatch becomes [`Replay`]: it answers each call with what the Python script answered to the same
//! call, logs the call, and the log (tool and arguments, in order, as JSON text) must equal Python's. The status is built
//! as the pyo3 binding and `client.py`'s Rust glue raised it: `RusticError` (message, result, `__cause__` type and text),
//! the original dispatch exception re-raised (`Fatal`), or the facade's own `IndexError` / `ValueError`.

use hy_query::client::{Client, ClientError, Dispatch, DispatchError};
use serde_json::{Map, Value, json};
use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/client_facade.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).expect("fixture JSON");
    document["value"].take()
}

/// A Python exception raised by the dispatch: its class name and `str()`.
#[derive(Clone)]
struct Raised(String, String);

/// The Python classes `Client.call` catches (ValueError, OSError, KeyError, RuntimeError and their subclasses, as the
/// binding's `is_instance_of` checks did) among those the cases raise.
fn caught(kind: &str) -> bool {
    matches!(kind, "ValueError" | "OSError" | "KeyError" | "RuntimeError")
}

struct Replay {
    answers: Vec<Value>,
    log: Rc<RefCell<Vec<Value>>>,
}

impl Dispatch for Replay {
    fn call(&self, tool: &str, args: &Value) -> Result<String, DispatchError> {
        let mut log = self.log.borrow_mut();
        let index = log.len();
        log.push(json!([tool, args]));
        let answer = self.answers.get(index).unwrap_or_else(|| panic!("call #{index} ({tool} {args}) was not made by Python"));
        if let Some(text) = answer.get("text") {
            return Ok(text.as_str().expect("text").to_string());
        }
        let raised = answer["raise"].as_array().expect("raise");
        let (kind, message) = (raised[0].as_str().unwrap().to_string(), raised[1].as_str().unwrap().to_string());
        Err(DispatchError {
            kind: kind.clone(),
            message: message.clone(),
            caught: caught(&kind),
            fatal: Some(Box::new(Raised(kind, message))),
        })
    }
}

fn object(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

fn text(v: &Value) -> &str {
    v.as_str().expect("a string argument")
}

/// One facade method with the glue of `client.py` (`_rust_method`): positional and keyword arguments as the binding got them.
fn step(client: &Client<Replay>, step: &Value) -> Result<Value, ClientError> {
    let (args, kwargs) = (step["args"].as_array().unwrap(), object(&step["kwargs"]));
    let arg = |i: usize| args.get(i);
    let kw_or = |i: usize, name: &str| arg(i).or_else(|| kwargs.get(name)).cloned();
    Ok(match text(&step["method"]) {
        // `call(tool, **args)`: the glue drops None arguments
        "call" => {
            let kept: Map<String, Value> = kwargs.into_iter().filter(|(_, v)| !v.is_null()).collect();
            client.call(text(&args[0]), &kept)?.into_value()
        }
        "try_query" => client.try_query(text(&args[0]), text(&args[1]), arg(2).map_or("", text), kwargs)?.unwrap_or(Value::Null),
        "query" => client.query(text(&args[0]), text(&args[1]), arg(2).map_or("", text), kwargs)?,
        "fingerprint" => client.fingerprint(text(&args[0]))?,
        "read" => {
            let size = kw_or(2, "size").map_or(32, |v| v.as_i64().unwrap());
            let bytes = client.read(text(&args[0]), text(&args[1]), size)?;
            json!({"$hex": bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()})
        }
        "check_prologues" => {
            let sha = kw_or(2, "sha256").filter(|v| !v.is_null());
            client.check_prologues(text(&args[0]), args[1].as_array().unwrap(), sha.as_ref().map(text))?
        }
        "disasm" => client.disasm(text(&args[0]), text(&args[1]), kw_or(2, "count").map_or(40, |v| v.as_i64().unwrap()))?,
        "inspect" => client.inspect(text(&args[0]), text(&args[1]))?,
        "sigscan" => client.sigscan(text(&args[0]), text(&args[1]), kw_or(2, "limit").map_or(20, |v| v.as_i64().unwrap()))?,
        "runtime" => client.runtime(text(&args[0]), Value::Object(kwargs))?,
        "evidence" => client.evidence(&kwargs)?,
        other => panic!("no facade method {other}"),
    })
}

/// The status the Python test compared, from the error the binding turned into a Python exception.
fn status(error: ClientError) -> Value {
    match error {
        ClientError::Rustic(r) => {
            let (kind, message) = match r.source.map(|b| b.downcast::<Raised>()) {
                Some(Ok(raised)) => (raised.0, raised.1),
                Some(Err(_)) => panic!("a refusal source that is not a dispatch error"),
                None => ("NoneType".to_string(), "None".to_string()),
            };
            json!(["RusticError", r.message, r.result, kind, message])
        }
        ClientError::Fatal(b) => match b.downcast::<Raised>() {
            Ok(raised) => json!([raised.0, raised.1]),
            Err(_) => json!(["RuntimeError", "dispatch failed"]),
        },
        ClientError::Plain { kind, message } => json!([kind, message]),
    }
}

#[test]
fn client_facade_matches_python() {
    let value = fixture();
    let cases = value["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 42);
    for (index, case) in cases.iter().enumerate() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let replay = Replay { answers: case["answers"].as_array().unwrap().clone(), log: Rc::clone(&log) };
        let client = Client::new(replay);
        let steps = case["steps"].as_array().unwrap();
        let mut values = Vec::new();
        let mut failure = None;
        for s in steps {
            match step(&client, s) {
                Ok(v) => values.push(v),
                Err(e) => {
                    failure = Some(status(e));
                    break;
                }
            }
        }
        let actual = failure.unwrap_or_else(|| {
            let value = if values.len() > 1 { Value::Array(values) } else { values.pop().unwrap() };
            json!(["ok", value])
        });
        let (a, e) = (actual.to_string(), case["status"].to_string());
        assert!(a == e, "case #{index} {steps:?}\n rust:   {a}\n python: {e}");
        let log = Value::Array(log.take());
        let (a, e) = (log.to_string(), case["log"].to_string());
        assert!(a == e, "case #{index} dispatch log\n rust:   {a}\n python: {e}");
    }
}
