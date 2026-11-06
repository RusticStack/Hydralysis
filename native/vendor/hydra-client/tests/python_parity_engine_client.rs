//! Port of the comparisons with Python in tests/test_engine_client.py: a request "as `json.dumps` writes it" and the
//! `Parity` class (the same script through the engine's own `ghidra_session.py` and through this crate).
//!
//! Python's side is frozen in rust/tests-data/python-parity/engine_client.json (tools/python_parity/engine_client.py, the
//! library of 12.3-hydra.6, client 1.1.0): 3 request lines, the library's hello line, 2 scripts of 4 calls each (as in the
//! test, and the same without the 2**70 in the result), 4 deadlines, 2 incompatible hellos. Texts are compared as Python
//! wrote them: the crate's value is written back in `json.dumps` form (`daemon::py_dumps`, the map's key order kept), so
//! key order, int versus float and the escaping all count.

mod daemon;

use daemon::{Daemon, Line, connect, eventually, fields, fixture, keys, py_dumps};
use hydra_client::error::Error;
use serde_json::{Map, Value, json};

fn case<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

/// The request line the crate writes for `call("probe", **fields)` as the second request of a session (the first is
/// `hello`), and the hello line.
fn written(fields_value: &Value) -> (String, String) {
    let daemon = Daemon::echoing();
    let session = connect(&daemon).unwrap();
    session
        .call("probe", fields(fields_value.clone()), None)
        .unwrap();
    assert!(eventually(|| daemon.raw().len() == 2));
    let raw = daemon.raw();
    (raw[0].clone(), raw[1].clone())
}

/// The crate's line, read back and written as `json.dumps` would: the same JSON document as Python's line, key for key.
fn same_document(name: &str) {
    let value = fixture("engine_client");
    let case = case(&value["requests"], name);
    let (_, line) = written(&case["fields"]);
    let parsed: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        py_dumps(&parsed),
        case["line"].as_str().unwrap(),
        "{name}: the crate wrote {line}"
    );
}

#[test]
fn a_request_is_the_document_json_dumps_writes() {
    same_document("without_the_big_int");
}

#[test]
fn a_dict_with_int_none_bool_and_float_keys_is_written_with_the_keys_json_dumps_gives_them() {
    // Python's {1: "x", None: 2, True: 3, 1.5: 4} (True == 1) as the crate holds it: the string keys json.dumps writes.
    same_document("int_none_bool_float_keys");
}

#[test]
#[ignore = "mismatch: 2**70 is not an integer the crate can hold (serde_json without arbitrary_precision): it is sent as 1.1805916207174113e21"]
fn a_request_with_an_integer_beyond_u64_is_the_document_json_dumps_writes() {
    same_document("as_in_the_test");
}

#[test]
#[ignore = "mismatch: the crate writes compact serde_json (no spaces after , and :, non-ASCII as UTF-8), not json.dumps text"]
fn a_request_is_written_byte_for_byte_as_json_dumps_writes_it() {
    let value = fixture("engine_client");
    let case = case(&value["requests"], "without_the_big_int");
    let (hello, line) = written(&case["fields"]);
    assert_eq!(hello, value["hello_line"].as_str().unwrap());
    assert_eq!(line, case["line"].as_str().unwrap());
    assert!(line.is_ascii());
}

#[test]
fn the_hello_line_is_the_document_the_library_writes() {
    let value = fixture("engine_client");
    let (hello, _) = written(&json!({}));
    let parsed: Value = serde_json::from_str(&hello).unwrap();
    assert_eq!(py_dumps(&parsed), value["hello_line"].as_str().unwrap());
}

/// Python's truthiness of a JSON value.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// `str(x)` of a JSON scalar as an f-string writes it (`None` for null).
fn py_str(value: &Value) -> String {
    match value {
        Value::Null => "None".to_owned(),
        Value::String(s) => s.clone(),
        other => py_dumps(other),
    }
}

/// The binding's `call`: the whole answer from the crate, then `result`, or the `SessionError` built from `error` as
/// `answer_error` (native/src/engine.rs) and `ghidra_session.SessionError` did. As the test's `outcome`.
fn binding_outcome(session: &hydra_client::Session, cmd: &str, request: &Value) -> Value {
    let rid = session.send(cmd, fields(request.clone())).unwrap();
    let message = session.wait(rid, None).unwrap();
    if truthy(message.get("ok").unwrap_or(&Value::Null)) {
        return json!(["ok", message["result"]]);
    }
    let error = message.get("error").cloned().unwrap_or_else(|| json!({}));
    let get = |key: &str| error.get(key).cloned().unwrap_or(Value::Null);
    let details = Some(get("details"))
        .filter(truthy)
        .unwrap_or_else(|| json!({}));
    let text = format!("{}: {}", py_str(&get("code")), py_str(&get("message")));
    json!([
        "error",
        get("code"),
        get("message"),
        details,
        get("trace"),
        text
    ])
}

/// The crate's own `Session::call`, in the same form: what the exe sees.
fn crate_outcome(session: &hydra_client::Session, cmd: &str, request: &Value) -> Value {
    match session.call(cmd, fields(request.clone()), None) {
        Ok(result) => json!(["ok", result]),
        Err(Error::Session(e)) => {
            let text = e.to_string();
            json!(["error", e.code, e.message, e.details, e.trace, text])
        }
        Err(other) => panic!("{cmd}: not a SessionError: {other:?}"),
    }
}

/// A daemon that answers with the library run's own lines (`"@ID@"` replaced by the request's id).
fn script_daemon(script: &Value) -> Daemon {
    let answers = script["answers"].clone();
    Daemon::new(move |m| {
        let id = m["id"].to_string();
        answers[m["cmd"].as_str().unwrap()]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| Line::Raw(line.as_str().unwrap().replace("\"@ID@\"", &id)))
            .collect()
    })
}

/// `Parity.test_values_errors_and_the_hello_agree` with OUTCOME as the native side, over SCRIPT; SKIP names calls left out.
fn values_errors_and_hello_agree(
    script: &str,
    outcome: fn(&hydra_client::Session, &str, &Value) -> Value,
    skip: &[&str],
) {
    let value = fixture("engine_client");
    let script = &value["scripts"][script];
    let daemon = script_daemon(script);
    let session = connect(&daemon).unwrap();
    assert_eq!(
        py_dumps(session.hello()),
        script["hello_text"].as_str().unwrap()
    );
    assert_eq!(keys(session.hello()), keys(&script["hello"]));
    assert_eq!(json!(session.protocol()), script["protocol"]);
    let mut compared = 0;
    for call in script["outcomes"].as_array().unwrap() {
        let cmd = call["cmd"].as_str().unwrap();
        if skip.contains(&cmd) {
            continue;
        }
        let found = outcome(&session, cmd, &call["fields"]);
        assert_eq!(
            py_dumps(&found),
            call["text"].as_str().unwrap(),
            "{cmd} {}",
            call["fields"]
        );
        compared += 1;
    }
    assert!(compared > 0);
    // `last_ms`: the binding's `msg.get("ms", 0)` of the last answer, which (the script's last call) is a `get`
    let rid = session.send("get", Map::new()).unwrap();
    assert_eq!(
        session
            .wait(rid, None)
            .unwrap()
            .get("ms")
            .cloned()
            .unwrap_or(json!(0)),
        script["last_ms"]
    );
}

#[test]
fn values_errors_and_the_hello_agree_with_the_library() {
    values_errors_and_hello_agree("without_big", binding_outcome, &[]);
}

#[test]
fn the_crates_call_agrees_with_the_library_on_values_and_engine_errors() {
    values_errors_and_hello_agree("without_big", crate_outcome, &["bare"]);
}

#[test]
#[ignore = "mismatch: an ok:false answer with an empty error object: the library gives code None, message None, str 'None: None'; Session::call gives 'failed', '', 'failed: '"]
fn the_crates_call_agrees_with_the_library_on_an_empty_error() {
    values_errors_and_hello_agree("without_big", crate_outcome, &["get", "fail"]);
}

#[test]
#[ignore = "mismatch: the result's 2**70 is read as the float 1.1805916207174113e+21 (serde_json without arbitrary_precision); the library keeps the int"]
fn values_errors_and_the_hello_agree_with_the_library_as_in_the_test() {
    values_errors_and_hello_agree("with_big", binding_outcome, &[]);
}

#[test]
fn deadlines_agree_with_the_library() {
    let value = fixture("engine_client");
    for case in value["deadlines"].as_array().unwrap() {
        let deadline = case["deadline"].as_f64().unwrap();
        let daemon = Daemon::new(|_| Vec::new());
        let session = connect(&daemon).unwrap();
        let Err(Error::Session(e)) = session.call("hang", Map::new(), Some(deadline)) else {
            panic!("{deadline}: no deadline error")
        };
        let want = &case["outcome"];
        let text = e.to_string();
        assert_eq!(
            (
                json!(e.code),
                json!(e.message),
                e.trace.clone().unwrap_or(Value::Null),
                json!(text)
            ),
            (
                want[1].clone(),
                want[2].clone(),
                want[4].clone(),
                want[5].clone()
            ),
            "{deadline}"
        );
        assert_eq!(keys(&e.details), keys(&want[3]));
        assert_eq!(
            (&e.details["target"], &e.details["cancelId"]),
            (&want[3]["target"], &want[3]["cancelId"])
        );
        assert_eq!(
            e.details["deadlineS"].as_f64(),
            want[3]["deadlineS"].as_f64()
        );
        if case["deadline"].is_f64() {
            // the whole outcome, as Python wrote it (an int deadline came back as the int: the binding's, see above)
            let found = json!(["error", e.code, e.message, e.details, e.trace, text]);
            assert_eq!(py_dumps(&found), case["text"].as_str().unwrap());
        }
    }
}

#[test]
fn an_incompatible_engine_is_refused_with_the_librarys_words() {
    let value = fixture("engine_client");
    for case in value["incompatible"].as_array().unwrap() {
        let daemon = Daemon::with_hello(daemon::echo, case["hello"].clone());
        let Err(Error::Session(e)) = connect(&daemon) else {
            panic!("{}: not refused", case["hello"])
        };
        let want = &case["outcome"];
        assert_eq!(want[0], "IncompatibleError");
        assert_eq!(
            (json!(e.code), json!(e.message)),
            (want[1].clone(), want[2].clone())
        );
    }
}
