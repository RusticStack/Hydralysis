//! Port of the `Session` class of tests/test_engine_client.py: the session core against a scripted loopback daemon.
//!
//! The Python test drove this crate through `hydralysis._native.Session` (pyo3, native/src/engine.rs). Each test here is one
//! of its tests, with the same script and assertions on what the crate does; where the binding added a thin conversion
//! (an `ok:false` answer to `call_raw` raising, the `last_ms` attribute) the test does it on the crate's answer as the binding
//! did. What was purely the binding (the GIL, Python value types, the exception classes) is listed in the report of the
//! parity lane and not here. Comparisons with Python itself (`json.dumps`, `ghidra_session.py`) are in
//! `python_parity_engine_client.rs`.

mod daemon;

use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use daemon::{Daemon, Event, Line, connect, eventually, fields, hello, keys};
use hydra_client::error::{Error, code};
use hydra_client::{ConnectOptions, Endpoint, Session};
use serde_json::{Map, Value, json};

fn none() -> Map<String, Value> {
    Map::new()
}

fn session_error(result: hydra_client::Result<impl std::fmt::Debug>) -> hydra_client::SessionError {
    match result {
        Err(Error::Session(e)) => e,
        other => panic!("not a SessionError: {other:?}"),
    }
}

#[test]
fn hello_is_the_result_in_the_engines_own_order_and_carries_the_labels() {
    let daemon = Daemon::echoing();
    let session = connect(&daemon).unwrap();
    assert_eq!(session.hello(), &hello());
    assert_eq!(keys(session.hello()), keys(&hello()));
    assert_eq!(session.protocol(), 3);
    let sent = &daemon.requests()[0];
    assert_eq!(
        (
            &sent["cmd"],
            &sent["token"],
            &sent["client"],
            &sent["harness"],
            &sent["protocol"],
            &sent["clientVersion"]
        ),
        (
            &json!("hello"),
            &json!("tok"),
            &json!("c"),
            &json!("h"),
            &json!(3),
            &json!("1.1.0")
        )
    );
    session.close();
}

#[test]
fn a_request_carries_its_fields_in_order_and_after_id_and_cmd() {
    // The byte-for-byte comparison with json.dumps is in python_parity_engine_client.rs; here the fields arrive whole.
    let daemon = Daemon::echoing();
    let session = connect(&daemon).unwrap();
    let request = fields(
        json!({"text": "café ☃ \u{1f600} \"q\" \\ \n\t\u{0}\u{7f}", "neg": -3, "f": 0.1, "big": 1e300,
                                "tiny": 1e-7, "t": true, "none": null, "list": [1, [2, 3], {"k": [null]}], "empty": {},
                                "nested": {"a": {"b": []}}}),
    );
    let echoed = session.call("probe", request.clone(), None).unwrap();
    let mut whole = Map::new();
    whole.insert("id".to_owned(), json!(2));
    whole.insert("cmd".to_owned(), json!("probe"));
    whole.extend(request);
    let whole = Value::Object(whole);
    assert_eq!(echoed["echo"], whole);
    assert_eq!(keys(&echoed["echo"]), keys(&whole));
    assert!(echoed["echo"]["f"].is_f64() && echoed["echo"]["neg"].is_i64());
}

#[test]
fn result_and_whole_answer() {
    let daemon = Daemon::new(|m| {
        vec![Line::Json(
            json!({"id": m["id"], "ok": true, "stale": ["p"], "ms": 7, "result": {"b": 1, "a": [1, 2.5, "x"]}}),
        )]
    });
    let session = connect(&daemon).unwrap();
    let result = session.call("go", none(), None).unwrap();
    assert_eq!(keys(&result), ["b", "a"]);
    let whole = session.call_raw("go", none(), None).unwrap().value;
    // `last_ms` / `last_response` were the binding's: `msg.get("ms", 0)` and the whole answer.
    assert_eq!(whole.get("ms").cloned().unwrap_or(json!(0)), json!(7));
    assert_eq!(
        (&whole["stale"], &whole["ms"], &whole["result"]["a"]),
        (&json!(["p"]), &json!(7), &json!([1, 2.5, "x"]))
    );
    assert!(whole["result"]["a"][0].is_i64() && whole["result"]["a"][1].is_f64());
}

#[test]
fn an_error_answer_becomes_session_error_with_the_whole_envelope() {
    let error = json!({"code": "busy", "message": "held", "details": {"holder": "x"}, "trace": "t", "retryAfterMs": 250,
                       "next": {"cmd": "status"}});
    let answer = error.clone();
    let daemon = Daemon::new(move |m| {
        vec![Line::Json(
            json!({"id": m["id"], "ok": false, "error": answer}),
        )]
    });
    let session = connect(&daemon).unwrap();
    let e = session_error(session.call("go", none(), None));
    assert_eq!(
        (
            e.code.as_str(),
            e.message.as_str(),
            &e.details,
            e.trace.as_ref(),
            e.to_string().as_str()
        ),
        (
            "busy",
            "held",
            &json!({"holder": "x"}),
            Some(&json!("t")),
            "busy: held"
        )
    );
    // `exc.error` / `last_response["error"]`: the whole envelope, from the whole answer
    let rid = session.send("go", none()).unwrap();
    let whole = session.wait(rid, None).unwrap();
    assert_eq!(whole["error"], error);
    assert_eq!(keys(&whole["error"]), keys(&error));
    // The binding's `call_raw` raised for ok:false; the crate's returns the whole answer, and the binding raised from it.
    let raw = session.call_raw("go", none(), None).unwrap().value;
    assert_eq!(raw["ok"], json!(false));
    assert_eq!(SessionErrorFrom::answer(&raw).code, "busy");
}

/// The binding's `answer_error` on an `ok:false` answer the crate returned whole.
struct SessionErrorFrom;

impl SessionErrorFrom {
    fn answer(response: &Value) -> hydra_client::SessionError {
        hydra_client::SessionError::from_error_object(response.get("error").unwrap_or(&Value::Null))
    }
}

#[test]
fn an_error_without_details_has_empty_details() {
    let daemon = Daemon::new(|m| {
        vec![Line::Json(
            json!({"id": m["id"], "ok": false, "error": {"code": "x", "message": "y"}}),
        )]
    });
    let session = connect(&daemon).unwrap();
    let e = session_error(session.call("go", none(), None));
    assert_eq!((&e.details, e.trace), (&json!({}), None));
}

#[test]
fn events_are_not_answers_and_reach_on_event_and_events() {
    let daemon = Daemon::new(|m| {
        vec![
            Line::Json(json!({"event": "progress", "message": "m", "progress": 1})),
            Line::Raw("not protocol".to_owned()),
            Line::Json(json!({"id": m["id"], "ok": true, "result": 1})),
        ]
    });
    let session = connect(&daemon).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let arrived = Event::default();
    let (into, set) = (Arc::clone(&seen), arrived.clone());
    session.set_event_handler(move |event| {
        into.lock().unwrap().push(event.clone());
        set.set();
    });
    assert_eq!(session.call("go", none(), None).unwrap(), json!(1));
    assert!(arrived.wait(Duration::from_secs(5)));
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [json!({"event": "progress", "message": "m", "progress": 1})]
    );
    assert_eq!(keys(&seen[0]), ["event", "message", "progress"]);
    assert_eq!(session.events(), seen);
}

#[test]
fn late_answers_and_interleaved_ids_are_routed_to_their_waiters() {
    let gate = Event::default();
    let held = gate.clone();
    let daemon = Daemon::new(move |m| {
        if m["cmd"] == "slow" {
            held.wait(Duration::from_secs(5));
        }
        vec![Line::Json(
            json!({"id": m["id"], "ok": true, "result": m["cmd"]}),
        )]
    });
    let session = connect(&daemon).unwrap();
    let slow = session.send("slow", none()).unwrap();
    let fast = session.send("fast", none()).unwrap();
    assert_eq!(session.wait(fast, None).unwrap()["result"], json!("fast"));
    gate.set();
    assert_eq!(session.wait(slow, None).unwrap()["result"], json!("slow"));
}

#[test]
fn a_deadline_sends_cancel_drops_the_late_answer_and_keeps_the_connection() {
    let release = Event::default();
    let held = release.clone();
    let daemon = Daemon::new(move |m| {
        if m["cmd"] == "hang" {
            held.wait(Duration::from_secs(10));
            return vec![Line::Json(
                json!({"id": m["id"], "ok": true, "result": "late"}),
            )];
        }
        if m["cmd"] == "cancel" {
            return vec![Line::Json(
                json!({"id": m["id"], "ok": true, "result": "cancelled"}),
            )];
        }
        vec![Line::Json(
            json!({"id": m["id"], "ok": true, "result": m["cmd"]}),
        )]
    });
    let session = connect(&daemon).unwrap();
    let start = Instant::now();
    let e = session_error(session.call("hang", none(), Some(0.3)));
    assert!(start.elapsed() < Duration::from_secs(3));
    let of = |cmd: &str| {
        daemon
            .requests()
            .into_iter()
            .filter(|r| r["cmd"] == cmd)
            .collect::<Vec<_>>()
    };
    let target = of("hang")[0]["id"].as_u64().unwrap();
    assert!(eventually(|| !of("cancel").is_empty()));
    let cancel = of("cancel")[0].clone();
    assert_eq!(e.code, "deadline_exceeded");
    assert_eq!(
        e.message,
        format!("no answer to request {target} within 0.3 s; cancel sent")
    );
    let details = json!({"deadlineS": 0.3, "target": target, "cancelId": cancel["id"]});
    assert_eq!(e.details, details);
    assert_eq!(keys(&e.details), keys(&details));
    assert_eq!(
        (&cancel["target"], &cancel["parallel"]),
        (&json!(target), &json!(true))
    );
    release.set(); // the late answer to `hang` and the answer to the cancel are read and dropped
    assert_eq!(session.call("after", none(), None).unwrap(), json!("after"));
    assert_eq!(
        session.call("again", none(), Some(5.0)).unwrap(),
        json!("again")
    );
}

#[test]
fn a_whole_deadline_is_reported_without_a_fraction_and_a_fraction_as_given() {
    // The Python test gave an int 1 (reported back as the int) and floats; the crate's deadline is always an f64, so the
    // int-versus-float type is the binding's. The text: `%g` in Python, the crate's own formatting here.
    let daemon = Daemon::new(|_| Vec::new());
    let session = connect(&daemon).unwrap();
    for (deadline, text) in [(1.0, "1"), (0.25, "0.25"), (1e-05 * 5000.0, "0.05")] {
        let e = session_error(session.call("hang", none(), Some(deadline)));
        assert_eq!(e.details["deadlineS"].as_f64(), Some(deadline));
        assert!(
            e.message.contains(&format!("within {text} s;")),
            "{}",
            e.message
        );
        if deadline == 1.0 {
            break; // a second is enough to show the whole form, as in the Python test
        }
    }
}

#[test]
fn a_bad_deadline_is_refused_before_anything_is_sent() {
    let daemon = Daemon::echoing();
    let session = connect(&daemon).unwrap();
    let sent = daemon.requests().len();
    // 0, -1 and nan of the Python test; True, "5" and [1] are not f64s, so they cannot reach the crate.
    for bad in [0.0, -1.0, f64::NAN] {
        for result in [
            session.call("go", none(), Some(bad)).map(|_| ()),
            session.call_raw("go", none(), Some(bad)).map(|_| ()),
        ] {
            match result {
                Err(Error::Invalid(message)) => {
                    assert!(
                        message.starts_with("deadline must be a positive number of seconds, not "),
                        "{message}"
                    );
                }
                other => panic!("{bad}: {other:?}"),
            }
        }
    }
    // `_check_deadline(None)` and `(2)` pass: the calls go out
    assert_eq!(daemon.requests().len(), sent);
    session.call("go", none(), None).unwrap();
    session.call("go", none(), Some(2.0)).unwrap();
    assert_eq!(daemon.requests().len(), sent + 2);
}

#[test]
fn the_connection_ending_raises_closed_for_a_waiter_and_marks_the_session() {
    let daemon = Daemon::echoing();
    let shared = daemon.shared();
    daemon.set_script(move |m| {
        if m["cmd"] == "die" {
            let dropping = Arc::clone(&shared);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(100));
                dropping.drop_all();
            });
            return Vec::new();
        }
        vec![Line::Json(json!({"id": m["id"], "ok": true, "result": 1}))]
    });
    let session = connect(&daemon).unwrap();
    let e = session_error(session.call("die", none(), None));
    assert_eq!(
        (e.code.as_str(), e.message.as_str()),
        (code::CLOSED, "the session connection ended")
    );
    assert!(session.is_closed());
    assert_eq!(session_error(session.wait(99, None)).code, "closed");
}

#[test]
fn close_wakes_a_waiter_and_later_sends_fail_with_an_io_error() {
    let daemon = Daemon::new(|_| Vec::new());
    let session = Arc::new(connect(&daemon).unwrap());
    let (tx, rx) = channel();
    let waiting = Arc::clone(&session);
    thread::spawn(move || {
        let _ = tx.send(waiting.call("hang", none(), None));
    });
    thread::sleep(Duration::from_millis(200));
    let started = Instant::now();
    session.close_ref();
    let outcome = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the waiter returned");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(session_error(outcome).code, "closed");
    assert!(session.is_closed());
    assert!(matches!(session.send("late", none()), Err(Error::Io(_))));
    session.close_ref(); // twice is fine
}

#[test]
fn many_threads_share_one_session() {
    let daemon = Daemon::echoing();
    let session = Arc::new(connect(&daemon).unwrap());
    let workers: Vec<_> = (0..8)
        .map(|n| {
            let session = Arc::clone(&session);
            thread::spawn(move || {
                (0..50)
                    .map(|i| {
                        session
                            .call("echo", fields(json!({"n": n, "i": i})), None)
                            .unwrap()["echo"]["n"]
                            == json!(n)
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let results: Vec<bool> = workers
        .into_iter()
        .flat_map(|w| w.join().unwrap())
        .collect();
    assert_eq!(results.len(), 400);
    assert!(results.iter().all(|r| *r));
    let ids: Vec<u64> = daemon
        .requests()
        .iter()
        .map(|r| r["id"].as_u64().unwrap())
        .collect();
    let unique: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(ids.len(), unique.len());
}

#[test]
fn send_request_with_abandon_drops_the_answer() {
    let daemon = Daemon::echoing();
    let session = connect(&daemon).unwrap();
    let rid = session
        .send_with(true, |rid| {
            format!("{{\"id\": {rid}, \"cmd\": \"quiet\", \"a\": 1}}")
        })
        .unwrap();
    let next = session.call("next", none(), None).unwrap();
    assert_eq!(next, json!({"echo": daemon.requests().last().unwrap()}));
    assert!(session.wait(rid, Some(0.2)).is_err());
}

#[test]
fn an_incompatible_engine_is_refused_with_both_versions_named() {
    let mut old = hello();
    old["protocol"] = json!(1);
    old["protocolMin"] = json!(1);
    old["protocolMax"] = json!(1);
    let mut newer = hello();
    newer["minClient"] = json!("9.0.0");
    for (hello, text) in [
        (old, "speaks protocol 1"),
        (newer, "requires a client of at least 9.0.0"),
    ] {
        let daemon = Daemon::with_hello(daemon::echo, hello);
        let e = session_error(connect(&daemon));
        assert_eq!(e.code, code::INCOMPATIBLE);
        assert!(e.message.contains(text), "{}", e.message);
    }
}

#[test]
fn a_dead_port_is_an_io_error_and_an_endpoint_without_a_port_an_endpoint_error() {
    let daemon = Daemon::echoing();
    let port = daemon.port();
    drop(daemon);
    let mut options = ConnectOptions::new("c", "h");
    options.hello_deadline = Some(2.0);
    let dead =
        Endpoint::from_value(json!({"host": "127.0.0.1", "port": port, "token": "t"})).unwrap();
    assert!(matches!(
        Session::connect(dead, &options),
        Err(Error::Io(_))
    ));
    // the binding raised KeyError for an `Error::Endpoint`
    assert!(matches!(
        Endpoint::from_value(json!({"host": "127.0.0.1", "token": "t"})),
        Err(Error::Endpoint(_))
    ));
}

#[test]
fn a_silent_daemon_ends_the_hello_at_its_deadline() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut options = ConnectOptions::new("c", "h");
    options.hello_deadline = Some(0.4);
    let started = Instant::now();
    let endpoint =
        Endpoint::from_value(json!({"host": "127.0.0.1", "port": port, "token": "t"})).unwrap();
    let e = session_error(Session::connect(endpoint, &options));
    assert_eq!(e.code, code::DEADLINE_EXCEEDED);
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(listener);
}

#[test]
fn dropping_the_session_closes_it() {
    // `with connect(...) as session:` closed it on exit; a Rust session closes when dropped (or `close`d).
    let daemon = Daemon::echoing();
    {
        let session = connect(&daemon).unwrap();
        assert!(!session.is_closed());
    }
    assert!(eventually(|| daemon.ended() == 1));
    let session = connect(&daemon).unwrap();
    session.close_ref();
    assert!(session.is_closed());
}
