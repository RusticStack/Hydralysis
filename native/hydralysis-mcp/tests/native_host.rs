//! `tests/test_native_host.py` ported: `hydralysis.exe` against the Python server it replaced, on
//! one world: `ghidra_run` here, `ghidra_query` in `query_native` (which uses this world's shape).
//!
//! `fakewire` puts the fake daemon behind the wire `hydra-client` speaks, so what runs is the
//! code a real daemon gets. Python's answers are the ones recorded at b8dd152.

use hy_test_harness::fakehydra;
use hy_test_harness::pyjson::py_dumps_sorted;
use serde_json::{json, Value};

#[path = "query_world.rs"]
mod query_world;
use query_world::{asked, calls_table, normal, old_engine_table, RunWorld};

macro_rules! world {
    () => {{
        if hy_test_harness::host::exe_path().is_none() {
            eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
            return;
        }
        RunWorld::new().expect("the world builds")
    }};
}

// ---- GhidraRunDifferential -----------------------------------------------------------------------------

#[test]
fn a_worker_saves_the_unsaved_view_first_on_both() {
    let mut world = world!();
    let arguments = json!({"script": "Names", "view": "alice"});
    let (error, native) = {
        let mut host = world.host().expect("host");
        RunWorld::native(&mut host, &arguments)
    };
    assert!(!error, "{native}");
    assert!(native.contains("view_saved=yes"), "{native}");
    let native_calls = world.calls();
    assert!(
        native_calls.iter().any(|command| command == "save"),
        "{native_calls:?}"
    );
    world.edit("alice", "Again");
    fakehydra::daemon().lock().unwrap().calls.clear();
    let mut recording =
        world.recording("GhidraRunDifferential.test_a_worker_saves_the_unsaved_view_first_on_both");
    let reference = recording
        .reference("the saving run", false)
        .expect("reference");
    let tuple = reference.as_tuple().expect("tuple");
    let python_calls: Vec<String> = tuple[2]
        .as_list()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert!(
        !tuple[0].as_bool().unwrap(),
        "{}",
        tuple[1].as_str().unwrap_or("")
    );
    assert_eq!(
        normal(tuple[1].as_str().unwrap(), &world.root).replace("Again", "Edited"),
        normal(&native, &world.root)
    );
    assert_eq!(python_calls, asked(&native_calls));
}

#[test]
fn every_reply_and_refusal_matches_the_python_server() {
    let mut world = world!();
    world.compare(
        "GhidraRunDifferential.test_every_reply_and_refusal_matches_the_python_server",
        &calls_table(),
    );
}

#[test]
fn an_engine_without_isolation_gets_the_same_answers() {
    let mut world = world!();
    fakehydra::daemon().lock().unwrap().hello_extra = json!({});
    *world.caps.lock().unwrap() = json!({});
    world.compare(
        "GhidraRunDifferential.test_an_engine_without_isolation_gets_the_same_answers",
        &old_engine_table(),
    );
}

#[test]
fn the_job_records_carry_the_same_fields() {
    let world = world!();
    let wanted = [
        "worker on a view with overlays",
        "readonly that changes something",
        "a script that fails",
    ];
    let calls: Vec<Value> = calls_table()
        .into_iter()
        .filter(|(label, _)| wanted.contains(label))
        .map(|(_, arguments)| arguments)
        .collect();
    {
        let mut host = world.host().expect("host");
        for arguments in &calls {
            RunWorld::native(&mut host, arguments);
        }
    }
    let native = world.records();
    // `seal`: the digest of the record, which holds the moving fields
    let moving = [
        "job_id",
        "started_at",
        "created_at",
        "finished_at",
        "duration_s",
        "program",
        "view_saves",
        "based_on",
        "seal",
    ];
    let mut recording =
        world.recording("GhidraRunDifferential.test_the_job_records_carry_the_same_fields");
    let reference = recording.reference("records", false).expect("records");
    let python = reference.as_list().expect("a list of records");
    assert_eq!(native.len(), python.len());
    for (mine, theirs) in native.iter().zip(python.iter()) {
        let theirs = theirs.as_dict().expect("a record");
        let mut their_keys: Vec<&str> = theirs.iter().filter_map(|(key, _)| key.as_str()).collect();
        let mut my_keys: Vec<&str> = mine
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        their_keys.sort();
        my_keys.sort();
        assert_eq!(their_keys, my_keys);
        for (key, their_value) in theirs {
            let key = key.as_str().unwrap();
            if moving.contains(&key) {
                continue;
            }
            assert_eq!(
                their_value.as_str().unwrap(),
                normal(&py_dumps_sorted(&mine[key]), &world.root),
                "{key}"
            );
        }
    }
}

// ---- GhidraRunStartsNoPython (win32-only in python; the snapshot is a stub elsewhere) ---------

#[test]
fn a_session_of_ghidra_run_starts_no_process_and_is_the_only_client() {
    let world = world!();
    let mut host = world.host().expect("host");
    let initialize = host.request(
        "initialize",
        Some(json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})),
        std::time::Duration::from_secs(30),
    );
    assert!(initialize
        .map(|reply| reply.windows(8).any(|w| w == b"\"result\""))
        .unwrap_or(false));
    assert!(hy_test_harness::processes::children_of(host.pid()).is_empty());
    world.wire.clear_commands();
    for (_label, arguments) in calls_table() {
        RunWorld::native(&mut host, &arguments);
        assert!(
            hy_test_harness::processes::children_of(host.pid()).is_empty(),
            "{_label}"
        );
    }
    let commands = world.wire.commands();
    assert!(commands.iter().any(|(_, command)| command == "script"));
    let clients: std::collections::HashSet<String> =
        commands.iter().map(|(client, _)| client.clone()).collect();
    assert_eq!(
        clients,
        std::collections::HashSet::from([format!("rusticre:{}", host.pid())])
    );
}

#[test]
fn with_no_daemon_the_launcher_answers_and_no_worker_starts() {
    // Starting a daemon is the Rust launcher's. On an install it cannot start, its refusal is the
    // reply, with no worker.
    let world = world!();
    world.wire.close();
    let mut host = world.host().expect("host");
    let reply = host.call(
        "ghidra_run",
        Some(json!({"target": "owned", "options": {"isolation": "global"}})),
    );
    assert!(
        reply["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("options.isolation"),
        "{reply}"
    );
    assert!(
        hy_test_harness::processes::children_of(host.pid()).is_empty(),
        "a refusal of the arguments needs no daemon"
    );
    let reply = host.call(
        "ghidra_run",
        Some(json!({"target": "owned", "script": "Names"})),
    );
    assert!(
        reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert!(
        hy_test_harness::processes::children_of(host.pid()).is_empty(),
        "no daemon is the launcher's, not a worker's"
    );
}
