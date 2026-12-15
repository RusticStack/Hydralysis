//! `tests/test_host_concurrency.py`'s `KilledMidEdit`: a host killed holding the views lock
//! mid-edit does not block the next edit. The fake engine holds the edit's engine step — which
//! runs with the view's lock held — while the host process is killed; a survivor's edit of the
//! same view must then go through, with the killed edit recording nothing.
//!
//! The file's `AgentsTogether` class drives the real engine from a cold start; it is ported with
//! the real-engine wave (it skips in CI for want of the engine).

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

#[path = "query_world.rs"]
mod query_world;
use query_world::RunWorld;

/// `script_action`: the RusticQuery action a `script` call to the engine carries, or None.
fn script_action(fields: &Value) -> Option<String> {
    if fields.get("script").and_then(Value::as_str) != Some("RusticQuery.java") {
        return None;
    }
    let args = fields.get("args").and_then(Value::as_array)?;
    let body = args.first().and_then(Value::as_str)?;
    let owned;
    let body = if let Some(path) = body.strip_prefix('@') {
        owned = std::fs::read_to_string(path).ok()?;
        &owned
    } else {
        body
    };
    serde_json::from_str::<Value>(body)
        .ok()?
        .get("action")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

type Flag = Arc<(Mutex<bool>, Condvar)>;

fn flag() -> Flag {
    Arc::new((Mutex::new(false), Condvar::new()))
}

fn set(flag: &Flag) {
    let (lock, cvar) = &**flag;
    *lock.lock().unwrap() = true;
    cvar.notify_all();
}

fn wait(flag: &Flag, timeout_s: u64) -> bool {
    let (lock, cvar) = &**flag;
    let mut guard = lock.lock().unwrap();
    let deadline = Instant::now() + Duration::from_secs(timeout_s);
    while !*guard {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let (next, _) = cvar.wait_timeout(guard, left).unwrap();
        guard = next;
    }
    true
}

#[test]
fn a_host_killed_holding_the_views_lock_mid_edit_does_not_block_the_next_edit() {
    if hy_test_harness::host::exe_path().is_none() {
        eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
        return;
    }
    let world = RunWorld::new().expect("the world builds");
    let held = flag();
    let release = flag();
    {
        let held = held.clone();
        let release = release.clone();
        world.wire.before("script", move |fields| {
            if script_action(fields).as_deref() == Some("apply_overlays")
                && !*release.0.lock().unwrap()
            {
                set(&held);
                wait(&release, 120);
            }
        });
    }
    let edit = json!({"target": "owned", "action": "type_edit", "address": "0x140001000"});
    let options = json!({"source": "cited test evidence", "kind": "rename", "view": "killed", "expect_revision": 0});
    let arguments = |name: &str| {
        let mut opts = options.as_object().unwrap().clone();
        opts.insert("name".into(), json!(name));
        let mut args = edit.as_object().unwrap().clone();
        args.insert("options".into(), Value::Object(opts));
        Value::Object(args)
    };
    let mut doomed = world.host().expect("host");
    doomed.request(
        "initialize",
        Some(json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})),
        Duration::from_secs(30),
    );
    doomed.send_json(&json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                             "params": {"name": "ghidra_query", "arguments": arguments("Doomed")}}));
    assert!(wait(&held, 60), "the edit never reached its engine step");
    doomed.kill();
    set(&release);
    let mut survivor = world.host().expect("host");
    let reply = survivor.call("ghidra_query", Some(arguments("Survivor")));
    assert!(
        !reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    let text = reply["content"][0]["text"].as_str().unwrap_or("");
    let answer: Value = serde_json::from_str(text).unwrap_or_else(|_| panic!("not json: {text}"));
    assert_eq!(
        answer["revision"].as_i64(),
        Some(1),
        "the killed edit recorded nothing"
    );
    survivor.close();
}
