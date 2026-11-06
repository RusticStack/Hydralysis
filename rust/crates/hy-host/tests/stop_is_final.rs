//! A background job that outlives `backend action=stop` must not start the daemon again (the surviving-daemon defect).
//!
//! No engine is needed: the install is a folder that does not exist, so a connect that is let through ends in the launcher's
//! failure, and one that is refused ends in the stop's refusal before the launcher is asked. Its own test binary, because
//! `hy_engine::stops::mark_background` marks the whole process.

use std::time::Duration;

use hy_host::link::{INSTANCE, Link, state_dir};
use hy_query::session::Engine;
use serde_json::{Map, Value, json};

const REFUSAL: &str = "a background job does not start it again";

fn settings(root: &std::path::Path) -> Map<String, Value> {
    let install = root.join("no-engine-here");
    json!({"root": root.to_string_lossy(), "hydra_dir": install.to_string_lossy(), "hydra_allow_unpinned": true})
        .as_object()
        .cloned()
        .expect("an object")
}

#[test]
fn a_worker_does_not_start_the_daemon_after_a_stop_that_came_after_it_began() {
    let root = tempfile::tempdir().expect("a temporary root");
    let settings = settings(root.path());
    let state = state_dir(&settings);

    // A stop from before this worker began does not hold it back: it is let through to the launcher.
    hy_engine::stops::record(&state, INSTANCE).expect("an old stop");
    std::thread::sleep(Duration::from_millis(20));
    hy_engine::stops::mark_background();
    let before = Link::reader(&settings).call("status", &Map::new()).expect_err("there is no engine to start");
    assert!(!before.text.contains(REFUSAL), "a stop before the worker began refused it: {}", before.text);

    // The stop that ends the daemon while this worker still runs: the next connect is refused, and nothing is launched.
    std::thread::sleep(Duration::from_millis(20));
    hy_engine::stops::record(&state, INSTANCE).expect("the stop");
    let after = Link::reader(&settings).call("status", &Map::new()).expect_err("the stop is final for this worker");
    assert!(after.text.contains(REFUSAL), "a worker went on to the launcher after a stop: {}", after.text);
    assert_eq!(after.code, hy_host::link::NOT_CONNECTED);
    let writer = Link::writer(&settings, "k-view", true).call("close_project", &Map::new()).expect_err("refused too");
    assert!(writer.text.contains(REFUSAL), "a fresh writer link (settle's retire) went to the launcher: {}", writer.text);
}
