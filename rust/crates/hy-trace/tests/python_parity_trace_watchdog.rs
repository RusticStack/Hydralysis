//! `hy_trace::stall::capture_stacks_value` (the answer the pyo3 binding `watchdog_capture_stacks` built) against the Python
//! `trace_watchdog.capture_stacks` (`rust/tests-data/python-parity/trace_watchdog.json`; replaces
//! `tests/test_trace_watchdog_native.py`).
//!
//! A live process's stacks cannot be recorded, so the fixture holds what does not depend on the run: the whole refusal of
//! a process that does not exist, the note, and the key order of a captured answer, thread and frame. The live capture is
//! made here on a sleeping `ping` (and in `stall::tests::test_captures_every_thread_without_stopping_the_target`).

#![cfg(windows)]

use hy_trace::stall::capture_stacks_value;
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/trace_watchdog.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], "trace_watchdog");
    document["value"].clone()
}

fn keys(value: &Value) -> Vec<String> {
    value.as_object().unwrap_or_else(|| panic!("an object: {value}")).keys().cloned().collect()
}

fn limits(value: &Value) -> (usize, usize) {
    let get = |k: &str| usize::try_from(value[k].as_u64().unwrap()).unwrap();
    (get("depth"), get("scan_bytes"))
}

/// test_a_missing_process_is_refused_in_both: the same state, keys in the same order and the same reason.
#[test]
fn a_missing_process_is_refused_as_python_refused_it() {
    let value = fixture();
    let (depth, scan_bytes) = limits(&value);
    let pid = u32::try_from(value["missing_pid"].as_u64().unwrap()).unwrap();
    let answer = capture_stacks_value(pid, depth, scan_bytes).unwrap();
    assert_eq!(keys(&answer), keys(&value["refused"]));
    assert_eq!(answer, value["refused"]);
}

/// test_the_same_threads_and_frames_of_a_sleeping_target / test_the_native_path_is_taken_and_the_target_lives, for what a
/// fixture can hold: the keys of the answer, of a captured thread and of a frame are Python's, in Python's order, the note
/// is Python's, and the target keeps running with its threads resumed.
#[test]
fn a_capture_has_pythons_keys_in_pythons_order() {
    let value = fixture();
    let (depth, scan_bytes) = limits(&value);
    let mut target =
        std::process::Command::new("ping").args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let answer = capture_stacks_value(target.id(), depth, scan_bytes);
    let again = capture_stacks_value(target.id(), depth, scan_bytes);
    let alive = target.try_wait().unwrap().is_none();
    let _ = target.kill();
    let _ = target.wait();
    let answer = answer.unwrap();
    let expected = &value["keys"];
    assert_eq!(answer["state"], "captured", "{answer}");
    assert_eq!(keys(&answer), keys_of(&expected["captured"]));
    assert_eq!(answer["note"], value["note"]);
    let threads = answer["threads"].as_array().unwrap();
    let thread = threads.iter().find(|t| t["state"] == "captured" && t["frames"].as_array().is_some_and(|f| !f.is_empty()));
    let thread = thread.unwrap_or_else(|| panic!("no captured thread with frames: {answer}"));
    assert_eq!(keys(thread), keys_of(&expected["thread"]));
    assert_eq!(keys(&thread["frames"][0]), keys_of(&expected["frame"]));
    let again = again.unwrap();
    assert_eq!(again["state"], "captured");
    assert!(again["threads"].as_array().unwrap().iter().filter(|t| t["state"] == "captured").all(|t| t["suspended_before"] == 0));
    assert!(alive, "the target died");
}

fn keys_of(list: &Value) -> Vec<String> {
    list.as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_owned()).collect()
}
