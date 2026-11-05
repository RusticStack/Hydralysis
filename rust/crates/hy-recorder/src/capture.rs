//! Captures of a runtime session (`runtime_capture.py`): a window of the session's durable event log, the host's file-based
//! readers, and the summary a stop seals. The native recorder serves no observe/break probe, so a summary has no hook rows and
//! its coverage is `unknown`, with the same reason Python gives a capture that had no probe.

use crate::error::{Result, RunnerError};
use crate::mailbox;
use crate::py;
use hy_store::events::{finite, iter_records, read_events, verify_log};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const CAPTURES: &str = "captures";
/// Counters whose change over a window matters to coverage.
pub const DELTA_KEYS: [&str; 6] = ["messages", "clipped", "recorded", "log_failed", "log_full_dropped", "ring_evicted"];

fn is_capture_id(selector: &str) -> bool {
    selector
        .strip_prefix("cap_")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// `_store`.
pub fn store(path: &Path, value: &Value) -> Result<()> {
    mailbox::write(path, &finite(value))
}

/// `_capture_name`.
pub fn capture_name(value: Option<&Value>) -> Result<String> {
    let name = value.filter(|v| hy_store::config::py_truthy(v)).map(hy_store::config::py_str).unwrap_or_default();
    let mut bytes = name.bytes();
    let good = match bytes.next() {
        None => true,
        Some(first) => {
            name.len() <= 40
                && (first.is_ascii_alphanumeric() || first == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        }
    };
    if good { Ok(name) } else { Err(RunnerError::value("name is 1..40 letters, digits, `_`, `.` or `-`")) }
}

/// `window_counts`: how many records the log holds strictly inside the window, and how many of them were clipped.
pub fn window_counts(directory: &Path, from_sequence: i64, to_sequence: Option<i64>) -> (i64, i64) {
    let (mut events, mut clipped) = (0, 0);
    for step in iter_records(&directory.join("events.log")) {
        let Ok(record) = step else {
            break;
        };
        let n = record.get("n").and_then(Value::as_i64).unwrap_or(0);
        if n <= from_sequence {
            continue;
        }
        if to_sequence.is_some_and(|end| n >= end) {
            break;
        }
        if record.get("type").and_then(Value::as_str) != Some("event") {
            continue;
        }
        events += 1;
        let message = record.get("message");
        let truncated = message.and_then(|m| m.get("type")).and_then(Value::as_str) == Some("truncated");
        if truncated || message.and_then(|m| m.get("data_truncated")).is_some_and(hy_store::config::py_truthy) {
            clipped += 1;
        }
    }
    (events, clipped)
}

/// `summarize` of a capture with no hooks: the log window and what bounds it.
pub fn summarize(directory: &Path, session: &str, record: &Value, stop: &Value, totals: &Value, log: &Value) -> Value {
    let from_sequence = record.get("from_sequence").and_then(Value::as_i64).unwrap_or(0);
    let (events, clipped) = window_counts(directory, from_sequence, stop.get("n").and_then(Value::as_i64));
    let start = record.get("baseline").and_then(|b| b.get("counters"));
    let mut delta = Map::new();
    let number = |value: Option<&Value>, key: &str| value.and_then(|t| t.get(key)).and_then(Value::as_i64).unwrap_or(0);
    for key in DELTA_KEYS {
        delta.insert(key.to_owned(), json!(number(Some(totals), key) - number(start, key)));
    }
    let change = |key: &str| delta.get(key).and_then(Value::as_i64).unwrap_or(0);
    let mut limits: BTreeSet<&str> = BTreeSet::from(["single_run", "coverage_unknown"]);
    if change("clipped") != 0 || clipped != 0 {
        limits.insert("payload_clipped");
    }
    if change("log_full_dropped") != 0 || log.get("full").is_some_and(hy_store::config::py_truthy) {
        limits.insert("runtime:event_log_full");
    }
    if change("log_failed") != 0 {
        limits.insert("runtime:event_log_write_failed");
    }
    let coverage = json!({"status": "unknown", "reason": "no probe was installed during the capture"});
    let codes: Vec<&str> = limits.into_iter().collect();
    let start_hash = record.get("start_hash").and_then(Value::as_str).unwrap_or_default();
    let capture = format!("cap_{start_hash}");
    let subject = record.get("target").and_then(|t| t.get("exe_sha256")).cloned().unwrap_or_else(|| json!(""));
    json!({"events_recorded": events, "hooks": [], "counters": delta, "coverage": coverage, "limitations": codes,
        "log": {"head": log.get("head"), "records": log.get("records")},
        "evidence": {"from_capture": capture, "coverage": coverage, "limitations": codes, "subject_sha256": subject,
            "parameters": {"capture": capture, "session": session, "script_sha256": [], "hooks": []}}})
}

fn capture_files(folder: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("cap_") && n.ends_with(".json")))
        .collect();
    paths.sort();
    paths
}

/// `_find`: a capture record by id or name (the most recent of that name).
fn find(directory: &Path, selector: &str) -> Result<Value> {
    let folder = directory.join(CAPTURES);
    if is_capture_id(selector) {
        return mailbox::fetch(&folder.join(format!("{selector}.json")))?
            .ok_or_else(|| RunnerError::value(format!("this session has no capture {selector}")));
    }
    let mut found = Vec::new();
    for path in capture_files(&folder) {
        if let Some(record) = mailbox::fetch(&path)?
            && hy_store::config::py_truthy(&record)
            && (selector.is_empty() || record.get("name").and_then(Value::as_str) == Some(selector))
        {
            found.push(record);
        }
    }
    let sequence = |record: &Value| record.get("from_sequence").and_then(Value::as_i64).unwrap_or(0);
    // `max` keeps the first of equals in Python; the sequences are distinct within a log.
    found.into_iter().max_by_key(sequence).ok_or_else(|| {
        let named = if selector.is_empty() { String::new() } else { format!(" named {selector}") };
        RunnerError::value(format!("this session has no capture{named}"))
    })
}

/// `list_captures`.
pub fn list_captures(directory: &Path) -> Result<Value> {
    let mut rows = Vec::new();
    for path in capture_files(&directory.join(CAPTURES)) {
        let Some(record) = mailbox::fetch(&path)?.filter(hy_store::config::py_truthy) else {
            continue;
        };
        let mut row = Map::new();
        for key in ["capture", "name", "state", "from_sequence", "to_sequence", "started_ms"] {
            row.insert(key.to_owned(), record.get(key).cloned().unwrap_or(Value::Null));
        }
        row.insert("coverage".into(), record.get("coverage").and_then(|c| c.get("status")).cloned().unwrap_or(Value::Null));
        rows.push(Value::Object(row));
    }
    rows.sort_by_key(|row| row.get("from_sequence").and_then(Value::as_i64).unwrap_or(0));
    Ok(json!({"captures": rows}))
}

/// `read_capture`: a capture's summary and a page of its events, straight from the durable log.
pub fn read_capture(directory: &Path, args: &Map<String, Value>) -> Result<Value> {
    let record = find(directory, &py::text(args, "capture"))?;
    let from = record.get("from_sequence").and_then(Value::as_i64).unwrap_or(0);
    let limit = py::int_or(args, "limit", 40)?;
    let after = py::int_or(args, "after", from)?;
    if !(1..=200).contains(&limit) || after < from {
        return Err(RunnerError::value(format!("limit is 1..200; after is not before the capture's start ({from})")));
    }
    let upto = record.get("to_sequence").and_then(Value::as_i64).filter(|v| *v != 0).map(|v| v - 1);
    let page = read_events(directory, after, limit as usize, upto);
    let mut summary = record.as_object().cloned().unwrap_or_default();
    summary.remove("baseline");
    if record.get("state").and_then(Value::as_str) != Some("closed") {
        summary.insert("limitations".into(), json!(["runtime:capture_open", "single_run"]));
        summary.insert("coverage".into(), json!({"status": "partial", "limitations": ["runtime:capture_open"]}));
        summary.insert("note".into(), json!("the capture has not been stopped: events after its start are shown, but it has no seal"));
    }
    for (key, value) in page.as_object().into_iter().flatten() {
        summary.insert(key.clone(), value.clone());
    }
    Ok(Value::Object(summary))
}

/// `verify_capture`: walk the session's whole log; for a named capture also check its markers are the sealed ones.
pub fn verify_capture(directory: &Path, session: &str, args: &Map<String, Value>) -> Result<Value> {
    let selector = py::text(args, "capture");
    if selector.is_empty() {
        return Ok(verify_log(directory, session, None, &BTreeMap::new()));
    }
    let record = find(directory, &selector)?;
    let hash = |key: &str| record.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
    let mut expect = BTreeMap::new();
    expect.insert(record.get("from_sequence").and_then(Value::as_i64).unwrap_or(0), hash("start_hash"));
    if let Some(end) = record.get("to_sequence").and_then(Value::as_i64).filter(|v| *v != 0) {
        expect.insert(end, hash("end_hash"));
    }
    let result = verify_log(directory, session, None, &expect);
    let mut out = Map::new();
    out.insert("capture".into(), record.get("capture").cloned().unwrap_or(Value::Null));
    out.insert("state".into(), record.get("state").cloned().unwrap_or(Value::Null));
    for (key, value) in result.as_object().into_iter().flatten() {
        out.insert(key.clone(), value.clone());
    }
    Ok(Value::Object(out))
}

/// `capture_host_op`: the capture ops that need no worker (read, verify, list); None for the others.
pub fn host_op(directory: &Path, session: &str, args: &Map<String, Value>) -> Result<Option<Value>> {
    match py::text(args, "op").as_str() {
        "list" => list_captures(directory).map(Some),
        "read" => read_capture(directory, args).map(Some),
        "verify" => verify_capture(directory, session, args).map(Some),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hy_store::events::EventLog;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join("hy-recorder-capture").join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    /// A closed capture over a log with one event inside its window.
    fn closed(directory: &Path) -> Value {
        let log = EventLog::new(directory, "s");
        let totals = log.counters_copy();
        let start = log.marker("capture_start", &json!({"name": "win", "hooks": []}));
        log.record("script", &json!({"type": "send", "payload": {"event": "x"}}));
        let stop = log.marker("capture_stop", &json!({"capture": "c"}));
        let hash = start["hash"].as_str().unwrap();
        let record = json!({"version": 1, "capture": format!("cap_{hash}"), "name": "win", "session": "s", "state": "open",
            "from_sequence": start["n"], "start_hash": hash, "started_ms": start["t"], "target": {"pid": 1, "exe": "x", "exe_sha256": "ab"},
            "hooks_at_start": [], "baseline": {"counters": totals, "hooks": {}}});
        let summary = summarize(directory, "s", &record, &stop, &log.counters_copy(), &log.head_info());
        let mut out = record.as_object().cloned().unwrap();
        out.extend(summary.as_object().cloned().unwrap());
        out.insert("state".into(), json!("closed"));
        out.insert("to_sequence".into(), stop["n"].clone());
        out.insert("end_hash".into(), stop["hash"].clone());
        out.insert("ended_ms".into(), stop["t"].clone());
        let out = Value::Object(out);
        store(&directory.join(CAPTURES).join(format!("{}.json", out["capture"].as_str().unwrap())), &out).unwrap();
        log.close();
        out
    }

    // CaptureTests of tests/test_runtime_capture.py

    #[test]
    fn a_capture_without_probes_has_unknown_coverage_and_counts_its_window() {
        let d = dir("summary");
        let record = closed(&d);
        assert_eq!(record["events_recorded"], 1);
        assert_eq!(record["coverage"]["status"], "unknown");
        assert_eq!(record["coverage"]["reason"], "no probe was installed during the capture");
        assert_eq!(record["limitations"], json!(["coverage_unknown", "single_run"]));
        assert_eq!(record["evidence"]["from_capture"], record["capture"]);
        assert_eq!(record["evidence"]["subject_sha256"], "ab");
    }

    #[test]
    fn captures_are_listed_read_and_verified_from_the_files_alone() {
        let d = dir("read");
        let record = closed(&d);
        let listed = list_captures(&d).unwrap();
        assert_eq!(listed["captures"][0]["capture"], record["capture"]);
        assert_eq!(listed["captures"][0]["coverage"], "unknown");
        let read = read_capture(&d, &map(json!({"capture": "win"}))).unwrap();
        assert_eq!(read["state"], "closed");
        assert!(read.get("baseline").is_none());
        assert_eq!(read["events"].as_array().unwrap().len(), 1);
        let verified = verify_capture(&d, "s", &map(json!({"capture": record["capture"]}))).unwrap();
        assert_eq!(verified["ok"], true);
        assert_eq!(verified["state"], "closed");
        assert_eq!(verify_capture(&d, "s", &Map::new()).unwrap()["ok"], true);
    }

    #[test]
    fn refusals_say_what_is_missing() {
        let d = dir("refuse");
        assert_eq!(read_capture(&d, &Map::new()).unwrap_err().message, "this session has no capture");
        assert_eq!(read_capture(&d, &map(json!({"capture": "w"}))).unwrap_err().message, "this session has no capture named w");
        let id = format!("cap_{}", "a".repeat(64));
        assert_eq!(read_capture(&d, &map(json!({"capture": id}))).unwrap_err().message, format!("this session has no capture {id}"));
        closed(&d);
        assert!(read_capture(&d, &map(json!({"limit": 0}))).unwrap_err().message.starts_with("limit is 1..200; after is not before"));
    }

    #[test]
    fn an_open_capture_says_so_when_read() {
        let d = dir("open");
        let record =
            json!({"capture": format!("cap_{}", "b".repeat(64)), "name": "", "state": "open", "from_sequence": 0, "start_hash": "b"});
        store(&d.join(CAPTURES).join(format!("cap_{}.json", "b".repeat(64))), &record).unwrap();
        let read = read_capture(&d, &Map::new()).unwrap();
        assert_eq!(read["coverage"]["status"], "partial");
        assert_eq!(read["limitations"], json!(["runtime:capture_open", "single_run"]));
    }

    #[test]
    fn names_are_bounded() {
        assert_eq!(capture_name(None).unwrap(), "");
        assert_eq!(capture_name(Some(&json!("a.b-c_1"))).unwrap(), "a.b-c_1");
        assert!(capture_name(Some(&json!(".a"))).is_err());
        assert!(capture_name(Some(&json!("a".repeat(41)))).is_err());
    }
}
