//! Captures of a runtime session (`runtime_capture.py`): a window of the session's durable event log, the host's file-based
//! readers, and the summary a stop seals from the log window and each probe's own counter of how often it fired.

use crate::error::{Result, RunnerError};
use crate::mailbox;
use crate::py;
use hy_store::events::{finite, iter_records, read_events, verify_log};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

pub const CAPTURES: &str = "captures";
/// Counters whose change over a window matters to coverage.
pub const DELTA_KEYS: [&str; 6] = ["messages", "clipped", "recorded", "log_failed", "log_full_dropped", "ring_evicted"];
/// Limitation codes that bound what a capture covers (`evidence.LIMITATIONS` says the same).
const BOUNDING: [&str; 8] = [
    "hit_limit_reached",
    "sampled",
    "payload_clipped",
    "runtime:event_log_full",
    "runtime:event_log_write_failed",
    "runtime:events_missing",
    "runtime:counters_unavailable",
    "runtime:capture_open",
];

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

/// `window_counts`: per script, how many records of each event kind the log holds strictly inside the window.
fn window_counts(directory: &Path, from_sequence: i64, to_sequence: Option<i64>) -> Window {
    let mut window = Window::default();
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
        let message = record.get("message");
        let payload = message.and_then(|m| m.get("payload")).filter(|p| p.is_object());
        let named = |value: Option<&Value>| value.filter(|v| hy_store::config::py_truthy(v)).map(hy_store::config::py_str);
        let kind = named(payload.and_then(|p| p.get("event")))
            .or_else(|| named(message.and_then(|m| m.get("type"))))
            .unwrap_or_else(|| "other".to_owned());
        let script = record.get("script").map_or_else(|| "None".to_owned(), hy_store::config::py_str);
        *window.by_script.entry(script).or_default().entry(kind).or_default() += 1;
        window.events += 1;
        let truncated = message.and_then(|m| m.get("type")).and_then(Value::as_str) == Some("truncated");
        if truncated || message.and_then(|m| m.get("data_truncated")).is_some_and(hy_store::config::py_truthy) {
            window.clipped += 1;
        }
    }
    window
}

/// What the log holds of a window.
#[derive(Default)]
struct Window {
    by_script: HashMap<String, HashMap<String, i64>>,
    clipped: i64,
    events: i64,
}

/// `summarize`: the coverage and limitations of a closed capture, from the log window and the probes' own counters. The two are read
/// apart from the window's markers, so `complete` is exact for a quiet probe and a statement about the counters for a live one.
#[expect(clippy::too_many_arguments, reason = "Python's signature: the parts of one closed window, private to the capture stop")]
pub fn summarize(
    directory: &Path,
    session: &str,
    record: &Value,
    stop: &Value,
    hooks: &[Value],
    end_counters: &Map<String, Value>,
    totals: &Value,
    log: &Value,
) -> Value {
    use hy_store::config::py_truthy;
    let from_sequence = record.get("from_sequence").and_then(Value::as_i64).unwrap_or(0);
    let window = window_counts(directory, from_sequence, stop.get("n").and_then(Value::as_i64));
    let start = record.get("baseline").and_then(|b| b.get("counters"));
    let baseline_hooks = record.get("baseline").and_then(|b| b.get("hooks"));
    let mut delta = Map::new();
    let number = |value: Option<&Value>, key: &str| value.and_then(|t| t.get(key)).and_then(Value::as_i64).unwrap_or(0);
    for key in DELTA_KEYS {
        delta.insert(key.to_owned(), json!(number(Some(totals), key) - number(start, key)));
    }
    let change = |key: &str| delta.get(key).and_then(Value::as_i64).unwrap_or(0);
    let mut limits: BTreeSet<&str> = BTreeSet::from(["single_run"]);
    let no_counts = HashMap::new();
    let mut rows = Vec::with_capacity(hooks.len());
    for hook in hooks {
        let hook_id = hook.get("hook_id").and_then(Value::as_str).unwrap_or_default();
        let counted = window.by_script.get(hook_id).unwrap_or(&no_counts);
        let count = |kind: &str| counted.get(kind).copied().unwrap_or(0);
        let recorded = count("enter") + count("break");
        let sampled = hook.get("sampled").is_some_and(py_truthy);
        let mut row = hook.as_object().cloned().unwrap_or_default();
        row.insert("recorded".into(), json!(recorded));
        row.insert("samples".into(), json!(count("sample")));
        row.insert("returns".into(), json!(count("return")));
        let end = end_counters.get(hook_id).filter(|e| py_truthy(e));
        match end.and_then(|e| e.get("seen")).and_then(Value::as_i64) {
            Some(end_seen) => {
                let first = baseline_hooks.and_then(|b| b.get(hook_id)).and_then(|s| s.get("seen")).and_then(Value::as_i64).unwrap_or(0);
                let seen = end_seen - first;
                let lost = if sampled { 0 } else { (seen - recorded).max(0) };
                row.insert("seen".into(), json!(seen));
                row.insert("lost".into(), json!(lost));
                if lost != 0 {
                    let over = end_seen > hook.get("limit").and_then(Value::as_i64).unwrap_or(0);
                    limits.insert(if over { "hit_limit_reached" } else { "runtime:events_missing" });
                    row.insert("limit_reached".into(), json!(over));
                }
            }
            None => {
                row.insert("seen".into(), Value::Null);
                row.insert("lost".into(), Value::Null);
                row.insert(
                    "counters_unavailable".into(),
                    end.and_then(|e| e.get("unavailable")).cloned().unwrap_or_else(|| json!("no counters")),
                );
                limits.insert("runtime:counters_unavailable");
            }
        }
        if sampled {
            limits.insert("sampled");
        }
        rows.push(Value::Object(row));
    }
    if change("clipped") != 0 || window.clipped != 0 {
        limits.insert("payload_clipped");
    }
    if change("log_full_dropped") != 0 || log.get("full").is_some_and(py_truthy) {
        limits.insert("runtime:event_log_full");
    }
    if change("log_failed") != 0 {
        limits.insert("runtime:event_log_write_failed");
    }
    let bounding: Vec<&str> = limits.iter().copied().filter(|code| BOUNDING.contains(code)).collect();
    let coverage = if rows.is_empty() {
        json!({"status": "unknown", "reason": "no probe was installed during the capture"})
    } else if !bounding.is_empty() {
        json!({"status": "partial", "limitations": bounding})
    } else {
        json!({"status": "complete", "diagnostics": [
            format!("every event of {} installed probe(s) was recorded; code no probe watched is not covered", rows.len()),
            "counted against the probes' own counters, read apart from the window's markers: an event in flight at either edge of a probe that keeps firing can offset another"]})
    };
    if coverage["status"] == "unknown" {
        limits.insert("coverage_unknown");
    }
    let codes: Vec<&str> = limits.into_iter().collect();
    let start_hash = record.get("start_hash").and_then(Value::as_str).unwrap_or_default();
    let capture = format!("cap_{start_hash}");
    let subject = record.get("target").and_then(|t| t.get("exe_sha256")).cloned().unwrap_or_else(|| json!(""));
    let scripts: BTreeSet<String> = rows.iter().filter_map(|row| row.get("script_sha256")).map(hy_store::config::py_str).collect();
    let shown: Vec<Value> = rows
        .iter()
        .map(|row| {
            let kept: Map<String, Value> = ["module", "rva", "export", "kind", "limit", "script_sha256"]
                .iter()
                .map(|key| ((*key).to_owned(), row.get(*key).cloned().unwrap_or(Value::Null)))
                .collect();
            Value::Object(kept)
        })
        .collect();
    json!({"events_recorded": window.events, "hooks": rows, "counters": delta, "coverage": coverage, "limitations": codes,
        "log": {"head": log.get("head"), "records": log.get("records")},
        "evidence": {"from_capture": capture, "coverage": coverage, "limitations": codes, "subject_sha256": subject,
            "parameters": {"capture": capture, "session": session, "script_sha256": scripts, "hooks": shown}}})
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
    summary.retain(|key, _| key != "baseline"); // `Map::remove` would move the last key into its place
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
        let summary = summarize(directory, "s", &record, &stop, &[], &Map::new(), &log.counters_copy(), &log.head_info());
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

    /// A window of one probe: what its own counter saw against what the log holds.
    fn probe_summary(d: &Path, seen_start: i64, seen_end: i64, sampled: bool) -> Value {
        let log = EventLog::new(d, "s");
        let totals = log.counters_copy();
        let start = log.marker("capture_start", &json!({"name": "", "hooks": ["h"]}));
        log.record("h", &json!({"type": "send", "payload": {"event": "enter"}}));
        log.record("h", &json!({"type": "send", "payload": {"event": "return"}}));
        let stop = log.marker("capture_stop", &json!({"capture": "c"}));
        let record = json!({"from_sequence": start["n"], "start_hash": start["hash"], "target": {"exe_sha256": "ab"},
            "baseline": {"counters": totals, "hooks": {"h": {"seen": seen_start}}}});
        let hook = json!({"hook_id": "h", "kind": "observe", "module": "m", "rva": "0x10", "export": null, "limit": 2, "sampled": sampled, "script_sha256": "z"});
        let end = map(json!({"h": {"seen": seen_end}}));
        let out = summarize(d, "s", &record, &stop, &[hook], &end, &log.counters_copy(), &log.head_info());
        log.close();
        out
    }

    #[test]
    fn a_probe_counted_against_the_log_is_complete_or_says_what_bounds_it() {
        let complete = probe_summary(&dir("complete"), 0, 1, false);
        assert_eq!(complete["coverage"]["status"], "complete");
        assert_eq!(complete["hooks"][0]["recorded"], 1);
        assert_eq!(complete["hooks"][0]["returns"], 1);
        assert_eq!(complete["limitations"], json!(["single_run"]));
        assert_eq!(complete["evidence"]["parameters"]["script_sha256"], json!(["z"]));
        assert_eq!(complete["evidence"]["parameters"]["hooks"][0]["limit"], 2);
        let limited = probe_summary(&dir("limited"), 0, 5, false);
        assert_eq!(limited["coverage"], json!({"status": "partial", "limitations": ["hit_limit_reached"]}));
        assert_eq!(limited["hooks"][0]["lost"], 4);
        assert_eq!(limited["hooks"][0]["limit_reached"], true);
        let missing = probe_summary(&dir("missing"), 0, 2, false);
        assert_eq!(missing["coverage"]["limitations"], json!(["runtime:events_missing"]));
        assert_eq!(missing["hooks"][0]["limit_reached"], false);
        let sampled = probe_summary(&dir("sampled"), 0, 5, true);
        assert_eq!(sampled["coverage"]["limitations"], json!(["sampled"]));
        assert_eq!(sampled["hooks"][0]["lost"], 0);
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
