//! `_offline`: the files of a trace store with no engine connection: `verify` here, the other verbs through the vendored
//! `hydra-trace` library in this process (or a `hydra-trace.exe` that `HYDRA_TRACE_EXE` names).
//!
//! An import whose input is damaged goes to Python, which words the damage ([`Stop::Delegate`]); the rest answers here.

use super::{
    MAX_IMPORT_BYTES, MAX_IMPORT_EVENTS, Step, Stop, TraceTool, checked_session, event_schema, find_tool, lost_producers, present, strings,
    text_of,
};
use crate::canon::canonical_bytes;
use crate::jsonl::read_jsonl;
use crate::reports::truthy;
use crate::wire::{genesis_hash, hex};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const OFFLINE_VERBS: [&str; 4] = ["import", "rebuild", "export", "verify"];
/// `run_tool`'s bound on what is kept of the tool's output, in characters.
const STDOUT_KEPT: usize = 8000;
const STDERR_KEPT: usize = 2000;
const DEFAULT_TIMEOUT_S: i64 = 600;
const STREAM_TIMEOUT_S: i64 = 3600;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `str(Path(text))`: the separators the platform writes, no doubled ones, no trailing one.
fn py_path(text: &str) -> PathBuf {
    if text.is_empty() { PathBuf::from(".") } else { Path::new(text).components().collect() }
}

fn shown(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The reply fields of one finished `hydra-trace` run.
#[derive(Debug, Clone)]
struct Ran {
    verb: String,
    exit_code: i64,
    stdout: String,
    stderr: String,
}

impl Ran {
    fn ok(&self) -> bool {
        self.exit_code == 0
    }

    /// `{verb, exit_code, stdout, stderr, ok}`, the dict `run_tool` answers.
    fn into_fields(self) -> Map<String, Value> {
        let ok = self.ok();
        let fields = [
            ("verb", Value::String(self.verb)),
            ("exit_code", json!(self.exit_code)),
            ("stdout", Value::String(self.stdout)),
            ("stderr", Value::String(self.stderr)),
            ("ok", Value::Bool(ok)),
        ];
        fields.into_iter().map(|(key, value)| (key.to_string(), value)).collect()
    }

    /// `**{k: ran[k] for k in ("ok", "exit_code", "stderr")}`.
    fn outcome_into(self, out: &mut Map<String, Value>) {
        out.insert("ok".into(), Value::Bool(self.ok()));
        out.insert("exit_code".into(), json!(self.exit_code));
        out.insert("stderr".into(), Value::String(self.stderr));
    }

    /// `_tool_json`: the last line of the output that is a JSON object, else `{}`.
    fn report(&self) -> Value {
        self.stdout
            .lines()
            .rev()
            .find_map(|line| serde_json::from_str::<Value>(line).ok().filter(Value::is_object))
            .unwrap_or_else(|| json!({}))
    }
}

fn tail(bytes: &[u8], keep: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let count = text.chars().count();
    text.chars().skip(count.saturating_sub(keep)).collect()
}

fn drain(mut source: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        // What was read before a failure is what the tool said.
        let _ = source.read_to_end(&mut bytes);
        bytes
    })
}

fn timed_out(verb: &str, timeout_s: i64) -> Stop {
    Stop::Answer(json!({"error": "tool_timeout", "message": format!("hydra-trace {verb} ran over {timeout_s}s and was stopped")}))
}

/// `run_tool`: one verb of `hydra-trace`, stopped at TIMEOUT_S.
fn run_tool(tool: &TraceTool, verb: &str, arguments: &[String], timeout_s: i64) -> Step<Ran> {
    match tool {
        TraceTool::Library => run_library(verb, arguments, timeout_s),
        TraceTool::Exe(path) => run_exe(path, verb, arguments, timeout_s),
    }
}

/// Removes this thread's cancel check when the call ends, however it ends.
struct CancelGuard;

impl Drop for CancelGuard {
    fn drop(&mut self) {
        hydra_trace::cancel::set(None);
    }
}

/// The verb through `hydra_trace::tool::run` on this thread: the same arguments, output and exit code as the executable.
/// TIMEOUT_S is a cooperative deadline: `import` stops before its next chunk and `export` between its units of work, each
/// leaving what a stopped run leaves; `rebuild` and `verify` have no cancel point and run to the end.
fn run_library(verb: &str, arguments: &[String], timeout_s: i64) -> Step<Ran> {
    let deadline = Instant::now() + Duration::from_secs(u64::try_from(timeout_s).unwrap_or(0));
    let stopped = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stopped);
    hydra_trace::cancel::set(Some(Box::new(move || {
        let over = Instant::now() >= deadline;
        if over {
            flag.store(true, Ordering::Relaxed);
        }
        over
    })));
    let _guard = CancelGuard;
    let mut args = Vec::with_capacity(arguments.len() + 1);
    args.push(verb.to_string());
    args.extend_from_slice(arguments);
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    // A panic in the library ends this verb, not the host: it answers as the executable's crash would, exit code 101.
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hydra_trace::tool::run(&args, &mut stdout, &mut stderr)));
    let exit_code = match ran {
        Ok(code) => i64::from(code),
        Err(panic) => {
            let what = panic.downcast_ref::<&str>().map(|text| (*text).to_string()).or_else(|| panic.downcast_ref::<String>().cloned());
            stderr.extend(format!("hydra-trace panicked: {}\n", what.unwrap_or_default()).into_bytes());
            101
        }
    };
    if exit_code != 0 && stopped.load(Ordering::Relaxed) {
        return Err(timed_out(verb, timeout_s));
    }
    Ok(Ran { verb: verb.to_string(), exit_code, stdout: tail(&stdout, STDOUT_KEPT), stderr: tail(&stderr, STDERR_KEPT) })
}

/// The verb through the executable at TOOL, killed at TIMEOUT_S.
fn run_exe(tool: &Path, verb: &str, arguments: &[String], timeout_s: i64) -> Step<Ran> {
    let mut command = Command::new(tool);
    command.arg(verb).args(arguments).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, CREATE_NO_WINDOW);
    let mut child = command.spawn().map_err(|_| Stop::Delegate("a hydra-trace.exe that does not start"))?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(Stop::Delegate("a child without its pipes"));
    };
    let (stdout, stderr) = (drain(stdout), drain(stderr));
    let deadline = Instant::now() + Duration::from_secs(u64::try_from(timeout_s).unwrap_or(0));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                // Stopping it is all that can be done; a failure means it has already gone.
                let _ = child.kill();
                let _ = child.wait();
                return Err(timed_out(verb, timeout_s));
            }
        }
    };
    // Windows exit codes are unsigned, as Python shows them.
    let exit_code = status.code().map_or(-1, |code| i64::from(u32::from_ne_bytes(code.to_ne_bytes())));
    Ok(Ran {
        verb: verb.to_string(),
        exit_code,
        stdout: tail(&stdout.join().unwrap_or_default(), STDOUT_KEPT),
        stderr: tail(&stderr.join().unwrap_or_default(), STDERR_KEPT),
    })
}

/// A valid segment line: 8 lowercase hex digits of CRC-32, a space, a JSON object.
fn parse_line(line: &[u8]) -> Option<Map<String, Value>> {
    if line.len() < 10 || line[8] != b' ' || !line[..8].iter().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)) {
        return None;
    }
    let crc = u32::from_str_radix(std::str::from_utf8(&line[..8]).ok()?, 16).ok()?;
    if crc32fast::hash(&line[9..]) != crc {
        return None;
    }
    match serde_json::from_slice(&line[9..]) {
        Ok(Value::Object(record)) => Some(record),
        _ => None,
    }
}

/// `record_hash`: `None` when the record has no canonical form.
fn record_hash(record: &Map<String, Value>) -> Option<String> {
    let rest: Map<String, Value> =
        record.iter().filter(|(key, _)| key.as_str() != "hash").map(|(key, value)| (key.clone(), value.clone())).collect();
    canonical_bytes(&Value::Object(rest)).ok().map(|bytes| hex(&Sha256::digest(&bytes)))
}

/// What `trace_canon.scan` says of one segment.
#[derive(Debug, Clone, PartialEq)]
struct Scan {
    records: usize,
    valid_end: usize,
    size: usize,
    head: String,
    damage: Option<Value>,
}

impl Scan {
    /// empty, clean, torn_tail, corrupt or chain_break.
    fn outcome(&self) -> String {
        match self.damage.as_ref().and_then(|damage| damage.get("kind")).and_then(Value::as_str) {
            Some(kind) => kind.to_string(),
            None if self.size == 0 => "empty".to_string(),
            None => "clean".to_string(),
        }
    }
}

/// `trace_canon.scan`: the valid chained prefix of a segment, and why the scan stopped early if it did.
fn scan(data: &[u8], segment_id: &str) -> Scan {
    let mut out = Scan { records: 0, valid_end: 0, size: data.len(), head: genesis_hash(segment_id), damage: None };
    let (mut cursor, mut line_no) = (0usize, 0u64);
    while cursor < data.len() {
        let Some(found) = memchr::memchr(b'\n', &data[cursor..]) else {
            out.damage = Some(json!({"kind": "torn_tail", "offset": cursor, "bytes": data.len() - cursor}));
            return out;
        };
        let end = cursor + found;
        line_no += 1;
        let Some(record) = parse_line(&data[cursor..end]) else {
            out.damage = Some(if end + 1 >= data.len() {
                json!({"kind": "torn_tail", "offset": cursor, "bytes": data.len() - cursor})
            } else {
                json!({"kind": "corrupt", "offset": cursor, "line": line_no})
            });
            return out;
        };
        let number = record.get("n").cloned().unwrap_or(Value::Null);
        // `number != len(records)`: a float equal to it passes here, and fails the hash below as Python's does.
        #[expect(clippy::cast_precision_loss, reason = "the Python compares the two as numbers; a record count is far below 2^53")]
        if number.as_u64() != Some(out.records as u64) && number.as_f64() != Some(out.records as f64) {
            out.damage = Some(json!({"kind": "chain_break", "offset": cursor, "reason": "numbering"}));
            return out;
        }
        if record.get("prev").and_then(Value::as_str) != Some(out.head.as_str()) {
            out.damage = Some(json!({"kind": "chain_break", "offset": cursor, "n": number, "reason": "prev"}));
            return out;
        }
        let expected = record_hash(&record);
        let Some(head) = expected.filter(|hash| record.get("hash").and_then(Value::as_str) == Some(hash.as_str())) else {
            out.damage = Some(json!({"kind": "chain_break", "offset": cursor, "n": number, "reason": "hash"}));
            return out;
        };
        out.head = head;
        out.records += 1;
        cursor = end + 1;
        out.valid_end = cursor;
    }
    out
}

/// `offline_verify`: every `*.trace` segment under DIRECTORY, in path order.
fn verify(directory: &Path, segments: &[Value]) -> Step<Map<String, Value>> {
    if !directory.is_dir() {
        return Ok(as_map(json!({"outcome": "missing", "segments": [], "reason": format!("{} is not a folder", shown(directory))})));
    }
    let listed = std::fs::read_dir(directory).map_err(|_| Stop::Delegate("a store folder that cannot be listed"))?;
    let mut paths: Vec<PathBuf> = listed
        .filter_map(|entry| entry.ok().map(|found| found.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("trace")))
        .collect();
    paths.sort_by_key(|path| shown(path).to_lowercase());
    let mut rows = Vec::new();
    let mut outcomes = Vec::new();
    for path in paths {
        let stem = path.file_stem().map_or_else(String::new, |stem| stem.to_string_lossy().into_owned());
        if !segments.is_empty() && !segments.iter().any(|name| name.as_str() == Some(stem.as_str())) {
            continue;
        }
        let data = std::fs::read(&path).map_err(|_| Stop::Delegate("a segment that cannot be read"))?;
        let found = scan(&data, &stem);
        let outcome = found.outcome();
        rows.push(json!({
            "segment": stem, "outcome": outcome, "records": found.records, "valid_bytes": found.valid_end, "size": found.size, "head": found.head,
            "damage": found.damage,
        }));
        outcomes.push(outcome);
    }
    let worst = ["chain_break", "corrupt", "torn_tail"].iter().find(|kind| outcomes.iter().any(|outcome| outcome == *kind));
    let outcome = match worst {
        Some(kind) => *kind,
        None if outcomes.is_empty() => "missing",
        None if outcomes.iter().all(|outcome| outcome == "empty") => "empty",
        None => "clean",
    };
    Ok(as_map(json!({"outcome": outcome, "segments": rows})))
}

fn as_map(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn with_head(verb: &str, rest: Map<String, Value>) -> Value {
    let mut out = Map::new();
    out.insert("offline".into(), Value::Bool(true));
    out.insert("op".into(), Value::String(verb.to_string()));
    out.extend(rest);
    Value::Object(out)
}

/// A scratch folder that goes away with the call.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Step<Scratch> {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_nanos());
        let path = std::env::temp_dir().join(format!("hydralysis-trace-import-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&path).map_err(|_| Stop::Delegate("a scratch folder that cannot be made"))?;
        Ok(Scratch(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Best effort: what stays behind is in the temporary folder.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn import(options: &Map<String, Value>, tool: &TraceTool, store: &Path, name: &str) -> Step<Value> {
    let store = shown(store);
    let text = match present(options, "input").or_else(|| present(options, "file")) {
        Some(value) => text_of(value)?,
        None => String::new(),
    };
    let source = py_path(&text);
    let tool_args = |path: &Path| vec![store.clone(), name.to_string(), shown(path)];
    if source.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("dmp")) {
        let ran = run_tool(tool, "import", &tool_args(&source), DEFAULT_TIMEOUT_S)?;
        return Ok(with_head("import", ran.into_fields()));
    }
    let size = source.is_file().then(|| std::fs::metadata(&source).map_or(0, |found| found.len()));
    let too_large = size.is_some_and(|size| size > MAX_IMPORT_BYTES as u64);
    if options.get("stream").is_some_and(truthy) || too_large {
        let timeout_s = match options.get("timeout_s") {
            None => STREAM_TIMEOUT_S,
            Some(value) => value.as_i64().ok_or(Stop::Delegate("int() of a timeout_s that is not an integer"))?,
        };
        let ran = run_tool(tool, "import", &tool_args(&source), timeout_s)?;
        let report = ran.report();
        let found = |key: &str| report.get(key).cloned().unwrap_or(Value::Null);
        let outcome = report.get("outcome").cloned().unwrap_or_else(|| json!("failed"));
        let mut out = as_map(
            json!({"streamed": true, "imported": report.get("accepted").map_or(Some(0), Value::as_i64).ok_or(Stop::Delegate("an accepted count that is not an integer"))?}),
        );
        out.insert("outcome".into(), outcome.clone());
        out.insert("lines".into(), found("lines"));
        out.insert("report".into(), report.clone());
        if matches!(outcome.as_str(), Some("torn_tail" | "corrupt")) {
            out.insert("damage".into(), json!({"kind": outcome, "line": found("damage_line"), "reason": found("reason")}));
        }
        ran.outcome_into(&mut out);
        return Ok(with_head("import", out));
    }
    if size.is_none() {
        return Ok(with_head(
            "import",
            as_map(json!({"imported": 0, "outcome": "missing", "reason": format!("{} does not exist", shown(&source))})),
        ));
    }
    let data = std::fs::read(&source).map_err(|_| Stop::Delegate("an import file that cannot be read"))?;
    if data.iter().all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)) {
        return Ok(with_head("import", as_map(json!({"imported": 0, "outcome": "empty", "lines": 0}))));
    }
    const NOT_CLEAN: Stop = Stop::Delegate("an import line nested deeper than Python reads, or a schema it cannot judge");
    let read = read_jsonl(&data, MAX_IMPORT_EVENTS, event_schema()?).map_err(|_| NOT_CLEAN)?;
    let lost = lost_producers(&read.events).ok_or(NOT_CLEAN)?;
    let damage = read.damage.clone().unwrap_or(Value::Null);
    let outcome = damage.get("kind").cloned().unwrap_or_else(|| json!("clean"));
    if read.events.is_empty() {
        return Ok(with_head(
            "import",
            as_map(json!({"imported": 0, "outcome": outcome, "lines": read.lines, "damage": damage, "lost_producers": lost})),
        ));
    }
    let scratch = Scratch::new()?;
    let file = scratch.0.join("events.jsonl");
    let mut body = Vec::with_capacity(data.len());
    for event in &read.events {
        body.extend(canonical_bytes(event).map_err(|_| NOT_CLEAN)?);
        body.push(b'\n');
    }
    std::fs::write(&file, body).map_err(|_| Stop::Delegate("a scratch file that cannot be written"))?;
    let ran = run_tool(tool, "import", &tool_args(&file), DEFAULT_TIMEOUT_S)?;
    let imported = if ran.ok() { read.events.len() } else { 0 };
    let report = ran.report();
    let mut out = as_map(
        json!({"imported": imported, "report": report, "outcome": outcome, "lines": read.lines, "damage": damage, "lost_producers": lost}),
    );
    ran.outcome_into(&mut out);
    Ok(with_head("import", out))
}

/// `_offline`, with `options.session or session` in SESSION.
pub(super) fn run(action: &str, session: Option<&Value>, options: &Map<String, Value>, settings: &Value) -> Step<Value> {
    run_using(&find_tool(), action, session, options, settings)
}

/// [`run`] with the tool chosen by the caller.
fn run_using(tool: &TraceTool, action: &str, session: Option<&Value>, options: &Map<String, Value>, settings: &Value) -> Step<Value> {
    let store = match present(options, "store") {
        Some(value) => py_path(&text_of(value)?),
        None => py_path(settings.get("root").and_then(Value::as_str).unwrap_or(".")).join("traces"),
    };
    let verb = match present(options, "op") {
        Some(value) => text_of(value)?,
        None => action.to_string(),
    };
    if !OFFLINE_VERBS.contains(&verb.as_str()) {
        return Err(Stop::value_error(format!("offline op must be one of: {}", OFFLINE_VERBS.join(", "))));
    }
    let empty = Value::String(String::new());
    let chosen = present(options, "session")
        .or_else(|| session.filter(|value| truthy(value)))
        .or_else(|| present(options, "name"))
        .unwrap_or(&empty);
    let name = checked_session(Some(chosen), "options.session")?;
    if verb == "verify" {
        let segments = strings(options.get("segments"), "options.segments")?;
        let mut reply = verify(&store.join(name).join("segments"), &segments)?;
        if options.get("engine").is_some_and(truthy) {
            let ran = run_tool(tool, "verify", &[shown(&store), name.to_string()], DEFAULT_TIMEOUT_S)?;
            let report = ran.report();
            let mut engine = ran.into_fields();
            engine.insert("report".into(), report);
            reply.insert("engine".into(), Value::Object(engine));
        }
        return Ok(with_head("verify", reply));
    }
    if verb == "import" {
        return import(options, tool, &store, name);
    }
    let mut arguments = vec![shown(&store), name.to_string()];
    if verb == "export" {
        let Some(output) = present(options, "output").or_else(|| present(options, "out")) else {
            return Err(Stop::value_error("options.output (an export folder) is required for an offline export"));
        };
        arguments.push(text_of(output)?);
        if options.get("overwrite").is_some_and(truthy) {
            arguments.push("--overwrite".to_string());
        }
    }
    let ran = run_tool(tool, &verb, &arguments, DEFAULT_TIMEOUT_S)?;
    let report = ran.report();
    let mut out = Map::new();
    out.insert("report".into(), report);
    out.extend(ran.into_fields());
    Ok(with_head(&verb, out))
}

#[cfg(test)]
#[path = "action_offline_tests.rs"]
mod inprocess_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn event(n: i64) -> Value {
        json!({"kind": "core.marker", "source_id": "s", "source_seq": n, "producer_gen": 1, "clock_domain": "qpc", "t_mono_ns": 100 + n, "confidence": "exact"})
    }

    fn folder(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("hy-trace-offline-{name}-{}", std::process::id()));
        // A leftover from an earlier run is replaced.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("a scratch folder");
        path
    }

    fn segment(name: &str, count: i64) -> Vec<u8> {
        let mut head = genesis_hash(name);
        let mut out = Vec::new();
        for n in 0..count {
            let mut record = as_map(event(n));
            record.insert("n".into(), json!(n));
            record.insert("prev".into(), json!(head));
            head = record_hash(&record).expect("a canonical event");
            record.insert("hash".into(), json!(head));
            let body = canonical_bytes(&Value::Object(record)).expect("a canonical event");
            out.extend(format!("{:08x} ", crc32fast::hash(&body)).into_bytes());
            out.extend(body);
            out.push(b'\n');
        }
        out
    }

    // test_trace.test_verify_keeps_torn_corrupt_and_chain_break_apart
    #[test]
    fn verify_keeps_torn_corrupt_and_chain_break_apart() {
        let root = folder("verify");
        let good = segment("good", 3);
        std::fs::write(root.join("good.trace"), &good).unwrap();
        let mut torn = segment("torn", 3);
        torn.extend_from_slice(b"abcd");
        std::fs::write(root.join("torn.trace"), torn).unwrap();
        let mut flipped = segment("bad", 3);
        flipped[20] ^= 1;
        std::fs::write(root.join("bad.trace"), flipped).unwrap();
        std::fs::write(root.join("wrong.trace"), &good).unwrap();
        let reply = verify(&root, &[]).unwrap();
        let outcomes: Vec<(String, String)> = reply["segments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (row["segment"].as_str().unwrap().to_string(), row["outcome"].as_str().unwrap().to_string()))
            .collect();
        let want = [("bad", "corrupt"), ("good", "clean"), ("torn", "torn_tail"), ("wrong", "chain_break")];
        assert_eq!(outcomes, want.map(|(a, b)| (a.to_string(), b.to_string())));
        assert_eq!(reply["outcome"], json!("chain_break"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_empty_segment_and_a_missing_folder_are_their_own_outcomes() {
        assert_eq!(scan(b"", "x").outcome(), "empty");
        let reply = verify(Path::new("Z:/no/such/folder"), &[]).unwrap();
        assert_eq!(reply["outcome"], json!("missing"));
    }

    // test_trace.test_the_tool_verbs_need_the_engine_install no longer applies: the verbs run in-process (PORTING.md).
    #[test]
    fn a_verb_that_is_not_one_is_refused() {
        let failed = run("status", Some(&json!("s1")), &Map::new(), &json!({})).unwrap_err();
        assert_eq!(failed, Stop::value_error("offline op must be one of: import, rebuild, export, verify"));
    }

    #[test]
    fn the_last_json_object_is_the_report() {
        let ran = Ran { verb: "x".into(), exit_code: 0, stdout: "noise\n{\"a\":1}\n[1]\nmore".into(), stderr: String::new() };
        assert_eq!(ran.report(), json!({"a": 1}));
    }

    #[test]
    fn the_tail_counts_characters() {
        assert_eq!(tail("caf\u{e9}".as_bytes(), 2), "f\u{e9}");
    }
}
