//! `tests/test_trace_native.py` ported byte-identically: `trace` in `hydralysis.exe` against the
//! Python server it replaced — the reply bytes and the engine requests must be equal. The case
//! tables are the mechanically transcribed oracle of the Python constructors (`trace_cases.json`),
//! run against the sentinel root `/SR` and substituted at runtime.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hy_test_harness::faketrace::{self, FakeTrace};
use hy_test_harness::host::{request_line, Pipe, INITIALIZE};
use hy_test_harness::oracle::substitute_value;
use hy_test_harness::recordings::{RecordedValue, Recording};
use hy_test_harness::testlib;
use hy_test_harness::workspace::Workspace;
use serde_json::{json, Value};

/// See `mcp_differential.rs`: the recordings were made with the stock-Ghidra variable set.
fn witness_process_environment() {
    if std::env::var_os("GHIDRA_INSTALL_DIR").is_none_or(|value| value.is_empty()) {
        std::env::set_var(
            "GHIDRA_INSTALL_DIR",
            r"C:\stock-ghidra-the-recordings-saw-set",
        );
    }
}

fn binary() -> PathBuf {
    hy_test_harness::host::exe_path()
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_hydralysis")))
}

/// The server's process id in a claim's author, and the creation time of a claim — the same
/// normalisation `run` applies in the ported `test_mcp_differential`, which this suite shared.
fn normalise(raw: &[u8]) -> Vec<u8> {
    let pid = regex::bytes::Regex::new(r"rusticre:[0-9]+").unwrap();
    let time = regex::bytes::Regex::new(r"[0-9]{4}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](?:\.[0-9]+)?(?:Z|\+00:00)").unwrap();
    let raw = pid.replace_all(raw, b"rusticre:<PID>".as_slice());
    time.replace_all(&raw, b"<TIME>".as_slice()).into_owned()
}

fn run(server: &mut Pipe, requests: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    for raw in requests {
        match server.ask(raw, Duration::from_secs(120)) {
            Ok(Some(reply)) => replies.push(normalise(&reply)),
            Ok(None) => replies.push(b"<closed>".to_vec()),
            Err(error) => panic!("the server did not answer: {error}"),
        }
    }
    replies
}

/// The oracle tables, sentinel-substituted. Python builds the tables per root; the substitution
/// reproduces the same strings.
fn table(name: &str, root: &Path) -> Vec<(String, Value)> {
    let mut data: Value =
        serde_json::from_str(include_str!("trace_cases.json")).expect("oracle parses");
    substitute_value(&mut data, root);
    data[name]
        .as_array()
        .expect("table is a list")
        .iter()
        .map(|row| (row[0].as_str().expect("label").to_owned(), row[1].clone()))
        .collect()
}

/// `fill`: `{root}` anywhere in the json dump of the arguments becomes the root with forward
/// slashes (exactly Python's string replace on the serialized form).
fn fill(arguments: &Value, root: &Path) -> Value {
    let text = serde_json::to_string(arguments).unwrap();
    let forward = root.to_string_lossy().replace('\\', "/");
    serde_json::from_str(&text.replace("{root}", &forward)).unwrap()
}

/// `write_segment`: crc32-prefixed json lines, as `trace_canon` writes them.
fn write_segment(path: &Path) {
    let mut bytes = Vec::new();
    for n in 0..3 {
        let body = hy_test_harness::pyjson::py_dumps(
            &json!({"kind": "core.marker", "n": n, "hash": format!("h{n}"), "source_id": "agent",
            "payload": {"buf": {"artifact": {"sha256": "x"}}, "n": n}}),
        );
        let crc = crc32fast::hash(body.as_bytes());
        bytes.extend_from_slice(format!("{crc:08x} ").as_bytes());
        bytes.extend_from_slice(body.as_bytes());
        bytes.push(b'\n');
    }
    std::fs::write(path, bytes).unwrap();
}

/// `write_events`: one json line per row, optionally with a sequence gap at GAP_AT.
fn write_events(path: &Path, count: usize, gap_at: Option<usize>) {
    let mut text = String::new();
    for n in 0..count {
        let skip = gap_at.is_some_and(|gap| n >= gap);
        let seq = n + if skip { 5 } else { 0 };
        text.push_str(&hy_test_harness::pyjson::py_dumps(
            &json!({"kind": "core.marker", "source_id": "s", "source_seq": seq,
            "producer_gen": 1, "clock_domain": "qpc", "t_mono_ns": 100 + n, "confidence": "exact"}),
        ));
        text.push('\n');
    }
    std::fs::write(path, text).unwrap();
}

/// `Rig`: one server, its workspace, its fake install and daemon. The paths are the same for each
/// server, so replies compare.
struct Rig {
    workspace: Workspace,
    state: PathBuf,
    daemon: Option<FakeTrace>,
}

impl Rig {
    fn new(
        recording: &mut Recording,
        root: &Path,
        daemon: bool,
        capabilities: Option<Value>,
    ) -> Self {
        // `Workspace(root)` rebuilds — wipes — the root first; everything else is written after.
        let workspace = Workspace::new(root.to_path_buf());
        let settings = faketrace::install(
            &root.join("install"),
            &testlib::release(),
            testlib::protocol(),
            &testlib::client_version(),
            capabilities.clone(),
        );
        let data = root.join("data");
        let settings_json: Value = settings
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect::<serde_json::Map<_, _>>()
            .into();
        std::fs::write(
            data.join("backend.json"),
            hy_test_harness::pyjson::py_dumps(&settings_json),
        )
        .unwrap();
        let state = data.join("hydra").join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(root.join("bad.toml"), "[profile]\nid = 3\n").unwrap();
        write_segment(&root.join("agent.seg"));
        write_events(&root.join("clean.jsonl"), 3, None);
        write_events(&root.join("jump.jsonl"), 4, Some(2));
        write_events(&root.join("many.jsonl"), 1203, None);
        std::fs::write(root.join("blank.jsonl"), b" \n\n").unwrap();
        std::fs::write(root.join("crash.dmp"), b"MDMP").unwrap();
        // the four outcomes `verify` keeps apart, as Python's `trace_canon` wrote them
        let segments = root.join("store").join("v1").join("segments");
        recording
            .tree("store", &segments, false)
            .expect("store tree in the recording");
        let daemon = if daemon {
            Some(FakeTrace::start(
                &state,
                Path::new(&settings[0].1),
                &testlib::release(),
                capabilities.unwrap_or_else(|| json!({"trace": 1})),
            ))
        } else {
            None
        };
        Self {
            workspace,
            state,
            daemon,
        }
    }

    fn env(&self) -> std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> {
        let mut env = self.workspace.environment();
        // env.pop("JAVA_HOME", None); env["HYDRA_TRACE_EXE"] = ""
        let java = std::ffi::OsString::from("JAVA_HOME");
        env.remove(&java);
        env.insert(
            std::ffi::OsString::from("HYDRA_TRACE_EXE"),
            std::ffi::OsString::from(""),
        );
        env
    }

    fn close(&self) {
        if let Some(daemon) = &self.daemon {
            daemon.close();
        }
    }
}

fn recording(case: &str, temp: &Path) -> Recording {
    let mut recording = Recording::new("test_trace_native", case).expect("recording");
    recording
        .relocate("FOLDER", temp.to_string_lossy().into_owned())
        .expect("relocate");
    recording
}

fn as_bytes_list(value: &RecordedValue) -> Vec<Vec<u8>> {
    value
        .as_list()
        .expect("a list")
        .iter()
        .map(|item| item.as_bytes().expect("bytes").to_vec())
        .collect()
}

fn as_call_dicts(value: &RecordedValue) -> Vec<String> {
    value
        .as_list()
        .expect("a list")
        .iter()
        .map(|item| {
            // strip_ids: json.dumps(call, sort_keys=True) — python's spaced separators
            let decoded = item.to_json_value().unwrap();
            hy_test_harness::pyjson::py_dumps_sorted(&decoded)
        })
        .collect()
}

type Replies = Vec<Vec<u8>>;
type Calls = Vec<String>;

/// `run_both`: Python's replies and engine calls (recorded), then the executable's.
fn run_both(
    case: &str,
    temp: &Path,
    listed: &[(String, Value)],
    capabilities: Option<Value>,
) -> (Replies, Replies, Calls, Calls) {
    let root = temp.join("w");
    let mut requests = vec![INITIALIZE.to_vec()];
    for (index, (_, arguments)) in listed.iter().enumerate() {
        requests.push(request_line(
            100 + index as i64,
            "trace",
            Some(&fill(arguments, &root)),
            false,
        ));
    }
    let mut recording = recording(case, temp);
    let reference = recording
        .reference("replies and calls", false)
        .expect("reference");
    let pair = reference.as_tuple().expect("the reference is a pair");
    let python_replies = as_bytes_list(&pair[0]);
    let python_calls = as_call_dicts(&pair[1]);
    let rig = Rig::new(&mut recording, &root, true, capabilities);
    let (native_replies, native_calls) = {
        let env = rig.env();
        let mut server =
            Pipe::spawn(&binary(), &["mcp"], Some(&env), &root).expect("the server starts");
        let replies = run(&mut server, &requests);
        server.close();
        let calls = faketrace::read_calls(&rig.state)
            .iter()
            .map(hy_test_harness::pyjson::py_dumps_sorted)
            .collect();
        (replies, calls)
    };
    rig.close();
    let _ = std::fs::remove_dir_all(&root);
    (python_replies, native_replies, python_calls, native_calls)
}

/// `assert_same`: equal replies but for IN_PROCESS labels, and the same engine calls.
fn assert_same(
    labels: &[String],
    python_replies: &[Vec<u8>],
    native_replies: &[Vec<u8>],
    python_calls: &[String],
    native_calls: &[String],
    in_process: &[&str],
) {
    let mut all_labels = vec!["initialize".to_owned()];
    all_labels.extend(labels.iter().cloned());
    for (label, left, right) in itertools_zip(&all_labels, python_replies, native_replies) {
        if in_process.contains(&label.as_str()) {
            assert!(windows_contains(left, b"tool_missing"), "{label}");
            assert!(!windows_contains(right, b"tool_missing"), "{label}");
            assert!(windows_contains(right, b"exit_code"), "{label}");
        }
    }
    let mismatches: Vec<(String, Vec<u8>, Vec<u8>)> =
        itertools_zip(&all_labels, python_replies, native_replies)
            .filter(|(label, left, right)| left != right && !in_process.contains(&label.as_str()))
            .map(|(label, left, right)| (label.clone(), left.clone(), right.clone()))
            .collect();
    if !mismatches.is_empty() {
        let report: Vec<String> = mismatches
            .iter()
            .take(12)
            .map(|(label, left, right)| {
                format!(
                    "{}\n  python: {:?}\n  native: {:?}",
                    label,
                    String::from_utf8_lossy(&left.iter().cloned().take(1500).collect::<Vec<_>>()),
                    String::from_utf8_lossy(&right.iter().cloned().take(1500).collect::<Vec<_>>())
                )
            })
            .collect();
        panic!(
            "{} of {} differ\n{}",
            mismatches.len(),
            labels.len(),
            report.join("\n")
        );
    }
    assert_eq!(
        python_calls, native_calls,
        "the engine must be asked the same"
    );
}

fn itertools_zip<'a>(
    labels: &'a [String],
    left: &'a [Vec<u8>],
    right: &'a [Vec<u8>],
) -> impl Iterator<Item = (&'a String, &'a Vec<u8>, &'a Vec<u8>)> {
    assert_eq!(
        labels.len(),
        left.len(),
        "strict zip: labels/replies length"
    );
    assert_eq!(
        labels.len(),
        right.len(),
        "strict zip: labels/replies length"
    );
    labels
        .iter()
        .zip(left.iter())
        .zip(right.iter())
        .map(|((l, a), b)| (l, a, b))
}

fn windows_contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn cases(root: &Path) -> Vec<(String, Value)> {
    table("cases", root)
}

struct Scratch {
    temp: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let temp = std::env::temp_dir().join(format!(
            "hydralysis-trace-native-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        Self { temp }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.temp);
    }
}

#[test]
fn every_action_with_no_python() {
    witness_process_environment();
    let scratch = Scratch::new("actions");
    let listed = cases(&scratch.temp.join("w"));
    let (py_r, nat_r, py_c, nat_c) = run_both(
        "Differential.test_every_action_with_no_python",
        &scratch.temp,
        &listed,
        None,
    );
    let labels: Vec<String> = listed.iter().map(|(label, _)| label.clone()).collect();
    assert_same(
        &labels,
        &py_r,
        &nat_r,
        &py_c,
        &nat_c,
        &[
            "offline export no tool",
            "offline rebuild no tool",
            "offline import no tool",
            "offline import stream no tool",
            "offline import dump no tool",
        ],
    );
    assert!(py_c.len() > 30, "the daemon was asked");
}

#[test]
fn the_report_builders_and_the_paired_diff_with_no_python() {
    witness_process_environment();
    let scratch = Scratch::new("reports");
    let listed = table("reports", &scratch.temp.join("w"));
    let (py_r, nat_r, py_c, nat_c) = run_both(
        "Differential.test_the_report_builders_and_the_paired_diff_with_no_python",
        &scratch.temp,
        &listed,
        None,
    );
    let labels: Vec<String> = listed.iter().map(|(label, _)| label.clone()).collect();
    assert_same(&labels, &py_r, &nat_r, &py_c, &nat_c, &[]);
    assert!(
        windows_contains(&nat_r[7], b"events_read"),
        "a report came back"
    );
}

#[test]
fn an_engine_without_the_capability() {
    witness_process_environment();
    let scratch = Scratch::new("nocap");
    let root = scratch.temp.join("w");
    let listed: Vec<(String, Value)> = vec![
        ("status".into(), json!({"action": "status"})),
        ("query".into(), json!({"action": "query", "session": "s1"})),
        ("bad action".into(), json!({"action": "explode"})),
    ];
    let _ = root;
    let (py_r, nat_r, py_c, nat_c) = run_both(
        "Differential.test_an_engine_without_the_capability",
        &scratch.temp,
        &listed,
        Some(json!({})),
    );
    // The offline line names what runs the verbs: hydra-trace.exe for Python, the built-in library for the native host.
    assert!(windows_contains(&py_r[1], b"hydra-trace.exe (not found)"));
    assert!(windows_contains(
        &nat_r[1],
        b"hydra-trace library of engine v12.3-hydra.6, in-process"
    ));
    assert!(windows_contains(&py_r[2], b"hydra-trace.exe (not found)"));
    assert!(windows_contains(
        &nat_r[2],
        b"hydra-trace library of engine v12.3-hydra.6, in-process"
    ));
    let truncate = |replies: &[Vec<u8>]| -> Vec<Vec<u8>> {
        let mut out = vec![replies[0].clone()];
        for reply in &replies[1..] {
            let at = reply
                .windows(b"offline".len())
                .position(|w| w == b"offline")
                .unwrap_or(reply.len());
            out.push(reply[..at].to_vec());
        }
        out
    };
    let py_t = truncate(&py_r);
    let nat_t = truncate(&nat_r);
    let labels: Vec<String> = listed.iter().map(|(label, _)| label.clone()).collect();
    assert_same(&labels, &py_t, &nat_t, &py_c, &nat_c, &[]);
    assert!(windows_contains(&nat_r[1], b"not_available"));
}

#[test]
fn what_a_worker_used_to_answer_with_no_python() {
    witness_process_environment();
    let scratch = Scratch::new("corners");
    let listed = table("corners", &scratch.temp.join("w"));
    let (py_r, nat_r, py_c, nat_c) = run_both(
        "Differential.test_what_a_worker_used_to_answer_with_no_python",
        &scratch.temp,
        &listed,
        None,
    );
    // REFUSED_HERE is empty in the Python source: every corner compares.
    let labels: Vec<String> = listed.iter().map(|(label, _)| label.clone()).collect();
    assert_same(&labels, &py_r, &nat_r, &py_c, &nat_c, &[]);
}

// ---- NoProcess: the server starts no process of its own (Windows process snapshot) -------------

#[test]
fn a_trace_session_against_a_running_daemon_starts_no_process() {
    if !cfg!(windows) {
        return;
    }
    witness_process_environment();
    let scratch = Scratch::new("noproc");
    let root = scratch.temp.join("w");
    let case = "NoProcess.test_a_trace_session_against_a_running_daemon_starts_no_process";
    let mut recording = recording(case, &scratch.temp);
    let rig = Rig::new(&mut recording, &root, true, None);
    let mut env = rig.env();
    env.insert(
        std::ffi::OsString::from("HYDRALYSIS_WORKER_IDLE_S"),
        std::ffi::OsString::from("60"),
    );
    let mut server =
        Pipe::spawn(&binary(), &["mcp"], Some(&env), &root).expect("the server starts");
    let initialize = server
        .ask(INITIALIZE, Duration::from_secs(120))
        .expect("answered")
        .expect("open");
    assert!(windows_contains(&initialize, b"\"result\""));
    for (index, (_, arguments)) in cases(&root).iter().enumerate() {
        let raw = request_line(
            index as i64 + 10,
            "trace",
            Some(&fill(arguments, &root)),
            false,
        );
        let reply = server
            .ask(&raw, Duration::from_secs(120))
            .expect("answered");
        assert!(reply.is_some(), "case {index}");
        assert!(
            hy_test_harness::processes::children_of(server.pid()).is_empty(),
            "case {index}"
        );
    }
    server.close();
    rig.close();
}

#[test]
fn with_no_daemon_the_launcher_answers_and_no_worker_starts() {
    if !cfg!(windows) {
        return;
    }
    witness_process_environment();
    let scratch = Scratch::new("nodaemon");
    let root = scratch.temp.join("w");
    let case = "NoProcess.test_with_no_daemon_the_launcher_answers_and_no_worker_starts";
    let mut recording = recording(case, &scratch.temp);
    let rig = Rig::new(&mut recording, &root, false, None);
    let env = rig.env();
    let mut server =
        Pipe::spawn(&binary(), &["mcp"], Some(&env), &root).expect("the server starts");
    let initialize = server
        .ask(INITIALIZE, Duration::from_secs(120))
        .expect("answered")
        .expect("open");
    assert!(windows_contains(&initialize, b"\"result\""));
    let raw = request_line(
        10,
        "trace",
        Some(&json!({"action": "start", "session": "s1"})),
        false,
    );
    let reply = server
        .ask(&raw, Duration::from_secs(120))
        .expect("answered")
        .expect("open");
    let first: Value = serde_json::from_slice(&reply).unwrap();
    let text = first["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        text.starts_with("OSError: ")
            || text.starts_with("RuntimeError: Hydra engine did not start: "),
        "the reply is the launcher's: {}",
        &text[..text.len().min(200)]
    );
    assert!(hy_test_harness::processes::children_of(server.pid()).is_empty());
    server.close();
    rig.close();
}
