//! The live trace path with no Python process: `Runner` spawns the native worker, which injects the agent into a real x64 program,
//! arms probes, records and verifies the segment (`tests/test_trace_e2e.py`, the frameloop tests).
//!
//! `HY_RECORDER_FRAMELOOP` names a built frameloop.exe with its .map beside it (`tests/fixtures/trace_fixtures.py`:
//! `build_group("frameloop", dir, ("x64",))`). Unset, each test prints why and passes. The agent library is
//! `HYDRALYSIS_AGENT_DLL`, or `src/hydralysis/bin/hy_agent_dll.dll` as `tools/build_native.py` leaves it, copied beside the worker.
#![cfg(windows)]

use hy_query::proc::{identity, stop, terminate_tree};
use hy_recorder::Runner;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Once;
use std::time::{Duration, Instant};

const WORKER: &str = env!("CARGO_BIN_EXE_hy-recorder-worker");

fn fixture() -> Option<PathBuf> {
    match std::env::var_os("HY_RECORDER_FRAMELOOP") {
        Some(path) => Some(PathBuf::from(path)),
        None => {
            println!("skipped: HY_RECORDER_FRAMELOOP does not name a built frameloop.exe");
            None
        }
    }
}

/// The library beside the worker, unless the environment names one: one of the places the worker looks.
fn place_agent() {
    static PLACED: Once = Once::new();
    PLACED.call_once(|| {
        if std::env::var_os("HYDRALYSIS_AGENT_DLL").is_some() {
            return;
        }
        let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../src/hydralysis/bin/hy_agent_dll.dll");
        let beside = Path::new(WORKER).with_file_name("hy_agent_dll.dll");
        std::fs::copy(&built, &beside).unwrap_or_else(|e| panic!("{}: {e} (tools/build_native.py builds it)", built.display()));
    });
}

fn scratch(name: &str) -> PathBuf {
    let root = Path::new(WORKER).with_file_name("hy-recorder-tests").join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn map(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap()
}

fn rvas(exe: &Path) -> BTreeMap<String, u64> {
    let text = std::fs::read_to_string(exe.with_extension("map")).unwrap();
    let mut base = 0x1_4000_0000;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Preferred load address is ") {
            base = u64::from_str_radix(rest.trim(), 16).unwrap();
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[0].starts_with("0001:") && parts[1].starts_with("fx_") {
            out.insert(parts[1].to_owned(), u64::from_str_radix(parts[2], 16).unwrap() - base);
        }
    }
    out
}

fn probes(exe: &Path) -> Vec<Value> {
    let rvas = rvas(exe);
    let probe = |name: &str, function: &str, event: &str, expect_len: u32, field: &str, kind: &str| {
        json!({"name": name, "hook": name, "event": event, "module": "frameloop.exe", "rva": format!("{:#x}", rvas[function]), "expect_len": expect_len,
            "nargs": 1, "with_leave": false, "stack": 1, "required": true, "fields": [{"name": field, "type": kind, "source": "0"}], "const": {}})
    };
    vec![
        probe("frame-begin", "fx_frame_begin", "app.frame", 8, "frame", "u64"),
        probe("frame-end", "fx_frame_end", "app.frame", 10, "frame", "u64"),
        probe("stage-begin", "fx_phase_begin", "app.stage", 8, "stage", "u32"),
    ]
}

/// Stops the worker and the target of a test, whatever the test's outcome: nothing it started outlives it.
struct Started {
    runner: Runner,
    session: String,
    pid: u32,
    created_ms: i64,
    worker: (u32, i64),
    directory: PathBuf,
}

impl Drop for Started {
    fn drop(&mut self) {
        if identity(self.worker.0, self.worker.1) {
            let _ = stop(self.worker.0, self.worker.1);
        }
        if identity(self.pid, self.created_ms) {
            let _ = terminate_tree(self.pid);
        }
    }
}

impl Started {
    fn from_reply(runner: Runner, reply: &Value) -> Self {
        let session = reply["session"].as_str().unwrap().to_owned();
        let worker = (reply["worker"]["pid"].as_u64().unwrap() as u32, reply["worker"]["started_ms"].as_i64().unwrap());
        let (pid, created_ms) = (reply["pid"].as_u64().unwrap() as u32, reply["worker"]["target_created_ms"].as_i64().unwrap());
        let directory = Path::new(reply["log"].as_str().unwrap()).parent().unwrap().to_path_buf();
        Self { runner, session, pid, created_ms, worker, directory }
    }

    fn call(&self, action: &str, args: Value) -> Value {
        self.try_call(action, args).unwrap_or_else(|error| panic!("{action}: {error}"))
    }

    fn try_call(&self, action: &str, args: Value) -> Result<Value, hy_recorder::RunnerError> {
        let mut args = map(args);
        args.insert("session".into(), json!(self.session));
        args.insert("timeout_s".into(), json!(60));
        self.runner.call(action, &args)
    }

    fn alive(&self) -> bool {
        identity(self.pid, self.created_ms)
    }
}

fn spawn(name: &str, exe: &Path, argv: &[&str]) -> Started {
    spawn_lingering(name, exe, argv, 600)
}

fn spawn_lingering(name: &str, exe: &Path, argv: &[&str], linger_ms: u32) -> Started {
    place_agent();
    let root = scratch(name);
    let runner = Runner::new(&map(json!({"root": root.to_string_lossy()})), PathBuf::from(WORKER)).unwrap();
    let digest = hy_trace::wire::hex(&Sha256::digest(std::fs::read(exe).unwrap()));
    let args = json!({"exe": exe.to_string_lossy(), "sha256": digest, "argv": argv, "env": {"HYDRA_FX_LINGER_MS": linger_ms.to_string()}});
    let reply = runner.call("spawn", &map(args)).unwrap();
    assert_eq!(reply["state"], "spawn_paused");
    assert_eq!(reply["arch"], "x64");
    assert!(reply["worker"].get("ipc").is_none(), "the token stays in the worker's ready record");
    Started::from_reply(runner, &reply)
}

fn events(segment: &Path) -> Vec<Value> {
    std::fs::read_to_string(segment).unwrap().lines().map(|line| serde_json::from_str(&line[9..]).unwrap()).collect()
}

fn count(rows: &[Value], kind: &str) -> usize {
    rows.iter().filter(|row| row["kind"] == kind).count()
}

fn wait_until(what: &str, budget: Duration, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + budget;
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn capture_start(run: &Started, exe: &Path) -> Value {
    capture_start_with(run, exe, json!({}))
}

fn capture_start_with(run: &Started, exe: &Path, extra: Value) -> Value {
    let hooks = ["frame-begin", "frame-end", "stage-begin"];
    let mut trace = map(json!({"session": "live", "hooks": hooks, "probes": probes(exe)}));
    trace.extend(map(extra));
    let started = run.call("capture", json!({"op": "start", "name": "live", "trace": trace}));
    assert_eq!(started["state"], "open");
    let trace = &started["trace"];
    assert_eq!(trace["started"], true);
    assert_eq!(trace["refusals"], json!([]));
    assert_eq!(trace["fault_policy"], "fatal");
    assert_eq!(trace["probes"].as_array().unwrap().len(), 3);
    assert!(trace["segment"].as_str().unwrap().ends_with("agent.seg"));
    assert_eq!(trace["segment_id"], format!("{}/agent/1", run.session));
    started
}

// test_frameloop_every_frame_and_stage_is_recorded_without_loss
#[test]
fn every_frame_and_stage_is_recorded_without_loss() {
    let Some(exe) = fixture() else { return };
    let run = spawn("whole", &exe, &["--frames=60"]);
    let started = capture_start(&run, &exe);
    let segment = PathBuf::from(started["trace"]["segment"].as_str().unwrap());
    assert_eq!(run.call("resume", json!({})), json!({"state": "running", "pid": run.pid}));
    wait_until("the target's exit", Duration::from_secs(90), || !run.alive());
    wait_until("the session to see the exit", Duration::from_secs(5), || run.call("status", json!({}))["detached"] == true);

    let stopped = run.call("capture", json!({"op": "stop"}));
    assert_eq!(stopped["state"], "closed");
    let trace = &stopped["trace"];
    let health = &trace["health"];
    assert_eq!(health["verify"]["outcome"], "clean", "{trace}");
    assert_eq!(health["producer"]["dropped"], 0, "{trace}");
    assert_eq!(health["encoder"]["records"], health["producer"]["attempted"], "{trace}");
    assert_eq!(health["claims"]["fault_free"], true, "{trace}");
    for key in ["transport", "errors", "reads_refused", "producer_state"] {
        assert!(health.get(key).is_some(), "health has no {key}: {health}");
    }
    let rows = events(&segment);
    assert_eq!(count(&rows, "app.frame"), 120); // begin and end of 60 frames
    assert_eq!(count(&rows, "app.stage"), 180);
    assert_eq!(hy_trace::writer::verify_segment(&segment, &format!("{}/agent/1", run.session))["outcome"], "clean");

    let reply = run.call("detach", json!({}));
    assert_eq!(reply["state"], "detached");
    wait_until("the worker's exit", Duration::from_secs(10), || !identity(run.worker.0, run.worker.1));
    let refused = run.try_call("modules", json!({})).unwrap_err();
    assert!(refused.message.contains("has ended (detached); the target was detached cleanly"), "{refused}");
}

// A stop of a running target: the recorder lets the target go, which keeps running.
#[test]
fn a_running_target_is_recorded_stopped_and_left_running() {
    let Some(exe) = fixture() else { return };
    let run = spawn("running", &exe, &["--frames=10000000", "--sleep-ms=1"]);
    let modules = run.call("modules", json!({"limit": 200}));
    assert!(modules["modules"].as_array().unwrap().iter().any(|m| m["name"] == "frameloop.exe"), "{modules}");
    assert!(run.call("threads", json!({}))["threads"].as_array().is_some_and(|t| !t.is_empty()));
    let started = capture_start(&run, &exe);
    let segment = PathBuf::from(started["trace"]["segment"].as_str().unwrap());
    run.call("resume", json!({}));
    wait_until("recorded frames", Duration::from_secs(60), || {
        run.call("status", json!({}))["trace"]["health"]["records"].as_u64().unwrap_or(0) > 50
    });
    let status = run.call("trace_status", json!({}));
    assert_eq!(status["active"], true);
    assert_eq!(run.call("capture", json!({"op": "counters"}))["hooks"], json!({}));
    let read = run.call("read", json!({"module": "frameloop.exe", "rva": "0", "size": 2}));
    assert_eq!(read["bytes"], "4D 5A");

    let stopped = run.call("capture", json!({"op": "stop"}));
    let trace = &stopped["trace"];
    assert_eq!(trace["stopped"], true, "{trace}");
    assert_eq!(trace["detach"]["quiescent"], true, "{trace}");
    assert_eq!(trace["safe_state"], Value::Null);
    assert_eq!(trace["health"]["verify"]["outcome"], "clean", "{trace}");
    let rows = events(&segment);
    assert!(count(&rows, "app.frame") > 0, "no probe events");
    assert_eq!(count(&rows, "core.process.start"), 1);
    assert!(count(&rows, "core.module.load") > 0);
    let verified = run.call("capture", json!({"op": "verify", "capture": stopped["capture"]}));
    assert_eq!(verified["ok"], true, "{verified}");
    let listed = run.call("capture", json!({"op": "list"}));
    assert_eq!(listed["captures"].as_array().unwrap().len(), 1);

    assert_eq!(run.call("detach", json!({}))["state"], "detached");
    std::thread::sleep(Duration::from_millis(300));
    assert!(run.alive(), "a detach leaves the target running");
}

// The agent attaches to a program already running; the probes arm the same way.
#[test]
fn a_running_program_is_attached_and_recorded() {
    let Some(exe) = fixture() else { return };
    place_agent();
    let mut child = Command::new(&exe).args(["--frames=10000000", "--sleep-ms=1"]).spawn().unwrap();
    let pid = child.id();
    struct Kill<'a>(&'a mut std::process::Child);
    impl Drop for Kill<'_> {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _kill = Kill(&mut child);
    let root = scratch("attach");
    let runner = Runner::new(&map(json!({"root": root.to_string_lossy()})), PathBuf::from(WORKER)).unwrap();
    let digest = hy_trace::wire::hex(&Sha256::digest(std::fs::read(&exe).unwrap()));
    let reply = runner.call("attach", &map(json!({"exe": exe.to_string_lossy(), "sha256": digest, "pid": pid}))).unwrap();
    assert_eq!(reply["state"], "running");
    let run = Started::from_reply(runner, &reply);
    capture_start(&run, &exe);
    wait_until("recorded frames", Duration::from_secs(60), || {
        run.call("status", json!({}))["trace"]["health"]["records"].as_u64().unwrap_or(0) > 20
    });
    let trace = run.call("capture", json!({"op": "stop"}))["trace"].clone();
    assert_eq!(trace["health"]["verify"]["outcome"], "clean", "{trace}");
    assert_eq!(trace["stopped"], true);
    assert_eq!(run.call("detach", json!({}))["state"], "detached");
    assert!(run.alive());
}

// test_a_deadlocked_frame_loop_is_captured_by_the_worker_watchdog: the loop ends and the process lingers, so the frame probe stops.
#[test]
fn a_stalled_frame_loop_is_captured_by_the_worker_watchdog() {
    let Some(exe) = fixture() else { return };
    let run = spawn_lingering("stall", &exe, &["--frames=30"], 6000);
    capture_start_with(&run, &exe, json!({"watchdog": {"hook": "frame-begin", "stall_s": 0.5}}));
    run.call("resume", json!({}));
    let written =
        || std::fs::read_dir(run.directory.join("trace")).unwrap().flatten().any(|f| f.file_name().to_string_lossy().starts_with("stall-"));
    wait_until("the stall capture", Duration::from_secs(5), written);
    let stopped = run.call("capture", json!({"op": "stop"}));
    let summary = &stopped["trace"]["watchdog"];
    assert!(summary["captures"].as_u64().unwrap() >= 1, "{summary}");
    assert_eq!(summary["errors"], json!([]));
    assert_eq!(summary["stall_s"], 0.5);
    assert_eq!(summary["last"]["hook"], "frame-begin");
    let written: Value = serde_json::from_slice(&std::fs::read(summary["last"]["file"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(written["hook"], "frame-begin");
    assert!(written["stacks"]["threads"].as_array().is_some_and(|t| !t.is_empty()), "{written}");
    assert_eq!(stopped["trace"]["etw"], Value::Null);
    assert_eq!(run.call("detach", json!({}))["state"], "detached");
}

// test_etw_without_elevation_is_visible_as_missing_coverage; elevated, the consumer runs instead: either way the reply says which.
#[test]
fn an_etw_source_is_running_or_recorded_as_refused() {
    let Some(exe) = fixture() else { return };
    let run = spawn("etw", &exe, &["--frames=20"]);
    let started = capture_start_with(&run, &exe, json!({"etw": true}));
    let segment = PathBuf::from(started["trace"]["segment"].as_str().unwrap());
    run.call("resume", json!({}));
    wait_until("the target's exit", Duration::from_secs(90), || !run.alive());
    let stopped = run.call("capture", json!({"op": "stop"}));
    let etw = &stopped["trace"]["etw"];
    let state = etw["start"]["state"].as_str().unwrap_or_default();
    let refused: Vec<Value> =
        events(&segment).into_iter().filter(|e| e["kind"] == "core.capture.source" && e["payload"]["source_type"] == "etw").collect();
    if matches!(state, "running" | "starting") {
        assert!(refused.is_empty(), "{refused:?}");
        assert!(etw["stop"].is_object(), "{etw}");
    } else {
        assert_eq!(refused.len(), 1, "{etw}");
        assert_eq!(refused[0]["payload"]["state"], "refused");
        assert_eq!(etw["coverage"]["complete"], false, "{etw}");
    }
    assert_eq!(stopped["trace"]["health"]["verify"]["outcome"], "clean");
    run.call("detach", json!({}));
}

// The other direction of the mailbox and wire: the native Runner drives a session whose worker is `hydralysis.runtime_worker`.
// Only with `HY_RECORDER_PYTHON` naming an interpreter that has the built package's dependencies: every other test here has no Python.
#[test]
fn the_runner_drives_a_python_worker_session() {
    let Some(exe) = fixture() else { return };
    let Some(python) = std::env::var_os("HY_RECORDER_PYTHON") else {
        println!("skipped: HY_RECORDER_PYTHON does not name an interpreter");
        return;
    };
    let root = scratch("python");
    let runner = Runner::new(&map(json!({"root": root.to_string_lossy()})), PathBuf::from(WORKER)).unwrap();
    let session = uuid::Uuid::new_v4().simple().to_string();
    let directory = root.join("runtime-sessions").join(&session);
    std::fs::create_dir_all(&directory).unwrap();
    let token = "t".repeat(32);
    let digest = hy_trace::wire::hex(&Sha256::digest(std::fs::read(&exe).unwrap()));
    let owner = json!({"client": "test", "harness": "test", "exe": exe.to_string_lossy(), "since": "now",
        "token_sha256": hy_trace::wire::hex(&Sha256::digest(token.as_bytes()))});
    hy_recorder::mailbox::write(&directory.join("owner.json"), &owner).unwrap();
    let start = json!({"action": "spawn", "exe": exe.to_string_lossy(), "sha256": digest, "argv": ["--frames=10000000", "--sleep-ms=1"], "cwd": null,
        "env": {}, "pid": 0, "session": session, "idle_s": 120});
    hy_recorder::mailbox::write(&directory.join("start.json"), &start).unwrap();
    let log = std::fs::File::create(directory.join("worker.log")).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../src");
    let mut command = Command::new(python);
    command.args(["-m", "hydralysis.runtime_worker"]).arg(&directory).env("PYTHONPATH", source);
    let mut worker = command.stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap();
    wait_until("the Python worker's ready record", Duration::from_secs(30), || directory.join("ready.json").exists());
    let ready = hy_recorder::mailbox::read(&directory.join("ready.json")).unwrap();
    assert_eq!(ready["ok"], true, "{ready:?}");
    let run = Started {
        runner,
        session: session.clone(),
        pid: ready["target"]["pid"].as_u64().unwrap() as u32,
        created_ms: ready["target_created_ms"].as_i64().unwrap(),
        worker: (worker.id(), ready["started_ms"].as_i64().unwrap()),
        directory: directory.clone(),
    };
    let status = run.call("status", json!({}));
    assert_eq!(status["worker_alive"], true);
    assert_eq!(status["state"], "spawn_paused");
    assert!(run.call("modules", json!({"limit": 200}))["modules"].as_array().unwrap().iter().any(|m| m["name"] == "frameloop.exe"));
    let refused = run.try_call("detach", json!({})).unwrap_err();
    assert_eq!(refused.kind, "PermissionError");
    assert!(refused.message.contains("is owned by test (test) since now"), "{refused}");
    assert_eq!(run.call("resume", json!({"owner": token}))["state"], "running");
    let reply = run.call("detach", json!({"owner": token}));
    assert_eq!(reply["state"], "detached");
    assert_eq!(reply["target_state"], "unknown");
    assert!(worker.wait().unwrap().success());
    assert_eq!(run.call("status", json!({}))["worker_alive"], false);
}
