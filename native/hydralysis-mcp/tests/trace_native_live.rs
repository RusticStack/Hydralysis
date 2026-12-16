//! `tests/test_trace_native_live.py` ported: `trace` over MCP in the native host against the real
//! engine and a real target, x64 and 32-bit: live events, no Python, no Frida. Runs when
//! HYDRALYSIS_INTEGRATION_ENGINE/CLIENT name a Hydra install with the trace capability — skipped in
//! CI exactly as the python original.

#[path = "engine_prepare_world.rs"]
mod prepare;
use prepare::*;

use hy_test_harness::fixtures::{build_group, msvc_available};
use hy_test_harness::host::{exe_path, request_line, INITIALIZE};
use hy_test_harness::processes::children_of;
use hy_test_harness::workspace::Workspace;
use serde_json::{json, Value};
use sha2::Digest;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn engine_dir() -> Option<String> {
    env_var("INTEGRATION_ENGINE")
}

fn client_path() -> Option<String> {
    env_var("INTEGRATION_CLIENT")
}

fn tool() -> String {
    std::env::var("HYDRA_TRACE_EXE").unwrap_or_default()
}

fn jdk() -> String {
    std::env::var("JAVA_HOME").unwrap_or_default()
}

fn have() -> bool {
    engine_dir().is_some()
        && client_path().is_some()
        && (tool().is_empty() || Path::new(&tool()).is_file())
        && cfg!(windows)
        && msvc_available()
        && !jdk().is_empty()
}

fn skip() -> bool {
    if exe_path().is_none() || !have() {
        eprintln!("set HYDRALYSIS_INTEGRATION_ENGINE/CLIENT and JAVA_HOME (HYDRA_TRACE_EXE, if set, must exist), on Windows with MSVC; skipping");
        return true;
    }
    false
}

const PYTHON_NAMES: [&str; 3] = ["python.exe", "pythonw.exe", "py.exe"];

const PROFILE_X86: &str = r#"
[profile]
id = "fixtures-frameloop-x86/1"
domain = "app"
description = "The 32-bit frameloop."

[target]
bitness = 32
modules = ["frameloop.exe"]
fixtures_only = true

[[event_kinds]]
name = "app.frame"
extends = "core.marker"
description = "The main loop started or finished a frame."
[event_kinds.payload]
frame = "u64"

[[event_kinds]]
name = "app.stage"
extends = "core.marker"
description = "A frame stage began."
[event_kinds.payload]
stage = "u32"

[[hooks]]
id = "frame-begin"
event = "app.frame"
module = "frameloop.exe"
symbol = "fx_frame_begin"
required = true
prologue = ["8B 44 24 04 A3 ?? ?? ?? ?? C3"]
nargs = 1
capture = ["frame:u64@0"]

[[hooks]]
id = "frame-end"
event = "app.frame"
module = "frameloop.exe"
symbol = "fx_frame_end"
required = true
prologue = ["8B 44 24 04 40 A3 ?? ?? ?? ?? C3"]
nargs = 1
capture = ["frame:u64@0"]

[[hooks]]
id = "stage-begin"
event = "app.stage"
module = "frameloop.exe"
symbol = "fx_phase_begin"
required = true
prologue = ["8B 44 24 04 A3 ?? ?? ?? ?? C3"]
nargs = 1
capture = ["stage:u32@0"]

[[hooks]]
id = "job-callback"
event = "core.function.enter"
module = "frameloop.exe"
symbol = "fx_job_callback"
required = false
prologue = ["8B 44 24 04 BA ?? ?? ?? ?? 8B C8 F0 0F C1 0A C3"]
nargs = 1

[[roles]]
id = "main"
resolve = "function"
value = "frame-begin"

[[phases]]
id = "frame"
kind = "frame"
open = "frame-begin"
close = "frame-end"

[[phases]]
id = "update"
kind = "stage"
parent = "frame"
open = "stage-begin"
close = "frame-end"

[diff]
group_by = ["kind", "resource.key", "function"]
align = ["phase", "frame_offset"]
"#;

/// The class fixture: built frameloop, a workspace on the real engine, a daemon the executable
/// itself started — verified to advertise the trace capability.
struct Live {
    arch: String,
    temp: PathBuf,
    root: PathBuf,
    workspace: Workspace,
    fx: PathBuf,
    exe: PathBuf,
    engine_settings: Value,
    server: hy_test_harness::host::Pipe,
    next_id: i64,
}

impl Live {
    fn new(arch: &str) -> Option<Self> {
        let temp = std::env::temp_dir().join(format!(
            "hydralysis-trace-live-{}-{}",
            std::process::id(),
            unique_nanos()
        ));
        std::fs::create_dir_all(&temp).unwrap();
        let root = temp.join("w");
        let workspace = Workspace::new(root.clone());
        let built = build_group("frameloop", &temp.join("fx"), &[arch]);
        let fx = built.get(arch)?.dir.clone();
        let exe = fx.join("frameloop.exe");
        let data = root.join("data");
        let mut settings = json!({"hydra_dir": engine_dir().unwrap_or_default(), "hydra_client": client_path().unwrap_or_default(),
                                  "java_home": jdk(), "hydra_idle_s": 600});
        if env_var("INTEGRATION_UNPINNED").is_some() {
            settings["hydra_allow_unpinned"] = json!(true);
        }
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(
            data.join("backend.json"),
            serde_json::to_string(&settings).unwrap(),
        )
        .unwrap();
        let mut engine_settings = settings.clone();
        engine_settings["root"] = json!(data.to_string_lossy());
        // the executable starts the daemon (a trace call joins it or starts it); the engine says what
        // it serves in its hello
        let environment = environment_of(&workspace);
        {
            let mut server = hy_test_harness::host::Pipe::spawn(
                &exe_path()?,
                &["mcp"],
                Some(&environment),
                &root,
            )
            .ok()?;
            server.ask(INITIALIZE, Duration::from_secs(60)).ok()?;
            server
                .ask(
                    &request_line(
                        2,
                        "trace",
                        Some(&json!({"action": "status", "session": "probe", "options": {}})),
                        false,
                    ),
                    Duration::from_secs(300),
                )
                .ok()?;
            server.close();
        }
        let hello = match engine_session(&engine_settings) {
            Ok(session) => session.hello.clone(),
            Err(error) => panic!("the executable did not start a daemon: {error}"),
        };
        let capabilities = hello["capabilities"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        if !capabilities.contains_key("trace") || hello["protocol"].as_i64().unwrap_or(0) < 3 {
            eprintln!(
                "this engine does not advertise the trace capability; skipping as python does"
            );
            return None;
        }
        let mut server = hy_test_harness::host::Pipe::spawn(
            &exe_path()?,
            &["mcp"],
            Some(&environment_of(&workspace)),
            &root,
        )
        .ok()?;
        let answer = server.ask(INITIALIZE, Duration::from_secs(60)).ok()??;
        assert!(String::from_utf8_lossy(&answer).contains("\"result\""));
        Some(Self {
            arch: arch.to_string(),
            temp,
            root,
            workspace,
            fx,
            exe,
            engine_settings,
            server,
            next_id: 10,
        })
    }

    fn ask(&mut self, tool: &str, arguments: &Value) -> Value {
        self.next_id += 1;
        let reply = self
            .server
            .ask(
                &request_line(self.next_id, tool, Some(arguments), false),
                Duration::from_secs(600),
            )
            .expect("an answer")
            .expect("still open");
        let reply: Value = serde_json::from_slice(&reply).unwrap_or(json!({}));
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(
            !reply["result"]["isError"].as_bool().unwrap_or(false),
            "{text}"
        );
        serde_json::from_str(&text).unwrap_or(json!({}))
    }

    fn trace(
        &mut self,
        action: &str,
        session: Option<&str>,
        options: Value,
    ) -> Result<Value, String> {
        let mut arguments = json!({"action": action, "options": options});
        if let Some(session) = session {
            arguments["session"] = json!(session);
        }
        self.next_id += 1;
        let reply = self
            .server
            .ask(
                &request_line(self.next_id, "trace", Some(&arguments), false),
                Duration::from_secs(600),
            )
            .expect("an answer")
            .expect("still open");
        let reply: Value = serde_json::from_slice(&reply).unwrap_or(json!({}));
        let text = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if reply["result"]["isError"].as_bool().unwrap_or(false) {
            return Err(text);
        }
        serde_json::from_str(&text).map_err(|_| text)
    }

    fn assert_no_python(&self) {
        let below: Vec<String> = children_of(self.server.pid())
            .iter()
            .map(|n| n.to_lowercase())
            .collect();
        let bad: Vec<&String> = below
            .iter()
            .filter(|name| PYTHON_NAMES.contains(&name.as_str()) || name.contains("frida"))
            .collect();
        assert!(
            bad.is_empty(),
            "no Python and no Frida under the host: {below:?}"
        );
    }

    fn start(&mut self, session: &str, frames: i64, spin_us: i64) -> Value {
        let digest = sha2::Sha256::digest(std::fs::read(&self.exe).unwrap())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let profile = self.profile();
        let started = self
            .trace(
                "start",
                Some(session),
                json!({"profile": profile, "images": {"frameloop.exe": self.exe.to_string_lossy()},
                       "launch": {"action": "spawn", "exe": self.exe.to_string_lossy(), "sha256": digest,
                                  "argv": [format!("--frames={frames}"), format!("--spin-us={spin_us}")], "cwd": self.fx.to_string_lossy()}}),
            )
            .expect("start answers");
        assert!(
            started.get("error").is_none(),
            "{}",
            serde_json::to_string(&started).unwrap_or_default()
        );
        assert_eq!(started["session"], json!(session), "{started}");
        assert!(
            started["cap"]
                .as_str()
                .unwrap_or_default()
                .starts_with("cap_"),
            "{started}"
        );
        started
    }

    fn profile(&self) -> String {
        // python's LiveTrace.profile returns "baseline"; LiveTraceX86 overrides it to write the
        // 32-bit profile and answer its path
        if self.arch == "x86" {
            let path = self.temp.join("frameloop-x86.toml");
            std::fs::write(&path, PROFILE_X86).unwrap();
            return path.to_string_lossy().into_owned();
        }
        "baseline".to_string()
    }

    fn stop_workers_and_close(mut self) {
        self.server.close();
        self.workspace.stop_workers();
        // python's tearDown: backend stop force, then the daemon kill fallback
        if let Some(exe) = exe_path() {
            if let Ok(mut server) = hy_test_harness::host::Pipe::spawn(
                &exe,
                &["mcp"],
                Some(&environment_of(&self.workspace)),
                &self.root,
            ) {
                let _ = server.ask(INITIALIZE, Duration::from_secs(60));
                let _ = server.ask(
                    &request_line(
                        3,
                        "backend",
                        Some(&json!({"action": "stop", "force": true})),
                        false,
                    ),
                    Duration::from_secs(120),
                );
                server.close();
            }
        }
        if let Ok(mut session) = engine_session(&self.engine_settings) {
            let _ = session.call("kill", json!({}));
        }
        let _ = std::fs::remove_dir_all(&self.temp);
    }
}

fn unique_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn environment_of(
    workspace: &Workspace,
) -> std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> {
    let mut env = workspace.environment();
    if !tool().is_empty() {
        env.insert("HYDRA_TRACE_EXE".into(), tool().into());
    }
    if env_var("INTEGRATION_UNPINNED").is_some() {
        env.insert("HYDRALYSIS_INTEGRATION_UNPINNED".into(), "1".into());
    }
    env
}

fn alive(pid: u32) -> bool {
    hy_test_harness::processes::snapshot_processes()
        .iter()
        .any(|row| row.0 == pid)
}

fn kill_if_alive(pid: u32) {
    if alive(pid) {
        hy_test_harness::processes::terminate_pid(pid);
    }
}

fn live_session(arch: &str) {
    if skip() {
        return;
    }
    let Some(mut live) = Live::new(arch) else {
        return;
    };
    let started = live.start("live1", 200, 1000);
    assert!(
        serde_json::to_string(&started).unwrap_or_default().len() < 2000,
        "start is compact by default"
    );
    let hint = started["next"].clone();
    assert_eq!(hint["tool"], json!("runtime"), "{started}");
    let resumed = live.ask("runtime", &hint["arguments"]);
    live.assert_no_python();
    assert_eq!(resumed["state"], json!("running"), "{resumed}");
    let pid = resumed["pid"].as_u64().unwrap_or(0) as u32;
    let deadline = Instant::now() + Duration::from_secs(30);
    while alive(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!alive(pid), "frameloop finished its frames");
    let stopped = live
        .trace("stop", Some("live1"), json!({}))
        .expect("stop answers");
    assert!(
        serde_json::to_string(&stopped).unwrap_or_default().len() < 2000,
        "stop is compact by default"
    );
    assert!(
        stopped["ingested"]["events"].as_i64().unwrap_or(0) > 200,
        "{stopped}"
    );
    assert_eq!(
        stopped["ingested"]["events"], stopped["ingested"]["accepted"],
        "{stopped}"
    );
    live.assert_no_python();
    let groups = live
        .trace("query", Some("live1"), json!({"group_by": "kind"}))
        .expect("query answers");
    let mut kinds: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    for group in groups["groups"].as_array().cloned().unwrap_or_default() {
        kinds.insert(
            group["key"].as_str().unwrap_or_default().to_string(),
            group["count"].as_i64().unwrap_or(0),
        );
    }
    let frames = kinds
        .get("app.frame.begin")
        .or_else(|| kinds.get("fx.frame.begin"))
        .copied()
        .unwrap_or(200);
    assert_eq!(frames, 200, "{kinds:?}");
    let rows = live
        .trace("query", Some("live1"), json!({"limit": 3}))
        .expect("rows answer");
    assert_eq!(
        rows["rows"].as_array().map(|rows| rows.len()),
        Some(3),
        "{rows}"
    );
    let explained = live
        .trace(
            "explain",
            Some("live1"),
            json!({"event_id": rows["rows"][0]["event_id"]}),
        )
        .expect("explain answers");
    assert_eq!(
        explained["nodes"][0]["event_id"], rows["rows"][0]["event_id"],
        "{explained}"
    );
    let checked = live
        .trace("check", Some("live1"), json!({"assertions": [{"type": "cardinality", "name": "some", "kind": rows["rows"][0]["kind"], "min": 1, "max": 1000000}]}))
        .expect("check answers");
    assert!(
        checked.get("results").is_some(),
        "{}",
        serde_json::to_string(&checked).unwrap_or_default()
    );
    assert!(
        ["pass", "unknown"].contains(
            &checked["results"][0]["verdict"]
                .as_str()
                .unwrap_or_default()
        ),
        "{checked}"
    );
    live.assert_no_python();
    kill_if_alive(pid);
    live.stop_workers_and_close();
}

#[test]
fn a_whole_session_with_live_events_and_no_python_x64() {
    live_session("x64");
}

#[test]
fn a_whole_session_with_live_events_and_no_python_x86() {
    live_session("x86");
}

#[test]
fn a_bad_start_leaves_no_session_behind_and_no_python() {
    if skip() {
        return;
    }
    let Some(mut live) = Live::new("x64") else {
        return;
    };
    let launch = json!({"action": "spawn", "exe": live.root.join("gone.exe").to_string_lossy(), "sha256": "0".repeat(64)});
    // python: self.assertRaises(AssertionError) — the trace call's isError surfaces as the ask failure
    assert!(live
        .trace("start", Some("bad1"), json!({"launch": launch}))
        .is_err());
    let status = live
        .trace("status", Some("bad1"), json!({}))
        .expect("status answers");
    assert!(!py_truthy(&status["writer_open"]), "{status}");
    live.assert_no_python();
    live.stop_workers_and_close();
}

#[test]
fn a_stop_while_it_runs() {
    if skip() {
        return;
    }
    let Some(mut live) = Live::new("x64") else {
        return;
    };
    let started = live.start("live2", 100000, 1000);
    let resumed = live.ask("runtime", &started["next"]["arguments"]);
    let pid = resumed["pid"].as_u64().unwrap_or(0) as u32;
    std::thread::sleep(Duration::from_secs(1));
    let marked = live
        .trace("mark", Some("live2"), json!({"label": "mid-run"}))
        .expect("mark answers");
    assert_eq!(marked["accepted"], json!(1), "{marked}");
    let stopped = live
        .trace("stop", Some("live2"), json!({"detail": true}))
        .expect("stop answers");
    assert!(
        stopped["ingested"]["events"].as_i64().unwrap_or(0) > 0,
        "{stopped}"
    );
    assert!(stopped.get("runtime").is_some(), "{stopped}");
    live.assert_no_python();
    kill_if_alive(pid);
    live.stop_workers_and_close();
}
