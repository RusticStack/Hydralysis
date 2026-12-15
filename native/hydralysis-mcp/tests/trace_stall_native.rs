//! `tests/test_trace_stall_native.py` ported 1:1: the frame-stall watchdog and its outside stack
//! capture, through `hydralysis.exe` against the deadlock fixture (Windows x64).
//!
//! Python shares one server per class for speed; the tests are independent of one another, so here
//! the fixture build is shared (read-only) but each test owns its server and workdir, which keeps
//! the same assertions parallel-safe — the same pattern `mcp_runtime.rs` follows.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const BUDGET_S: f64 = 10.0;

fn repository() -> PathBuf {
    hy_test_harness::testlib::repository()
}

fn agent_dll() -> PathBuf {
    repository()
        .join("target")
        .join("dev-bin")
        .join("hy_agent_dll.dll")
}

fn exe() -> Option<PathBuf> {
    [
        repository()
            .join("target")
            .join("release")
            .join("hydralysis.exe"),
        repository()
            .join("target")
            .join("dev-bin")
            .join("hydralysis.exe"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

fn ready() -> bool {
    cfg!(windows)
        && exe().is_some()
        && agent_dll().is_file()
        && hy_test_harness::fixtures::msvc_available()
}

macro_rules! skip_unless_ready {
    () => {
        if !ready() {
            eprintln!("skipping: needs hydralysis.exe, the native agent and MSVC: cargo xtask dev");
            return;
        }
    };
}

/// `support.workdir` exactly as `mcp_runtime.rs` ports it.
fn test_root() -> PathBuf {
    let root = std::env::var("HYDRALYSIS_TEST_ROOT")
        .or_else(|_| std::env::var("RUSTICRE_TEST_ROOT"))
        .map_or_else(|_| repository().join("test-work"), PathBuf::from);
    let resolved = root.canonicalize().unwrap_or(root);
    let text = resolved.to_string_lossy().into_owned();
    let root = PathBuf::from(text.strip_prefix("\\\\?\\").unwrap_or(&text));
    std::fs::create_dir_all(&root).unwrap();
    root
}

struct WorkDir {
    name: PathBuf,
}

impl WorkDir {
    fn new(prefix: &str) -> Self {
        let uuid = uuid::Uuid::new_v4().as_simple().to_string();
        let name = test_root().join(format!("{prefix}-{}", &uuid[..12]));
        std::fs::create_dir_all(&name).unwrap();
        Self { name }
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.name.exists() && Instant::now() < deadline {
            let _ = std::fs::remove_dir_all(&self.name);
            if !self.name.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// `test_mcp_runtime.Server`: `hydralysis.exe mcp` on pipes.
struct Server {
    child: std::process::Child,
    replies: mpsc::Receiver<Value>,
    ident: i64,
    stdin: Option<std::process::ChildStdin>,
}

impl Server {
    fn new(root: &Path) -> Self {
        let mut command = std::process::Command::new(exe().expect("the exe exists in a ready run"));
        command.arg("mcp").current_dir(root);
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command.env_remove("HYDRALYSIS_CONFIG");
        let config = root.join("hydralysis.test-config.json");
        if !config.is_file() {
            std::fs::write(&config, "{}").unwrap();
        }
        command.env("HYDRALYSIS_CONFIG", config.to_string_lossy().into_owned());
        command.env("HYDRALYSIS_ROOT", root);
        let mut child = command.spawn().expect("the server starts");
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let stdin = child.stdin.take().unwrap();
        let (sender, replies) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if let Ok(value) = serde_json::from_str(line.trim_end_matches(['\r', '\n']))
                        {
                            if sender.send(value).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        std::thread::spawn(move || {
            let mut stderr = stderr;
            let mut sink = Vec::new();
            let _ = stderr.read_to_end(&mut sink);
        });
        let mut server = Self {
            child,
            replies,
            ident: 0,
            stdin: Some(stdin),
        };
        server.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "clientInfo": {"name": "transport-test"}}),
        );
        server
    }

    fn request(&mut self, method: &str, params: Value) -> (Value, f64) {
        self.ident += 1;
        let message =
            json!({"jsonrpc": "2.0", "id": self.ident, "method": method, "params": params});
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin
            .write_all(hy_test_harness::pyjson::py_dumps(&message).as_bytes())
            .unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let started = Instant::now();
        let reply = self
            .replies
            .recv_timeout(Duration::from_secs_f64(BUDGET_S + 20.0))
            .expect("the server answers");
        (reply, started.elapsed().as_secs_f64())
    }

    fn tool(&mut self, name: &str, arguments: Value) -> (Value, f64) {
        let (reply, elapsed) =
            self.request("tools/call", json!({"name": name, "arguments": arguments}));
        (reply["result"].clone(), elapsed)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn kill_pid(pid: u32) {
    if cfg!(windows) {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output();
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The fixture's `fx_` functions by RVA, from its map file (the test file's own `symbols`).
fn symbols(exe: &Path) -> std::collections::HashMap<String, i64> {
    let mut base = 0x140000000i64;
    let mut out = std::collections::HashMap::new();
    let text =
        String::from_utf8_lossy(&std::fs::read(exe.with_extension("map")).unwrap_or_default())
            .into_owned();
    for line in text.lines() {
        let stripped = line.trim();
        if let Some(rest) = stripped.strip_prefix("Preferred load address is ") {
            base = i64::from_str_radix(rest.rsplit(' ').next().unwrap_or("0"), 16).unwrap_or(base);
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[0].starts_with("0001:") && parts[1].starts_with("fx_") {
            let va = i64::from_str_radix(parts[2], 16).unwrap_or(0);
            out.insert(parts[1].to_string(), va - base);
        }
    }
    out
}

fn frames_of(stacks: &Value) -> std::collections::HashMap<i64, Vec<String>> {
    let mut out = std::collections::HashMap::new();
    for t in stacks["threads"].as_array().into_iter().flatten() {
        if t.get("state").and_then(Value::as_str) == Some("captured") {
            let frames: Vec<String> = t
                .get("frames")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|f| {
                    f.get("at")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                })
                .collect();
            out.insert(t["tid"].as_i64().unwrap_or(0), frames);
        }
    }
    out
}

/// The shared build of the deadlock group (x64), its digest and its RVAs — `setUpClass`.
struct Built {
    #[allow(dead_code)]
    root: WorkDir,
    exe: PathBuf,
    digest: String,
    rvas: std::collections::HashMap<String, i64>,
}

fn built() -> &'static Built {
    static BUILT: std::sync::OnceLock<Built> = std::sync::OnceLock::new();
    BUILT.get_or_init(|| {
        let root = WorkDir::new("trace-stall-native");
        let arches = hy_test_harness::fixtures::build_group(
            "deadlock",
            &root.name.join("deadlock"),
            &["x64"],
        );
        let exe = arches["x64"].dir.join("deadlock.exe");
        let digest = hex_sha256(&std::fs::read(&exe).unwrap());
        let rvas = symbols(&exe);
        Built {
            root,
            exe,
            digest,
            rvas,
        }
    })
}

fn runtime(server: &mut Server, action: &str, options: Value) -> Value {
    let (result, _elapsed) = server.tool("runtime", json!({"action": action, "options": options}));
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        result
            .get("isError")
            .is_none_or(|e| e == &Value::Bool(false)),
        "{action}: {text}"
    );
    serde_json::from_str(&text).expect("runtime answer json")
}

fn probe(rvas: &std::collections::HashMap<String, i64>) -> Value {
    json!({
        "name": "frame", "hook": "frame", "event": "app.frame", "module": "deadlock.exe",
        "rva": format!("{:#x}", rvas["fx_main_frame"]),
        "expect_len": 8, "nargs": 1, "with_leave": false, "stack": 1, "required": true,
        "fields": [{"name": "frame", "type": "u32", "source": "0"}], "const": {},
    })
}

/// Spawns the fixture with ARGV under the watchdog; returns the stop's watchdog summary and the
/// stall file (or Value::Null).
fn stall(server: &mut Server, argv: &[&str], budget_s: f64) -> (Value, Value) {
    let b = built();
    let started = runtime(
        server,
        "spawn",
        json!({"exe": b.exe.to_string_lossy(), "sha256": b.digest, "argv": argv}),
    );
    let session = started["session"].clone();
    let pid = started["pid"].as_u64().unwrap_or(0) as u32;
    assert_eq!(
        started["state"].as_str().unwrap_or_default(),
        "spawn_paused"
    );
    let mut summary = Value::Null;
    let mut written = Value::Null;
    let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let trace = json!({
            "session": "live", "hooks": ["frame"], "probes": [probe(&b.rvas)],
            "watchdog": {"hook": "frame", "stall_s": 0.5},
        });
        let opened = runtime(
            server,
            "capture",
            json!({"session": session, "op": "start", "name": "live", "trace": trace}),
        );
        assert_eq!(opened["trace"]["refusals"], json!([]), "{opened}");
        runtime(server, "resume", json!({"session": session}));
        let folder = Path::new(started["log"].as_str().unwrap_or_default())
            .parent()
            .unwrap()
            .join("trace");
        let end = Instant::now() + Duration::from_secs_f64(budget_s);
        while Instant::now() < end
            && !(folder.is_dir()
                && std::fs::read_dir(&folder)
                    .map(|mut d| {
                        d.any(|f| {
                            f.as_ref()
                                .map(|e| e.file_name().to_string_lossy().starts_with("stall-"))
                                .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false))
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(300));
        let stopped = runtime(server, "capture", json!({"session": session, "op": "stop"}));
        summary = stopped["trace"]["watchdog"].clone();
        if let Some(last) = summary.get("last").filter(|l| l.is_object()) {
            let file = last["file"].as_str().unwrap_or_default();
            written = serde_json::from_str(&std::fs::read_to_string(file).unwrap_or_default())
                .unwrap_or(Value::Null);
        }
    }));
    // Python's finally: detach (an assertion failure there is swallowed) and kill, then re-raise.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime(server, "detach", json!({"session": session}));
    }));
    kill_pid(pid);
    if let Err(payload) = guarded {
        std::panic::resume_unwind(payload);
    }
    (summary, written)
}

#[test]
fn a_deadlocked_main_loop_is_captured_with_the_blocked_frames() {
    skip_unless_ready!();
    let data = WorkDir::new("trace-stall-data");
    let mut server = Server::new(&data.name);
    let (summary, stall) = stall(&mut server, &["--mode=deadlock", "--hold=8"], 15.0);
    assert_eq!(summary["errors"], json!([]), "{summary}");
    assert_eq!(
        summary["captures"],
        json!(1),
        "one stall is one capture: {summary}"
    );
    assert_eq!(summary["stall_s"], json!(0.5));
    assert_eq!(summary["last"]["hook"], json!("frame"));
    assert_eq!(stall["hook"], json!("frame"));
    assert!(
        stall["stalled_for_s"].as_f64().unwrap_or(0.0) >= 0.5,
        "{stall}"
    );
    assert_eq!(
        stall["progress"],
        json!(20),
        "20 frames ran before the deadlock"
    );
    let stacks = frames_of(&stall["stacks"]);
    let main: Vec<&Vec<String>> = stacks
        .values()
        .filter(|chain| chain.iter().any(|at| at.contains("deadlock.exe")))
        .collect();
    assert!(!main.is_empty(), "{stacks:?}");
    // the unwind tables give the real chain: the wait is inside ntdll and the fixture's lock function is a caller
    assert!(
        main.iter().any(|chain| chain
            .iter()
            .any(|at| at.to_lowercase().starts_with("ntdll"))),
        "{main:?}"
    );
    let hows: std::collections::BTreeSet<String> = stall["stacks"]["threads"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|t| {
            t.get("frames")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|f| f.get("how").and_then(Value::as_str))
        .map(str::to_string)
        .collect();
    assert!(hows.contains("unwind"));
    assert!(!hows.contains("stack-scan"));
    // the blocked function is named by the map file: a return address inside fx_main_lock_a_then_b is on a chain
    let want = built().rvas["fx_main_lock_a_then_b"];
    let found: Vec<&String> = main
        .iter()
        .flat_map(|chain| chain.iter())
        .filter(|at| {
            let lowered = at.to_lowercase();
            if !lowered.starts_with("deadlock.exe+") {
                return false;
            }
            let Some(hex) = at.split('+').nth(1) else {
                return false;
            };
            let Ok(rva) = i64::from_str_radix(hex.strip_prefix("0x").unwrap_or(hex), 16) else {
                return false;
            };
            (0..0x200).contains(&(rva - want))
        })
        .collect();
    assert!(
        !found.is_empty(),
        "fx_main_lock_a_then_b is on the main thread's chain: {main:?} want={want:#x}"
    );
}

#[test]
fn a_handler_that_suspends_every_thread_does_not_stop_the_capture() {
    skip_unless_ready!();
    let data = WorkDir::new("trace-stall-data");
    let mut server = Server::new(&data.name);
    let (summary, stall) = stall(&mut server, &["--mode=suspend-all", "--hold=8"], 15.0);
    assert_eq!(summary["errors"], json!([]), "{summary}");
    assert_eq!(summary["captures"], json!(1), "{summary}");
    let captured: Vec<&Value> = stall["stacks"]["threads"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| t.get("state").and_then(Value::as_str) == Some("captured"))
        .collect();
    assert!(captured.len() >= 3, "{}", stall["stacks"]); // main, faulting worker, reaper, watchdog
}

#[test]
fn a_loop_that_never_started_is_not_a_stall() {
    skip_unless_ready!();
    // without --mode the fixture prints its usage and ends before its first frame: no progress was ever made, so nothing stalled
    let data = WorkDir::new("trace-stall-data");
    let mut server = Server::new(&data.name);
    let (summary, stall) = stall(&mut server, &[], 2.0);
    assert_eq!(summary["errors"], json!([]), "{summary}");
    assert_eq!(summary["captures"], json!(0), "{summary}");
    assert_eq!(stall, Value::Null);
}
