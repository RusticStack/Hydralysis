//! A request that lands after the target has gone and before the exit watcher has seen it. The watcher is held, so that window stays open
//! for as long as the test wants it: this is the race on demand, on both architectures, for every action a session takes.
//!
//! Run with `HY_RECORDER_FRAMELOOP` (x64) and `HY_RECORDER_FRAMELOOP32` (x86) naming a built `frameloop.exe`, and the libraries of
//! `cargo xtask dev` in `<target>/dev-bin`.
#![cfg(windows)]

use hy_query::proc::{identity, terminate_tree};
use hy_recorder::agent::Agent;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

/// Longest an action may take on a target that has gone: room for a busy machine, and well under what it has to catch, the 30 s of a control verb
/// and the 20 s of a request.
const AT_ONCE: Duration = Duration::from_secs(10);

fn fixture(variable: &str) -> Option<PathBuf> {
    match std::env::var_os(variable) {
        Some(path) => Some(PathBuf::from(path)),
        None => {
            println!("skipped: {variable} does not name a built frameloop.exe");
            None
        }
    }
}

fn place_agents() {
    static PLACED: Once = Once::new();
    PLACED.call_once(|| {
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target"), std::path::PathBuf::from);
        let bin = target.join("dev-bin");
        // SAFETY: set once, before any session of this test binary reads them; `Once` makes the other tests wait.
        unsafe {
            std::env::set_var("HYDRALYSIS_AGENT_DLL", bin.join("hy_agent_dll.dll"));
            std::env::set_var("HYDRALYSIS_AGENT_DLL32", bin.join("hy_agent_dll32.dll"));
        }
    });
}

fn map(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap()
}

fn rva_of(exe: &Path, name: &str) -> u64 {
    let text = std::fs::read_to_string(exe.with_extension("map")).unwrap();
    let base = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("Preferred load address is "))
        .map(|hex| u64::from_str_radix(hex.trim(), 16).unwrap())
        .expect("a preferred base in the map");
    let line = text
        .lines()
        .find(|line| line.split_whitespace().nth(1).is_some_and(|symbol| symbol.trim_start_matches('_') == name))
        .unwrap_or_else(|| panic!("{name} is not in the map"));
    u64::from_str_radix(line.split_whitespace().nth(2).unwrap(), 16).unwrap() - base
}

/// The session of one test, with its target stopped however the test ends.
struct Session {
    agent: Arc<Agent>,
    pid: u32,
    created_ms: i64,
    exe: PathBuf,
    digest: String,
}

impl Drop for Session {
    fn drop(&mut self) {
        if identity(self.pid, self.created_ms) {
            let _ = terminate_tree(self.pid);
        }
    }
}

impl Session {
    /// A spawned frameloop, resumed, with the exit watcher held.
    fn start(name: &str, exe: &Path) -> Session {
        place_agents();
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join("hy-recorder-tests").join(format!("{name}-{}-{number}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let digest = hy_trace::wire::hex(&Sha256::digest(std::fs::read(exe).unwrap()));
        let agent = Arc::new(Agent::new(&directory));
        agent.hold_exit_watch();
        let started = agent
            .startup(&map(json!({"action": "spawn", "exe": exe.to_string_lossy(), "sha256": digest, "argv": ["--frames=1000000", "--spin-us=1000"], "cwd": "", "env": {}})))
            .unwrap_or_else(|error| panic!("startup: {error}"));
        let pid = started["pid"].as_u64().unwrap() as u32;
        let created_ms = started["target_created_ms"].as_i64().unwrap();
        let session = Session { agent, pid, created_ms, exe: exe.to_path_buf(), digest };
        session.agent.handle("resume", &Map::new()).unwrap_or_else(|error| panic!("resume: {error}"));
        session
    }

    fn observe_args(&self, function: &str) -> Value {
        let rva = rva_of(&self.exe, function);
        let image = std::fs::read(&self.exe).unwrap();
        let bytes = hy_runtime::pe_exports::bytes_at_rva(&image, rva as u32, 8).unwrap_or_else(|| panic!("{function} has no file bytes"));
        let expect: Vec<String> = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
        json!({"module": "frameloop.exe", "rva": format!("{rva:#x}"), "sha256": self.digest, "expect": expect.join(" "), "limit": 2})
    }

    /// Ends the target and waits until it has gone. The session has not noticed: that is the window under test.
    fn target_gone(&self) {
        terminate_tree(self.pid).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while identity(self.pid, self.created_ms) {
            assert!(Instant::now() < end, "the target did not end");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(self.agent.snapshot()["detached"], false, "the watcher is held, so the session cannot know yet");
    }

    /// An action while the target runs, where installing a hook takes what it takes.
    fn setup(&self, action: &str, args: Value) -> Value {
        self.agent.handle(action, &map(args)).unwrap_or_else(|error| panic!("{action}: {error}"))
    }

    /// One action on a target that has gone, however it answers, within the bound.
    fn prompt(&self, action: &str, args: Value) -> Result<Value, hy_recorder::RunnerError> {
        let started = Instant::now();
        let answer = self.agent.handle(action, &map(args));
        let took = started.elapsed();
        assert!(took < AT_ONCE, "{action} took {took:?} on a target that has gone: {answer:?}");
        answer
    }

    fn detach_cleanly(&self) {
        let reply = self.prompt("detach", json!({})).unwrap_or_else(|error| panic!("detach: {error}"));
        assert_eq!(reply["state"], "detached", "{reply}");
        assert!(self.agent.closed(), "the worker can end now");
    }
}

fn every_action(exe: &Path) {
    let session = Session::start("every-action", exe);
    let hook = session.setup("observe", session.observe_args("fx_frame_begin"));
    let hook_id = hook["hook_id"].clone();
    session.target_gone();

    session.prompt("status", json!({})).unwrap();
    session.prompt("trace_status", json!({})).unwrap();
    // These may refuse: a gone target has no modules to list. What they may not do is wait.
    for (action, args) in [
        ("modules", json!({})),
        ("threads", json!({})),
        ("read", json!({"module": "frameloop.exe", "rva": "0x1000", "size": 8})),
        ("observe", session.observe_args("fx_frame_end")),
        ("break", session.observe_args("fx_frame_end")),
        ("patches", json!({"module": "frameloop.exe"})),
        ("snapshot", json!({"name": "after"})),
        ("write", json!({"module": "frameloop.exe", "rva": "0x1000", "bytes": "00"})),
        ("watch", json!({"module": "frameloop.exe", "rva": "0x1000", "size": 4})),
        ("continue", json!({"hook_id": hook_id})),
        ("capture", json!({"op": "list"})),
        ("trace_stop", json!({})),
    ] {
        let _ = session.prompt(action, args);
    }
    session
        .prompt("unload", json!({"hook_id": hook_id}))
        .unwrap_or_else(|error| panic!("unload of a hook on a target that has gone: {error}"));
    session.detach_cleanly();
}

fn detach_with_a_hook_loaded(exe: &Path) {
    let session = Session::start("detach-hook", exe);
    session.setup("observe", session.observe_args("fx_frame_begin"));
    session.target_gone();
    session.detach_cleanly();
}

/// Every thread of the process stopped: the agent cannot answer, whatever the timing.
fn freeze_threads(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, SuspendThread, THREAD_SUSPEND_RESUME};
    // SAFETY: the snapshot and thread handles are closed here; the entry is what the calls read, with its size.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut more = Thread32First(snapshot, &mut entry) != 0;
        while more {
            if entry.th32OwnerProcessID == pid {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                assert!(!thread.is_null());
                assert_ne!(SuspendThread(thread), u32::MAX);
                CloseHandle(thread);
            }
            more = Thread32Next(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
}

/// The target ends while a verb is waiting for its agent: past the check that it is alive, and in the wait itself.
fn the_target_ends_during_an_unload_and_a_detach(exe: &Path) {
    let session = Session::start("mid-wait", exe);
    let hook = session.setup("observe", session.observe_args("fx_frame_begin"));
    freeze_threads(session.pid);
    let agent = Arc::clone(&session.agent);
    let args = map(json!({"hook_id": hook["hook_id"]}));
    let waiting = std::thread::spawn(move || {
        let unloaded = agent.handle("unload", &args);
        let detached = agent.handle("detach", &Map::new());
        (unloaded, detached)
    });
    std::thread::sleep(Duration::from_millis(500));
    assert!(!waiting.is_finished(), "a frozen agent cannot have answered");
    let ended = Instant::now();
    terminate_tree(session.pid).unwrap();
    let (unloaded, detached) = waiting.join().unwrap();
    assert!(ended.elapsed() < AT_ONCE, "the exit ended both waits, {:?} after it", ended.elapsed());
    unloaded.unwrap_or_else(|error| panic!("unload of a hook whose target went during the wait: {error}"));
    assert_eq!(detached.unwrap_or_else(|error| panic!("detach: {error}"))["state"], "detached");
}

fn stop_of_a_capture(exe: &Path) {
    let session = Session::start("capture", exe);
    let rva = rva_of(exe, "fx_frame_begin");
    let probes = json!([{"name": "frame-begin", "hook": "frame-begin", "event": "app.frame", "module": "frameloop.exe", "rva": format!("{rva:#x}"), "expect_len": 5,
        "nargs": 1, "with_leave": false, "stack": 1, "required": true, "fields": [{"name": "frame", "type": "u32", "source": "0"}], "const": {}}]);
    let started = session
        .setup("capture", json!({"op": "start", "name": "live", "trace": {"session": "live", "hooks": ["frame-begin"], "probes": probes}}));
    assert_eq!(started["trace"]["started"], true, "{started}");
    std::thread::sleep(Duration::from_millis(100));
    session.target_gone();
    let stopped = session.prompt("capture", json!({"op": "stop", "name": "live"})).unwrap_or_else(|error| panic!("capture stop: {error}"));
    assert_eq!(stopped["state"], "closed", "{stopped}");
    session.detach_cleanly();
}

#[test]
fn x64_every_action_after_the_target_has_gone_answers_at_once() {
    if let Some(exe) = fixture("HY_RECORDER_FRAMELOOP") {
        every_action(&exe);
    }
}

#[test]
fn x64_detach_with_a_hook_loaded_after_the_target_has_gone() {
    if let Some(exe) = fixture("HY_RECORDER_FRAMELOOP") {
        detach_with_a_hook_loaded(&exe);
    }
}

#[test]
fn x64_stop_of_a_capture_after_the_target_has_gone() {
    if let Some(exe) = fixture("HY_RECORDER_FRAMELOOP") {
        stop_of_a_capture(&exe);
    }
}

#[test]
fn x64_the_target_ends_during_an_unload_and_a_detach() {
    if let Some(exe) = fixture("HY_RECORDER_FRAMELOOP") {
        the_target_ends_during_an_unload_and_a_detach(&exe);
    }
}

#[test]
fn x86_the_target_ends_during_an_unload_and_a_detach() {
    if let Some(exe) = fixture("HY_RECORDER_FRAMELOOP32") {
        the_target_ends_during_an_unload_and_a_detach(&exe);
    }
}

#[test]
fn x86_every_action_after_the_target_has_gone_answers_at_once() {
    if let Some(exe) = fixture("HY_RECORDER_FRAMELOOP32") {
        every_action(&exe);
    }
}

#[test]
fn x86_detach_with_a_hook_loaded_after_the_target_has_gone() {
    if let Some(exe) = fixture("HY_RECORDER_FRAMELOOP32") {
        detach_with_a_hook_loaded(&exe);
    }
}

#[test]
fn x86_stop_of_a_capture_after_the_target_has_gone() {
    if let Some(exe) = fixture("HY_RECORDER_FRAMELOOP32") {
        stop_of_a_capture(&exe);
    }
}
