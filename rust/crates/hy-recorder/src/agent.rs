//! The session's agent (`runtime_worker.RuntimeAgent` with its trace, capture and action mixins): the state a status shows, the
//! actions, the teardown. Probes and snapshots are in `hooks`, memory writes and watches in `memory`.

use crate::capture::{self, CAPTURES, DELTA_KEYS};
use crate::decode;
use crate::error::{Result, RunnerError};
use crate::hooks::{self, Hooks};
use crate::mailbox;
use crate::memory::Memory;
use crate::pe::{Images, decode_detour, resolve_export};
use crate::plan::{self, Probe, RecorderDefaults};
use crate::py;
use crate::recorder::{Recorder, RecorderParams};
use crate::source::{SourceOptions, TraceSource, qpc_frequency};
use crate::target::{self, Control};
use crate::unpack;
use hy_runtime::session::{Session, SpawnOpts};
use hy_store::config::{py_repr, py_str, py_truthy};
use hy_store::events::EventLog;
use hy_trace::etw::EtwConsumer;
use hy_trace::stall::{FrameStallWatchdog, WatchdogOptions, write_stall};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

/// Which of the two agent libraries a target takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentLibrary {
    X64,
    X86,
}

impl AgentLibrary {
    /// The library for a target with this executable image. An image that cannot be read goes on as x64, where the host's own check of
    /// the running process has the last word.
    pub fn for_image(exe: &Path) -> AgentLibrary {
        if crate::pe::is_32bit_image(exe) == Some(true) { AgentLibrary::X86 } else { AgentLibrary::X64 }
    }

    fn file_name(self) -> &'static str {
        match self {
            AgentLibrary::X64 => "hy_agent_dll.dll",
            AgentLibrary::X86 => "hy_agent_dll32.dll",
        }
    }

    fn variable(self) -> &'static str {
        match self {
            AgentLibrary::X64 => "HYDRALYSIS_AGENT_DLL",
            AgentLibrary::X86 => "HYDRALYSIS_AGENT_DLL32",
        }
    }
}

/// Where a package records the agent library's hash at build time: `<library>.sha256`.
const RECORD_SUFFIX: &str = ".sha256";

/// The x64 agent library, whose presence says this package has the runtime at all.
pub fn agent_dll() -> Result<PathBuf> {
    library_of(AgentLibrary::X64)
}

/// An injected agent library: its variable (`HYDRALYSIS_AGENT_DLL`, `HYDRALYSIS_AGENT_DLL32`), else the copy this executable carries
/// (`unpack`, unpacked under the data root on first use), else beside the running executable (a development build's `bin/` holds the
/// host and both libraries), else in a `bin/` folder beside it.
fn library_of(kind: AgentLibrary) -> Result<PathBuf> {
    let (file_name, variable) = (kind.file_name(), kind.variable());
    if let Some(path) = std::env::var_os(variable).filter(|p| !p.is_empty()) {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
    } else if let Some(library) = unpack::embedded(kind == AgentLibrary::X86) {
        return unpack::unpacked(library, file_name);
    } else if let Some(folder) = std::env::current_exe().ok().as_deref().and_then(Path::parent) {
        for candidate in [folder.join(file_name), folder.join("bin").join(file_name)] {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(RunnerError::runtime(format!(
        "the agent library {file_name} is missing: this executable embeds none and none is beside it (cargo xtask dist embeds both, cargo xtask dev puts them beside the executable), or set {variable}"
    )))
}

/// The library this executable carries for KIND, when that is the one [`library_of`] chose (no variable names another).
fn carried(kind: AgentLibrary) -> Option<unpack::Embedded> {
    if std::env::var_os(kind.variable()).is_some_and(|p| !p.is_empty()) {
        return None;
    }
    unpack::embedded(kind == AgentLibrary::X86)
}

/// How a library's hash record is expected: a packaged library must have one; a library the caller named or a build tree's may lack it.
fn record_required(kind: AgentLibrary, library: &Path) -> bool {
    let named = std::env::var_os(kind.variable()).is_some_and(|p| !p.is_empty());
    // A cargo build tree: `.fingerprint` up to cargo 1.8x, the `.cargo-lock` family in current cargo, which no
    // longer writes a fingerprint directory.
    let build_tree = library.parent().is_some_and(|folder| {
        folder.join(".fingerprint").is_dir() || folder.join(".cargo-lock").is_file() || folder.join(".cargo-build-lock").is_file()
    });
    !named && !build_tree
}

/// The agent library is what its build recorded (`tools/build_native.py` writes `<library>.sha256` beside it, the wheel carries both).
/// This catches a damaged, stale or swapped library; it does not stop someone who can also write the record. The file is held
/// open with only shared reads allowed from before the check until the caller drops it, so what was checked is what gets injected.
pub fn verified_agent_dll(kind: AgentLibrary) -> Result<(PathBuf, std::fs::File)> {
    let library = library_of(kind)?;
    if let Some(carried) = carried(kind) {
        // The unpacked copy must hash to what the build computed; a damaged one is written again, once.
        let (held, digest) = hold(&library)?;
        if digest == carried.sha256 {
            return Ok((library, held));
        }
        drop(held);
        unpack::repair(carried, &library)?;
        let (held, digest) = hold(&library)?;
        if digest == carried.sha256 {
            return Ok((library, held));
        }
        return Err(RunnerError::runtime(format!(
            "the agent library {} does not match the copy this executable carries (carried {}, found {digest}) even after it was written again; \
             nothing was injected",
            library.display(),
            carried.sha256
        )));
    }
    let (held, digest) = hold(&library)?;
    let shown = library.display();
    let mut record_path = library.clone().into_os_string();
    record_path.push(RECORD_SUFFIX);
    let record = std::fs::read_to_string(PathBuf::from(record_path));
    let next = "reinstall hydralysis.exe with its libraries, or rebuild them with cargo xtask dev";
    match record {
        Ok(text) if text.trim().eq_ignore_ascii_case(&digest) => Ok((library, held)),
        Ok(text) => Err(RunnerError::runtime(format!(
            "the agent library {shown} does not match the hash recorded for it at build time (recorded {}, found {digest}); nothing was injected; {next}",
            text.trim()
        ))),
        Err(_) if record_required(kind, &library) => Err(RunnerError::runtime(format!(
            "the agent library {shown} has no recorded hash ({}{RECORD_SUFFIX}); nothing was injected; {next}",
            kind.file_name()
        ))),
        Err(_) => Ok((library, held)),
    }
}

/// LIBRARY opened with only shared reads allowed, and the SHA-256 of what it holds.
fn hold(library: &Path) -> Result<(std::fs::File, String)> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    let mut held = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(library).map_err(|e| RunnerError::os(&e))?;
    let mut data = Vec::new();
    held.read_to_end(&mut data).map_err(|e| RunnerError::os(&e))?;
    Ok((held, hy_trace::wire::hex(&Sha256::digest(&data))))
}

pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let data = std::fs::read(path).map_err(|e| RunnerError::os(&e))?;
    Ok(hy_trace::wire::hex(&Sha256::digest(&data)))
}

fn spaced_upper(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

#[derive(Default)]
struct TraceInfo {
    script_id: String,
    refusals: Vec<Value>,
    etw: Option<EtwConsumer>,
    etw_start: Value,
    watchdog: Option<(FrameStallWatchdog, f64, Arc<Mutex<Value>>)>,
    detach_failed: bool,
}

pub(crate) struct State {
    pub(crate) state: String,
    pub(crate) pid: u32,
    pub(crate) target_created_ms: i64,
    pub(crate) target_exe: String,
    pub(crate) target_sha256: String,
    paused_spawn: bool,
    pub(crate) detached: bool,
    pub(crate) detach_reason: String,
    ended: String,
    pub(crate) control: Option<Control>,
    pub(crate) recorder: Option<(String, Arc<Recorder>)>,
    trace: Option<Arc<TraceSource>>,
    info: TraceInfo,
    pub(crate) open_capture: Option<Value>,
    trace_owner: Option<Value>,
    scope_added: Vec<Value>,
}

/// One session's agent, shared by the connection threads.
pub struct Agent {
    pub directory: PathBuf,
    pub(crate) name: String,
    pub(crate) log: Arc<EventLog>,
    pub(crate) images: Images,
    state: Mutex<State>,
    pub(crate) hooks: Mutex<Hooks>,
    pub(crate) memory: Mutex<Memory>,
    pub(crate) published: Mutex<Option<Instant>>,
    pub(crate) publish_due: AtomicBool,
    /// The session's hub holds this, so an agent let go of ends its thread.
    pub(crate) me: OnceLock<Weak<Agent>>,
    write_lock: Mutex<()>,
    closed: AtomicBool,
    /// Set when the session was given up on purpose: the exit watcher then says nothing.
    pub(crate) session_done: AtomicBool,
    exit_watch_held: AtomicBool,
}

impl Agent {
    pub fn new(directory: &Path) -> Self {
        let name = directory.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        Self {
            directory: directory.to_path_buf(),
            log: Arc::new(EventLog::new(directory, &name)),
            name,
            images: Images::default(),
            state: Mutex::new(State {
                state: "starting".to_owned(),
                pid: 0,
                target_created_ms: 0,
                target_exe: String::new(),
                target_sha256: String::new(),
                paused_spawn: false,
                detached: false,
                detach_reason: String::new(),
                ended: String::new(),
                control: None,
                recorder: None,
                trace: None,
                info: TraceInfo::default(),
                open_capture: None,
                trace_owner: None,
                scope_added: Vec::new(),
            }),
            hooks: Mutex::new(Hooks::default()),
            memory: Mutex::new(Memory::default()),
            published: Mutex::new(None),
            publish_due: AtomicBool::new(false),
            me: OnceLock::new(),
            write_lock: Mutex::new(()),
            closed: AtomicBool::new(false),
            session_done: AtomicBool::new(false),
            exit_watch_held: AtomicBool::new(false),
        }
    }

    /// Tests only: the exit watcher does not act, so the time between a target's exit and the session noticing it (at most one poll in
    /// real use) lasts as long as a test needs.
    #[doc(hidden)]
    pub fn hold_exit_watch(&self) {
        self.exit_watch_held.store(true, Ordering::SeqCst);
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn set_ended(&self, text: String) {
        self.lock().ended = text;
    }

    pub(crate) fn control(&self) -> Result<Control> {
        self.lock().control.clone().ok_or_else(|| RunnerError::runtime("target session is not attached"))
    }

    fn trace_snapshot(state: &State) -> Option<Value> {
        let trace = state.trace.as_ref()?;
        Some(json!({"active": !trace.finalized(), "script_id": state.info.script_id, "fault_policy": trace.fault_policy,
            "refusals": state.info.refusals, "scope": {"name": trace.scope, "key_id": trace.key_id},
            "health": trace.health(), "detach_failed": state.info.detach_failed}))
    }

    /// `snapshot`: what `state.json` and a status show.
    pub fn snapshot(&self) -> Value {
        let state = self.lock();
        self.snapshot_of(&state)
    }

    fn snapshot_of(&self, state: &State) -> Value {
        let (hook_ids, paused) = {
            let hooks = hooks::lock(&self.hooks);
            (hooks.ids(), hooks.paused_ids())
        };
        let scripts: Vec<String> = state.recorder.iter().map(|(id, _)| id.clone()).chain(hook_ids).collect();
        let mut out = json!({"session": self.name, "state": state.state, "pid": state.pid, "target_created_ms": state.target_created_ms,
            "spawn_paused": state.paused_spawn, "detached": state.detached, "scripts": scripts, "paused_hooks": paused,
            "last_sequence": self.log.sequence(), "dropped_events": self.log.dropped(), "log": self.log.head_info(),
            "messages_seen": self.log.counters_copy().get("messages").cloned().unwrap_or(json!(0))});
        if let Some(object) = out.as_object_mut() {
            object.extend(hooks::lock(&self.memory).state());
            if let Some(trace) = Self::trace_snapshot(state) {
                object.insert("trace".into(), trace);
            }
            if !state.ended.is_empty() {
                object.insert("ended".into(), json!(state.ended));
            }
        }
        out
    }

    /// `publish`: `state.json`, written one at a time.
    pub fn publish(&self) -> Result<()> {
        let state = self.snapshot();
        let _writing = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        mailbox::write(&self.directory.join("state.json"), &state)
    }

    /// `startup`: spawn or attach, inject, and check the target is the one selected. The observation for `ready.json`.
    pub fn startup(self: &Arc<Self>, initial: &Map<String, Value>) -> Result<Value> {
        let _ = self.me.set(Arc::downgrade(self));
        let text = |key: &str| initial.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
        let (exe, sha256) = (text("exe"), text("sha256"));
        if sha256_file(Path::new(&exe))? != sha256 {
            return Err(RunnerError::value("target build changed before runtime startup"));
        }
        // Before anything is spawned or stopped: a refused library leaves no target behind.
        let (library, held_library) = verified_agent_dll(AgentLibrary::for_image(Path::new(&exe)))?;
        {
            let mut state = self.lock();
            state.target_exe.clone_from(&exe);
            state.target_sha256.clone_from(&sha256);
        }
        let mut session = if text("action") == "spawn" {
            let argv: Vec<String> = initial.get("argv").and_then(Value::as_array).into_iter().flatten().map(py_str).collect();
            let empty = Map::new();
            let overrides = initial.get("env").and_then(Value::as_object).unwrap_or(&empty);
            let options = SpawnOpts {
                stdout: None,
                cwd: initial.get("cwd").and_then(Value::as_str).filter(|c| !c.is_empty()).map(PathBuf::from),
                env: Some(target::target_environment(overrides)),
            };
            let session =
                Session::spawn_opts(Path::new(&exe), &argv, &[], &options).map_err(|e| RunnerError::new("OSError", e.to_string()))?;
            let mut state = self.lock();
            state.pid = session.pid;
            state.paused_spawn = true;
            session
        } else {
            let pid = py::int(initial.get("pid").unwrap_or(&Value::Null))? as u32;
            if !target::same_path(&target::process_path(pid)?, &exe) {
                return Err(RunnerError::value("selected PID executable path differs from exe; attach refused"));
            }
            self.lock().pid = pid;
            Session::attach(pid, &[]).map_err(|e| RunnerError::new("OSError", e.to_string()))?
        };
        let pid = session.pid;
        let created = target::created_ms(pid)?;
        self.lock().target_created_ms = created;
        session.inject(&library).map_err(|e| RunnerError::new("OSError", e.to_string()))?;
        drop(held_library);
        let control = Control::new(Arc::new(Mutex::new(session)), pid);
        self.lock().control = Some(control.clone());
        self.watch_exit(control.clone());
        let recheck = target::created_ms(pid).and_then(|now| Ok((now, target::process_path(pid)?)));
        let (identity_ok, identity_error) = match recheck {
            Ok((now, path)) => (now == created && target::same_path(&path, &exe), None),
            Err(error) => (false, Some(error)),
        };
        if !identity_ok {
            self.close_session(false);
            if let Some(error) = identity_error {
                return Err(RunnerError::runtime(format!(
                    "target identity recheck failed; detached before any probe loaded: errno={code} winerror={code}: {}",
                    error.message,
                    code = error.code
                )));
            }
            return Err(RunnerError::value("target identity changed during attach; detached before any probe loaded"));
        }
        let info = control.info(Some(&exe))?;
        let observed = info.get("main").and_then(|m| m.get("path")).and_then(Value::as_str).unwrap_or_default().to_owned();
        if !target::same_path(&observed, &exe) {
            return Err(RunnerError::value(format!(
                "attached process main module differs from selected executable: observed={} selected={}",
                py_repr(&json!(observed)),
                py_repr(&json!(exe))
            )));
        }
        let state = {
            let mut state = self.lock();
            state.state = if state.paused_spawn { "spawn_paused" } else { "running" }.to_owned();
            state.state.clone()
        };
        self.publish()?;
        Ok(json!({"target": info, "sha256": sha256, "state": state, "pid": pid, "target_created_ms": created}))
    }

    /// The exit of the target ends the session's attachment: `RustSession._watch` with `_detached`.
    fn watch_exit(self: &Arc<Self>, control: Control) {
        let agent = Arc::downgrade(self);
        let spawned = std::thread::Builder::new().name("target-exit-watch".into()).spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(200));
                let Some(agent) = agent.upgrade() else {
                    return;
                };
                if agent.session_done.load(Ordering::SeqCst) {
                    return;
                }
                if !agent.exit_watch_held.load(Ordering::SeqCst) && control.exited() {
                    agent.session_done.store(true, Ordering::SeqCst);
                    {
                        let mut state = agent.lock();
                        state.detached = true;
                        state.detach_reason = "process-terminated".to_owned();
                        state.state = "detached".to_owned();
                    }
                    if let Err(error) = agent.publish() {
                        println!("detached state publish failed: {error}");
                    }
                    return;
                }
            }
        });
        if let Err(error) = spawned {
            println!("exit watcher did not start: {error}");
        }
    }

    /// `RustSession.detach`: retire what is left, tell the agent to end and let the session go. A paused spawn is resumed first:
    /// the session's handles end with it.
    fn close_session(&self, resume_paused: bool) -> Option<RunnerError> {
        self.session_done.store(true, Ordering::SeqCst);
        let mut failure = None;
        let control = {
            let mut state = self.lock();
            state.detached = true;
            state.control.take()
        };
        let control = control?;
        let (pid, created, paused) = {
            let state = self.lock();
            (state.pid, state.target_created_ms, state.paused_spawn)
        };
        let mut session = control.lock();
        let _ = session.detach_sites();
        if resume_paused && paused {
            match target::created_ms(pid) {
                Ok(now) if now == created => {
                    session.resume();
                    self.lock().paused_spawn = false;
                }
                Ok(_) => failure = Some(RunnerError::runtime("resume owned spawn: spawn PID identity changed; refusing resume")),
                Err(error) => failure = Some(RunnerError::runtime(format!("resume owned spawn: {}", error.message))),
            }
        }
        session.shutdown_agent();
        failure
    }

    /// `cleanup`: stop an active capture, retire what is loaded, then detach. A watch not proved clear refuses all of it, and a
    /// recorder that cannot prove its callbacks quiescent must not be freed.
    pub fn cleanup(&self) -> Result<Value> {
        self.memory_before_cleanup()?;
        let problems = self.trace_cleanup();
        if !problems.is_empty() {
            self.lock().state = "cleanup_failed".to_owned();
            self.publish()?;
            return Err(RunnerError::runtime(format!("runtime cleanup incomplete: {}", problems.join("; "))));
        }
        let mut errors = Vec::new();
        let loaded = hooks::lock(&self.hooks).ids(); // apart: a guard in the `for` head would last the whole loop, and unloading takes it
        for id in loaded {
            if let Err(error) = self.unload_hook(&id) {
                errors.push(format!("unload {id}: {}", error.message));
            }
        }
        let recorder = self.lock().recorder.take();
        if let Some((_, recorder)) = recorder {
            recorder.unload();
        }
        let attached = self.lock().control.is_some();
        let already = self.lock().detached;
        if attached && !already {
            if let Some(error) = self.close_session(true) {
                errors.push(error.message);
            }
            hooks::lock(&self.hooks).clear();
        } else if self.lock().paused_spawn {
            // The target has gone (or the session never opened): there is nothing to resume.
            errors.push("resume owned spawn: session is closed".to_owned());
        } else {
            self.session_done.store(true, Ordering::SeqCst);
            self.lock().control = None;
        }
        self.lock().state = if errors.is_empty() { "detached" } else { "cleanup_failed" }.to_owned();
        self.publish()?;
        if !errors.is_empty() {
            return Err(RunnerError::runtime(format!("runtime cleanup incomplete: {}", errors.join("; "))));
        }
        self.closed.store(true, Ordering::SeqCst);
        self.log.close();
        let released = hooks::lock(&self.hooks).ids().is_empty();
        let state = self.lock();
        let mut reply = json!({"state": "detached", "target_state": "unknown", "pid": state.pid, "spawn_resumed": !state.paused_spawn,
            "scripts_released": released && state.recorder.is_none()});
        if let Some(object) = reply.as_object_mut() {
            object.extend(self.memory_cleanup_report());
        }
        Ok(reply)
    }

    /// `handle`: one request.
    pub fn handle(&self, action: &str, args: &Map<String, Value>) -> Result<Value> {
        match action {
            "status" => return self.status(args),
            "trace_status" => {
                let state = self.lock();
                return Ok(Self::trace_snapshot(&state).unwrap_or_else(|| json!({"active": false})));
            }
            "detach" => {
                hooks::lock(&self.memory).set_force(py::truthy(args, "force_tainted"));
                self.autostop_capture();
                return self.cleanup();
            }
            _ => {}
        }
        let op = args.get("op").and_then(Value::as_str);
        let looks = action == "capture" && matches!(op, Some("stop" | "read" | "verify" | "list" | "counters"));
        if self.lock().detached && !looks {
            return Err(RunnerError::runtime("target session is detached"));
        }
        match action {
            "resume" => self.resume(),
            "continue" => self.continue_action(args),
            "observe" | "break" => self.observe(action, args),
            "patches" => self.patches(args),
            "unload" => self.unload_action(args),
            "snapshot" => self.snapshot_take(args),
            "write" => self.memory_write(args),
            "watch" => self.memory_watch(args),
            "modules" => {
                let limit = limit_of(args)?;
                self.control()?.modules(limit)
            }
            "threads" => {
                let limit = limit_of(args)?;
                Ok(self.control()?.threads(limit))
            }
            "read" => self.read(args),
            "capture" => self.capture(args),
            "trace_start" => self.trace_start(args),
            "trace_stop" => self.trace_stop(args),
            _ => Err(RunnerError::value(
                "unsupported runtime action; use guarded observe/break or bounded read; arbitrary scripts are not accepted",
            )),
        }
    }

    fn status(&self, args: &Map<String, Value>) -> Result<Value> {
        let limit = py::int_or(args, "limit", 40)?;
        let after = py::int_or(args, "after", 0)?;
        if !(1..=200).contains(&limit) || after < 0 {
            return Err(RunnerError::value("status limit must be 1..200; after must be nonnegative"));
        }
        let state = self.lock();
        let matching: Vec<Value> =
            self.log.ring().into_iter().filter(|item| item.get("sequence").and_then(Value::as_i64).unwrap_or(0) > after).collect();
        let truncated = matching.len() as i64 > limit;
        let events: Vec<Value> = matching.into_iter().take(limit as usize).collect();
        let next_after = events.last().and_then(|e| e.get("sequence")).cloned().unwrap_or(json!(after));
        let mut out = self.snapshot_of(&state);
        if let Some(object) = out.as_object_mut() {
            object.insert("worker_alive".into(), json!(true));
            object.insert("events".into(), Value::Array(events));
            object.insert("truncated".into(), json!(truncated));
            object.insert("next_after".into(), next_after);
        }
        Ok(out)
    }

    fn resume(&self) -> Result<Value> {
        let (pid, reply) = {
            let mut state = self.lock();
            if !state.paused_spawn {
                return Err(RunnerError::value("resume is only for this session's paused spawn; use continue for a breakpoint"));
            }
            let Some(control) = state.control.clone() else {
                return Err(RunnerError::runtime("target session is not attached"));
            };
            control.lock().resume();
            state.paused_spawn = false;
            state.state = "running".to_owned();
            (state.pid, state.state.clone())
        };
        self.publish()?;
        Ok(json!({"state": reply, "pid": pid}))
    }

    pub(crate) fn module(&self, control: &Control, name: &str, sha256: &str) -> Result<Map<String, Value>> {
        if name.is_empty() {
            return Err(RunnerError::value("select one loaded module by exact name or path"));
        }
        let mut module = control.module(name)?;
        let path = module.get("path").and_then(Value::as_str).unwrap_or_default().to_owned();
        let digest = sha256_file(Path::new(&path))?;
        if !sha256.is_empty() && sha256.to_lowercase() != digest {
            return Err(RunnerError::value("loaded module's backing file SHA256 differs from expected build"));
        }
        module.insert("file_sha256".into(), json!(digest));
        Ok(module)
    }

    fn read(&self, args: &Map<String, Value>) -> Result<Value> {
        let control = self.control()?;
        let size = py::int_or(args, "size", 64)?;
        if !(1..=4096).contains(&size) {
            return Err(RunnerError::value("read size must be 1..4096"));
        }
        let (module, rva, address, provenance) = if py::truthy(args, "address") {
            if py::truthy(args, "module") || args.contains_key("rva") {
                return Err(RunnerError::value("read requires address or module+rva, not both"));
            }
            let text = py::text(args, "address");
            let bare = text.strip_prefix("va:").unwrap_or(&text);
            let value = hy_runtime::decode::parse_int_base0(bare)
                .ok_or_else(|| RunnerError::value(format!("invalid literal for int() with base 0: {}", py_repr(&json!(bare)))))?;
            let maximum = 1i128 << 64;
            if value <= 0 || value >= maximum || value + i128::from(size) > maximum {
                return Err(RunnerError::value("absolute read address overflows the target pointer width"));
            }
            let address = value as u64;
            let provenance = control.locate(address)?;
            let module = provenance.get("module").cloned().unwrap_or(Value::Null);
            let rva = module.get("base").map(py::int_base0).transpose()?.map(|base| value - i128::from(base));
            (module, rva, address, provenance)
        } else {
            let module = self.module(&control, &py::text(args, "module"), &py::text(args, "sha256"))?;
            let rva = args.get("rva").map_or_else(|| py::int_base0(&json!("")), py::int_base0)?;
            let module_size = module.get("size").and_then(Value::as_i64).unwrap_or(0);
            if !(0..module_size).contains(&rva) {
                return Err(RunnerError::value("RVA is outside selected module"));
            }
            if rva + size > module_size {
                return Err(RunnerError::value("read must remain inside selected module"));
            }
            let base = module.get("base").map_or(Ok(0), py::int_base0)?;
            let address = (base + rva) as u64;
            (Value::Object(module), Some(i128::from(rva)), address, control.locate((base + rva) as u64)?)
        };
        let data = control.read(address, size as usize)?;
        let typed = match args.get("layout").filter(|l| !l.is_null()) {
            None => None,
            Some(layout) => {
                let Some(fields) = layout.as_array().filter(|rows| rows.len() <= 512) else {
                    return Err(RunnerError::value("layout is a list of at most 512 {name, offset, type, size?} fields"));
                };
                Some(decode::layout_values(fields, &data)?)
            }
        };
        let state = self.lock();
        let mut out = Map::new();
        out.insert("module".into(), module);
        out.insert("rva".into(), rva.map_or(Value::Null, |r| json!(py::hex(r as u64))));
        out.insert("address".into(), json!(py::hex(address)));
        if let Some(fields) = typed {
            out.insert("fields".into(), Value::Array(fields));
            out.insert("type".into(), args.get("type_name").cloned().unwrap_or(Value::Null));
        }
        if py::truthy(args, "layout_source") {
            out.insert("layout_source".into(), args.get("layout_source").cloned().unwrap_or(Value::Null));
        }
        out.insert("range".into(), provenance.get("range").cloned().unwrap_or(Value::Null));
        out.insert(
            "target".into(),
            json!({"pid": state.pid, "created_ms": state.target_created_ms, "exe": state.target_exe, "exe_sha256": state.target_sha256}),
        );
        out.insert("bytes".into(), json!(spaced_upper(&data)));
        Ok(Value::Object(out))
    }

    fn autostop_capture(&self) {
        if self.lock().open_capture.is_none() {
            return;
        }
        let stop = json!({"op": "stop"});
        if let Err(error) = stop.as_object().map_or(Ok(Value::Null), |args| self.capture(args)) {
            // The detach goes on; the capture stays open and says so when read.
            println!("capture could not be sealed at detach: {error}");
        }
    }

    // ---- capture ------------------------------------------------------------------------------------------------------------

    fn capture(&self, args: &Map<String, Value>) -> Result<Value> {
        let op = py::text(args, "op");
        let known = ["op", "name", "capture", "after", "limit", "session", "trace", "owner", "trace_cap", "scope"];
        let mut unknown: Vec<&str> = args.keys().map(String::as_str).filter(|k| !known.contains(k)).collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            return Err(RunnerError::value(format!("unknown capture options: {}", unknown.join(", "))));
        }
        let active = self.lock().trace.as_ref().is_some_and(|t| !t.finalized());
        if active && matches!(op.as_str(), "start" | "stop" | "scope") {
            // The runner consumes `owner` (the runtime session's token), so a call through it presents the trace's as `trace_cap`.
            let presented = args.get("trace_cap").or_else(|| args.get("owner"));
            let expected = self.lock().trace_owner.clone();
            if let Some(expected) = expected.filter(py_truthy)
                && presented != Some(&expected)
            {
                return Err(RunnerError::permission(format!(
                    "not_owner: this trace capture belongs to another client; {op} needs the owner's capability"
                )));
            }
        }
        match op.as_str() {
            "scope" => {
                if !active {
                    return Err(RunnerError::value("no trace capture is running; there is no scope to change"));
                }
                let added = args.get("scope").filter(|s| py_truthy(s)).cloned().unwrap_or(json!({}));
                if !added.is_object() {
                    return Err(RunnerError::value("scope is an object {add: [...]}"));
                }
                let mut state = self.lock();
                state.scope_added.extend(added.get("add").and_then(Value::as_array).into_iter().flatten().cloned());
                Ok(json!({"scope": {"added": state.scope_added}, "by": "owner"}))
            }
            "start" => {
                let trace_args = args.get("trace").filter(|t| !t.is_null()).map(|t| self.trace_option(t)).transpose()?;
                let mut started = self.capture_start(capture::capture_name(args.get("name"))?)?;
                if let Some(trace_args) = trace_args {
                    match self.trace_start(&trace_args) {
                        Ok(reply) => {
                            if let Some(object) = started.as_object_mut() {
                                object.insert("trace".into(), reply);
                            }
                        }
                        Err(error) => {
                            // No capture is left open without the trace it was asked to run.
                            self.capture_stop(None)?;
                            return Err(error);
                        }
                    }
                }
                Ok(started)
            }
            "stop" => {
                let running = self.lock().trace.as_ref().is_some_and(|t| !t.finalized());
                let stopped = if running {
                    let stop = json!({"reason": "capture stopped"});
                    Some(self.trace_stop(stop.as_object().unwrap_or(&Map::new()))?)
                } else {
                    None
                };
                let mut closed = self.capture_stop(args.get("capture"))?;
                if let (Some(stopped), Some(object)) = (stopped, closed.as_object_mut()) {
                    object.insert("trace".into(), stopped);
                }
                Ok(closed)
            }
            "counters" => Ok(json!({"counters": self.log.counters_copy(), "log": self.log.head_info(), "hooks": self.all_counters()})),
            _ => capture::host_op(&self.directory, &self.name, args)?
                .ok_or_else(|| RunnerError::value("capture op is one of start, stop, read, verify, list, counters")),
        }
    }

    /// `_trace_option`: `{session, owner?, hooks, probes, ...recorder settings}`. Every enabled hook must have a probe, so a hook
    /// is never silently dropped.
    fn trace_option(&self, option: &Value) -> Result<Map<String, Value>> {
        let Some(option) = option.as_object() else {
            return Err(RunnerError::value("trace is an object {session, owner, hooks, probes}"));
        };
        let known = [
            "session",
            "owner",
            "hooks",
            "probes",
            "profile",
            "fault_policy",
            "builtin",
            "ring_bytes",
            "rings",
            "batch_ms",
            "batch_bytes",
            "counter_ms",
            "bp_ms",
            "window",
            "authorize_payload",
            "authorize_preview",
            "producer_gen",
            "watchdog",
            "etw",
            "scope",
            "scope_key",
            "sampling",
            "hooking",
        ];
        let mut unknown: Vec<&str> = option.keys().map(String::as_str).filter(|k| !known.contains(k)).collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            return Err(RunnerError::value(format!("unknown trace options: {}", unknown.join(", "))));
        }
        if !option.get("session").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
            return Err(RunnerError::value("trace.session is the name of the trace session the capture feeds"));
        }
        let empty = Vec::new();
        let hooks = match option.get("hooks").filter(|h| py_truthy(h)) {
            None => &empty,
            Some(hooks) => hooks
                .as_array()
                .filter(|rows| rows.iter().all(Value::is_string))
                .ok_or_else(|| RunnerError::value("trace.hooks is a list of hook ids"))?,
        };
        let probes: Vec<Value> = option.get("probes").and_then(Value::as_array).cloned().unwrap_or_default();
        let missing: Vec<String> =
            hooks.iter().filter(|hook| probes.iter().all(|p| p.get("hook").or_else(|| p.get("name")) != Some(*hook))).map(py_str).collect();
        if !missing.is_empty() {
            return Err(RunnerError::value(format!(
                "trace.hooks without a probe: {} (pass trace.probes from the verified profile)",
                missing.join(", ")
            )));
        }
        // Kept in memory only; never written to the capture record or logs.
        self.lock().trace_owner = option.get("owner").cloned();
        let mut out: Map<String, Value> = option
            .iter()
            .filter(|(k, _)| !["session", "owner", "hooks", "profile"].contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        out.insert("probes".into(), Value::Array(probes));
        Ok(out)
    }

    fn marker_or_raise(&self, kind: &str, body: &Value) -> Result<Value> {
        let read = || {
            let counters = self.log.counters_copy();
            let value = |key: &str| counters.get(key).and_then(Value::as_i64).unwrap_or(0);
            (value("recorded"), value("log_failed"))
        };
        let before = read();
        let marker = self.log.marker(kind, body);
        let after = read();
        if after.1 != before.1 || after.0 == before.0 {
            let info = self.log.head_info();
            let reason = info.get("error").and_then(Value::as_str).unwrap_or("log not writable");
            return Err(RunnerError::runtime(format!(
                "the event log could not record the {kind} marker ({reason}); the capture would have no seal"
            )));
        }
        Ok(marker)
    }

    fn capture_start(&self, name: String) -> Result<Value> {
        if let Some(open) = &self.lock().open_capture {
            return Err(RunnerError::value(format!("capture {} is open; stop it first (one capture at a time)", py_str(&open["capture"]))));
        }
        let totals = self.log.counters_copy();
        let hooks = self.hook_rows();
        let baseline_hooks = self.all_counters();
        let hook_ids: Vec<&Value> = hooks.iter().filter_map(|hook| hook.get("hook_id")).collect();
        let marker = self.marker_or_raise("capture_start", &json!({"name": name, "hooks": hook_ids}))?;
        let hash = marker.get("hash").and_then(Value::as_str).unwrap_or_default();
        let baseline: Map<String, Value> =
            DELTA_KEYS.iter().map(|key| ((*key).to_owned(), totals.get(key).cloned().unwrap_or(json!(0)))).collect();
        let (pid, exe, sha256) = {
            let state = self.lock();
            (state.pid, state.target_exe.clone(), state.target_sha256.clone())
        };
        let record = json!({"version": 1, "capture": format!("cap_{hash}"), "name": name, "session": self.name, "state": "open",
            "from_sequence": marker.get("n"), "start_hash": hash, "started_ms": marker.get("t"),
            "target": {"pid": pid, "exe": exe, "exe_sha256": sha256}, "hooks_at_start": hooks,
            "baseline": {"counters": baseline, "hooks": baseline_hooks}});
        let id = py_str(&record["capture"]);
        capture::store(&self.directory.join(CAPTURES).join(format!("{id}.json")), &record)?;
        let reply: Map<String, Value> = ["capture", "name", "state", "from_sequence", "started_ms"]
            .iter()
            .map(|k| ((*k).to_owned(), record.get(k).cloned().unwrap_or(Value::Null)))
            .collect();
        self.lock().open_capture = Some(record);
        self.publish()?;
        Ok(Value::Object(reply))
    }

    fn capture_stop(&self, selector: Option<&Value>) -> Result<Value> {
        let Some(record) = self.lock().open_capture.clone() else {
            return Err(RunnerError::value("no capture is open"));
        };
        if let Some(selector) = selector.filter(|s| py_truthy(s))
            && selector != &record["capture"]
            && selector != &record["name"]
        {
            let name = record["name"].as_str().filter(|n| !n.is_empty()).unwrap_or("unnamed");
            return Err(RunnerError::value(format!("the open capture is {} ({name})", py_str(&record["capture"]))));
        }
        let id = py_str(&record["capture"]);
        let mut end = self.all_counters();
        let mut hook_rows: Vec<Value> = record.get("hooks_at_start").and_then(Value::as_array).cloned().unwrap_or_default();
        let add_row = |rows: &mut Vec<Value>, hook: &Value| {
            if rows.iter().all(|row| row.get("hook_id") != hook.get("hook_id")) {
                rows.push(hook.clone());
            }
        };
        for hook in self.hook_rows() {
            add_row(&mut hook_rows, &hook);
        }
        for (hook_id, kept) in record.get("_retired").and_then(Value::as_object).into_iter().flatten() {
            add_row(&mut hook_rows, &kept["meta"]);
            end.entry(hook_id.clone()).or_insert_with(|| kept["counters"].clone());
        }
        let stop = self.marker_or_raise("capture_stop", &json!({"capture": id}))?;
        let summary = capture::summarize(
            &self.directory,
            &self.name,
            &record,
            &stop,
            &hook_rows,
            &end,
            &self.log.counters_copy(),
            &self.log.head_info(),
        );
        let mut closed = record.as_object().cloned().unwrap_or_default();
        closed.retain(|key, _| key != "_retired"); // `Map::remove` would move the last key into its place
        closed.extend(summary.as_object().cloned().unwrap_or_default());
        closed.insert("state".into(), json!("closed"));
        closed.insert("to_sequence".into(), stop.get("n").cloned().unwrap_or(Value::Null));
        closed.insert("end_hash".into(), stop.get("hash").cloned().unwrap_or(Value::Null));
        closed.insert("ended_ms".into(), stop.get("t").cloned().unwrap_or(Value::Null));
        let closed = Value::Object(closed);
        capture::store(&self.directory.join(CAPTURES).join(format!("{id}.json")), &closed)?;
        self.lock().open_capture = None;
        self.publish()?;
        Ok(closed)
    }

    // ---- trace --------------------------------------------------------------------------------------------------------------

    /// `_patcher`: follow a live detour (through a relay page if needed) to the module that installed it.
    pub(crate) fn patcher(&self, control: &Control, address: u64) -> Result<Option<Value>> {
        let mut detour = decode_detour(&control.read(address, 16)?, address);
        let mut hops: Vec<Value> = Vec::new();
        for _ in 0..3 {
            let Some(jump) = detour.take() else {
                break;
            };
            let located = control.locate(jump.target)?;
            let module = located.get("module").filter(|m| !m.is_null());
            let mut hop = json!({"kind": jump.kind, "length": jump.length, "target": py::hex(jump.target),
                "module": module.and_then(|m| m.get("name")), "module_path": module.and_then(|m| m.get("path"))});
            if let (Some(module), Some(object)) = (module, hop.as_object_mut()) {
                let base = module.get("base").map_or(Ok(0), py::int_base0)?;
                object.insert("target_rva".into(), json!(py::hex(jump.target.wrapping_sub(base as u64))));
            }
            hops.push(hop);
            if module.is_some() || located.get("range").is_none_or(Value::is_null) {
                break;
            }
            // A trampoline relay outside any module (MinHook-style): read where it jumps.
            detour = decode_detour(&control.read(jump.target, 16)?, jump.target);
        }
        let (Some(first), Some(last)) = (hops.first(), hops.last()) else {
            return Ok(None);
        };
        Ok(Some(
            json!({"jump": first["kind"], "hops": hops, "patcher_module": last["module"], "patcher_path": last["module_path"], "detour": last["target"]}),
        ))
    }

    /// `_trace_probe`: one verified probe, or a refusal. The checks are `observe`'s.
    fn trace_probe(&self, control: &Control, spec: &Map<String, Value>, policy: &str, site_id: u32) -> Result<Probe> {
        let name = Probe::name_of(spec, policy)?;
        let wanted = spec.get("module").map(py_str).ok_or_else(|| RunnerError::new("KeyError", "'module'"))?;
        let listed = control.modules(200)?;
        let lower = wanted.to_lowercase();
        let selected = listed
            .get("modules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|m| ["name", "path"].iter().any(|key| m.get(*key).and_then(Value::as_str).is_some_and(|t| t.to_lowercase() == lower)))
            .and_then(|m| m.get("path"))
            .and_then(Value::as_str)
            .map_or(wanted.clone(), str::to_owned);
        let module = self.module(control, &selected, &py::text(spec, "sha256"))?;
        let path = PathBuf::from(module.get("path").and_then(Value::as_str).unwrap_or_default());
        let module_name = module.get("name").and_then(Value::as_str).unwrap_or_default().to_owned();
        let size = module.get("size").and_then(Value::as_i64).unwrap_or(0);
        let base = module.get("base").map_or(Ok(0), py::int_base0)? as u64;
        let rva = if py::truthy(spec, "export") {
            let export_name = py::text(spec, "export");
            let row = resolve_export(&self.images.exports(&path)?, &export_name)?;
            if !py::none_or_empty(spec.get("rva")) && spec.get("rva").map(py::int_base0).transpose()? != Some(i64::from(row.rva)) {
                return Err(RunnerError::value(format!(
                    "export {export_name} is at rva {:#x} in the module's file, not {}",
                    row.rva,
                    spec.get("rva").map(py_str).unwrap_or_default()
                )));
            }
            Some(i64::from(row.rva))
        } else if py::none_or_empty(spec.get("rva")) {
            None
        } else {
            spec.get("rva").map(py::int_base0).transpose()?
        };
        let Some(rva) = rva.filter(|r| (0..size).contains(r)) else {
            return Err(RunnerError::new("TraceRefused", format!("{name}: no site (an export or a module RVA inside the module)")));
        };
        let rva = rva as u64;
        let address = base + rva;
        let expected = if py::truthy(spec, "expect") {
            plan::expected_bytes(&py::text(spec, "expect"))?
        } else {
            self.images.loaded_bytes(&path, rva, py::int_or(spec, "expect_len", 8)?.max(0) as usize, base)?
        };
        let actual = control.read(address, expected.len())?;
        if actual != expected {
            let patch = self.patcher(control, address)?;
            let detail = patch.map_or_else(String::new, |p| {
                let by = p["patcher_module"].as_str().filter(|m| !m.is_empty()).unwrap_or("no module").to_owned();
                format!("; live detour {} by {by}", py_str(&p["jump"]))
            });
            return Err(RunnerError::new(
                "TraceRefused",
                format!("{name}: PROLOGUE MISMATCH; hook refused: got {}{detail}", spaced_upper(&actual)),
            ));
        }
        if let Some(call) = self.images.call_in_span(&path, rva) {
            return Err(RunnerError::new("TraceRefused", format!("{name}: the bytes the hook overwrites hold a call ({call})")));
        }
        let shape = plan::probe_shape(spec, &name)?;
        Ok(Probe {
            id: site_id,
            name,
            kind: shape.kind,
            module: path.to_string_lossy().into_owned(),
            module_name,
            base,
            rva,
            expect: expected,
            nargs: shape.nargs,
            with_leave: shape.with_leave,
            buf: shape.buf,
            va: address,
            module_sha256: module.get("file_sha256").and_then(Value::as_str).unwrap_or_default().to_owned(),
            payload: shape.payload,
            stack: shape.stack,
            event: shape.event,
            hook: shape.hook,
            fields: shape.fields,
            consts: shape.consts,
            preview: 0,
        })
    }

    /// The agent's `message` for the ready message: counted and kept in the session's event log, clipped like any other.
    fn record_ready(&self, script_id: &str, ready: &Value) {
        let original = json!({"type": "send", "payload": ready});
        let encoded = hy_core::json::dumps(
            &original,
            hy_core::json::Options { layout: hy_core::json::Layout::Spaced, sort_keys: false, ensure_ascii: false },
        );
        let clipped = encoded.len() > 8192;
        let message = if clipped {
            json!({"type": "truncated", "original_bytes": encoded.len(), "head": String::from_utf8_lossy(&encoded[..4096])})
        } else {
            original.clone()
        };
        self.log.count_message(script_id, &original, clipped);
        self.log.record(script_id, &message);
    }

    fn trace_start(&self, args: &Map<String, Value>) -> Result<Value> {
        if self.lock().trace.as_ref().is_some_and(|t| !t.finalized()) {
            return Err(RunnerError::value("a trace capture is already active in this session; trace_stop it first"));
        }
        let control = self.control()?;
        let defaults = RecorderDefaults::read(args)?;
        let built = plan::trace_plan(args, |spec, policy, id| self.trace_probe(&control, spec, policy, id))?;
        let script_id = uuid::Uuid::new_v4().simple().to_string();
        let generation = py::int_or(args, "producer_gen", 1)? as u32;
        let (pid, exe, sha256) = {
            let state = self.lock();
            (state.pid, state.target_exe.clone(), state.target_sha256.clone())
        };
        let mut options = SourceOptions::new(&self.name, generation, pid, plan::site_table(&built.probes), qpc_frequency());
        options.fault_policy.clone_from(&built.policy);
        options.payload_authorized = built.authorized;
        options.max_payload = if built.max_payload == 0 { 256 } else { built.max_payload.max(1) as usize };
        if let Some((key, scope)) = plan::shared_scope(args)? {
            options.key = Some(key);
            options.scope = Some(scope);
        }
        let source = Arc::new(TraceSource::new(&self.directory, options)?);
        {
            let mut state = self.lock();
            state.trace = Some(Arc::clone(&source));
            state.info = TraceInfo { script_id: script_id.clone(), refusals: built.refusals.clone(), ..TraceInfo::default() };
        }
        let probes = built.probes.clone();
        let params = RecorderParams {
            probes: built.probes,
            rings: defaults.rings,
            ring_bytes: defaults.ring_bytes,
            batch_ms: defaults.batch_ms,
            counter_ms: defaults.counter_ms,
            batch_bytes: defaults.batch_bytes,
            bp_us: defaults.bp_us,
            window: defaults.window,
            producer_gen: generation,
            sampling: defaults.sampling,
        };
        let loaded = Recorder::load(control.clone(), params, Arc::clone(&source), Arc::clone(&self.log), &script_id).and_then(
            |(recorder, ready)| {
                source.on_ready(&ready)?;
                Ok((recorder, ready))
            },
        );
        let (recorder, ready) = match loaded {
            Ok(loaded) => loaded,
            Err(error) => {
                let _ = source.finalize(None, "start failed");
                self.lock().trace = None;
                return Err(error);
            }
        };
        self.lock().recorder = Some((script_id.clone(), Arc::new(recorder)));
        self.record_ready(&script_id, &ready);
        for item in &built.refusals {
            source.refuse(
                &format!("probe:{}", py_str(&item["probe"])),
                item["reason"].as_str().unwrap_or_default(),
                item["limitation"].as_str(),
            )?;
        }
        if let Err(error) = self.record_lifetimes(&control, &source, &exe, &sha256, false) {
            source.note_error(format!("lifetimes: {error}"));
        }
        if let Some(spec) = args.get("etw").filter(|e| py_truthy(e)) {
            self.start_etw(spec, &source, pid)?;
        }
        if let Some(spec) = args.get("watchdog").filter(|w| py_truthy(w)) {
            self.start_watchdog(spec, &probes, &source, pid)?;
        }
        self.publish()?;
        Ok(json!({"started": true, "script_id": script_id, "probes": ready.get("installed"), "refusals": built.refusals,
            "fault_context": ready.get("context"), "fault_policy": built.policy, "segment": source.path.to_string_lossy(), "segment_id": source.segment_id,
            "scope": {"name": source.scope, "key_id": source.key_id}, "producer_gen": generation,
            "overhead_note": "install pauses per probe are in `probes[].install_ms`"}))
    }

    fn record_lifetimes(&self, control: &Control, source: &TraceSource, exe: &str, sha256: &str, late: bool) -> Result<()> {
        let listed = control.modules(200)?;
        let modules = listed.get("modules").and_then(Value::as_array).cloned().unwrap_or_default();
        source.record_lifetimes(exe, sha256, &modules, late)?;
        Ok(())
    }

    /// `_start_etw`: the ETW consumer beside the recorder. Its refusal (not elevated), a missing tool or a failed start is recorded
    /// in the segment as a refused source; it never stops the recorder.
    fn start_etw(&self, spec: &Value, source: &TraceSource, pid: u32) -> Result<()> {
        let mut consumer = EtwConsumer::new(&source.directory, &source.session, &[pid], &source.directory.join("scope.key"));
        if let Some(providers) = spec.get("providers").and_then(Value::as_array) {
            consumer.providers = Some(providers.iter().map(py_str).collect());
        }
        let started = consumer.start().map_err(|e| RunnerError::os(&e))?;
        let state = started.get("state").and_then(Value::as_str).unwrap_or_default().to_owned();
        if !matches!(state.as_str(), "running" | "starting") {
            let text = |key: &str| started.get(key).filter(|v| py_truthy(v)).map(py_str);
            let reason = text("stderr").or_else(|| text("limitation")).unwrap_or_else(|| state.clone());
            let limitation = text("limitation").unwrap_or_else(|| format!("etw-{state}"));
            source.refuse("etw", &reason, Some(&limitation))?;
        }
        let mut guard = self.lock();
        guard.info.etw = Some(consumer);
        guard.info.etw_start = started;
        Ok(())
    }

    fn etw_summary(&self) -> Result<Value> {
        let (consumer, start) = {
            let mut state = self.lock();
            (state.info.etw.take(), state.info.etw_start.clone())
        };
        let Some(mut consumer) = consumer else {
            return Ok(Value::Null);
        };
        let stopped = consumer.stop(Duration::from_secs(30));
        let summary = stopped
            .as_ref()
            .map(|stop| json!({"start": start, "stop": stop, "coverage": consumer.coverage(), "segment_id": consumer.segment_id()}));
        self.lock().info.etw = Some(consumer);
        summary.map_err(|e| RunnerError::new("OSError", e.to_string()))
    }

    /// `_start_watchdog`: the frame-stall watchdog of the declared main loop: it reads the hit count of the frame probe and, when
    /// that stops advancing for `stall_s`, captures every thread stack from this process by the unwind tables.
    fn start_watchdog(&self, spec: &Value, probes: &[Probe], source: &Arc<TraceSource>, pid: u32) -> Result<()> {
        let table = spec.as_object().ok_or_else(|| RunnerError::new("AttributeError", "watchdog must be an object"))?;
        let hook = py::text(table, "hook");
        if !probes.iter().any(|p| p.name == hook) {
            return Err(RunnerError::value(format!("watchdog hook {} is not one of the armed probes", py_repr(&json!(hook)))));
        }
        let stall_s = py::float_or(table, "stall_s", 2.0)?;
        let after_s = py::float_or(table, "after_s", 0.0)?;
        let stall_dir = self.directory.join("trace");
        let progress = {
            let source = Arc::clone(source);
            let hook = hook.clone();
            Box::new(move || Ok(Some(source.hits(&hook))))
        };
        let last = Arc::new(Mutex::new(Value::Null));
        let on_stall = {
            let hook = hook.clone();
            let last = Arc::clone(&last);
            Box::new(move |result: &Value| {
                // The file has the hook; the summary has the hook and the file, as Python's `result` gains them in that order.
                let mut stall = result.clone();
                if let Some(object) = stall.as_object_mut() {
                    object.insert("hook".into(), json!(hook));
                }
                let file = write_stall(&stall_dir, &stall).map_err(|e| e.to_string())?;
                let field = |key: &str| stall.get(key).cloned().unwrap_or(Value::Null);
                *last.lock().unwrap_or_else(|p| p.into_inner()) = json!({"stalled_for_s": field("stalled_for_s"), "progress": field("progress"),
                    "file": file.to_string_lossy(), "hook": hook});
                Ok(())
            })
        };
        let options = WatchdogOptions { after_s, ..WatchdogOptions::default() };
        let dog = FrameStallWatchdog::new(pid, progress, stall_s, on_stall, options).map_err(|e| RunnerError::value(e.to_string()))?;
        self.lock().info.watchdog = Some((dog.start(), stall_s, last));
        Ok(())
    }

    fn watchdog_summary(&self) -> Value {
        let Some((mut dog, stall_s, last)) = self.lock().info.watchdog.take() else {
            return Value::Null;
        };
        dog.stop();
        let recorded = last.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let summary = json!({"captures": dog.captures(), "errors": dog.errors(), "stall_s": stall_s, "last": recorded});
        self.lock().info.watchdog = Some((dog, stall_s, last));
        summary
    }

    fn trace_stop(&self, args: &Map<String, Value>) -> Result<Value> {
        let (trace, detach_failed, recorder, detached, control, exe, sha256) = {
            let state = self.lock();
            let Some(trace) = state.trace.clone() else {
                return Err(RunnerError::value("no trace capture in this session"));
            };
            (
                trace,
                state.info.detach_failed,
                state.recorder.clone(),
                state.detached,
                state.control.clone(),
                state.target_exe.clone(),
                state.target_sha256.clone(),
            )
        };
        if trace.finalized() && !detach_failed {
            return Ok(json!({"stopped": true, "already": true, "health": trace.health()}));
        }
        let watchdog = self.watchdog_summary();
        let etw = self.etw_summary()?;
        if !detached
            && !trace.finalized()
            && let Some(control) = &control
            && let Err(error) = self.record_lifetimes(control, &trace, &exe, &sha256, true)
        {
            trace.note_error(format!("lifetimes at stop: {error}"));
        }
        let detach = match &recorder {
            Some((_, recorder)) => recorder.release(py::int_or(args, "timeout_ms", 3000)?),
            None => json!({"quiescent": true, "note": "the recorder was already gone"}),
        };
        let quiescent = detach.get("quiescent").is_some_and(py_truthy);
        // The recorder's last messages follow its reply: wait until every batch it says it sent has arrived.
        let deadline = Instant::now() + Duration::from_secs(3);
        while quiescent && Instant::now() < deadline && !trace.all_arrived() {
            std::thread::sleep(Duration::from_millis(20));
        }
        let reason = {
            let text = py::text(args, "reason");
            if text.is_empty() { "stopped".to_owned() } else { text }
        };
        let mut health = trace.finalize(Some(&detach), &reason)?; // idempotent on a retry
        if let Some(object) = health.as_object_mut() {
            object.insert("verify".into(), trace.verify());
        }
        {
            let mut state = self.lock();
            if quiescent {
                if let Some((_, recorder)) = state.recorder.take() {
                    recorder.unload();
                }
                state.info.detach_failed = false;
            } else {
                state.info.detach_failed = true;
                state.state = "trace_detach_failed".to_owned();
            }
        }
        self.publish()?;
        let safe_state = if quiescent { Value::Null } else { json!("recorder retained in pass-through; the session stays attached") };
        Ok(json!({"stopped": quiescent, "detach": detach, "health": health, "watchdog": watchdog, "etw": etw, "safe_state": safe_state}))
    }

    /// `trace_cleanup`: stop an active capture. The problems; a recorder that is not quiescent must not be freed.
    fn trace_cleanup(&self) -> Vec<String> {
        {
            let state = self.lock();
            match &state.trace {
                Some(trace) if !trace.finalized() || state.info.detach_failed => {}
                _ => return Vec::new(),
            }
        }
        let stop = json!({"reason": "session cleanup"});
        match stop.as_object().map_or(Ok(Value::Null), |args| self.trace_stop(args)) {
            Err(error) => vec![format!("trace stop: {}", error.message)],
            Ok(result) if !result.get("stopped").is_some_and(py_truthy) => {
                let note = result.get("detach").and_then(|d| d.get("note")).map(py_str).unwrap_or_default();
                vec![format!("trace recorder not quiescent ({note}); kept in pass-through and the session kept attached")]
            }
            Ok(_) => Vec::new(),
        }
    }
}

fn limit_of(args: &Map<String, Value>) -> Result<usize> {
    let limit = py::int_or(args, "limit", 40)?;
    if !(1..=200).contains(&limit) {
        return Err(RunnerError::value("limit must be 1..200"));
    }
    Ok(limit as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(name: &str) -> Arc<Agent> {
        let d = std::env::temp_dir().join("hy-recorder-agent").join(format!("{name}{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Arc::new(Agent::new(&d))
    }

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn a_status_has_the_python_keys() {
        let a = agent("status");
        let status = a.handle("status", &Map::new()).unwrap();
        for key in [
            "session",
            "state",
            "pid",
            "target_created_ms",
            "spawn_paused",
            "detached",
            "scripts",
            "paused_hooks",
            "last_sequence",
            "dropped_events",
            "log",
            "messages_seen",
            "worker_alive",
            "events",
            "truncated",
            "next_after",
        ] {
            assert!(status.get(key).is_some(), "{key}");
        }
        assert_eq!(status["state"], "starting");
        assert_eq!(
            a.handle("status", &map(json!({"limit": 0}))).unwrap_err().message,
            "status limit must be 1..200; after must be nonnegative"
        );
        assert_eq!(a.handle("status", &map(json!({"after": -1}))).unwrap_err().kind, "ValueError");
    }

    #[test]
    fn unknown_actions_are_refused() {
        let a = agent("served");
        assert!(a.handle("nonsense", &Map::new()).unwrap_err().message.starts_with("unsupported runtime action"));
        assert_eq!(a.handle("trace_status", &Map::new()).unwrap(), json!({"active": false}));
        assert_eq!(a.handle("trace_stop", &Map::new()).unwrap_err().message, "no trace capture in this session");
        assert_eq!(
            a.handle("resume", &Map::new()).unwrap_err().message,
            "resume is only for this session's paused spawn; use continue for a breakpoint"
        );
    }

    #[test]
    fn limits_are_checked_before_the_target_is_asked() {
        let a = agent("limits");
        assert_eq!(a.handle("modules", &map(json!({"limit": 201}))).unwrap_err().message, "limit must be 1..200");
        assert_eq!(a.handle("threads", &map(json!({"limit": 0}))).unwrap_err().message, "limit must be 1..200");
        assert_eq!(a.handle("modules", &Map::new()).unwrap_err().message, "target session is not attached");
    }

    #[test]
    fn a_capture_window_runs_without_a_target() {
        let a = agent("capture");
        let started = a.handle("capture", &map(json!({"op": "start", "name": "w"}))).unwrap();
        assert_eq!(started["state"], "open");
        assert_eq!(started["name"], "w");
        let id = started["capture"].as_str().unwrap().to_owned();
        assert!(id.starts_with("cap_"));
        let again = a.handle("capture", &map(json!({"op": "start"}))).unwrap_err();
        assert_eq!(again.message, format!("capture {id} is open; stop it first (one capture at a time)"));
        let wrong = a.handle("capture", &map(json!({"op": "stop", "capture": "other"}))).unwrap_err();
        assert_eq!(wrong.message, format!("the open capture is {id} (w)"));
        let closed = a.handle("capture", &map(json!({"op": "stop"}))).unwrap();
        assert_eq!(closed["state"], "closed");
        assert_eq!(closed["coverage"]["status"], "unknown");
        assert_eq!(a.handle("capture", &map(json!({"op": "stop"}))).unwrap_err().message, "no capture is open");
        let listed = a.handle("capture", &map(json!({"op": "list"}))).unwrap();
        assert_eq!(listed["captures"][0]["capture"], id.as_str());
        assert_eq!(a.handle("capture", &map(json!({"op": "verify", "capture": id}))).unwrap()["ok"], true);
        assert_eq!(
            a.handle("capture", &map(json!({"op": "x"}))).unwrap_err().message,
            "capture op is one of start, stop, read, verify, list, counters"
        );
        assert_eq!(a.handle("capture", &map(json!({"op": "list", "bad": 1}))).unwrap_err().message, "unknown capture options: bad");
        assert_eq!(
            a.handle("capture", &map(json!({"op": "scope"}))).unwrap_err().message,
            "no trace capture is running; there is no scope to change"
        );
    }

    #[test]
    fn the_trace_option_is_validated_before_any_marker() {
        let a = agent("option");
        let refuse = |trace: Value| a.handle("capture", &map(json!({"op": "start", "trace": trace}))).unwrap_err().message;
        assert_eq!(refuse(json!(1)), "trace is an object {session, owner, hooks, probes}");
        assert_eq!(refuse(json!({"nope": 1, "session": "s"})), "unknown trace options: nope");
        assert_eq!(refuse(json!({})), "trace.session is the name of the trace session the capture feeds");
        assert_eq!(refuse(json!({"session": "s", "hooks": "x"})), "trace.hooks is a list of hook ids");
        assert_eq!(
            refuse(json!({"session": "s", "hooks": ["h"]})),
            "trace.hooks without a probe: h (pass trace.probes from the verified profile)"
        );
        assert_eq!(a.lock().open_capture, None);
    }

    #[test]
    fn a_detached_session_refuses_everything_but_the_readers() {
        let a = agent("detached");
        a.lock().detached = true;
        assert_eq!(a.handle("modules", &Map::new()).unwrap_err().message, "target session is detached");
        assert_eq!(a.handle("capture", &map(json!({"op": "start"}))).unwrap_err().message, "target session is detached");
        assert!(a.handle("capture", &map(json!({"op": "list"}))).is_ok());
        assert!(a.handle("capture", &map(json!({"op": "counters"}))).is_ok());
    }

    #[test]
    fn detach_without_a_target_closes_the_agent() {
        let a = agent("detach");
        let reply = a.handle("detach", &Map::new()).unwrap();
        assert_eq!(
            reply,
            json!({"state": "detached", "target_state": "unknown", "pid": 0, "spawn_resumed": true, "scripts_released": true})
        );
        assert!(a.closed());
        let state = mailbox::read(&a.directory.join("state.json")).unwrap();
        assert_eq!(state["state"], "detached");
    }

    #[test]
    fn a_trace_start_refuses_bad_settings_before_arming() {
        let a = agent("settings");
        assert_eq!(a.handle("trace_start", &Map::new()).unwrap_err().message, "target session is not attached");
    }

    #[test]
    fn the_agent_library_is_named_in_the_refusal() {
        // SAFETY of the test's outcome: the env var names a path that does not exist, so nothing else can match.
        if std::env::var_os("HYDRALYSIS_AGENT_DLL").is_none() && agent_dll().is_err() {
            assert!(agent_dll().unwrap_err().message.contains("hy_agent_dll.dll"));
        }
    }
}
