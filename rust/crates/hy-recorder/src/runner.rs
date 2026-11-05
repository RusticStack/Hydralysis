//! The client side of a runtime session (`runtime.RuntimeRunner`): spawn and attach a worker, forward everything else to the
//! session's worker. The same refusals as the Python on validated inputs. What needs the Python analysis stack or its installer
//! answers `NotNative` for the host to hand over: `setup`, and with no [`Analysis`](crate::writers::Analysis) `writers` and a read or snapshot region that names a type.

use crate::capture;
use crate::error::{Result, RunnerError};
use crate::ipc;
use crate::mailbox::{self, LaneLock};
use crate::py;
use crate::snapshot;
use crate::target;
use crate::writers::{self, Analysis};
use hy_query::proc::{configure, identity, stop, terminate_tree};
use hy_store::config::{env, py_str, py_truthy, root_path, unix_now};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

const ACTION_NAMES: [&str; 24] = [
    "setup",
    "processes",
    "spawn",
    "attach",
    "status",
    "modules",
    "threads",
    "read",
    "patches",
    "observe",
    "break",
    "continue",
    "unload",
    "resume",
    "detach",
    "writers",
    "capture",
    "snapshot",
    "compare",
    "write",
    "watch",
    "trace_start",
    "trace_stop",
    "trace_status",
];
const MUTATING: [&str; 11] =
    ["observe", "break", "continue", "unload", "resume", "detach", "writers", "write", "watch", "trace_start", "trace_stop"];
const ATTRIBUTION: &str = "rusticre";
/// The pinned Frida release a conformance stamp names: `runtime.FRIDA_VERSION`, so a stamp is good for both implementations.
const STAMP_RELEASE: &str = "17.24.3";

/// Owner tokens of the sessions this process started (an MCP server keeps its own).
fn tokens() -> &'static Mutex<HashMap<String, String>> {
    static TOKENS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    TOKENS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The owner token this process holds for a session it started: what a call handed to another client must present.
pub fn token(session: &str) -> Option<String> {
    tokens().lock().unwrap_or_else(|p| p.into_inner()).get(session).cloned()
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_hex(data: &[u8]) -> String {
    hy_trace::wire::hex(&Sha256::digest(data))
}

/// `time.strftime("%Y-%m-%dT%H:%M:%S")`: local time as the C runtime gives it.
fn local_now() -> String {
    let mut now = SYSTEMTIME { wYear: 0, wMonth: 0, wDayOfWeek: 0, wDay: 0, wHour: 0, wMinute: 0, wSecond: 0, wMilliseconds: 0 };
    // SAFETY: the pointer is to a live SYSTEMTIME the call fills in.
    unsafe { GetLocalTime(&mut now) };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond)
}

/// `dict(ready, without ipc)`: authentication material belongs only in the worker's local ready record.
fn public_ready(ready: &Map<String, Value>) -> Value {
    Value::Object(ready.iter().filter(|(k, _)| k.as_str() != "ipc").map(|(k, v)| (k.clone(), v.clone())).collect())
}

fn worker_of(ready: &Map<String, Value>) -> Result<(u32, i64)> {
    let pid = ready.get("pid").map_or(Ok(0), py::int)?;
    let started = ready.get("started_ms").map_or(Ok(0), py::int)?;
    Ok((u32::try_from(pid).unwrap_or(0), started))
}

fn live(ready: &Map<String, Value>) -> Result<bool> {
    let (pid, started) = worker_of(ready)?;
    Ok(pid != 0 && identity(pid, started))
}

/// `hydra.identity()`: the harness the MCP client named, else `HARNESS`, else `cli`.
fn identity_who(harness: Option<&str>) -> (String, String) {
    let named = harness.map(str::to_owned).or_else(|| env("HARNESS").filter(|h| !h.is_empty()));
    (format!("{ATTRIBUTION}:{}", std::process::id()), named.unwrap_or_else(|| "cli".to_owned()))
}

fn not_native(why: &str) -> RunnerError {
    RunnerError::new("NotNative", why)
}

/// The `processes` action, as `runtime_worker --processes` prints it.
fn processes(args: &Map<String, Value>) -> Result<Value> {
    let limit = py::int_or(args, "limit", 40)?;
    if !(1..=200).contains(&limit) {
        return Err(RunnerError::value("limit must be 1..200"));
    }
    let all = target::processes()?;
    let rows: Vec<Value> = all.iter().take(limit as usize).map(|(pid, name)| json!({"pid": pid, "name": name})).collect();
    Ok(json!({"ok": true, "processes": rows, "total": all.len(), "truncated": all.len() as i64 > limit}))
}

/// `json.dumps(response)` with Python's default separators: the text of an error reply, keys as the wire orders them.
fn error_text(response: &Map<String, Value>) -> String {
    let mut ordered = Map::new();
    for key in ["id", "ok", "error", "error_type"] {
        if let Some(value) = response.get(key) {
            ordered.insert(key.to_owned(), value.clone());
        }
    }
    for (key, value) in response {
        if !ordered.contains_key(key) {
            ordered.insert(key.clone(), value.clone());
        }
    }
    let bytes = hy_core::json::dumps(
        &Value::Object(ordered),
        hy_core::json::Options { layout: hy_core::json::Layout::Spaced, sort_keys: false, ensure_ascii: true },
    );
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Sessions of one root, driven by a worker executable.
pub struct Runner {
    settings: Map<String, Value>,
    root: PathBuf,
    worker_exe: PathBuf,
    harness: Option<String>,
    analysis: Option<Arc<dyn Analysis>>,
}

impl Runner {
    /// A runner over the settings' root. `worker_exe` is started as `<worker_exe> --runtime-worker <session dir>`.
    pub fn new(settings: &Map<String, Value>, worker_exe: PathBuf) -> Result<Runner> {
        let root = root_path(&Value::Object(settings.clone()))?.join("runtime-sessions");
        std::fs::create_dir_all(&root).map_err(|e| RunnerError::os(&e))?;
        Ok(Runner { settings: settings.clone(), root, worker_exe, harness: None, analysis: None })
    }

    /// The harness a session's owner record names, when the MCP client said who it is.
    #[must_use]
    pub fn with_harness(mut self, harness: Option<&str>) -> Runner {
        self.harness = harness.map(str::to_owned);
        self
    }

    /// The saved analysis a typed read, a snapshot region naming a type and `writers` read. Without one they are `NotNative`.
    #[must_use]
    pub fn with_analysis(mut self, analysis: Arc<dyn Analysis>) -> Runner {
        self.analysis = Some(analysis);
        self
    }

    fn analysis(&self, what: &str) -> Result<&dyn Analysis> {
        self.analysis.as_deref().ok_or_else(|| not_native(what))
    }

    /// `RuntimeRunner.call`.
    pub fn call(&self, action: &str, args: &Map<String, Value>) -> Result<Value> {
        let mut args = args.clone();
        if !ACTION_NAMES.contains(&action) {
            return Err(RunnerError::value(format!("runtime action must be one of: {}", ACTION_NAMES.join(", "))));
        }
        if action == "setup" {
            return Err(not_native("setup installs the optional Python backend"));
        }
        if action == "processes" {
            return processes(&args);
        }
        if action == "spawn" || action == "attach" {
            return self.start(action, &args);
        }
        let session_id = py::text(&args, "session");
        if !is_lower_hex(&session_id, 32) {
            return Err(RunnerError::value("session must be the runtime session id returned by spawn/attach"));
        }
        let directory = self.root.join(&session_id);
        let op = py::text(&args, "op");
        // Reading a finished capture or comparing snapshots needs the session's files, not its worker.
        if action == "compare" {
            return snapshot::compare_snapshots(&self.root, &session_id, &args);
        }
        if action == "capture"
            && let Some(result) = capture::host_op(&directory, &session_id, &args)?
        {
            return Ok(result);
        }
        if action == "snapshot" && args.get("op").and_then(Value::as_str) == Some("list") {
            return snapshot::list_snapshots(&directory);
        }
        let ready = mailbox::read(&directory.join("ready.json"))?;
        if !live(&ready)? {
            let state = mailbox::read(&directory.join("state.json"))?;
            let log = directory.join("worker.log");
            if action == "status" {
                return Ok(json!({"session": session_id, "worker_alive": false, "state": state, "log": log.to_string_lossy()}));
            }
            if state.get("detached").is_some_and(py_truthy) {
                let ended = state.get("ended").filter(|e| py_truthy(e)).map_or_else(|| "detached".to_owned(), py_str);
                let pid = state.get("pid").map_or_else(|| "None".to_owned(), py_str);
                return Err(RunnerError::runtime(format!(
                    "runtime session {session_id} has ended ({ended}); the target was detached cleanly and keeps running: attach again with pid {pid}"
                )));
            }
            return Err(RunnerError::runtime(format!("runtime worker is no longer alive; target state is unknown; log={}", log.display())));
        }
        let remembered = crate::runner::tokens().lock().unwrap_or_else(|p| p.into_inner()).get(&session_id).cloned().unwrap_or_default();
        let presented = args.remove("owner").filter(py_truthy).map_or(remembered, |o| py_str(&o));
        let owner = mailbox::read(&directory.join("owner.json"))?;
        let owner_only = MUTATING.contains(&action) || (action == "capture" && (op == "start" || op == "stop"));
        let expected = owner.get("token_sha256").map(py_str).unwrap_or_default();
        if owner_only && !owner.is_empty() && !py::same_secret(&sha256_hex(presented.as_bytes()), &expected) {
            let field = |key: &str| owner.get(key).map_or_else(|| "None".to_owned(), py_str);
            return Err(RunnerError::permission(format!(
                "runtime session {session_id} is owned by {} ({}) since {}; other clients may use status, modules, threads, read and patches; driving it needs options.owner, the token its spawn/attach returned",
                field("client"),
                field("harness"),
                field("since")
            )));
        }
        if action == "read" && args.contains_key("type") {
            let resolved = writers::layout(self.analysis("a read that names a type needs the target's saved analysis")?, &mut args)?;
            args.extend(resolved);
        }
        if action == "writers" {
            let analysis = self.analysis("writers needs the target's saved analysis")?;
            let digest = mailbox::read(&directory.join("ready.json"))?.get("sha256").map(py_str).unwrap_or_default();
            let driven = writers::Driven { session: &session_id, token: &presented, owner: &owner, digest };
            return writers::writers(self, analysis, &driven, &args);
        }
        let names_type = |row: &Value| row.as_object().is_some_and(|region| region.contains_key("type"));
        if action == "snapshot" && args.get("regions").and_then(Value::as_array).is_some_and(|rows| rows.iter().any(names_type)) {
            writers::snapshot_layouts(self.analysis("a snapshot region that names a type needs the target's saved analysis")?, &mut args)?;
        }
        if action == "write" || action == "watch" {
            self.memory_gate(&directory, &mut args)?;
        }
        let timeout = args.remove("timeout_s").map_or(Ok(15), |t| py::int(&t))?;
        if !(1..=60).contains(&timeout) {
            return Err(RunnerError::value("runtime timeout_s must be 1..60"));
        }
        // `status` reads the worker's in-memory snapshot and needs no session lock: only a worker that says so in ready.json
        // answers it beside a running request.
        let lock_free = action == "status" && ready.get("concurrent_status") == Some(&json!(true));
        let _lock = if lock_free {
            None
        } else {
            Some(
                LaneLock::acquire(&directory.join(".request.lock"))
                    .ok_or_else(|| RunnerError::value("runtime session is busy; retry after the current bounded request"))?,
            )
        };
        let request_id = uuid::Uuid::new_v4().simple().to_string();
        let empty = Map::new();
        let endpoint = ready.get("ipc").and_then(Value::as_object).unwrap_or(&empty);
        let log = directory.join("worker.log");
        let response = match ipc::request(endpoint, &request_id, action, &args, timeout) {
            Ok(response) => response,
            Err(error) if error.kind == "TimeoutError" => {
                // The worker also attempts deadline cleanup. Retire only the identity-checked worker if native code failed to return.
                let (pid, started) = worker_of(&ready)?;
                stop(pid, started).map_err(RunnerError::runtime)?;
                return Err(RunnerError::timeout(format!(
                    "runtime request timed out; worker retired; target state unknown; log={}",
                    log.display()
                )));
            }
            Err(error) if error.kind == "OSError" => {
                return Err(RunnerError::runtime(format!(
                    "runtime IPC failed: errno=None winerror=None; log={}: {}",
                    log.display(),
                    error.message
                )));
            }
            Err(error) => return Err(error),
        };
        if response.get("ok") != Some(&json!(true)) {
            let kind = match response.get("error_type").and_then(Value::as_str) {
                Some("PermissionError") => "PermissionError",
                Some("ValueError") => "ValueError",
                _ => "RuntimeError",
            };
            return Err(RunnerError::new(kind, error_text(&response)));
        }
        if action == "detach" {
            self.release(owner.get("exe").and_then(Value::as_str).unwrap_or_default(), &session_id)?;
        }
        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }

    /// `_memory_gate`: the fixture gate of `write` and `watch`. The caller cannot supply it: the client adds it from its own settings
    /// and the conformance stamps it holds.
    fn memory_gate(&self, directory: &Path, args: &mut Map<String, Value>) -> Result<()> {
        args.remove("_gate");
        let digest = mailbox::read(&directory.join("start.json"))?.get("sha256").filter(|d| py_truthy(d)).map(py_str).unwrap_or_default();
        let settings = Value::Object(self.settings.clone());
        let listed = settings.get("runtime_fixture_sha256").and_then(Value::as_array).is_some_and(|rows| rows.contains(&json!(digest)));
        let mut gate = Map::new();
        gate.insert("fixture_sha256".into(), json!(if listed { digest.as_str() } else { "" }));
        gate.insert("frida".into(), json!(STAMP_RELEASE));
        gate.insert("conformance".into(), json!(settings.get("runtime_watch_conformance_run").is_some_and(py_truthy)));
        let stamps = self.root.parent().unwrap_or(&self.root).join("watch-stamps");
        match hy_runtime::authorize::lookup(&settings, &digest) {
            Ok(found) => {
                let ranges: Vec<Value> =
                    found.ranges.iter().map(|range| json!({"module": range.module, "start": range.start, "end": range.end})).collect();
                let actions: Vec<&str> = found.actions.iter().map(|action| action.name()).collect();
                gate.insert(
                    "authorized".into(),
                    json!({"sha256": found.sha256, "actions": actions, "max_size": found.max_size, "ranges": ranges, "note": found.note}),
                );
                let stamp = mailbox::read(&stamps.join("authorized").join(format!("{digest}.json")))?;
                if !stamp.is_empty() {
                    gate.insert("authorized_stamp".into(), Value::Object(stamp));
                }
            }
            Err(why) if settings.get("runtime_authorized_targets").is_some_and(py_truthy) => {
                gate.insert("authorization_error".into(), json!(why));
            }
            Err(_) => {}
        }
        let mut held = Map::new();
        for arch in ["x64", "x86"] {
            let stamp = mailbox::read(&stamps.join(format!("{arch}.json")))?;
            if !stamp.is_empty() {
                held.insert(arch.to_owned(), Value::Object(stamp));
            }
        }
        gate.insert("stamps".into(), Value::Object(held));
        args.insert("_gate".into(), Value::Object(gate));
        Ok(())
    }

    fn start(&self, action: &str, args: &Map<String, Value>) -> Result<Value> {
        let allowed: &[&str] = if action == "spawn" { &["argv", "cwd", "env", "exe", "sha256"] } else { &["exe", "pid", "sha256"] };
        let mut unknown: Vec<&str> = args.keys().map(String::as_str).filter(|k| !allowed.contains(k)).collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            return Err(RunnerError::value(format!("unknown {action} options: {}; accepted: {}", unknown.join(", "), allowed.join(", "))));
        }
        let exe_text = py::text(args, "exe");
        let exe = target::resolve(Path::new(&exe_text));
        if exe_text.is_empty() || !exe.is_file() {
            return Err(RunnerError::value(format!("{action} requires options.exe: the exact executable path")));
        }
        let expected = py::text(args, "sha256").to_lowercase();
        if !is_lower_hex(&expected, 64) {
            return Err(RunnerError::value(format!(
                "{action} requires options.sha256: the full SHA-256 of options.exe, so that a mistyped path cannot select another program"
            )));
        }
        let digest = sha256_hex(&std::fs::read(&exe).map_err(|e| RunnerError::os(&e))?);
        if expected != digest {
            return Err(RunnerError::value(format!("options.sha256 does not match {} (its SHA-256 is {digest})", exe.display())));
        }
        let argv = args.get("argv").cloned().unwrap_or(json!([]));
        if !argv.as_array().is_some_and(|rows| rows.len() <= 100 && rows.iter().all(Value::is_string)) {
            return Err(RunnerError::value("argv must be a list of at most 100 strings"));
        }
        let mut cwd = Value::Null;
        if let Some(given) = args.get("cwd") {
            let good = given.as_str().map(Path::new).filter(|p| p.is_absolute() && p.is_dir());
            let Some(good) = good else {
                return Err(RunnerError::value("options.cwd must be an absolute, existing directory"));
            };
            cwd = json!(target::resolve(good).to_string_lossy());
        }
        let child_env = args.get("env").cloned().unwrap_or(json!({}));
        let env_ok = child_env.as_object().is_some_and(|table| {
            table.len() <= 64
                && table.iter().all(|(key, value)| {
                    value.as_str().is_some_and(|text| {
                        !key.is_empty()
                            && !key.contains('=')
                            && !key.contains('\0')
                            && !text.contains('\0')
                            && key.chars().count() <= 256
                            && text.chars().count() <= 32768
                    })
                })
        });
        if !env_ok {
            return Err(RunnerError::value("options.env must map at most 64 variable names to string values"));
        }
        let pid = args.get("pid").filter(|p| !p.is_boolean()).map_or(Ok(0), py::int)?;
        if action == "attach" && (args.get("pid").is_some_and(Value::is_boolean) || pid <= 0) {
            return Err(RunnerError::value("attach requires options.pid: a positive process id"));
        }
        self.external_lock(action, &exe)?;
        let session_id = uuid::Uuid::new_v4().simple().to_string();
        let token = py::token_hex(16)?;
        self.claim(&exe, &session_id)?;
        let directory = self.root.join(&session_id);
        std::fs::create_dir(&directory).map_err(|e| RunnerError::os(&e))?;
        let (client, harness) = identity_who(self.harness.as_deref());
        let exe_text = exe.to_string_lossy().into_owned();
        let owner = json!({"client": client, "harness": harness, "exe": exe_text, "token_sha256": sha256_hex(token.as_bytes()), "since": local_now()});
        mailbox::write(&directory.join("owner.json"), &owner)?;
        tokens().lock().unwrap_or_else(|p| p.into_inner()).insert(session_id.clone(), token.clone());
        let idle = self.settings.get("runtime_idle_s").map_or(Ok(600), py::int)?;
        let initial = json!({"action": action, "exe": exe_text, "sha256": digest, "argv": argv, "cwd": cwd, "env": child_env, "pid": pid, "session": session_id, "idle_s": idle});
        mailbox::write(&directory.join("start.json"), &initial)?;
        let log = directory.join("worker.log");
        let output = std::fs::File::create(&log).map_err(|e| RunnerError::os(&e))?;
        let errors = output.try_clone().map_err(|e| RunnerError::os(&e))?;
        let mut command = Command::new(&self.worker_exe);
        command.arg("--runtime-worker").arg(&directory);
        configure(&mut command).stdout(Stdio::from(output)).stderr(Stdio::from(errors));
        let mut process = command.spawn().map_err(|e| RunnerError::os(&e))?;
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let mut ready = mailbox::read(&directory.join("ready.json"))?;
            if !ready.is_empty() {
                ready.insert("group_id".into(), json!(process.id()));
                mailbox::write(&directory.join("ready.json"), &Value::Object(ready.clone()))?;
                if !ready.get("ok").is_some_and(py_truthy) {
                    let waited = Instant::now() + Duration::from_secs(10);
                    while Instant::now() < waited && matches!(process.try_wait(), Ok(None)) {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    let error = ready.get("error").map_or_else(|| "None".to_owned(), py_str);
                    return Err(RunnerError::runtime(format!("runtime startup failed: {error}; log={}", log.display())));
                }
                let target = ready.get("target").cloned().unwrap_or(json!({}));
                let mut env_keys: Vec<String> = child_env.as_object().map(|t| t.keys().cloned().collect()).unwrap_or_default();
                env_keys.sort_unstable();
                return Ok(json!({"session": session_id, "owner": token, "pid": target.get("pid"), "arch": target.get("arch"),
                    "pointer_size": target.get("pointer_size"), "state": ready.get("state"), "exe": exe_text, "sha256": digest, "cwd": cwd,
                    "env_keys": env_keys, "worker": public_ready(&ready), "log": log.to_string_lossy()}));
            }
            if let Ok(Some(status)) = process.try_wait() {
                let code = status.code().map_or_else(|| "None".to_owned(), |c| c.to_string());
                return Err(RunnerError::runtime(format!(
                    "runtime worker exited {code}; install optional backend with action=setup; log={}",
                    log.display()
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // The worker itself publishes a deadline cleanup before this budget expires.
        let ready = mailbox::read(&directory.join("ready.json"))?;
        if ready.is_empty() {
            terminate_tree(process.id()).map_err(RunnerError::runtime)?;
        } else {
            let (worker, started) = worker_of(&ready)?;
            stop(worker, started).map_err(RunnerError::runtime)?;
        }
        Err(RunnerError::timeout(format!("runtime startup timed out; target state unknown; inspect {}", log.display())))
    }

    // ---- one driving session per executable, and an optional external game lock ----------------

    fn lock_path(&self, exe: &Path) -> PathBuf {
        let key = sha256_hex(target::normcase(&exe.to_string_lossy()).as_bytes());
        self.root.parent().unwrap_or(&self.root).join("runtime-locks").join(format!("{}.json", &key[..16]))
    }

    fn claim(&self, exe: &Path, session_id: &str) -> Result<()> {
        let path = self.lock_path(exe);
        let _guard = hy_core::lock::lock(&path.with_extension("lock"), 5.0, "runtime lock")?;
        let held = mailbox::read(&path)?;
        if let Some(holder) = held.get("session").and_then(Value::as_str) {
            let starting = unix_now() - held.get("at").and_then(Value::as_f64).unwrap_or(0.0) < 60.0
                && !self.root.join(holder).join("ready.json").exists();
            // A session whose target process has exited drives nothing, whatever its worker does.
            let target = mailbox::read(&self.root.join(holder).join("state.json"))?;
            let pid = target.get("pid").filter(|p| py_truthy(p)).map(py::int).transpose()?;
            let created = target.get("target_created_ms").filter(|c| py_truthy(c)).map(py::int).transpose()?;
            let gone = matches!((pid, created), (Some(pid), Some(created)) if !identity(pid as u32, created));
            let alive = live(&mailbox::read(&self.root.join(holder).join("ready.json"))?)?;
            if !gone && (alive || starting) {
                let field = |key: &str| held.get(key).map_or_else(|| "None".to_owned(), py_str);
                let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                return Err(RunnerError::permission(format!(
                    "{name} is driven by runtime session {holder} of {} ({}) since {}; one session drives a program at a time: read its status, or wait for its detach",
                    field("client"),
                    field("harness"),
                    field("since")
                )));
            }
        }
        let (client, harness) = identity_who(self.harness.as_deref());
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| RunnerError::os(&e))?;
        }
        mailbox::write(
            &path,
            &json!({"session": session_id, "client": client, "harness": harness, "exe": exe.to_string_lossy(), "since": local_now(), "at": unix_now()}),
        )
    }

    fn release(&self, exe: &str, session_id: &str) -> Result<()> {
        if exe.is_empty() {
            return Ok(());
        }
        let path = self.lock_path(Path::new(exe));
        if mailbox::read(&path)?.get("session").and_then(Value::as_str) == Some(session_id) {
            mailbox::remove(&path).map_err(|e| RunnerError::os(&e))?;
        }
        Ok(())
    }

    /// A project's own game lock (`runtime_lock_check`: a command; non-zero exit refuses).
    fn external_lock(&self, action: &str, exe: &Path) -> Result<()> {
        let Some(command) = self.settings.get("runtime_lock_check").filter(|c| py_truthy(c)) else {
            return Ok(());
        };
        let parts: Option<Vec<&str>> = command.as_array().and_then(|rows| rows.iter().map(Value::as_str).collect());
        let Some((program, rest)) = parts.as_deref().and_then(<[&str]>::split_first) else {
            return Err(RunnerError::value("runtime_lock_check must be a command as a list of strings"));
        };
        let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut child = Command::new(program);
        child.args(rest).arg("--tool").arg(ATTRIBUTION).arg("--command").arg(format!("{action} {name}"));
        let result = configure(&mut child).output().map_err(|e| RunnerError::os(&e))?;
        if !result.status.success() {
            let text = format!("{}{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
            let trimmed = text.trim();
            let tail: String = trimmed.chars().rev().take(1500).collect::<Vec<_>>().into_iter().rev().collect();
            return Err(RunnerError::permission(format!(
                "the external game lock refused {action} (exit {}): {tail}",
                result.status.code().unwrap_or(-1)
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: &str = "0123456789abcdef0123456789abcdef";

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    /// A data root must have no dot-prefixed folder, which a temporary folder may: under the test executable's folder instead.
    fn scratch(name: &str) -> PathBuf {
        let exe = std::env::current_exe().unwrap();
        exe.parent().unwrap().join("hy-recorder-tests").join(format!("{name}-{}", std::process::id()))
    }

    fn runner(name: &str) -> (Runner, PathBuf) {
        let root = scratch(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let settings = map(json!({"root": root.to_string_lossy()}));
        (Runner::new(&settings, PathBuf::from("no-such-worker.exe")).unwrap(), root)
    }

    /// A file that is not a 32-bit image, with its digest.
    fn program(root: &Path) -> (PathBuf, String) {
        let path = root.join("program.exe");
        std::fs::write(&path, b"not a program").unwrap();
        let digest = sha256_hex(b"not a program");
        (target::resolve(&path), digest)
    }

    fn refuse(runner: &Runner, action: &str, args: Value) -> RunnerError {
        runner.call(action, &map(args)).unwrap_err()
    }

    #[test]
    fn the_action_and_session_are_checked_first() {
        let (r, _) = runner("names");
        assert!(refuse(&r, "nope", json!({})).message.starts_with("runtime action must be one of: setup, processes, spawn"));
        assert_eq!(refuse(&r, "status", json!({})).message, "session must be the runtime session id returned by spawn/attach");
        assert_eq!(refuse(&r, "status", json!({"session": "ABC"})).kind, "ValueError");
        assert_eq!(refuse(&r, "setup", json!({})).kind, "NotNative");
    }

    #[test]
    fn processes_are_listed_with_this_one_among_them() {
        let (r, _) = runner("processes");
        assert_eq!(refuse(&r, "processes", json!({"limit": 0})).message, "limit must be 1..200");
        let listed = r.call("processes", &map(json!({"limit": 200}))).unwrap();
        assert_eq!(listed["ok"], true);
        let all = target::processes().unwrap();
        assert!(all.iter().any(|(pid, _)| *pid == std::process::id()));
        assert!(listed["total"].as_u64().unwrap() > 0);
        let one = r.call("processes", &map(json!({"limit": 1}))).unwrap();
        assert_eq!(one["processes"].as_array().unwrap().len(), 1);
        assert_eq!(one["truncated"], one["total"].as_u64().unwrap() > 1);
    }

    #[test]
    fn the_memory_gate_comes_from_the_client_alone() {
        let root = scratch("gate");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let digest = "a".repeat(64);
        let settings = map(json!({"root": root.to_string_lossy(), "runtime_fixture_sha256": [digest]}));
        let r = Runner::new(&settings, PathBuf::from("w.exe")).unwrap();
        let directory = root.join("runtime-sessions").join(SESSION);
        std::fs::create_dir_all(&directory).unwrap();
        mailbox::write(&directory.join("start.json"), &json!({"sha256": digest})).unwrap();
        mailbox::write(&root.join("watch-stamps").join("x64.json"), &json!({"result": "pass"})).unwrap();
        let mut args = map(json!({"_gate": {"fixture_sha256": "forged", "authorized": {}}}));
        r.memory_gate(&directory, &mut args).unwrap();
        assert_eq!(
            args["_gate"],
            json!({"fixture_sha256": digest, "frida": "17.24.3", "conformance": false, "stamps": {"x64": {"result": "pass"}}})
        );
        let listed = map(json!({"root": root.to_string_lossy(), "runtime_authorized_targets": [
            {"sha256": digest, "actions": ["write"], "max_size": 8, "ranges": [{"module": "A.exe", "rva_start": "0x10", "rva_end": "0x20"}]}]}));
        let r = Runner::new(&listed, PathBuf::from("w.exe")).unwrap();
        let mut args = Map::new();
        r.memory_gate(&directory, &mut args).unwrap();
        assert_eq!(args["_gate"]["fixture_sha256"], "");
        assert_eq!(args["_gate"]["authorized"]["ranges"], json!([{"module": "a.exe", "start": 16, "end": 32}]));
        let other = map(json!({"root": root.to_string_lossy(), "runtime_authorized_targets": [{"sha256": "b".repeat(64)}]}));
        let r = Runner::new(&other, PathBuf::from("w.exe")).unwrap();
        let mut args = Map::new();
        r.memory_gate(&directory, &mut args).unwrap();
        assert_eq!(args["_gate"]["authorization_error"], "this build's SHA-256 is not in runtime_authorized_targets");
    }

    #[test]
    fn start_refusals_have_the_python_words() {
        let (r, root) = runner("start");
        assert_eq!(refuse(&r, "spawn", json!({"bad": 1})).message, "unknown spawn options: bad; accepted: argv, cwd, env, exe, sha256");
        assert_eq!(refuse(&r, "attach", json!({"argv": []})).message, "unknown attach options: argv; accepted: exe, pid, sha256");
        assert_eq!(refuse(&r, "spawn", json!({})).message, "spawn requires options.exe: the exact executable path");
        let (exe, digest) = program(&root);
        let path = exe.to_string_lossy();
        assert_eq!(
            refuse(&r, "attach", json!({"exe": path})).message,
            "attach requires options.sha256: the full SHA-256 of options.exe, so that a mistyped path cannot select another program"
        );
        let wrong = "0".repeat(64);
        assert_eq!(
            refuse(&r, "spawn", json!({"exe": path, "sha256": wrong})).message,
            format!("options.sha256 does not match {path} (its SHA-256 is {digest})")
        );
        let good = json!({"exe": path, "sha256": digest});
        let with = |key: &str, value: Value| {
            let mut args = good.as_object().cloned().unwrap();
            args.insert(key.into(), value);
            Value::Object(args)
        };
        assert_eq!(refuse(&r, "spawn", with("argv", json!("x"))).message, "argv must be a list of at most 100 strings");
        assert_eq!(refuse(&r, "spawn", with("cwd", json!("relative"))).message, "options.cwd must be an absolute, existing directory");
        assert_eq!(
            refuse(&r, "spawn", with("env", json!({"A=B": "x"}))).message,
            "options.env must map at most 64 variable names to string values"
        );
        assert_eq!(
            refuse(&r, "spawn", with("env", json!({"A": 1}))).message,
            "options.env must map at most 64 variable names to string values"
        );
        assert_eq!(refuse(&r, "attach", good.clone()).message, "attach requires options.pid: a positive process id");
        assert_eq!(refuse(&r, "attach", with("pid", json!(true))).message, "attach requires options.pid: a positive process id");
    }

    #[test]
    fn a_session_with_no_worker_says_what_is_known() {
        let (r, root) = runner("ended");
        let status = r.call("status", &map(json!({"session": SESSION}))).unwrap();
        assert_eq!(status["worker_alive"], false);
        assert_eq!(status["state"], json!({}));
        let directory = root.join("runtime-sessions").join(SESSION);
        let unknown = refuse(&r, "detach", json!({"session": SESSION}));
        assert!(unknown.message.starts_with("runtime worker is no longer alive; target state is unknown; log="));
        std::fs::create_dir_all(&directory).unwrap();
        mailbox::write(&directory.join("state.json"), &json!({"detached": true, "pid": 12, "ended": "idle"})).unwrap();
        assert_eq!(
            refuse(&r, "resume", json!({"session": SESSION})).message,
            format!(
                "runtime session {SESSION} has ended (idle); the target was detached cleanly and keeps running: attach again with pid 12"
            )
        );
    }

    #[test]
    fn capture_readers_need_only_the_files() {
        let (r, _) = runner("files");
        assert_eq!(r.call("capture", &map(json!({"session": SESSION, "op": "list"}))).unwrap(), json!({"captures": []}));
        assert_eq!(refuse(&r, "capture", json!({"session": SESSION, "op": "read"})).message, "this session has no capture");
    }

    #[test]
    fn a_program_is_driven_by_one_session() {
        let (r, root) = runner("claim");
        let (exe, _) = program(&root);
        r.claim(&exe, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        // The holder has not published ready.json and claimed just now: it is starting.
        let error = r.claim(&exe, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap_err();
        assert_eq!(error.kind, "PermissionError");
        assert!(error.message.starts_with("program.exe is driven by runtime session aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa of "));
        assert!(error.message.ends_with("one session drives a program at a time: read its status, or wait for its detach"));
        r.release(&exe.to_string_lossy(), "cccccccccccccccccccccccccccccccc").unwrap();
        assert!(r.claim(&exe, "dddddddddddddddddddddddddddddddd").is_err(), "another session's release is a no-op");
        r.release(&exe.to_string_lossy(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        r.claim(&exe, "dddddddddddddddddddddddddddddddd").unwrap();
    }

    #[test]
    fn the_external_lock_must_be_a_command() {
        let root = scratch("extlock");
        std::fs::create_dir_all(&root).unwrap();
        let settings = map(json!({"root": root.to_string_lossy(), "runtime_lock_check": "x"}));
        let r = Runner::new(&settings, PathBuf::from("w.exe")).unwrap();
        assert_eq!(
            r.external_lock("spawn", Path::new("a.exe")).unwrap_err().message,
            "runtime_lock_check must be a command as a list of strings"
        );
    }

    #[test]
    fn since_is_the_local_time_with_no_zone() {
        let text = local_now();
        assert_eq!(text.len(), 19, "{text}");
        assert_eq!((&text[4..5], &text[10..11], &text[13..14]), ("-", "T", ":"));
    }

    #[test]
    fn an_error_reply_is_the_json_python_would_print() {
        let reply = map(json!({"error": "bad é", "error_type": "ValueError", "id": "x", "ok": false}));
        assert_eq!(error_text(&reply), "{\"id\": \"x\", \"ok\": false, \"error\": \"bad \\u00e9\", \"error_type\": \"ValueError\"}");
    }
}
