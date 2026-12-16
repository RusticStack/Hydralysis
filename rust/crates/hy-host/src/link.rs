//! One engine connection: `hydra.Engine` over the vendored `hydra-client`.
//!
//! One connection per process, root, role and lane, shared by every handle of that key; `reset` closes it for all of them, as
//! the Python class does. Joining a running daemon is its endpoint file, its lock and the native hello; anything else (no daemon,
//! a stale endpoint, another install, a wedged daemon) goes to the Rust launcher of `hydra-client`, in this process.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use hy_engine::hydra::{ErrorParts, engine_error_text, idempotent_command, query_reads, read_action, script_action};
use hy_query::session::{Engine, EngineError};
use hy_views::layout::{Settings, root_path};
use hydra_client::{ConnectOptions, Endpoint, Error as ClientError, Session};
use serde_json::{Map, Value, json};

/// `hydra.RELEASE`, `PROTOCOL`, `PROTOCOL_MIN`, `INSTANCE`, `ATTRIBUTION`. `tests/test_native_host.py` holds them equal.
pub const RELEASE: &str = "12.3-hydra.7";
pub const PROTOCOL: i64 = 3;
pub const PROTOCOL_MIN: i64 = 2;
pub const INSTANCE: &str = "rusticre";
pub const ATTRIBUTION: &str = "rusticre";
const STALE_S: f64 = 30.0;
const HELLO_DEADLINE_S: f64 = 5.0;
/// A code of this crate only: the connection could not be made, which Python raises as `RuntimeError`, not `EngineError`.
pub const NOT_CONNECTED: &str = "_not_connected";
/// As [`NOT_CONNECTED`], where Python raises `OSError`: the words are the file system's.
pub const NOT_CONNECTED_OS: &str = "_not_connected_os";

static RUSTIC_QUERY: &[u8] = include_bytes!("../../../../native/hydralysis-mcp/resources/scripts/RusticQuery.java");
static RUSTIC_SETUP: &[u8] = include_bytes!("../../../../native/hydralysis-mcp/resources/scripts/RusticSetup.java");

#[derive(Default)]
struct Shared {
    sessions: HashMap<String, Arc<Session>>,
    used: HashMap<String, Instant>,
}

fn shared() -> &'static Mutex<Shared> {
    static SHARED: OnceLock<Mutex<Shared>> = OnceLock::new();
    SHARED.get_or_init(Mutex::default)
}

fn guard<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

type Gates = Mutex<HashMap<String, Arc<Mutex<()>>>>;

fn gates() -> &'static Gates {
    static GATES: OnceLock<Gates> = OnceLock::new();
    GATES.get_or_init(Mutex::default)
}

/// `Engine.stop`'s `pool.close_all` and `reset`: close every connection this process holds, so that a `backend stop` is
/// not refused because of this host's own clients ("N other client(s) are connected"). The next call connects again.
pub fn close_all() {
    let sessions: Vec<(String, Arc<Session>)> = {
        let mut state = guard(shared());
        state.used.clear();
        state.sessions.drain().collect()
    };
    for (key, session) in sessions {
        session.close_ref();
        crate::copies::forget_key(&key);
    }
}

/// `hydra.state_dir`.
#[must_use]
pub fn state_dir(settings: &Settings) -> PathBuf {
    root_path(settings).join("hydra").join("state")
}

/// `hydra.script_dirs`: Hydralysis's own scripts, then the staged user scripts.
#[must_use]
pub fn script_dirs(settings: &Settings) -> [PathBuf; 2] {
    let base = root_path(settings).join("hydra");
    [base.join("scripts"), base.join("user-scripts")]
}

/// `hydra.sync_scripts`: the engine only loads scripts from its script path, and Hydralysis's live under its root.
pub fn sync_scripts(settings: &Settings) -> std::io::Result<()> {
    let [own, user] = script_dirs(settings);
    std::fs::create_dir_all(&own)?;
    std::fs::create_dir_all(&user)?;
    for (name, data) in [("RusticQuery.java", RUSTIC_QUERY), ("RusticSetup.java", RUSTIC_SETUP)] {
        let destination = own.join(name);
        if std::fs::read(&destination).ok().as_deref() != Some(data) {
            write_atomically(&destination, data)?;
        }
    }
    Ok(())
}

/// `hydra.write_daemon_config`: read by the engine's launcher, so plain JSON and never sealed.
fn write_daemon_config(settings: &Settings) -> Result<(), String> {
    let state = state_dir(settings);
    let root = root_path(settings);
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(root.join("hydra").join("tmp")).map_err(|e| e.to_string())?;
    let wanted = hy_engine::hydra::daemon_config(settings, &root).map_err(|e| format!("{e:?}"))?;
    let path = state.join("config.json");
    let current: Option<Value> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
    if current.as_ref() != Some(&wanted) {
        let text = serde_json::to_vec_pretty(&wanted).map_err(|e| e.to_string())?;
        hy_core::fsio::atomic_write_point(&path, &text, "daemon_config", true).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn install_ok(ghidra: &Path, endpoint: &Value) -> bool {
    let Ok(base) = std::fs::canonicalize(ghidra) else {
        return false;
    };
    let ok = base.join("Ghidra").join("application.properties").is_file()
        && base.join("Ghidra").join("Framework").join("Utility").join("lib").join("Utility.jar").is_file()
        && base.join("Ghidra").join("Features").join("HeadlessSession").join("lib").join("HeadlessSession.jar").is_file();
    if !ok {
        return false;
    }
    if let Some(theirs) = endpoint.get("install").and_then(Value::as_str).filter(|t| !t.is_empty())
        && std::fs::canonicalize(theirs).ok().as_deref() != Some(base.as_path())
    {
        return false;
    }
    let low = endpoint.get("protocolMin").or_else(|| endpoint.get("protocol")).and_then(Value::as_i64);
    let high = endpoint.get("protocolMax").or_else(|| endpoint.get("protocol")).and_then(Value::as_i64);
    matches!((low, high), (Some(low), Some(high)) if high >= PROTOCOL_MIN && low <= PROTOCOL)
}

/// Whether a process holds the daemon's lock file (the library's `FileLock.try_acquire`, a lock of its first byte).
fn daemon_lock_held(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{LockFile, UnlockFile};
        let Ok(file) = std::fs::OpenOptions::new().read(true).write(true).open(path) else {
            return false;
        };
        let handle = file.as_raw_handle() as HANDLE;
        // SAFETY: the handle is valid for the life of `file`; a granted lock is released before the file closes.
        unsafe {
            if LockFile(handle, 0, 0, 1, 0) == 0 {
                return true;
            }
            UnlockFile(handle, 0, 0, 1, 0);
        }
        false
    }
    #[cfg(not(windows))]
    {
        hy_views::locks::held(path)
    }
}

/// The caller's name for the engine (`hydra._IDENTITY`).
#[must_use]
pub fn identity() -> (String, String) {
    (format!("{ATTRIBUTION}:{}", std::process::id()), hy_views::records::agent_name())
}

/// Join the running daemon, or `None` when anything is not plain (no daemon, a stale endpoint, another install, no answer).
#[must_use]
pub fn attach(settings: &Settings) -> Option<Session> {
    let ghidra = settings.get("hydra_dir").and_then(Value::as_str)?;
    let state = state_dir(settings);
    let endpoint = Endpoint::from_state(&state, INSTANCE).ok()?;
    if !daemon_lock_held(&state.join(format!("{INSTANCE}.lock"))) || !install_ok(Path::new(ghidra), &endpoint.value) {
        return None;
    }
    let (client, harness) = identity();
    let options = ConnectOptions { hello_deadline: Some(HELLO_DEADLINE_S), ..ConnectOptions::new(client, harness) };
    Session::connect(endpoint, &options).ok()
}

/// `Engine._connect`'s failures: `RuntimeError` for a refusal and a launch that failed, `OSError` for the rest.
#[cfg(windows)]
fn launcher_failure(settings: &Settings, command: &str, error: &ClientError) -> EngineError {
    use hydra_client::error::code;
    match error {
        ClientError::Session(found) if found.code == code::INCOMPATIBLE => not_connected(
            command,
            format!("Hydra engine refused: {error}. Stop the old daemon (backend action=stop) or install the pinned release {RELEASE}"),
        ),
        ClientError::Launch(_) => not_connected(
            command,
            format!("Hydra engine did not start: {error}; log {}", state_dir(settings).join(format!("{INSTANCE}.log")).display()),
        ),
        _ => EngineError {
            code: NOT_CONNECTED_OS.into(),
            message: error.to_string(),
            details: Map::new(),
            command: command.into(),
            text: error.to_string(),
        },
    }
}

/// `Engine._starting`: one start of a state folder's daemon at a time in this process.
#[cfg(windows)]
fn starting() -> &'static Mutex<()> {
    static STARTING: Mutex<()> = Mutex::new(());
    &STARTING
}

/// Everything [`attach`] would not do: the launcher decides, says why, and starts the daemon when it is not running.
#[cfg(windows)]
fn launch(settings: &Settings, command: &str) -> Result<Session, EngineError> {
    use hydra_client::launcher::{Daemon, DaemonOptions, ENDPOINT_WAIT_S, Force, Start};
    let (client, harness) = identity();
    let ghidra = settings.get("hydra_dir").and_then(Value::as_str).map(str::to_string);
    let state_path = state_dir(settings);
    refuse_after_stop(settings, command)?;
    let state = Some(state_path.to_string_lossy().into_owned());
    let _turn = guard(starting());
    let daemon = Daemon::new(DaemonOptions { ghidra, state, instance: INSTANCE.to_string(), ..DaemonOptions::default() })
        .map_err(|error| launcher_failure(settings, command, &ClientError::from(error)))?;
    let joined =
        daemon.connect(&client, &harness, Start::IfAbsent, ENDPOINT_WAIT_S).map_err(|error| launcher_failure(settings, command, &error))?;
    if joined.started {
        hy_core::iotrace::mark("daemon", &format!("started the daemon: {command}"));
    }
    // The stop may have been recorded between the check above and the start: the daemon this worker just started goes again.
    if joined.started
        && let Some(why) = hy_engine::stops::refused_start(&state_path, INSTANCE)
    {
        joined.close();
        let _ = daemon.stop(Force::No, 30.0);
        return Err(not_connected(command, why));
    }
    Ok(joined.session)
}

/// The launcher is Windows only.
#[cfg(not(windows))]
fn launch(_settings: &Settings, command: &str) -> Result<Session, EngineError> {
    Err(not_connected(command, "no daemon is running, and this process has no launcher".to_string()))
}

/// Make sure this root's daemon runs: its configuration and scripts written, the launcher asked. A client that holds its own connection
/// then joins what runs (the `trace` tool does).
///
/// # Errors
/// The launcher's refusal, in `launcher_failure`'s words.
pub fn start_daemon(settings: &Settings, command: &str) -> Result<(), EngineError> {
    refuse_after_stop(settings, command)?;
    write_daemon_config(settings).map_err(|e| not_connected(command, e))?;
    sync_scripts(settings).map_err(|e| not_connected(command, e.to_string()))?;
    launch(settings, command)?.close_ref();
    Ok(())
}

/// A background job that outlived a stop does not bring the daemon back (see `hy_engine::stops`): it fails as a connection
/// that could not be made, before anything is written.
fn refuse_after_stop(settings: &Settings, command: &str) -> Result<(), EngineError> {
    match hy_engine::stops::refused_start(&state_dir(settings), INSTANCE) {
        Some(why) => {
            hy_core::iotrace::mark("daemon", &format!("start refused after a stop: {command}"));
            Err(not_connected(command, why))
        }
        None => Ok(()),
    }
}

fn not_connected(command: &str, message: String) -> EngineError {
    EngineError { code: NOT_CONNECTED.into(), message: message.clone(), details: Map::new(), command: command.into(), text: message }
}

/// Asked while a request is in flight: true ends it.
pub type Cancel = Arc<dyn Fn() -> bool + Send + Sync>;

/// A handle on the connection of one (root, role, lane).
#[derive(Clone)]
pub struct Link {
    settings: Settings,
    start: bool,
    key: String,
    cancel: Option<Cancel>,
}

impl Link {
    #[must_use]
    pub fn new(settings: &Settings, role: &str, lane: &str, start: bool) -> Self {
        let root = root_path(settings).to_string_lossy().into_owned();
        let root = if cfg!(windows) { root.to_lowercase() } else { root };
        let key = if lane.is_empty() { format!("{root}|{role}") } else { format!("{root}|{role}|{lane}") };
        Self { settings: settings.clone(), start, key, cancel: None }
    }

    #[must_use]
    pub fn reader(settings: &Settings) -> Self {
        Self::new(settings, "reader", "", true)
    }

    /// `workcopy.writer_for`: the writer connection of one view, private to it.
    #[must_use]
    pub fn writer(settings: &Settings, target_key: &str, start: bool) -> Self {
        Self::new(settings, "writer", target_key, start)
    }

    /// This handle's calls end when FLAG says so: the engine is told to cancel the request.
    #[must_use]
    pub fn cancelled_by(mut self, flag: Cancel) -> Self {
        self.cancel = Some(flag);
        self
    }

    fn connect(&self, command: &str) -> Result<Arc<Session>, EngineError> {
        let session = match attach(&self.settings) {
            Some(session) => session,
            None => {
                let log = state_dir(&self.settings).join(format!("{INSTANCE}.log"));
                if !self.start {
                    return Err(not_connected(command, format!("no running daemon to join; log {}", log.display())));
                }
                refuse_after_stop(&self.settings, command)?;
                write_daemon_config(&self.settings).map_err(|e| not_connected(command, e))?;
                sync_scripts(&self.settings).map_err(|e| not_connected(command, e.to_string()))?;
                launch(&self.settings, command)?
            }
        };
        sync_scripts(&self.settings).map_err(|e| not_connected(command, e.to_string()))?;
        let hello = session.hello();
        let version = hello.get("hydraVersion").and_then(Value::as_str);
        let unpinned = self.settings.get("hydra_allow_unpinned").is_some_and(hy_views::records::truthy);
        if version != Some(RELEASE) && !unpinned {
            let shown = version.map_or_else(|| "None".to_string(), str::to_string);
            return Err(not_connected(
                command,
                format!("the running Hydralysis daemon is Hydra {shown}, not the pinned {RELEASE}; stop it (backend action=stop)"),
            ));
        }
        if let Some(found) = hello.get("protocol").and_then(Value::as_i64)
            && !(PROTOCOL_MIN..=PROTOCOL).contains(&found)
        {
            return Err(not_connected(
                command,
                format!("the running Hydralysis daemon speaks protocol {found}; this Hydralysis speaks {PROTOCOL_MIN} to {PROTOCOL}"),
            ));
        }
        Ok(Arc::new(session))
    }

    fn session(&self, command: &str) -> Result<Arc<Session>, EngineError> {
        {
            let state = guard(shared());
            if let Some(session) = state.sessions.get(&self.key).filter(|s| !s.is_closed()) {
                return Ok(Arc::clone(session));
            }
        }
        let gate = Arc::clone(guard(gates()).entry(self.key.clone()).or_default());
        let _turn = guard(&gate);
        {
            let state = guard(shared());
            if let Some(session) = state.sessions.get(&self.key).filter(|s| !s.is_closed()) {
                return Ok(Arc::clone(session));
            }
        }
        let session = self.connect(command)?;
        guard(shared()).sessions.insert(self.key.clone(), Arc::clone(&session));
        Ok(session)
    }

    /// `Engine.connected`: asking never connects, so it never starts a daemon.
    #[must_use]
    pub fn connected(&self) -> bool {
        guard(shared()).sessions.get(&self.key).is_some_and(|s| !s.is_closed())
    }

    /// `Engine.reset`: drop the connection (what the engine sees as this client leaving).
    pub fn reset(&self) {
        let session = {
            let mut state = guard(shared());
            state.used.remove(&self.key);
            state.sessions.remove(&self.key)
        };
        if let Some(session) = session {
            session.close_ref();
        }
        crate::copies::forget(self);
    }

    /// `Engine.hello` without the token.
    pub fn hello(&self) -> Result<Value, EngineError> {
        let session = self.session("hello")?;
        let mut info = session.hello().clone();
        if let Some(map) = info.as_object_mut() {
            map.remove("token");
        }
        Ok(info)
    }

    /// `Engine.capabilities`: name to version; empty on a protocol-2 engine or one that cannot say.
    #[must_use]
    pub fn capabilities(&self) -> BTreeMap<String, i64> {
        let Ok(info) = self.hello() else {
            return BTreeMap::new();
        };
        let Some(found) = info.get("capabilities").and_then(Value::as_object) else {
            return BTreeMap::new();
        };
        if info.get("protocol").and_then(Value::as_i64).is_some_and(|p| p < 3) {
            return BTreeMap::new();
        }
        found.iter().filter_map(|(name, value)| value.as_i64().map(|n| (name.clone(), n))).collect()
    }

    /// `Engine.call` with the fields given as pairs.
    pub fn ask(&self, command: &str, fields: &[(&str, Value)]) -> Result<Value, EngineError> {
        let map: Map<String, Value> = fields.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
        self.call(command, &map)
    }

    fn idempotent(command: &str, fields: &Map<String, Value>) -> bool {
        if command == "query" {
            return query_reads(fields);
        }
        if command != "script" {
            return idempotent_command(command);
        }
        let first = fields.get("args").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str);
        let script = fields.get("script").and_then(Value::as_str);
        script == Some("RusticQuery.java") && first.and_then(|f| script_action(f).ok().flatten()).is_some_and(|action| read_action(&action))
    }

    /// `Engine._probe`: ping a connection that was idle for `STALE_S` before a call that may mutate; reconnect if it is dead.
    fn probe(&self, session: Arc<Session>, labels: &Map<String, Value>, command: &str) -> Result<Arc<Session>, EngineError> {
        let now = Instant::now();
        let idle = {
            let mut state = guard(shared());
            let last = state.used.insert(self.key.clone(), now).unwrap_or(now);
            now.duration_since(last).as_secs_f64()
        };
        if idle < STALE_S {
            return Ok(session);
        }
        match session.call("ping", labels.clone(), None) {
            Err(error) if error.code() == "closed" || matches!(error, ClientError::Io(_)) => {}
            _ => return Ok(session),
        }
        self.reset();
        let fresh = self.session(command)?;
        guard(shared()).used.insert(self.key.clone(), Instant::now());
        Ok(fresh)
    }

    /// The request, under this handle's cancel flag when it has one.
    fn request(
        &self,
        session: &Arc<Session>,
        command: &str,
        fields: Map<String, Value>,
        deadline: Option<f64>,
    ) -> Result<Value, ClientError> {
        let Some(flag) = self.cancel.as_ref().filter(|_| command != "cancel") else {
            return session.call(command, fields, deadline);
        };
        let labels: Map<String, Value> = fields
            .iter()
            .filter(|(k, _)| matches!(k.as_str(), "client" | "harness" | "parallel"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let rid = session.send(command, fields)?;
        // The flag is looked at every 50 ms while the answer has not come; the first time it is set, the engine is told to cancel
        // the request, and the wait goes on for its answer (the engine's refusal, or the result if it finished first).
        let mut told = false;
        let mut watch = || {
            if !told && flag() {
                told = true;
                let mut cancel = labels.clone();
                cancel.insert("target".into(), json!(rid));
                let _ = session.send("cancel", cancel);
            }
        };
        let response = session.wait_watching(rid, deadline, Duration::from_millis(50), &mut watch)?;
        if response.get("ok") == Some(&Value::Bool(true)) {
            return Ok(hydra_client::session::take_result(response).unwrap_or(Value::Null));
        }
        let error = response.get("error").cloned().unwrap_or(Value::Null);
        Err(hydra_client::SessionError::from_error_object(&error).into())
    }

    /// [`Self::request`], sent again while the engine answers `busy` with `reason:"lock_queue_full"`. That answer comes at once,
    /// before the request runs (too many requests already wait for the lock it needs), so sending it again is safe for any
    /// command. Bounded: up to `QUEUED_TRIES` sends, a jittered wait doubling from 250 ms to 2 s, never past the request's own
    /// deadline or a cancel; the last `busy` is the answer.
    fn queued(
        &self,
        session: &Arc<Session>,
        command: &str,
        request: &Map<String, Value>,
        deadline: Option<f64>,
    ) -> Result<Value, ClientError> {
        const QUEUED_TRIES: u32 = 8;
        let started = Instant::now();
        let mut attempt = 0;
        loop {
            let answer = self.request(session, command, request.clone(), deadline.map(|d| d - started.elapsed().as_secs_f64()));
            let queue_full = matches!(&answer, Err(e) if e.code() == "busy"
                && e.details().get("reason").and_then(Value::as_str) == Some("lock_queue_full"));
            attempt += 1;
            if !queue_full || attempt >= QUEUED_TRIES || self.cancel.as_ref().is_some_and(|flag| flag()) {
                return answer;
            }
            let ceiling = 250u64 << (attempt - 1).min(3);
            let mut noise = [0u8; 2];
            let _ = getrandom::fill(&mut noise);
            let wait = Duration::from_millis(ceiling / 2 + u64::from(u16::from_le_bytes(noise)) % (ceiling / 2));
            if deadline.is_some_and(|d| started.elapsed().as_secs_f64() + wait.as_secs_f64() >= d) {
                return answer;
            }
            std::thread::sleep(wait);
        }
    }

    fn error_of(error: &ClientError, command: &str, ambiguous: bool) -> EngineError {
        let code = error.code().to_string();
        let mut message = error.message();
        let mut details = error.details().as_object().cloned().unwrap_or_default();
        if ambiguous {
            details.insert("ambiguous".into(), json!(true));
            message = format!(
                "{message}; the connection ended while {command} was in flight, so the engine may or may not have applied it. Read the state back before sending it again"
            );
        }
        engine_error(&code, &message, details, command)
    }
}

/// An `hydra.EngineError` with the text `str()` gives.
#[must_use]
pub fn engine_error(code: &str, message: &str, details: Map<String, Value>, command: &str) -> EngineError {
    let queue = details.get("queue").cloned();
    let text = engine_error_text(&ErrorParts {
        code,
        message,
        details: &details,
        command,
        retry_after_ms: details.get("retryAfterMs"),
        next: details.get("next"),
        queue: queue.as_ref(),
    })
    .unwrap_or_else(|_| json!({"engine_error": code, "message": message, "command": command}).to_string());
    EngineError { code: code.into(), message: message.into(), details, command: command.into(), text }
}

impl Engine for Link {
    fn key(&self) -> &str {
        &self.key
    }

    /// A labelled, parallel request. A read is sent again once if the daemon went away; a call that may have changed something
    /// never is: its reply was lost, not its effect, and the caller reads the state back.
    fn call(&self, command: &str, fields: &Map<String, Value>) -> Result<Value, EngineError> {
        let (client, harness) = identity();
        let mut labels = Map::new();
        labels.insert("client".into(), json!(client));
        labels.insert("harness".into(), json!(harness));
        labels.insert("parallel".into(), json!(true));
        let retry = Self::idempotent(command, fields);
        for attempt in 0..2 {
            let mut session = self.session(command)?;
            if !retry && attempt == 0 {
                session = self.probe(session, &labels, command)?;
            } else {
                guard(shared()).used.insert(self.key.clone(), Instant::now());
            }
            let mut request = labels.clone();
            for (key, value) in fields {
                // the client's own wait, never on the wire
                if key != "deadline" {
                    request.insert(key.clone(), value.clone());
                }
            }
            let deadline = fields.get("deadline").and_then(Value::as_f64);
            match hy_core::iotrace::timed("engine", command, || self.queued(&session, command, &request, deadline)) {
                Ok(value) => return Ok(value),
                Err(ClientError::Io(error)) => {
                    self.reset();
                    if retry && attempt == 0 {
                        continue;
                    }
                    let mut details = Map::new();
                    details.insert("ambiguous".into(), json!(!retry));
                    details.insert("cause".into(), json!(format!("{:?}", error.kind())));
                    return Err(engine_error(
                        "closed",
                        &format!(
                            "the connection to the engine failed while {command} was in flight ({error}), so the engine may or may not have applied it. Read the state back before sending it again"
                        ),
                        details,
                        command,
                    ));
                }
                Err(error) if error.code() == "closed" => {
                    self.reset();
                    if retry && attempt == 0 {
                        continue;
                    }
                    return Err(Self::error_of(&error, command, !retry));
                }
                Err(error) => return Err(Self::error_of(&error, command, false)),
            }
        }
        Err(engine_error("closed", "the connection ended", Map::new(), command))
    }

    fn supports(&self, name: &str) -> bool {
        // What `capabilities().contains_key(name)` says, read in place: that copied the whole hello and every capability
        // on each request.
        let Ok(session) = self.session("hello") else {
            return false;
        };
        let info = session.hello();
        if info.get("protocol").and_then(Value::as_i64).is_some_and(|p| p < 3) {
            return false;
        }
        info.get("capabilities").and_then(Value::as_object).and_then(|found| found.get(name)).is_some_and(|value| value.as_i64().is_some())
    }
}

/// [`hy_core::fsio::atomic_write`] as an `io::Error`: a unique temporary per writer, so writers in several processes (or threads)
/// never truncate each other's temporary or rename it away from under each other.
fn write_atomically(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    hy_core::fsio::atomic_write(path, data).map_err(|error| match error {
        hy_core::Error::Io(error) => error,
        other => std::io::Error::other(other.to_string()),
    })
}
