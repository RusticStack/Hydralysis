//! `hydra.Engine`: one connection per process, root, role and lane, shared by every thread.
//!
//! Only library 1.1.0's shape: the session times its own waits (`deadline_mode() == "native"`), so the pool, the abandon helper
//! and the supervisor of hydra.2/3 (`hydra.Pool`, `Entry`, `Supervisor`) have no counterpart. An engine of protocol 2 still works:
//! the session negotiates down and a feature is used only when `hello` advertises it.

use hy_engine::hydra as pure;
use hy_query::session::{Engine as EngineClient, EngineError};
use hydra_client::Session;
use hydra_client::error::{Error as ClientError, SessionError, code};
use hydra_client::launcher::{Daemon, DaemonOptions, Dict, ENDPOINT_WAIT_S, FileLock, Force, Start};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// `hydra.RELEASE`.
pub const RELEASE: &str = "12.3-hydra.7";
/// `hydra.PROTOCOL`.
pub const PROTOCOL: i64 = 3;
/// `hydra.PROTOCOL_MIN`.
pub const PROTOCOL_MIN: i64 = 2;
/// `hydra.CLIENT_VERSION`.
pub const CLIENT_VERSION: &str = "1.1.0";
/// `hydra.INSTANCE`.
pub const INSTANCE: &str = "rusticre";
/// `hydra.STALE_S`: after this much idleness a call that may mutate is preceded by a `ping`.
const STALE_S: f64 = 30.0;
/// `RusticQuery.java` and `RusticSetup.java`, written under the root as `hydra.sync_scripts` copies them.
const SCRIPTS: [(&str, &[u8]); 2] = [
    ("RusticQuery.java", include_bytes!("../../../../native/hydralysis-mcp/resources/scripts/RusticQuery.java")),
    ("RusticSetup.java", include_bytes!("../../../../native/hydralysis-mcp/resources/scripts/RusticSetup.java")),
];

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Why no connection could be made: `str(exception)` of what `hydra.Engine._connect` raises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    /// `RuntimeError`.
    Runtime(String),
    /// `ValueError` (a bad `expected_agents`).
    Value(String),
    /// An `OSError` whose words are the file system's.
    Os(String),
}

/// `hydra._IDENTITY`: the labels of every request of this process.
#[derive(Debug, Clone)]
struct Identity {
    client: String,
    harness: String,
}

fn identity_cell() -> &'static Mutex<Identity> {
    static IDENTITY: OnceLock<Mutex<Identity>> = OnceLock::new();
    IDENTITY.get_or_init(|| {
        let harness = ["HYDRALYSIS_HARNESS", "RUSTICRE_HARNESS"]
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
            .unwrap_or_else(|| "cli".to_owned());
        Mutex::new(Identity { client: format!("rusticre:{}", std::process::id()), harness })
    })
}

/// `hydra.set_harness`: NAME, sanitised already by the caller (`tools::harness_label`).
pub fn set_harness(name: &str) {
    if !name.is_empty() {
        name.clone_into(&mut lock(identity_cell()).harness);
    }
}

/// `hydra.identity()`.
#[must_use]
pub fn identity() -> Value {
    let found = lock(identity_cell());
    json!({"client": found.client, "harness": found.harness})
}

/// One live connection and what `Engine.call` keeps beside it.
struct Link {
    session: Arc<Session>,
    used: Instant,
}

#[derive(Default)]
struct Shared {
    links: HashMap<String, Link>,
    /// One connect at a time per key: the first may start the daemon.
    connecting: HashMap<String, Arc<Mutex<()>>>,
}

fn shared() -> &'static Mutex<Shared> {
    static SHARED: OnceLock<Mutex<Shared>> = OnceLock::new();
    SHARED.get_or_init(Mutex::default)
}

/// `Engine._preparing`: `sync_scripts` and `write_daemon_config` write fixed paths, connects of different keys take turns.
fn preparing() -> &'static Mutex<()> {
    static PREPARING: Mutex<()> = Mutex::new(());
    &PREPARING
}

/// `Engine._starting`: state folder -> the lock of this process's connects that may start its daemon.
fn starting(state: &str) -> Arc<Mutex<()>> {
    static STARTING: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    lock(STARTING.get_or_init(Mutex::default)).entry(state.to_owned()).or_default().clone()
}

/// `hydra.Engine(settings, role, start, lane)`. The connections live in the process; this value is cheap to make.
#[derive(Debug, Clone)]
pub struct Engine {
    settings: Map<String, Value>,
    root: PathBuf,
    engine_dir: String,
    allow_unpinned: bool,
    start: bool,
    key: String,
}

/// `hydra.state_dir`.
#[must_use]
pub fn state_dir(root: &Path) -> PathBuf {
    root.join("hydra").join("state")
}

/// `hydra.sync_scripts`: Hydra only loads Java scripts from its scriptPath; Hydralysis's live under its root.
///
/// # Errors
/// The file system's.
pub fn sync_scripts(root: &Path) -> std::io::Result<PathBuf> {
    let base = root.join("hydra");
    let target = base.join("scripts");
    std::fs::create_dir_all(&target)?;
    std::fs::create_dir_all(base.join("user-scripts"))?;
    for (name, data) in SCRIPTS {
        let destination = target.join(name);
        if std::fs::read(&destination).ok().as_deref() != Some(data) {
            write_atomically(&destination, data)?;
        }
    }
    Ok(target)
}

/// `hydra.write_daemon_config`: durable, not sealed, written only when it changed.
fn write_daemon_config(settings: &Map<String, Value>, root: &Path) -> Result<(), ConnectError> {
    let state = state_dir(root);
    let io = |error: std::io::Error| ConnectError::Os(error.to_string());
    std::fs::create_dir_all(&state).map_err(io)?;
    std::fs::create_dir_all(root.join("hydra").join("tmp")).map_err(io)?;
    let path = state.join("config.json");
    let wanted = pure::daemon_config(settings, root).map_err(|failure| match failure {
        hy_engine::failure::Failure::Raise(raise) => ConnectError::Value(raise.message),
        hy_engine::failure::Failure::Fallback(why) => ConnectError::Os(why),
    })?;
    let current = std::fs::read_to_string(&path).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok());
    if current.as_ref() != Some(&wanted) {
        let text = hy_engine::pytext::dumps(&wanted, hy_engine::pytext::Dumps::Indent2);
        hy_core::fsio::atomic_write(&path, text.as_bytes()).map_err(|error| ConnectError::Os(error.to_string()))?;
    }
    Ok(())
}

impl Engine {
    /// `hydra.Engine(settings, role=ROLE, start=START, lane=LANE)`. SETTINGS is `backends.resolved`'s answer.
    #[must_use]
    pub fn new(settings: &Map<String, Value>, root: &Path, role: &str, start: bool, lane: &str) -> Self {
        let mut key = root.to_string_lossy().to_lowercase();
        key.push('|');
        key.push_str(role);
        if !lane.is_empty() {
            key.push('|');
            key.push_str(lane);
        }
        Self {
            settings: settings.clone(),
            root: root.to_path_buf(),
            engine_dir: settings.get("hydra_dir").and_then(Value::as_str).unwrap_or_default().to_owned(),
            allow_unpinned: settings.get("hydra_allow_unpinned").is_some_and(hy_store::config::py_truthy),
            start,
            key,
        }
    }

    fn state(&self) -> String {
        state_dir(&self.root).to_string_lossy().into_owned()
    }

    fn daemon(&self) -> Result<Daemon, ClientError> {
        Ok(Daemon::new(DaemonOptions {
            ghidra: Some(self.engine_dir.clone()),
            state: Some(self.state()),
            instance: INSTANCE.to_owned(),
            ..DaemonOptions::default()
        })?)
    }

    /// `Engine._connect`: the scripts and the daemon's configuration, the launcher, then the pin of what answered.
    fn open(&self) -> Result<Arc<Session>, ConnectError> {
        {
            let _turn = lock(preparing());
            sync_scripts(&self.root).map_err(|error| ConnectError::Os(error.to_string()))?;
            write_daemon_config(&self.settings, &self.root)?;
        }
        let identity = lock(identity_cell()).clone();
        let state = self.state();
        let gate = self.start.then(|| starting(&state));
        let _gate = gate.as_ref().map(|gate| lock(gate));
        // A background job that outlived a stop joins a running daemon only (see `hy_engine::stops`).
        let refused = self.start.then(|| hy_engine::stops::refused_start(&state_dir(&self.root), INSTANCE)).flatten();
        let start = if self.start && refused.is_none() { Start::IfAbsent } else { Start::Never };
        let daemon = self.daemon().map_err(|error| self.connect_failure(&error))?;
        let joined = match daemon.connect(&identity.client, &identity.harness, start, ENDPOINT_WAIT_S) {
            Ok(joined) => joined,
            Err(error) => {
                return Err(match refused {
                    Some(why) => ConnectError::Runtime(why),
                    None => self.connect_failure(&error),
                });
            }
        };
        // The stop may have been recorded between the check above and the start: the daemon this worker just started goes again.
        if joined.started
            && let Some(why) = hy_engine::stops::refused_start(&state_dir(&self.root), INSTANCE)
        {
            joined.close();
            let _ = daemon.stop(Force::No, 30.0);
            return Err(ConnectError::Runtime(why));
        }
        let hello = joined.session.hello();
        let version = hello.get("hydraVersion");
        if version.and_then(Value::as_str) != Some(RELEASE) && !self.allow_unpinned {
            let shown = version.map_or_else(|| "None".to_owned(), hy_store::config::py_str);
            return Err(ConnectError::Runtime(format!(
                "the running Hydralysis daemon is Hydra {shown}, not the pinned {RELEASE}; stop it (backend action=stop)"
            )));
        }
        if let Some(found) = hello.get("protocol").and_then(Value::as_i64)
            && !(PROTOCOL_MIN..=PROTOCOL).contains(&found)
        {
            return Err(ConnectError::Runtime(format!(
                "the running Hydralysis daemon speaks protocol {found}; this Hydralysis speaks {PROTOCOL_MIN} to {PROTOCOL}"
            )));
        }
        Ok(Arc::new(joined.session))
    }

    fn connect_failure(&self, error: &ClientError) -> ConnectError {
        match error {
            ClientError::Session(found) if found.code == code::INCOMPATIBLE => ConnectError::Runtime(format!(
                "Hydra engine refused: {error}. Stop the old daemon (backend action=stop) or install the pinned release {RELEASE}"
            )),
            ClientError::Launch(_) => ConnectError::Runtime(format!(
                "Hydra engine did not start: {error}; log {}",
                state_dir(&self.root).join(format!("{INSTANCE}.log")).display()
            )),
            _ => ConnectError::Os(error.to_string()),
        }
    }

    /// `Engine.session`.
    ///
    /// # Errors
    /// See [`ConnectError`].
    pub fn session(&self) -> Result<Arc<Session>, ConnectError> {
        let gate = {
            let mut all = lock(shared());
            if let Some(link) = all.links.get(&self.key)
                && !link.session.is_closed()
            {
                return Ok(link.session.clone());
            }
            all.connecting.entry(self.key.clone()).or_default().clone()
        };
        let _turn = lock(&gate);
        if let Some(link) = lock(shared()).links.get(&self.key)
            && !link.session.is_closed()
        {
            return Ok(link.session.clone());
        }
        let session = self.open()?;
        lock(shared()).links.insert(self.key.clone(), Link { session: session.clone(), used: Instant::now() });
        Ok(session)
    }

    /// `Engine.connected`: asking never connects, so it never starts a daemon.
    #[must_use]
    pub fn connected(&self) -> bool {
        lock(shared()).links.get(&self.key).is_some_and(|link| !link.session.is_closed())
    }

    /// `Engine.reset`: drop the shared connection.
    pub fn reset(&self) {
        let link = lock(shared()).links.remove(&self.key);
        if let Some(link) = link {
            link.session.close_ref();
        }
    }

    /// `Engine.hello`: without the token.
    ///
    /// # Errors
    /// See [`ConnectError`].
    pub fn hello(&self) -> Result<Map<String, Value>, ConnectError> {
        let session = self.session()?;
        let mut info = session.hello().as_object().cloned().unwrap_or_default();
        info.remove("token");
        Ok(info)
    }

    /// `Engine.capabilities`: what the engine advertises, nothing on protocol 2.
    ///
    /// # Errors
    /// See [`ConnectError`].
    pub fn capabilities(&self) -> Result<Map<String, Value>, ConnectError> {
        let info = self.hello()?;
        let Some(Value::Object(found)) = info.get("capabilities") else {
            return Ok(Map::new());
        };
        if info.get("protocol").and_then(Value::as_i64).is_some_and(|protocol| protocol < 3) {
            return Ok(Map::new());
        }
        Ok(found.iter().filter(|(_, value)| value.is_i64() || value.is_u64()).map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    /// `Engine.stop`: `{"stopped": ...}`.
    ///
    /// # Errors
    /// The launcher's.
    ///
    /// Three things beyond the launcher's `stop`, so that "stopped" means no daemon is left: the start lock is held for the
    /// whole stop, so no launcher is half-way through a start the stop cannot see; the stop is recorded first, so a background
    /// job that loses its connection to it does not start the daemon again (`hy_engine::stops`); and the JVM's process is
    /// waited for, not only its instance lock, which goes with the first handles the OS closes.
    pub fn stop(&self, force: bool) -> Result<Value, ClientError> {
        const STOP_S: f64 = 30.0;
        self.reset();
        // `pool.close_all`: every other connection of this process too, or the engine counts them as other clients and refuses
        let links: Vec<Link> = lock(shared()).links.drain().map(|(_, link)| link).collect();
        for link in links {
            link.session.close_ref();
        }
        let daemon = self.daemon()?;
        let state = state_dir(&self.root);
        std::fs::create_dir_all(&state)?;
        let mut start_lock = FileLock::open(&state.join(format!("{INSTANCE}.start.lock")))?;
        // A start that holds it longer than this is wedged: the stop goes ahead without it rather than hang.
        let _acquired = start_lock.acquire(STOP_S);
        let marker = hy_engine::stops::marker(&state, INSTANCE);
        let previous = std::fs::read(&marker).ok();
        hy_engine::stops::record(&state, INSTANCE)?;
        let jvm = daemon.read_endpoint().and_then(|endpoint| jvm_of(&endpoint));
        let end = Instant::now() + Duration::from_secs_f64(STOP_S);
        // A client whose process has just ended is still counted until the engine reads the end of its connection: a refusal
        // for other clients is asked again for a short while before it is reported.
        let grace = Instant::now() + LEAVE_GRACE;
        let outcome = loop {
            match daemon.stop(if force { Force::Yes } else { Force::No }, STOP_S) {
                Err(error) if !force && error.code() == "conflict" && Instant::now() < grace => {
                    std::thread::sleep(LEAVE_POLL);
                }
                other => break other,
            }
        };
        let stopped = match outcome {
            Ok(stopped) => stopped,
            Err(error) => {
                // Nothing was stopped: the record of a stop would keep background jobs from starting the daemon later.
                withdraw(&marker, previous.as_deref());
                start_lock.release();
                return Err(refused(&daemon, error));
            }
        };
        if stopped && let Some(pid) = jvm {
            wait_exit(pid, end.saturating_duration_since(Instant::now()).max(Duration::from_secs(1)));
        }
        if !stopped {
            withdraw(&marker, previous.as_deref());
        }
        start_lock.release();
        if stopped {
            return Ok(json!({ "stopped": true }));
        }
        let pid = daemon.read_endpoint().and_then(|endpoint| endpoint.get("pid")?.py_int().ok());
        Ok(json!({
            "stopped": false,
            "running": true,
            "pid": pid,
            "why": "the daemon did not answer hello in time, so it was not asked to shut down; it is still running",
            "suggest": "backend action=status tells whether it answers; a wedged daemon's process can be ended by its pid",
        }))
    }

    /// `hydra._probe`: ping a connection idle for `STALE_S` before a call that may mutate; reconnect if it is dead.
    fn probe(&self, session: Arc<Session>) -> Result<Arc<Session>, ConnectError> {
        let idle = {
            let mut all = lock(shared());
            all.links.get_mut(&self.key).map_or(0.0, |link| {
                let idle = link.used.elapsed().as_secs_f64();
                link.used = Instant::now();
                idle
            })
        };
        if idle < STALE_S {
            return Ok(session);
        }
        match session.call("ping", labels(), None) {
            Ok(_) => Ok(session),
            Err(ClientError::Session(found)) if found.code != code::CLOSED => Ok(session),
            Err(_) => {
                self.reset();
                self.session()
            }
        }
    }

    fn touch(&self) {
        if let Some(link) = lock(shared()).links.get_mut(&self.key) {
            link.used = Instant::now();
        }
    }

    /// Send a long request without waiting (`Engine.send`): an import, an export script.
    ///
    /// # Errors
    /// See [`ConnectError`]; a failed send is the client's.
    pub fn send(&self, command: &str, fields: &Map<String, Value>) -> Result<(Arc<Session>, u64), EngineError> {
        let session = self.session().map_err(|error| connect_error(&error, command))?;
        let mut request = labels();
        request.extend(fields.iter().map(|(key, value)| (key.clone(), value.clone())));
        let rid = session.send(command, request).map_err(|error| client_failure(&error, command, false))?;
        Ok((session, rid))
    }

    /// `Engine.wait`: the answer to a [`Engine::send`], never retried; a lost connection leaves the outcome unknown unless it was a read.
    ///
    /// # Errors
    /// The engine's refusal, as [`EngineError`].
    pub fn wait(session: &Session, rid: u64, command: &str) -> Result<Value, EngineError> {
        let refused = |error: &ClientError| {
            let closed =
                matches!(error, ClientError::Session(found) if found.code == code::CLOSED) || !matches!(error, ClientError::Session(_));
            client_failure(error, command, closed && !pure::idempotent_command(command))
        };
        // `Session::wait` gives the whole answer, unlike the library's `wait`: its `ok` is still to be looked at.
        let mut answer = session.wait(rid, None).map_err(|error| refused(&error))?;
        if answer.get("ok") != Some(&Value::Bool(true)) {
            let found = answer.get("error").cloned().unwrap_or(Value::Null);
            return Err(refused(&ClientError::Session(SessionError::from_error_object(&found))));
        }
        match answer.get_mut("result") {
            Some(result) => Ok(result.take()),
            None => Err(refused(&ClientError::BadReply(format!("the answer to request {rid} has no result")))),
        }
    }

    /// `Engine.cancel`: `cancel target=RID`.
    ///
    /// # Errors
    /// The engine's refusal.
    pub fn cancel(&self, rid: u64) -> Result<Value, EngineError> {
        let mut fields = Map::new();
        fields.insert("target".to_owned(), Value::from(rid));
        self.call("cancel", &fields)
    }

    /// One request and its whole answer, `deadline` taken out of the fields as `_cancellable_call` does.
    fn exchange(session: &Session, command: &str, fields: &Map<String, Value>) -> Result<Value, ClientError> {
        let mut request = labels();
        let mut deadline = None;
        for (key, value) in fields {
            if key == "deadline" {
                deadline = value.as_f64();
            } else {
                request.insert(key.clone(), value.clone());
            }
        }
        Ok(session.call_raw(command, request, deadline)?.value)
    }
}

/// How long a stop refused because of other clients keeps asking, and how often.
const LEAVE_GRACE: Duration = Duration::from_secs(10);
const LEAVE_POLL: Duration = Duration::from_millis(200);

/// Put the stop record back as it was before a stop that stopped nothing.
fn withdraw(marker: &Path, previous: Option<&[u8]>) {
    let _ = match previous {
        Some(bytes) => std::fs::write(marker, bytes),
        None => std::fs::remove_file(marker),
    };
}

/// A stop the engine refused, in words that say the daemon still runs, with the clients that kept it (from its `status`).
fn refused(daemon: &Daemon, error: ClientError) -> ClientError {
    let ClientError::Session(found) = error else {
        return error;
    };
    if found.code != "conflict" {
        return ClientError::Session(found);
    }
    let clients: Vec<Value> = daemon
        .status()
        .ok()
        .flatten()
        .map(|status| status.to_value())
        .and_then(|status| status.get("clients").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter(|client| client.get("launcher") != Some(&Value::Bool(true)))
        .map(|client| {
            let mut shown = Map::new();
            for key in ["id", "name", "harness", "connectedMs", "running"] {
                if let Some(value) = client.get(key) {
                    shown.insert(key.to_owned(), value.clone());
                }
            }
            Value::Object(shown)
        })
        .collect();
    let mut details = found.details.as_object().cloned().unwrap_or_default();
    details.insert("stopped".to_owned(), Value::Bool(false));
    details.insert("connected".to_owned(), Value::Array(clients));
    let waited = LEAVE_GRACE.as_secs();
    let others = found.message.split("; pass").next().unwrap_or_default();
    let message = format!(
        "the daemon was not stopped and is still running: {others} (still after {waited} s). Retry once they end, or pass \"force\":true to stop it under them"
    );
    ClientError::Session(SessionError { code: found.code, message, details: Value::Object(details), trace: found.trace })
}

/// The JVM's pid from its endpoint record, when the record proves the process is that JVM: the engine writes `started`
/// (Unix ms) once it runs, so a process created after that moment holds a reused pid. A record without `started` (an engine
/// stand-in) names no process to wait for.
fn jvm_of(endpoint: &Dict) -> Option<u32> {
    let pid = endpoint.get("pid")?.py_int().ok().and_then(|pid| u32::try_from(pid).ok()).filter(|pid| *pid != 0)?;
    let started = endpoint.get("started")?.py_int().ok()?;
    let created = crate::preparation::process_start_ms(pid);
    (created > 0 && created <= started).then_some(pid)
}

/// Wait up to TIMEOUT for process PID to end; true once it has (or it cannot be opened, which is gone or not ours).
fn wait_exit(pid: u32, timeout: Duration) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};
    // SAFETY: plain integers; the handle is checked before use and closed below.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return true;
    }
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    // SAFETY: a live handle, waited on synchronously.
    let ended = unsafe { WaitForSingleObject(handle, millis) } == WAIT_OBJECT_0;
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(handle) };
    ended
}

/// The labels of a request.
fn labels() -> Map<String, Value> {
    let identity = lock(identity_cell()).clone();
    let mut fields = Map::new();
    fields.insert("client".to_owned(), Value::String(identity.client));
    fields.insert("harness".to_owned(), Value::String(identity.harness));
    fields.insert("parallel".to_owned(), Value::Bool(true));
    fields
}

/// `EngineError(code, message, details, command, retry_after_ms, next)` from a reply's `error` object.
#[must_use]
pub fn engine_error(error: &Value, command: &str, ambiguous: bool) -> EngineError {
    let code = error.get("code").and_then(Value::as_str).unwrap_or_default();
    let mut message = error.get("message").and_then(Value::as_str).unwrap_or_default().to_owned();
    let mut details = error.get("details").and_then(Value::as_object).cloned().unwrap_or_default();
    if ambiguous {
        details.insert("ambiguous".to_owned(), Value::Bool(true));
        message = format!(
            "{message}; the connection ended while {command} was in flight, so the engine may or may not have applied it. Read the state back before sending it again"
        );
    }
    build_error(code, &message, details, command, error.get("retryAfterMs"), error.get("next"))
}

fn build_error(
    code: &str,
    message: &str,
    details: Map<String, Value>,
    command: &str,
    retry_after_ms: Option<&Value>,
    next: Option<&Value>,
) -> EngineError {
    let parts = pure::ErrorParts { code, message, details: &details, command, retry_after_ms, next, queue: details.get("queue") };
    let text = pure::engine_error_text(&parts)
        .unwrap_or_else(|_| json!({"engine_error": code, "message": message, "command": command}).to_string());
    EngineError { code: code.to_owned(), message: message.to_owned(), details, command: command.to_owned(), text }
}

fn client_failure(error: &ClientError, command: &str, ambiguous: bool) -> EngineError {
    if let ClientError::Session(found) = error {
        let object = json!({"code": found.code, "message": found.message, "details": found.details});
        return engine_error(&object, command, ambiguous);
    }
    let mut details = Map::new();
    let cause = if matches!(error, ClientError::Io(_)) { "OSError" } else { "ValueError" };
    details.insert("cause".to_owned(), Value::String(cause.to_owned()));
    if ambiguous {
        details.insert("ambiguous".to_owned(), Value::Bool(true));
    }
    let message = if ambiguous {
        format!(
            "the connection to the engine failed while {command} was in flight ({error}), so the engine may or may not have applied it. Read the state back before sending it again"
        )
    } else {
        error.to_string()
    };
    build_error(code::CLOSED, &message, details, command, None, None)
}

/// A connect that failed, carried through `EngineClient::call`: this code never comes from an engine. `details.kind` is the
/// Python class (`RuntimeError`, `ValueError`, `OSError`), `text` is `str(exception)`.
pub const CONNECT_FAILED: &str = "connect_failed";

fn connect_error(error: &ConnectError, command: &str) -> EngineError {
    let (kind, message) = match error {
        ConnectError::Runtime(text) => ("RuntimeError", text),
        ConnectError::Value(text) => ("ValueError", text),
        ConnectError::Os(text) => ("OSError", text),
    };
    let mut details = Map::new();
    details.insert("kind".to_owned(), Value::String(kind.to_owned()));
    EngineError { code: CONNECT_FAILED.to_owned(), message: message.clone(), details, command: command.to_owned(), text: message.clone() }
}

/// `hydra.idempotent`: whether sending COMMAND again after a lost reply cannot do harm.
#[must_use]
pub fn idempotent(command: &str, fields: &Map<String, Value>) -> bool {
    if command == "query" {
        return pure::query_reads(fields);
    }
    if command != "script" {
        return pure::idempotent_command(command);
    }
    if fields.get("script").and_then(Value::as_str) != Some("RusticQuery.java") {
        return false;
    }
    let Some(first) = fields.get("args").and_then(Value::as_array).and_then(|args| args.first()) else {
        return false;
    };
    let text = hy_store::config::py_str(first);
    let body = match text.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).unwrap_or_default(),
        None => text,
    };
    serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|parsed| parsed.get("action").and_then(Value::as_str).map(pure::read_action))
        .unwrap_or(false)
}

impl EngineClient for Engine {
    fn key(&self) -> &str {
        &self.key
    }

    /// `Engine.call`: a labelled, parallel request. A read is sent again once if the daemon went away; a call that may have
    /// changed something never is: its reply was lost, not its effect.
    fn call(&self, command: &str, fields: &Map<String, Value>) -> Result<Value, EngineError> {
        let retry = idempotent(command, fields);
        for attempt in 0..2 {
            let mut session = self.session().map_err(|error| connect_error(&error, command))?;
            if !retry && attempt == 0 {
                session = self.probe(session).map_err(|error| connect_error(&error, command))?;
            } else {
                self.touch();
            }
            let lost = match Self::exchange(&session, command, fields) {
                Ok(response) if response.get("ok") == Some(&Value::Bool(true)) => {
                    return Ok(response.get("result").cloned().unwrap_or(Value::Null));
                }
                Ok(response) => {
                    let error = response.get("error").cloned().unwrap_or(Value::Null);
                    if error.get("code").and_then(Value::as_str) != Some(code::CLOSED) {
                        return Err(engine_error(&error, command, false));
                    }
                    engine_error(&error, command, !retry)
                }
                Err(ClientError::Session(found)) if found.code != code::CLOSED => {
                    return Err(client_failure(&ClientError::Session(found), command, false));
                }
                Err(other) => client_failure(&other, command, !retry),
            };
            self.reset();
            if retry && attempt == 0 {
                continue;
            }
            return Err(lost);
        }
        unreachable!("the second attempt always returns")
    }

    fn supports(&self, name: &str) -> bool {
        self.capabilities().is_ok_and(|found| found.contains_key(name))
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
