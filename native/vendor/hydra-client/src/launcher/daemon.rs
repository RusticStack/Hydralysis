/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
//! `Daemon`: the per-user daemon of one instance. `<state>/<instance>.json` is its endpoint,
//! `<instance>.lock` is held by the JVM for its whole life, `<instance>.start.lock` by whoever is
//! starting it, and `<instance>.log` is its log. All of these are shared with the Python launcher.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use super::config::{DEFAULT_INSTANCE, IfBusy, load_config, state_dir, write_shared};
use super::environ::{Environ, Machine, abspath, path_eq, pure, resolve, show};
use super::error::{LaunchCode, LaunchError};
use super::install::Install;
use super::launch::{AotUse, Launch};
use super::lock::{FileLock, lock_is_held};
use super::pyjson::{Dict, PyValue, loads, repr_str};
use super::registry::{find_duplicate, registry_write};
use super::spawn::{
    Proc, Route, SPAWN_ROUTES, SpawnOutcome, SpawnRequest, Stop, env_to_carry, spawn_daemon,
    unregister_task,
};
use super::sys;
use crate::error::{Error, Result, code};
use crate::session::{ConnectOptions, Endpoint, HELLO_DEADLINE_S, Reply, Session, answer_error};
use crate::version::check_endpoint;

/// How long `connect` waits per phase by default (`ENDPOINT_WAIT_S`).
pub const ENDPOINT_WAIT_S: f64 = 180.0;
/// The exit code of a JVM that found the instance lock held (`HeadlessSession.lockInstance`).
const EXIT_LOCK_HELD: i64 = 3;
/// How many times a JVM that lost the lock to a passing lock probe is started again.
const LOCK_PROBE_RETRIES: u32 = 3;

/// How long a start waits for a JVM whose launcher died to reach its lock.
const ORPHANED_START_WAIT: Duration = Duration::from_secs(30);

/// Whether `connect` may start a daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Start {
    /// Start one when none answers.
    #[default]
    IfAbsent,
    /// Never start one (`attach`).
    Never,
}

/// Whether `stop` ends a daemon that still has other clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Force {
    /// Only without other clients.
    #[default]
    No,
    /// Even while other clients are connected.
    Yes,
}

/// What a [`Daemon`] is built from: `Daemon(ghidra, state, instance, **cfg_overrides)`.
#[derive(Debug, Clone)]
pub struct DaemonOptions {
    /// The install; `None` is the install around this executable, then `GHIDRA_INSTALL_DIR`.
    pub ghidra: Option<String>,
    /// The state dir; `None` is `GHIDRA_SESSION_HOME`, then the per-user default.
    pub state: Option<String>,
    /// The instance name.
    pub instance: String,
    /// Configuration overrides; a `null` value is no override.
    pub overrides: Dict,
    /// The environment the launcher reads.
    pub environ: Environ,
    /// CPU count and memory; `None` probes this machine at each start.
    pub machine: Option<Machine>,
    /// The spawn routes that may be tried (`SPAWN_ROUTES`).
    pub routes: Vec<Route>,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            ghidra: None,
            state: None,
            instance: DEFAULT_INSTANCE.to_owned(),
            overrides: Dict::new(),
            environ: Environ::from_process(),
            machine: None,
            routes: SPAWN_ROUTES.to_vec(),
        }
    }
}

/// A session joined or started through a [`Daemon`]: `SocketSession` with what `Daemon.connect`
/// sets on it.
#[derive(Debug)]
pub struct DaemonSession {
    /// The connection.
    pub session: Session,
    /// The endpoint file's object, in its order.
    pub endpoint: Dict,
    /// How the daemon was started (`spawn_daemon`'s outcome), when known.
    pub launch: Option<PyValue>,
    /// Whether this connect started it.
    pub started: bool,
    /// Warnings of the connect: `daemon_dies_with_harness`, `duplicate_daemon`.
    pub warnings: Vec<PyValue>,
}

impl DaemonSession {
    /// Sends one request and returns the engine's `result` in the engine's own key order.
    ///
    /// # Errors
    /// As [`Session::call_raw`].
    pub fn call_ordered(
        &self,
        cmd: &str,
        fields: Map<String, Value>,
        deadline: Option<f64>,
    ) -> Result<PyValue> {
        ordered_result(&self.session, cmd, fields, deadline)
    }

    /// Closes the connection.
    pub fn close(self) {
        self.session.close();
    }
}

/// `call` with the reply's order kept, through the raw line.
fn ordered_result(
    session: &Session,
    cmd: &str,
    fields: Map<String, Value>,
    deadline: Option<f64>,
) -> Result<PyValue> {
    let Reply { value, raw } = session.call_raw(cmd, fields, deadline)?;
    if value.get("ok") != Some(&Value::Bool(true)) {
        return Err(answer_error(&value));
    }
    let parsed = raw.as_deref().and_then(|line| loads(line).ok());
    let result = parsed
        .as_ref()
        .and_then(PyValue::as_dict)
        .and_then(|d| d.get("result"))
        .cloned();
    Ok(result.unwrap_or_else(|| {
        value
            .get("result")
            .map_or(PyValue::Null, PyValue::from_value)
    }))
}

/// A hello's deadline: at most `HELLO_DEADLINE_S`, at least 0.5 s, and no more than what is left.
fn hello_left(end: Instant) -> f64 {
    let left = end.saturating_duration_since(Instant::now()).as_secs_f64();
    left.clamp(0.5, HELLO_DEADLINE_S)
}

/// `Instant::now() + timeout`, for any finite `timeout` a caller gives.
fn deadline_of(timeout: f64) -> Instant {
    Instant::now() + Duration::try_from_secs_f64(timeout.max(0.0)).unwrap_or(Duration::ZERO)
}

/// `Daemon._check_install`'s resolve of the endpoint's install, once per path: under a bench's
/// disk load it was 5.6 ms of a connect.
fn resolved_install(their: &str) -> PathBuf {
    static CACHE: OnceLock<Mutex<std::collections::HashMap<PathBuf, PathBuf>>> = OnceLock::new();
    let key = abspath(Path::new(their));
    let cache = CACHE.get_or_init(Mutex::default);
    let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    cache
        .entry(key)
        .or_insert_with(|| resolve(&pure(their)))
        .clone()
}

/// Whether joining checks that the daemon's protocol suits this client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compat {
    Check,
    Skip,
}

/// Whether the session keeps raw reply lines, for answers in the engine's key order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    Keep,
    Forget,
}

/// The per-user daemon of one instance.
#[derive(Debug, Clone)]
pub struct Daemon {
    options: DaemonOptions,
    /// The state dir, resolved.
    pub state: PathBuf,
    /// The instance name.
    pub instance: String,
    /// `<state>/<instance>.json`.
    pub endpoint_file: PathBuf,
    /// `<state>/<instance>.lock`.
    pub lock_file: PathBuf,
    /// `<state>/<instance>.start.lock`.
    pub start_lock_file: PathBuf,
    /// `<state>/<instance>.launch.json`.
    pub launch_file: PathBuf,
}

fn instance_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

impl Daemon {
    /// Names the daemon; nothing is started.
    ///
    /// # Errors
    /// A bad instance name.
    pub fn new(options: DaemonOptions) -> std::result::Result<Self, LaunchError> {
        if !instance_ok(&options.instance) {
            return Err(LaunchError::plain(format!(
                "bad instance name {}",
                repr_str(&options.instance)
            )));
        }
        let state = state_dir(options.state.as_deref(), &options.environ);
        let instance = options.instance.clone();
        Ok(Self {
            endpoint_file: state.join(format!("{instance}.json")),
            lock_file: state.join(format!("{instance}.lock")),
            start_lock_file: state.join(format!("{instance}.start.lock")),
            launch_file: state.join(format!("{instance}.launch.json")),
            state,
            instance,
            options,
        })
    }

    /// The JVM command line that a start of this daemon would run (`_spawn`'s `argv`), and what
    /// was chosen. Writes what the command refers to (argfile, directives) as a start would.
    ///
    /// # Errors
    /// As [`Launch::new`] and [`Launch::command`].
    pub fn jvm_command(&self) -> Result<super::launch::JvmCommand> {
        let install = self.install()?;
        let launch = self.launch(install, Some(&self.instance))?;
        launch.command(&self.daemon_args(&launch)?, AotUse::Auto)
    }

    fn install(&self) -> std::result::Result<Arc<Install>, LaunchError> {
        Install::locate(self.options.ghidra.as_deref(), &self.options.environ)
    }

    fn machine(&self) -> Machine {
        self.options.machine.unwrap_or_else(Machine::probe)
    }

    fn launch(&self, install: Arc<Install>, instance: Option<&str>) -> Result<Launch> {
        let cfg = load_config(&self.state, &self.options.overrides, &self.options.environ)?;
        Ok(Launch::new(
            install,
            cfg,
            &self.state,
            instance,
            &self.options.environ,
            self.machine(),
        )?)
    }

    /// The daemon's log: `log` of the configuration, else `<state>/<instance>.log`.
    ///
    /// # Errors
    /// A configuration that does not load.
    pub fn log_file(&self) -> std::result::Result<PathBuf, LaunchError> {
        let cfg = load_config(&self.state, &self.options.overrides, &self.options.environ)?;
        Ok(cfg.text_or_none("log").map_or_else(
            || self.state.join(format!("{}.log", self.instance)),
            |l| pure(&l),
        ))
    }

    /// The endpoint file's object, or `None` when it is missing or unreadable.
    #[must_use]
    pub fn read_endpoint(&self) -> Option<Dict> {
        let text = std::fs::read_to_string(&self.endpoint_file).ok()?;
        match loads(&text).ok()? {
            PyValue::Dict(d) => Some(d),
            _ => None,
        }
    }

    /// True while some JVM holds the instance lock.
    #[must_use]
    pub fn jvm_alive(&self) -> bool {
        lock_is_held(&self.lock_file)
    }

    /// `_try_connect`: `None` when there is nothing to join. An incompatible engine is an error,
    /// as `IncompatibleError` is not one of the exceptions Python swallows here.
    fn try_connect(
        &self,
        client: &str,
        harness: &str,
        compat: Compat,
        hello_deadline: Option<f64>,
        order: Order,
    ) -> Result<Option<(Session, Dict)>> {
        let check = compat == Compat::Check;
        let Some(ep) = self.read_endpoint().filter(|d| !d.is_empty()) else {
            return Ok(None);
        };
        // A killed JVM leaves its endpoint file behind. Do not dial it: on Windows a connect to a
        // closed loopback port is retried for about 2 s before it is refused.
        if !self.jvm_alive() {
            return Ok(None);
        }
        let Ok(endpoint) = Endpoint::from_value(PyValue::Dict(ep.clone()).to_value()) else {
            return Ok(None);
        };
        let options = ConnectOptions {
            client: client.to_owned(),
            harness: harness.to_owned(),
            check,
            hello_deadline,
            keep_raw: order == Order::Keep,
        };
        match Session::connect(endpoint, &options) {
            Ok(session) => Ok(Some((session, ep))),
            Err(e) if e.code() == code::INCOMPATIBLE && check => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// `_check_install`: the running daemon's install and protocol against this client's.
    fn check_install(&self, ep: &Dict, install: &Install) -> std::result::Result<(), LaunchError> {
        if let Some(their) = ep.get("install").filter(|v| v.truthy()) {
            let text = their.py_str();
            if !path_eq(&resolved_install(&text), &install.dir) {
                let ghidra = ep.get("ghidra").map_or("None".to_owned(), PyValue::py_str);
                return Err(LaunchError::plain(format!(
                    "the {} daemon runs {text} (Ghidra {ghidra}), not {}; stop it, or use another \
                     --instance",
                    repr_str(&self.instance),
                    show(&install.dir)
                )));
            }
        }
        check_endpoint(&PyValue::Dict(ep.clone()).to_value(), &self.instance, None).map_err(|e| {
            let message = match e {
                Error::Session(s) => s.message,
                other => other.to_string(),
            };
            // the check quotes the instance with Rust's `{:?}`; Python's `repr` uses `'`
            LaunchError::plain(message.replacen(
                &format!("{:?}", self.instance),
                &repr_str(&self.instance),
                1,
            ))
        })
    }

    fn joined(&self, session: Session, endpoint: Dict) -> DaemonSession {
        let launch = self.read_launch(Some(&endpoint));
        let warnings = warnings_of(launch.as_ref());
        DaemonSession {
            session,
            endpoint,
            launch,
            started: false,
            warnings,
        }
    }

    /// `Daemon.connect`: joins the running daemon, starting it first if there is none and `start`
    /// allows. `timeout` is a budget per phase, not for the whole call, as in Python: the hello
    /// dials share one, the wait for the start lock takes up to one on its own, and the wait for a
    /// spawned daemon to answer up to one again.
    ///
    /// # Errors
    /// [`Error::Launch`] with its [`LaunchCode`] when no daemon can be joined or started;
    /// [`Error::Session`] with code `incompatible` for an engine this client cannot drive.
    pub fn connect(
        &self,
        client: &str,
        harness: &str,
        start: Start,
        timeout: f64,
    ) -> Result<DaemonSession> {
        let install = self.install()?;
        let t_end = deadline_of(timeout);
        let hello = hello_left(t_end);
        // A daemon that is alive but wedged accepts the TCP connection and never answers hello:
        // every dial gets a deadline taken from the time that is left.
        if let Some((s, ep)) =
            self.try_connect(client, harness, Compat::Check, Some(hello), Order::Keep)?
        {
            self.check_install(&ep, &install)?;
            return Ok(self.joined(s, ep));
        }
        if start == Start::Never {
            return Err(self.not_started(timeout)?);
        }
        std::fs::create_dir_all(&self.state)?;
        let mut lock = FileLock::open(&self.start_lock_file)?;
        if !lock.acquire(timeout) {
            return Err(self.lock_held(timeout).into());
        }
        // someone else started it meanwhile
        let hello = hello_left(t_end);
        if let Some((s, ep)) =
            self.try_connect(client, harness, Compat::Check, Some(hello), Order::Keep)?
        {
            self.check_install(&ep, &install)?;
            return Ok(self.joined(s, ep));
        }
        self.wait_out_an_orphaned_start();
        if self.jvm_alive() {
            // starting up, or wedged: wait for its endpoint
            let left = t_end
                .saturating_duration_since(Instant::now())
                .as_secs_f64();
            let (s, ep) = self.wait_ready(None, client, harness, left, 0, timeout)?;
            self.check_install(&ep, &install)?;
            return Ok(self.joined(s, ep));
        }
        self.start_and_wait(&install, client, harness, timeout)
    }

    /// A launcher that died just after starting the JVM through `cmd ... >> log` leaves that `cmd`
    /// holding the log against other writers until the JVM is gone, and a JVM not yet at its lock.
    /// Python's next start fails on the log there (`PermissionError`); this one waits for the JVM.
    fn wait_out_an_orphaned_start(&self) {
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let Ok(log) = self.log_file() else {
            return;
        };
        let end = Instant::now() + ORPHANED_START_WAIT;
        while Instant::now() < end
            && !self.jvm_alive()
            && std::fs::OpenOptions::new()
                .append(true)
                .open(&log)
                .err()
                .and_then(|e| e.raw_os_error())
                == Some(ERROR_SHARING_VIOLATION)
        {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Under the start lock, with no JVM alive: spawn and wait.
    ///
    /// A JVM can lose the instance lock to another launcher's lock probe of that instant (both
    /// launchers probe by taking it) and then exits with code 3 before anything else. That is not
    /// a failed start: it is tried again.
    fn start_and_wait(
        &self,
        install: &Arc<Install>,
        client: &str,
        harness: &str,
        timeout: f64,
    ) -> Result<DaemonSession> {
        let _ = std::fs::remove_file(&self.endpoint_file); // stale: its JVM is gone
        let duplicate = self.singleton_check(install)?;
        let mut left = LOCK_PROBE_RETRIES;
        loop {
            let (mut proc, outcome, since) = self.spawn(install)?;
            let waited = self.wait_ready(Some(&mut proc), client, harness, timeout, since, timeout);
            let (session, endpoint) = match waited {
                Ok(joined) => joined,
                Err(e) => {
                    if let Some(name) = &outcome.task_name {
                        unregister_task(name, Stop::Yes);
                    }
                    let lost_probe = matches!(&e, Error::Launch(l)
                        if l.code == Some(LaunchCode::ExitedEarly)
                            && l.details.as_dict().and_then(|d| d.get("exitCode"))
                                == Some(&PyValue::Int(i128::from(EXIT_LOCK_HELD))));
                    if lost_probe && left > 0 && !self.jvm_alive() {
                        left -= 1;
                        continue;
                    }
                    return Err(e);
                }
            };
            if let Some(name) = &outcome.task_name {
                unregister_task(name, Stop::No); // the daemon is up: the entry has done its job
            }
            let public = outcome.to_dict();
            self.after_start(install, &endpoint, &public);
            let mut warnings = outcome.warnings;
            warnings.extend(duplicate);
            return Ok(DaemonSession {
                session,
                endpoint,
                launch: Some(public.into()),
                started: true,
                warnings,
            });
        }
    }

    /// `start=False` and nothing answered: wedged, or absent.
    fn not_started(&self, timeout: f64) -> Result<Error> {
        if self.jvm_alive() {
            let log = self.log_file()?;
            let mut details = Dict::new();
            details.insert("timeoutS", timeout);
            details.insert("log", show(&log));
            details.insert("logTail", self.log_tail(0));
            details.insert("holder", holder_of(self.read_endpoint().as_ref()));
            details.insert(
                "suggest",
                "the daemon may be wedged: health() tells whether it answers; stop(force) or kill() it",
            );
            return Ok(LaunchError::coded(
                format!(
                    "the {} daemon is running but did not answer; see {}",
                    repr_str(&self.instance),
                    show(&log)
                ),
                LaunchCode::NoAnswer,
                details,
            )
            .into());
        }
        let mut details = Dict::new();
        details.insert("stateDir", show(&self.state));
        details.insert("instance", self.instance.as_str());
        Ok(LaunchError::coded(
            format!(
                "no {} daemon is running (state {})",
                repr_str(&self.instance),
                show(&self.state)
            ),
            LaunchCode::NotRunning,
            details,
        )
        .into())
    }

    fn lock_held(&self, timeout: f64) -> LaunchError {
        let mut details = Dict::new();
        details.insert("lock", show(&self.start_lock_file));
        details.insert("waitedS", timeout);
        details.insert("holder", PyValue::Null);
        details.insert(
            "suggest",
            "wait for the other launcher, or find the process that holds the lock",
        );
        LaunchError::coded(
            format!(
                "another process held the start lock for the {timeout:.0} s this wait was allowed \
                 ({})",
                show(&self.start_lock_file)
            ),
            LaunchCode::LockHeld,
            details,
        )
    }

    /// `Daemon.attach`: joins the running daemon and never starts one.
    ///
    /// # Errors
    /// `not_running` with no daemon, `no_answer` when a JVM holds the lock but does not answer.
    pub fn attach(&self, client: &str, harness: &str) -> Result<DaemonSession> {
        self.connect(client, harness, Start::Never, ENDPOINT_WAIT_S)
    }

    /// Before spawning: a live daemon of the same install under another state dir. Policy `warn`
    /// returns a structured warning; `per-install` refuses.
    fn singleton_check(&self, install: &Install) -> Result<Vec<PyValue>> {
        let cfg = load_config(&self.state, &self.options.overrides, &self.options.environ)?;
        let Some(holder) = find_duplicate(&install.dir, &self.state, &self.options.environ) else {
            return Ok(Vec::new());
        };
        let text = |k: &str| holder.get(k).map_or_else(String::new, PyValue::py_str);
        let state = text("stateDir");
        let instance = text("instance");
        let ways: Vec<PyValue> = vec![
            format!(
                "connect to it: ghidra_session.connect(state={}, instance={})",
                repr_str(&state),
                repr_str(&instance)
            )
            .into(),
            format!(
                "stop it first: python ghidra_session.py --state {state} --instance {instance} stop"
            )
            .into(),
            "allow a second daemon: leave singleton at \"warn\" (config.json \"singleton\" or \
             GHIDRA_SESSION_SINGLETON)"
                .into(),
        ];
        let pid = holder
            .get("pid")
            .map_or_else(|| "None".to_owned(), PyValue::py_str);
        let message = format!(
            "a daemon of this install already runs (pid {pid}, state {state}, instance {})",
            repr_str(&instance)
        );
        if cfg.get("singleton").as_str() == Some("per-install") {
            let mut details = Dict::new();
            details.insert("holder", holder);
            details.insert("suggest", ways);
            return Err(LaunchError::coded(
                format!("{message}; singleton is per-install"),
                LaunchCode::DuplicateDaemon,
                details,
            )
            .into());
        }
        let mut warning = Dict::new();
        warning.insert("code", "duplicate_daemon");
        warning.insert("message", message);
        warning.insert("holder", holder);
        warning.insert("suggest", ways);
        Ok(vec![warning.into()])
    }

    /// The daemon answers: write the registry entry and the launch record.
    fn after_start(&self, install: &Install, endpoint: &Dict, public: &Dict) {
        let pid = endpoint.get("pid").cloned().unwrap_or_default();
        let version = endpoint
            .get("hydraVersion")
            .filter(|v| v.truthy())
            .or_else(|| endpoint.get("ghidra").filter(|v| v.truthy()))
            .map_or_else(String::new, PyValue::py_str);
        registry_write(
            &install.dir,
            &install.version,
            &self.state,
            &self.instance,
            &pid,
            &version,
            &self.options.environ,
        );
        let mut record = Dict::new();
        record.insert("pid", pid);
        record.insert("launch", public.clone());
        let text = PyValue::Dict(record).dumps(Some(1));
        let _ = write_shared(&self.launch_file, &text, IfBusy::Retry);
    }

    /// The launch record of the daemon that runs now.
    fn read_launch(&self, endpoint: Option<&Dict>) -> Option<PyValue> {
        let text = std::fs::read_to_string(&self.launch_file).ok()?;
        let record = loads(&text).ok()?;
        let record = record.as_dict()?;
        let read;
        let ep = if let Some(e) = endpoint {
            e
        } else {
            read = self.read_endpoint()?;
            &read
        };
        (record.get("pid") == ep.get("pid"))
            .then(|| record.get("launch").cloned())
            .flatten()
    }

    /// What the launcher can say about this instance's daemon, without starting one. `deadline`
    /// limits each wait, so a daemon that is alive but wedged answers `answers: false` instead of
    /// hanging this call. An engine before hydra.4 has no `health` command: `ping` then proves
    /// that it answers.
    #[must_use]
    pub fn health(&self, client: &str, harness: &str, deadline: f64) -> Dict {
        let ep = self.read_endpoint();
        let mut out = Dict::new();
        out.insert("instance", self.instance.as_str());
        out.insert("stateDir", show(&self.state));
        let alive = self.jvm_alive();
        out.insert("alive", alive);
        out.insert(
            "pid",
            ep.as_ref()
                .and_then(|e| e.get("pid").cloned())
                .unwrap_or_default(),
        );
        out.insert("answers", false);
        out.insert("source", PyValue::Null);
        out.insert("launch", PyValue::Null);
        out.insert("warnings", PyValue::List(Vec::new()));
        if let Some(launch) = self.read_launch(ep.as_ref()) {
            out.insert("warnings", warnings_of(Some(&launch)));
            out.insert("launch", launch);
        }
        if !alive {
            out.insert("reason", "no daemon holds the instance lock");
            return out;
        }
        let Ok(Some((session, _))) =
            self.try_connect(client, harness, Compat::Skip, Some(deadline), Order::Keep)
        else {
            out.insert(
                "reason",
                "the daemon did not answer hello within the deadline",
            );
            return out;
        };
        match ordered_result(&session, "health", Map::new(), Some(deadline)) {
            Ok(engine) => {
                out.insert("engine", engine);
                out.insert("answers", true);
                out.insert("source", "health");
            }
            Err(e) if e.code() == code::DEADLINE_EXCEEDED => {
                out.insert(
                    "reason",
                    format!("no answer to health within {} s", format_g(deadline)),
                );
            }
            Err(_) => match session.call("ping", Map::new(), Some(deadline)) {
                Ok(_) => {
                    out.insert("answers", true);
                    out.insert("source", "ping");
                }
                Err(e) => out.insert("reason", e.to_string()),
            },
        }
        session.close();
        out
    }

    fn log_size(&self) -> u64 {
        self.log_file()
            .ok()
            .and_then(|f| std::fs::metadata(f).ok())
            .map_or(0, |m| m.len())
    }

    /// The last 40 lines the daemon log got since byte `since` (at most 64 KiB).
    fn log_tail(&self, since: u64) -> Vec<PyValue> {
        use std::io::{Read, Seek, SeekFrom};
        let read = || -> std::io::Result<String> {
            let mut f = std::fs::File::open(self.log_file().map_err(std::io::Error::other)?)?;
            let size = f.seek(SeekFrom::End(0))?;
            let from = if since <= size { since } else { 0 };
            f.seek(SeekFrom::Start(from.max(size.saturating_sub(64 << 10))))?;
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        };
        let Ok(text) = read() else {
            return Vec::new();
        };
        let lines: Vec<&str> = text.lines().collect();
        let first = lines.len().saturating_sub(40);
        lines[first..].iter().map(|l| PyValue::from(*l)).collect()
    }

    fn daemon_args(&self, launch: &Launch) -> Result<Vec<String>> {
        let cfg = &launch.cfg;
        let number = |k: &str| cfg.get(k).py_str();
        let mut args: Vec<String> = [
            "-daemon",
            "-stateDir",
            &show(&self.state),
            "-instance",
            &self.instance,
            "-idleTimeout",
            &number("idleTimeout"),
            "-keepWarm",
            &number("keepWarm"),
            "-maxQuick",
            &number("maxQuick"),
            "-maxLong",
            &number("maxLong"),
            "-log",
            &show(&self.log_file()?),
        ]
        .map(str::to_owned)
        .to_vec();
        if cfg.get("maxImports").truthy() {
            args.push("-maxImports".to_owned());
            args.push(number("maxImports"));
        }
        for dir in cfg.strings("scriptPath") {
            args.push("-scriptPath".to_owned());
            args.push(dir);
        }
        Ok(args)
    }

    /// Starts the JVM (outside the caller's job when there is one).
    fn spawn(&self, install: &Arc<Install>) -> Result<(Proc, SpawnOutcome, u64)> {
        let launch = self.launch(Arc::clone(install), Some(&self.instance))?;
        launch.check_heap()?;
        let args = self.daemon_args(&launch)?;
        let mut command = launch.command(&args, AotUse::Auto)?;
        let environ = &self.options.environ;
        let line = front_door_argv(
            std::mem::take(&mut command.argv),
            &mut command.info,
            environ,
        );
        let log = self.log_file()?;
        if let Some(dir) = log.parent() {
            std::fs::create_dir_all(dir)?;
        }
        if std::fs::metadata(&log).is_ok_and(|m| m.len() > 32 << 20) {
            let mut rotated = log.clone().into_os_string();
            rotated.push(".1");
            let _ = std::fs::rename(&log, rotated);
        }
        let since = self.log_size();
        append_log_header(&log, &command.info)?;
        // The routes that carry no environment get the few variables Ghidra reads on the command
        // line, and the caller's temp dir as java.io.tmpdir.
        let mut argv_free = line.clone();
        if !argv_free.iter().any(|a| a.starts_with("-Djava.io.tmpdir=")) {
            let at = 1.min(argv_free.len());
            argv_free.insert(
                at,
                format!("-Djava.io.tmpdir={}", show(&environ.temp_dir())),
            );
        }
        let set_env = env_to_carry(&launch.env, &launch.props.envvars);
        let cwd = show(&self.state);
        let request = SpawnRequest {
            argv: &line,
            env: &launch.env,
            argv_envfree: &argv_free,
            set_env: &set_env,
            log_path: &log,
            cwd: &cwd,
            routes: &self.options.routes,
        };
        let endpoint_pid = || {
            self.read_endpoint()
                .and_then(|e| e.get("pid")?.py_int().ok())
                .and_then(|p| u32::try_from(p).ok())
        };
        let _kept = sys::StdHandlesKept::new();
        let (proc, outcome) = spawn_daemon(&request, &endpoint_pid)?;
        Ok((proc, outcome, since))
    }

    /// `_wait_ready`: `timeout` is the time this wait may take, `asked` the one the error reports.
    fn wait_ready(
        &self,
        mut proc: Option<&mut Proc>,
        client: &str,
        harness: &str,
        timeout: f64,
        since: u64,
        asked: f64,
    ) -> Result<(Session, Dict)> {
        let end = deadline_of(timeout);
        while Instant::now() < end {
            if let Some(p) = proc.as_deref_mut()
                && let Some(code) = p.poll()
            {
                let log = self.log_file()?;
                let mut details = Dict::new();
                details.insert("exitCode", code);
                details.insert("log", show(&log));
                details.insert("logTail", self.log_tail(since));
                details.insert(
                    "suggest",
                    "read the log tail; a JVM option or a Java version the install does not \
                     accept ends here",
                );
                return Err(LaunchError::coded(
                    format!(
                        "the daemon exited with code {code} while starting; see {}",
                        show(&log)
                    ),
                    LaunchCode::ExitedEarly,
                    details,
                )
                .into());
            }
            if let Some(ep) = self.read_endpoint() {
                // the endpoint of the JVM we started (not a stale file a killed one left behind)
                let ours = match proc.as_deref_mut() {
                    None => true,
                    Some(p) => {
                        ep.get("pid").and_then(|v| v.py_int().ok()) == Some(i64::from(p.pid()))
                    }
                };
                if ours {
                    // a hello that times out is "not up yet": the loop goes on until the end
                    let hello = Some(hello_left(end));
                    if let Some(joined) =
                        self.try_connect(client, harness, Compat::Check, hello, Order::Keep)?
                    {
                        return Ok(joined);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let log = self.log_file()?;
        let mut details = Dict::new();
        details.insert("timeoutS", asked);
        details.insert("log", show(&log));
        details.insert("logTail", self.log_tail(since));
        details.insert("holder", holder_of(self.read_endpoint().as_ref()));
        details.insert(
            "suggest",
            "the daemon may be wedged: health() tells whether it answers; stop(force) or kill() it",
        );
        Err(LaunchError::coded(
            format!(
                "the daemon did not answer within {asked:.0} s (the allowance of this wait); see {}",
                show(&log)
            ),
            LaunchCode::NoAnswer,
            details,
        )
        .into())
    }

    /// The daemon's `status`; `None` when there is no daemon or it does not answer `hello` within
    /// `HELLO_DEADLINE_S`.
    ///
    /// # Errors
    /// A daemon that answers `hello` and then not `status`: `deadline_exceeded`.
    pub fn status(&self) -> Result<Option<PyValue>> {
        let Some((session, _)) = self.try_connect(
            "ghidra_session",
            "cli",
            Compat::Skip,
            Some(HELLO_DEADLINE_S),
            Order::Keep,
        )?
        else {
            return Ok(None);
        };
        let status = ordered_result(&session, "status", Map::new(), Some(HELLO_DEADLINE_S));
        session.close();
        status.map(Some)
    }

    /// Asks the daemon to shut down; true when its JVM is gone. A daemon that does not answer
    /// `hello` within `HELLO_DEADLINE_S` is wedged: false (kill it, or resume it and force).
    ///
    /// # Errors
    /// An engine's refusal (other clients are connected), or a JVM that does not exit in time.
    pub fn stop(&self, force: Force, timeout: f64) -> Result<bool> {
        let Some((session, ep)) = self.try_connect(
            "ghidra_session",
            "cli",
            Compat::Skip,
            Some(HELLO_DEADLINE_S),
            Order::Forget,
        )?
        else {
            return Ok(!self.jvm_alive());
        };
        let pid = ep
            .get("pid")
            .map_or_else(|| "None".to_owned(), PyValue::py_str);
        let mut fields = Map::new();
        fields.insert("force".to_owned(), Value::Bool(force == Force::Yes));
        let reply = session.call("shutdown", fields, Some(HELLO_DEADLINE_S));
        session.close();
        match reply {
            Ok(_) => {}
            Err(e) if matches!(e.code(), code::CLOSED | code::DEADLINE_EXCEEDED | code::IO) => {}
            Err(e) => return Err(e),
        }
        let end = deadline_of(timeout);
        while Instant::now() < end {
            if !self.jvm_alive() {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(LaunchError::plain(format!(
            "daemon pid {pid} did not exit within {timeout:.0} s"
        ))
        .into())
    }

    /// Kills the daemon's JVM without a shutdown (tests, wedged daemons).
    #[must_use]
    pub fn kill(&self) -> bool {
        let pid = self
            .read_endpoint()
            .and_then(|e| e.get("pid")?.py_int().ok())
            .filter(|p| *p != 0)
            .and_then(|p| u32::try_from(p).ok());
        let Some(pid) = pid else {
            return false;
        };
        // The endpoint outlives a JVM that crashed, and its pid may name another process by now: only a JVM that still holds
        // the instance lock is the one the endpoint describes.
        if !self.jvm_alive() {
            return true;
        }
        sys::kill_pid(pid);
        let end = deadline_of(30.0);
        while Instant::now() < end && self.jvm_alive() {
            std::thread::sleep(Duration::from_millis(50));
        }
        // The instance lock goes with the first handles the OS closes; the project locks may go
        // seconds later. Wait for the process itself, so that a daemon started next finds every
        // lock released.
        let left = end
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1));
        sys::wait_pid_exit(pid, u32::try_from(left.as_millis()).unwrap_or(u32::MAX));
        !self.jvm_alive()
    }
}

/// Python's `{x:g}` for the deadlines this file prints.
fn format_g(x: f64) -> String {
    format!("{x}")
}

fn warnings_of(launch: Option<&PyValue>) -> Vec<PyValue> {
    match launch
        .and_then(PyValue::as_dict)
        .and_then(|d| d.get("warnings"))
    {
        Some(PyValue::List(l)) => l.clone(),
        _ => Vec::new(),
    }
}

fn holder_of(endpoint: Option<&Dict>) -> PyValue {
    endpoint.map_or(PyValue::Null, |e| {
        let mut holder = Dict::new();
        holder.insert("pid", e.get("pid").cloned().unwrap_or_default());
        holder.into()
    })
}

/// `==== ghidra_session <time> <info>`, the line that opens each start in the log.
fn append_log_header(log: &Path, info: &Dict) -> std::io::Result<()> {
    use std::io::Write;
    let (stamp, _) = sys::local_time();
    let line = format!(
        "\n==== ghidra_session {} {}\n",
        stamp.replace('|', " "),
        PyValue::Dict(info.clone()).repr()
    );
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)?
        .write_all(line.as_bytes())
}

/// With `GHIDRA_SESSION_FRONT` naming a `hydra-front` binary, the daemon's command is the front
/// door followed by the JVM command line it starts lazily (FRONT-DOOR.md).
fn front_door_argv(argv: Vec<String>, info: &mut Dict, environ: &Environ) -> Vec<String> {
    let Some(front) = environ.non_empty("GHIDRA_SESSION_FRONT") else {
        return argv;
    };
    if !pure(front).is_file() {
        return argv;
    }
    info.insert("front", front);
    let mut out = vec![front.to_owned()];
    out.extend(
        environ
            .get("GHIDRA_SESSION_FRONT_OPTS")
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_owned),
    );
    out.push("--".to_owned());
    out.extend(argv);
    out
}
