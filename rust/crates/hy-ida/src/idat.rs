//! The worker that ships with Hydralysis: IDA's own text-mode executable (`idat`) running the embedded `worker.py`.
//!
//! `idat -A -S<worker.py> <file>` loads the database (or the executable, for a new one) and runs the script inside IDA, so an
//! IDA 9 installation with its IDAPython is all it needs. The script connects back on a loopback port, names the one-time token it
//! was given, and from then on both sides exchange one JSON object per line. When this side goes away, the script saves and ends.

use crate::config::IdaConfig;
use crate::error::{IdaError, Result};
use crate::protocol::{
    METHOD_CLOSE_DATABASE, METHOD_OPEN_DATABASE, METHOD_PING, STILL_ANALYZING, WorkerError, WorkerRequest, WorkerResponse, encode_request,
};
use crate::transport::{IdaTransport, IdaWorkerHandle};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const WORKER: &str = include_str!("worker.py");
/// How often a wait looks at cancellation and at the worker process.
const SLICE: Duration = Duration::from_millis(100);
/// Loading a file happens before the script runs; a large executable takes a while.
const START_LIMIT: Duration = Duration::from_secs(600);
/// What a worker that was asked to end may take to save its database.
const SAVE_LIMIT: Duration = Duration::from_secs(300);
/// What a worker that stopped answering in time gets before it is ended.
const GRACE: Duration = Duration::from_secs(5);
/// How often an IDA that could not open a file of the database is started again.
const START_RETRIES: u32 = 3;
/// What IDA's log says of a file another program holds.
const BUSY_FILE: &str = "Permission denied";
/// The files IDA unpacks a database into while it is open.
const UNPACKED: [&str; 5] = ["id0", "id1", "id2", "nam", "til"];

static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct IdatTransport {
    /// Hydralysis's IDA folder: the script, the logs and the databases it made.
    folder: PathBuf,
}

impl IdatTransport {
    #[must_use]
    pub fn new(data_root: &Path) -> Self {
        Self { folder: data_root.join("ida") }
    }

    /// The folder of databases Hydralysis creates itself, under DATA_ROOT.
    #[must_use]
    pub fn databases(data_root: &Path) -> PathBuf {
        data_root.join("ida").join("db")
    }

    /// The script's path, written once per version of its text.
    fn script(&self) -> Result<PathBuf> {
        let digest = Sha256::digest(WORKER.as_bytes());
        let name: String = digest[..6].iter().map(|byte| format!("{byte:02x}")).collect();
        let path = self.folder.join(format!("worker-{name}.py"));
        if std::fs::read_to_string(&path).is_ok_and(|text| text == WORKER) {
            return Ok(path);
        }
        std::fs::create_dir_all(&self.folder)?;
        let draft = self.folder.join(format!("worker-{name}.{}.{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&draft, WORKER)?;
        std::fs::rename(&draft, &path)?;
        Ok(path)
    }
}

impl IdaTransport for IdatTransport {
    fn spawn(&self, config: &IdaConfig, idb_path: &Path) -> Result<Arc<dyn IdaWorkerHandle>> {
        let idat = config.idat_path.clone().filter(|path| path.is_file()).ok_or_else(|| {
            IdaError::Config(format!("no idat executable in {}; point ida_dir at an IDA Pro 9 installation", config.ida_dir.display()))
        })?;
        let script = self.script()?;
        let logs = self.folder.join("logs");
        std::fs::create_dir_all(&logs)?;
        let log = logs.join(format!("{}-{}.log", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let own = idb_path.starts_with(self.folder.join("db"));
        // IDA starts with the first request: only `open_database` names the executable of a new database.
        Ok(Arc::new(IdatHandle {
            launch: Launch { idat, script, log, idb: idb_path.to_path_buf(), own },
            state: Mutex::new(State::Waiting),
        }))
    }
}

struct Launch {
    idat: PathBuf,
    script: PathBuf,
    log: PathBuf,
    idb: PathBuf,
    /// Whether the database is in Hydralysis's own folder, where leftovers of a crashed worker may be removed.
    own: bool,
}

struct Live {
    child: Child,
    link: TcpStream,
    buffer: Vec<u8>,
    /// IDA is analysing and reads nothing until it is done.
    analysing: bool,
    /// What this IDA's marker holds, once written.
    mark: Option<String>,
}

enum State {
    Waiting,
    Live(Live),
    Ended,
}

struct IdatHandle {
    launch: Launch,
    state: Mutex<State>,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn is_cancelled(cancel: Option<&dyn Fn() -> bool>) -> bool {
    cancel.is_some_and(|check| check())
}

/// Whether some process has FILE open (IDA keeps the unpacked files open while it works on a database).
fn in_use(file: &Path) -> bool {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
    options.open(file).is_err_and(|error| error.kind() != ErrorKind::NotFound)
}

fn ended(child: &mut Child, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    loop {
        if !matches!(child.try_wait(), Ok(None)) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Launch {
    fn unpacked(&self) -> impl Iterator<Item = PathBuf> + '_ {
        UNPACKED.iter().map(|suffix| self.idb.with_extension(suffix))
    }

    /// The file beside the database that names the IDA working on it (its PID and start). A server that ends does not wait for
    /// its IDA, which goes on saving and for moments of that holds no file open: the next open waits for the IDA this names.
    fn marker(&self) -> PathBuf {
        let mut name = self.idb.clone().into_os_string();
        name.push(".running");
        PathBuf::from(name)
    }

    /// Name the IDA of PID in the marker; what it holds.
    fn mark(&self, pid: u32) -> Option<String> {
        let text = format!("{pid} {}", hy_core::process::started(pid)?);
        std::fs::write(self.marker(), &text).ok()?;
        Some(text)
    }

    /// Remove the marker this IDA wrote (MINE), once that IDA has ended; a marker another IDA wrote since stays.
    fn unmark(&self, mine: Option<&String>) {
        if mine.is_some_and(|mine| std::fs::read_to_string(self.marker()).is_ok_and(|text| text == *mine)) {
            let _ = std::fs::remove_file(self.marker());
        }
    }

    /// Whether the IDA the marker names still runs. The marker of one that ended is removed.
    fn marked_running(&self) -> bool {
        let Ok(text) = std::fs::read_to_string(self.marker()) else { return false };
        let named = text.split_once(' ').and_then(|(pid, start)| Some((pid.parse::<u32>().ok()?, start.parse::<u64>().ok()?)));
        if named.is_some_and(|(pid, start)| hy_core::process::started(pid) == Some(start)) {
            return true;
        }
        let _ = std::fs::remove_file(self.marker());
        false
    }

    /// Drop the unpacked working copy of a worker that was ended by force; the saved database is untouched.
    fn discard_unpacked(&self) {
        for path in self.unpacked() {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Refuse a database that an IDA has open. A worker that is still saving gets the time to finish.
    fn wait_until_free(&self, cancel: Option<&dyn Fn() -> bool>) -> Result<()> {
        let start = Instant::now();
        // an IDA that ends lets go of these one after the other
        while self.marked_running() || self.unpacked().chain([self.idb.clone()]).any(|file| in_use(&file)) {
            if is_cancelled(cancel) {
                return Err(IdaError::Cancelled("waiting for the database".into()));
            }
            let waited = start.elapsed();
            if waited > Duration::from_secs(30) {
                return Err(IdaError::DatabaseBusy { idb: self.idb.clone(), waited_s: waited.as_secs_f64() });
            }
            std::thread::sleep(SLICE);
        }
        if self.unpacked().any(|file| file.exists()) {
            if !self.own {
                return Err(IdaError::Config(format!(
                    "{} was left unpacked by an IDA that did not close it; open it in IDA once and save it",
                    self.idb.display()
                )));
            }
            self.discard_unpacked();
        }
        Ok(())
    }

    /// The last lines IDA wrote, for a failure nobody else explains.
    fn log_tail(&self) -> String {
        let bytes = std::fs::read(&self.log).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
        let tail = lines[lines.len().saturating_sub(6)..].join(" | ");
        format!("{} (log: {})", if tail.is_empty() { "IDA wrote no message" } else { &tail }, self.log.display())
    }

    /// [`Self::start_once`], again after a pause while IDA could not open a file of the database: another program (a virus
    /// scanner reading what the last IDA wrote) may hold one for a moment.
    fn start(&self, params: &serde_json::Map<String, Value>, cancel: Option<&dyn Fn() -> bool>) -> Result<Live> {
        let mut retried = 0;
        loop {
            match self.start_once(params, cancel) {
                Err(IdaError::WorkerDead(reason)) if retried < START_RETRIES && reason.contains(BUSY_FILE) => {
                    retried += 1;
                    std::thread::sleep(SLICE * 5 * retried);
                }
                other => return other,
            }
        }
    }

    fn start_once(&self, params: &serde_json::Map<String, Value>, cancel: Option<&dyn Fn() -> bool>) -> Result<Live> {
        self.wait_until_free(cancel)?;
        let text = |name: &str| params.get(name).and_then(Value::as_str).filter(|text| !text.is_empty());
        let reanalyze = params.get("reanalyze").and_then(Value::as_bool).unwrap_or(false);
        let fresh = reanalyze || !self.idb.is_file();
        let exe = text("exe");
        if fresh && exe.is_none() {
            return Err(IdaError::NotFound(format!("{} does not exist; name its executable (exe) to create it", self.idb.display())));
        }
        if let Some(parent) = self.idb.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let token = token();
        let mut command = Command::new(&self.idat);
        command
            .arg("-A")
            .arg(format!("-L{}", self.log.display()))
            .arg(format!("-S\"{}\"", self.script.display()))
            .env("HYDRALYSIS_IDA_PORT", listener.local_addr()?.port().to_string())
            .env("HYDRALYSIS_IDA_TOKEN", &token)
            .env("HYDRALYSIS_IDA_FRESH", if fresh { "1" } else { "" })
            .env("TVHEADLESS", "1")
            // an IDADIR that is empty or names another installation keeps IDA from starting, without a word
            .env("IDADIR", self.idat.parent().unwrap_or(Path::new("")))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        match exe.filter(|_| fresh) {
            Some(exe) => command.arg("-c").arg(format!("-o{}", self.idb.display())).arg(exe),
            None => command.arg(&self.idb),
        };
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000); // CREATE_NO_WINDOW
        let mut child = command.spawn().map_err(|error| IdaError::WorkerDead(format!("cannot start {}: {error}", self.idat.display())))?;
        let mark = self.mark(child.id());
        match self.greet(&listener, &token, &mut child, cancel) {
            Ok((link, buffer)) => Ok(Live { child, link, buffer, analysing: false, mark }),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                self.unmark(mark.as_ref());
                self.discard_unpacked();
                Err(error)
            }
        }
    }

    /// Wait for the script's connection and its token.
    fn greet(
        &self,
        listener: &TcpListener,
        token: &str,
        child: &mut Child,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<(TcpStream, Vec<u8>)> {
        let end = Instant::now() + START_LIMIT;
        loop {
            match listener.accept() {
                Ok((mut link, _)) => {
                    link.set_nonblocking(false)?;
                    link.set_nodelay(true)?;
                    link.set_read_timeout(Some(Duration::from_secs(10)))?;
                    let mut hello = vec![0; token.len() + 1];
                    if link.read_exact(&mut hello).is_ok() && hello[..token.len()] == *token.as_bytes() {
                        link.set_read_timeout(Some(SLICE))?;
                        return Ok((link, Vec::new()));
                    }
                    // some other local program: keep waiting for the worker
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
                Err(error) => return Err(error.into()),
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(IdaError::WorkerDead(format!("IDA ended before its worker started ({status}): {}", self.log_tail())));
            }
            if is_cancelled(cancel) {
                return Err(IdaError::Cancelled("IDA was still loading the file".into()));
            }
            if Instant::now() >= end {
                return Err(IdaError::WorkerDead(format!("IDA did not start its worker in time: {}", self.log_tail())));
            }
        }
    }
}

/// A one-time secret, so that no other local program can pose as the worker.
fn token() -> String {
    use std::hash::{BuildHasher, Hasher};
    // RandomState is seeded by the operating system's random source
    (0..4).map(|_| format!("{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish())).collect()
}

impl Live {
    /// The reply to request ID. A late reply to an earlier request, one that was cancelled, is skipped.
    fn reply(&mut self, id: u64, end: Instant, cancel: Option<&dyn Fn() -> bool>) -> Result<Option<WorkerResponse>> {
        let mut chunk = vec![0; 1 << 16];
        loop {
            while let Some(at) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=at).collect();
                let reply: WorkerResponse =
                    serde_json::from_slice(&line).map_err(|error| IdaError::WorkerProtocol(format!("invalid worker reply: {error}")))?;
                if reply.id == id {
                    return Ok(Some(reply));
                }
            }
            match self.link.read(&mut chunk) {
                Ok(0) => return Err(IdaError::WorkerDead("IDA closed the connection".into())),
                Ok(count) => self.buffer.extend_from_slice(&chunk[..count]),
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                    if is_cancelled(cancel) {
                        return Err(IdaError::Cancelled("the request was cancelled; IDA finishes it in the background".into()));
                    }
                    if Instant::now() >= end {
                        return Ok(None);
                    }
                }
                Err(error) => return Err(IdaError::WorkerDead(format!("lost the connection to IDA: {error}"))),
            }
        }
    }
}

impl IdaWorkerHandle for IdatHandle {
    fn call(&self, request: &WorkerRequest, cancel: Option<&dyn Fn() -> bool>) -> Result<Value> {
        if is_cancelled(cancel) {
            return Err(IdaError::Cancelled(format!("{} before it was sent", request.method)));
        }
        let mut state = lock(&self.state);
        if matches!(*state, State::Waiting) && request.method == METHOD_OPEN_DATABASE {
            *state = State::Live(self.launch.start(&request.params, cancel)?);
        }
        let State::Live(live) = &mut *state else {
            return Err(IdaError::WorkerDead("IDA is not running for this database".into()));
        };
        if request.method == METHOD_PING {
            // a worker that is saving or finishing its analysis cannot answer yet: what counts is that IDA runs
            return match live.child.try_wait() {
                Ok(None) => Ok(Value::Null),
                _ => Err(IdaError::WorkerDead(format!("IDA ended: {}", self.launch.log_tail()))),
            };
        }
        let sent = encode_request(request).map(|line| live.link.write_all(line.as_bytes()))?;
        let limit = if request.method == METHOD_CLOSE_DATABASE {
            SAVE_LIMIT
        } else {
            Duration::from_millis(request.timeout_ms).saturating_add(GRACE)
        };
        let outcome = match sent {
            Ok(()) => live.reply(request.id, Instant::now() + limit, cancel),
            Err(error) => Err(IdaError::WorkerDead(format!("lost the connection to IDA: {error}"))),
        };
        if request.method == METHOD_OPEN_DATABASE {
            live.analysing = match &outcome {
                Ok(Some(reply)) => reply.result.as_ref().is_some_and(|found| found.get("analyzing") == Some(&Value::Bool(true))),
                _ => true,
            };
        }
        match outcome {
            Ok(Some(WorkerResponse { ok: true, result, .. })) => Ok(result.unwrap_or(Value::Null)),
            Ok(Some(WorkerResponse { error, .. })) => {
                let WorkerError { code, message, details } = error.unwrap_or_else(|| WorkerError {
                    code: "unknown".into(),
                    message: "the worker gave no reason".into(),
                    details: Default::default(),
                });
                Err(IdaError::WorkerFailed { code, message, details })
            }
            // the last passes of an analysis cannot be interrupted: the caller asks again, and this late reply is skipped
            Ok(None) if request.method == METHOD_OPEN_DATABASE => Err(IdaError::WorkerFailed {
                code: STILL_ANALYZING.into(),
                message: "IDA is still analysing this program".into(),
                details: Default::default(),
            }),
            Ok(None) => {
                let _ = live.child.kill();
                let _ = live.child.wait();
                self.launch.unmark(live.mark.as_ref());
                self.launch.discard_unpacked();
                *state = State::Ended;
                Err(IdaError::WorkerFailed {
                    code: "timeout".into(),
                    message: format!(
                        "IDA did not answer {} within {} s and was stopped; changes since the last save are lost",
                        request.method,
                        limit.as_secs()
                    ),
                    details: Default::default(),
                })
            }
            Err(IdaError::WorkerDead(reason)) => {
                if ended(&mut live.child, Duration::from_secs(2)) {
                    self.launch.unmark(live.mark.as_ref());
                }
                Err(IdaError::WorkerDead(format!("{reason}: {}", self.launch.log_tail())))
            }
            Err(error) => Err(error),
        }
    }

    fn is_alive(&self) -> bool {
        match &mut *lock(&self.state) {
            State::Waiting => true,
            State::Live(live) => matches!(live.child.try_wait(), Ok(None)),
            State::Ended => false,
        }
    }

    fn pid(&self) -> Option<u32> {
        match &*lock(&self.state) {
            State::Live(live) => Some(live.child.id()),
            _ => None,
        }
    }

    /// Close the connection: the script saves what changed and ends. One that does not is ended by force, except during the
    /// first analysis: that one goes on alone, is saved, and the next open finds it done.
    fn terminate(&self) -> Result<()> {
        let mut state = lock(&self.state);
        if let State::Live(live) = &mut *state {
            let _ = live.link.shutdown(std::net::Shutdown::Both);
            if live.analysing && matches!(live.child.try_wait(), Ok(None)) {
                // left to finish by itself
            } else if ended(&mut live.child, SAVE_LIMIT) {
                let _ = std::fs::remove_file(&self.launch.log);
                self.launch.unmark(live.mark.as_ref());
            } else {
                let _ = live.child.kill();
                let _ = live.child.wait();
                self.launch.unmark(live.mark.as_ref());
                self.launch.discard_unpacked();
            }
        }
        *state = State::Ended;
        Ok(())
    }
}

impl Drop for IdatHandle {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

/// The IDA installation to use when none is configured: IDA's own setting, its variable, then the newest program folder.
#[must_use]
pub fn discover() -> Option<PathBuf> {
    let has_idat = |dir: &PathBuf| dir.join(if cfg!(windows) { "idat.exe" } else { "idat" }).is_file();
    let named = std::env::var_os("IDADIR").map(PathBuf::from);
    let user = std::env::var_os("IDAUSR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("APPDATA").map(|folder| Path::new(&folder).join("Hex-Rays").join("IDA Pro")));
    let settled = user.and_then(|folder| installed_in(&folder.join("ida-config.json")));
    let mut installed: Vec<PathBuf> = std::env::var_os("ProgramFiles")
        .and_then(|folder| std::fs::read_dir(folder).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("IDA "))
        .map(|entry| entry.path())
        .collect();
    installed.sort_by_key(|folder| release_of(folder));
    named.into_iter().chain(settled).chain(installed.into_iter().rev()).find(has_idat)
}

/// `ida-install-dir` of IDA's `ida-config.json`, which its installer and `py-activate-idalib` write.
fn installed_in(config: &Path) -> Option<PathBuf> {
    let value: Value = serde_json::from_str(&std::fs::read_to_string(config).ok()?).ok()?;
    value["Paths"]["ida-install-dir"].as_str().filter(|dir| !dir.is_empty()).map(PathBuf::from)
}

/// The version at the end of a folder name such as `IDA Professional 9.5`.
fn release_of(folder: &Path) -> (u32, u32) {
    let name = folder.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let version = name.rsplit(' ').next().and_then(|text| text.split_once('.'));
    version.and_then(|(major, minor)| Some((major.parse().ok()?, minor.parse().ok()?))).unwrap_or((0, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_install_folder_comes_from_idas_own_settings() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("ida-config.json");
        assert_eq!(installed_in(&config), None);
        std::fs::write(&config, r#"{"Paths": {"ida-install-dir": "C:\\IDA 9.5"}}"#).unwrap();
        assert_eq!(installed_in(&config), Some(PathBuf::from(r"C:\IDA 9.5")));
        std::fs::write(&config, r#"{"Paths": {"ida-install-dir": ""}}"#).unwrap();
        assert_eq!(installed_in(&config), None);
    }

    #[test]
    fn releases_order_by_number() {
        assert!(release_of(Path::new("IDA Professional 9.10")) > release_of(Path::new("IDA Professional 9.5")));
        assert!(release_of(Path::new("IDA Professional 8.4")) < release_of(Path::new("IDA Professional 9.5")));
        assert_eq!(release_of(Path::new("IDA Freeware")), (0, 0));
    }

    #[test]
    fn tokens_differ() {
        assert_eq!(token().len(), 64);
        assert_ne!(token(), token());
    }

    /// A process that lives for about two seconds.
    fn short_lived() -> Child {
        let mut command = if cfg!(windows) { Command::new("cmd") } else { Command::new("sleep") };
        if cfg!(windows) {
            command.args(["/c", "ping -n 3 127.0.0.1 >nul"]);
        } else {
            command.arg("2");
        }
        command.stdout(Stdio::null()).spawn().unwrap()
    }

    #[test]
    fn an_open_waits_for_the_ida_the_marker_names_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let launch = Launch { idat: PathBuf::new(), script: PathBuf::new(), log: PathBuf::new(), idb: dir.path().join("a.i64"), own: true };
        // an IDA left saving by a server that ended: no file held, only the marker names it
        let mut saving = short_lived();
        let mark = launch.mark(saving.id()).expect("the marker is written");
        assert!(launch.marker().is_file());
        let reaped = std::thread::spawn(move || saving.wait().unwrap());
        launch.wait_until_free(None).unwrap();
        assert!(reaped.is_finished(), "the open went on before the IDA ended");
        reaped.join().unwrap();
        assert!(!launch.marker().exists(), "the marker of an ended IDA is removed");
        // a marker whose PID is gone, or names another start of it, holds nothing up
        std::fs::write(launch.marker(), format!("{} 1", std::process::id())).unwrap();
        let start = Instant::now();
        launch.wait_until_free(None).unwrap();
        assert!(start.elapsed() < Duration::from_secs(1) && !launch.marker().exists());
        // the IDA that wrote a marker removes only its own
        std::fs::write(launch.marker(), "1 2").unwrap();
        launch.unmark(Some(&mark));
        assert!(launch.marker().exists());
    }

    /// An IDA that fails as FAILURE says (written to its log) and counts its starts in COUNT.
    #[cfg(windows)]
    fn failing_idat(dir: &Path, failure: &str) -> (PathBuf, PathBuf) {
        let (idat, count) = (dir.join("idat.cmd"), dir.join("count.txt"));
        let script =
            format!("@echo off\r\nset \"L=%~2\"\r\necho start>>\"{}\"\r\necho {failure}>>\"%L:~2%\"\r\nexit /b 1\r\n", count.display());
        std::fs::write(&idat, script).unwrap();
        (idat, count)
    }

    #[cfg(windows)]
    #[test]
    fn an_ida_that_finds_a_file_held_is_started_again_a_few_times_and_no_other() {
        for (failure, starts) in [("file a.nam: Permission denied", 1 + START_RETRIES as usize), ("file a.nam: not a database", 1)] {
            let dir = tempfile::tempdir().unwrap();
            let (idat, count) = failing_idat(dir.path(), failure);
            let idb = dir.path().join("a.i64");
            std::fs::write(&idb, b"x").unwrap();
            let launch = Launch { idat, script: dir.path().join("worker.py"), log: dir.path().join("ida.log"), idb, own: true };
            let error = launch.start(&serde_json::Map::new(), None).err().expect("IDA never starts its worker");
            assert!(matches!(&error, IdaError::WorkerDead(reason) if reason.contains(failure)), "{error:?}");
            assert_eq!(std::fs::read_to_string(&count).unwrap().lines().count(), starts, "{failure}");
        }
    }

    #[test]
    fn a_leftover_is_removed_only_in_hydralysis_own_folder() {
        let dir = tempfile::tempdir().unwrap();
        let idb = dir.path().join("a.i64");
        let launch = |own| Launch { idat: PathBuf::new(), script: PathBuf::new(), log: PathBuf::new(), idb: idb.clone(), own };
        std::fs::write(idb.with_extension("id0"), b"x").unwrap();
        assert!(matches!(launch(false).wait_until_free(None), Err(IdaError::Config(_))));
        assert!(idb.with_extension("id0").exists());
        launch(true).wait_until_free(None).unwrap();
        assert!(!idb.with_extension("id0").exists());
    }
}
