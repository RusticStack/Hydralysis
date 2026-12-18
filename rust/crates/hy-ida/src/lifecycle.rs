use crate::cache::{normalize_sha256, sha256_file};
use crate::config::IdaConfig;
use crate::error::{IdaError, Result};
use crate::protocol::{
    METHOD_CLOSE_DATABASE, METHOD_OPEN_DATABASE, METHOD_PING, METHOD_SAVE_DATABASE, STILL_ANALYZING, WorkerRequest, is_idempotent_method,
};
use crate::transport::{IdaTransport, IdaWorkerHandle};
use hy_core::lock::{self, LockGuard};
use hy_store::config::resolved;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// After this idle period, issue a `ping` before dispatching a call.
    pub stale_ping_after: Duration,
    /// Seconds to wait for the cross-process `.ida.lock` lease before returning `DatabaseBusy`.
    pub lease_timeout_s: f64,
    pub default_call_timeout_ms: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self { stale_ping_after: Duration::from_secs(30), lease_timeout_s: 30.0, default_call_timeout_ms: 300_000 }
    }
}

#[derive(Debug, Clone)]
pub struct OpenIdbRequest {
    /// Optional source executable path; when given, hashed and verified against the IDB.
    pub exe: Option<PathBuf>,
    pub idb: PathBuf,
    /// Optional expected build SHA-256 (verified against `exe` and worker-reported `sha256`).
    pub expected_sha256: Option<String>,
    /// Force re-analysis instead of resuming an existing saved IDB.
    pub reanalyze: bool,
    /// How long to wait for the analysis in seconds; it goes on afterwards. `None` waits until it is done.
    pub timeout_s: Option<u64>,
    /// How IDA loads a new database: `processor` (IDA's -p), `loader` (-T, the file type name IDA shows) and `base` (the load
    /// address of a binary file). They do nothing for a database that exists.
    pub load: LoadOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadOptions {
    pub processor: Option<String>,
    pub loader: Option<String>,
    pub base: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenIdbResult {
    pub sha256: String,
    pub pe_timestamp: u32,
    pub pe_size: u64,
    pub idb: PathBuf,
    pub image_base: u64,
    pub bits: u32,
    pub functions: u64,
    /// True when opening resumed an existing `.i64`/`.idb` file without re-analysis.
    pub resumed: bool,
    /// True when an already-live worker in this pool was reused without spawning.
    pub reused: bool,
    pub worker_pid: Option<u32>,
    pub engine_version: String,
    /// True while IDA is still analysing: opening again waits for more of it.
    #[serde(default)]
    pub analyzing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseIdbResult {
    pub idb: PathBuf,
    pub saved: bool,
    pub closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerMetadata {
    pub idb: PathBuf,
    pub sha256: String,
    pub pe_timestamp: u32,
    pub pe_size: u64,
    pub image_base: u64,
    pub bits: u32,
    pub functions: u64,
    pub revision: u64,
    pub analyzing: bool,
    pub engine_version: String,
    /// The database is open in an IDA window, whose user may change it at any time.
    pub window: bool,
}

/// The worker's refusal of a database without the SHA-256 of its program.
const NO_DIGEST: &str = "no_digest";

/// The first reply names the build and is needed in any case; only a cancellation ends the wait for it early.
const FIRST_REPLY_MS: u64 = 24 * 3600 * 1000;
/// How long one request to the worker waits for the analysis, so that a cancellation is seen between two of them.
const ANALYSIS_SLICE_MS: u64 = 1000;

struct LiveWorker {
    handle: Arc<dyn IdaWorkerHandle>,
    /// Cloned for as long as a call runs, so that the worker is not given up under it.
    in_use: Arc<()>,
    _lease: LockGuard,
    idb: PathBuf,
    sha256: String,
    pe_timestamp: u32,
    pe_size: u64,
    image_base: u64,
    bits: u32,
    functions: u64,
    revision: u64,
    analyzing: bool,
    engine_version: String,
    window: bool,
    last_used: Instant,
}

impl LiveWorker {
    fn metadata(&self) -> WorkerMetadata {
        WorkerMetadata {
            idb: self.idb.clone(),
            sha256: self.sha256.clone(),
            pe_timestamp: self.pe_timestamp,
            pe_size: self.pe_size,
            image_base: self.image_base,
            bits: self.bits,
            functions: self.functions,
            revision: self.revision,
            analyzing: self.analyzing,
            engine_version: self.engine_version.clone(),
            window: self.window,
        }
    }
}

type FlightOutcome = std::result::Result<OpenIdbResult, String>;

struct Flight {
    outcome: Mutex<Option<FlightOutcome>>,
    done: Condvar,
}

impl Flight {
    fn new() -> Self {
        Self { outcome: Mutex::new(None), done: Condvar::new() }
    }

    fn finish(&self, outcome: FlightOutcome) {
        *lock_mutex(&self.outcome) = Some(outcome);
        self.done.notify_all();
    }

    fn wait(&self) -> FlightOutcome {
        let mut guard = lock_mutex(&self.outcome);
        loop {
            if let Some(outcome) = guard.as_ref() {
                return outcome.clone();
            }
            guard = self.done.wait(guard).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

#[derive(Default)]
struct PoolState {
    workers: HashMap<String, LiveWorker>,
    opening: HashMap<String, Arc<Flight>>,
}

/// Manages one persistent IDA worker per database path with single-flight open,
/// cross-process `.ida.lock` leasing, reuse, crash recovery, and clean save/close.
pub struct IdaPool {
    config: IdaConfig,
    pool_cfg: PoolConfig,
    transport: Arc<dyn IdaTransport>,
    state: Mutex<PoolState>,
    next_id: AtomicU64,
}

fn lock_mutex<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn canonical_key(idb: &Path) -> (PathBuf, String) {
    let abs = resolved(idb);
    let key = abs.to_string_lossy().to_lowercase();
    (abs, key)
}

/// Lease lock file path for a database (e.g. `<idb>.ida.lock`).
#[must_use]
pub fn lease_path_for(idb: &Path) -> PathBuf {
    let mut name = idb.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".ida.lock");
    idb.with_file_name(name)
}

/// The file a process writes again and again while it waits for a database that another one holds.
fn wanted_path_for(idb: &Path) -> PathBuf {
    let mut name = idb.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".ida.wanted");
    idb.with_file_name(name)
}

fn is_wanted(idb: &Path) -> bool {
    let written = std::fs::metadata(wanted_path_for(idb)).and_then(|found| found.modified());
    written.is_ok_and(|at| at.elapsed().is_ok_and(|age| age < WANTED_FOR))
}

/// How long one `.ida.wanted` mark counts: a process that still waits writes it every [`WANTED_AGAIN_S`].
const WANTED_FOR: Duration = Duration::from_secs(3);
const WANTED_AGAIN_S: f64 = 0.5;
/// A worker in use is given up only after this pause, so that two agents do not take it from each other at every call.
const IDLE_BEFORE_SHARING: Duration = Duration::from_secs(1);

struct FlightGuard<'a> {
    pool: &'a IdaPool,
    key: String,
    flight: Arc<Flight>,
    outcome: Option<FlightOutcome>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        lock_mutex(&self.pool.state).opening.remove(&self.key);
        let outcome = self.outcome.take().unwrap_or_else(|| Err("open_database aborted unexpectedly".into()));
        self.flight.finish(outcome);
    }
}

impl IdaPool {
    #[must_use]
    pub fn new(config: IdaConfig, pool_cfg: PoolConfig, transport: Arc<dyn IdaTransport>) -> Self {
        Self { config, pool_cfg, transport, state: Mutex::new(PoolState::default()), next_id: AtomicU64::new(1) }
    }

    fn next_req(&self, method: &str, params: Map<String, Value>, timeout_ms: Option<u64>) -> WorkerRequest {
        WorkerRequest {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            method: method.to_owned(),
            params,
            timeout_ms: timeout_ms.unwrap_or(self.pool_cfg.default_call_timeout_ms),
        }
    }

    #[must_use]
    pub fn worker_metadata(&self, idb: &Path) -> Option<WorkerMetadata> {
        let (_, key) = canonical_key(idb);
        lock_mutex(&self.state).workers.get(&key).map(LiveWorker::metadata)
    }

    #[must_use]
    /// Every database open in this pool, worker or IDA window, by path.
    pub fn open_databases(&self) -> Vec<WorkerMetadata> {
        let mut open: Vec<WorkerMetadata> = lock_mutex(&self.state).workers.values().map(LiveWorker::metadata).collect();
        open.sort_by(|a, b| a.idb.cmp(&b.idb));
        open
    }

    pub fn active_count(&self) -> usize {
        lock_mutex(&self.state).workers.len()
    }

    /// Open a database or reuse its live worker, verifying the binary SHA-256, and wait for the analysis as long as REQ allows.
    pub fn open(&self, req: &OpenIdbRequest, cancel: Option<&dyn Fn() -> bool>) -> Result<OpenIdbResult> {
        let start = Instant::now();
        let mut opened = self.attach(req, cancel)?;
        while opened.analyzing && req.timeout_s.is_none_or(|limit| start.elapsed() < Duration::from_secs(limit)) {
            let mut params = Map::new();
            params.insert("idb".into(), json!(opened.idb.to_string_lossy()));
            let reply = match self.call(&opened.idb, METHOD_OPEN_DATABASE, params, Some(ANALYSIS_SLICE_MS), cancel) {
                Err(IdaError::WorkerFailed { code, .. }) if code == STILL_ANALYZING => continue,
                reply => reply?,
            };
            opened.analyzing = reply.get("analyzing").and_then(Value::as_bool).unwrap_or(false);
            opened.functions = reply.get("functions").and_then(Value::as_u64).unwrap_or(opened.functions);
            let (_, key) = canonical_key(&opened.idb);
            if let Some(worker) = lock_mutex(&self.state).workers.get_mut(&key) {
                worker.analyzing = opened.analyzing;
                worker.functions = opened.functions;
            }
        }
        Ok(opened)
    }

    /// Note that the database behind IDB changed: what was cached about it no longer holds.
    pub fn changed(&self, idb: &Path) {
        let (_, key) = canonical_key(idb);
        if let Some(worker) = lock_mutex(&self.state).workers.get_mut(&key) {
            worker.revision = worker.revision.wrapping_add(1);
        }
    }

    fn attach(&self, req: &OpenIdbRequest, cancel: Option<&dyn Fn() -> bool>) -> Result<OpenIdbResult> {
        if cancel.is_some_and(|c| c()) {
            return Err(IdaError::Cancelled("ida.open cancelled".into()));
        }
        let expected_sha = resolve_expected_sha256(req)?;
        let (idb_abs, key) = canonical_key(&req.idb);

        loop {
            let existing = {
                let mut state = lock_mutex(&self.state);
                if let Some(worker) = state.workers.get(&key) {
                    let needs_ping = worker.last_used.elapsed() >= self.pool_cfg.stale_ping_after;
                    Some((Arc::clone(&worker.handle), worker.metadata(), needs_ping))
                } else if let Some(flight) = state.opening.get(&key) {
                    let flight = Arc::clone(flight);
                    drop(state);
                    return match flight.wait() {
                        Ok(mut res) => {
                            if let Some(want) = &expected_sha
                                && &res.sha256 != want
                            {
                                return Err(IdaError::WrongBuild {
                                    idb: idb_abs,
                                    expected_sha256: want.clone(),
                                    actual_sha256: res.sha256,
                                });
                            }
                            res.reused = true;
                            Ok(res)
                        }
                        Err(msg) => Err(IdaError::WorkerDead(msg)),
                    };
                } else {
                    let flight = Arc::new(Flight::new());
                    state.opening.insert(key.clone(), Arc::clone(&flight));
                    drop(state);
                    return self.open_fresh(&idb_abs, &key, req, expected_sha.as_deref(), flight, cancel);
                }
            };

            if let Some((handle, meta, needs_ping)) = existing {
                let alive =
                    handle.is_alive() && (!needs_ping || handle.call(&self.next_req(METHOD_PING, Map::new(), Some(5_000)), cancel).is_ok());
                if alive {
                    if let Some(want) = &expected_sha
                        && &meta.sha256 != want
                    {
                        return Err(IdaError::WrongBuild { idb: idb_abs, expected_sha256: want.clone(), actual_sha256: meta.sha256 });
                    }
                    if let Some(worker) = lock_mutex(&self.state).workers.get_mut(&key) {
                        worker.last_used = Instant::now();
                    }
                    return Ok(OpenIdbResult {
                        sha256: meta.sha256,
                        pe_timestamp: meta.pe_timestamp,
                        pe_size: meta.pe_size,
                        idb: meta.idb,
                        image_base: meta.image_base,
                        bits: meta.bits,
                        functions: meta.functions,
                        resumed: false,
                        reused: true,
                        worker_pid: handle.pid(),
                        engine_version: meta.engine_version,
                        analyzing: meta.analyzing,
                    });
                }
                self.evict(&key);
            }
        }
    }

    /// Take the database for this process. Another process that holds it without using it sees the request and closes it.
    fn lease(&self, idb: &Path, lease_path: &Path, cancel: Option<&dyn Fn() -> bool>) -> Result<LockGuard> {
        let start = Instant::now();
        let wanted = wanted_path_for(idb);
        loop {
            let left = self.pool_cfg.lease_timeout_s - start.elapsed().as_secs_f64();
            match lock::lock(lease_path, left.clamp(0.0, WANTED_AGAIN_S), "IDA database") {
                Ok(lease) => {
                    let _ = std::fs::remove_file(&wanted);
                    return Ok(lease);
                }
                Err(hy_core::Error::LockBusy { .. }) => {}
                Err(other) => return Err(IdaError::Core(other)),
            }
            if cancel.is_some_and(|cancelled| cancelled()) {
                return Err(IdaError::Cancelled("waiting for another process to give the database up".into()));
            }
            if left <= WANTED_AGAIN_S {
                return Err(IdaError::DatabaseBusy { idb: idb.to_path_buf(), waited_s: start.elapsed().as_secs_f64() });
            }
            let _ = std::fs::write(&wanted, b"");
        }
    }

    /// Watch for other processes that want a database this pool holds, and give up those nobody here is using.
    pub fn share(self: &Arc<Self>) {
        let pool: Weak<Self> = Arc::downgrade(self);
        std::thread::spawn(move || {
            while let Some(pool) = pool.upgrade() {
                pool.give_up_wanted();
                drop(pool);
                std::thread::sleep(Duration::from_millis(250));
            }
        });
    }

    fn give_up_wanted(&self) {
        let wanted: Vec<LiveWorker> = {
            let mut state = lock_mutex(&self.state);
            let idle = |worker: &LiveWorker| {
                !worker.analyzing && Arc::strong_count(&worker.in_use) == 1 && worker.last_used.elapsed() >= IDLE_BEFORE_SHARING
            };
            let keys: Vec<String> =
                state.workers.iter().filter(|(_, worker)| idle(worker) && is_wanted(&worker.idb)).map(|(key, _)| key.clone()).collect();
            keys.iter().filter_map(|key| state.workers.remove(key)).collect()
        };
        for worker in wanted {
            self.finish(worker);
        }
    }

    fn open_fresh(
        &self,
        idb_abs: &Path,
        key: &str,
        req: &OpenIdbRequest,
        expected_sha: Option<&str>,
        flight: Arc<Flight>,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<OpenIdbResult> {
        let mut guard = FlightGuard { pool: self, key: key.to_owned(), flight, outcome: None };

        let lease_path = lease_path_for(idb_abs);
        let lease = self.lease(idb_abs, &lease_path, cancel)?;

        let resumed = idb_abs.is_file() && !req.reanalyze;
        let mut params = Map::new();
        params.insert("idb".into(), json!(idb_abs.to_string_lossy()));
        if let Some(exe) = &req.exe {
            params.insert("exe".into(), json!(resolved(exe).to_string_lossy()));
        }
        params.insert("reanalyze".into(), json!(req.reanalyze));
        params.insert("resumed".into(), json!(resumed));
        for (key, value) in [("processor", &req.load.processor), ("loader", &req.load.loader)] {
            if let Some(value) = value.as_deref().filter(|text| !text.is_empty()) {
                params.insert(key.into(), json!(value));
            }
        }
        if let Some(base) = req.load.base {
            params.insert("base".into(), json!(base));
        }
        params.insert("wait_ms".into(), json!(0));

        // An IDA that opened a database it found no program digest in is started once more: seen rarely, right after another IDA
        // let go of the same database, and not seen on the next start.
        let mut started = 0;
        let (handle, reply) = loop {
            started += 1;
            let handle = self.transport.spawn(&self.config, idb_abs)?;
            match handle.call(&self.next_req(METHOD_OPEN_DATABASE, params.clone(), Some(FIRST_REPLY_MS)), cancel) {
                Ok(val) => break (handle, val),
                Err(err) => {
                    let _ = handle.terminate();
                    if started == 1 && resumed && matches!(&err, IdaError::WorkerFailed { code, .. } if code == NO_DIGEST) {
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                    guard.outcome = Some(Err(err.to_string()));
                    return Err(err);
                }
            }
        };

        let reported_sha = reply
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                let _ = handle.terminate();
                IdaError::WorkerProtocol("open_database reply missing `sha256`".into())
            })
            .and_then(normalize_sha256)?;

        if let Some(want) = expected_sha
            && reported_sha != want
        {
            let _ = handle.terminate();
            let err = IdaError::WrongBuild { idb: idb_abs.to_path_buf(), expected_sha256: want.to_owned(), actual_sha256: reported_sha };
            guard.outcome = Some(Err(err.to_string()));
            return Err(err);
        }

        let image_base = parse_u64_field(&reply, "image_base").unwrap_or(0);
        let bits = reply.get("bits").and_then(Value::as_u64).unwrap_or(64) as u32;
        let functions = reply.get("functions").and_then(Value::as_u64).unwrap_or(0);
        let parsed_exe = req.exe.as_ref().and_then(|exe| hy_pe::Image::open(exe).ok());
        let pe_timestamp = parsed_exe
            .as_ref()
            .map(|image| image.time_date_stamp)
            .or_else(|| parse_u64_field(&reply, "pe_timestamp").and_then(|value| u32::try_from(value).ok()))
            .unwrap_or(0);
        let pe_size =
            parsed_exe.as_ref().map(|image| image.data().len() as u64).or_else(|| parse_u64_field(&reply, "pe_size")).unwrap_or(0);
        let worker_resumed = reply.get("resumed").and_then(Value::as_bool).unwrap_or(resumed);
        let analyzing = reply.get("analyzing").and_then(Value::as_bool).unwrap_or(false);
        let window = reply.get("window").and_then(Value::as_bool).unwrap_or(false);
        let engine_version =
            reply.get("engine_version").and_then(Value::as_str).map_or_else(|| self.config.engine_version.clone(), str::to_owned);
        let pid = handle.pid();

        let live = LiveWorker {
            handle,
            in_use: Arc::new(()),
            _lease: lease,
            idb: idb_abs.to_path_buf(),
            sha256: reported_sha.clone(),
            pe_timestamp,
            pe_size,
            image_base,
            bits,
            functions,
            revision: reply.get("revision").and_then(Value::as_u64).unwrap_or(1),
            analyzing,
            engine_version: engine_version.clone(),
            window,
            last_used: Instant::now(),
        };
        lock_mutex(&self.state).workers.insert(key.to_owned(), live);

        let result = OpenIdbResult {
            sha256: reported_sha,
            pe_timestamp,
            pe_size,
            idb: idb_abs.to_path_buf(),
            image_base,
            bits,
            functions,
            resumed: worker_resumed,
            reused: false,
            worker_pid: pid,
            engine_version,
            analyzing,
        };
        guard.outcome = Some(Ok(result.clone()));
        Ok(result)
    }

    /// Dispatch an RPC call to a live worker, transparently recovering once from a dead worker
    /// for idempotent read methods.
    pub fn call(
        &self,
        idb: &Path,
        method: &str,
        params: Map<String, Value>,
        timeout_ms: Option<u64>,
        cancel: Option<&dyn Fn() -> bool>,
    ) -> Result<Value> {
        let (idb_abs, key) = canonical_key(idb);
        let max_attempts = if is_idempotent_method(method) { 2 } else { 1 };

        for attempt in 0..max_attempts {
            let (handle, mut in_use, meta, needs_ping) = {
                let state = lock_mutex(&self.state);
                let worker = state
                    .workers
                    .get(&key)
                    .ok_or_else(|| IdaError::NotFound(format!("no open IDA worker for {}; call ida.open first", idb_abs.display())))?;
                (
                    Arc::clone(&worker.handle),
                    Arc::clone(&worker.in_use),
                    worker.metadata(),
                    worker.last_used.elapsed() >= self.pool_cfg.stale_ping_after,
                )
            };

            let healthy =
                handle.is_alive() && (!needs_ping || handle.call(&self.next_req(METHOD_PING, Map::new(), Some(5_000)), cancel).is_ok());

            let active_handle = if healthy {
                handle
            } else {
                self.evict(&key);
                self.open(
                    &OpenIdbRequest {
                        exe: None,
                        idb: idb_abs.clone(),
                        expected_sha256: Some(meta.sha256.clone()),
                        reanalyze: false,
                        timeout_s: None,
                        load: Default::default(),
                    },
                    cancel,
                )?;
                let state = lock_mutex(&self.state);
                let worker =
                    state.workers.get(&key).ok_or_else(|| IdaError::WorkerDead("worker vanished immediately after respawn".into()))?;
                in_use = Arc::clone(&worker.in_use);
                Arc::clone(&worker.handle)
            };

            let req = self.next_req(method, params.clone(), timeout_ms);
            let outcome = active_handle.call(&req, cancel);
            drop(in_use);
            match outcome {
                Ok(val) => {
                    if let Some(worker) = lock_mutex(&self.state).workers.get_mut(&key) {
                        worker.last_used = Instant::now();
                    }
                    return Ok(val);
                }
                Err(IdaError::WorkerDead(reason)) if attempt + 1 < max_attempts => {
                    self.evict(&key);
                    self.open(
                        &OpenIdbRequest {
                            exe: None,
                            idb: idb_abs.clone(),
                            expected_sha256: Some(meta.sha256.clone()),
                            reanalyze: false,
                            timeout_s: None,
                            load: Default::default(),
                        },
                        cancel,
                    )
                    .map_err(|respawn_err| IdaError::WorkerDead(format!("worker died ({reason}); respawn failed: {respawn_err}")))?;
                }
                Err(IdaError::WorkerDead(reason)) => {
                    self.evict(&key);
                    return Err(IdaError::WorkerDead(reason));
                }
                Err(err) => return Err(err),
            }
        }

        Err(IdaError::WorkerDead("exhausted retry attempts".into()))
    }

    /// Save the IDB, close the worker, terminate the process, and release the cross-process `.ida.lock` lease.
    pub fn close(&self, idb: &Path) -> Result<CloseIdbResult> {
        let (idb_abs, key) = canonical_key(idb);
        let removed = lock_mutex(&self.state).workers.remove(&key);
        let Some(worker) = removed else {
            return Ok(CloseIdbResult { idb: idb_abs, saved: false, closed: false });
        };
        Ok(CloseIdbResult { idb: idb_abs, saved: self.finish(worker), closed: true })
    }

    /// Save and end a worker that is no longer in the pool; whether it was saved.
    fn finish(&self, worker: LiveWorker) -> bool {
        let idb_abs = worker.idb.clone();

        let saved = if worker.handle.is_alive() {
            let mut save_params = Map::new();
            save_params.insert("idb".into(), json!(idb_abs.to_string_lossy()));
            worker.handle.call(&self.next_req(METHOD_SAVE_DATABASE, save_params, Some(300_000)), None).is_ok()
        } else {
            false
        };

        if worker.handle.is_alive() {
            let mut close_params = Map::new();
            close_params.insert("idb".into(), json!(idb_abs.to_string_lossy()));
            let _ = worker.handle.call(&self.next_req(METHOD_CLOSE_DATABASE, close_params, Some(15_000)), None);
        }
        let _ = worker.handle.terminate();
        saved
    }

    /// Save and close every active worker in the pool (for graceful shutdown or `backend action=stop`).
    pub fn close_all(&self) -> Vec<Result<CloseIdbResult>> {
        let idbs: Vec<PathBuf> = lock_mutex(&self.state).workers.values().map(|w| w.idb.clone()).collect();
        idbs.into_iter().map(|idb| self.close(&idb)).collect()
    }

    fn evict(&self, key: &str) {
        if let Some(worker) = lock_mutex(&self.state).workers.remove(key) {
            let _ = worker.handle.terminate();
            drop(worker);
        }
    }
}

fn resolve_expected_sha256(req: &OpenIdbRequest) -> Result<Option<String>> {
    let explicit = match &req.expected_sha256 {
        Some(raw) if !raw.trim().is_empty() => Some(normalize_sha256(raw)?),
        _ => None,
    };
    let from_exe = match &req.exe {
        Some(path) => Some(sha256_file(path)?),
        None => None,
    };
    match (explicit, from_exe) {
        (Some(exp), Some(actual)) if exp != actual => {
            Err(IdaError::WrongBuild { idb: req.idb.clone(), expected_sha256: exp, actual_sha256: actual })
        }
        (Some(exp), _) => Ok(Some(exp)),
        (None, Some(actual)) => Ok(Some(actual)),
        (None, None) => Ok(None),
    }
}

pub(crate) fn parse_u64_field(value: &Value, field: &str) -> Option<u64> {
    let raw = value.get(field)?;
    if let Some(n) = raw.as_u64() {
        return Some(n);
    }
    let text = raw.as_str()?.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u64>().ok()
    }
}
