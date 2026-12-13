//! Durable jobs without a Python worker (`overlayjobs.py`, `views.run_job`): the record, its updates under `job.lock`, the
//! publish worker's loop, and the lookup of a publish's job.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use hy_core::fsio::Durability;
use hy_core::sealed::write_sealed_as;
use hy_query::decompile_job::JobError;
use hy_store::config::{read_json, write_json};
use hy_views::error::{Error, Result};
use hy_views::jobowner::Identity;
use hy_views::layout::{Settings, now_f64, root_path};
use hy_views::locks::locked;
use hy_views::proc::{identity, process_start_ms};
use hy_views::publish::run_publish_job;
use hy_views::store::with_view;
use hy_views::views::Host;
use serde_json::{Map, Value, json};

use crate::host::NativeHost;

/// `overlayjobs.TIMEOUT_S`.
pub const TIMEOUT_S: i64 = 4 * 3600;
const ACTIVE: [&str; 3] = ["queued", "running", "cancelling"];
const JOB_LOCK_S: f64 = 30.0;

/// A job record says how far its worker has come; what the job did is decided by the records it wrote (`pending/`, `CURRENT.log`). A
/// power cut can cost it the latest state, which it would lose with the worker anyway: the next look finds the worker gone.
fn write_job(path: &Path, record: &Value) -> Result<()> {
    write_sealed_as(path, record, Some(2), None, None, Durability::Whole).map_err(Error::Core)?;
    Ok(())
}

/// `overlayjobs._update`: read, change and write the record under its lock.
pub fn update(path: &Path, changes: &[(&str, Value)]) -> Result<Map<String, Value>> {
    let lock = path.with_extension("lock");
    let _guard = locked(&lock, JOB_LOCK_S, "overlay job")
        .map_err(|busy| Error::Core(hy_core::Error::lock_busy("overlay job", &lock, busy.waited_s)))?;
    let mut record = read_json(path).map_err(Error::Core)?;
    for (key, value) in changes {
        record.insert((*key).to_string(), value.clone());
    }
    record.insert("updated_at".into(), json!(now_f64()));
    write_job(path, &Value::Object(record.clone()))?;
    Ok(record)
}

fn alive(record: &Map<String, Value>) -> bool {
    let number = |key: &str| record.get(key).and_then(Value::as_i64).unwrap_or(0);
    identity(number("worker_pid"), number("worker_started_ms"))
}

/// `jobowner.public`: the owner's identity, never the token's hash.
fn public(mut record: Map<String, Value>) -> Map<String, Value> {
    if let Some(owner) = record.get_mut("owner").and_then(Value::as_object_mut) {
        owner.remove("token_sha256");
    }
    record
}

/// `overlayjobs.status`, marking a dead worker interrupted.
pub fn status(path: &Path) -> Result<Map<String, Value>> {
    let mut record = read_json(path).map_err(Error::Core)?;
    if record.is_empty() {
        let id = path.parent().and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        return Err(Error::value(format!("no overlay job {id}")));
    }
    let created = record.get("created_at").and_then(Value::as_f64).unwrap_or(0.0);
    let active = record.get("state").and_then(Value::as_str).is_some_and(|s| ACTIVE.contains(&s));
    if active && now_f64() - created > 10.0 && !alive(&record) {
        if let Some(decided) = decided_publish(path, &record) {
            record = decided?;
        } else {
            record = update(
                path,
                &[
                    ("state", json!("interrupted")),
                    ("error", json!("worker exited; the engine rolled back its uncommitted work")),
                    ("finished_at", json!(now_f64())),
                ],
            )?;
        }
    }
    let finished = record.get("finished_at").and_then(Value::as_f64).unwrap_or_else(now_f64);
    record.insert("elapsed_s".into(), json!(((finished - created) * 100.0).round() / 100.0));
    Ok(public(record))
}

/// [`decided_publish`] for the job file at PATH, as `hy_orch::jobs::DECIDED_PUBLISH` takes it: the ended record, or `None` (not a
/// decided publish, or the record could not be written).
pub fn reconcile_decided_publish(path: &Path) -> Option<Map<String, Value>> {
    let record = read_json(path).ok()?;
    decided_publish(path, &record)?.ok()
}

/// A publish job whose worker exited after its changeset was decided (the generation is committed, or the changeset converged or
/// conflicted): the job ends as the worker would have ended it, settled in its view, and not `interrupted`. `None` for any other job,
/// and for a changeset that is still undecided (it stays queued for the next leader).
fn decided_publish(path: &Path, record: &Map<String, Value>) -> Option<Result<Map<String, Value>>> {
    if record.get("kind").and_then(Value::as_str) != Some("publish") {
        return None;
    }
    let options = record.get("options").and_then(Value::as_object)?;
    let csid = options.get("csid").and_then(Value::as_str)?;
    let lineage_id = options.get("lineage").and_then(Value::as_str)?;
    let settings = read_json(&path.parent()?.join("settings.json")).ok()?;
    let host = NativeHost::new(&settings);
    let result = match hy_views::publish::settle_decided(&host, &settings, lineage_id, csid) {
        Ok(Some(result)) => result,
        Ok(None) | Err(_) => return None,
    };
    // as `run_publish_job` answers: a conflict's `next` names the sealing view's revision
    let name = record.get("target").and_then(Value::as_str).unwrap_or_default();
    let view = record.get("view").and_then(Value::as_str).unwrap_or_default();
    let revision = host
        .resolve_target(&settings, name)
        .and_then(|target| with_view(&target, view))
        .and_then(|selected| hy_views::store::load_store(&settings, &selected))
        .ok()
        .and_then(|store| store.get("revision").and_then(Value::as_i64));
    let finished = json!(now_f64());
    Some(match hy_views::publish::outcome_of(&result, revision) {
        Ok(answer) => update(path, &[("state", json!("done")), ("result", answer), ("finished_at", finished)]),
        Err(error) => record_failure(path, &error).and_then(|()| read_json(path).map_err(Error::Core)),
    })
}

fn newest_jobs(settings: &Settings) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root_path(settings).join("overlay-jobs")) else {
        return Vec::new();
    };
    let mut found: Vec<(u128, PathBuf)> = entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("overlay-"))
        .filter_map(|e| {
            let path = e.path().join("job.json");
            let stamp = std::fs::metadata(&path).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_nanos();
            Some((stamp, path))
        })
        .collect();
    found.sort_by_key(|item| std::cmp::Reverse(item.0));
    found.truncate(50);
    found.into_iter().map(|(_, path)| path).collect()
}

/// `views.publish_job_of`: the newest overlay job that published CSID, as `status` shows it. The fifty newest jobs are enough:
/// a publish job is created when its changeset is sealed.
#[must_use]
pub fn publish_job_of(settings: &Settings, csid: &str) -> Option<Value> {
    let path = newest_jobs(settings).into_iter().find(|path| {
        read_json(path).is_ok_and(|record| {
            record.get("kind").and_then(Value::as_str) == Some("publish")
                && record.get("options").and_then(|o| o.get("csid")).and_then(Value::as_str) == Some(csid)
        })
    })?;
    status(&path).ok().map(Value::Object)
}

/// What a job's worker is started with.
#[derive(Debug, Clone)]
pub struct WorkerLaunch {
    /// The `hydralysis-mcp` executable. The caller may be another program (the Python extension), so it says.
    pub program: PathBuf,
    /// Set on the worker on top of what this process has.
    pub env: Map<String, Value>,
    pub who: Identity,
}

impl WorkerLaunch {
    /// A worker of this very binary, with this process's identity.
    pub fn this_binary() -> Result<WorkerLaunch> {
        let (client, harness) = crate::link::identity();
        let mut env = Map::new();
        env.insert("HYDRALYSIS_HARNESS".into(), json!(harness));
        Ok(WorkerLaunch { program: std::env::current_exe()?, env, who: Identity { client, harness } })
    }
}

/// The settings an overlay job's worker reads (`overlayjobs.start`'s keys and `WORKER_POLICY_KEYS`).
const OVERLAY_KEYS: [&str; 22] = [
    "root",
    "hydra_dir",
    "hydra_client",
    "java_home",
    "hydra_idle_s",
    "hydra_keep_warm_s",
    "hydra_max_heap",
    "hydra_allow_unpinned",
    "hydra",
    "fork_mode",
    "fork_max_copy_mb",
    "forbidden_drives",
    "targets",
    "expected_agents",
    "generations_root",
    "tmp_dir",
    "backup_roots",
    "backup_min_verified",
    "backup_min_independent",
    "backup_confirm_gb",
    "backup_root_warn_gb",
    "tampered_cache_s",
];
/// The settings a publish job's worker reads (`views.start_job`'s keys).
const PUBLISH_KEYS: [&str; 18] = [
    "root",
    "hydra_dir",
    "hydra_client",
    "java_home",
    "hydra_idle_s",
    "hydra_keep_warm_s",
    "hydra_max_heap",
    "hydra_allow_unpinned",
    "hydra",
    "fork_mode",
    "fork_max_copy_mb",
    "forbidden_drives",
    "targets",
    "expected_agents",
    "publish_wait_s",
    "publish_batch_max",
    "tmp_dir",
    "backup_roots",
];

/// `active(settings, target, view)`: the newest job of the target's view that has not ended.
fn active(settings: &Settings, name: &str, view: &str) -> Option<Map<String, Value>> {
    newest_jobs(settings).into_iter().find_map(|path| {
        let record = status(&path).ok()?;
        let same = record.get("target").and_then(Value::as_str) == Some(name)
            && record.get("view").and_then(Value::as_str).unwrap_or_default() == view
            && record.get("state").and_then(Value::as_str).is_some_and(|s| ACTIVE.contains(&s));
        same.then_some(record)
    })
}

/// Starts WORKER's `COMMAND PATH`, its output in OUTPUT (`None`: nowhere), and returns the process id.
fn spawn_worker(worker: &WorkerLaunch, command: &'static str, path: &Path, output: Option<&Path>) -> Result<u32> {
    let mut child = std::process::Command::new(&worker.program);
    child.arg(command).arg(path).stdin(Stdio::null());
    match output {
        Some(file) => {
            let log = std::fs::OpenOptions::new().create(true).append(true).open(file)?;
            child.stdout(log.try_clone()?).stderr(log);
        }
        None => {
            child.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    for (key, value) in &worker.env {
        if let Some(text) = value.as_str() {
            child.env(key, text);
        }
    }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut child, 0x0800_0000); // CREATE_NO_WINDOW
    let started = hy_core::iotrace::timed("spawn", command, || child.spawn())?;
    Ok(started.id())
}

/// The worker records its own identity too; this covers one that dies before it can. Whatever state the worker has already reached,
/// the starter still owns filling an absent identity: a worker that fails before `mark_running` must not leave an anonymous job.
fn record_worker(path: &Path, pid: u32) -> Result<()> {
    let mut result = Ok(());
    for attempt in 0..40 {
        // A torn or transiently locked read (the worker rewrites the record as it starts) is retried, not propagated: one
        // unlucky read must not throw away every later attempt under a process storm.
        if let Ok(current) = read_json(path)
            && current.get("worker_pid").is_some()
        {
            return Ok(());
        }
        result = update(path, &[("worker_pid", json!(pid)), ("worker_started_ms", json!(process_start_ms(pid)))]).map(|_| ());
        if result.is_ok() {
            return Ok(());
        }
        if attempt + 1 != 40 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    result.map(|_| ())
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", crate::copies::random_hex(6))
}

/// The settings of a job's worker. Unforced: only this job's worker reads them, and a power cut ends that worker.
fn write_worker_settings(folder: &Path, settings: &Settings, keys: &[&str]) -> Result<()> {
    let kept: Map<String, Value> =
        keys.iter().filter_map(|key| settings.get(*key).map(|value| ((*key).to_string(), value.clone()))).collect();
    write_sealed_as(&folder.join("settings.json"), &Value::Object(kept), Some(2), None, None, Durability::Cached).map_err(Error::Core)?;
    Ok(())
}

/// `views.start_job`: start the worker of a publish job for the sealed changeset in OPTIONS (`{csid, lineage}`). Returns the job as
/// [`status`] shows it, plus `owner_token`.
///
/// No lock: the job's folder is this call's own, and nothing here depends on another job. `.start.lock` serialises the check of
/// [`start_overlay`] (a running sync is reused), which a publish job does not make, and holding it across these durable writes made
/// publishers time out on a slow disk with their changesets already sealed. The settings go first, so a job that can be found can
/// be run.
pub fn start_publish(
    settings: &Settings,
    name: &str,
    options: &Map<String, Value>,
    view: &str,
    worker: &WorkerLaunch,
) -> Result<Map<String, Value>> {
    let view = if view == "shared" { "" } else { view };
    let id = new_id("overlay");
    let folder = root_path(settings).join("overlay-jobs").join(&id);
    std::fs::create_dir_all(&folder)?;
    write_worker_settings(&folder, settings, &PUBLISH_KEYS)?;
    let mut record = json!({"id": id, "kind": "publish", "target": name, "view": view, "address": "", "options": options, "state": "queued",
                            "created_at": now_f64(), "by": {"client": worker.who.client, "harness": worker.who.harness}});
    let fields = record.as_object_mut().ok_or_else(|| Error::value("a job record is an object"))?;
    let token = hy_views::jobowner::issue(fields, &worker.who);
    let path = folder.join("job.json");
    write_job(&path, &record)?;
    let pid = spawn_worker(worker, "publish-job", &path, None)?;
    // A lock the worker still holds is no failure: the changeset is sealed and the worker is running, and an error here would tell the
    // caller otherwise.
    let _ = record_worker(&path, pid);
    let mut shown = status(&path)?;
    shown.insert("owner_token".into(), json!(token));
    Ok(shown)
}

/// `overlayjobs.start`: kind `edit` (apply and record one bulk overlay), `commit` or `sync` (rebuild the working copy), in this
/// binary. A sync that is already running is reused. The answer is the job as [`status`] shows it, plus `owner_token`.
pub fn start_overlay(
    settings: &Settings,
    name: &str,
    kind: &str,
    address: &str,
    options: &Value,
    view: &str,
) -> Result<Map<String, Value>> {
    let root = root_path(settings);
    let view = if view == "shared" { "" } else { view };
    let lock = root.join("overlay-jobs").join(".start.lock");
    let id = new_id("overlay");
    let folder = root.join("overlay-jobs").join(&id);
    let path = folder.join("job.json");
    let log_path = folder.join("worker.log");
    let worker = WorkerLaunch::this_binary()?;
    let options = if hy_views::records::truthy(options) { options.clone() } else { json!({}) };
    let mut record = json!({"id": id, "kind": kind, "target": name, "view": view, "address": address, "options": options, "state": "queued",
                            "created_at": now_f64(), "by": {"client": worker.who.client, "harness": worker.who.harness},
                            "log_path": log_path.to_string_lossy()});
    let fields = record.as_object_mut().ok_or_else(|| Error::value("a job record is an object"))?;
    let token = hy_views::jobowner::issue(fields, &worker.who);
    {
        // Held for the check and the record the next caller's check must see, and for nothing else: a slow disk's flushes or a process
        // start here would be a wait for every other start of the machine's clients.
        let _guard = locked(&lock, 30.0, "overlay jobs")
            .map_err(|busy| Error::Core(hy_core::Error::lock_busy("overlay jobs", &lock, busy.waited_s)))?;
        if kind == "sync"
            && let Some(mut running) =
                active(settings, name, view).filter(|running| running.get("kind").and_then(Value::as_str) == Some("sync"))
        {
            running.insert("reused".into(), json!(true));
            return Ok(running);
        }
        std::fs::create_dir_all(&folder)?;
        write_job(&path, &record)?;
    }
    write_worker_settings(&folder, settings, &OVERLAY_KEYS)?;
    let pid = spawn_worker(&worker, "overlay-job", &path, Some(&log_path))?;
    record_worker(&path, pid)?;
    let mut shown = status(&path)?;
    shown.insert("owner_token".into(), json!(token));
    Ok(shown)
}

/// `overlayjobs.start(settings, name, "sync", view)`.
pub fn start_sync(settings: &Settings, target: &hy_views::store::Target) -> Result<Map<String, Value>> {
    let name = target.get("name").and_then(Value::as_str).unwrap_or_default();
    let view = target.get("view").and_then(Value::as_str).unwrap_or_default();
    start_overlay(settings, name, "sync", "", &json!({}), view)
}

// ---- decompile jobs: `decompile_job.py` --------------------------------------------------------------------------------------

struct Records;

impl hy_query::decompile_job::Store for Records {
    fn read(&self, path: &Path) -> std::result::Result<Map<String, Value>, JobError> {
        read_json(path).map_err(|error| JobError::Store(error.to_string()))
    }

    fn write(&self, path: &Path, value: &Map<String, Value>) -> std::result::Result<(), JobError> {
        write_json(path, &Value::Object(value.clone())).map_err(|error| JobError::Store(error.to_string()))
    }
}

struct Starts;

impl hy_query::decompile_job::Processes for Starts {
    fn start_ms(&self, pid: i64) -> i64 {
        u32::try_from(pid).map_or(0, process_start_ms)
    }
}

fn job_failure(error: JobError) -> Error {
    match error {
        JobError::Value(message) => Error::value(message),
        JobError::Io(error) => error.into(),
        other => Error::Runtime(other.to_string()),
    }
}

/// `exporting.worker_settings`.
#[must_use]
pub fn worker_settings(settings: &Settings, target: &str, project: Value) -> Value {
    const FIELDS: [&str; 12] = [
        "root",
        "hydra_dir",
        "hydra_client",
        "java_home",
        "hydra_idle_s",
        "hydra_keep_warm_s",
        "hydra_max_heap",
        "hydra_allow_unpinned",
        "hydra",
        "fork_mode",
        "fork_max_copy_mb",
        "forbidden_drives",
    ];
    let mut result: Map<String, Value> =
        FIELDS.iter().filter_map(|key| settings.get(*key).map(|value| ((*key).to_string(), value.clone()))).collect();
    result.insert("root".into(), json!(root_path(settings).to_string_lossy()));
    let mut targets = Map::new();
    targets.insert(target.to_string(), project);
    result.insert("targets".into(), Value::Object(targets));
    Value::Object(result)
}

/// `decompile_job.start`: start (or find the running job of) the decompile CALL.
pub fn start_decompile(settings: &Settings, call: &Value, reason: &str) -> Result<Map<String, Value>> {
    use hy_query::decompile_job::{call_key, find_running, job_path, new_record, status as job_status, update as job_update};
    let root = root_path(settings);
    let directory = root.join("decompile-jobs");
    std::fs::create_dir_all(&directory)?;
    let mut existing: Vec<(u128, PathBuf)> = std::fs::read_dir(&directory)?
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("decompile-"))
        .filter_map(|entry| {
            let path = entry.path().join("job.json");
            let stamp = std::fs::metadata(&path).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_nanos();
            Some((stamp, path))
        })
        .collect();
    existing.sort_by_key(|item| std::cmp::Reverse(item.0));
    let paths: Vec<PathBuf> = existing.into_iter().map(|(_, path)| path).collect();
    let as_map = |value: Value| value.as_object().cloned().unwrap_or_default();
    if let Some(found) = find_running(&Records, &Starts, &root, &paths, &call_key(call), now_f64()).map_err(job_failure)? {
        return Ok(as_map(found));
    }
    let target = call.get("target").and_then(Value::as_str).unwrap_or_default();
    let project =
        crate::targets::configured(settings)?.get(target).cloned().ok_or_else(|| Error::value(format!("unknown target {target}")))?;
    let id = new_id("decompile");
    let path = job_path(&root, &id).map_err(job_failure)?;
    let folder = path.parent().unwrap_or(Path::new("")).to_path_buf();
    std::fs::create_dir_all(&folder)?;
    let record = new_record(&id, target, call, reason, now_f64(), worker_settings(settings, target, project), &folder);
    write_json(&path, &Value::Object(record)).map_err(Error::Core)?;
    if let Err(error) = spawn_decompile(&path, &folder.join("worker.log")) {
        let shown = error.to_string();
        let _ = job_update(&Records, &path, now_f64(), &[("state", json!("failed")), ("stage", json!("launch")), ("error", json!(shown))]);
        return Err(error.into());
    }
    job_status(&Records, &Starts, &root, &id, now_f64()).map(as_map).map_err(job_failure)
}

fn spawn_decompile(path: &Path, log_path: &Path) -> std::io::Result<()> {
    let (_, harness) = crate::link::identity();
    let log = std::fs::OpenOptions::new().create(true).append(true).open(log_path)?;
    let mut child = std::process::Command::new(std::env::current_exe()?);
    child
        .arg("decompile-job")
        .arg(path)
        .env("HYDRALYSIS_HARNESS", &harness)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        child.creation_flags(0x0800_0000);
    }
    let pid = child.spawn()?.id();
    let changes = [("worker_pid", json!(pid)), ("worker_started_ms", json!(process_start_ms(pid)))];
    hy_query::decompile_job::update(&Records, path, now_f64(), &changes).map_err(|error| std::io::Error::other(error.to_string()))?;
    Ok(())
}

/// The decompile job worker's entry point (`decompile_job.run`).
pub fn decompile_main(path: &Path) -> i32 {
    hy_engine::stops::mark_background();
    let tick = Duration::from_secs_f64(hy_query::decompile_job::TICK_S);
    let settings = read_json(path).ok().and_then(|record| record.get("settings").and_then(Value::as_object).cloned()).unwrap_or_default();
    let query = |call: &Value| -> std::result::Result<String, String> {
        let call = crate::query::Call::from_arguments(call).map_err(|error| error.to_string())?;
        crate::query::Runner::new(&settings).inline().query(&call).map_err(|stop| match stop {
            crate::query::Stop::Error(error) => error.to_string(),
            crate::query::Stop::Defer(reason) => reason,
            crate::query::Stop::Capacity(error) => error.to_string(),
            crate::query::Stop::NotNative(why) => format!("no native body: {why}"),
            crate::query::Stop::Refused(detail) => detail,
        })
    };
    match hy_query::decompile_job::run(&Records, &Starts, path, i64::from(std::process::id()), &now_f64, tick, &query) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

/// What the watcher thread does when `cancel.request` appears.
fn watch_cancel(path: PathBuf, cancelled: &'static str, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let request = path.parent().unwrap_or(Path::new("")).join("cancel.request");
        while !stop.load(Ordering::SeqCst) {
            if request.exists() {
                let _ = update(&path, &[("state", json!("cancelled")), ("finished_at", json!(now_f64())), ("error", json!(cancelled))]);
                std::process::exit(3);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    });
}

fn mark_running(path: &Path) -> Result<()> {
    let pid = std::process::id();
    update(
        path,
        &[
            ("state", json!("running")),
            ("worker_pid", json!(pid)),
            ("worker_started_ms", json!(process_start_ms(pid))),
            ("started_at", json!(now_f64())),
        ],
    )?;
    Ok(())
}

/// The class name an error is reported under (`ValueError: ...`): the words of the wire format, which clients read.
#[must_use]
pub fn error_class(error: &Error) -> &'static str {
    match error {
        Error::Runtime(_) => "RuntimeError",
        Error::Engine(_) => "EngineError",
        Error::Core(hy_core::Error::Value(_)) => "ValueError",
        Error::Core(hy_core::Error::Io(_)) => "OSError",
        Error::Core(hy_core::Error::LockBusy { .. }) => "LockBusy",
        Error::Core(hy_core::Error::StoreCorrupt { .. }) => "StoreCorrupt",
        Error::View(_) => "ViewError",
        Error::Core(_) => "Error",
    }
}

/// The record of a job that failed, as `views.run_job` and `overlayjobs.run` write it.
pub fn record_failure(path: &Path, error: &Error) -> Result<()> {
    let changes: Vec<(&str, Value)> = match error {
        Error::View(view) => vec![
            ("state", json!("failed")),
            ("error", json!(format!("{}: {}", view.code, view.message))),
            ("error_payload", view.payload()),
            ("finished_at", json!(now_f64())),
        ],
        other => vec![
            ("state", json!("failed")),
            ("error", json!(format!("{}: {other}", error_class(other)))),
            ("finished_at", json!(now_f64())),
        ],
    };
    update(path, &changes)?;
    Ok(())
}

/// `views.run_job`: lead or follow until the changeset is decided, and record the result in the job. A simulated kill leaves
/// the record as it is, as the process exit it stands for does.
pub fn run_publish(path: &Path) -> Result<()> {
    let record = read_json(path).map_err(Error::Core)?;
    let settings = read_json(&path.parent().unwrap_or(Path::new("")).join("settings.json")).map_err(Error::Core)?;
    let stop = Arc::new(AtomicBool::new(false));
    watch_cancel(path.to_path_buf(), "cancelled; the changeset stays queued and is published when a leader reaches it", Arc::clone(&stop));
    mark_running(path)?;
    let outcome = (|| -> Result<Value> {
        let host = NativeHost::new(&settings);
        let name = record.get("target").and_then(Value::as_str).unwrap_or_default();
        let view = record.get("view").and_then(Value::as_str).unwrap_or_default();
        let selected = with_view(&host.resolve_target(&settings, name)?, view)?;
        let options = record.get("options").and_then(Value::as_object).cloned().unwrap_or_default();
        let mut report = |info: &Value| {
            let _ = update(path, &[("publish_pending", info.clone())]);
        };
        let result = run_publish_job(&host, &settings, &selected, &options, TIMEOUT_S, Some(&mut report));
        host.link().reset();
        result
    })();
    stop.store(true, Ordering::SeqCst);
    match outcome {
        Ok(result) => {
            update(path, &[("state", json!("done")), ("result", result), ("finished_at", json!(now_f64()))])?;
            Ok(())
        }
        Err(Error::Core(hy_core::Error::FaultInjected(message))) => Err(Error::Core(hy_core::Error::FaultInjected(message))),
        Err(error) => record_failure(path, &error),
    }
}

/// `overlayjobs.run`: kinds `edit`, `commit`, `sync` and `diff` (`crate::crossbuild`).
pub fn run_overlay(path: &Path) -> Result<()> {
    let record = read_json(path).map_err(Error::Core)?;
    let settings = read_json(&path.parent().unwrap_or(Path::new("")).join("settings.json")).map_err(Error::Core)?;
    let stop = Arc::new(AtomicBool::new(false));
    watch_cancel(path.to_path_buf(), "cancelled; the engine discards the uncommitted change when this worker exits", Arc::clone(&stop));
    mark_running(path)?;
    let outcome = (|| -> Result<Value> {
        let host = NativeHost::new(&settings);
        let name = record.get("target").and_then(Value::as_str).unwrap_or_default();
        let view = record.get("view").and_then(Value::as_str).unwrap_or_default();
        let selected = with_view(&host.resolve_target(&settings, name)?, view)?;
        let options = record.get("options").cloned().unwrap_or_else(|| json!({}));
        match record.get("kind").and_then(Value::as_str).unwrap_or_default() {
            "edit" => {
                let address = record.get("address").and_then(Value::as_str).unwrap_or_default();
                hy_views::workcopy::edit(&host, &settings, &selected, address, options, TIMEOUT_S)
            }
            "commit" => crate::commit::run_commit(&host, &settings, &selected, &options, TIMEOUT_S, None),
            "sync" => host.copies().repair(&settings, &selected, TIMEOUT_S),
            "diff" => crate::crossbuild::run(&settings, &record, path.parent().unwrap_or(Path::new(""))),
            other => Err(Error::value(format!("the native worker has no body for a {other} job"))),
        }
    })();
    stop.store(true, Ordering::SeqCst);
    match outcome {
        Ok(result) => {
            update(path, &[("state", json!("done")), ("result", result), ("finished_at", json!(now_f64()))])?;
            Ok(())
        }
        Err(Error::Core(hy_core::Error::FaultInjected(message))) => Err(Error::Core(hy_core::Error::FaultInjected(message))),
        // `overlayjobs.run` gives only a commit's refusal its payload; the others are `type: text`.
        Err(Error::View(view)) if record.get("kind").and_then(Value::as_str) != Some("commit") => {
            update(
                path,
                &[("state", json!("failed")), ("error", json!(format!("ViewError: {}", view.message))), ("finished_at", json!(now_f64()))],
            )?;
            Ok(())
        }
        Err(error) => record_failure(path, &error),
    }
}

/// The overlay job worker's entry point.
pub fn overlay_main(path: &Path) -> i32 {
    hy_engine::stops::mark_background();
    match run_overlay(path) {
        Ok(()) => 0,
        Err(error) => {
            let _ = update(
                path,
                &[
                    ("state", json!("failed")),
                    ("error", json!(format!("{}: {error}", error_class(&error)))),
                    ("finished_at", json!(now_f64())),
                ],
            );
            1
        }
    }
}

/// `views.main`: whatever happens before or around the worker's own handling goes into the record too.
pub fn publish_main(path: &Path) -> i32 {
    hy_engine::stops::mark_background();
    if hy_core::iotrace::active() {
        let started = process_start_ms(std::process::id());
        let now = std::time::SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
        hy_core::iotrace::mark("process", &format!("publish-job main {} ms after the process was created", now - started));
    }
    match run_publish(path) {
        Ok(()) => 0,
        Err(error) => {
            let _ = update(
                path,
                &[
                    ("state", json!("failed")),
                    ("error", json!(format!("{}: {error}", error_class(&error)))),
                    ("finished_at", json!(now_f64())),
                ],
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINEAGE: &str = "L-0123abcd";
    const CSID: &str = "c-00ff";

    /// A publish job whose worker is gone (pid 0) and whose record is older than the reconcile grace.
    fn dead_publish_job(root: &Path) -> PathBuf {
        let folder = root.join("jobs").join("job-1");
        std::fs::create_dir_all(&folder).unwrap();
        write_json(&folder.join("settings.json"), &json!({"root": root.to_string_lossy()})).unwrap();
        let path = folder.join("job.json");
        let record = json!({"id": "job-1", "kind": "publish", "state": "running", "target": "t", "view": "one",
                            "options": {"csid": CSID, "lineage": LINEAGE}, "created_at": now_f64() - 60.0, "worker_pid": 0});
        write_json(&path, &record).unwrap();
        path
    }

    fn settings_of(root: &Path) -> Settings {
        json!({"root": root.to_string_lossy()}).as_object().unwrap().clone()
    }

    #[test]
    fn the_starter_fills_an_absent_worker_identity_even_after_the_job_moves_on() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("job.json");
        write_json(&path, &json!({"id": "job", "state": "failed", "worker_started_ms": 1})).unwrap();
        record_worker(&path, 4242).unwrap();
        let record = read_json(&path).unwrap();
        assert_eq!(record["worker_pid"], json!(4242));
        assert_eq!(record["state"], json!("failed"));
    }

    #[test]
    fn the_starter_does_not_overwrite_the_workers_own_identity() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("job.json");
        write_json(&path, &json!({"id": "job", "state": "running", "worker_pid": 777, "worker_started_ms": 1})).unwrap();
        record_worker(&path, 4242).unwrap();
        assert_eq!(read_json(&path).unwrap()["worker_pid"], json!(777));
    }

    #[test]
    fn a_worker_that_exited_after_its_generation_was_committed_leaves_the_job_done() {
        let root = tempfile::tempdir().unwrap();
        let path = dead_publish_job(root.path());
        let done = json!({"outcome": "applied", "generation": 4, "record_outcomes": {"r-a": "applied"}});
        hy_views::queue::write_done(&settings_of(root.path()), LINEAGE, CSID, done.as_object().unwrap()).unwrap();
        let record = status(&path).unwrap();
        assert_eq!(record["state"], json!("done"), "{record:?}");
        assert_eq!(record["result"]["generation"], json!(4), "{record:?}");
        assert!(record.get("error").is_none(), "{record:?}");
    }

    #[test]
    fn a_worker_that_exited_after_its_changeset_conflicted_leaves_the_conflict() {
        let root = tempfile::tempdir().unwrap();
        let path = dead_publish_job(root.path());
        let declined = json!({"outcome": "conflict", "generation": null, "record_outcomes": {"r-a": "conflict"},
                              "conflicts": [{"id": "r-a", "subject": "address:0x1000"}]});
        hy_views::queue::write_done(&settings_of(root.path()), LINEAGE, CSID, declined.as_object().unwrap()).unwrap();
        let record = status(&path).unwrap();
        assert_eq!(record["state"], json!("failed"), "{record:?}");
        assert!(record["error"].as_str().is_some_and(|e| e.starts_with("publish_conflict: ")), "{record:?}");
    }

    #[test]
    fn a_worker_that_exited_before_its_changeset_was_decided_leaves_the_job_interrupted() {
        let root = tempfile::tempdir().unwrap();
        let path = dead_publish_job(root.path());
        let record = status(&path).unwrap();
        assert_eq!(record["state"], json!("interrupted"), "{record:?}");
        assert_eq!(record["error"], json!("worker exited; the engine rolled back its uncommitted work"));
    }
}
