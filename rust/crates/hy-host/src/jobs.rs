//! Durable jobs without a Python worker (`overlayjobs.py`, `views.run_job`): the record, its updates under `job.lock`, the
//! publish worker's loop, and the lookup of a publish's job.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use hy_core::fsio::Durability;
use hy_core::sealed::write_sealed_as;
use hy_store::config::read_json;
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
        record = update(
            path,
            &[
                ("state", json!("interrupted")),
                ("error", json!("worker exited; the engine rolled back its uncommitted work")),
                ("finished_at", json!(now_f64())),
            ],
        )?;
    }
    let finished = record.get("finished_at").and_then(Value::as_f64).unwrap_or_else(now_f64);
    record.insert("elapsed_s".into(), json!(((finished - created) * 100.0).round() / 100.0));
    Ok(public(record))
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

/// What a publish job's worker is started with.
#[derive(Debug, Clone)]
pub struct WorkerLaunch {
    /// The `hydralysis-mcp` executable. The caller may be another program (the Python extension), so it says.
    pub program: PathBuf,
    /// Set on the worker on top of what this process has.
    pub env: Map<String, Value>,
    pub who: Identity,
}

/// What the worker of a publish job reads from the caller's settings (`views.start_job`).
const PUBLISH_WORKER_KEYS: [&str; 18] = [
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

/// `views.start_job`: start the worker of a publish job for the sealed changeset in OPTIONS (`{csid, lineage}`). Returns the job as
/// [`status`] shows it, plus `owner_token`.
///
/// No lock: the job's folder is this call's own, and nothing here depends on another job. `.start.lock` serialises the check of
/// `overlayjobs.start` and `start_sync` (a running sync is reused), which a publish job does not make, and holding it across these
/// durable writes made publishers time out on a slow disk with their changesets already sealed. The settings go first, so a job that
/// can be found can be run.
pub fn start_publish(
    settings: &Settings,
    name: &str,
    options: &Map<String, Value>,
    view: &str,
    worker: &WorkerLaunch,
) -> Result<Map<String, Value>> {
    let view = if view == "shared" { "" } else { view };
    let id = format!("overlay-{}", crate::copies::random_hex(6));
    let folder = root_path(settings).join("overlay-jobs").join(&id);
    std::fs::create_dir_all(&folder)?;
    let kept: Map<String, Value> =
        PUBLISH_WORKER_KEYS.iter().filter_map(|key| settings.get(*key).map(|value| ((*key).to_string(), value.clone()))).collect();
    // Unforced: only this job's worker reads it, and a power cut ends that worker.
    write_sealed_as(&folder.join("settings.json"), &Value::Object(kept), Some(2), None, None, Durability::Cached).map_err(Error::Core)?;
    let mut record = json!({"id": id, "kind": "publish", "target": name, "view": view, "address": "", "options": options, "state": "queued",
                            "created_at": now_f64(), "by": {"client": worker.who.client, "harness": worker.who.harness}});
    let fields = record.as_object_mut().ok_or_else(|| Error::value("a job record is an object"))?;
    let token = hy_views::jobowner::issue(fields, &worker.who);
    let path = folder.join("job.json");
    write_job(&path, &record)?;
    let mut command = std::process::Command::new(&worker.program);
    command.arg("publish-job").arg(&path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    for (key, value) in &worker.env {
        if let Some(text) = value.as_str() {
            command.env(key, text);
        }
    }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000); // CREATE_NO_WINDOW
    let child = hy_core::iotrace::timed("spawn", "publish-job", || command.spawn())?;
    let pid = child.id();
    // The worker records its own identity too. This covers one that dies before it can, so a lock it still holds is no failure: the
    // changeset is sealed and the worker is running, and an error here would tell the caller otherwise.
    if let Ok(current) = read_json(&path)
        && current.get("state").and_then(Value::as_str) == Some("queued")
        && current.get("worker_pid").is_none()
    {
        let _ = update(&path, &[("worker_pid", json!(pid)), ("worker_started_ms", json!(process_start_ms(pid)))]);
    }
    let mut shown = status(&path)?;
    shown.insert("owner_token".into(), json!(token));
    Ok(shown)
}

/// `overlayjobs.start(settings, name, "sync", view)`: rebuild the view's working copy as a job, in this binary. A sync that is
/// already running is reused.
pub fn start_sync(settings: &Settings, target: &hy_views::store::Target) -> Result<Map<String, Value>> {
    let root = root_path(settings);
    let name = target.get("name").and_then(Value::as_str).unwrap_or_default();
    let view = target.get("view").and_then(Value::as_str).filter(|v| *v != "shared").unwrap_or_default();
    let lock = root.join("overlay-jobs").join(".start.lock");
    let id = format!("overlay-{}", crate::copies::random_hex(6));
    let folder = root.join("overlay-jobs").join(&id);
    let path = folder.join("job.json");
    let log_path = folder.join("worker.log");
    let (client, harness) = crate::link::identity();
    let mut token = [0u8; 16];
    getrandom::fill(&mut token).map_err(|e| Error::Runtime(e.to_string()))?;
    let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(hex::encode(token).as_bytes()));
    let record = json!({"id": id, "kind": "sync", "target": name, "view": view, "address": "", "options": {}, "state": "queued", "created_at": now_f64(),
                        "by": {"client": client, "harness": harness}, "log_path": log_path.to_string_lossy(),
                        "owner": {"client": client, "harness": harness, "token_sha256": hash}});
    {
        // Held for the check and the record the next caller's check must see, and for nothing else: a slow disk's flushes or a process
        // start here would be a wait for every other start of the machine's clients.
        let _guard = locked(&lock, 30.0, "overlay jobs")
            .map_err(|busy| Error::Core(hy_core::Error::lock_busy("overlay jobs", &lock, busy.waited_s)))?;
        for found in newest_jobs(settings) {
            let Ok(mut shown) = status(&found) else {
                continue;
            };
            let same = shown.get("target").and_then(Value::as_str) == Some(name)
                && shown.get("view").and_then(Value::as_str).unwrap_or_default() == view
                && shown.get("state").and_then(Value::as_str).is_some_and(|s| ACTIVE.contains(&s));
            if same {
                if shown.get("kind").and_then(Value::as_str) == Some("sync") {
                    shown.insert("reused".into(), json!(true));
                    return Ok(shown);
                }
                break;
            }
        }
        std::fs::create_dir_all(&folder)?;
        write_job(&path, &record)?;
    }
    const KEYS: [&str; 22] = [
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
    let kept: Map<String, Value> =
        KEYS.iter().filter_map(|key| settings.get(*key).map(|value| ((*key).to_string(), value.clone()))).collect();
    write_sealed_as(&folder.join("settings.json"), &Value::Object(kept), Some(2), None, None, Durability::Cached).map_err(Error::Core)?;
    let log = std::fs::OpenOptions::new().create(true).append(true).open(&log_path)?;
    let child = std::process::Command::new(std::env::current_exe()?)
        .arg("overlay-job")
        .arg(&path)
        .env("HYDRALYSIS_HARNESS", &harness)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    let pid = child.id();
    let current = read_json(&path).map_err(Error::Core)?;
    if current.get("state").and_then(Value::as_str) == Some("queued") && current.get("worker_pid").is_none() {
        update(&path, &[("worker_pid", json!(pid)), ("worker_started_ms", json!(process_start_ms(pid)))])?;
    }
    status(&path)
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

#[must_use]
pub fn python_type(error: &Error) -> &'static str {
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
            ("error", json!(format!("{}: {other}", python_type(other)))),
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

/// `overlayjobs.run` for the kinds with a native body (`edit`, `commit`, `sync`; a `diff` stays in its Python worker).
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
    match run_overlay(path) {
        Ok(()) => 0,
        Err(error) => {
            let _ = update(
                path,
                &[
                    ("state", json!("failed")),
                    ("error", json!(format!("{}: {error}", python_type(&error)))),
                    ("finished_at", json!(now_f64())),
                ],
            );
            1
        }
    }
}

/// `views.main`: whatever happens before or around the worker's own handling goes into the record too.
pub fn publish_main(path: &Path) -> i32 {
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
                    ("error", json!(format!("{}: {error}", python_type(&error)))),
                    ("finished_at", json!(now_f64())),
                ],
            );
            1
        }
    }
}
