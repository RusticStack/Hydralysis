//! Durable jobs without a Python worker (`overlayjobs.py`, `views.run_job`): the record, its updates under `job.lock`, the
//! publish worker's loop, and the lookup of a publish's job.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use hy_store::config::{read_json, write_json};
use hy_views::error::{Error, Result};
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
    write_json(path, &Value::Object(record.clone())).map_err(Error::Core)?;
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

fn python_type(error: &Error) -> &'static str {
    match error {
        Error::Runtime(_) => "RuntimeError",
        Error::Engine(_) => "EngineError",
        Error::Core(hy_core::Error::Value(_)) => "ValueError",
        Error::Core(hy_core::Error::Io(_)) => "OSError",
        Error::Core(hy_core::Error::LockBusy { .. }) => "LockBusy",
        Error::Core(hy_core::Error::StoreCorrupt { .. }) => "StoreCorrupt",
        Error::Core(_) | Error::View(_) => "Error",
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

/// `views.main`: whatever happens before or around the worker's own handling goes into the record too.
pub fn publish_main(path: &Path) -> i32 {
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
