//! The status and cancel side of the other job kinds (`exporting`, `decompile_job`, `overlayjobs`) and the job listing of `api._workflow`.
//! Starting those jobs is not here: a record any worker wrote is read natively.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use hy_query::decompile_job::{self, JobError, Processes, Store};
use hy_store::config::{py_str, read_json, root_path, unix_now, write_json};
use hy_views::jobowner;
use hy_views::locks::{held, locked};
use serde_json::{Map, Value, json};

use crate::fail::{Fail, round2};
use crate::preparation::{self, ACTIVE, merge, merge_if, newest_jobs, same_active_worker, tail_of};

type Res<T> = Result<T, Fail>;

fn hex12(text: &str) -> bool {
    text.len() == 12 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn job_file(settings: &Value, job_id: &str, prefix: &str, folder: &str, kind: &str) -> Res<PathBuf> {
    if !job_id.strip_prefix(prefix).is_some_and(hex12) {
        return Err(Fail::value(format!("invalid {kind} job id")));
    }
    Ok(root_path(settings)?.join(folder).join(job_id).join("job.json"))
}

fn is_active(record: &Map<String, Value>) -> bool {
    record.get("state").and_then(Value::as_str).is_some_and(|state| ACTIVE.contains(&state))
}

/// `int(record.get(key, 0))`.
fn int_field(record: &Map<String, Value>, key: &str) -> Res<i64> {
    match record.get(key) {
        None => Ok(0),
        Some(value) => Ok(hy_engine::pytext::py_int_value(value)?),
    }
}

fn without(record: &Map<String, Value>, keys: &[&str]) -> Map<String, Value> {
    record.iter().filter(|(key, _)| !keys.contains(&key.as_str())).map(|(key, value)| (key.clone(), value.clone())).collect()
}

fn start_matches(pid: i64, started: i64) -> bool {
    pid > 0 && started > 0 && u32::try_from(pid).is_ok_and(|pid| preparation::process_start_ms(pid) == started)
}

// ---- export ------------------------------------------------------------------------------------------------------------

fn export_path(settings: &Value, job_id: &str) -> Res<PathBuf> {
    job_file(settings, job_id, "export-", "exports", "export")
}

/// `exporting.update`: change the record under its `.meta.lock`.
///
/// # Errors
/// `LockBusy`, a record that cannot be read or written.
pub fn export_update(path: &Path, changes: Vec<(&str, Value)>) -> Res<Map<String, Value>> {
    merge(path, &path.with_extension("meta.lock"), "job/target registry", changes)
}

/// `exporting.status`.
///
/// # Errors
/// `ValueError` for a bad or unknown id.
pub fn export_status(settings: &Value, job_id: &str) -> Res<Map<String, Value>> {
    let path = export_path(settings, job_id)?;
    let mut record = read_json(&path)?;
    if record.is_empty() {
        return Err(Fail::value(format!("no export job {job_id}")));
    }
    let queued = record.get("queued_at").or_else(|| record.get("created_at")).and_then(Value::as_f64);
    let queued = queued.ok_or_else(|| Fail::delegate("an export record without created_at"))?;
    if is_active(&record) && unix_now() - queued > 5.0 {
        let alive = start_matches(int_field(&record, "worker_pid")?, int_field(&record, "worker_started_ms")?);
        let folder = path.parent().ok_or_else(|| Fail::delegate("a job path without a folder"))?;
        if !alive && !held(&folder.join(".run.lock")) {
            let seen = record.clone();
            record = merge_if(
                &path,
                &path.with_extension("meta.lock"),
                "job/target registry",
                |current| same_active_worker(&seen, current),
                vec![
                    ("state", json!("interrupted")),
                    ("stage", json!("interrupted")),
                    ("error", json!("export worker exited; output preserved; resume this id to continue")),
                ],
            )?;
        }
    }
    // Worker settings are internal configuration, not part of every MCP reply.
    let mut result = jobowner::public(&without(&record, &["settings"]));
    let log = record.get("log_path").map(py_str).ok_or_else(|| Fail::delegate("an export record without log_path"))?;
    let log = PathBuf::from(log);
    if log.is_file() {
        result.insert("log_tail".to_owned(), json!(tail_of(&log, 2000)?));
    }
    Ok(result)
}

/// `exporting.cancel`.
///
/// # Errors
/// `PermissionError` when OWNER is not the job's; what [`export_status`] raises.
pub fn export_cancel(settings: &Value, job_id: &str, owner: &str) -> Res<Map<String, Value>> {
    let path = export_path(settings, job_id)?;
    jobowner::check(&read_json(&path)?, owner)?;
    let record = export_status(settings, job_id)?;
    let state = record.get("state").and_then(Value::as_str).unwrap_or_default().to_owned();
    if ACTIVE.contains(&state.as_str()) {
        // The worker may have finished since the status read: a finished job is not reopened as `cancelling`.
        merge_if(
            &path,
            &path.with_extension("meta.lock"),
            "job/target registry",
            is_active,
            vec![
                ("cancel_requested", json!(true)),
                ("state", json!("cancelling")),
                ("stage", json!("waiting for the current bounded query")),
            ],
        )?;
    } else if matches!(state.as_str(), "paused" | "interrupted") {
        // No worker is running: nothing will observe a flag, so the job is closed here, under the control lock that also
        // serialises a resume. The output stays for a later resume; the cancel is not lost.
        let folder = path.parent().ok_or_else(|| Fail::delegate("a job path without a folder"))?;
        let _guard = locked(&folder.join(".control.lock"), 5.0, "job/target registry")?;
        let current = read_json(&path)?;
        let still = current.get("state").and_then(Value::as_str).is_some_and(|now| matches!(now, "paused" | "interrupted"));
        if !held(&folder.join(".run.lock")) && still {
            export_update(
                &path,
                vec![
                    ("state", json!("cancelled")),
                    ("stage", json!(format!("cancelled while {state}"))),
                    ("cancel_requested", json!(false)),
                    ("complete", json!(false)),
                    ("all_succeeded", json!(false)),
                ],
            )?;
        }
    }
    export_status(settings, job_id)
}

// ---- overlay -----------------------------------------------------------------------------------------------------------

fn overlay_path(settings: &Value, job_id: &str) -> Res<PathBuf> {
    job_file(settings, job_id, "overlay-", "overlay-jobs", "overlay")
}

/// The record of a publish job whose worker exited after its changeset was decided, ended as the worker would have ended it
/// (`hy_host::jobs::decided_publish`; this crate cannot reach the host's view settling). Set once by the binary; `None` from it, or
/// no hook, leaves the job `interrupted`.
pub static DECIDED_PUBLISH: OnceLock<DecidedPublish> = OnceLock::new();

/// What [`DECIDED_PUBLISH`] holds: the job file in, the ended record out.
pub type DecidedPublish = fn(&Path) -> Option<Map<String, Value>>;

/// `overlayjobs.status`.
///
/// # Errors
/// `ValueError` for a bad or unknown id.
pub fn overlay_status(settings: &Value, job_id: &str) -> Res<Map<String, Value>> {
    let path = overlay_path(settings, job_id)?;
    let mut record = read_json(&path)?;
    if record.is_empty() {
        return Err(Fail::value(format!("no overlay job {job_id}")));
    }
    let created = record.get("created_at").and_then(Value::as_f64);
    if is_active(&record) && unix_now() - created.unwrap_or(0.0) > 10.0 {
        let pid = u32::try_from(int_field(&record, "worker_pid")?).unwrap_or(0);
        if !hy_query::proc::identity(pid, int_field(&record, "worker_started_ms")?) {
            let seen = record.clone();
            record = match DECIDED_PUBLISH.get().and_then(|reconcile| reconcile(&path)) {
                Some(ended) => ended,
                None => merge_if(
                    &path,
                    &path.with_extension("lock"),
                    "overlay job",
                    |current| same_active_worker(&seen, current),
                    vec![
                        ("state", json!("interrupted")),
                        ("error", json!("worker exited; the engine rolled back its uncommitted work")),
                        ("finished_at", json!(unix_now())),
                    ],
                )?,
            };
        }
    }
    let created = created.ok_or_else(|| Fail::delegate("an overlay record without created_at"))?;
    let until = record.get("finished_at").and_then(Value::as_f64).unwrap_or_else(unix_now);
    record.insert("elapsed_s".to_owned(), json!(round2(until - created)));
    Ok(jobowner::public(&record))
}

/// `overlayjobs.cancel`.
///
/// # Errors
/// `PermissionError` when OWNER is not the job's; what [`overlay_status`] raises.
pub fn overlay_cancel(settings: &Value, job_id: &str, owner: &str) -> Res<Map<String, Value>> {
    let path = overlay_path(settings, job_id)?;
    jobowner::check(&read_json(&path)?, owner)?;
    let record = overlay_status(settings, job_id)?;
    if !is_active(&record) {
        return Ok(record);
    }
    let folder = path.parent().ok_or_else(|| Fail::delegate("a job path without a folder"))?;
    // written in text mode by Python
    std::fs::write(folder.join("cancel.request"), "cancel\r\n")?;
    // The worker may have finished since the status read: a finished job is not reopened as `cancelling`.
    merge_if(&path, &path.with_extension("lock"), "overlay job", is_active, vec![("state", json!("cancelling"))])
}

// ---- decompile ---------------------------------------------------------------------------------------------------------

struct Records;

impl Store for Records {
    fn read(&self, path: &Path) -> Result<Map<String, Value>, JobError> {
        read_json(path).map_err(|error| JobError::Store(error.to_string()))
    }

    fn write(&self, path: &Path, value: &Map<String, Value>) -> Result<(), JobError> {
        write_json(path, &Value::Object(value.clone())).map_err(|error| JobError::Store(error.to_string()))
    }
}

struct Live;

impl Processes for Live {
    fn start_ms(&self, pid: i64) -> i64 {
        u32::try_from(pid).map_or(0, preparation::process_start_ms)
    }
}

/// `decompile_job.status`.
///
/// # Errors
/// `ValueError` for a bad or unknown id.
pub fn decompile_status(settings: &Value, job_id: &str) -> Res<Value> {
    decompile_job::status(&Records, &Live, &root_path(settings)?, job_id, unix_now()).map_err(|error| match error {
        JobError::Value(message) => Fail::value(message),
        JobError::Store(message) if message.starts_with("store_corrupt") => Fail::raise("StoreCorrupt", message),
        other => Fail::delegate(other.to_string()),
    })
}

// ---- the listing -------------------------------------------------------------------------------------------------------
/// `commits.handle`: `job options.{kind, cid}`, the overlay jobs (commits among them) filtered by kind and by commit id, newest first.
///
/// # Errors
/// `ValueError` for an option it does not know, what reading a record raises.
pub fn filtered(settings: &Value, options: &Map<String, Value>, args: &Map<String, Value>) -> Res<String> {
    let mut unknown: Vec<&str> = options.keys().map(String::as_str).filter(|key| !matches!(*key, "kind" | "cid")).collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(Fail::value(format!("job options are kind and cid, not {}", unknown.join(", "))));
    }
    for name in ["kind", "cid"] {
        if options.get(name).is_some_and(|given| !given.is_string()) {
            return Err(Fail::value(format!("job options.{name} must be text")));
        }
    }
    let wanted = |name: &str| options.get(name).and_then(Value::as_str).filter(|given| !given.is_empty());
    let limit = match args.get("limit") {
        None => 20,
        Some(value) => hy_engine::pytext::py_int_value(value)?,
    };
    let directory = root_path(settings)?.join("overlay-jobs");
    let mut found: Vec<(std::time::SystemTime, String)> = Vec::new();
    for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("overlay-") {
            continue;
        }
        if let Ok(modified) = std::fs::metadata(entry.path().join("job.json")).and_then(|found| found.modified()) {
            found.push((modified, name));
        }
    }
    found.sort_by_key(|row| std::cmp::Reverse(row.0));
    let mut rows = Vec::new();
    for (_, name) in found {
        let record = overlay_status(settings, &name)?;
        if wanted("kind").is_some_and(|kind| record.get("kind").and_then(Value::as_str) != Some(kind)) {
            continue;
        }
        let cid = record.get("options").filter(|bag| hy_store::config::py_truthy(bag)).and_then(|bag| bag.get("cid")).cloned();
        if wanted("cid").is_some_and(|given| cid.as_ref().and_then(Value::as_str) != Some(given)) {
            continue;
        }
        let mut row = Map::new();
        for key in ["id", "kind", "state", "target", "view", "created_at", "elapsed_s", "error"] {
            if let Some(value) = record.get(key) {
                row.insert(key.to_string(), value.clone());
            }
        }
        row.insert("cid".into(), cid.unwrap_or(Value::Null));
        rows.push(Value::Object(row));
    }
    // `rows[:limit]`
    let count = i64::try_from(rows.len()).unwrap_or(i64::MAX);
    let keep = if limit < 0 { (count + limit).max(0) } else { limit.min(count) };
    rows.truncate(usize::try_from(keep).unwrap_or(0));
    let mut filters = Map::new();
    for name in ["kind", "cid"] {
        if let Some(given) = options.get(name) {
            filters.insert(name.to_string(), given.clone());
        }
    }
    let mut reply = Map::new();
    reply.insert("jobs".into(), Value::Array(rows));
    reply.insert("filters".into(), Value::Object(filters));
    Ok(hy_engine::pytext::dumps(&Value::Object(reply), hy_engine::pytext::Dumps::Indent2))
}

/// The job records `job` lists without an id, each kind's newest LIMIT, as `api._workflow` collects them.
///
/// # Errors
/// As each kind's status; a job folder whose name is no job id is refused, as in Python.
pub fn listing(settings: &Value, limit: i64) -> Res<String> {
    if !(1..=100).contains(&limit) {
        return Err(Fail::value("job limit must be 1..100"));
    }
    let count = usize::try_from(limit).unwrap_or(100);
    let root = PathBuf::from(py_str(settings.get("root").ok_or_else(|| Fail::delegate("settings without a root"))?));
    let mut records = preparation::status_all(settings, limit)?;
    for (_, name) in newest_jobs(&root.join("exports"), "export-").into_iter().take(count) {
        records.push(Value::Object(export_status(settings, &name)?));
    }
    let mut scripts = Vec::new();
    for entry in std::fs::read_dir(root.join("jobs")).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if name.starts_with("job-")
            && name.ends_with(".json")
            && let Ok(stat) = std::fs::metadata(entry.path())
        {
            scripts.push((crate::backends::mtime_ns(&stat), entry.path()));
        }
    }
    scripts.sort_by_key(|item| std::cmp::Reverse(item.0));
    for (_, path) in scripts.into_iter().take(count) {
        records.push(Value::Object(read_json(&path)?));
    }
    for (_, name) in newest_jobs(&root.join("decompile-jobs"), "decompile-").into_iter().take(count) {
        let found = decompile_status(settings, &name)?;
        let Value::Object(found) = found else { return Err(Fail::delegate("a decompile status that is not an object")) };
        records.push(Value::Object(without(&found, &["result"])));
    }
    for (_, name) in newest_jobs(&root.join("overlay-jobs"), "overlay-").into_iter().take(count) {
        records.push(Value::Object(overlay_status(settings, &name)?));
    }
    Ok(hy_engine::api::job_listing(&records, count)?)
}
