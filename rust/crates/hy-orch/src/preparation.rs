//! `preparation.py`: durable setup and analyse-once jobs, adopting analysed projects, and the target registry.
//!
//! A fresh executable is imported and analysed once by the engine, in a project of Hydralysis's own, as a background job that
//! outlives the tool call. A build that is already analysed somewhere is adopted instead. Engines are installed only on request.
//!
//! The job records, the lock files and their timeouts are the ones Python uses: a job either side started is read by the other.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use hy_pe::{Image, OpenError};
use hy_store::config::{py_path_str, py_repr, py_str, py_truthy, read_json, resolved as resolve_path, root_path, unix_now, write_json};
use hy_views::jobowner;
use hy_views::locks::{Guard, locked as lock_file};
use serde_json::{Map, Value, json};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::backends::{inspect, mtime_ns, resolved, sha256};
use crate::connection::{self, Engine};
use crate::fail::{Fail, round2};
use crate::targets::{self, AdoptRequest};

type Res<T> = Result<T, Fail>;

/// `preparation.ACTIVE`.
pub const ACTIVE: [&str; 3] = ["queued", "running", "cancelling"];
/// The sections a build is refused for: `_WRAPPERS`.
const WRAPPERS: [&str; 9] = [".bind", "upx0", "upx1", "upx2", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida"];
/// What `GetExitCodeProcess` says of a live process.
const STILL_ACTIVE: u32 = 259;

/// `preparation.locked`: the job and target registry locks, 5 seconds unless a caller says otherwise.
///
/// # Errors
/// `LockBusy`.
pub fn locked(path: &Path, timeout_s: f64) -> Res<Guard> {
    Ok(lock_file(path, timeout_s, "job/target registry")?)
}

/// `preparation.process_start_ms`: the process's creation time in Unix milliseconds, 0 when it is gone.
#[must_use]
pub fn process_start_ms(pid: u32) -> i64 {
    // SAFETY: plain integers; the handle is checked before use and closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return 0;
    }
    let mut code = 0u32;
    let mut times = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: a live handle and out-pointers to locals that outlive these synchronous calls.
    let known = unsafe {
        GetExitCodeProcess(handle, &raw mut code) != 0
            && code == STILL_ACTIVE
            && GetProcessTimes(handle, &raw mut *created, &raw mut *exited, &raw mut *kernel, &raw mut *user) != 0
    };
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(handle) };
    if !known {
        return 0;
    }
    let ticks = (i64::from(created.dwHighDateTime) << 32) | i64::from(created.dwLowDateTime);
    ticks / 10_000 - 11_644_473_600_000
}

/// `job_path`: `<root>/preparation/jobs/<id>/job.json`.
///
/// # Errors
/// `ValueError` for an id that is not a preparation job's.
pub fn job_path(settings: &Value, job_id: &str) -> Res<PathBuf> {
    let body = job_id.strip_prefix("prepare-").or_else(|| job_id.strip_prefix("setup-"));
    let valid =
        body.is_some_and(|rest| rest.len() == 12 && rest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    if !valid {
        return Err(Fail::value("invalid preparation job id"));
    }
    Ok(root_path(settings)?.join("preparation").join("jobs").join(job_id).join("job.json"))
}

/// `record.update(changes, updated_at=now)` written back atomically under LOCK.
pub(crate) fn merge(path: &Path, lock: &Path, what: &str, changes: Vec<(&str, Value)>) -> Res<Map<String, Value>> {
    merge_if(path, lock, what, |_| true, changes)
}

/// As [`merge`], but only while `still` holds for the record as it is under the lock; otherwise that record, unchanged.
///
/// A decision taken on an unlocked read ("the worker is gone, the job is interrupted") is stale by the time it is written: the
/// worker may have written its terminal state in between. The lock orders the two writers; `still` re-checks the decision.
pub(crate) fn merge_if(
    path: &Path,
    lock: &Path,
    what: &str,
    still: impl FnOnce(&Map<String, Value>) -> bool,
    changes: Vec<(&str, Value)>,
) -> Res<Map<String, Value>> {
    let _guard = lock_file(lock, 5.0, what)?;
    let mut record = read_json(path)?;
    if !still(&record) {
        return Ok(record);
    }
    for (key, value) in changes {
        record.insert(key.to_owned(), value);
    }
    record.insert("updated_at".to_owned(), json!(unix_now()));
    write_json(path, &Value::Object(record.clone()))?;
    Ok(record)
}

/// `update_job`.
///
/// # Errors
/// `LockBusy`, a record that cannot be read or written.
pub fn update_job(path: &Path, changes: Vec<(&str, Value)>) -> Res<Map<String, Value>> {
    merge(path, &path.with_extension("lock"), "job/target registry", changes)
}

/// True while `current` is still active and run by the worker `seen` named: the condition under which a job judged dead from
/// `seen` may be marked so.
pub(crate) fn same_active_worker(seen: &Map<String, Value>, current: &Map<String, Value>) -> bool {
    is_active(current) && ["worker_pid", "worker_started_ms"].iter().all(|key| seen.get(*key) == current.get(*key))
}

/// The `job.json` files under FOLDER whose folder starts with PREFIX, newest first (`sorted(glob, key=mtime, reverse=True)`).
pub(crate) fn newest_jobs(folder: &Path, prefix: &str) -> Vec<(i128, String)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.to_lowercase().starts_with(prefix) {
            continue;
        }
        if let Ok(stat) = std::fs::metadata(entry.path().join("job.json")) {
            found.push((mtime_ns(&stat), name));
        }
    }
    found.sort_by_key(|item| std::cmp::Reverse(item.0));
    found
}

/// The last BYTES of a log, as text (`read().decode("utf-8", "replace")`).
pub(crate) fn tail_of(log: &Path, bytes: u64) -> std::io::Result<String> {
    let mut handle = std::fs::File::open(log)?;
    let size = handle.metadata()?.len();
    handle.seek(SeekFrom::Start(size.saturating_sub(bytes)))?;
    let mut data = Vec::new();
    handle.take(bytes).read_to_end(&mut data)?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

fn field_f64(record: &Map<String, Value>, key: &str) -> Res<f64> {
    record.get(key).and_then(Value::as_f64).ok_or_else(|| Fail::delegate(format!("a job record without a numeric {key}")))
}

fn state_of(record: &Map<String, Value>) -> Option<&str> {
    record.get("state").and_then(Value::as_str)
}

pub(crate) fn is_active(record: &Map<String, Value>) -> bool {
    state_of(record).is_some_and(|state| ACTIVE.contains(&state))
}

/// `status(settings, job_id)`: the job as every client sees it. A worker that is gone turns an active job `interrupted`.
///
/// # Errors
/// `ValueError` for a bad or unknown id.
pub fn status(settings: &Value, job_id: &str) -> Res<Map<String, Value>> {
    let path = job_path(settings, job_id)?;
    let mut record = read_json(&path)?;
    if record.is_empty() {
        return Err(Fail::value(format!("no preparation job {job_id}")));
    }
    let created = record.get("created_at").and_then(Value::as_f64).unwrap_or(0.0);
    if is_active(&record) && unix_now() - created > 5.0 {
        let pid = record.get("worker_pid").and_then(Value::as_u64).unwrap_or(0);
        let started = record.get("worker_started_ms").and_then(Value::as_i64).unwrap_or(0);
        let alive = pid != 0 && started != 0 && u32::try_from(pid).is_ok_and(|pid| process_start_ms(pid) == started);
        if !alive {
            // The engine cancels a request whose client went away; nothing is left running.
            let seen = record.clone();
            record = merge_if(
                &path,
                &path.with_extension("lock"),
                "job/target registry",
                |current| same_active_worker(&seen, current),
                vec![
                    ("state", json!("interrupted")),
                    ("stage", json!("failed")),
                    (
                        "error",
                        json!(
                            "preparation worker exited before a terminal result; the engine cancelled its request; inspect the retained log, then prepare again"
                        ),
                    ),
                ],
            )?;
        }
    }
    let log = record.get("log_path").map(py_str).ok_or_else(|| Fail::delegate("a job record without log_path"))?;
    let log = PathBuf::from(log);
    if log.is_file() {
        let tail = tail_of(&log, 12_000)?;
        let lines = hy_query::session::py_splitlines(&tail);
        let kept = &lines[lines.len().saturating_sub(12)..];
        record.insert("progress_tail".to_owned(), json!(kept.join("\n")));
    }
    let until = record.get("finished_at").and_then(Value::as_f64).unwrap_or_else(unix_now);
    record.insert("elapsed_s".to_owned(), json!(round2(until - field_f64(&record, "created_at")?)));
    Ok(jobowner::public(&record))
}

/// `status(settings)`: the newest LIMIT jobs.
///
/// # Errors
/// As [`status`]; `ValueError` for a limit outside 1..100.
pub fn status_all(settings: &Value, limit: i64) -> Res<Vec<Value>> {
    if !(1..=100).contains(&limit) {
        return Err(Fail::value("job limit must be 1..100"));
    }
    let folder = root_path(settings)?.join("preparation").join("jobs");
    let mut jobs = Vec::new();
    for (_, name) in newest_jobs(&folder, "").into_iter().take(usize::try_from(limit).unwrap_or(100)) {
        jobs.push(Value::Object(status(settings, &name)?));
    }
    Ok(jobs)
}

/// `cancel`: a durable request the worker sees; never a kill of a pid.
///
/// # Errors
/// `PermissionError` when OWNER is not the job's; what [`status`] raises.
pub fn cancel(settings: &Value, job_id: &str, owner: &str) -> Res<Map<String, Value>> {
    let path = job_path(settings, job_id)?;
    jobowner::check(&read_json(&path)?, owner)?;
    let record = status(settings, job_id)?;
    if !is_active(&record) {
        return Ok(record);
    }
    {
        let _guard = locked(&path.with_extension("lock"), 5.0)?;
        let mut current = read_json(&path)?;
        if !is_active(&current) {
            return Ok(current);
        }
        let folder = path.parent().ok_or_else(|| Fail::delegate("a job path without a folder"))?;
        // written in text mode by Python
        std::fs::write(folder.join("cancel.request"), "cancel requested\r\n")?;
        current.insert("state".to_owned(), json!("cancelling"));
        current.insert("updated_at".to_owned(), json!(unix_now()));
        write_json(&path, &Value::Object(current))?;
    }
    status(settings, job_id)
}

/// How a worker process is started.
pub trait Launcher {
    /// `proc.popen([...worker, job], stdout=log, stderr=log, env=...)`: its pid. Detached from the caller's stdio.
    ///
    /// # Errors
    /// The operating system's.
    fn launch(&self, job: &Path, log: std::fs::File, harness: &str) -> std::io::Result<u32>;
}

/// The running executable with `--preparation-worker <job.json>`: what the MCP host passes.
#[derive(Debug, Clone, Copy, Default)]
pub struct SelfWorker;

impl Launcher for SelfWorker {
    fn launch(&self, job: &Path, log: std::fs::File, harness: &str) -> std::io::Result<u32> {
        use std::os::windows::process::CommandExt;
        /// `subprocess.CREATE_NO_WINDOW`.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let exe = std::env::current_exe()?;
        let error = log.try_clone()?;
        let child = std::process::Command::new(exe)
            .arg("--preparation-worker")
            .arg(job)
            .stdin(std::process::Stdio::null())
            .stdout(log)
            .stderr(error)
            .env("HYDRALYSIS_HARNESS", harness)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        Ok(child.id())
    }
}

/// `_launch`: the record, its worker settings, the worker; the worker's own published identity is never overwritten.
fn launch(settings: &Value, record: &Map<String, Value>, launcher: &dyn Launcher) -> Res<Map<String, Value>> {
    let job_id = record.get("job_id").map(py_str).unwrap_or_default();
    let path = job_path(settings, &job_id)?;
    let folder = path.parent().ok_or_else(|| Fail::delegate("a job path without a folder"))?;
    std::fs::create_dir(folder)
        .or_else(|error| if error.kind() == std::io::ErrorKind::NotFound { std::fs::create_dir_all(folder) } else { Err(error) })?;
    write_json(&path, &Value::Object(record.clone()))?;
    let mut runtime = Map::new();
    for key in [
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
    ] {
        if let Some(value) = settings.get(key) {
            runtime.insert(key.to_owned(), value.clone());
        }
    }
    runtime.insert("root".to_owned(), json!(root_path(settings)?.to_string_lossy()));
    write_json(&folder.join("settings.json"), &Value::Object(runtime))?;
    let harness = connection::identity()["harness"].as_str().unwrap_or_default().to_owned();
    let started = std::fs::File::create(folder.join("worker.log")).and_then(|log| launcher.launch(&path, log, &harness));
    let pid = match started {
        Ok(pid) => pid,
        Err(error) => {
            update_job(
                &path,
                vec![
                    ("state", json!("failed")),
                    ("stage", json!("launch")),
                    ("finished_at", json!(unix_now())),
                    ("error", json!(error.to_string())),
                ],
            )?;
            return Err(Fail::raise("OSError", error.to_string()));
        }
    };
    {
        let _guard = locked(&path.with_extension("lock"), 5.0)?;
        let mut current = read_json(&path)?;
        if state_of(&current) == Some("queued") && !current.get("worker_pid").is_some_and(py_truthy) {
            current.insert("worker_pid".to_owned(), json!(pid));
            current.insert("worker_started_ms".to_owned(), json!(process_start_ms(pid)));
            current.insert("updated_at".to_owned(), json!(unix_now()));
            write_json(&path, &Value::Object(current))?;
        }
    }
    Ok(read_json(&path)?)
}

fn who() -> jobowner::Identity {
    let found = connection::identity();
    jobowner::Identity {
        client: found["client"].as_str().unwrap_or_default().to_owned(),
        harness: found["harness"].as_str().unwrap_or_default().to_owned(),
    }
}

/// A new job id: PREFIX and 12 hex digits of a v4 uuid.
fn new_id(prefix: &str) -> String {
    let token = uuid::Uuid::new_v4().simple().to_string();
    format!("{prefix}-{}", &token[..12])
}

/// `start_install`: one job per component, joined by whoever asks while it runs.
///
/// # Errors
/// `LockBusy`; what launching raises.
pub fn start_install(settings: &Value, component: &str, launcher: &dyn Launcher) -> Res<Map<String, Value>> {
    if !matches!(component, "analysis" | "runtime") {
        return Err(Fail::value("component must be analysis or runtime"));
    }
    let root = root_path(settings)?;
    let _guard = locked(&root.join(".preparation.lock"), 5.0)?;
    for entry in std::fs::read_dir(root.join("preparation").join("jobs")).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("setup-") || !entry.path().join("job.json").exists() {
            continue;
        }
        let record = status(settings, &name)?;
        let theirs = record.get("component").and_then(Value::as_str).unwrap_or("analysis");
        if is_active(&record) && theirs == component {
            return Ok(record);
        }
    }
    let job_id = new_id("setup");
    let log = job_path(settings, &job_id)?.with_file_name("worker.log");
    let mut record = object(json!({"job_id": job_id, "kind": "install", "component": component, "state": "queued", "stage": "setup",
        "created_at": unix_now(), "install": true, "log_path": log.to_string_lossy()}));
    let token = jobowner::issue(&mut record, &who());
    let mut answer = launch(settings, &record, launcher)?;
    answer.insert("owner_token".to_owned(), json!(token));
    Ok(answer)
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// What `_subject` learns of a build.
#[derive(Debug)]
struct Subject {
    source: PathBuf,
    digest: String,
    size: u64,
    target: String,
    preflight: Value,
    wrappers: Vec<String>,
}

/// `str(Path(text).expanduser().resolve())`, refusing what pathlib alone reads.
fn subject_path(exe: &str) -> Res<PathBuf> {
    let expanded = targets::expand_user(exe);
    py_path_str(&expanded).ok_or_else(|| Fail::delegate("a path pathlib reads in its own way"))?;
    Ok(resolve_path(Path::new(&expanded)))
}

/// `_subject`: the time budget, the file, its hash, the name, and for a PE the preflight.
fn subject(exe: &str, target: &str, timeout_s: i64) -> Res<Subject> {
    if !(30..=14_400).contains(&timeout_s) {
        return Err(Fail::value("analysis timeout_s must be 30..14400 seconds"));
    }
    let source = subject_path(exe)?;
    if !source.is_file() {
        return Err(Fail::value(format!("binary is missing: {}", source.display())));
    }
    let before = std::fs::metadata(&source)?;
    let digest = sha256(&source)?;
    let after = std::fs::metadata(&source)?;
    if (before.len(), mtime_ns(&before)) != (after.len(), mtime_ns(&after)) {
        return Err(Fail::value("binary changed while hashing; use a stable build"));
    }
    let target = if target.is_empty() {
        let stem = source.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default();
        targets::default_name(&stem, &digest)
    } else {
        target.to_owned()
    };
    if !targets::valid_name(&target) {
        return Err(Fail::value("target must be a simple 1..64 character name"));
    }
    let mut preflight = json!({"format": "engine-detected", "warnings": []});
    let mut head = [0u8; 2];
    let pe_header = std::fs::File::open(&source)?.read(&mut head)? == 2 && &head == b"MZ";
    let mut wrappers = Vec::new();
    if pe_header {
        let image = Image::open_checked(&source).map_err(|failure| match failure {
            OpenError::Format(message) => Fail::raise("PEFormatError", py_repr(&Value::String(message.to_string()))),
            OpenError::Value(message) => Fail::value(message),
            OpenError::Unsure(why) => Fail::delegate(format!("{why:?}")),
            OpenError::Io(error) => Fail::delegate(error.to_string()),
        })?;
        let observed = image.fingerprint();
        if observed.sha256 != digest {
            return Err(Fail::value("binary changed during preflight; use a stable build"));
        }
        wrappers = image
            .sections
            .iter()
            .filter(|section| WRAPPERS.contains(&section.name.to_ascii_lowercase().as_str()))
            .map(|section| section.name.clone())
            .collect();
        preflight = json!({"format": "PE", "bits": image.bits, "packing_status": observed.packing_status,
                           "warnings": observed.analysis_warnings, "wrapper_sections": wrappers});
    }
    Ok(Subject { source, digest, size: after.len(), target, preflight, wrappers })
}

fn same_file(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// `_known`: a registered or configured target that already names this build.
fn known(settings: &Value, source: &Path, digest: &str) -> Res<Option<(String, Value)>> {
    for (name, item) in targets::configured(settings)? {
        let expected = item.get("sha256").filter(|value| py_truthy(value)).map(py_str).unwrap_or_default().to_lowercase();
        let same =
            item.get("exe").filter(|value| py_truthy(value)).is_some_and(|exe| same_file(&resolve_path(Path::new(&py_str(exe))), source));
        if expected == digest || (same && expected.is_empty()) {
            return Ok(Some((name, item)));
        }
    }
    Ok(None)
}

/// `plan`: read-only first-use preflight: no job, import, download or launch.
///
/// # Errors
/// `ValueError` for a refusal.
pub fn plan(settings: &Value, exe: &str, target: &str, timeout_s: i64, install: bool) -> Res<Value> {
    let found = subject(exe, target, timeout_s)?;
    let backend = inspect(settings)?;
    let known = known(settings, &found.source, &found.digest)?;
    let configured = targets::configured(settings)?.get(&found.target).is_some_and(py_truthy);
    let wrapped = !found.wrappers.is_empty();
    let ready = backend["ready"] == Value::Bool(true);
    let reason = if wrapped {
        "needs_unwrapped_artifact"
    } else if known.is_some() || configured {
        "this build already has a target; query it"
    } else {
        "if this build is already analysed in a Ghidra project, adopt it (prepare action=adopt path=<.gpr or folder> exe=...) instead of importing again; otherwise an explicit prepare starts the analysis"
    };
    Ok(json!({"kind": "prepare_plan", "state": if wrapped { "blocked" } else { "planned" }, "target": found.target,
        "exe": found.source.to_string_lossy(), "sha256": found.digest, "size": found.size, "timeout_s": timeout_s,
        "preflight": found.preflight, "backend_ready": ready, "backend": backend,
        "matching_target": known.as_ref().map(|item| item.0.clone()), "configured_target": configured,
        "would_import": !wrapped && known.is_none() && !configured,
        "would_install": !ready && install && !wrapped && known.is_none(), "started": false, "reason": reason}))
}

/// `prepare`: one job per build, however many agents ask at once: the first starts it, the rest join it (`reused`).
///
/// # Errors
/// `ValueError` for a refusal, `LockBusy`.
pub fn prepare(
    settings: &Value,
    exe: &str,
    target: &str,
    timeout_s: i64,
    install: bool,
    launcher: &dyn Launcher,
) -> Res<Map<String, Value>> {
    let found = subject(exe, target, timeout_s)?;
    let (digest, target) = (&found.digest, &found.target);
    let root = root_path(settings)?;
    let _guard = locked(&root.join(".preparation.lock"), 5.0)?;
    if let Some(existing) = targets::configured(settings)?.get(target).filter(|item| py_truthy(item)) {
        let mut existing_hash = existing.get("sha256").filter(|value| py_truthy(value)).map(py_str).unwrap_or_default().to_lowercase();
        if existing_hash.is_empty()
            && let Some(exe) = existing.get("exe").filter(|value| py_truthy(value))
        {
            existing_hash = targets::exe_sha256(settings, &py_str(exe))?;
        }
        if existing_hash != *digest {
            return Err(Fail::value(format!("target {target} already exists for another build; choose a new build-specific target")));
        }
        return Ok(object(
            json!({"kind": "prepare", "state": "configured", "started": false, "reused": true, "target": target, "sha256": digest,
            "project": existing, "reason": "target already names this build; queries verify the saved program before answering"}),
        ));
    }
    let index_path = root.join("preparation").join("index.json");
    let mut index = read_json(&index_path)?;
    if let Some(job) = index.get(digest.as_str()).map(py_str) {
        let previous = status(settings, &job)?;
        let state = state_of(&previous);
        if state == Some("done") {
            let gpr = previous.get("project").filter(|item| py_truthy(item)).and_then(|project| project.get("gpr")).map(py_str);
            if gpr.is_some_and(|gpr| Path::new(&gpr).is_file()) {
                targets::register(settings, std::slice::from_ref(target), &previous["project"])?;
                let mut answer = previous;
                answer.insert("reused".to_owned(), json!(true));
                answer.insert("target".to_owned(), json!(target));
                return Ok(answer);
            }
        }
        if is_active(&previous) {
            let mut aliases: Vec<String> = match previous.get("aliases").and_then(Value::as_array) {
                Some(names) => names.iter().map(py_str).collect(),
                None => vec![previous.get("target").map(py_str).unwrap_or_default()],
            };
            aliases.push(target.clone());
            aliases.sort();
            aliases.dedup();
            let job_id = previous.get("job_id").map(py_str).unwrap_or_default();
            let mut answer = update_job(&job_path(settings, &job_id)?, vec![("aliases", json!(aliases))])?;
            answer.insert("reused".to_owned(), json!(true));
            return Ok(answer);
        }
        if state == Some("blocked") && !found.wrappers.is_empty() {
            let mut answer = previous;
            answer.insert("reused".to_owned(), json!(true));
            return Ok(answer);
        }
    }
    if let Some((name, item)) = known(settings, &found.source, digest)? {
        return Ok(object(
            json!({"kind": "prepare", "state": "configured", "started": false, "reused": true, "target": name, "requested_target": target,
            "sha256": digest, "project": item, "reason": "this build already has a target; query the returned one. No alias or import was created."}),
        ));
    }
    if found.wrappers.is_empty() && !install && inspect(settings)?["ready"] != Value::Bool(true) {
        return Err(Fail::value("analysis engine is missing; run backend install (or prepare with install=true)"));
    }
    let job_id = new_id("prepare");
    let path = job_path(settings, &job_id)?;
    let mut record = object(json!({"job_id": job_id, "kind": "prepare", "state": "queued", "stage": "setup", "created_at": unix_now(),
        "target": target, "aliases": [target], "exe": found.source.to_string_lossy(), "sha256": digest, "size": found.size,
        "timeout_s": timeout_s, "install": install, "preflight": found.preflight, "log_path": path.with_file_name("worker.log").to_string_lossy()}));
    if !found.wrappers.is_empty() {
        record.insert("state".to_owned(), json!("blocked"));
        record.insert("stage".to_owned(), json!("preflight"));
        record.insert("finished_at".to_owned(), json!(unix_now()));
        record.insert("error".to_owned(), json!(format!(
            "needs_unwrapped_artifact: known wrapper/packer sections {}; select a legitimate unwrapped artifact. No unpacking, launch or import was attempted.",
            found.wrappers.join(", ")
        )));
        write_json(&path, &Value::Object(record.clone()))?;
        index.insert(digest.clone(), json!(job_id));
        write_json(&index_path, &Value::Object(index))?;
        return Ok(record);
    }
    let token = jobowner::issue(&mut record, &who());
    let mut answer = launch(settings, &record, launcher)?;
    answer.insert("owner_token".to_owned(), json!(token));
    index.insert(digest.clone(), json!(job_id));
    write_json(&index_path, &Value::Object(index))?;
    Ok(answer)
}

/// `preparation.adopt`: register an analysed project in place. Fast and synchronous: nothing is imported or copied.
///
/// # Errors
/// `ValueError` when the engine is unavailable or the project refused.
pub fn adopt(settings: &Value, request: &AdoptRequest) -> Res<Value> {
    let ready = resolved(settings)?;
    let engine = reader_engine(&ready, "reader", true)?;
    targets::adopt(&ready, &engine, request)
}

/// `hydra.Engine(ready, role=ROLE, start=START)`, for a library this host speaks.
///
/// # Errors
/// [`Fail::Delegate`] for another library; `ValueError` for a bad root.
pub fn reader_engine(ready: &Value, role: &str, start: bool) -> Res<Engine> {
    crate::backends::require_native_client(ready)?;
    let root = root_path(ready)?;
    let settings = ready.as_object().cloned().unwrap_or_default();
    Ok(Engine::new(&settings, &root, role, start, ""))
}
