//! The engine half of a view's working copy (`workcopy.py`: `_apply`, `probe`, `_fork`, `_base`, `_build_base`, `warm_base`,
//! `_marker`, `_sync`, `_retire`, `discard_forks`, `retire_copies`, `release`, `reader`, `repair`, `refresh`), and the program
//! opens they share (`query.open_program`, `run_script`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use hy_query::session::{Engine, EngineError, OpenError, OpenOptions, Registry, Row, ScriptError, run_script};
use hy_views::error::{EngineFailure, Error, Result};
use hy_views::layout::{Settings, now_f64, root_path};
use hy_views::locks::{LaneLock, locked};
use hy_views::records::truthy;
use hy_views::settle::view_lock;
use hy_views::store::{Store, Target, directory, load_store, pending_of, state_of, state_text, working_state};
use hy_views::workcopy::{
    base_key, bases_root, forget_current, forks_on_disk, norm, prefix_matches, replayable, retire, same_base, superseded_forks,
    view_folders,
};
use serde_json::{Map, Value, json};

use crate::link::{Link, NOT_CONNECTED};

/// `workcopy._GONE`: what says a program or project is no longer there.
pub const GONE: [&str; 4] = ["not_found", "no_project", "closed", "no_program"];
const DISCARD_WAIT_MS: i64 = 30_000;
const DISCARD_LOCK_S: f64 = 5.0;
/// `workcopy.BASE_WAIT_S`.
const BASE_WAIT_S: f64 = 30.0;
const APPLY_WAIT_MS: i64 = 300_000;
const SAVE_WAIT_MS: i64 = 600_000;

/// What a process that keeps its own reader rows (the Python extension) closes before a discard.
pub type ReaderHook = Arc<dyn Fn(&[String]) + Send + Sync>;

/// An `hydra.EngineError` as the view machinery carries it, or `RuntimeError` when no connection could be made.
#[must_use]
pub fn engine_err(error: EngineError) -> Error {
    if error.code == NOT_CONNECTED {
        return Error::Runtime(error.text);
    }
    if error.code == crate::link::NOT_CONNECTED_OS {
        return Error::Core(hy_core::Error::Io(std::io::Error::other(error.text)));
    }
    Error::Engine(Box::new(EngineFailure {
        code: error.code,
        message: error.message,
        details: Value::Object(error.details),
        command: error.command,
        text: error.text,
    }))
}

/// `uuid.uuid4().hex`.
#[must_use]
pub fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).expect("OS randomness");
    hex::encode(buffer)
}

/// `round(x, 3)` of seconds.
#[must_use]
pub fn seconds_since(started: Instant) -> f64 {
    (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(Registry::new)
}

/// `query.forget`: the rows of a connection that was reset. (`Link::reset` does this itself.)
pub fn forget(link: &Link) {
    registry().forget(link.key());
}

/// [`forget`] by the connection's key, for a connection closed without its [`Link`] (`link::close_all`).
pub(crate) fn forget_key(key: &str) {
    registry().forget(key);
}

/// The cached rows of a connection.
#[must_use]
pub fn rows_of(link: &Link) -> Vec<Row> {
    registry().rows(link.key())
}

/// (lowercased gpr path, program, writable, row) of a connection's rows, oldest first.
#[must_use]
pub fn entries_of(link: &Link) -> Vec<(String, String, bool, Row)> {
    registry().entries(link.key())
}

/// `query._holding()`: the programs this thread's opens hand out are closed last while the guard lives.
#[must_use]
pub fn holding() -> hy_query::session::Holding<'static> {
    registry().holding()
}

/// `query._drop_rows_under`: a connection's rows of programs whose project lies under one of FOLDERS.
pub fn drop_rows_under(link: &Link, folders: &[PathBuf]) {
    let names: Vec<String> = folders.iter().map(|folder| folder.to_string_lossy().into_owned()).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    registry().drop_rows_under(link.key(), &names);
}

/// `workcopy.close_superseded_readers`: close this process's read-only uses of the view's working copies that are not its current
/// one, and discard what the daemon still holds of them. Cheap when there is nothing to do; a busy view is left to its next use.
pub fn close_superseded_readers(settings: &Settings, target: &Target, copies: &Copies) {
    let folders: Vec<String> = view_folders(settings, target).iter().map(|folder| norm(&folder.to_string_lossy())).collect();
    let cached: BTreeSet<String> = registry()
        .read_only_projects()
        .iter()
        .map(|gpr| norm(gpr))
        .filter(|gpr| folders.iter().any(|folder| gpr.starts_with(&format!("{folder}{}", std::path::MAIN_SEPARATOR))))
        .collect();
    if cached.is_empty() {
        return;
    }
    let Ok(state) = working_state(settings, target) else {
        return;
    };
    let retired: BTreeSet<String> = state
        .get("retired")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|g| !g.is_empty())
        .map(norm)
        .collect();
    let current = state.get("fork_gpr").and_then(Value::as_str).filter(|gpr| !gpr.is_empty() && Path::new(gpr).is_file()).map(norm);
    let stale: Vec<String> = cached.into_iter().filter(|gpr| Some(gpr) != current.as_ref() || retired.contains(gpr)).collect();
    if stale.is_empty() {
        return;
    }
    let Ok(_guard) = locked(&directory(settings, target).join(".view.lock"), DISCARD_LOCK_S, "working copy") else {
        return; // a sync of the view owns its copies now; it sweeps them
    };
    let done = copies.discard_forks(settings, target, &stale, None);
    let closed: Vec<String> = done["closed"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
    let still = still_open(&Link::reader(settings), &closed);
    let _ = forget_current(settings, target, &still, None);
}

/// `viewgov.delete_idle_folders`: delete the fork folder of every view of the lineage that nobody holds and that was idle for
/// IDLE_DELETE_S. The store is never touched, a fork the engine still has open is kept, and a view with a live holder is skipped.
pub fn delete_idle_folders(
    settings: &Settings,
    template: &Target,
    lineage_id: &str,
    idle_delete_s: f64,
    copies: &Copies,
) -> Result<Vec<String>> {
    let engine = Link::reader(settings);
    let now = now_f64();
    let mut removed = Vec::new();
    for record in hy_views::records::list_records(settings, lineage_id) {
        let state = record.get("state").and_then(Value::as_str);
        if hy_views::records::holder_state(&record, Some(now)).as_str() != "orphaned" || state == Some("deleted") {
            continue;
        }
        if now - record.get("last_seen").and_then(Value::as_f64).unwrap_or(now) < idle_delete_s {
            continue;
        }
        let view = record.get("view").and_then(Value::as_str).unwrap_or_default().to_string();
        let mut target = template.clone();
        target.insert("key".into(), record.get("key").cloned().unwrap_or(Value::Null));
        target.insert("view".into(), json!(view));
        let found = working_state(settings, &target)?;
        let mut forks: Vec<String> =
            found.get("fork_gpr").and_then(Value::as_str).filter(|g| !g.is_empty()).map(str::to_string).into_iter().collect();
        forks.extend(
            found
                .get("retired")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|g| !g.is_empty())
                .map(str::to_string),
        );
        for path in forks_on_disk(settings, &target) {
            let shown = hy_views::workcopy::shown(&path);
            if !forks.contains(&shown) {
                forks.push(shown);
            }
        }
        if !forks.is_empty() {
            // A copy its process left in the daemon holds unsaved work as an orphan, which the daemon keeps for ever: it is discarded
            // first (its records are in the store), or the folder could never be deleted.
            let Ok(_guard) = locked(&directory(settings, &target).join(".view.lock"), DISCARD_LOCK_S, "working copy") else {
                continue;
            };
            copies.discard_forks(settings, &target, &forks, None);
        }
        if !forks.is_empty() && !retire_gprs(&engine, &forks).is_empty() {
            continue; // the engine still has one open: try again later
        }
        let _ = std::fs::remove_dir_all(directory(settings, &target));
        let mut fields = Map::new();
        fields.insert("deleted_at".into(), json!(now));
        hy_views::records::mark_state(settings, lineage_id, &view, "deleted", fields);
        removed.push(view);
    }
    Ok(removed)
}

/// Drop one program's row after its `close_program`.
pub fn drop_row(link: &Link, program: &str) {
    registry().drop_program(link.key(), program);
}

/// `query.open_program`.
pub fn open_program(link: &Link, gpr: &str, target: &Target, options: &OpenOptions) -> Result<Row> {
    let text = |key: &str| target.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
    open_named(link, gpr, &text("program"), &text("sha256"), options)
}

/// `query.open_program` by program and digest.
pub fn open_named(link: &Link, gpr: &str, program: &str, sha256: &str, options: &OpenOptions) -> Result<Row> {
    registry().open_program(link, gpr, program, sha256, options).map_err(|error| match error {
        OpenError::Engine(error) => engine_err(error),
        other @ OpenError::WrongBuild { .. } => Error::value(other.to_string()),
        other @ OpenError::Missing(_) => Error::Runtime(other.to_string()),
    })
}

fn script_err(error: ScriptError) -> Error {
    match error {
        ScriptError::Engine(error) => engine_err(error),
        ScriptError::Io(error) => error.into(),
        other @ ScriptError::Incomplete { .. } => Error::Runtime(other.to_string()),
        other => Error::value(other.to_string()),
    }
}

fn request(action: &str, timeout_s: i64) -> Map<String, Value> {
    let mut body = Map::new();
    body.insert("id".into(), json!(random_hex(16)));
    body.insert("action".into(), json!(action));
    body.insert("address".into(), json!(""));
    body.insert("limit".into(), json!(1));
    body.insert("cursor".into(), json!(""));
    body.insert("contains".into(), json!(""));
    body.insert("timeout_s".into(), json!(timeout_s));
    body.insert("options".into(), json!({}));
    body
}

/// `query.run_script` of one RusticQuery request.
pub fn script(
    settings: &Settings,
    link: &Link,
    key: &str,
    body: &Map<String, Value>,
    timeout_s: i64,
    wait_ms: i64,
) -> Result<(Value, Value)> {
    let requests = root_path(settings).join("hydra").join("requests");
    run_script(link, key, &Value::Object(body.clone()), timeout_s, Some(&requests), wait_ms, None).map_err(script_err)
}

/// `run_script` of the `functions` listing that the verifications compare.
pub fn listing(settings: &Settings, link: &Link, key: &str) -> Result<Vec<Value>> {
    let mut body = request("functions", 60);
    body.insert("limit".into(), json!(200));
    let (reply, _) = script(settings, link, key, &body, 60, 0)?;
    Ok(reply.get("functions").and_then(Value::as_array).cloned().unwrap_or_default())
}

/// What `_apply` refused.
#[derive(Debug)]
pub enum ApplyError {
    /// `workcopy.VerifyMismatch`: a value other than the one a record saw; the whole transaction was rolled back.
    Mismatch { message: String, detail: Value },
    /// `ValueError` (the engine refused the replay) or `RuntimeError`.
    Refused(Error),
}

impl From<ApplyError> for Error {
    fn from(error: ApplyError) -> Self {
        match error {
            ApplyError::Mismatch { message, .. } => Error::value(message),
            ApplyError::Refused(error) => error,
        }
    }
}

/// `workcopy._apply`: RECORDS in one owner transaction, the marker set to STATE (`null` clears it).
#[allow(clippy::too_many_arguments)]
pub fn apply(
    settings: &Settings,
    writer: &Link,
    key: &str,
    records: &[Value],
    state: &Value,
    timeout_s: i64,
    target: Option<&Target>,
    verify_before: bool,
) -> std::result::Result<Value, ApplyError> {
    let refused = ApplyError::Refused;
    let folder = root_path(settings).join("hydra").join("requests");
    std::fs::create_dir_all(&folder).map_err(|e| refused(e.into()))?;
    let batch = folder.join(format!("overlays-{}.json", random_hex(16)));
    let mut sent = Vec::with_capacity(records.len());
    for record in records {
        let mut item = match target {
            Some(target) => replayable(settings, target, record).map_err(refused)?,
            None => json!({"id": record["id"], "address": record["address"], "options": record["options"]}),
        };
        if verify_before
            && let Some(effects) = record.get("effects").filter(|e| truthy(e))
            && let Some(map) = item.as_object_mut()
        {
            map.insert("effects".into(), effects.clone());
        }
        sent.push(item);
    }
    let mut document = Map::new();
    document.insert("edits".into(), Value::Array(sent));
    document.insert("state".into(), state.clone());
    if verify_before {
        document.insert("verify_before".into(), json!(true));
    }
    std::fs::write(&batch, hy_views::settle::py_dumps(&Value::Object(document))).map_err(|e| refused(e.into()))?;
    let mut body = request("apply_overlays", timeout_s);
    body.insert("edits_file".into(), json!(batch.to_string_lossy()));
    let answer = script(settings, writer, key, &body, timeout_s, APPLY_WAIT_MS);
    let _ = std::fs::remove_file(&batch);
    let (response, raw) = answer.map_err(refused)?;
    let mode = raw.get("mode").and_then(Value::as_str).unwrap_or("None");
    if mode != "owner" {
        return Err(refused(Error::Runtime(format!("overlay apply ran {mode}, not as the working copy's writer; nothing recorded"))));
    }
    if !response.get("ok").is_some_and(truthy) {
        let error = response.get("error").map_or_else(|| "None".to_string(), |e| e.as_str().map_or_else(|| e.to_string(), str::to_string));
        if let Some(detail) = response.get("verify_mismatch").filter(|d| truthy(d)) {
            return Err(ApplyError::Mismatch { message: format!("overlay apply refused: {error}"), detail: detail.clone() });
        }
        return Err(refused(Error::value(format!("overlay apply refused: {error}"))));
    }
    Ok(response)
}

/// `workcopy.probe`: the current value of each (subject, field), read-only. A pair the engine cannot probe maps to null.
pub fn probe(
    settings: &Settings,
    link: &Link,
    key: &str,
    pairs: &[(String, String)],
    timeout_s: i64,
) -> Result<HashMap<(String, String), Value>> {
    let mut found = HashMap::new();
    for chunk in pairs.chunks(2000) {
        let mut body = request("annotation_probe", timeout_s);
        let probes: Vec<Value> = chunk.iter().map(|(subject, field)| json!({"subject": subject, "field": field})).collect();
        body.insert("options".into(), json!({"probes": probes}));
        let (response, _) = script(settings, link, key, &body, timeout_s, 0)?;
        if !response.get("ok").is_some_and(truthy) {
            let error =
                response.get("error").map_or_else(|| "None".to_string(), |e| e.as_str().map_or_else(|| e.to_string(), str::to_string));
            return Err(Error::value(format!("annotation probe refused: {error}")));
        }
        for row in response.get("values").and_then(Value::as_array).into_iter().flatten() {
            let pair = (row["subject"].as_str().unwrap_or_default().to_string(), row["field"].as_str().unwrap_or_default().to_string());
            found.insert(pair, row.get("value").cloned().unwrap_or(Value::Null));
        }
    }
    Ok(found)
}

/// `workcopy._marker`: the overlay state the program object holds now.
pub fn marker(settings: &Settings, link: &Link, key: &str) -> Result<Option<Value>> {
    let (response, _) = script(settings, link, key, &request("overlay_state", 10), 10, 0)?;
    match response.get("overlay_state").and_then(Value::as_str).filter(|t| !t.is_empty()) {
        Some(text) => Ok(Some(serde_json::from_str(text).map_err(|e| Error::value(e.to_string()))?)),
        None => Ok(None),
    }
}

/// `integrity.project_folder`.
#[must_use]
pub fn project_folder(path: &str) -> PathBuf {
    let path = Path::new(path);
    match path.extension().and_then(|e| e.to_str()) {
        Some("gpr" | "rep") => path.parent().unwrap_or(Path::new("")).to_path_buf(),
        _ => path.to_path_buf(),
    }
}

/// `integrity.scan`.
pub fn scan(path: &str) -> Result<Value> {
    hy_engine::integrity::scan(&project_folder(path)).map_err(|e| Error::Runtime(format!("{e:?}")))
}

/// `integrity.is_sealed`.
fn is_sealed(folder: &Path) -> bool {
    if folder.join("SEALED.json").is_file() {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(folder) else {
        return false;
    };
    entries.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".fork.json")).any(|e| {
        std::fs::read(e.path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|record| record.get("state").and_then(Value::as_str) == Some("complete"))
    })
}

/// `integrity.CorruptNewest` (a `ValueError`) carries the report; everything else is an ordinary error.
pub struct Corrupt {
    pub message: String,
    pub report: Value,
}

/// `integrity.check_fork` of a disposable fork: a damaged newest version is moved aside, never deleted.
pub fn check_fork(gpr: &str) -> std::result::Result<Value, Corrupt> {
    let corrupt = |message: String, report: Value| Corrupt { message, report };
    let before = scan(gpr).map_err(|e| corrupt(e.to_string(), Value::Null))?;
    if before["ok"] == true {
        return Ok(json!({"ok": true, "moved": []}));
    }
    let folder = project_folder(gpr);
    let invalid = before["newest_invalid"].as_array().cloned().unwrap_or_default();
    if is_sealed(&folder) {
        return Err(corrupt(
            format!(
                "{} database(s) of {} have a newest version without a valid header; this project is sealed or published, so it was not touched",
                invalid.len(),
                folder.display()
            ),
            before,
        ));
    }
    if before["usable"] != true {
        return Err(corrupt(format!("a database of {} has no version with a valid header; nothing was moved", folder.display()), before));
    }
    let name = folder.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let quarantine = folder.join(format!("{name}.quarantine"));
    let stamp = (now_f64() * 1000.0) as i64;
    let mut moved = Vec::new();
    for item in &invalid {
        let database = Path::new(item["database"].as_str().unwrap_or_default());
        let file = item["file"].as_str().unwrap_or_default();
        let source = database.join(file);
        let mut destination = quarantine.join(database.file_name().unwrap_or_default()).join(file);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).map_err(|e| corrupt(e.to_string(), before.clone()))?;
        }
        if destination.exists() {
            destination = destination.with_file_name(format!("{file}.{stamp}"));
        }
        std::fs::rename(&source, &destination).map_err(|e| corrupt(e.to_string(), before.clone()))?;
        moved.push(
            json!({"file": file, "database": item["database"], "to": destination.to_string_lossy(), "restored": item["previous_valid"]}),
        );
    }
    let record = json!({"at": now_f64(), "moved": moved});
    hy_core::fsio::atomic_write(&quarantine.join(format!("quarantine-{stamp}.json")), record.to_string().as_bytes())
        .map_err(|e| corrupt(e.to_string(), before.clone()))?;
    let after = scan(gpr).map_err(|e| corrupt(e.to_string(), before.clone()))?;
    Ok(json!({"ok": after["ok"], "moved": moved}))
}

fn fork_fields(settings: &Settings, project: &str, destination: &Path, purpose: Option<&str>) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("project".into(), json!(project));
    fields.insert("path".into(), json!(destination.to_string_lossy()));
    fields.insert("writable".into(), json!(true));
    let mode = settings.get("fork_mode").map_or_else(|| "auto".to_string(), |v| v.as_str().map_or_else(|| v.to_string(), str::to_string));
    fields.insert("mode".into(), json!(mode));
    fields.insert("maxCopyMb".into(), settings.get("fork_max_copy_mb").and_then(Value::as_i64).map_or_else(|| json!(8192), |n| json!(n)));
    if let Some(purpose) = purpose {
        fields.insert("purpose".into(), json!(purpose));
    }
    fields
}

/// `fork_project` of PROJECT into DESTINATION.
pub fn fork_project(
    link: &Link,
    settings: &Settings,
    project: &str,
    destination: &Path,
    purpose: Option<&str>,
) -> std::result::Result<Value, EngineError> {
    link.call("fork_project", &fork_fields(settings, project, destination, purpose))
}

/// Wall-clock milliseconds per phase of one sync (`last_sync.phases_ms`).
#[derive(Default)]
struct Phases {
    master_open: f64,
    fork: f64,
    copy: f64,
    base_upgrade: f64,
    open: f64,
    replay: f64,
}

fn ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

impl Phases {
    fn report(&self, total: f64) -> Value {
        let n = |x: f64| x.round() as i64;
        json!({"master_open": n(self.master_open), "fork": n(self.fork), "copy": n(self.copy), "base_upgrade": n(self.base_upgrade),
               "open": n(self.open), "replay": n(self.replay), "total": n(total * 1000.0)})
    }
}

fn fork(
    settings: &Settings,
    writer: &Link,
    target: &Target,
    source: &str,
    prefix: &str,
    phases: &mut Phases,
    parent: Option<&Path>,
) -> Result<Value> {
    let folder = parent.map_or_else(|| directory(settings, target), Path::to_path_buf);
    std::fs::create_dir_all(&folder)?;
    let destination = folder.join(format!("{prefix}{}", random_hex(5)));
    let started = Instant::now();
    let forked = fork_project(writer, settings, source, &destination, None).map_err(engine_err)?;
    phases.fork += ms(started);
    phases.copy += forked.get("copyMs").and_then(Value::as_f64).unwrap_or(0.0);
    Ok(forked)
}

/// `workcopy.engine_release`.
fn engine_release(link: &Link) -> Value {
    let Ok(hello) = link.hello() else {
        return Value::Null;
    };
    let mut release = Map::new();
    for key in ["hydraVersion", "ghidraVersion"] {
        if let Some(value) = hello.get(key).filter(|v| truthy(v)) {
            release.insert(key.into(), value.clone());
        }
    }
    if release.is_empty() { Value::Null } else { Value::Object(release) }
}

fn fork_row(forked: &Value) -> Value {
    let mut row = Map::new();
    for key in ["method", "cloned", "bytes", "copyMs"] {
        row.insert(key.into(), forked.get(key).cloned().unwrap_or(Value::Null));
    }
    Value::Object(row)
}

fn read_record(path: &Path) -> Value {
    hy_core::sealed::read_sealed_info(path, &hy_core::sealed::ReadOptions::default(), Some(json!({}))).map_or_else(|_| json!({}), |r| r.0)
}

/// `workcopy._base_ready`: the base built in FOLDER, or `None` while it has no completion marker.
fn base_ready(folder: &Path) -> Option<Value> {
    let record = read_record(&folder.join("COMPLETE.json"));
    let gpr = record.get("gpr").and_then(Value::as_str).filter(|g| !g.is_empty())?;
    (Path::new(gpr).is_file() && scan(gpr).is_ok_and(|report| report["ok"] == true)).then_some(record.clone())
}

#[allow(clippy::too_many_arguments)]
fn build_base(
    settings: &Settings,
    writer: &Link,
    target: &Target,
    master: &Value,
    release: &Value,
    key: &str,
    folder: &Path,
    phases: &mut Phases,
    binding: Option<&Value>,
) -> Result<Value> {
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("base-") {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    let started = Instant::now();
    let source = master["id"].as_str().unwrap_or_default();
    let forked = fork(settings, writer, target, source, "base-", phases, Some(folder))?;
    let upgrading = Instant::now();
    let gpr = forked["gpr"].as_str().unwrap_or_default().to_string();
    let project = forked.get("project").cloned().unwrap_or(Value::Null);
    let upgrade = || -> Result<(bool, bool)> {
        let options = OpenOptions {
            writable: true,
            upgrade: true,
            refresh: true,
            project: project.as_str().map(str::to_string),
            ..OpenOptions::default()
        };
        let program = open_program(writer, &gpr, target, &options)?;
        let mut upgraded = writer.ask("info", &[("program", json!(program.key))]).map_err(engine_err)?.get("changed").is_some_and(truthy);
        let mut cleared = false;
        if marker(settings, writer, &program.key)?.is_some_and(|m| truthy(&m)) {
            apply(settings, writer, &program.key, &[], &Value::Null, 120, None, false)?;
            cleared = true;
            upgraded = true;
        }
        if upgraded {
            writer
                .ask(
                    "save",
                    &[
                        ("program", json!(program.key)),
                        ("comment", json!("RusticRE base: current database format")),
                        ("wait", json!(SAVE_WAIT_MS)),
                    ],
                )
                .map_err(engine_err)?;
        }
        writer.ask("close_project", &[("project", project.clone())]).map_err(engine_err)?;
        Ok((upgraded, cleared))
    };
    let (upgraded, cleared) = match upgrade() {
        Ok(done) => done,
        Err(error) => {
            let _ = writer.ask("close_project", &[("project", project.clone()), ("discard", json!(true))]);
            if let Some(parent) = Path::new(&gpr).parent() {
                let _ = std::fs::remove_dir_all(parent);
            }
            return Err(error);
        }
    };
    phases.base_upgrade += ms(upgrading);
    let default = hy_views::store::default_base();
    let binding = binding.unwrap_or(&default);
    let record = json!({
        "gpr": gpr, "key": key, "lineage": binding.get("lineage").cloned().unwrap_or(json!("")),
        "generation": binding.get("generation").cloned().unwrap_or(json!(0)),
        "master_revision": master.get("revision").cloned().unwrap_or(Value::Null), "engine": release,
        "upgraded": upgraded, "marker_cleared": cleared, "seconds": seconds_since(started),
        "fork": fork_row(&forked), "built_at": now_f64(),
    });
    hy_core::sealed::write_sealed_default(&folder.join("COMPLETE.json"), &record)?;
    Ok(record)
}

/// `workcopy._base`: the master in the engine's current format, once per base key for every view and every process.
fn base(
    settings: &Settings,
    writer: &Link,
    target: &Target,
    master: &Value,
    store_base: Option<&Value>,
    phases: &mut Phases,
    wait_s: f64,
) -> Result<Value> {
    let release = engine_release(writer);
    let revision = master.get("revision").cloned().unwrap_or(Value::Null);
    let key = base_key(target, store_base, &revision, &release);
    let root = bases_root(settings, Some(target));
    let folder = root.join(&key);
    if let Some(ready) = base_ready(&folder) {
        return Ok(ready);
    }
    std::fs::create_dir_all(&root)?;
    let lease_path = root.join(format!("{key}.lock"));
    let mut lease = LaneLock::new(lease_path.clone());
    let complete = folder.join("COMPLETE.json");
    let started = Instant::now();
    let mut delay = 0.002_f64;
    loop {
        if lease.acquire() {
            let built = match base_ready(&folder) {
                Some(ready) => Ok(ready),
                None => build_base(settings, writer, target, master, &release, &key, &folder, phases, store_base),
            };
            lease.release();
            return built;
        }
        std::thread::sleep(Duration::from_secs_f64(delay));
        delay = (delay * 1.5).min(0.05);
        if complete.is_file()
            && let Some(ready) = base_ready(&folder)
        {
            return Ok(ready);
        }
        let waited = started.elapsed().as_secs_f64();
        if waited >= wait_s {
            let mut busy = hy_core::Error::lock_busy("shared base", &lease_path, waited);
            if let hy_core::Error::LockBusy { retry_after_ms, .. } = &mut busy {
                *retry_after_ms = 2000;
            }
            return Err(Error::Core(busy));
        }
    }
}

/// `workcopy.warm_base`: best effort, because a base is a cache and the first sync that needs it builds it.
pub fn warm_base(settings: &Settings, writer: &Link, target: &Target, master_gpr: &str, lineage_id: &str, generation: i64) {
    let Ok(opened) = writer.ask("open_project", &[("path", json!(master_gpr))]) else {
        return;
    };
    let master = json!({"id": opened.get("id"), "revision": opened.get("revision")});
    let binding = json!({"lineage": lineage_id, "generation": generation});
    let _ = base(settings, writer, target, &master, Some(&binding), &mut Phases::default(), 2.0);
}

fn resolved_lower(path: &str) -> String {
    norm(path)
}

/// `workcopy._retire`: remove old working copies the engine no longer has open; keep the rest for a later sync.
fn retire_gprs(link: &Link, gprs: &[String]) -> Vec<String> {
    if gprs.is_empty() {
        return Vec::new();
    }
    let Ok(status) = link.ask("status", &[]) else {
        return retire(gprs, None);
    };
    let open: Vec<String> = status
        .get("projects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| p.get("gpr").and_then(Value::as_str).map(str::to_string))
        .collect();
    retire(gprs, Some(&open))
}

/// The view machinery's engine side in one process: the connections, and the reader rows it may have to close.
#[derive(Clone, Default)]
pub struct Copies {
    pub readers: Option<ReaderHook>,
}

impl Copies {
    fn close_reader_rows(&self, settings: &Settings, wanted: &[String]) {
        if let Some(hook) = &self.readers {
            hook(wanted);
        }
        let reader = Link::reader(settings);
        if !reader.connected() {
            return;
        }
        let wanted: BTreeSet<String> = wanted.iter().map(|g| resolved_lower(g)).collect();
        let mut seen = BTreeSet::new();
        for row in rows_of(&reader) {
            if row.mode.as_str() != Some("read_only") || !wanted.contains(&resolved_lower(&row.gpr)) || !seen.insert(row.key.clone()) {
                continue;
            }
            match reader.ask("close_program", &[("program", json!(row.key))]) {
                Err(error) if !GONE.contains(&error.code.as_str()) => {}
                _ => drop_row(&reader, &row.key),
            }
        }
    }

    /// `workcopy.discard_forks`: close each working copy in GPRS in the daemon and discard the edits it holds unsaved. The
    /// view's writer lane joins the copy as a writer, which adopts the orphaned work, and closes it with discard. The caller
    /// holds the view lock.
    pub fn discard_forks(&self, settings: &Settings, target: &Target, gprs: &[String], writer: Option<&Link>) -> Value {
        let mut closed = Vec::new();
        let mut projects = Vec::new();
        let mut failed: Vec<Value> = Vec::new();
        let mut wanted: Vec<(String, String)> = Vec::new();
        for gpr in gprs.iter().filter(|g| !g.is_empty()) {
            let key = resolved_lower(gpr);
            match wanted.iter_mut().find(|(k, _)| *k == key) {
                Some(slot) => slot.1 = gpr.clone(),
                None => wanted.push((key, gpr.clone())),
            }
        }
        if wanted.is_empty() {
            return json!({"closed": [], "projects": [], "failed": []});
        }
        let names: Vec<String> = wanted.iter().map(|(_, g)| g.clone()).collect();
        self.close_reader_rows(settings, &names);
        let key = target.get("key").and_then(Value::as_str).unwrap_or_default().to_string();
        let own;
        let link = match writer {
            Some(link) => link,
            None => {
                own = Link::writer(settings, &key, true);
                &own
            }
        };
        let finish = |done: Value| {
            if writer.is_none() {
                link.reset();
                forget(link);
            }
            done
        };
        let status = match link.ask("status", &[]) {
            Ok(status) => status,
            Err(error) => {
                let rows: Vec<Value> = names
                    .iter()
                    .map(|gpr| json!({"gpr": gpr, "error": error.code, "message": error.text.chars().take(300).collect::<String>()}))
                    .collect();
                return finish(json!({"closed": [], "projects": [], "failed": rows}));
            }
        };
        let mut open_now = HashMap::new();
        for item in status.get("projects").and_then(Value::as_array).into_iter().flatten() {
            if let (Some(gpr), Some(id)) =
                (item.get("gpr").and_then(Value::as_str).filter(|g| !g.is_empty()), item.get("id").filter(|i| truthy(i)))
            {
                open_now.insert(resolved_lower(gpr), id.clone());
            }
        }
        let unsaved: Option<Vec<Value>> = status.get("programs").and_then(Value::as_array).map(|rows| {
            rows.iter()
                .filter(|r| r.get("unsavedEdits").and_then(Value::as_f64).unwrap_or(0.0) > 0.0)
                .map(|r| r.get("project").cloned().unwrap_or(Value::Null))
                .collect()
        });
        let program = target.get("program").cloned().unwrap_or(Value::Null);
        for (norm_key, gpr) in &wanted {
            let Some(id) = open_now.get(norm_key) else {
                continue;
            };
            if unsaved.as_ref().is_some_and(|list| !list.contains(id)) {
                continue;
            }
            let row =
                |error: &EngineError| json!({"gpr": gpr, "error": error.code, "message": error.text.chars().take(300).collect::<String>()});
            let opened =
                match link.ask("open_project", &[("path", json!(gpr)), ("writable", json!(true)), ("wait", json!(DISCARD_WAIT_MS))]) {
                    Ok(opened) => opened,
                    Err(error) => {
                        if !GONE.contains(&error.code.as_str()) {
                            failed.push(row(&error));
                        }
                        continue;
                    }
                };
            let project = opened.get("id").cloned().unwrap_or(Value::Null);
            let joined = match link.ask(
                "open_program",
                &[
                    ("project", project.clone()),
                    ("path", program.clone()),
                    ("writable", json!(true)),
                    ("share", json!(true)),
                    ("upgrade", json!(true)),
                    ("wait", json!(DISCARD_WAIT_MS)),
                ],
            ) {
                Ok(_) => true,
                Err(error) => {
                    let gone = GONE.contains(&error.code.as_str());
                    if !gone {
                        failed.push(row(&error));
                    }
                    gone
                }
            };
            if let Err(error) =
                link.ask("close_project", &[("project", project.clone()), ("discard", json!(true)), ("wait", json!(DISCARD_WAIT_MS))])
                && !GONE.contains(&error.code.as_str())
            {
                if joined {
                    failed.push(row(&error));
                }
                continue;
            }
            if joined {
                closed.push(json!(gpr));
                projects.push(project);
            }
        }
        finish(json!({"closed": closed, "projects": projects, "failed": failed}))
    }

    /// `workcopy.retire_copies`: close every working copy of the view except KEEP. The caller holds the view lock.
    pub fn retire_copies(&self, settings: &Settings, target: &Target, keep: &[String]) -> Result<Value> {
        let gone = superseded_forks(settings, target, keep, &[])?;
        if gone.is_empty() {
            return Ok(json!({"closed": [], "projects": [], "failed": []}));
        }
        // A test stops a settling publish worker here: the agent has its outcome, and the writer link below may find no daemon.
        hy_core::fault::fault("publish.before_retire")?;
        let key = target.get("key").and_then(Value::as_str).unwrap_or_default();
        let writer = Link::writer(settings, key, true);
        let done = self.discard_forks(settings, target, &gone, Some(&writer));
        let retired = retire_gprs(&writer, &gone);
        writer.reset();
        forget(&writer);
        forget_current(settings, target, &gone, Some(&retired))?;
        Ok(done)
    }

    /// `workcopy._sync`: bring the working copy to the store (plus EXTRA, the records being added). The caller holds the view
    /// lock. Changes stay in the daemon after this connection leaves; nothing saves them, and the store is the record.
    pub fn sync(
        &self,
        settings: &Settings,
        target: &Target,
        store: &Store,
        timeout_s: i64,
        extra: Option<&[Value]>,
        sweep: bool,
    ) -> Result<Value> {
        let key = target.get("key").and_then(Value::as_str).unwrap_or_default();
        let writer = Link::writer(settings, key, true);
        let mut created: Option<String> = None;
        let result = self.sync_with(&writer, settings, target, store, timeout_s, extra, sweep, &mut created);
        if result.is_err()
            && let Some(copy) = created
        {
            // named by no state file and holding a partial replay: nothing will read it
            self.discard_forks(settings, target, std::slice::from_ref(&copy), Some(&writer));
            retire_gprs(&writer, std::slice::from_ref(&copy));
        }
        writer.reset();
        forget(&writer);
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn sync_with(
        &self,
        writer: &Link,
        settings: &Settings,
        target: &Target,
        store: &Store,
        timeout_s: i64,
        extra: Option<&[Value]>,
        sweep: bool,
        created: &mut Option<String>,
    ) -> Result<Value> {
        let extra_records = extra.unwrap_or_default();
        let mut records = pending_of(store);
        records.extend_from_slice(extra_records);
        let mut future = store.clone();
        let revision = store.get("revision").and_then(Value::as_i64).unwrap_or(0) + extra_records.len() as i64;
        future.insert("revision".into(), json!(revision));
        let mut edits = store.get("edits").and_then(Value::as_array).cloned().unwrap_or_default();
        edits.extend_from_slice(extra_records);
        future.insert("edits".into(), Value::Array(edits));
        let wanted = state_of(&future);
        let wanted_text = state_text(&wanted);
        let current = working_state(settings, target)?;
        let started = Instant::now();
        let mut phases = Phases::default();
        let opening = Instant::now();
        let master_gpr = hy_views::workcopy::base_master_gpr(settings, target, store)?;
        let master = writer.ask("open_project", &[("path", json!(master_gpr))]).map_err(engine_err)?;
        phases.master_open += ms(opening);
        let mut how = Map::new();
        how.insert("rebuilt".into(), json!(false));
        let fork_gpr = current.get("fork_gpr").and_then(Value::as_str).unwrap_or_default().to_string();
        let same_revision = current.get("master_revision").unwrap_or(&Value::Null) == master.get("revision").unwrap_or(&Value::Null);
        let mut reusable = Path::new(&fork_gpr).is_file() && same_revision;
        if reusable {
            match check_fork(&fork_gpr) {
                Ok(checked) => {
                    if checked["moved"].as_array().is_some_and(|m| !m.is_empty()) {
                        how.insert("integrity".into(), checked);
                    }
                }
                Err(damaged) => {
                    how.insert("integrity".into(), json!({"ok": false, "dropped": fork_gpr, "report": damaged.report["newest_invalid"]}));
                    reusable = false;
                }
            }
        }
        let refresh_writable = OpenOptions { writable: true, upgrade: true, refresh: true, ..OpenOptions::default() };
        let mut program: Option<Row> = None;
        let mut pending: Vec<Value> = Vec::new();
        let mut gpr = fork_gpr.clone();
        if reusable {
            let opening = Instant::now();
            let opened = open_program(writer, &fork_gpr, target, &refresh_writable)?;
            phases.open += ms(opening);
            let opening = Instant::now();
            let held_marker = marker(settings, writer, &opened.key)?;
            let mut held = prefix_matches(&records, held_marker.as_ref(), Some(&wanted));
            let empty_marker = held_marker.as_ref().is_none_or(|m| !truthy(m));
            if held.is_some() && empty_marker && !same_base(current.get("base"), &wanted["base"]) {
                held = None;
            }
            phases.replay += ms(opening);
            if let Some(held) = held {
                pending = records[held..].to_vec();
                program = Some(opened);
            }
        }
        let mut base_record = current.get("base").filter(|b| truthy(b)).cloned().unwrap_or_else(|| json!({}));
        let program = match program {
            Some(program) => program,
            None => {
                base_record = base(settings, writer, target, &master, store.get("base"), &mut phases, BASE_WAIT_S)?;
                let source = base_record["gpr"].as_str().unwrap_or_default().to_string();
                let forked = fork(settings, writer, target, &source, "w-", &mut phases, None)?;
                gpr = forked["gpr"].as_str().unwrap_or_default().to_string();
                *created = Some(gpr.clone());
                how.insert("rebuilt".into(), json!(true));
                how.insert("fork".into(), fork_row(&forked));
                let opening = Instant::now();
                let opened = open_program(writer, &gpr, target, &refresh_writable)?;
                phases.open += ms(opening);
                pending.clone_from(&records);
                opened
            }
        };
        let mut applied = None;
        if !pending.is_empty() || Some(wanted_text.as_str()) != current.get("state").and_then(Value::as_str) {
            let opening = Instant::now();
            applied = Some(apply(settings, writer, &program.key, &pending, &wanted, timeout_s, Some(target), false)?);
            phases.replay += ms(opening);
        }
        let mut retired: Vec<String> =
            current.get("retired").and_then(Value::as_array).into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
        if !fork_gpr.is_empty() && fork_gpr != gpr && !retired.contains(&fork_gpr) {
            retired.push(fork_gpr.clone());
        }
        if sweep {
            retired = superseded_forks(settings, target, std::slice::from_ref(&gpr), &retired)?;
        }
        if !retired.is_empty() {
            let discarded = self.discard_forks(settings, target, &retired, Some(writer));
            let closed = discarded["closed"].as_array().map_or(0, Vec::len);
            let failed = discarded["failed"].as_array().cloned().unwrap_or_default();
            if closed > 0 || !failed.is_empty() {
                let mut row = Map::new();
                row.insert("closed".into(), json!(closed));
                if !failed.is_empty() {
                    row.insert("failed".into(), json!(failed.iter().take(5).collect::<Vec<_>>()));
                }
                how.insert("discarded".into(), Value::Object(row));
            }
        }
        let report = applied.as_ref().filter(|_| !pending.is_empty()).and_then(|a| a.get("import_report")).filter(|r| truthy(r)).cloned();
        let mut last_sync = how;
        last_sync.insert("applied_now".into(), json!(pending.len()));
        last_sync.insert("seconds".into(), json!(seconds_since(started)));
        last_sync.insert("phases_ms".into(), phases.report(started.elapsed().as_secs_f64()));
        if let Some(report) = report {
            last_sync.insert("import_report".into(), report);
        }
        let mut state = Map::new();
        state.insert("fork_gpr".into(), json!(gpr));
        state.insert("master_revision".into(), master.get("revision").cloned().unwrap_or(Value::Null));
        state.insert("state".into(), json!(wanted_text));
        state.insert("base".into(), base_record);
        state.insert("edits".into(), json!(records.len()));
        state.insert("updated_at".into(), json!(now_f64()));
        state.insert("retired".into(), json!(retire_gprs(writer, &retired)));
        state.insert("last_sync".into(), Value::Object(last_sync));
        hy_core::sealed::write_sealed_default(&directory(settings, target).join("state.json"), &Value::Object(state.clone()))?;
        *created = None;
        if !extra_records.is_empty() {
            // what each added record changed and what was there before, as the engine saw it
            let added: BTreeSet<&str> = extra_records.iter().filter_map(|r| r.get("id").and_then(Value::as_str)).collect();
            let mut effects = Map::new();
            for item in applied.as_ref().and_then(|a| a.get("effects")).and_then(Value::as_array).into_iter().flatten() {
                let Some(id) = item.get("id").and_then(Value::as_str).filter(|i| added.contains(i)) else {
                    continue;
                };
                let rows = item.get("effects").filter(|e| !e.is_null()).and_then(Value::as_array).map(|list| {
                    Value::Array(
                        list.iter()
                            .map(|effect| {
                                let mut row = Map::new();
                                row.insert("before".into(), Value::Null);
                                row.insert("after".into(), Value::Null);
                                row.extend(effect.as_object().cloned().unwrap_or_default());
                                Value::Object(row)
                            })
                            .collect(),
                    )
                });
                effects.insert(id.to_string(), rows.unwrap_or(Value::Null));
            }
            state.insert("effects".into(), Value::Object(effects));
        }
        Ok(Value::Object(state))
    }

    /// `views._abandon_copy`: a rebuilt copy nothing will switch to, closed with discard. Best effort: a later sync finds it on
    /// disk and closes it then.
    pub fn abandon(&self, settings: &Settings, target: &Target, gpr: &str) {
        let copy = [gpr.to_string()];
        self.discard_and_retire(settings, target, &copy);
    }

    /// Close GPRS with discard on the view's writer and remove what the daemon let go of; returns what stays retired.
    pub fn discard_and_retire(&self, settings: &Settings, target: &Target, gprs: &[String]) -> Vec<String> {
        let key = target.get("key").and_then(Value::as_str).unwrap_or_default();
        let writer = Link::writer(settings, key, true);
        if !gprs.is_empty() {
            self.discard_forks(settings, target, gprs, Some(&writer));
        }
        let retired = retire_gprs(&writer, gprs);
        writer.reset();
        forget(&writer);
        retired
    }

    /// `workcopy.repair`: re-sync the working copy from the store, whatever its program holds now.
    pub fn repair(&self, settings: &Settings, target: &Target, timeout_s: i64) -> Result<Value> {
        hy_views::lifecycle::heal(settings, target)?;
        let _lock = view_lock(settings, target, None)?;
        let store = load_store(settings, target)?;
        self.sync(settings, target, &store, timeout_s, None, true)
    }

    /// `workcopy.release`'s discard half: close the view's copies and forget the ones the daemon let go of. A running sync of
    /// the view owns them instead.
    pub fn release(&self, settings: &Settings, target: &Target, start: bool) -> Result<Vec<Value>> {
        let state = working_state(settings, target)?;
        let mut forks: Vec<String> = Vec::new();
        forks.extend(state.get("fork_gpr").and_then(Value::as_str).map(str::to_string));
        forks.extend(state.get("retired").and_then(Value::as_array).into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)));
        for path in forks_on_disk(settings, target) {
            let shown = hy_views::workcopy::shown(&path);
            if !forks.contains(&shown) {
                forks.push(shown);
            }
        }
        if forks.is_empty() {
            return Ok(Vec::new());
        }
        let lock = directory(settings, target).join(".view.lock");
        let Ok(_guard) = locked(&lock, DISCARD_LOCK_S, "working copy") else {
            return Ok(Vec::new());
        };
        let key = target.get("key").and_then(Value::as_str).unwrap_or_default();
        let writer = Link::writer(settings, key, start);
        let done = self.discard_forks(settings, target, &forks, Some(&writer));
        let closed: Vec<String> = done["closed"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
        let still = still_open(&writer, &closed);
        writer.reset();
        forget(&writer);
        forget_current(settings, target, &still, None)?;
        if done["failed"].as_array().is_some_and(|f| !f.is_empty()) {
            return Err(Error::Runtime(json!({"error": "release_failed", "failed": done["failed"]}).to_string()));
        }
        Ok(done["projects"].as_array().cloned().unwrap_or_default())
    }

    /// `workcopy.view_folders`, for callers that sweep rows under them.
    #[must_use]
    pub fn folders(&self, settings: &Settings, target: &Target) -> Vec<PathBuf> {
        view_folders(settings, target)
    }
}

/// `workcopy._still_open`: the GPRS whose program the daemon still holds after a discard. Unknown counts as held.
fn still_open(link: &Link, gprs: &[String]) -> Vec<String> {
    if gprs.is_empty() {
        return Vec::new();
    }
    let Ok(status) = link.ask("status", &[]) else {
        return gprs.to_vec();
    };
    let Some(programs) = status.get("programs").and_then(Value::as_array) else {
        return gprs.to_vec();
    };
    let by_id: BTreeMap<String, String> = status
        .get("projects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p.get("id")?.to_string(), resolved_lower(p.get("gpr")?.as_str()?))))
        .collect();
    let held: BTreeSet<String> = programs
        .iter()
        .filter(|row| {
            row.get("users").is_some_and(truthy)
                || row.get("writers").is_some_and(truthy)
                || row.get("unsavedEdits").and_then(Value::as_f64).unwrap_or(0.0) > 0.0
        })
        .filter_map(|row| by_id.get(&row.get("project").unwrap_or(&Value::Null).to_string()).cloned())
        .collect();
    gprs.iter().filter(|gpr| held.contains(&resolved_lower(gpr))).cloned().collect()
}
