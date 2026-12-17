//! `api._workflow` for `prepare`, `job` and `backend`, and `environment.daemon_status`: the replies, in Python's bytes.

use hy_engine::api;
use hy_engine::pytext::{self, Dumps};
use hy_query::session::Engine as EngineClient;
use hy_store::backups::{self, BackupEngine, EngineFailure};
use hy_store::config::{self, py_str, py_truthy};
use hy_store::lineage::{self, Error as LineageFailure};
use serde_json::{Map, Value, json};

use crate::backends::{inspect, require_native_client, resolved};
use crate::connection::{self, Engine};
use crate::doctor;
use crate::fail::Fail;
use crate::jobs;
use crate::preparation::{self, Launcher, reader_engine};
use crate::targets::{self, AdoptRequest};

type Res<T> = Result<T, Fail>;

/// `str(args.get(key) or "")`.
fn text(args: &Map<String, Value>, key: &str) -> String {
    args.get(key).filter(|value| py_truthy(value)).map(py_str).unwrap_or_default()
}

fn shown(value: &Value) -> String {
    pytext::dumps(value, Dumps::Indent2)
}

fn shown_record(record: Map<String, Value>) -> String {
    shown(&Value::Object(record))
}

/// `api.catalog()`.
fn catalog() -> Value {
    json!({"epoch": api::catalog().epoch, "hash": api::default_catalog_hash()})
}

/// `api._with_next`: a prepare job's record with the call to make next.
fn with_next(mut record: Map<String, Value>) -> Map<String, Value> {
    let kind = record.get("kind").and_then(Value::as_str);
    if kind != Some("prepare") {
        return record;
    }
    let target = record.get("target").filter(|value| py_truthy(value)).cloned();
    let query = |target: &Value| json!({"tool": "ghidra_query", "arguments": {"target": target, "action": "functions"}});
    if record.get("reused").is_some_and(py_truthy)
        && let Some(target) = &target
    {
        record.insert("next".to_owned(), query(target));
        return record;
    }
    let Some(job) = record.get("job_id").filter(|value| py_truthy(value)).cloned() else {
        return record;
    };
    match record.get("state").and_then(Value::as_str) {
        Some("queued" | "running" | "cancelling" | "starting") => {
            record.insert("next".to_owned(), json!({"tool": "job", "arguments": {"id": job}}));
        }
        Some("done") => {
            if let Some(target) = &target {
                record.insert("next".to_owned(), query(target));
            }
        }
        _ => {}
    }
    record
}

/// The whole call goes to Python when what is installed speaks another client library: the worker could not talk to it.
fn require_speakable(settings: &Value) -> Res<()> {
    let report = inspect(settings)?;
    let Some(client) = report["client"]["path"].as_str() else { return Ok(()) };
    let mut named = settings.as_object().cloned().unwrap_or_default();
    named.insert("hydra_client".to_owned(), json!(client));
    require_native_client(&Value::Object(named))
}

/// `prepare`: plan, start or adopt.
///
/// # Errors
/// The exception Python raises; [`Fail::Delegate`] for what only Python answers.
pub fn prepare(args: &Map<String, Value>, launcher: &dyn Launcher) -> Res<String> {
    let settings = config::load()?;
    let action = match args.get("action").map_or(Some("start"), Value::as_str) {
        Some(action @ ("plan" | "start" | "adopt")) => action,
        _ => return Err(Fail::value("prepare action must be plan, start or adopt")),
    };
    if action == "adopt" {
        let request = AdoptRequest {
            path: text(args, "path"),
            exe: text(args, "exe"),
            expected: text(args, "sha256"),
            program: text(args, "program"),
            target: text(args, "target"),
        };
        return Ok(shown(&preparation::adopt(&settings, &request)?));
    }
    if !args.get("exe").is_some_and(py_truthy) {
        return Err(Fail::value(format!("prepare {action} requires exe")));
    }
    let install = match args.get("install") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(Fail::value("install must be a boolean")),
    };
    let exe = text(args, "exe");
    let target = text(args, "target");
    let timeout = match args.get("timeout_s") {
        None => 3600,
        Some(value) => pytext::py_int_value(value)?,
    };
    if action == "plan" {
        let Value::Object(planned) = preparation::plan(&settings, &exe, &target, timeout, install)? else {
            return Err(Fail::delegate("a plan that is not an object"));
        };
        return Ok(shown_record(with_next(planned)));
    }
    require_speakable(&settings)?;
    Ok(shown_record(with_next(preparation::prepare(&settings, &exe, &target, timeout, install, launcher)?)))
}

/// `job`: status, cancel and the listing that `options` filters.
///
/// # Errors
/// The exception Python raises; [`Fail::Delegate`] for what only Python answers.
pub fn job(args: &Map<String, Value>) -> Res<String> {
    let settings = config::load()?;
    let options = api::options_bag(args)?;
    if !options.is_empty() {
        return jobs::filtered(&settings, &options, args);
    }
    let id = text(args, "id");
    let owner = text(args, "owner");
    let action = args.get("action").map_or(Some("status"), Value::as_str);
    if action == Some("cancel") {
        if id.is_empty() {
            return Err(Fail::value("job id is required for cancellation"));
        }
        let record = if id.starts_with("export-") {
            jobs::export_cancel(&settings, &id, &owner)?
        } else if id.starts_with("overlay-") {
            jobs::overlay_cancel(&settings, &id, &owner)?
        } else {
            preparation::cancel(&settings, &id, &owner)?
        };
        return Ok(shown_record(record));
    }
    if action != Some("status") {
        return Err(Fail::value("job action must be status or cancel"));
    }
    let limit = match args.get("limit") {
        None => 20,
        Some(value) => pytext::py_int_value(value)?,
    };
    if id.is_empty() {
        return jobs::listing(&settings, limit);
    }
    match api::job_kind(&id) {
        api::JobKind::Export => Ok(shown_record(jobs::export_status(&settings, &id)?)),
        api::JobKind::Decompile => Ok(shown(&jobs::decompile_status(&settings, &id)?)),
        api::JobKind::Overlay => Ok(shown_record(jobs::overlay_status(&settings, &id)?)),
        api::JobKind::Script => {
            if !api::script_job_id_ok(&id) {
                return Err(Fail::value("invalid script job id"));
            }
            let root = std::path::PathBuf::from(settings.get("root").map(py_str).unwrap_or_default());
            let record = config::read_json(&root.join("jobs").join(format!("{id}.json")))?;
            if record.is_empty() {
                return Err(Fail::value(format!("no script job {id}")));
            }
            Ok(shown_record(record))
        }
        api::JobKind::Install => {
            if !(1..=100).contains(&limit) {
                return Err(Fail::value("job limit must be 1..100"));
            }
            Ok(shown_record(with_next(preparation::status(&settings, &id)?)))
        }
    }
}

/// `hydra.Engine` as `backups.adopt_legacy` needs it.
struct BackupClient(Engine);

fn engine_failure(error: &hy_query::session::EngineError) -> EngineFailure {
    EngineFailure { code: error.code.clone(), message: error.text.clone() }
}

impl BackupEngine for BackupClient {
    fn call(&self, command: &str, fields: Value) -> Result<Value, EngineFailure> {
        let fields = fields.as_object().cloned().unwrap_or_default();
        self.0.call(command, &fields).map_err(|error| engine_failure(&error))
    }

    fn capabilities(&self) -> Result<Vec<String>, EngineFailure> {
        self.0
            .capabilities()
            .map(|found| found.keys().cloned().collect())
            .map_err(|error| EngineFailure { code: connection::CONNECT_FAILED.to_owned(), message: format!("{error:?}") })
    }

    fn hello(&self) -> Value {
        self.0.hello().map_or_else(|_| json!({}), Value::Object)
    }

    fn identity(&self) -> Value {
        connection::identity()
    }
}

/// `backups.handle`.
fn run_backups(options: &Map<String, Value>) -> Res<String> {
    let settings = resolved(&config::load()?)?;
    let op = api::backups_op(options)?;
    let payload = |error: &LineageFailure| match error {
        LineageFailure::Lineage(found) => Some(shown(&found.payload())),
        LineageFailure::Backup(found) => Some(shown(&found.payload())),
        _ => None,
    };
    let lineage_id = if let Some(id) = options.get("lineage").filter(|value| py_truthy(value)) {
        let id = py_str(id);
        if let Err(error) = lineage::lineage_dir(&settings, &id) {
            return payload(&error).map_or_else(|| Err(error.into()), Ok);
        }
        id
    } else {
        let Some(name) = options.get("target").filter(|value| py_truthy(value)) else {
            return Err(Fail::value("backups needs options.target (a target name) or options.lineage"));
        };
        let name = py_str(name);
        let found = targets::resolve(&settings, &name)?;
        match found.get("lineage").filter(|value| py_truthy(value)) {
            Some(link) => py_str(&link["id"]),
            None => {
                let refusal =
                    lineage::BackupError::new("no_lineage", format!("target {name} has no lineage yet: backups are made by a commit"));
                return Ok(shown(&refusal.payload()));
            }
        }
    };
    if op == "verify" {
        require_native_client(&settings)?;
    }
    let adopter = || -> Option<Box<dyn BackupEngine>> {
        reader_engine(&settings, "reader", true).ok().map(|engine| Box::new(BackupClient(engine)) as Box<dyn BackupEngine>)
    };
    match backups::run_op(&settings, &lineage_id, &Value::Object(options.clone()), &adopter) {
        Ok(result) => {
            let mut answer = Map::new();
            answer.insert("op".to_owned(), json!(op));
            if let Value::Object(result) = result {
                answer.extend(result);
            }
            Ok(shown_record(answer))
        }
        Err(error) => payload(&error).map_or_else(|| Err(error.into()), Ok),
    }
}

/// `environment.daemon_status`: the running daemon's summary plus the environment, never starting a daemon.
///
/// # Errors
/// [`Fail::Delegate`] for what only Python words.
pub fn daemon_status() -> Res<String> {
    let joined = (|| -> Res<Value> {
        let ready = resolved(&config::load()?)?;
        Ok(reader_engine(&ready, "reader", false)?.call("status", &Map::new())?)
    })();
    let mut summary = match joined {
        Ok(status) => summarise(&status),
        Err(Fail::Raise { message, .. }) => {
            // No daemon, or no engine installed: a result, not an error. Nothing was started. An engine that is still starting or
            // too busy to answer in time is not a missing one.
            let alive = config::load().ok().and_then(|found| resolved(&found).ok()).is_some_and(|ready| doctor::engine_is_alive(&ready));
            json!({"daemon": if alive { "no_answer" } else { "not_running" }, "reason": message, "started": false})
        }
        Err(delegate) => return Err(delegate),
    };
    let environment =
        hy_engine::environment::describe(&api::catalog().version).ok_or_else(|| Fail::delegate("a configuration only Python words"))?;
    let map = summary.as_object_mut().ok_or_else(|| Fail::delegate("not an object"))?;
    map.insert("catalog".to_owned(), catalog());
    map.insert("environment".to_owned(), environment);
    Ok(shown(&summary))
}

fn project_rows(status: &Value, list: &str, keys: &[&str], cap: usize) -> Value {
    let rows = status.get(list).and_then(Value::as_array).map_or_else(Vec::new, |items| {
        items
            .iter()
            .take(cap)
            .map(|item| {
                let row: Map<String, Value> =
                    keys.iter().map(|key| ((*key).to_owned(), item.get(*key).cloned().unwrap_or(Value::Null))).collect();
                Value::Object(row)
            })
            .collect()
    });
    Value::Array(rows)
}

fn summarise(status: &Value) -> Value {
    let mut summary = Map::new();
    for key in ["protocol", "hydraVersion", "ghidraVersion", "installId", "pid", "startedAt", "memory", "youAre"] {
        if let Some(value) = status.get(key) {
            summary.insert(key.to_owned(), value.clone());
        }
    }
    summary.insert("daemon".to_owned(), json!("running"));
    summary.insert(
        "projects".to_owned(),
        project_rows(status, "projects", &["id", "name", "gpr", "writable", "revision", "stale", "users"], 20),
    );
    summary.insert("programs".to_owned(), project_rows(status, "programs", &["key", "mode", "owner", "users", "busy"], 40));
    summary.insert("clients".to_owned(), project_rows(status, "clients", &["id", "name", "harness"], 40));
    summary.insert("imports".to_owned(), status.get("imports").cloned().unwrap_or(Value::Null));
    Value::Object(summary)
}

/// `backend`, all but `help`, which the host answers from its generated table.
///
/// # Errors
/// The exception Python raises; [`Fail::Delegate`] for what only Python answers (the runtime component's Frida).
pub fn backend(args: &Map<String, Value>, launcher: &dyn Launcher) -> Res<String> {
    let settings = config::load()?;
    let component = args
        .get("component")
        .map_or(Some("analysis"), Value::as_str)
        .filter(|component| matches!(*component, "analysis" | "runtime"))
        .ok_or_else(|| Fail::value("component must be analysis or runtime"))?;
    let options = api::options_bag(args)?;
    match args.get("action").map_or(Some("inspect"), Value::as_str) {
        Some("backups") => run_backups(&options),
        Some("doctor") => doctor::handle(&resolved(&settings)?, &options),
        Some("install") if component == "runtime" => Err(Fail::delegate("the runtime setup is Frida's")),
        Some("install") => {
            require_speakable(&settings)?;
            Ok(shown_record(preparation::start_install(&settings, component, launcher)?))
        }
        Some("status" | "stop") if component != "analysis" => Err(Fail::value("status/stop apply to the shared analysis engine")),
        Some("status") => daemon_status(),
        Some("stop") => {
            let ready = resolved(&settings)?;
            let force = args.get("force").is_some_and(py_truthy);
            let stopped = reader_engine(&ready, "reader", true)?.stop(force).map_err(|error| match error {
                hydra_client::error::Error::Launch(found) => Fail::raise("LaunchError", found.to_string()),
                // the engine's refusal (other clients connected): the daemon still runs, and who holds it is part of the answer
                hydra_client::error::Error::Session(found) if found.code == "conflict" => Fail::raise(
                    "EngineError",
                    format!("{found}; connected: {}", found.details.get("connected").cloned().unwrap_or(Value::Null)),
                ),
                other => Fail::raise("OSError", other.to_string()),
            })?;
            Ok(shown(&stopped))
        }
        Some("inspect") if component == "runtime" => Err(Fail::delegate("the runtime component's inspect needs Frida")),
        Some("inspect") => {
            let mut report = inspect(&settings)?;
            let map = report.as_object_mut().ok_or_else(|| Fail::delegate("not an object"))?;
            map.insert("catalog".to_owned(), catalog());
            let deprecated = config::deprecations();
            if !deprecated.is_empty() {
                map.insert("deprecated".to_owned(), Value::Array(deprecated));
            }
            Ok(shown(&report))
        }
        _ => Err(Fail::value("backend action must be inspect, install, status, stop, help, doctor or backups")),
    }
}
