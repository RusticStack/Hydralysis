//! `ghidra_run` without a Python worker (`userscripts.run`, `query.QueryRunner.program_for`, `workcopy.reader`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use hy_query::session::{EngineError, OpenOptions, Row};
use hy_store::config::write_json;
use hy_views::error::{Error, Result};
use hy_views::layout::{Settings, now_f64, root_path};
use hy_views::records::Who;
use hy_views::settle::{py_dumps, view_lock};
use hy_views::store::{Target, has_overlays, load_store, pending_of, state_of, state_text, with_view, working_state};
use hy_views::userscripts::{Refusal, check_options, choose, stage};
use hy_views::workcopy::{master_target, read_gpr, shown, view_exists};
use serde_json::{Map, Value, json};

use crate::copies::{Copies, engine_err, open_named, open_program, random_hex};
use crate::jobs;
use crate::link::{Link, NOT_CONNECTED, script_dirs};
use crate::targets;

/// What the MCP host does with a call.
pub enum RunOutcome {
    /// The reply text.
    Reply(String),
    /// `Type: message`, as the server words an exception.
    Refused(String),
    /// No daemon to join, and starting one takes the engine's Python launcher: a worker answers this call.
    Cold,
}

/// One `ghidra_run`, its arguments already plain.
pub struct RunCall {
    pub target: String,
    pub script: String,
    pub args: Vec<String>,
    pub timeout_s: i64,
    pub view: String,
    pub options: Map<String, Value>,
}

/// `_SCRIPT`: `[A-Za-z0-9_][A-Za-z0-9_.-]*\.(java|py)`.
fn simple_script_name(name: &str) -> bool {
    let stem = name.strip_suffix(".java").or_else(|| name.strip_suffix(".py"));
    let Some(stem) = stem else {
        return false;
    };
    let mut chars = stem.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// `%s` of a JSON value.
fn py_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".to_string(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(true)) => "True".to_string(),
        Some(Value::Bool(false)) => "False".to_string(),
        Some(other) => other.to_string(),
    }
}

fn level(capabilities: &std::collections::BTreeMap<String, i64>, name: &str) -> i64 {
    capabilities.get(name).copied().unwrap_or(0)
}

fn refused(error: &Error) -> RunOutcome {
    RunOutcome::Refused(format!("{}: {error}", jobs::python_type(error)))
}

/// `userscripts.list_scripts` (the command line's `ghidra-scripts`): the reply, or the refusal's `Type: message`.
///
/// # Errors
/// What Python raises, as its `Type: message`.
pub fn list_scripts(settings: &Settings, target: &str, name_filter: &str) -> std::result::Result<String, String> {
    let words = |error: Error| format!("{}: {error}", jobs::python_type(&error));
    let selected = targets::resolve(settings, target).map_err(words)?;
    let scripts = selected.get("scripts").and_then(Value::as_str).unwrap_or_default();
    let folder = shown(&PathBuf::from(scripts));
    hy_views::userscripts::list_scripts(target, Some(scripts), &folder, name_filter).map_err(words)
}

fn cold_or_refused(error: Error) -> RunOutcome {
    match &error {
        Error::Runtime(message) if message.contains("no running daemon to join") => RunOutcome::Cold,
        _ => refused(&error),
    }
}

/// `workcopy.heavy`.
fn heavy(store: &hy_views::store::Store) -> bool {
    pending_of(store)
        .iter()
        .any(|record| matches!(record["options"].get("kind").and_then(Value::as_str), Some("import_types" | "import_archive")))
}

/// `workcopy.reader`: the working copy, synchronized with the store, opened read-only for queries. A replay of bulk overlays
/// runs as a job, and the reader is told which one.
fn reader(settings: &Settings, link: &Link, target: &Target) -> Result<Row> {
    hy_views::lifecycle::heal(settings, target)?;
    let store = load_store(settings, target)?;
    let wanted = state_text(&state_of(&store));
    let mut state = working_state(settings, target)?;
    let current = state.get("state").and_then(Value::as_str) == Some(wanted.as_str());
    let present = state.get("fork_gpr").and_then(Value::as_str).is_some_and(|gpr| Path::new(gpr).is_file());
    if !current || !present {
        if heavy(&store) {
            let job = jobs::start_sync(settings, target)?;
            let id = job.get("id").and_then(Value::as_str).unwrap_or_default();
            let suggest = format!("job status {id}; queries answer once it is done");
            return Err(Error::Runtime(py_dumps(
                &json!({"working_copy": "synchronizing", "job": id, "state": job.get("state"), "suggest": suggest}),
            )));
        }
        let _lock = view_lock(settings, target, None)?;
        let store = load_store(settings, target)?;
        let synced = Copies::default().sync(settings, target, &store, 300, None, true)?;
        state = synced.as_object().cloned().unwrap_or_default();
    }
    let gpr = state.get("fork_gpr").and_then(Value::as_str).unwrap_or_default();
    open_program(link, gpr, target, &OpenOptions::default())
}

/// `QueryRunner.program_for`: the master's read-only view, or the working copy that holds the view's overlays.
fn program_for(settings: &Settings, link: &Link, target: &Target) -> Result<Row> {
    let text = |key: &str| target.get(key).and_then(Value::as_str).unwrap_or_default();
    if target.get("master_read").is_none_or(|flag| !hy_views::records::truthy(flag)) {
        if has_overlays(settings, target)? {
            return reader(settings, link, target);
        }
        return open_named(link, &read_gpr(settings, target)?, text("program"), text("sha256"), &OpenOptions::default());
    }
    open_named(link, text("gpr"), text("program"), text("sha256"), &OpenOptions::default())
}

/// `userscripts._save_view`: the owner's one bounded save before a worker clones the view, under the per-view lock, only if
/// changed.
fn save_view(settings: &Settings, link: &Link, selected: &Target, program: &Row) -> Result<Value> {
    let started = Instant::now();
    let _lock = view_lock(settings, selected, None)?;
    let info = link.ask("info", &[("program", json!(program.key))]).map_err(engine_err)?;
    if !info.get("changed").is_some_and(hy_views::records::truthy) {
        return Ok(json!({"revision": info.get("revision"), "saved": false, "seconds": crate::copies::seconds_since(started)}));
    }
    let writer = Link::writer(settings, selected.get("key").and_then(Value::as_str).unwrap_or_default(), true);
    let saved = (|| -> Result<Value> {
        let open = OpenOptions { writable: true, upgrade: true, refresh: true, ..OpenOptions::default() };
        let owned = open_program(&writer, &program.gpr, selected, &open)?;
        let comment = "Hydralysis: view saved before a worker script";
        writer.ask("save", &[("program", json!(owned.key)), ("comment", json!(comment)), ("wait", json!(30_000))]).map_err(engine_err)
    })();
    writer.reset();
    let reply = saved?;
    Ok(json!({"revision": reply.get("revision"), "saved": true, "seconds": crate::copies::seconds_since(started)}))
}

fn is_unsaved(error: &EngineError) -> bool {
    error.code == "conflict" && error.details.get("reason").and_then(Value::as_str) == Some("unsaved")
}

fn round_to(value: f64, places: i32) -> f64 {
    let scale = 10_f64.powi(places);
    (value * scale).round() / scale
}

/// A running daemon of this install to join.
#[must_use]
pub fn daemon_up(settings: &Settings) -> bool {
    Link::new(settings, "reader", "", false).hello().is_ok()
}

/// `userscripts.run`, entered from `api`'s `ghidra_run` branch.
#[allow(clippy::too_many_lines)]
pub fn ghidra_run(
    settings: &Settings,
    call: &RunCall,
    who: &Who,
    catalog: (i64, &str),
    cancelled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
) -> RunOutcome {
    match run_inner(settings, call, who, catalog, cancelled) {
        Ok(outcome) => outcome,
        Err(error) => cold_or_refused(error),
    }
}

#[allow(clippy::too_many_lines)]
fn run_inner(
    settings: &Settings,
    call: &RunCall,
    who: &Who,
    catalog: (i64, &str),
    cancelled: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
) -> Result<RunOutcome> {
    let options = check_options(Some(&Value::Object(call.options.clone()))).map_err(Error::value)?;
    let resolved = targets::resolve(settings, &call.target)?;
    // No view named: the caller's own view when it has one, else the sealed master. It never reads a view the caller does not hold.
    let mut view = call.view.clone();
    let mut master = false;
    if view.is_empty() {
        view = if who.shared { "shared".to_string() } else { who.name.clone() };
        master = !who.shared && !view_exists(settings, &with_view(&resolved, &view)?)?;
    }
    let selected = if master { master_target(&resolved) } else { with_view(&resolved, &view)? };
    let name =
        if call.script.ends_with(".java") || call.script.ends_with(".py") { call.script.clone() } else { format!("{}.java", call.script) };
    if !simple_script_name(&name) {
        return Err(Error::value("script must be a simple .java or .py file name"));
    }
    let scripts = selected.get("scripts").and_then(Value::as_str).unwrap_or_default();
    let folder = PathBuf::from(scripts);
    if scripts.is_empty() || !folder.join(&name).is_file() {
        let shown_folder = if scripts.is_empty() { ".".to_string() } else { shown(&folder) };
        return Err(Error::value(format!("script {name} is not in target {}'s scripts directory ({shown_folder})", call.target)));
    }
    if !(1..=14400).contains(&call.timeout_s) {
        return Err(Error::value("timeout_s must be 1..14400"));
    }
    if call.args.len() > 64 || call.args.iter().any(|item| item.chars().count() > 32768) {
        return Err(Error::value("script arguments must be at most 64 strings"));
    }
    let mut link = Link::new(settings, "reader", "", false);
    if let Some(flag) = cancelled {
        link = link.cancelled_by(flag);
    }
    // Asking who the engine is joins the running daemon. Without one nothing has happened yet, and the worker starts it.
    match link.hello() {
        Ok(_) => {}
        Err(error) if error.code == NOT_CONNECTED => return Ok(RunOutcome::Cold),
        Err(error) => return Err(engine_err(error)),
    }
    let capabilities = link.capabilities();
    let isolated = level(&capabilities, "scriptIsolation");
    let readonly = options.get("readonly").is_some_and(hy_views::records::truthy);
    let asked = options.get("isolation").and_then(Value::as_str);
    let mut sorted: Vec<&String> = options.keys().collect();
    sorted.sort();
    let not_available = |capability: &str, message: &str| {
        let detail = json!({"tool": "ghidra_run", "options": sorted});
        let detail = detail.as_object().cloned().unwrap_or_default();
        RunOutcome::Reply(hy_engine::api::not_available(capability, message, &detail, catalog.0, catalog.1))
    };
    if !options.get("readonly").is_none_or(Value::is_null) && level(&capabilities, "attemptedChanges") == 0 {
        return Ok(not_available(
            "attemptedChanges",
            "this engine does not report attemptedChanges (hydra.2/3), so a readonly run cannot be checked; the script was not run",
        ));
    }
    if asked.is_some() && isolated == 0 {
        match choose(isolated, false, false, asked) {
            Err(Refusal::NotAvailable { capability, message }) => return Ok(not_available(capability, &message)),
            Err(Refusal::Value(message)) => return Err(Error::value(message)),
            Ok(_) => {}
        }
    }
    let [own, user] = script_dirs(settings);
    let staged = stage(&own, &user, &folder.join(&name))?;
    let program = program_for(settings, &link, &selected)?;
    let master_read = selected.get("master_read").is_some_and(hy_views::records::truthy);
    let on_view = !master_read && has_overlays(settings, &selected)?;
    let changed = isolated != 0
        && link.ask("info", &[("program", json!(program.key))]).map_err(engine_err)?.get("changed").is_some_and(hy_views::records::truthy);
    let isolation = match choose(isolated, on_view, changed, asked) {
        Ok(found) => found,
        Err(Refusal::NotAvailable { message, .. }) => return Ok(RunOutcome::Refused(format!("NotAvailable: {message}"))),
        Err(Refusal::Value(message)) => return Err(Error::value(message)),
    };
    let job_id = format!("job-{}", random_hex(6));
    let started = now_f64();
    let view_name = selected.get("view").cloned().unwrap_or(Value::Null);
    let mut record = Map::new();
    for (key, value) in [
        ("job_id", json!(job_id)),
        ("kind", json!("script")),
        ("target", json!(call.target)),
        ("view", view_name.clone()),
        ("script", json!(name)),
        ("args", json!(call.args)),
        ("started_at", json!(started)),
        ("created_at", json!(started)),
        ("program", json!(program.key)),
        ("state", json!("running")),
    ] {
        record.insert(key.into(), value);
    }
    if let Some(isolation) = &isolation {
        record.insert("isolation".into(), json!(isolation));
    }
    let job_file = root_path(settings).join("jobs").join(format!("{job_id}.json"));
    write_json(&job_file, &Value::Object(record.clone())).map_err(Error::Core)?;
    let mut fields = Map::new();
    fields.insert("script".into(), json!(staged));
    fields.insert("program".into(), json!(program.key));
    fields.insert("args".into(), json!(call.args));
    fields.insert("timeout".into(), json!(call.timeout_s));
    fields.insert("maxChars".into(), json!(1_000_000));
    fields.insert("wait".into(), json!(30_000));
    if let Some(isolation) = &isolation {
        fields.insert("isolation".into(), json!(isolation));
    }
    let worker = isolation.as_deref() == Some("worker");
    let mut saves: Vec<Value> = Vec::new();
    let mut answer: Option<std::result::Result<Value, EngineError>> = None;
    for attempt in 1..=2 {
        if worker {
            let based = save_view(settings, &link, &selected, &program)?;
            fields.insert("basedOn".into(), json!({"saved": true, "programRevision": based.get("revision")}));
            saves.push(based);
        }
        match hy_query::session::Engine::call(&link, "script", &fields) {
            Ok(result) => {
                answer = Some(Ok(result));
                break;
            }
            // An edit that landed between the owner's save and the clone: saved once more, then submitted again.
            Err(error) if worker && attempt == 1 && is_unsaved(&error) => {}
            Err(error) => {
                answer = Some(Err(error));
                break;
            }
        }
    }
    let mut failure: Option<String> = None;
    match answer {
        Some(Ok(result)) => {
            let get = |key: &str| result.get(key).cloned().unwrap_or(Value::Null);
            record.insert("state".into(), json!("done"));
            record.insert("output".into(), result.get("output").cloned().unwrap_or(json!("")));
            record.insert("truncated".into(), get("truncated"));
            record.insert("mode".into(), get("mode"));
            record.insert("changed".into(), get("changed"));
            if let Some(isolation) = &isolation {
                record.insert("isolation".into(), result.get("isolation").cloned().unwrap_or(json!(isolation)));
                record.insert("attempted_changes".into(), get("attemptedChanges"));
                record.insert("attempted_changes_count".into(), get("attemptedChangesCount"));
                record.insert("based_on".into(), get("basedOn"));
                record.insert("unsaved_ignored".into(), get("unsavedIgnored"));
                if let Some(worker_row) = result.get("worker").and_then(Value::as_object) {
                    let row: Map<String, Value> = ["pid", "totalMs", "startMs", "cloneMs", "killed"]
                        .iter()
                        .map(|key| ((*key).to_string(), worker_row.get(*key).cloned().unwrap_or(Value::Null)))
                        .collect();
                    record.insert("worker".into(), Value::Object(row));
                }
            }
            if readonly && result.get("attemptedChanges").is_some_and(hy_views::records::truthy) {
                let count = result.get("attemptedChangesCount").map_or_else(|| "some".to_string(), |c| py_text(Some(c)));
                let message = format!("readonly run: the script attempted {count} change(s); nothing of it was kept");
                record.insert("state".into(), json!("failed"));
                record.insert("error".into(), json!(message));
                failure = Some(message);
            }
        }
        Some(Err(error)) => {
            record.insert("state".into(), json!("failed"));
            record.insert("error".into(), json!(error.text));
            failure = Some(error.text);
        }
        None => {}
    }
    if worker {
        record
            .insert("view_saves".into(), Value::Array(saves.into_iter().filter(|s| s.get("saved") == Some(&Value::Bool(true))).collect()));
    }
    let finished = now_f64();
    let duration = round_to(finished - started, 2);
    record.insert("finished_at".into(), json!(finished));
    record.insert("duration_s".into(), json!(duration));
    write_json(&job_file, &Value::Object(record.clone())).map_err(Error::Core)?;
    if let Some(message) = failure {
        return Err(Error::Runtime(format!("script job {job_id} failed: {message}")));
    }
    let mut isolated_line = String::new();
    if isolation.is_some() {
        let based_on = record.get("based_on").filter(|b| hy_views::records::truthy(b));
        let based = based_on.map_or_else(|| "-".to_string(), |b| py_text(b.get("programRevision")));
        let saved = record.get("view_saves").and_then(Value::as_array).is_some_and(|s| !s.is_empty());
        isolated_line = format!(
            "\nisolation={} attemptedChanges={} ({}) basedOn={based} view_saved={}",
            py_text(record.get("isolation")),
            py_dumps(record.get("attempted_changes").unwrap_or(&Value::Null)),
            py_text(record.get("attempted_changes_count")),
            if saved { "yes" } else { "no" }
        );
        if let Some(ignored) = record.get("unsaved_ignored").filter(|u| hy_views::records::truthy(u)) {
            isolated_line.push_str(&format!(" unsavedIgnored={}", py_text(Some(ignored))));
        }
    }
    let truncated = if record.get("truncated").is_some_and(hy_views::records::truthy) { " (output truncated)" } else { "" };
    let output = record.get("output").and_then(Value::as_str).filter(|o| !o.is_empty()).unwrap_or("(no script output)");
    Ok(RunOutcome::Reply(format!(
        "job={job_id} target={} view={} script={name} mode={} state=done duration={}s{truncated}{isolated_line}\n--- script output ---\n{output}",
        call.target,
        py_text(Some(&view_name)),
        py_text(record.get("mode")),
        json!(duration),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    // userscripts._SCRIPT
    #[test]
    fn a_script_name_is_simple_and_keeps_its_kind() {
        for name in ["a.java", "_b-1.2.py", "9.java"] {
            assert!(simple_script_name(name), "{name}");
        }
        for name in [".java", "-a.java", "a b.java", "a/b.py", "a.txt", "../a.java"] {
            assert!(!simple_script_name(name), "{name}");
        }
    }

    #[test]
    fn a_value_prints_as_percent_s_does() {
        assert_eq!(py_text(None), "None");
        assert_eq!(py_text(Some(&json!("x"))), "x");
        assert_eq!(py_text(Some(&json!(3))), "3");
        assert_eq!(py_text(Some(&json!(true))), "True");
    }
}
