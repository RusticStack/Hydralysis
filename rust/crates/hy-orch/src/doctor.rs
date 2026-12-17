//! `doctor.py`: `backend action=doctor`, a read-only report of everything that can hurt a session.
//!
//! The doctor never starts a JVM or a daemon and never changes a file. It joins the daemon only when the instance lock is held,
//! and never runs `java -version`. Findings are `{id, level, what, why, fix}`; `fix` is a ready tool call or command.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use hy_engine::hydra::engine_release;
use hy_engine::pytext::{self, Dumps};
use hy_query::system;
use hy_store::backups;
use hy_store::config::{self, py_repr, py_str, py_truthy, root_path};
use hy_store::lineage::{self, Error as LineageFailure};
use hy_store::paths::{system_drive, volume_info};
use hydra_client::error::Error as ClientError;
use hydra_client::launcher::{Daemon, DaemonOptions, PyValue};
use serde_json::{Map, Value, json};

use crate::backends::{require_native_client, which};
use crate::connection::{INSTANCE, PROTOCOL, PROTOCOL_MIN, RELEASE, state_dir};
use crate::fail::Fail;

type Res<T> = Result<T, Fail>;

const REQUIRED_JDK: i64 = 25;
/// A `*.tmp` younger than this may belong to a live writer.
const TMP_AGE_S: f64 = 300.0;
/// Generations of one lineage kept on disk before the doctor suggests retention.
const GENERATION_WARN: i64 = 20;
const GENERATION_WARN_BYTES: i64 = 50 * 1024 * 1024 * 1024;
/// `doctor.SECTIONS`.
const SECTIONS: [&str; 14] = [
    "root",
    "engine",
    "jdk",
    "filesystem",
    "daemon",
    "other_daemons",
    "lanes",
    "lineage",
    "backups",
    "stores",
    "clients",
    "launch",
    "tmp",
    "connections",
];
/// `hydra.USER_CAP`, `hydra.PROBE_CAP`.
const USER_CAP: i64 = 8;
const PROBE_CAP: i64 = 3;

fn finding(id: &str, level: &str, what: impl Into<String>, why: impl Into<String>, fix: impl Into<String>) -> Value {
    json!({"id": id, "level": level, "what": what.into(), "why": why.into(), "fix": fix.into()})
}

#[derive(Debug, Default)]
struct Report {
    sections: Vec<(String, Value, Vec<Value>)>,
    /// `report.daemon_handle`: the daemon section got as far as a usable `Daemon`.
    handle: bool,
}

impl Report {
    fn add(&mut self, name: &str, data: Value, findings: Vec<Value>) {
        self.sections.retain(|(known, _, _)| known != name);
        self.sections.push((name.to_owned(), data, findings));
    }
}

/// What `_daemon` joined: hello, health, status.
#[derive(Debug, Default)]
struct Joined {
    hello: Value,
    health: Value,
    status: Value,
}

fn text_of(settings: &Value, key: &str) -> String {
    settings.get(key).filter(|value| py_truthy(value)).map(py_str).unwrap_or_default()
}

fn root_section(settings: &Value, report: &mut Report) -> Res<()> {
    let root = root_path(settings)?;
    let source = config::read_settings().ok().map(|raw| config::root_source(&Value::Object(raw)));
    let shown = root.display();
    let mut found = Vec::new();
    if !root.is_dir() {
        found.push(finding(
            "root_missing",
            "warn",
            format!("the data root {shown} does not exist yet"),
            "nothing has been created there; the first write will create it",
            "none needed, or set HYDRALYSIS_ROOT",
        ));
    }
    if source == Some("legacy") {
        found.push(finding(
            "legacy_root",
            "info",
            format!("the RusticRE-named data root {shown} is in use"),
            "nothing was moved",
            "hydralysis environment init",
        ));
    }
    report.add("root", json!({"root": root.to_string_lossy(), "source": source}), found);
    Ok(())
}

fn engine_section(settings: &Value, hello: Option<&Value>, report: &mut Report) {
    let directory = text_of(settings, "hydra_dir");
    let directory = (!directory.is_empty()).then_some(directory);
    let release = directory.as_ref().and_then(|folder| engine_release(Path::new(folder)));
    let mut data = json!({"dir": directory, "pinned": RELEASE, "release": release, "protocol": {"min": PROTOCOL_MIN, "max": PROTOCOL}});
    let mut found = Vec::new();
    let hello = hello.filter(|value| py_truthy(value));
    if let (Some(hello), Some(map)) = (hello, data.as_object_mut()) {
        for key in ["paths", "platform", "analysisIdentity", "decompilerHash", "protocol", "hydraVersion"] {
            if let Some(value) = hello.get(key) {
                map.insert(key.to_owned(), value.clone());
            }
        }
        if let Some(identity) = hello.get("analysisIdentity").filter(|value| value.is_object()) {
            let hash = map.get("decompilerHash").filter(|value| py_truthy(value)).cloned();
            let hash = hash.unwrap_or_else(|| identity.get("decompilerHash").cloned().unwrap_or(Value::Null));
            map.insert("decompilerHash".to_owned(), hash);
        }
    }
    match (&directory, &release) {
        (None, _) => found.push(finding(
            "engine_not_configured",
            "warn",
            "no Hydra engine is configured",
            "every engine tool will fail",
            "backend action=install",
        )),
        (Some(folder), None) => found.push(finding(
            "engine_unreadable",
            "warn",
            format!("no Hydra release can be read from {folder}"),
            "the install may be incomplete",
            "backend action=inspect",
        )),
        (Some(_), Some(found_release)) if found_release != RELEASE && !settings.get("hydra_allow_unpinned").is_some_and(py_truthy) => {
            found.push(finding(
                "engine_not_pinned",
                "warn",
                format!("the engine is {found_release}, the pinned release is {RELEASE}"),
                "a pinned client refuses another release",
                "backend action=install",
            ));
        }
        _ => {}
    }
    let version = match hello {
        Some(hello) => hello.get("hydraVersion").and_then(Value::as_str).map(str::to_owned),
        None => release.clone(),
    };
    if let Some(version) = version
        && let Some(position) = version.find("hydra.")
    {
        let digits: String = version[position + 6..].chars().take_while(char::is_ascii_digit).collect();
        if digits.parse::<i64>().is_ok_and(|number| number < 4) {
            found.push(finding("engine_older_than_hydra4", "warn", format!("the engine {version} predates hydra.4"),
                "hydra.4 carries the integrity packages (E8, E2a): the durable journal, repairs and candidate checks; auto-restart stays off without them", "backend action=install"));
        }
    }
    report.add("engine", data, found);
}

fn jdk_section(settings: &Value, report: &mut Report) {
    let mut home = text_of(settings, "java_home");
    if home.is_empty() {
        home = std::env::var("JAVA_HOME").unwrap_or_default();
    }
    if home.is_empty() {
        home = which("java")
            .map(|java| config::resolved(&java))
            .and_then(|java| java.parent().and_then(Path::parent).map(|up| up.to_string_lossy().into_owned()))
            .unwrap_or_default();
    }
    let home = (!home.is_empty()).then_some(home);
    let mut version: Option<String> = None;
    if let Some(folder) = &home
        && let Ok(raw) = std::fs::read(Path::new(folder).join("release"))
    {
        for line in hy_query::session::py_splitlines(&String::from_utf8_lossy(&raw)) {
            if let Some(rest) = line.strip_prefix("JAVA_VERSION=") {
                version = Some(pytext::py_strip(rest).trim_matches('"').to_owned());
            }
        }
    }
    let mut found = Vec::new();
    match (&home, &version) {
        (None, _) => found.push(finding(
            "jdk_missing",
            "warn",
            "no JDK found (JAVA_HOME unset, no java on PATH)",
            format!("the daemon needs JDK {REQUIRED_JDK}"),
            format!("install a JDK {REQUIRED_JDK} and set JAVA_HOME"),
        )),
        (Some(folder), None) => found.push(finding(
            "jdk_unreadable",
            "info",
            format!("no version in {folder}/release"),
            "the version could not be checked without running java",
            format!("set JAVA_HOME to a JDK {REQUIRED_JDK}"),
        )),
        (Some(folder), Some(text)) => {
            let digits: String = text.chars().take_while(char::is_ascii_digit).collect();
            if digits.parse::<i64>().is_ok_and(|major| major < REQUIRED_JDK) {
                found.push(finding(
                    "jdk_too_old",
                    "error",
                    format!("JDK {text} at {folder}, the engine needs {REQUIRED_JDK}"),
                    "the daemon will not start",
                    format!("point JAVA_HOME at a JDK {REQUIRED_JDK}"),
                ));
            }
        }
    }
    report.add("jdk", json!({"home": home, "version": version, "required": REQUIRED_JDK}), found);
}

fn lineage_ids(settings: &Value) -> Res<Vec<String>> {
    let root = lineage::lineages_root(settings)?;
    let mut ids = Vec::new();
    for folder in lineage::sorted_entries(&root) {
        let name = folder.file_name().map(|item| item.to_string_lossy().into_owned()).unwrap_or_default();
        if lineage::lineage_dir(settings, &name).is_ok() && (folder.join("lineage.json").is_file() || folder.join("CURRENT.log").is_file())
        {
            ids.push(name);
        }
    }
    Ok(ids)
}

fn filesystem_section(settings: &Value, report: &mut Report) -> Res<()> {
    let root = root_path(settings)?;
    let state = state_dir(&root);
    let system = system_drive();
    let mut places = vec![("root".to_owned(), root), ("state".to_owned(), state)];
    if let Ok(ids) = lineage_ids(settings)
        && let Some(id) = ids.first()
        && let Ok(top) = lineage::head(settings, id)
        && let Some(gpr) = top.get("gpr").and_then(Value::as_str)
    {
        places.push((format!("generation:{id}"), lineage::project_folder_of(gpr)));
    }
    let mut data = Map::new();
    let mut found = Vec::new();
    for (name, place) in places {
        let info = volume_info(&place);
        let shown = place.display().to_string();
        let mut row = json!({"path": shown});
        if let (Some(row), Some(info)) = (row.as_object_mut(), info.as_object()) {
            row.extend(info.iter().map(|(key, value)| (key.clone(), value.clone())));
        }
        data.insert(name.clone(), row);
        let short = name.split(':').next().unwrap_or_default();
        if let Some(drive) = system.as_deref().filter(|drive| info["drive"].as_str() == Some(*drive)) {
            found.push(finding(
                &format!("fs_{short}_on_system_drive"),
                "warn",
                format!("{name} {shown} is on the system drive {drive}"),
                "forks, generations and logs grow without bound and compete with Windows for space",
                "set HYDRALYSIS_ROOT (or generations_root) to another drive",
            ));
        }
        if let Some(fs) = info["fs"].as_str().filter(|fs| !fs.is_empty())
            && info["cow"] == Value::Bool(false)
        {
            found.push(finding(
                &format!("fs_{short}_not_cow"),
                "warn",
                format!("{name} {shown} is on {fs}, which cannot clone blocks"),
                "a fork or a base copy duplicates every byte of the project instead of sharing it",
                "put it on ReFS (Dev Drive), APFS, btrfs or xfs",
            ));
        }
    }
    report.add("filesystem", Value::Object(data), found);
    Ok(())
}

fn daemon_of(settings: &Value, state: &Path, instance: &str) -> Result<Daemon, String> {
    Daemon::new(DaemonOptions {
        ghidra: Some(text_of(settings, "hydra_dir")),
        state: Some(state.to_string_lossy().into_owned()),
        instance: instance.to_owned(),
        ..DaemonOptions::default()
    })
    .map_err(|error| error.to_string())
}

/// Whether a JVM holds this root's engine lock, answering or not.
pub(crate) fn engine_is_alive(settings: &Value) -> bool {
    root_path(settings).is_ok_and(|root| daemon_of(settings, &state_dir(&root), INSTANCE).is_ok_and(|daemon| daemon.jvm_alive()))
}

/// `getattr(exc, "code", None) or type(exc).__name__`.
fn code_of(error: &ClientError) -> String {
    match error {
        ClientError::Session(found) => found.code.clone(),
        ClientError::Launch(found) => found.code.map_or_else(|| "LaunchError".to_owned(), |code| code.as_str().to_owned()),
        ClientError::Io(_) => "OSError".to_owned(),
        _ => "ValueError".to_owned(),
    }
}

fn labels() -> Map<String, Value> {
    Map::new()
}

/// `_daemon`: joins the daemon only when its instance lock is held.
fn daemon_section(settings: &Value, report: &mut Report) -> Res<Option<Joined>> {
    let root = root_path(settings)?;
    let state = state_dir(&root);
    let mut data = json!({"instance": INSTANCE, "state": state.to_string_lossy(), "attached": false});
    let mut found = Vec::new();
    let map = data.as_object_mut().ok_or_else(|| Fail::delegate("not an object"))?;
    let daemon = match require_native_client(settings).map_err(|fail| match fail {
        Fail::Raise { message, .. } => Ok(message),
        delegate @ Fail::Delegate(_) => Err(delegate),
    }) {
        Ok(()) => daemon_of(settings, &state, INSTANCE),
        Err(Ok(message)) => Err(message),
        Err(Err(delegate)) => return Err(delegate),
    };
    let daemon = match daemon {
        Ok(daemon) => daemon,
        Err(message) => {
            map.insert("client_error".to_owned(), json!(message));
            found.push(finding(
                "client_unavailable",
                "warn",
                format!("the engine client library cannot be loaded: {message}"),
                "the daemon cannot be inspected",
                "backend action=inspect",
            ));
            report.add("daemon", data, found);
            return Ok(None);
        }
    };
    let endpoint = daemon.read_endpoint().map(|dict| PyValue::from(dict).to_value());
    let alive = daemon.jvm_alive();
    let shown = endpoint.as_ref().map(|found| {
        let mut row = Map::new();
        for key in ["pid", "port", "install", "ghidra", "protocol"] {
            if let Some(value) = found.get(key) {
                row.insert(key.to_owned(), value.clone());
            }
        }
        Value::Object(row)
    });
    map.insert("endpoint".to_owned(), shown.unwrap_or(Value::Null));
    map.insert("lock_held".to_owned(), json!(alive));
    let mut joined = None;
    if alive {
        match daemon.attach("hydralysis-doctor", "doctor") {
            Err(error) => {
                map.insert("daemon".to_owned(), json!("no_answer"));
                found.push(finding(
                    "daemon_no_answer",
                    "error",
                    format!("a JVM holds the instance lock but did not answer hello ({})", code_of(&error)),
                    "it is wedged or still starting",
                    "wait, then backend action=stop with force",
                ));
            }
            Ok(attached) => {
                map.insert("attached".to_owned(), json!(true));
                let session = attached.session;
                let mut got = Joined { hello: session.hello().clone(), health: Value::Null, status: Value::Null };
                let asked = (|| -> Result<(), ClientError> {
                    for command in ["health", "status"] {
                        match session.call(command, labels(), None) {
                            Ok(value) if command == "health" => got.health = value,
                            Ok(value) => got.status = value,
                            Err(ClientError::Session(failure))
                                if matches!(failure.code.as_str(), "unknown_command" | "not_supported" | "unknown_action") => {}
                            Err(other) => return Err(other),
                        }
                    }
                    if got.health.is_null() {
                        session.call("ping", labels(), None)?;
                        got.health = json!({"state": "ok", "via": "ping"});
                    }
                    Ok(())
                })();
                if let Err(error) = asked {
                    found.push(finding(
                        "daemon_call_failed",
                        "warn",
                        format!("the daemon joined but a read-only call failed: {error}"),
                        "it may be busy or wedged",
                        "backend action=status",
                    ));
                }
                session.close();
                map.insert("daemon".to_owned(), json!("running"));
                map.insert("health".to_owned(), got.health.clone());
                if got.health.get("state").and_then(Value::as_str) == Some("suspect") {
                    found.push(finding(
                        "daemon_suspect",
                        "error",
                        "health.state is suspect",
                        "the scheduler may be wedged",
                        "backend action=stop force=true",
                    ));
                }
                if got.health.get("schedulerLockOk") == Some(&Value::Bool(false)) {
                    found.push(finding(
                        "daemon_scheduler_lock",
                        "error",
                        "schedulerLockOk is false",
                        "requests may not be scheduled",
                        "backend action=stop force=true",
                    ));
                }
                let memory = got
                    .status
                    .get("memory")
                    .filter(|value| py_truthy(value))
                    .or_else(|| got.health.get("memory").filter(|value| py_truthy(value)));
                if let Some(memory) = memory {
                    map.insert("memory".to_owned(), memory.clone());
                }
                joined = Some(got);
            }
        }
    } else {
        map.insert("daemon".to_owned(), json!("not_running"));
        if let Some(found_endpoint) = &endpoint {
            let pid = found_endpoint.get("pid").map_or_else(|| "None".to_owned(), py_str);
            found.push(finding(
                "daemon_stale_endpoint",
                "info",
                format!("an endpoint file names pid {pid} but no process holds the lock"),
                "a killed daemon leaves it behind; the next start replaces it",
                "none needed",
            ));
        }
    }
    let supervisor = system::read_json_object(&state.join("supervisor.json"));
    if py_truthy(&supervisor) {
        let events: Vec<Value> = supervisor.get("events").and_then(Value::as_array).cloned().unwrap_or_default();
        let last = events[events.len().saturating_sub(10)..].to_vec();
        map.insert("restart_history".to_owned(), Value::Array(last));
        let unhealthy = |item: &Value| {
            item.get("event").and_then(Value::as_str) == Some("daemon_unhealthy")
                || item.get("code").and_then(Value::as_str) == Some("daemon_unhealthy")
        };
        if events.iter().any(unhealthy) {
            found.push(finding(
                "daemon_unhealthy",
                "error",
                "the supervisor gave up restarting the daemon",
                "the restart budget (3 per 10 minutes) is used",
                "backend action=stop force=true, then retry",
            ));
        }
    }
    report.add("daemon", data, found);
    report.handle = true;
    Ok(joined)
}

fn other_daemons_section(settings: &Value, report: &mut Report) -> Res<()> {
    let state = state_dir(&root_path(settings)?);
    let mut others = Vec::new();
    if report.handle {
        for name in system::instances(&state) {
            if name == INSTANCE {
                continue;
            }
            let Ok(other) = daemon_of(settings, &state, &name) else { continue };
            if other.jvm_alive() {
                let endpoint = other.read_endpoint().map_or(Value::Null, |dict| PyValue::from(dict).to_value());
                others.push(json!({"instance": name, "pid": endpoint.get("pid"), "install": endpoint.get("install")}));
            }
        }
    }
    let mut found = Vec::new();
    if !others.is_empty() {
        let names: Vec<String> = others.iter().map(|item| py_str(&item["instance"])).collect();
        found.push(finding(
            "other_daemons",
            "info",
            format!("{} other daemon(s) run in {}: {}", others.len(), state.display(), names.join(", ")),
            "each holds memory and its own project locks",
            format!("python ghidra_session.py --state {} --instance <name> stop", state.display()),
        ));
    }
    report.add("other_daemons", json!({"instances": others}), found);
    Ok(())
}

fn lanes_section(joined: Option<&Joined>, report: &mut Report) {
    let truthy = |value: Option<&Value>| value.filter(|item| py_truthy(item)).cloned();
    let lanes =
        joined.and_then(|got| truthy(got.health.get("lanes")).or_else(|| truthy(got.status.get("lanes")))).unwrap_or_else(|| json!({}));
    let rows: Vec<(String, &Value)> = match &lanes {
        Value::Object(map) => map.iter().map(|(name, lane)| (name.clone(), lane)).collect(),
        Value::Array(items) => items.iter().enumerate().map(|(index, lane)| (index.to_string(), lane)).collect(),
        _ => Vec::new(),
    };
    let mut found = Vec::new();
    for (name, lane) in rows {
        if !lane.is_object() {
            continue;
        }
        let flag = |key: &str| lane.get(key).is_some_and(py_truthy);
        if flag("starving") || flag("starved") {
            found.push(finding(
                "lane_starving",
                "warn",
                format!("lane {name} is starving"),
                "its requests wait behind long ones",
                "wait for the running jobs or backend action=status",
            ));
        }
        if flag("abandonedHolders") || flag("abandoned") {
            found.push(finding(
                "lane_abandoned_holder",
                "warn",
                format!("lane {name} has an abandoned holder"),
                "a client left while holding a lock; the program stays locked until it is released",
                "backend action=status",
            ));
        }
    }
    report.add("lanes", json!({"lanes": lanes}), found);
}

fn dir_size(folder: &Path) -> u64 {
    system::dir_size(folder)
}

fn lineage_section(settings: &Value, report: &mut Report) -> Res<()> {
    let mut rows = Vec::new();
    let mut found = Vec::new();
    for id in lineage_ids(settings)? {
        let mut row = json!({"lineage": id});
        let row_map = row.as_object_mut().ok_or_else(|| Fail::delegate("not an object"))?;
        let folder = lineage::lineage_dir(settings, &id)?;
        match lineage::head(settings, &id) {
            Ok(top) => {
                let get = |key: &str| top.get(key).cloned().unwrap_or(Value::Null);
                row_map.insert("generation".to_owned(), get("gen"));
                row_map.insert("torn_tail".to_owned(), get("torn_tail"));
                row_map.insert("corrupt".to_owned(), get("corrupt"));
                if top.get("torn_tail").is_some_and(py_truthy) {
                    found.push(finding(
                        "lineage_torn_tail",
                        "warn",
                        format!("{id}: CURRENT.log has a torn tail"),
                        "a writer died mid-append; readers see the last whole line",
                        "ghidra_commit (the next owner repairs it under the lock)",
                    ));
                }
                if top.get("corrupt").is_some_and(py_truthy) {
                    found.push(finding(
                        "lineage_gap",
                        "error",
                        format!("{id}: CURRENT.log is corrupt in the middle"),
                        "commits and reverts are refused until the owner repairs it",
                        format!("inspect {}", folder.join("CURRENT.log").display()),
                    ));
                }
            }
            Err(LineageFailure::Lineage(error)) => {
                row_map.insert("error".to_owned(), json!(error.code));
                found.push(finding(
                    "lineage_unreadable",
                    "error",
                    format!("{id}: {error}"),
                    "no head can be resolved",
                    format!("inspect {}", folder.display()),
                ));
            }
            Err(other) => {
                row_map.insert("error".to_owned(), json!(other.to_string()));
            }
        }
        if let Ok(tampered) = lineage::tampered(settings, &id)
            && !tampered.is_empty()
        {
            let numbers: Vec<Value> = tampered.iter().map(|item| item["generation"].clone()).collect();
            found.push(finding(
                "lineage_tampered",
                "error",
                format!("{id}: generation(s) {} changed after publication", py_repr(&Value::Array(numbers))),
                "a process wrote into a published generation (4.7)",
                "do not use those generations; restore from a backup: backend action=backups",
            ));
            row_map.insert("tampered".to_owned(), Value::Array(tampered));
        }
        let mut unfinished = Vec::new();
        for path in lineage::sorted_entries(&folder.join("commits")) {
            let name = path.file_name().map(|item| item.to_string_lossy().into_owned()).unwrap_or_default();
            let Some(candidate) = name.strip_suffix(".intent.log") else { continue };
            let Ok(scan) = hy_core::appendlog::scan_file(&path, 0, true) else { continue };
            let steps: Vec<&Value> = scan.records.iter().filter(|item| item.get("step").is_some()).collect();
            let attempt = |item: &Value| item.get("attempt").and_then(Value::as_i64).unwrap_or(0);
            if let Some(newest) = steps.iter().map(|item| attempt(item)).max() {
                let last = steps.iter().rev().find(|item| attempt(item) == newest).and_then(|item| item["step"].as_str());
                if matches!(last, Some("FINALIZED" | "ABORTED")) {
                    continue;
                }
            }
            if !scan.records.is_empty() {
                unfinished.push(candidate.to_owned());
            }
        }
        if !unfinished.is_empty() {
            let listed = unfinished.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
            found.push(finding(
                "lineage_unfinished_candidates",
                "warn",
                format!("{id}: {} commit(s) did not finish: {listed}", unfinished.len()),
                "a candidate is left over from a crash; the intent log decides replay or discard",
                "ghidra_commit action=recover",
            ));
            row_map.insert("unfinished_candidates".to_owned(), json!(unfinished));
        }
        let generations_dir = folder.join("gen");
        let generations = std::fs::read_dir(&generations_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|item| {
                let name = item.file_name();
                let name = name.to_string_lossy();
                !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit())
            })
            .count();
        row_map.insert("generations_on_disk".to_owned(), json!(generations));
        let int_setting = |key: &str, default: i64| -> Res<i64> {
            match settings.get(key) {
                Some(value) => Ok(pytext::py_int_value(value)?),
                None => Ok(default),
            }
        };
        let retained = int_setting("generation_warn", GENERATION_WARN)?;
        if i64::try_from(generations).unwrap_or(i64::MAX) > retained {
            let size = dir_size(&generations_dir);
            row_map.insert("generations_bytes".to_owned(), json!(size));
            #[expect(clippy::cast_precision_loss, reason = "a size shown with one decimal")]
            let gigabytes = size as f64 / 1_073_741_824.0;
            found.push(finding(
                "generation_retention",
                "warn",
                format!("{id}: {generations} generations are kept on disk ({gigabytes:.1} GB)"),
                "nothing removes old generations by itself; each one costs a full copy on a file system without block cloning",
                format!("backend action=backups options={{\"op\":\"remove\",\"lineage\":\"{id}\"}} (a dry run lists what would go)"),
            ));
        } else if generations > 1
            && i64::try_from(dir_size(&generations_dir)).unwrap_or(i64::MAX) > int_setting("generation_warn_bytes", GENERATION_WARN_BYTES)?
        {
            found.push(finding(
                "generation_retention_size",
                "warn",
                format!("{id}: the generations take more than {} GB", GENERATION_WARN_BYTES / (1024 * 1024 * 1024)),
                "nothing removes old generations by itself",
                format!("backend action=backups options={{\"op\":\"remove\",\"lineage\":\"{id}\"}}"),
            ));
        }
        rows.push(row);
    }
    report.add("lineage", json!({"lineages": rows}), found);
    Ok(())
}

fn backups_section(settings: &Value, report: &mut Report) -> Res<()> {
    let policy = match backups::policy(settings) {
        Ok(policy) => policy,
        Err(LineageFailure::Core(hy_core::Error::Value(message))) => {
            report.add(
                "backups",
                json!({}),
                vec![finding(
                    "backups_policy_invalid",
                    "error",
                    format!("backup policy: {message}"),
                    "backups cannot be made",
                    "fix backup_roots",
                )],
            );
            return Ok(());
        }
        Err(other) => return Err(other.into()),
    };
    let mut rows = Vec::new();
    let mut found = Vec::new();
    for id in lineage_ids(settings)? {
        let listing = match backups::listing(settings, &id, false) {
            Ok(listing) => listing,
            Err(error) => {
                found.push(finding(
                    "backups_unreadable",
                    "warn",
                    format!("{id}: {error}"),
                    "the backup list cannot be read",
                    "backend action=backups",
                ));
                continue;
            }
        };
        let items = listing["backups"].as_array().cloned().unwrap_or_default();
        let legacy: Vec<Value> =
            items.iter().filter(|item| !item["sealed"].as_bool().unwrap_or(false)).map(|item| item["id"].clone()).collect();
        let invisible = listing["invisible"].as_array().map_or(0, Vec::len);
        let missing = listing["logged_but_missing"].as_array().map_or(0, Vec::len);
        let mut created: Vec<String> =
            items.iter().map(|item| item.get("createdAt").filter(|value| py_truthy(value)).map(py_str).unwrap_or_default()).collect();
        created.sort();
        rows.push(
            json!({"lineage": id, "count": items.len(), "independent_verified": listing["independent_verified"], "last": created.last(),
            "legacy_unsealed": legacy, "invisible": invisible, "missing": listing["logged_but_missing"]}),
        );
        if items.is_empty() {
            found.push(finding(
                "backups_none",
                "warn",
                format!("{id}: no backup exists"),
                "a bad commit or a damaged generation has no restore source",
                "ghidra_commit makes one; see backend action=backups",
            ));
        } else if !py_truthy(&listing["independent_verified"]) {
            found.push(finding(
                "backups_none_independent",
                "info",
                format!("{id}: no independent verified backup (all share blocks with their source)"),
                "a block-cloned backup does not survive damage to the shared blocks",
                "set a second backup root: backup_roots",
            ));
        }
        if !legacy.is_empty() {
            found.push(finding(
                "backups_legacy",
                "info",
                format!("{id}: {} backup(s) not sealed (made by an older release)", legacy.len()),
                "they are protected by client discipline only",
                format!("backend action=backups options={{\"op\":\"verify\",\"lineage\":\"{id}\"}}"),
            ));
        }
        if missing > 0 {
            found.push(finding(
                "backups_missing",
                "warn",
                format!("{id}: {missing} logged backup(s) are gone"),
                "backups.log names folders that no longer exist",
                format!("backend action=backups options={{\"op\":\"list\",\"lineage\":\"{id}\"}}"),
            ));
        }
        if invisible > 0 {
            found.push(finding(
                "backups_invisible",
                "info",
                format!("{id}: {invisible} folder(s) under the backup roots have no valid backup.json"),
                "they are never used as a source",
                "remove them by hand after checking",
            ));
        }
    }
    let roots: Vec<Value> =
        policy["roots"].as_array().map_or_else(Vec::new, |items| items.iter().map(|item| item["path"].clone()).collect());
    report.add("backups", json!({"lineages": rows, "roots": roots, "one_way": "backups are never restored automatically"}), found);
    Ok(())
}

fn stores_section(settings: &Value, report: &mut Report) -> Res<()> {
    let mut rows = Vec::new();
    let mut found = Vec::new();
    for id in lineage_ids(settings)? {
        let folder = lineage::lineage_dir(settings, &id)?.join("views");
        let (mut stale, mut unknown, mut total) = (0, 0, 0);
        for path in lineage::sorted_entries(&folder) {
            if !path.file_name().is_some_and(|name| name.to_string_lossy().to_lowercase().ends_with(".json")) {
                continue;
            }
            let record = system::read_json_object(&path);
            if !py_truthy(&record) {
                continue;
            }
            total += 1;
            stale += u64::from(record.get("stale").is_some_and(py_truthy));
            unknown += system::count_key(&record, "before_unknown");
        }
        rows.push(json!({"lineage": id, "views": total, "stale": stale, "before_unknown": unknown}));
        if stale > 0 {
            found.push(finding(
                "stores_stale_views",
                "warn",
                format!("{id}: {stale} stale view(s)"),
                "a newer generation exists; the view's base is behind",
                "ghidra_query action=status options={\"show\":\"views\"}, then rebase",
            ));
        }
        if unknown > 0 {
            found.push(finding(
                "stores_before_unknown",
                "info",
                format!("{id}: {unknown} record(s) with before_unknown"),
                "they predate their subject record and cannot be drift-checked; a commit needs confirmation",
                "review them before a commit",
            ));
        }
    }
    report.add("stores", json!({"lineages": rows}), found);
    Ok(())
}

fn clients_section(joined: Option<&Joined>, report: &mut Report) {
    let mut by_protocol = Map::new();
    let clients = joined.and_then(|got| got.status.get("clients")).and_then(Value::as_array);
    for item in clients.into_iter().flatten().filter(|item| item.is_object()) {
        let key = item.get("protocol").map_or_else(|| "unknown".to_owned(), py_str);
        let count = by_protocol.get(&key).and_then(Value::as_i64).unwrap_or(0);
        by_protocol.insert(key, json!(count + 1));
    }
    let mut old: Vec<&str> =
        by_protocol.keys().map(String::as_str).filter(|key| key.parse::<i64>().is_ok_and(|number| number < PROTOCOL)).collect();
    old.sort_unstable();
    let mut found = Vec::new();
    if !old.is_empty() {
        found.push(finding(
            "clients_old_protocol",
            "info",
            format!("clients on protocol {} share this daemon", old.join(", ")),
            format!("they lack the features of protocol {PROTOCOL} (deadlines, lane hints)"),
            "update those harnesses",
        ));
    }
    report.add("clients", json!({"by_protocol": by_protocol}), found);
}

fn launch_section(settings: &Value, joined: Option<&Joined>, report: &mut Report) -> Res<()> {
    let state = state_dir(&root_path(settings)?);
    let launch = system::read_json_object(&state.join(format!("{INSTANCE}.launch.json")));
    let survival = launch.get("survival").cloned().unwrap_or(Value::Null);
    let truthy = |value: Option<&Value>| value.filter(|item| py_truthy(item)).cloned();
    let job = joined
        .and_then(|got| truthy(got.health.get("processJob")))
        .or_else(|| truthy(launch.get("processJob")))
        .or_else(|| survival.as_object().and_then(|map| map.get("processJob").cloned()))
        .unwrap_or(Value::Null);
    let text = if survival.is_null() { String::new() } else { pytext::dumps(&survival, Dumps::Spaced) };
    let mut found = Vec::new();
    if launch.get("daemon_dies_with_harness").is_some_and(py_truthy) || text.contains("dies_with_harness") {
        found.push(finding(
            "daemon_dies_with_harness",
            "warn",
            "the daemon dies with the harness that started it",
            "closing that harness stops the daemon for every other agent",
            "start it detached: backend action=install, then restart",
        ));
    }
    if job.is_object() && (job.get("killOnClose").is_some_and(py_truthy) || job.get("kill_on_close").is_some_and(py_truthy)) {
        found.push(finding(
            "daemon_in_kill_on_close_job",
            "warn",
            "the daemon runs inside a kill-on-close job object (D65)",
            "its parent's exit ends it and every other agent's session",
            "start the harness outside a kill-on-close job, or use a detached start",
        ));
    }
    report.add("launch", json!({"spawn": launch.get("spawn"), "survival": survival, "processJob": job}), found);
    Ok(())
}

/// `os.walk` with `dirs` filtered: this folder's files first, then its folders in listing order.
fn walk_tmp(folder: &Path, now: SystemTime, old: &mut Vec<String>) {
    let mut folders: Vec<PathBuf> = Vec::new();
    for item in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        let Ok(kind) = item.file_type() else { continue };
        if kind.is_dir() {
            if !matches!(name.as_str(), "project" | "gen" | ".git") {
                folders.push(item.path());
            }
        } else if name.ends_with(".tmp")
            && let Ok(modified) = item.metadata().and_then(|stat| stat.modified())
            && now.duration_since(modified).is_ok_and(|age| age.as_secs_f64() > TMP_AGE_S)
        {
            old.push(item.path().to_string_lossy().into_owned());
        }
    }
    for child in folders {
        walk_tmp(&child, now, old);
    }
}

fn tmp_section(settings: &Value, report: &mut Report) -> Res<()> {
    let mut old = Vec::new();
    walk_tmp(&root_path(settings)?, SystemTime::now(), &mut old);
    let mut found = Vec::new();
    if let Some(first) = old.first() {
        let quoted: Vec<String> = old.iter().take(3).map(|path| format!("\"{path}\"")).collect();
        found.push(finding(
            "tmp_leftovers",
            "warn",
            format!("{} leftover .tmp file(s), e.g. {first}", old.len()),
            "a writer was killed between write and rename; nothing sweeps them",
            format!("delete after checking: {}", quoted.join(" ")),
        ));
    }
    let shown: Vec<&String> = old.iter().take(50).collect();
    report.add("tmp", json!({"count": old.len(), "files": shown}), found);
    Ok(())
}

fn connections_section(report: &mut Report) {
    // Library 1.1.0 times its own waits: this host never abandons a call, so the registry of hydra.2/3 is always empty.
    let snapshot =
        json!({"abandoned": {"user": 0, "probe": 0, "userCap": USER_CAP, "probeCap": PROBE_CAP, "items": []}, "reads": {}, "closing": []});
    report.add("connections", snapshot, Vec::new());
}

/// Runs one section: an exception becomes its `<name>_failed` finding, what only Python words goes to Python.
fn guarded(report: &mut Report, name: &str, wanted: bool, step: impl FnOnce(&mut Report) -> Res<()>) -> Res<()> {
    if !wanted {
        return Ok(());
    }
    match step(report) {
        Ok(()) => Ok(()),
        Err(fail @ Fail::Delegate(_)) => Err(fail),
        Err(Fail::Raise { class, message }) => {
            report.add(
                name,
                json!({"error": message}),
                vec![finding(
                    &format!("{name}_failed"),
                    "warn",
                    format!("the {name} check failed: {class}: {message}"),
                    "the doctor itself could not finish this section",
                    "report this with the doctor output",
                )],
            );
            Ok(())
        }
    }
}

fn diagnose(settings: &Value, sections: Option<&[String]>) -> Res<Report> {
    let wanted = |name: &str| sections.is_none_or(|list| list.iter().any(|item| item == name));
    let mut report = Report::default();
    let joined = if wanted("daemon") || wanted("other_daemons") || wanted("engine") {
        match daemon_section(settings, &mut report) {
            Ok(joined) => joined,
            Err(fail @ Fail::Delegate(_)) => return Err(fail),
            Err(Fail::Raise { message, .. }) => {
                report.add(
                    "daemon",
                    json!({"error": message}),
                    vec![finding("daemon_failed", "warn", format!("the daemon check failed: {message}"), "", "backend action=status")],
                );
                None
            }
        }
    } else {
        None
    };
    let joined = joined.as_ref();
    guarded(&mut report, "root", wanted("root"), |report| root_section(settings, report))?;
    guarded(&mut report, "engine", wanted("engine"), |report| {
        engine_section(settings, joined.map(|got| &got.hello), report);
        Ok(())
    })?;
    guarded(&mut report, "jdk", wanted("jdk"), |report| {
        jdk_section(settings, report);
        Ok(())
    })?;
    guarded(&mut report, "filesystem", wanted("filesystem"), |report| filesystem_section(settings, report))?;
    guarded(&mut report, "other_daemons", wanted("other_daemons"), |report| other_daemons_section(settings, report))?;
    guarded(&mut report, "lanes", wanted("lanes"), |report| {
        lanes_section(joined, report);
        Ok(())
    })?;
    guarded(&mut report, "lineage", wanted("lineage"), |report| lineage_section(settings, report))?;
    guarded(&mut report, "backups", wanted("backups"), |report| backups_section(settings, report))?;
    guarded(&mut report, "stores", wanted("stores"), |report| stores_section(settings, report))?;
    guarded(&mut report, "clients", wanted("clients"), |report| {
        clients_section(joined, report);
        Ok(())
    })?;
    guarded(&mut report, "launch", wanted("launch"), |report| launch_section(settings, joined, report))?;
    guarded(&mut report, "tmp", wanted("tmp"), |report| tmp_section(settings, report))?;
    guarded(&mut report, "connections", wanted("connections"), |report| {
        connections_section(report);
        Ok(())
    })?;
    report.sections.retain(|(name, _, _)| wanted(name));
    report.sections.sort_by_key(|(name, _, _)| SECTIONS.iter().position(|known| known == name));
    Ok(report)
}

/// `doctor.handle`: findings and their summary, the sections with `options.verbose`.
///
/// # Errors
/// `ValueError` for bad `options.sections`.
pub fn handle(settings: &Value, options: &Map<String, Value>) -> Res<String> {
    let sections: Option<Vec<String>> = match options.get("sections") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
            let names: Vec<String> = items.iter().map(py_str).collect();
            let unknown: Vec<Value> = names.iter().filter(|name| !SECTIONS.contains(&name.as_str())).map(|name| json!(name)).collect();
            if !unknown.is_empty() {
                return Err(Fail::value(format!(
                    "unknown doctor section(s) {}; known: {}",
                    py_repr(&Value::Array(unknown)),
                    SECTIONS.join(", ")
                )));
            }
            Some(names)
        }
        Some(_) => return Err(Fail::value("doctor options.sections must be a list of section names")),
    };
    // `sections or SECTIONS`: an empty list asks for all of them
    let sections = sections.filter(|names| !names.is_empty());
    let report = diagnose(settings, sections.as_deref())?;
    let findings: Vec<Value> = report.sections.iter().flat_map(|(_, _, found)| found.iter().cloned()).collect();
    let count = |level: &str| findings.iter().filter(|item| item["level"] == level).count();
    let mut out = json!({"findings": findings, "summary": {"errors": count("error"), "warnings": count("warn"), "info": count("info")}});
    if options.get("verbose").is_some_and(py_truthy)
        && let Some(map) = out.as_object_mut()
    {
        let data: Map<String, Value> = report.sections.iter().map(|(name, data, _)| (name.clone(), data.clone())).collect();
        map.insert("sections".to_owned(), Value::Object(data));
    }
    Ok(pytext::dumps(&out, Dumps::Indent2))
}
