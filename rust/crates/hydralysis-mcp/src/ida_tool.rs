//! The `ida` MCP tool: one catalog entry for the cross-platform IDA worker pool in `hy-ida`.
//!
//! IDA is optional and stays a separate backend. With an IDA Pro 9 on the machine the tool starts it on the first call and keeps
//! one worker per database; without one it refuses with a reason, and every other tool works as before.

use hy_engine::pytext::{self, Dumps};
use hy_ida::config::{self, save_ida_config, IdaConfig};
use hy_ida::error::IdaError;
use hy_ida::idat::IdatTransport;
use hy_ida::lifecycle::{IdaPool, OpenIdbRequest, PoolConfig};
use hy_ida::sandbox::SandboxPolicy;
use hy_ida::tools::IdaContext;
use hy_ida::transport::{ExternalCommandTransport, IdaTransport};
use hy_store::config::{self as store_config, py_str, py_truthy};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::tools::Stop;

type CurrentIda = (String, Arc<IdaContext>);

static CURRENT: OnceLock<Mutex<Option<CurrentIda>>> = OnceLock::new();

/// Format one IDA reply as the other structured MCP tools format JSON.
pub fn reply_text(value: &Value) -> String {
    pytext::dumps(value, Dumps::Indent2)
}

fn value_error(message: impl std::fmt::Display) -> Stop {
    Stop::Refused(format!("ValueError: {message}"))
}

fn ida_error(error: IdaError) -> Stop {
    let detail = error.to_string();
    let class = match &error {
        IdaError::InvalidArgument(_) | IdaError::Config(_) | IdaError::SandboxRefused(_) => "ValueError",
        IdaError::NotFound(_) => "FileNotFoundError",
        IdaError::Cancelled(_) => "CancelledError",
        _ => "RuntimeError",
    };
    Stop::Refused(format!("{class}: {detail}"))
}

fn context() -> Result<Arc<IdaContext>, Stop> {
    let loaded = store_config::load().map_err(|error| Stop::Refused(error.to_string()))?;
    let root = PathBuf::from(py_str(&loaded["root"]));
    let Some(cfg) = config::resolve_ida_config(&loaded, &root).map_err(ida_error)? else {
        return Err(value_error(
            "no IDA Pro installation found; use ghidra_query instead, or name IDA's folder with ida action=install options={\"ida_dir\":\"<folder>\"}",
        ));
    };
    if cfg.seal.as_deref().is_some_and(|seal| seal != config::compute_seal(&cfg)) {
        return Err(ida_error(IdaError::Config("backend.json ida seal mismatch; re-register IDA backend".into())));
    }
    let fingerprint =
        store_config::dumps_sorted(&serde_json::to_value(&cfg).map_err(|error| ida_error(IdaError::Config(error.to_string())))?);
    let slot = CURRENT.get_or_init(|| Mutex::new(None));
    let mut guard = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((known, context)) = guard.as_ref() {
        if known == &fingerprint {
            return Ok(Arc::clone(context));
        }
    }
    if let Some((_, previous)) = guard.take() {
        let _ = previous.pool.close_all();
    }
    let transport: Arc<dyn IdaTransport> =
        if cfg.worker_command.is_empty() { Arc::new(IdatTransport::new(&root)) } else { Arc::new(ExternalCommandTransport) };
    let pool = Arc::new(IdaPool::new(cfg, PoolConfig::default(), transport));
    pool.share();
    let evidence = store_config::evidence_path("").ok();
    let mut context = IdaContext::new(pool, &root, SandboxPolicy::default(), evidence);
    if let Ok(facts) = store_config::facts_path("") {
        context = context.with_facts(facts);
    }
    let context = Arc::new(context);
    *guard = Some((fingerprint, Arc::clone(&context)));
    Ok(context)
}

/// Close the process-wide pool for `backend action=stop`; absence of an IDA context is not an error.
pub fn close_all() {
    let Some(slot) = CURRENT.get() else { return };
    let context = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().map(|(_, context)| Arc::clone(context));
    if let Some(context) = context {
        let _ = context.pool.close_all();
    }
}

fn options(args: &Map<String, Value>) -> Map<String, Value> {
    match args.get("options") {
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    }
}

fn field<'a>(args: &'a Map<String, Value>, opts: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    opts.get(key).or_else(|| args.get(key)).filter(|value| !value.is_null())
}

fn string_field(args: &Map<String, Value>, opts: &Map<String, Value>, key: &str) -> String {
    field(args, opts, key).filter(|value| py_truthy(value)).map(py_str).unwrap_or_default()
}

fn required_string(args: &Map<String, Value>, opts: &Map<String, Value>, key: &str) -> Result<String, Stop> {
    let value = string_field(args, opts, key);
    if value.is_empty() {
        Err(value_error(format!("ida {key} is required")))
    } else {
        Ok(value)
    }
}

fn bool_field(args: &Map<String, Value>, opts: &Map<String, Value>, key: &str, default: bool) -> Result<bool, Stop> {
    match field(args, opts, key) {
        None => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(value_error(format!("ida {key} must be a boolean"))),
    }
}

fn integer_field(args: &Map<String, Value>, opts: &Map<String, Value>, key: &str, default: i64) -> Result<i64, Stop> {
    match field(args, opts, key) {
        None => Ok(default),
        Some(Value::Bool(_)) => Err(value_error(format!("ida {key} must be an integer"))),
        Some(value) => value.as_i64().ok_or_else(|| value_error(format!("ida {key} must be an integer"))),
    }
}

fn timeout_field(args: &Map<String, Value>, opts: &Map<String, Value>, key: &str) -> Result<Option<u64>, Stop> {
    let value = integer_field(args, opts, key, 0)?;
    if value < 0 {
        return Err(value_error(format!("ida {key} must be non-negative")));
    }
    Ok((value > 0).then_some(value as u64))
}

fn usize_field(args: &Map<String, Value>, opts: &Map<String, Value>, key: &str, default: i64) -> Result<usize, Stop> {
    usize::try_from(integer_field(args, opts, key, default)?).map_err(|_| value_error(format!("ida {key} must be non-negative")))
}

/// The program a call is about: its executable, when the call names one, and its database.
struct Subject {
    exe: Option<PathBuf>,
    idb: PathBuf,
    /// The registered target, or the file's name.
    target: String,
}

/// The database is `idb`, or the one beside the executable when somebody made it there already, or one in Hydralysis's data
/// folder, named by the program's SHA-256.
fn subject(args: &Map<String, Value>, opts: &Map<String, Value>) -> Result<Subject, Stop> {
    let (idb, target) = (string_field(args, opts, "idb"), string_field(args, opts, "target"));
    let mut exe = string_field(args, opts, "exe");
    let named = |path: &Path| path.file_stem().map(|name| name.to_string_lossy().into_owned()).unwrap_or_else(|| "ida".into());
    if !idb.is_empty() {
        let idb = PathBuf::from(idb);
        let target = if target.is_empty() { named(&idb) } else { target };
        return Ok(Subject { exe: (!exe.is_empty()).then(|| PathBuf::from(exe)), idb, target });
    }
    if exe.is_empty() && target.is_empty() {
        return Err(value_error("ida needs exe, idb or a registered target"));
    }
    let loaded = store_config::load().map_err(|error| Stop::Refused(error.to_string()))?;
    let root = PathBuf::from(py_str(&loaded["root"]));
    let settings = loaded.as_object().cloned().unwrap_or_default();
    if exe.is_empty() {
        let registered = hy_host::targets::configured(&settings).map_err(value_error)?;
        exe = registered.get(&target).and_then(|row| row.get("exe")).and_then(Value::as_str).unwrap_or_default().to_owned();
        if exe.is_empty() {
            return Err(value_error(format!("target {target:?} is not registered with an executable; name exe or idb")));
        }
    }
    let path = PathBuf::from(&exe);
    let beside = [path.with_extension("i64"), path.with_extension("idb")].into_iter().find(|file| file.is_file());
    let idb = match beside {
        Some(idb) => idb,
        None => {
            let digest =
                hy_host::targets::exe_sha256(&settings, &exe).map_err(|error| value_error(format!("cannot read {exe}: {error}")))?;
            IdatTransport::databases(&root).join(&digest[..16]).join(format!("{}.i64", named(&path)))
        }
    };
    let target = if target.is_empty() { named(&path) } else { target };
    Ok(Subject { exe: Some(path), idb, target })
}

/// What the user of an IDA window that has TARGET's database open changed there, recorded in the shared change log so that a
/// ghidra_query sees it too. Nothing happens, and nothing is opened, unless such a window announced itself beside the database.
pub(crate) fn drain_window(target: &str) {
    let Ok(loaded) = store_config::load() else { return };
    let root = PathBuf::from(py_str(&loaded["root"]));
    let settings = loaded.as_object().cloned().unwrap_or_default();
    let Ok(registered) = hy_host::targets::configured(&settings) else { return };
    let Some(row) = registered.get(target) else { return };
    let (Some(exe), Some(sha256)) = (row.get("exe").and_then(Value::as_str), row.get("sha256").and_then(Value::as_str)) else { return };
    let path = PathBuf::from(exe);
    let named = path.file_stem().map(|name| name.to_string_lossy().into_owned()).unwrap_or_else(|| "ida".into());
    let idb = [path.with_extension("i64"), path.with_extension("idb")]
        .into_iter()
        .find(|file| file.is_file())
        .unwrap_or_else(|| IdatTransport::databases(&root).join(sha256.get(..16).unwrap_or(sha256)).join(format!("{named}.i64")));
    let mut announced = idb.clone().into_os_string();
    announced.push(".hydralysis");
    let Ok(text) = std::fs::read_to_string(&announced) else { return };
    let pid = serde_json::from_str::<Value>(&text).ok().and_then(|marker| marker.get("pid").and_then(Value::as_u64));
    if pid.and_then(|pid| u32::try_from(pid).ok()).and_then(hy_core::process::started).is_none() {
        // a window that ended without its plugin's goodbye
        let _ = std::fs::remove_file(&announced);
        return;
    }
    let Ok(context) = context() else { return };
    if context.pool.worker_metadata(&idb).is_none() {
        let request = OpenIdbRequest {
            exe: Some(path),
            idb: idb.clone(),
            expected_sha256: Some(sha256.to_owned()),
            reanalyze: false,
            timeout_s: Some(5),
        };
        if context.open_with_cancel(target, &request, false, None).is_err() {
            return;
        }
    }
    context.window_changes(&idb);
}

/// How long an MCP call waits for the first analysis before it answers `analyzing`; a terminal call waits until it is done.
const FIRST_WAIT_S: u64 = 45;

fn strings_field(args: &Map<String, Value>, opts: &Map<String, Value>, key: &str) -> Result<Vec<String>, Stop> {
    match field(args, opts, key) {
        None => Ok(Vec::new()),
        Some(Value::Array(rows)) => rows
            .iter()
            .map(|row| row.as_str().map(str::to_owned).ok_or_else(|| value_error(format!("ida {key} must be strings"))))
            .collect(),
        Some(Value::String(one)) => Ok(one.split_whitespace().map(str::to_owned).collect()),
        Some(_) => Err(value_error(format!("ida {key} must be a string or an array of strings"))),
    }
}

/// `decompile engine=ghidra|both`: the registered target's Ghidra decompile, with Hex-Rays' beside it for `both`, as
/// ghidra_query answers it.
fn both_engines(
    args: &Map<String, Value>,
    opts: &Map<String, Value>,
    engine: &str,
    cancelled: Option<hy_host::link::Cancel>,
) -> Result<Value, Stop> {
    if engine != "ghidra" && engine != "both" {
        return Err(value_error("ida engine must be ida, ghidra or both"));
    }
    let target = string_field(args, opts, "target");
    if target.is_empty() {
        return Err(value_error(format!("engine={engine} needs the target registered with prepare (target=<name>)")));
    }
    let mut query = Map::new();
    query.insert("target".into(), Value::String(target));
    query.insert("action".into(), Value::String("decompile".into()));
    query.insert("address".into(), Value::String(required_string(args, opts, "address")?));
    if engine == "both" {
        query.insert("options".into(), serde_json::json!({"engine": "both"}));
    }
    let text = crate::tools::ghidra_query_text(&query, cancelled)?;
    serde_json::from_str(&text).map_err(|error| Stop::Refused(format!("RuntimeError: ghidra_query answered no JSON: {error}")))
}

fn install(args: &Map<String, Value>, opts: &Map<String, Value>) -> Result<Value, Stop> {
    let loaded = store_config::load().map_err(|error| Stop::Refused(error.to_string()))?;
    let root = PathBuf::from(py_str(&loaded["root"]));
    let mut ida_dir = string_field(args, opts, "ida_dir");
    if ida_dir.is_empty() {
        let found = hy_ida::idat::discover();
        ida_dir =
            found.ok_or_else(|| value_error("no IDA Pro installation found; name its folder in options.ida_dir"))?.display().to_string();
    }
    if !Path::new(&ida_dir).is_dir() {
        return Err(value_error(format!("ida_dir {ida_dir} is not a folder")));
    }
    let idat_path = string_field(args, opts, "idat_path");
    let worker_command = strings_field(args, opts, "worker_command")?;
    let engine_version = string_field(args, opts, "engine_version");
    let mode = string_field(args, opts, "mode");
    let cfg = IdaConfig {
        ida_dir: PathBuf::from(ida_dir),
        idat_path: (!idat_path.is_empty()).then_some(PathBuf::from(idat_path)),
        worker_command,
        engine_version: if engine_version.is_empty() { config::DEFAULT_ENGINE_VERSION.into() } else { engine_version },
        mode: if mode.is_empty() { config::DEFAULT_MODE.into() } else { mode },
        seal: None,
    };
    let saved = save_ida_config(&root, &cfg).map_err(ida_error)?;
    close_all();
    let plugin = match hy_ida::idat::install_plugin() {
        Ok(path) => serde_json::json!({"path": path.to_string_lossy(), "state": "current",
            "next": "an IDA window loads it with the next database it opens; Hydralysis then works through that window"}),
        Err(error) => serde_json::json!({"state": "missing", "error": error.to_string()}),
    };
    Ok(serde_json::json!({"kind":"install","engine":"ida","state":"registered","backend":saved,"window_plugin":plugin}))
}

pub fn call(args: &Map<String, Value>, cancelled: Option<hy_host::link::Cancel>) -> Result<Value, Stop> {
    let opts = options(args);
    let action = string_field(args, &opts, "action");
    if action == "install" {
        return install(args, &opts);
    }
    if action == "status" {
        let loaded = store_config::load().map_err(|error| Stop::Refused(error.to_string()))?;
        let root = PathBuf::from(py_str(&loaded["root"]));
        let report = config::inspect_ida_backend(&loaded, &root).map_err(ida_error)?;
        let mut report = serde_json::to_value(report).map_err(|error| ida_error(IdaError::Config(error.to_string())))?;
        if let Some(object) = report.as_object_mut() {
            object.insert("window_plugin".into(), serde_json::json!(hy_ida::idat::plugin_state()));
        }
        return Ok(report);
    }
    let actions = ["open", "close", "functions", "decompile", "disasm", "xrefs", "strings", "types", "script"];
    if !actions.contains(&action.as_str()) {
        return Err(value_error(
            "ida action must be install, status, open, close, functions, decompile, disasm, xrefs, strings, types or script",
        ));
    }
    let engine = string_field(args, &opts, "engine");
    if action == "decompile" && !matches!(engine.as_str(), "" | "ida") {
        return both_engines(args, &opts, &engine, cancelled);
    }
    let Subject { exe, idb, target } = subject(args, &opts)?;
    let context = context()?;
    let open = |reanalyze: bool, evidence: bool| {
        let sha = string_field(args, &opts, "sha256");
        let request = OpenIdbRequest {
            exe: exe.clone(),
            idb: idb.clone(),
            expected_sha256: (!sha.is_empty()).then_some(sha),
            reanalyze,
            timeout_s: match if action == "open" { timeout_field(args, &opts, "timeout_s")? } else { None } {
                None if cancelled.is_some() => Some(FIRST_WAIT_S),
                given => given,
            },
        };
        let check = cancelled.as_ref().map(|flag| move || (**flag)());
        let cancel = check.as_ref().map(|check| check as &dyn Fn() -> bool);
        context.open_with_cancel(&target, &request, evidence, cancel).map_err(ida_error)
    };
    if action == "open" {
        return open(bool_field(args, &opts, "reanalyze", false)?, bool_field(args, &opts, "evidence", true)?);
    }
    // any other action opens the database it needs, and waits for an analysis that is still going on
    if action != "close" && context.pool.worker_metadata(&idb).is_none_or(|meta| meta.analyzing) {
        let opened = open(false, false)?;
        if opened["state"] == "analyzing" {
            return Ok(opened);
        }
    }
    match action.as_str() {
        "close" => context.close(&idb).map_err(ida_error),
        "functions" => {
            let limit = usize_field(args, &opts, "limit", 100)?;
            let contains = string_field(args, &opts, "contains");
            let cursor = string_field(args, &opts, "cursor");
            context
                .functions(
                    &idb,
                    (!contains.is_empty()).then_some(contains.as_str()),
                    limit,
                    (!cursor.is_empty()).then_some(cursor.as_str()),
                )
                .map_err(ida_error)
        }
        "decompile" => {
            let addresses = match field(args, &opts, "addresses") {
                Some(Value::Array(rows)) => rows
                    .iter()
                    .map(|row| row.as_str().map(str::to_owned).ok_or_else(|| value_error("ida addresses must be strings")))
                    .collect::<Result<Vec<_>, _>>()?,
                _ => vec![required_string(args, &opts, "address")?],
            };
            context
                .decompile(
                    &idb,
                    &target,
                    &addresses,
                    bool_field(args, &opts, "refresh", false)?,
                    bool_field(args, &opts, "evidence", true)?,
                )
                .map_err(ida_error)
        }
        "disasm" => {
            let address = required_string(args, &opts, "address")?;
            context.disasm(&idb, &address, usize_field(args, &opts, "count", 40)?).map_err(ida_error)
        }
        "xrefs" => {
            let address = required_string(args, &opts, "address")?;
            let direction = string_field(args, &opts, "direction");
            let direction = if direction.is_empty() { "both".into() } else { direction };
            context.xrefs(&idb, &address, &direction, usize_field(args, &opts, "limit", 100)?).map_err(ida_error)
        }
        "strings" => {
            let contains = string_field(args, &opts, "contains");
            let cursor = string_field(args, &opts, "cursor");
            context
                .strings(
                    &idb,
                    (!contains.is_empty()).then_some(contains.as_str()),
                    usize_field(args, &opts, "min_length", 4)?,
                    bool_field(args, &opts, "with_xrefs", true)?,
                    usize_field(args, &opts, "limit", 100)?,
                    (!cursor.is_empty()).then_some(cursor.as_str()),
                )
                .map_err(ida_error)
        }
        "types" => {
            let type_action = string_field(args, &opts, "type_action");
            let type_action = if type_action.is_empty() { string_field(args, &opts, "types_action") } else { type_action };
            let type_action = if type_action.is_empty() { "list".into() } else { type_action };
            let name = string_field(args, &opts, "name");
            let declaration = string_field(args, &opts, "declaration");
            let address = string_field(args, &opts, "address");
            let (contains, cursor) = (string_field(args, &opts, "contains"), string_field(args, &opts, "cursor"));
            context
                .types(
                    &idb,
                    &type_action,
                    (!name.is_empty()).then_some(name.as_str()),
                    (!declaration.is_empty()).then_some(declaration.as_str()),
                    (!address.is_empty()).then_some(address.as_str()),
                    (Some(contains.as_str()), Some(cursor.as_str()), usize_field(args, &opts, "limit", 100)?),
                )
                .map_err(ida_error)
        }
        "script" => {
            let code = required_string(args, &opts, "code")?;
            let script_args = strings_field(args, &opts, "args")?;
            let timeout = timeout_field(args, &opts, "timeout_s")?;
            context.script(&idb, &code, &script_args, timeout, field(args, &opts, "readonly").and_then(Value::as_bool)).map_err(ida_error)
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn refused<T>(result: Result<T, Stop>) -> String {
        match result {
            Err(Stop::Refused(text)) => text,
            _ => panic!("expected a refusal"),
        }
    }

    #[test]
    fn an_unknown_action_is_refused_before_any_backend_lookup() {
        let args = object(json!({"action":"nope"}));
        let text = refused(call(&args, None));
        assert!(text.starts_with("ValueError: ida action must be install, status, open"), "{text}");
    }

    #[test]
    fn a_database_action_names_its_program_before_any_backend_lookup() {
        let args = object(json!({"action":"functions"}));
        assert_eq!(refused(call(&args, None)), "ValueError: ida needs exe, idb or a registered target");
    }

    #[test]
    fn numeric_and_boolean_options_are_strict() {
        let args = object(json!({"timeout_s":-1}));
        assert_eq!(refused(timeout_field(&args, &Map::new(), "timeout_s")), "ValueError: ida timeout_s must be non-negative");
        let args = object(json!({"limit":true}));
        assert_eq!(refused(usize_field(&args, &Map::new(), "limit", 100)), "ValueError: ida limit must be an integer");
        let args = object(json!({"reanalyze":1}));
        assert_eq!(refused(bool_field(&args, &Map::new(), "reanalyze", false)), "ValueError: ida reanalyze must be a boolean");
    }

    #[test]
    fn worker_command_accepts_an_array_or_a_command_string() {
        let args = object(json!({"worker_command":["worker","--flag"]}));
        assert_eq!(strings_field(&args, &Map::new(), "worker_command").unwrap(), vec!["worker", "--flag"]);
        let args = object(json!({"options":{"worker_command":"worker --flag"}}));
        let opts = options(&args);
        assert_eq!(strings_field(&args, &opts, "worker_command").unwrap(), vec!["worker", "--flag"]);
        let args = object(json!({"worker_command":[1]}));
        assert_eq!(refused(strings_field(&args, &Map::new(), "worker_command")), "ValueError: ida worker_command must be strings");
    }
}
