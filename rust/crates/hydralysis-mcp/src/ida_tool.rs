//! The `ida` MCP tool: one catalog entry for the cross-platform IDA worker pool in `hy-ida`.
//!
//! IDA is optional and stays a separate backend. With an IDA Pro 9 on the machine the tool starts it on the first call and keeps
//! one worker per database; without one it refuses with a reason, and every other tool works as before.

use hy_engine::pytext::{self, Dumps};
use hy_ida::config::{self, save_ida_config, IdaConfig};
use hy_ida::error::IdaError;
use hy_ida::idat::IdatTransport;
use hy_ida::lifecycle::{IdaPool, LoadOptions, OpenIdbRequest, PoolConfig};
use hy_ida::protocol::{METHOD_COMMENT, METHOD_DEFINE, METHOD_PATCH, METHOD_RENAME};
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

/// The IDA context this server already has, without starting one.
fn current() -> Option<Arc<IdaContext>> {
    CURRENT.get()?.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().map(|(_, context)| Arc::clone(context))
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
        // with one database open in this server, a call that names none is about that one
        if let Some(context) = current() {
            let open = context.pool.open_databases();
            if let [only] = open.as_slice() {
                return Ok(Subject { exe: None, idb: only.idb.clone(), target: named(&only.idb) });
            }
            if open.len() > 1 {
                return Err(value_error(format!(
                    "ida has {} databases open; name one with exe, idb or target (ida action=databases lists them)",
                    open.len()
                )));
            }
        }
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
            load: Default::default(),
        };
        if context.open_with_cancel(target, &request, false, None).is_err() {
            return;
        }
    }
    context.window_changes(&idb);
}

/// What an edit needs, checked before any IDA starts.
fn edit_arguments(action: &str, args: &Map<String, Value>, opts: &Map<String, Value>) -> Result<(), Stop> {
    let needs = |key: &str| required_string(args, opts, key).map(drop);
    match action {
        "rename" => needs("address").and(needs("name")),
        "comment" => {
            needs("address")?;
            match field(args, opts, "text").or_else(|| field(args, opts, "comment")) {
                Some(Value::String(_)) => Ok(()),
                None => Err(value_error("ida text is required (an empty text removes the comment)")),
                Some(_) => Err(value_error("ida text must be a string")),
            }
        }
        "patch" if bool_field(args, opts, "revert", false)? => {
            needs("address")?;
            match usize_field(args, opts, "size", 0)? {
                0 => Err(value_error("ida revert needs size, the number of bytes to put back")),
                _ => Ok(()),
            }
        }
        "patch" => {
            needs("address")?;
            let bytes = required_string(args, opts, "bytes")?;
            let digits: String = bytes.chars().filter(|c| !c.is_whitespace()).collect();
            if !digits.len().is_multiple_of(2) || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(value_error("ida bytes must be hexadecimal, such as 90 90 or 9090"));
            }
            Ok(())
        }
        "define" => {
            needs("address")?;
            let kind = required_string(args, opts, "kind")?;
            if ["function", "code", "data", "string", "undefine"].contains(&kind.as_str()) {
                Ok(())
            } else {
                Err(value_error("ida kind must be function, code, data, string or undefine"))
            }
        }
        "set_type" => needs("address").and(needs("declaration")),
        _ => Ok(()),
    }
}

/// The actions about one database; `install`, `status`, `reference` and `databases` are about none.
const ACTIONS: [&str; 15] = [
    "open",
    "close",
    "functions",
    "decompile",
    "disasm",
    "xrefs",
    "strings",
    "types",
    "script",
    "rename",
    "comment",
    "patch",
    "define",
    "set_type",
    "save",
];

/// `reference`: IDA's Python API (IDAPython and ida-domain) searched offline, for writing a `script`.
fn reference(args: &Map<String, Value>, opts: &Map<String, Value>) -> Result<Value, Stop> {
    let query = string_field(args, opts, "query");
    let query = if query.is_empty() { string_field(args, opts, "contains") } else { query };
    let loaded = store_config::load().map_err(|error| Stop::Refused(error.to_string()))?;
    let root = PathBuf::from(py_str(&loaded["root"]));
    let Some(cfg) = config::resolve_ida_config(&loaded, &root).map_err(ida_error)? else {
        return Err(value_error(
            "no IDA Pro installation found; name IDA's folder with ida action=install options={\"ida_dir\":\"<folder>\"}",
        ));
    };
    let idat = cfg
        .idat_path
        .clone()
        .filter(|path| path.is_file())
        .ok_or_else(|| value_error("no idat executable in the registered IDA folder"))?;
    let module = string_field(args, opts, "module");
    hy_ida::reference::search(
        &idat,
        &root.join("ida"),
        &query,
        (!module.is_empty()).then_some(module.as_str()),
        usize_field(args, opts, "limit", 10)?,
    )
    .map_err(ida_error)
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

/// How a new database is loaded: `processor`, `loader` and `base` (a number, or hexadecimal text).
fn load_options(args: &Map<String, Value>, opts: &Map<String, Value>) -> Result<LoadOptions, Stop> {
    let text = |key: &str| Some(string_field(args, opts, key)).filter(|value| !value.is_empty());
    let base = match field(args, opts, "base") {
        None => None,
        Some(Value::Number(number)) => Some(number.as_u64().ok_or_else(|| value_error("ida base must be a non-negative integer"))?),
        Some(Value::String(text)) => {
            let digits = text.trim().trim_start_matches("0x").trim_start_matches("0X");
            Some(u64::from_str_radix(digits, 16).map_err(|_| value_error("ida base must be an integer or hexadecimal text"))?)
        }
        Some(_) => return Err(value_error("ida base must be an integer or hexadecimal text")),
    };
    Ok(LoadOptions { processor: text("processor"), loader: text("loader"), base })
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
    if action == "reference" {
        return reference(args, &opts);
    }
    if action == "databases" {
        return Ok(context()?.databases());
    }
    if !ACTIONS.contains(&action.as_str()) {
        return Err(value_error(format!("ida action must be install, status, {}, reference or databases", ACTIONS.join(", "))));
    }
    let engine = string_field(args, &opts, "engine");
    if action == "decompile" && !matches!(engine.as_str(), "" | "ida") {
        return both_engines(args, &opts, &engine, cancelled);
    }
    edit_arguments(&action, args, &opts)?;
    let load = load_options(args, &opts)?;
    let Subject { exe, idb, target } = subject(args, &opts)?;
    let context = context()?;
    let open = |reanalyze: bool, evidence: bool| {
        let sha = string_field(args, &opts, "sha256");
        let request = OpenIdbRequest {
            exe: exe.clone(),
            idb: idb.clone(),
            expected_sha256: (!sha.is_empty()).then_some(sha),
            reanalyze,
            load: load.clone(),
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
            let limits = (timeout_field(args, &opts, "timeout_s")?, field(args, &opts, "readonly").and_then(Value::as_bool));
            let session = string_field(args, &opts, "session");
            context.script_in(&idb, &code, &script_args, limits, Some(session.as_str())).map_err(ida_error)
        }
        "rename" => {
            let mut params = Map::new();
            params.insert("address".into(), Value::String(required_string(args, &opts, "address")?));
            params.insert("name".into(), Value::String(required_string(args, &opts, "name")?));
            let local = string_field(args, &opts, "local");
            if !local.is_empty() {
                params.insert("local".into(), Value::String(local));
            }
            context.edit(&idb, METHOD_RENAME, params).map_err(ida_error)
        }
        "comment" => {
            let mut params = Map::new();
            params.insert("address".into(), Value::String(required_string(args, &opts, "address")?));
            // an empty text removes the comment
            let text = field(args, &opts, "text").or_else(|| field(args, &opts, "comment"));
            let text = text.and_then(Value::as_str).unwrap_or_default().to_owned();
            params.insert("comment".into(), Value::String(text));
            params.insert("function".into(), Value::Bool(bool_field(args, &opts, "function", false)?));
            params.insert("repeatable".into(), Value::Bool(bool_field(args, &opts, "repeatable", false)?));
            context.edit(&idb, METHOD_COMMENT, params).map_err(ida_error)
        }
        "patch" => {
            let mut params = Map::new();
            params.insert("address".into(), Value::String(required_string(args, &opts, "address")?));
            let revert = bool_field(args, &opts, "revert", false)?;
            params.insert("revert".into(), Value::Bool(revert));
            if revert {
                params.insert("size".into(), serde_json::json!(usize_field(args, &opts, "size", 0)?));
            } else {
                params.insert("bytes".into(), Value::String(required_string(args, &opts, "bytes")?));
            }
            let expect = string_field(args, &opts, "expect");
            if !expect.is_empty() {
                params.insert("expect".into(), Value::String(expect));
            }
            context.edit(&idb, METHOD_PATCH, params).map_err(ida_error)
        }
        "define" => {
            let kind = required_string(args, &opts, "kind")?;
            let mut params = Map::new();
            params.insert("address".into(), Value::String(required_string(args, &opts, "address")?));
            params.insert("kind".into(), Value::String(kind));
            params.insert("size".into(), serde_json::json!(usize_field(args, &opts, "size", 0)?));
            let end = string_field(args, &opts, "end");
            if !end.is_empty() {
                params.insert("end".into(), Value::String(end));
            }
            context.edit(&idb, METHOD_DEFINE, params).map_err(ida_error)
        }
        "set_type" => {
            let address = required_string(args, &opts, "address")?;
            let declaration = required_string(args, &opts, "declaration")?;
            context.types(&idb, "apply", None, Some(declaration.as_str()), Some(address.as_str()), (None, None, 1)).map_err(ida_error)
        }
        "save" => context.save(&idb).map_err(ida_error),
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
        assert!(text.contains("rename") && text.contains("reference or databases"), "{text}");
    }

    #[test]
    fn an_edit_is_checked_before_any_ida_starts() {
        let cases = [
            (json!({"action":"rename","address":"rva:0x10"}), "ValueError: ida name is required"),
            (json!({"action":"comment","address":"rva:0x10"}), "ValueError: ida text is required (an empty text removes the comment)"),
            (json!({"action":"comment","address":"rva:0x10","text":3}), "ValueError: ida text must be a string"),
            (
                json!({"action":"patch","address":"rva:0x10","bytes":"9g"}),
                "ValueError: ida bytes must be hexadecimal, such as 90 90 or 9090",
            ),
            (
                json!({"action":"patch","address":"rva:0x10","bytes":"909"}),
                "ValueError: ida bytes must be hexadecimal, such as 90 90 or 9090",
            ),
            (
                json!({"action":"patch","address":"rva:0x10","revert":true}),
                "ValueError: ida revert needs size, the number of bytes to put back",
            ),
            (
                json!({"action":"define","address":"rva:0x10","kind":"struct"}),
                "ValueError: ida kind must be function, code, data, string or undefine",
            ),
            (json!({"action":"set_type","address":"rva:0x10"}), "ValueError: ida declaration is required"),
            (json!({"action":"open","base":"0xzz"}), "ValueError: ida base must be an integer or hexadecimal text"),
            (json!({"action":"open","base":-16}), "ValueError: ida base must be a non-negative integer"),
        ];
        for (args, expected) in cases {
            assert_eq!(refused(call(&object(args.clone()), None)), expected, "{args}");
        }
        // a well-formed edit gets as far as naming its program
        let args = object(json!({"action":"patch","address":"rva:0x10","bytes":"90 90","expect":"cc cc"}));
        assert_eq!(refused(call(&args, None)), "ValueError: ida needs exe, idb or a registered target");
    }

    #[test]
    fn load_options_take_a_number_or_hexadecimal_text() {
        let args = object(json!({"processor":"arm","loader":"Binary file","base":"0x10000"}));
        let load = load_options(&args, &Map::new()).unwrap();
        assert_eq!(load, LoadOptions { processor: Some("arm".into()), loader: Some("Binary file".into()), base: Some(0x10000) });
        let args = object(json!({"options":{"base":4096}}));
        assert_eq!(load_options(&args, &options(&args)).unwrap().base, Some(4096));
        assert_eq!(load_options(&Map::new(), &Map::new()).unwrap(), LoadOptions::default());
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
