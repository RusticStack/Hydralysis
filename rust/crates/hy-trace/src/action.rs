//! The `trace` tool's actions: `trace.py` `handle_action`, over an engine and a runtime the caller provides.
//!
//! The engine owns the data and `runtime` owns the target; an action builds the request, sends it and shapes the reply.
//! [`Stop::Delegate`] is the way out for what the Python tool still answers: this module never guesses at a text Python
//! words from something it does not model.

use crate::jsonl::read_jsonl;
use crate::profile::{self, Profile};
use crate::reports::{py_str, truthy};
use crate::schema::Schema;
use crate::shape::shape;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub const ACTIONS: [&str; 15] = [
    "start",
    "stop",
    "status",
    "query",
    "diff",
    "explain",
    "mark",
    "export",
    "check",
    "import",
    "resymbolize",
    "reprocess",
    "relations",
    "evict",
    "bundle",
];
pub const CAPABILITY: &str = "trace";
pub const DEFAULT_LIMIT: i64 = 25;
pub const MAX_LIMIT: i64 = 200;
pub const BATCH_EVENTS: usize = 500;
const TRACE_CAPTURE_KEYS: [&str; 18] = [
    "ring_bytes",
    "rings",
    "batch_ms",
    "batch_bytes",
    "counter_ms",
    "bp_ms",
    "window",
    "authorize_payload",
    "authorize_preview",
    "builtin",
    "watchdog",
    "etw",
    "fault_policy",
    "producer_gen",
    "scope",
    "scope_key",
    "sampling",
    "hooking",
];
const FILTER_KEYS: [&str; 4] = ["resource_key", "state_key", "corr", "process_gen"];
const MAX_IMPORT_EVENTS: usize = 100_000;
const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;
const EVENT_SCHEMA: &str = include_str!("../../../../native/hydralysis-mcp/resources/trace_schema/event.schema.json");
/// How long a contained profile query module may run (`profiles.run_module`'s default).
const MODULE_TIMEOUT: Duration = Duration::from_secs(30);

#[path = "action_offline.rs"]
mod offline;
#[path = "action_reports.rs"]
mod report_builders;

/// The compiled event schema, once.
fn event_schema() -> Result<&'static Schema, Stop> {
    static COMPILED: OnceLock<Option<Schema>> = OnceLock::new();
    COMPILED
        .get_or_init(|| serde_json::from_str::<Value>(EVENT_SCHEMA).ok().and_then(|schema| Schema::compile(&schema).ok()))
        .as_ref()
        .ok_or(Stop::Delegate("the event schema is not modelled"))
}

/// Why an action did not produce a reply.
#[derive(Debug, Clone, PartialEq)]
pub enum Stop {
    /// An exception as the Python tool raises it: its class name and text.
    Raise { kind: String, message: String },
    /// A refusal answered as data (`TraceError.payload`, `ProfileError.payload`, `HookRefused.payload`).
    Answer(Value),
    /// The Python tool answers this call; the reason is for the porting notes and logs.
    Delegate(&'static str),
}

impl Stop {
    #[must_use]
    pub fn value_error(message: impl Into<String>) -> Stop {
        Stop::Raise { kind: "ValueError".into(), message: message.into() }
    }

    fn trace_error(code: &str, message: impl Into<String>) -> Stop {
        Stop::Answer(json!({"error": code, "message": message.into()}))
    }

    /// The text a caught failure shows: `str(exc)`.
    fn text(&self) -> String {
        match self {
            Stop::Raise { message, .. } => message.clone(),
            Stop::Answer(value) => value.get("message").and_then(Value::as_str).unwrap_or("").to_string(),
            Stop::Delegate(reason) => (*reason).to_string(),
        }
    }

    /// `"%s: %s" % (type(exc).__name__, exc)`.
    fn described(&self) -> String {
        match self {
            Stop::Raise { kind, message } => format!("{kind}: {message}"),
            Stop::Answer(value) => format!("TraceError: {}", value.get("message").and_then(Value::as_str).unwrap_or("")),
            Stop::Delegate(reason) => format!("RuntimeError: {reason}"),
        }
    }
}

type Step<T> = Result<T, Stop>;

/// An engine call that did not answer.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineFailure {
    /// `EngineError`: its code, its text (`str(exc)`) and its details.
    Refused { code: String, text: String, details: Option<Value> },
    /// Any other exception (the connection is gone and the call may be retried by nobody).
    Other { kind: String, message: String },
}

/// The engine connection (`hydra.Engine`, or a stand-in).
pub trait Engine {
    /// The capabilities the engine advertises in hello. A failure counts as none.
    fn capabilities(&self) -> Option<Map<String, Value>>;
    /// One request with its fields.
    ///
    /// # Errors
    /// The engine's refusal, or the failure of the connection.
    fn call(&self, command: &str, fields: Map<String, Value>) -> Result<Value, EngineFailure>;
}

/// `runtime.RuntimeRunner`: what a capture drives its target through.
pub trait Runtime {
    /// Whether this runtime serves the target `options.launch` names. When it does not, the whole trace session belongs to
    /// the Python runtime (a 32-bit target, recorded with Frida).
    fn serves(&self, launch: &Map<String, Value>) -> bool;
    /// One runtime action.
    ///
    /// # Errors
    /// The exception the runtime answers with.
    fn call(&self, action: &str, args: Map<String, Value>) -> Step<Value>;
}

/// `_TOKENS`, `_LINKS` and `_SEGMENTS`: what this process remembers of the sessions it opened.
#[derive(Debug, Default)]
pub struct State {
    tokens: Mutex<HashMap<String, String>>,
    links: Mutex<HashMap<String, String>>,
    segments: Mutex<HashMap<String, (String, String)>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().expect("trace state lock poisoned")
}

impl State {
    fn token(&self, session: &str) -> Option<String> {
        locked(&self.tokens).get(session).cloned()
    }

    fn link(&self, session: &str) -> Option<String> {
        locked(&self.links).get(session).cloned()
    }
}

// ---- arguments ----------------------------------------------------------------------------------------------------

fn session_chars(text: &str, extra: &[char], longest: usize) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric() || first == '_')
        && text.chars().count() <= longest
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') || extra.contains(&c))
}

fn checked_session<'v>(value: Option<&'v Value>, what: &str) -> Step<&'v str> {
    match value {
        Some(Value::String(text)) if session_chars(text, &[], 80) => Ok(text),
        _ => Err(Stop::value_error(format!("{what} must be a trace session id (letters, digits, `_`, `.`, `-`, at most 80)"))),
    }
}

fn event_id_ok(text: &str) -> bool {
    session_chars(text, &[':'], 120)
}

fn checked_limit(options: &Map<String, Value>) -> Step<usize> {
    let value = options.get("limit").map_or(Some(DEFAULT_LIMIT), Value::as_i64);
    match value {
        Some(limit) if (1..=MAX_LIMIT).contains(&limit) => Ok(usize::try_from(limit).expect("a limit is small")),
        _ => Err(Stop::value_error(format!("limit must be 1..{MAX_LIMIT}"))),
    }
}

fn strings(value: Option<&Value>, what: &str) -> Step<Vec<Value>> {
    const MAXIMUM: usize = 64;
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items))
            if items.len() <= MAXIMUM && items.iter().all(|item| item.as_str().is_some_and(|text| !text.is_empty())) =>
        {
            Ok(items.clone())
        }
        Some(_) => Err(Stop::value_error(format!("{what} must be a list of at most {MAXIMUM} non-empty strings"))),
    }
}

/// `_strings(...) or None`.
fn strings_or_null(value: Option<&Value>, what: &str) -> Step<Value> {
    let items = strings(value, what)?;
    Ok(if items.is_empty() { Value::Null } else { Value::Array(items) })
}

fn object(value: Option<&Value>, what: &str) -> Step<Map<String, Value>> {
    match value {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(Stop::value_error(format!("{what} must be an object"))),
    }
}

/// `options.get(key)`, `None` as `Null`.
fn get(options: &Map<String, Value>, key: &str) -> Value {
    options.get(key).cloned().unwrap_or(Value::Null)
}

/// `options.get(key) or None`.
fn truthy_or_null(options: &Map<String, Value>, key: &str) -> Value {
    options.get(key).filter(|value| truthy(value)).cloned().unwrap_or(Value::Null)
}

/// `options.get(key)` when it is truthy.
fn present<'o>(options: &'o Map<String, Value>, key: &str) -> Option<&'o Value> {
    options.get(key).filter(|value| truthy(value))
}

fn fields<const N: usize>(pairs: [(&str, Value); N]) -> Map<String, Value> {
    pairs.into_iter().map(|(key, value)| (key.to_string(), value)).collect()
}

/// `str(value)`, for a value only exotic input makes something other than a string or a number.
fn text_of(value: &Value) -> Step<String> {
    py_str(value).map_err(|_| Stop::Delegate("str() of a value this port does not model"))
}

// ---- the tool -----------------------------------------------------------------------------------------------------

/// One call's view of the host: engine connection, runtime, what this process remembers, the settings.
pub struct Tool<'a> {
    pub engine: &'a dyn Engine,
    pub runtime: &'a dyn Runtime,
    pub state: &'a State,
    pub settings: &'a Value,
    /// The interpreter of a profile's contained query modules (user Python, by nature). `None`: this caller runs no Python, and a
    /// query that names a module is refused before the engine is asked for its rows.
    pub python: Option<&'a Path>,
}

impl Tool<'_> {
    /// `TraceClient.call`: `None` fields are not sent; an engine refusal is an answer the caller can act on.
    fn client(&self, command: &str, mut request: Map<String, Value>) -> Step<Map<String, Value>> {
        request.retain(|_, value| !value.is_null());
        match self.engine.call(command, request) {
            Ok(Value::Object(reply)) => Ok(reply),
            Ok(other) => Ok(fields([("result", other)])),
            Err(EngineFailure::Refused { code, text, details }) => {
                let mut payload = fields([
                    ("error", Value::String(code)),
                    ("message", Value::String(text)),
                    ("command", Value::String(command.to_string())),
                ]);
                if let Some(details) = details.filter(truthy) {
                    payload.insert("details".into(), details);
                }
                Err(Stop::Answer(Value::Object(payload)))
            }
            Err(EngineFailure::Other { kind, message }) => Err(Stop::Raise { kind, message }),
        }
    }

    /// A plain engine call (`client.engine.call`): a refusal stays the exception `EngineError`, it is not answered as data.
    fn engine_call(&self, command: &str, request: Map<String, Value>) -> Step<Map<String, Value>> {
        match self.engine.call(command, request) {
            Ok(Value::Object(reply)) => Ok(reply),
            Ok(_) => Err(Stop::Delegate("an engine reply that is not an object")),
            Err(EngineFailure::Refused { text, .. }) => Err(Stop::Raise { kind: "EngineError".into(), message: text }),
            Err(EngineFailure::Other { kind, message }) => Err(Stop::Raise { kind, message }),
        }
    }

    fn cap_of(&self, options: &Map<String, Value>, session: &str) -> Value {
        present(options, "cap").cloned().or_else(|| self.state.token(session).map(Value::String)).unwrap_or(Value::Null)
    }

    fn available(&self) -> bool {
        self.engine.capabilities().is_some_and(|found| found.contains_key(CAPABILITY))
    }

    /// `_open_program`: a project folder and a program path become the keys the engine names them by.
    fn open_program(&self, options: Map<String, Value>) -> Step<Map<String, Value>> {
        let (Some(program), Some(project)) = (present(&options, "program"), present(&options, "project")) else {
            return Ok(options);
        };
        let opened = self.engine_call("open_project", fields([("path", Value::String(text_of(project)?))]))?;
        let id = get(&opened, "id");
        let info = self.engine_call("open_program", fields([("path", Value::String(text_of(program)?)), ("project", id.clone())]))?;
        let mut out = options;
        out.insert("project".into(), id);
        out.insert("program".into(), get(&info, "key"));
        Ok(out)
    }

    /// Run one action and return the shaped reply.
    ///
    /// # Errors
    /// The exception the tool raises, the refusal it answers as data, or [`Stop::Delegate`].
    pub fn handle(&self, action: &str, session: Option<&Value>, options: Map<String, Value>) -> Step<Value> {
        if !ACTIONS.contains(&action) {
            return Err(Stop::value_error(format!("trace action must be one of: {}", ACTIONS.join(", "))));
        }
        let limit = checked_limit(&options)?;
        if options.get("offline").is_some_and(truthy) {
            return offline::run(action, session, &options, self.settings);
        }
        if !self.available() {
            return Ok(self.not_available());
        }
        let session = session.map(|value| checked_session(Some(value), "session")).transpose()?;
        let reply = |value: Value, session: Option<&str>, command: &str| Ok(shape(&value, session, command, limit, None));
        match action {
            "start" => return self.start(session, options).and_then(|value| reply(value, session, "trace_open")),
            "status" => {
                let Some(name) = session else {
                    let listed = self.client("trace_list", fields([("limit", json!(limit))]))?;
                    return reply(Value::Object(listed), None, "trace_list");
                };
                return reply(self.status(name)?, Some(name), "trace_info");
            }
            "import" => {
                let imported = self.import(session, &options)?;
                return reply(imported, None, "trace_import");
            }
            "evict" => {
                if session.is_none() && !options.get("to_quota").is_some_and(truthy) {
                    return Err(Stop::value_error("trace evict requires session (a closed session) or options.to_quota"));
                }
                let evicted = self.client(
                    "trace_evict",
                    fields([
                        ("session", session.map_or(Value::Null, |name| Value::String(name.into()))),
                        ("to_quota", truthy_or_null(&options, "to_quota")),
                        ("reason", get(&options, "reason")),
                    ]),
                )?;
                return reply(Value::Object(evicted), None, "trace_evict");
            }
            "bundle" => {
                let Some(path) = options.get("path").and_then(Value::as_str).filter(|path| !path.is_empty()) else {
                    return Err(Stop::value_error("trace bundle requires options.path (an export folder)"));
                };
                let bundled = self.client("trace_bundle", fields([("path", Value::String(path.into()))]))?;
                return reply(Value::Object(bundled), None, "trace_bundle");
            }
            _ => {}
        }
        let Some(name) = session else {
            return Err(Stop::value_error(format!("trace {action} requires session")));
        };
        let at = Value::String(name.to_string());
        let answered = |value: Map<String, Value>, command: &str| reply(Value::Object(value), Some(name), command);
        match action {
            "stop" => reply(self.stop(name, &options)?, Some(name), "trace_close"),
            "query" if options.get("report").is_some_and(truthy) => reply(self.report(name, &options)?, Some(name), "trace_query"),
            "query" => {
                let found = self.query(name, &options, limit)?;
                Ok(shape(&Value::Object(found), Some(name), "trace_query", limit, options.get("revision")))
            }
            "diff" => {
                let against = present(&options, "against").or_else(|| options.get("session_b"));
                let other = checked_session(against, "options.against")?;
                if options.get("mode").and_then(Value::as_str) == Some("pair") {
                    return reply(self.pair(name, other, &options)?, Some(name), "trace_diff");
                }
                let group = match options.get("group_by") {
                    Some(Value::Array(items)) if items.len() == 1 => Some(&items[0]),
                    other => other,
                };
                let group = match group {
                    None | Some(Value::Null) => Value::Null,
                    Some(Value::String(text)) => Value::String(text.clone()),
                    Some(_) => return Err(Stop::value_error("options.group_by is one of kind, resource, state, module, source")),
                };
                let answer = self.client(
                    "trace_diff",
                    fields([
                        ("a", at),
                        ("b", Value::String(other.into())),
                        ("group_by", group),
                        ("kinds", strings_or_null(options.get("kinds"), "options.kinds")?),
                        ("align", get(&options, "align")),
                        ("background", get(&options, "background")),
                    ]),
                )?;
                answered(answer, "trace_diff")
            }
            "explain" => {
                let event_id = options.get("event_id").and_then(Value::as_str).filter(|id| event_id_ok(id));
                let Some(event_id) = event_id else {
                    return Err(Stop::value_error("options.event_id must be an event id"));
                };
                let depth = options.get("depth").or_else(|| options.get("max_depth")).map_or(Some(4), Value::as_i64);
                let Some(depth) = depth.filter(|depth| (1..=16).contains(depth)) else {
                    return Err(Stop::value_error("options.depth must be 1..16"));
                };
                let direction = match options.get("direction") {
                    None | Some(Value::Null) => "upstream",
                    Some(Value::String(text)) if text == "upstream" || text == "downstream" => text,
                    Some(_) => return Err(Stop::value_error("options.direction must be upstream or downstream")),
                };
                let most = match options.get("max_events") {
                    None => 200,
                    Some(value) => value.as_i64().ok_or(Stop::Delegate("int() of a max_events that is not an integer"))?,
                };
                let answer = self.client(
                    "trace_explain",
                    fields([
                        ("session", at),
                        ("event_id", Value::String(event_id.into())),
                        ("direction", Value::String(direction.into())),
                        ("max_depth", json!(depth)),
                        ("max_events", json!(most.min(1000))),
                    ]),
                )?;
                answered(answer, "trace_explain")
            }
            "mark" => {
                let label = options.get("label").and_then(Value::as_str);
                let Some(label) = label.filter(|label| !label.trim_matches(py_space).is_empty() && label.chars().count() <= 200) else {
                    return Err(Stop::value_error("options.label is required (1..200 characters)"));
                };
                let answer = self.client(
                    "trace_mark",
                    fields([
                        ("session", at),
                        ("label", Value::String(label.into())),
                        ("phase", get(&options, "phase")),
                        ("frame", get(&options, "frame")),
                        ("cap", self.cap_of(&options, name)),
                    ]),
                )?;
                answered(answer, "trace_mark")
            }
            "check" => answered(self.check(name, &options)?, "trace_check"),
            "export" => {
                let answer = self.client(
                    "trace_export",
                    fields([
                        ("session", at),
                        ("name", get(&options, "name")),
                        ("overwrite", get(&options, "overwrite")),
                        ("authorized_artifacts", strings_or_null(options.get("authorized_artifacts"), "options.authorized_artifacts")?),
                        ("exported_at", get(&options, "exported_at")),
                    ]),
                )?;
                answered(answer, "trace_export")
            }
            "reprocess" => {
                let codecs = options.get("codecs").filter(|codecs| codecs.as_object().is_some_and(|map| !map.is_empty()));
                let Some(codecs) = codecs else {
                    return Err(Stop::value_error("options.codecs is {layout name: {name, fields: [{name, offset, len, type, endian?}]}}"));
                };
                let answer = self.client(
                    "trace_reprocess",
                    fields([
                        ("session", at),
                        ("codecs", codecs.clone()),
                        ("context", get(&options, "context")),
                        ("contexts", get(&options, "contexts")),
                        ("kinds", strings_or_null(options.get("kinds"), "options.kinds")?),
                        ("bytes_field", get(&options, "bytes_field")),
                        ("note", get(&options, "note")),
                        ("cap", self.cap_of(&options, name)),
                    ]),
                )?;
                answered(answer, "trace_reprocess")
            }
            "relations" => {
                let op = match options.get("op") {
                    None => "materialize",
                    Some(Value::String(text)) if text == "materialize" || text == "status" => text,
                    Some(_) => return Err(Stop::value_error("options.op is materialize or status")),
                };
                let cap = if op == "materialize" { self.cap_of(&options, name) } else { Value::Null };
                let answer = self.client("trace_relations", fields([("session", at), ("op", Value::String(op.into())), ("cap", cap)]))?;
                answered(answer, "trace_relations")
            }
            _ => {
                let options = self.open_program(options)?;
                let answer = self.client(
                    "trace_resymbolize",
                    fields([
                        ("session", at),
                        ("program", get(&options, "program")),
                        ("project", get(&options, "project")),
                        ("modules", strings_or_null(options.get("modules"), "options.modules")?),
                        ("cap", self.cap_of(&options, name)),
                    ]),
                )?;
                answered(answer, "trace_resymbolize")
            }
        }
    }

    /// `_import`: a missing, too large or empty file, or the valid prefix of the file's events with the damage that ended it
    /// (worded as `json`, the schema validator and `trace_canon` word it).
    fn import(&self, session: Option<&str>, options: &Map<String, Value>) -> Step<Value> {
        const NOT_PLAIN: Stop = Stop::Delegate("an import line nested deeper than Python reads, or a schema it cannot judge");
        let text = match present(options, "input").or_else(|| present(options, "file")) {
            None => "",
            Some(Value::String(text)) => text.as_str(),
            Some(_) => return Err(Stop::Delegate("an import path that is not text")),
        };
        // `Path(str(...))`, as `read_jsonl` names it
        let source: PathBuf = if text.is_empty() { PathBuf::from(".") } else { Path::new(text).components().collect() };
        let early = |summary: Value| {
            let mut reply = fields([("imported", json!(0)), ("session", session.map_or(Value::Null, |name| json!(name)))]);
            reply.extend(summary.as_object().cloned().unwrap_or_default());
            Ok(Value::Object(reply))
        };
        if !source.is_file() {
            return early(json!({"outcome": "missing", "reason": format!("{} does not exist", source.to_string_lossy())}));
        }
        let size = std::fs::metadata(&source).map_err(|_| Stop::Delegate("an import file that cannot be read"))?.len();
        if usize::try_from(size).map_or(true, |size| size > MAX_IMPORT_BYTES) {
            return early(json!({
                "outcome": "too_large",
                "reason": format!("{size} bytes; an online import takes at most {MAX_IMPORT_BYTES} (use the offline importer)"),
            }));
        }
        let data = std::fs::read(&source).map_err(|_| Stop::Delegate("an import file that cannot be read"))?;
        // `bytes.strip()`
        if data.iter().all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)) {
            return early(json!({"outcome": "empty", "lines": 0}));
        }
        let read = read_jsonl(&data, MAX_IMPORT_EVENTS, event_schema()?).map_err(|_| NOT_PLAIN)?;
        let lost = lost_producers(&read.events).ok_or(NOT_PLAIN)?;
        let damage = read.damage.clone().unwrap_or(Value::Null);
        let outcome = damage.get("kind").cloned().unwrap_or_else(|| json!("clean"));
        if read.events.is_empty() {
            return early(json!({"outcome": outcome, "lines": read.lines, "damage": damage, "lost_producers": lost}));
        }
        let opened = self.client(
            "trace_open",
            fields([("session", session.map_or(Value::Null, |name| json!(name))), ("create", json!(true)), ("mode", json!("write"))]),
        )?;
        let name = match opened.get("session").filter(|value| truthy(value)) {
            Some(value) => text_of(value)?,
            None => session.unwrap_or("").to_string(),
        };
        let cap = opened.get("lease").and_then(|lease| lease.get("cap")).cloned().unwrap_or(Value::Null);
        let mut appended: i64 = 0;
        let mut last = Map::new();
        for batch in read.events.chunks(BATCH_EVENTS) {
            last = self.client(
                "trace_append",
                fields([("session", json!(name)), ("events", Value::Array(batch.to_vec())), ("cap", cap.clone())]),
            )?;
            appended += last.get("accepted").and_then(Value::as_i64).unwrap_or(i64::try_from(batch.len()).unwrap_or(i64::MAX));
        }
        let keep_open = options.get("keep_open").is_some_and(truthy);
        let closed = if keep_open {
            Value::Null
        } else {
            Value::Object(self.client("trace_close", fields([("session", json!(name)), ("cap", cap.clone())]))?)
        };
        if keep_open && truthy(&cap) {
            locked(&self.state.tokens).insert(name.clone(), text_of(&cap)?);
        }
        Ok(json!({
            "session": name, "imported": appended, "damaged_input_ignored_after": damage, "outcome": outcome, "lines": read.lines, "damage": damage,
            "lost_producers": lost, "last_append": last, "closed": closed,
        }))
    }

    fn not_available(&self) -> Value {
        let tool = find_tool().describe();
        json!({
            "not_available": CAPABILITY,
            "message": "this engine does not advertise the trace capability (it needs 12.3-hydra.6 or later). Offline: pass options.offline=true with options.op verify, import, rebuild or export.",
            "offline": {"verify": "built in", "import": format!("built in (JSONL -> segment), then {tool}"), "rebuild/export": tool},
        })
    }

    fn status(&self, name: &str) -> Step<Value> {
        let mut info = self.client("trace_info", fields([("session", Value::String(name.into()))]))?;
        let runtime = match self.state.link(name) {
            Some(linked) => match self.runtime.call("status", fields([("session", Value::String(linked))])) {
                Ok(answer) => answer,
                Err(failure @ Stop::Delegate(_)) => return Err(failure),
                // a dead runtime session is part of the status, not a failure of it
                Err(failure) => json!({"error": failure.text()}),
            },
            None => Value::Null,
        };
        info.insert("session".into(), Value::String(name.into()));
        info.insert("runtime".into(), runtime);
        Ok(Value::Object(info))
    }

    fn start(&self, session: Option<&str>, options: Map<String, Value>) -> Step<Value> {
        let profile = load_profile(&options)?;
        let verification = profile.as_ref().map(|profile| verify(profile, &options)).transpose()?;
        // Everything a request can get wrong is refused here, before trace_open creates a session and takes its writer lease.
        let launch = object(options.get("launch"), "options.launch")?;
        let launch_action = match present(&launch, "action") {
            Some(value) => text_of(value)?,
            None => "spawn".to_string(),
        };
        if !launch.is_empty() && launch_action != "spawn" && launch_action != "attach" {
            return Err(Stop::value_error("options.launch.action must be spawn or attach"));
        }
        if !launch.is_empty() && !self.runtime.serves(&launch) {
            return Err(Stop::Delegate("a target this recorder does not serve (32-bit)"));
        }
        let capture_options = object(options.get("capture_options"), "options.capture_options")?;
        self.trace_option(session.unwrap_or(""), profile.as_ref(), verification.as_ref(), &capture_options)?;
        let scope = object(options.get("scope"), "options.scope")?;
        if scope.get("add").is_some_and(truthy) && !options.get("owner_token").is_some_and(truthy) {
            return Err(Stop::trace_error(
                "scope_expansion_needs_owner",
                "adding processes or services to the scope needs the owner token",
            ));
        }
        let limitations = verification.as_ref().and_then(|found| found.get("limitations").cloned()).unwrap_or_else(|| json!([]));
        let options = self.open_program(options)?;
        let scope_shown = if scope.is_empty() { json!({"process_tree": true}) } else { Value::Object(scope) };
        let meta = self.session_meta(&options, verification.as_ref(), &scope_shown, &limitations, &capture_options);
        let shared = object(options.get("shared_scope"), "options.shared_scope")?;
        if !shared.is_empty() && !(shared.get("name").is_some_and(Value::is_string) && shared.get("key").is_some_and(Value::is_string)) {
            return Err(Stop::value_error("options.shared_scope is {name, key}: the key is 64 hex digits, provisioned out of band"));
        }
        let opened = self.client(
            "trace_open",
            fields([
                ("session", session.map_or(Value::Null, |name| Value::String(name.into()))),
                ("create", Value::Bool(true)),
                ("mode", Value::String("write".into())),
                ("max_events", get(&options, "max_events")),
                ("max_bytes", get(&options, "max_bytes")),
                ("preview", get(&options, "preview")),
                ("program", get(&options, "program")),
                ("project", get(&options, "project")),
                ("modules", strings_or_null(options.get("modules"), "options.modules")?),
                ("meta", meta),
                ("shared_scope", if shared.is_empty() { Value::Null } else { Value::Object(shared) }),
            ]),
        )?;
        let name = match opened.get("session").filter(|value| truthy(value)) {
            Some(value) => text_of(value)?,
            None => session.unwrap_or("").to_string(),
        };
        let cap = opened.get("lease").and_then(|lease| lease.get("cap")).cloned().unwrap_or(Value::Null);
        if truthy(&cap) {
            locked(&self.state.tokens).insert(name.clone(), text_of(&cap)?);
        }
        let profile_shown = verification.as_ref().map_or(Value::Null, |found| {
            Value::Object(
                ["profile", "profile_sha256", "counts", "limitations", "enabled"]
                    .iter()
                    .map(|key| ((*key).to_string(), found.get(*key).cloned().unwrap_or(Value::Null)))
                    .collect(),
            )
        });
        let mut result = fields([
            ("session", Value::String(name.clone())),
            ("opened", Value::Object(opened)),
            ("profile", profile_shown),
            ("scope", scope_shown),
            ("limitations", limitations),
            ("cap", cap),
        ]);
        if !launch.is_empty() {
            let mut started_session = String::new();
            let attempt = (|| -> Step<(Value, Value)> {
                let mut asked = launch.clone();
                asked.remove("action");
                let started = self.runtime.call(&launch_action, asked)?;
                started_session = match started.get("session").filter(|value| truthy(value)) {
                    Some(value) => text_of(value)?,
                    None => String::new(),
                };
                let trace = self.trace_option(&name, profile.as_ref(), verification.as_ref(), &capture_options)?;
                let capture = self
                    .runtime
                    .call("capture", fields([("op", json!("start")), ("session", json!(started_session)), ("trace", trace)]))?;
                Ok((started, capture))
            })();
            let (started, capture) = match attempt {
                Ok(both) => both,
                Err(failure) => {
                    // The session was opened; close it so no orphan keeps a writer lease.
                    let cap = locked(&self.state.tokens).remove(&name);
                    let _ = self.client("trace_close", fields([("session", json!(name)), ("cap", cap.map_or(Value::Null, Value::String))]));
                    if !started_session.is_empty() {
                        // A spawned program would otherwise stay suspended, with no session that names it.
                        let _ = self.runtime.call("detach", fields([("session", json!(started_session))]));
                    }
                    return Err(failure);
                }
            };
            locked(&self.state.links).insert(name.clone(), started_session.clone());
            let recorded = capture.get("trace");
            if let (Some(segment), Some(id)) = (
                recorded.and_then(|trace| trace.get("segment")).filter(|value| truthy(value)),
                recorded.and_then(|trace| trace.get("segment_id")).filter(|value| truthy(value)),
            ) {
                locked(&self.state.segments).insert(name.clone(), (text_of(segment)?, text_of(id)?));
            }
            let paused = started.get("state").and_then(Value::as_str) == Some("spawn_paused");
            result.insert("runtime".into(), json!({"session": started_session, "started": started, "capture": capture}));
            if paused {
                result.insert(
                    "next".into(),
                    json!({"tool": "runtime", "arguments": {"action": "resume", "options": {"session": started_session}}}),
                );
            }
        }
        Ok(Value::Object(if options.get("detail").is_some_and(truthy) { result } else { compact_start(result) }))
    }

    fn session_meta(
        &self,
        options: &Map<String, Value>,
        verification: Option<&Value>,
        scope: &Value,
        limitations: &Value,
        capture_options: &Map<String, Value>,
    ) -> Value {
        let target = present(options, "target").cloned().unwrap_or_else(|| {
            let named: Map<String, Value> = ["program", "project", "modules"]
                .iter()
                .filter_map(|key| present(options, key).map(|value| ((*key).to_string(), value.clone())))
                .collect();
            if named.is_empty() { Value::Null } else { Value::Object(named) }
        });
        let mut meta = Map::new();
        if let Some(found) = verification {
            let pick = |key: &str| found.get(key).cloned().unwrap_or(Value::Null);
            meta.insert(
                "profile".into(),
                json!({"id": pick("profile"), "sha256": pick("profile_sha256"), "counts": pick("counts"), "enabled": pick("enabled")}),
            );
        }
        meta.insert("scope".into(), scope.clone());
        meta.insert("limitations".into(), limitations.clone());
        if !target.is_null() {
            meta.insert("target".into(), target);
        }
        if !capture_options.is_empty() {
            meta.insert("capture".into(), Value::Object(capture_options.clone()));
        }
        if let Some(scenario) = options.get("scenario").filter(|value| !value.is_null()) {
            meta.insert("scenario".into(), scenario.clone());
        }
        Value::Object(meta)
    }

    /// `_trace_option`: which trace session the capture feeds, the owner's lease, the enabled hooks and their probes.
    fn trace_option(
        &self,
        session: &str,
        profile: Option<&Profile>,
        verification: Option<&Value>,
        capture_options: &Map<String, Value>,
    ) -> Step<Value> {
        let mut unknown: Vec<&str> = capture_options.keys().map(String::as_str).filter(|key| !TRACE_CAPTURE_KEYS.contains(key)).collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            return Err(Stop::value_error(format!(
                "unknown options.capture_options: {}; accepted: {}",
                unknown.join(", "),
                TRACE_CAPTURE_KEYS.join(", ")
            )));
        }
        let hooks = verification.and_then(|found| found.get("enabled").cloned()).unwrap_or_else(|| json!([]));
        let mut option = fields([
            ("session", Value::String(session.into())),
            ("owner", self.state.token(session).map_or(Value::Null, Value::String)),
            ("hooks", hooks.clone()),
        ]);
        if let (Some(profile), Some(found)) = (profile, verification) {
            option.insert("probes".into(), Value::Array(profile::probe_specs(profile, found)));
            let declared = profile.data.get("hooks").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            let enabled: Vec<Value> = declared
                .iter()
                .filter(|row| hooks.as_array().is_some_and(|ids| row.get("id").is_some_and(|id| ids.contains(id))))
                .cloned()
                .collect();
            option.insert("fault_policy".into(), Value::String(profile::host_fault_policy(profile, &enabled)));
            option.insert("profile".into(), json!({"id": profile.id, "sha256": profile.sha256}));
            if let Some(sampling) = profile.data.get("host").and_then(|host| host.get("sampling")).filter(|value| truthy(value)) {
                option.insert("sampling".into(), sampling.clone());
            }
            if let Some(watch) = watchdog_option(profile, capture_options.get("watchdog"))? {
                option.insert("watchdog".into(), watch);
            }
        }
        for (key, value) in capture_options {
            if key != "watchdog" {
                option.insert(key.clone(), value.clone());
            }
        }
        Ok(Value::Object(option))
    }

    fn stop(&self, session: &str, options: &Map<String, Value>) -> Step<Value> {
        let mut result = fields([("session", Value::String(session.into()))]);
        let linked = match present(options, "runtime_session") {
            Some(value) => Some(text_of(value)?),
            None => self.state.link(session),
        };
        let linked = linked.filter(|text| !text.is_empty());
        let cap = self.cap_of(options, session);
        if let Some(runtime_session) = linked {
            // Two tokens: the runtime session's owner (its spawn/attach token: this process remembers it, a later one passes
            // options.owner) and the trace lease's cap, which the capture checks.
            let owner = present(options, "owner").cloned();
            let mut asked = fields([("op", json!("stop")), ("session", json!(runtime_session)), ("trace_cap", cap.clone())]);
            if let Some(owner) = &owner {
                asked.insert("owner".into(), owner.clone());
            }
            let capture = self.runtime.call("capture", asked)?;
            let mut shown = fields([("session", json!(runtime_session)), ("capture", capture)]);
            if options.get("detach").is_none_or(truthy) {
                let mut asked = fields([("session", json!(runtime_session))]);
                if let Some(owner) = owner {
                    asked.insert("owner".into(), owner);
                }
                shown.insert("detach".into(), self.runtime.call("detach", asked)?);
            }
            result.insert("runtime".into(), Value::Object(shown));
        }
        let remembered = locked(&self.state.segments).remove(session);
        let segment = match (remembered, present(options, "segment"), present(options, "segment_id")) {
            (Some(pair), _, _) => Some(pair),
            (None, Some(path), Some(id)) => Some((text_of(path)?, text_of(id)?)),
            _ => None,
        };
        if let Some((path, id)) = segment {
            result.insert("ingested".into(), self.ingest(session, &cap, &path, &id));
        }
        let closed = self.client("trace_close", fields([("session", json!(session)), ("cap", cap)]))?;
        result.insert("closed".into(), Value::Object(closed));
        locked(&self.state.tokens).remove(session);
        locked(&self.state.links).remove(session);
        result.insert(
            "next".into(),
            json!({"tool": "trace", "arguments": {"action": "query", "session": session, "options": {"group_by": "kind"}}}),
        );
        Ok(Value::Object(if options.get("detail").is_some_and(truthy) { result } else { compact_stop(result) }))
    }

    /// `_ingest_segment`: what the recorder wrote, into the engine's store. A failure is reported beside the segment's path,
    /// which keeps the data; the session still closes. Read and sent in batches, so the memory stays flat.
    fn ingest(&self, session: &str, cap: &Value, path: &str, segment_id: &str) -> Value {
        let mut batch = Vec::with_capacity(BATCH_EVENTS);
        let mut accepted: i64 = 0;
        let mut flush = |batch: &mut Vec<Value>| -> Step<()> {
            if batch.is_empty() {
                return Ok(());
            }
            let events = std::mem::replace(batch, Vec::with_capacity(BATCH_EVENTS));
            let reply =
                self.client("trace_append", fields([("session", json!(session)), ("events", Value::Array(events)), ("cap", cap.clone())]))?;
            accepted += reply.get("accepted").and_then(Value::as_i64).unwrap_or(0);
            Ok(())
        };
        let done = crate::segment::for_import::<IngestFailure>(Path::new(path), |event| {
            batch.push(event);
            if batch.len() >= BATCH_EVENTS {
                flush(&mut batch).map_err(IngestFailure::Stop)?;
            }
            Ok(())
        })
        .and_then(|exported| {
            flush(&mut batch).map_err(IngestFailure::Stop)?;
            Ok(exported)
        });
        match done {
            Ok(exported) => json!({"events": exported.events, "accepted": accepted, "payload_refs_omitted": exported.payload_refs_omitted}),
            Err(failure) => {
                let described = match failure {
                    IngestFailure::Io(error) => format!("OSError: {error}"),
                    IngestFailure::Stop(stop) => stop.described(),
                };
                json!({"error": described, "segment": path, "segment_id": segment_id})
            }
        }
    }

    fn query(&self, session: &str, options: &Map<String, Value>, limit: usize) -> Step<Map<String, Value>> {
        let mut request = query_fields(options, limit)?;
        request.insert("session".into(), json!(session));
        if let Some(wanted) = present(options, "profile_query") {
            let Some(profile) = load_profile(options)? else {
                return Err(Stop::value_error("options.profile is required with options.profile_query"));
            };
            let wanted = text_of(wanted)?;
            let declared = profile
                .data
                .get("queries")
                .and_then(Value::as_array)
                .and_then(|queries| queries.iter().find(|query| query.get("id").and_then(Value::as_str) == Some(wanted.as_str())));
            let Some(declared) = declared else {
                return Err(Stop::value_error(format!("profile {} has no query {wanted}", profile.id)));
            };
            if let Some(module) = declared.get("module") {
                let Some(python) = self.python else {
                    return Err(Stop::Raise {
                        kind: "QueryModuleError".into(),
                        message: format!(
                            "{wanted} is a Python query module ({}): hydralysis runs no Python, so a profile's module is not run; \
                             use a query of the profile without a module",
                            text_of(module).unwrap_or_default()
                        ),
                    });
                };
                let rows = self.client("trace_query", request)?;
                let module_rows = rows
                    .get("rows")
                    .filter(|value| truthy(value))
                    .or_else(|| rows.get("groups"))
                    .and_then(Value::as_array)
                    .map_or(&[][..], Vec::as_slice);
                let module_rows = &module_rows[..module_rows.len().min(limit)];
                let params = Value::Object(object(options.get("params"), "options.params")?);
                let result = profile::run_module(&profile, &wanted, module_rows, &params, python, MODULE_TIMEOUT).map_err(from_query)?;
                let mut out = rows;
                out.insert("module".into(), Value::String(wanted));
                out.insert("module_result".into(), result);
                return Ok(out);
            }
            let compiled = profile::compile_query(&profile, &wanted, session, i64::try_from(limit).ok(), None).map_err(from_query)?;
            let mut compiled = compiled.as_object().cloned().ok_or(Stop::Delegate("a compiled query that is not an object"))?;
            compiled.insert("cursor".into(), get(options, "cursor"));
            let compiled = query_fields(&compiled, limit)?;
            for (key, value) in compiled {
                if request.get(&key).is_none_or(Value::is_null) {
                    request.insert(key, value);
                }
            }
        }
        self.client("trace_query", request)
    }

    fn check(&self, session: &str, options: &Map<String, Value>) -> Step<Map<String, Value>> {
        let assertions = match options.get("assertions") {
            None | Some(Value::Null) if options.get("assertion").is_some_and(Value::is_object) => json!([options["assertion"]]),
            found => found.cloned().unwrap_or(Value::Null),
        };
        let usable =
            assertions.as_array().is_some_and(|items| !items.is_empty() && items.len() <= 64 && items.iter().all(Value::is_object));
        if !usable {
            return Err(Stop::value_error(
                "options.assertions is a list of 1..64 assertion objects ({type, name, ...}: request_completion, cardinality, forbidden, ordered_transitions, required_transition, forbidden_transition, only_on_role, write_precedes_read_in_frame, at_most_once_per_frame, no_frame_without, round_trip)",
            ));
        }
        self.client(
            "trace_check",
            fields([
                ("session", json!(session)),
                ("assertions", assertions),
                ("persist", get(options, "persist")),
                ("cap", self.cap_of(options, session)),
            ]),
        )
    }
}

enum IngestFailure {
    Io(std::io::Error),
    Stop(Stop),
}

impl From<std::io::Error> for IngestFailure {
    fn from(error: std::io::Error) -> Self {
        IngestFailure::Io(error)
    }
}

/// Whitespace as `str.strip` sees it.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn from_profile(failure: profile::ProfileError) -> Stop {
    Stop::Answer(failure.payload())
}

/// `QueryModuleError` is no refusal the tool answers as data: it stays the exception.
fn from_query(failure: profile::QueryModuleError) -> Stop {
    Stop::Raise { kind: "QueryModuleError".into(), message: failure.message }
}

fn load_profile(options: &Map<String, Value>) -> Step<Option<Profile>> {
    match options.get("profile") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(Value::String(text)) if text == "baseline" => profile::load_baseline().map(Some).map_err(from_profile),
        Some(other) => profile::load_file(Path::new(&text_of(other)?)).map(Some).map_err(from_profile),
    }
}

/// `_verify_profile`: the profile's hooks against the images the caller names; a refusal stops the session before it starts.
fn verify(profile: &Profile, options: &Map<String, Value>) -> Step<Value> {
    let images = options.get("images").and_then(Value::as_object).filter(|images| !images.is_empty());
    let Some(images) = images else {
        let no_hooks = profile.data.get("hooks").and_then(Value::as_array).is_none_or(Vec::is_empty);
        if no_hooks {
            return Ok(json!({"profile": profile.id, "ok": true, "hooks": [], "limitations": [], "refusals": [], "enabled": [],
                             "counts": {"verified": 0, "refused_required": 0, "refused_optional": 0}}));
        }
        let modules: Vec<&str> = profile
            .data
            .get("target")
            .and_then(|target| target.get("modules"))
            .and_then(Value::as_array)
            .map(|modules| modules.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        return Err(Stop::trace_error(
            "images_required",
            format!(
                "a build-bound profile is verified against the exact images: pass options.images {{module: path}} for {}",
                modules.join(", ")
            ),
        ));
    };
    let mut loaded = Vec::with_capacity(images.len());
    for (name, path) in images {
        // An image that does not open raises in Python with pefile's own words.
        let path = PathBuf::from(text_of(path)?);
        let image = hy_pe::Image::open(&path).map_err(|_| Stop::Delegate("an image the PE reader refuses"))?;
        loaded.push((name.clone(), image, path));
    }
    profile::require(profile::verify_profile_at(profile, &loaded)).map_err(|refused| Stop::Answer(refused.payload()))
}

/// `_watchdog_option`: the first frame phase of the profile names the hook whose hits are the frames.
fn watchdog_option(profile: &Profile, requested: Option<&Value>) -> Step<Option<Value>> {
    let Some(requested) = requested.filter(|value| truthy(value)) else {
        return Ok(None);
    };
    let Some(requested) = requested.as_object() else {
        return Err(Stop::value_error("options.capture_options.watchdog is {stall_s, hook?, after_s?}"));
    };
    let frame_hook = || {
        profile
            .data
            .get("phases")
            .and_then(Value::as_array)
            .and_then(|phases| phases.iter().find(|phase| phase.get("kind").and_then(Value::as_str) == Some("frame")))
            .and_then(|phase| phase.get("open"))
            .cloned()
    };
    let hook = requested.get("hook").filter(|value| !value.is_null()).cloned().or_else(frame_hook);
    let declared = |id: &Value| {
        profile.data.get("hooks").and_then(Value::as_array).is_some_and(|hooks| hooks.iter().any(|row| row.get("id") == Some(id)))
    };
    let Some(hook) = hook.filter(declared) else {
        let shown = match requested.get("hook") {
            Some(Value::String(text)) => format!("'{text}'"),
            _ => "None".to_string(),
        };
        return Err(Stop::value_error(format!(
            "the watchdog needs the hook that marks a frame: the profile declares no frame phase (or {shown} is not a hook)"
        )));
    };
    let seconds = |key: &str, default: f64| {
        requested.get(key).map_or(Some(default), Value::as_f64).ok_or(Stop::Delegate("float() of a watchdog time that is not a number"))
    };
    Ok(Some(json!({"hook": hook, "stall_s": seconds("stall_s", 2.0)?, "after_s": seconds("after_s", 0.0)?})))
}

/// `_query_fields`: the `trace_query` request for the tool's options; `Null` fields are left for the client to drop.
fn query_fields(options: &Map<String, Value>, limit: usize) -> Step<Map<String, Value>> {
    let filter = object(options.get("filter"), "options.filter")?;
    let mut unknown: Vec<&str> = filter.keys().map(String::as_str).filter(|key| !FILTER_KEYS.contains(key)).collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(Stop::value_error(format!("options.filter takes {}; not {}", FILTER_KEYS.join(", "), unknown.join(", "))));
    }
    let group = match options.get("group_by") {
        Some(Value::Array(items)) if items.len() > 1 => {
            return Err(Stop::value_error("options.group_by is one of kind, resource, state, module, source (one grouping per query)"));
        }
        Some(Value::Array(items)) => items.first().cloned().unwrap_or(Value::Null),
        other => other.cloned().unwrap_or(Value::Null),
    };
    let one_of = |first: &str, second: &str| options.get(first).or_else(|| options.get(second)).cloned().unwrap_or(Value::Null);
    let mut out = fields([("kinds", strings_or_null(options.get("kinds"), "options.kinds")?)]);
    for key in FILTER_KEYS {
        out.insert(key.to_string(), get(&filter, key));
    }
    out.insert("group_by".into(), group);
    out.insert("after".into(), one_of("cursor", "after"));
    out.insert("up_to".into(), get(options, "up_to"));
    out.insert("with_symbols".into(), truthy_or_null(options, "with_symbols"));
    out.insert("decoded".into(), truthy_or_null(options, "decoded"));
    out.insert("decode_interp".into(), one_of("decode_interpretation", "decode_interp"));
    out.insert("interp".into(), one_of("interpretation", "interp"));
    out.insert("lifetimes".into(), truthy_or_null(options, "lifetimes"));
    out.insert("limit".into(), json!(limit));
    Ok(out)
}

/// What runs the offline verbs `import`, `rebuild`, `export` and `verify` (with `engine`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceTool {
    /// The vendored `hydra-trace` library, in this process (the default).
    Library,
    /// A `hydra-trace.exe` named by `HYDRA_TRACE_EXE`, run as a child process.
    Exe(PathBuf),
}

/// How the status reply names the built-in library.
pub const TRACE_LIBRARY: &str = "hydra-trace library of engine v12.3-hydra.6, in-process";

impl TraceTool {
    /// The text the `not_available` reply shows for the tool.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            TraceTool::Library => TRACE_LIBRARY.to_string(),
            TraceTool::Exe(path) => format!("{} (HYDRA_TRACE_EXE)", path.display()),
        }
    }
}

/// `find_tool`: `HYDRA_TRACE_EXE` when it names a file, else the built-in library. Nothing is looked up in the engine
/// install: the released engine does not ship `hydra-trace.exe`.
#[must_use]
pub fn find_tool() -> TraceTool {
    std::env::var_os("HYDRA_TRACE_EXE")
        .filter(|text| !text.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .map_or(TraceTool::Library, TraceTool::Exe)
}

// ---- compact replies ------------------------------------------------------------------------------------------------

fn scalars(value: Option<&Value>) -> Value {
    let map = value.and_then(Value::as_object);
    Value::Object(map.map_or_else(Map::new, |map| {
        map.iter().filter(|(_, item)| !item.is_object() && !item.is_array()).map(|(key, item)| (key.clone(), item.clone())).collect()
    }))
}

fn sans_null(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().filter(|(_, value)| !value.is_null()).map(|(key, value)| (key.to_string(), value)).collect())
}

fn at<'v>(value: Option<&'v Value>, key: &str) -> Option<&'v Value> {
    value.and_then(|found| found.get(key))
}

fn cloned(value: Option<&Value>) -> Value {
    value.cloned().unwrap_or(Value::Null)
}

/// `read_jsonl`'s count of the jumps in `source_seq` that no `core.capture.gap` explains. `None` for a shape it does not model.
fn lost_producers(events: &[Value]) -> Option<i64> {
    let mut lost = 0;
    let mut last_seq: HashMap<(String, i64), i64> = HashMap::new();
    let mut gap_next: HashMap<(String, i64), i64> = HashMap::new();
    for event in events {
        let key = (event.get("source_id")?.as_str()?.to_string(), event.get("producer_gen")?.as_i64()?);
        let seq = event.get("source_seq")?.as_i64()?;
        if event.get("kind").and_then(Value::as_str) == Some("core.capture.gap")
            && let Some(missing) = event.get("payload").and_then(|payload| payload.get("last_missing_source_seq")).and_then(Value::as_i64)
        {
            gap_next.insert(key.clone(), missing + 1);
        }
        if last_seq.get(&key).is_some_and(|before| seq != before + 1) && gap_next.get(&key) != Some(&seq) {
            lost += 1;
        }
        last_seq.insert(key, seq);
    }
    Some(lost)
}

fn compact_capture_start(capture: Option<&Value>) -> Value {
    let recorded = at(capture, "trace");
    let probes =
        at(recorded, "probes").map_or(Value::Null, |probes| probes.as_array().map_or_else(|| probes.clone(), |rows| json!(rows.len())));
    let refusals = at(recorded, "refusals").filter(|value| truthy(value)).cloned().unwrap_or_else(|| json!([]));
    sans_null(vec![
        ("capture", cloned(at(capture, "capture"))),
        ("state", cloned(at(capture, "state"))),
        ("probes", probes),
        ("refusals", refusals),
        ("fault_policy", cloned(at(recorded, "fault_policy"))),
        ("segment", cloned(at(recorded, "segment"))),
        ("segment_id", cloned(at(recorded, "segment_id"))),
    ])
}

fn compact_capture_stop(capture: Option<&Value>) -> Value {
    let recorded = at(capture, "trace");
    let health = at(recorded, "health");
    let mut out = vec![
        ("capture", cloned(at(capture, "capture"))),
        ("state", cloned(at(capture, "state"))),
        ("stopped", cloned(at(recorded, "stopped"))),
        ("records", cloned(at(health, "records"))),
        ("verify", cloned(at(at(health, "verify"), "outcome"))),
        ("dropped", cloned(at(at(health, "producer"), "dropped"))),
        ("batches_missing", cloned(at(at(health, "transport"), "batches_missing"))),
        ("reads_refused", cloned(at(health, "reads_refused"))),
        ("producer_state", cloned(at(health, "producer_state"))),
        ("claims", cloned(at(health, "claims"))),
    ];
    if let Some(errors) = at(health, "errors").filter(|value| truthy(value)) {
        out.push(("errors", errors.clone()));
    }
    if let Some(safe) = at(recorded, "safe_state").filter(|value| truthy(value)) {
        out.push(("safe_state", safe.clone()));
    }
    if at(at(recorded, "detach"), "quiescent") == Some(&Value::Bool(false)) {
        out.push(("detach_note", cloned(at(at(recorded, "detach"), "note"))));
    }
    sans_null(out)
}

fn compact_start(whole: Map<String, Value>) -> Map<String, Value> {
    let profile = whole.get("profile").cloned();
    let runtime = whole.get("runtime").cloned();
    let mut result: Map<String, Value> =
        whole.into_iter().filter(|(key, _)| !matches!(key.as_str(), "opened" | "profile" | "runtime")).collect();
    if let Some(found) = profile.filter(truthy) {
        result.insert(
            "profile".into(),
            Value::Object(
                ["profile", "profile_sha256", "counts", "enabled"]
                    .iter()
                    .map(|key| ((*key).to_string(), cloned(found.get(*key))))
                    .collect(),
            ),
        );
    }
    if let Some(found) = runtime.filter(truthy) {
        let mut shown = fields([("session", cloned(found.get("session")))]);
        let started = found.get("started");
        for key in ["owner", "pid", "arch", "state"] {
            if let Some(item) = at(started, key) {
                shown.insert(key.into(), item.clone());
            }
        }
        shown.insert("capture".into(), compact_capture_start(found.get("capture")));
        result.insert("runtime".into(), Value::Object(shown));
    }
    result
}

fn compact_stop(mut result: Map<String, Value>) -> Map<String, Value> {
    if let Some(closed) = result.get_mut("closed") {
        *closed = scalars(Some(closed));
    }
    if let Some(found) = result.get_mut("runtime") {
        let mut shown = fields([("session", cloned(found.get("session"))), ("capture", compact_capture_stop(found.get("capture")))]);
        if let Some(detach) = found.get("detach").filter(|value| value.is_object()) {
            shown.insert("detach".into(), scalars(Some(detach)));
        }
        *found = Value::Object(shown);
    }
    result
}

#[cfg(test)]
#[path = "action_tests.rs"]
mod tests;
