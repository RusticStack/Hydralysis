//! The `trace` tool in the host: `hy_trace::action` over a native engine connection and the native recorder.
//!
//! A trace session of an x64 or a 32-bit target runs with no Python: with no daemon the Rust launcher starts it, and this host joins it.
//! What still goes to the worker, always for the whole call: a damaged import file, `options.report`, `mode=pair`.

use crate::catalog::Catalog;
use crate::recorder::{self, Runner};
use crate::tools::{self, Outcome};
use hy_engine::hydra::{engine_error_text, idempotent_command, ErrorParts};
use hy_engine::pytext::{dumps, dumps_with, Dumps, Layout};
use hy_recorder::error::RunnerError;
use hy_recorder::writers::Analysis;
use hy_store::config;
use hy_trace::action::{self, Engine, EngineFailure, Runtime, State, Stop, Tool};
use hydra_client::error::{code, Error as ClientError};
use hydra_client::{ConnectOptions, Endpoint, Session};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// `hydra.INSTANCE` and `hydra.ATTRIBUTION`.
const INSTANCE: &str = "rusticre";
const ATTRIBUTION: &str = "rusticre";
/// `hydra.STALE_S`: after this idleness a `ping` goes before a call that may change something.
const STALE: Duration = Duration::from_secs(30);
/// How long a `hello` may take (`engine_client.HELLO_DEADLINE_S`).
const HELLO_DEADLINE_S: f64 = 5.0;
/// The marker of the test suite's Frida stand-in (`runtime_device`): a test root that has one asked for the Python runtime and its
/// fake backend, so the whole `runtime` tool stays there.
const STAND_IN_MARKER: &str = "HYDRALYSIS_STAND_IN = True";
const STAND_IN_PATH: &str = "runtime-backend/frida-17.24.3/frida/__init__.py";
/// What a later `stop` of a Python-recorded session needs from its `start` reply.
const REMEMBERED_FOR_STOP: [&str; 5] = ["cap", "owner", "runtime_session", "segment", "segment_id"];

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Link {
    session: Arc<Session>,
    used: Instant,
}

/// What the host keeps between `trace` calls.
pub struct TraceHost {
    state: State,
    link: Mutex<Option<Link>>,
    /// Runtime sessions a Python client started (a 32-bit target): only it holds their owner token.
    python_runtime: Mutex<HashSet<String>>,
    /// Trace sessions a Python runtime records (a 32-bit target), with what their `stop` needs: the worker that started one may
    /// have closed since, and took its memory with it.
    python_sessions: Mutex<HashMap<String, Map<String, Value>>>,
    release: String,
    protocol: (i64, i64),
}

fn pretty(value: &Value) -> String {
    // json.dumps(result, indent=2, ensure_ascii=False)
    dumps_with(value, Layout::Pretty(2), false, false)
}

fn python_path() -> PathBuf {
    std::env::var_os("HYDRALYSIS_PYTHON")
        .filter(|text| !text.is_empty())
        .map_or_else(|| PathBuf::from("python"), PathBuf::from)
}

/// `str(Path(p).resolve())` compared the Windows way: the checks of `_install_ok` that pass silently.
fn same_path(first: &Path, second: &Path) -> bool {
    let shown = |path: &Path| {
        std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .to_lowercase()
    };
    shown(first) == shown(second)
}

/// The agent library this package's recorder uses, when the recorder can serve: not with no library, an unreadable configuration
/// or the test suite's Frida stand-in, which the worker's device is for.
pub fn native_recorder() -> Option<std::path::PathBuf> {
    let library = recorder::agent_dll().ok()?;
    let settings = config::load().ok()?;
    let stand_in = config::root_path(&settings).ok().is_some_and(|root| {
        std::fs::read_to_string(root.join(STAND_IN_PATH))
            .is_ok_and(|text| text.contains(STAND_IN_MARKER))
    });
    (!stand_in).then_some(library)
}

impl TraceHost {
    pub fn new(catalog: &Catalog) -> TraceHost {
        TraceHost {
            state: State::default(),
            link: Mutex::new(None),
            python_runtime: Mutex::new(HashSet::new()),
            python_sessions: Mutex::new(HashMap::new()),
            release: catalog.hydra_release.clone(),
            protocol: (catalog.hydra_protocol_min, catalog.hydra_protocol),
        }
    }

    /// Join the running daemon with no library, or `None` when anything is not plain: the launcher then decides and says why.
    fn join(&self, settings: &Value, harness: &str) -> Option<Arc<Session>> {
        let engine_dir = PathBuf::from(settings.get("hydra_dir")?.as_str()?);
        let root = config::root_path(settings).ok()?;
        let endpoint = Endpoint::from_state(&root.join("hydra").join("state"), INSTANCE).ok()?;
        if let Some(their) = endpoint
            .value
            .get("install")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
        {
            if !same_path(Path::new(their), &engine_dir) {
                return None;
            }
        }
        let allow_unpinned = settings
            .get("hydra_allow_unpinned")
            .is_some_and(config::py_truthy);
        let mut options =
            ConnectOptions::new(format!("{ATTRIBUTION}:{}", std::process::id()), harness);
        options.hello_deadline = Some(HELLO_DEADLINE_S);
        options.keep_raw = false;
        let session = Session::connect(endpoint, &options).ok()?;
        let hello = session.hello();
        let pinned =
            hello.get("hydraVersion").and_then(Value::as_str) == Some(self.release.as_str());
        let protocol = hello.get("protocol").and_then(Value::as_i64);
        let compatible =
            protocol.is_none_or(|found| (self.protocol.0..=self.protocol.1).contains(&found));
        if !(pinned || allow_unpinned) || !compatible {
            session.close();
            return None;
        }
        Some(Arc::new(session))
    }

    /// The connection, joined or started. `Err` is the launcher's refusal as `Type: message`.
    fn connection(&self, settings: &Value, harness: &str) -> Result<Arc<Session>, String> {
        {
            let guard = lock(&self.link);
            if let Some(link) = guard.as_ref().filter(|link| !link.session.is_closed()) {
                return Ok(Arc::clone(&link.session));
            }
        }
        let mut session = self.join(settings, harness);
        if session.is_none() {
            let map = settings.as_object().cloned().unwrap_or_default();
            hy_host::link::start_daemon(&map, "hello").map_err(|failure| {
                let error = hy_host::copies::engine_err(failure);
                format!("{}: {error}", hy_host::jobs::python_type(&error))
            })?;
            session = self.join(settings, harness);
        }
        let session = session
            .ok_or_else(|| "RuntimeError: the engine connection could not be made".to_string())?;
        *lock(&self.link) = Some(Link {
            session: Arc::clone(&session),
            used: Instant::now(),
        });
        Ok(session)
    }

    fn reset(&self) {
        if let Some(link) = lock(&self.link).take() {
            link.session.close_ref();
        }
    }

    /// A runner over this call's settings: a runtime setting changed between two calls counts from the second, as in Python.
    fn runner(&self, settings: &Value, harness: Option<&str>) -> Result<Runner, Stop> {
        let exe = std::env::current_exe()
            .map_err(|_| Stop::Delegate("the host cannot name its own executable"))?;
        let settings = settings
            .as_object()
            .ok_or(Stop::Delegate("settings that are not an object"))?;
        Runner::new(settings, exe)
            .map(|runner| {
                runner
                    .with_harness(harness)
                    .with_analysis(Arc::new(SavedAnalysis {
                        settings: settings.clone(),
                    }))
            })
            .map_err(|failure| Stop::Raise {
                kind: failure.kind,
                message: failure.message,
            })
    }

    /// The `trace` tool. `Outcome::Delegate` goes to the worker with [`TraceHost::delegated_params`].
    pub fn call(&self, arguments: Option<&Value>, harness: Option<&str>) -> Outcome {
        let refused =
            |detail: String| Outcome::Refused(tools::refusal_text("trace", &detail, arguments));
        if let Some(early) = tools::argument_check("trace", arguments) {
            return early;
        }
        // `api._settings` raises before the tool's own checks; what it answers carries the resolved folders.
        let settings = match tools::engine_settings() {
            Ok(settings) => Value::Object(settings),
            Err(tools::Stop::Refused(detail)) => return refused(detail),
            Err(tools::Stop::Delegate) => return Outcome::Delegate,
        };
        let bare = arguments.unwrap_or(&Value::Null);
        let empty = Map::new();
        let args = bare.as_object().unwrap_or(&empty);
        let Some(action) = args.get("action").and_then(Value::as_str) else {
            return refused(format!(
                "ValueError: trace requires action: {}",
                action::ACTIONS.join(", ")
            ));
        };
        let mut options = match args.get("options") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map.clone(),
            Some(_) => return refused("ValueError: options must be an object".to_string()),
        };
        if let Some(limit) = args.get("limit").filter(|value| !value.is_null()) {
            options.entry("limit").or_insert_with(|| limit.clone());
        }
        let session = args
            .get("session")
            .filter(|value| !matches!(value, Value::Null) && value.as_str() != Some(""));
        if let Some(name) = session.and_then(Value::as_str) {
            if let Some(known) = lock(&self.python_sessions).get(name) {
                if action == "stop" {
                    return Outcome::Delegate;
                }
                for (key, value) in known {
                    if key == "cap" {
                        options.entry(key.clone()).or_insert_with(|| value.clone());
                    }
                }
            }
        }
        let engine = NativeEngine {
            host: self,
            settings: &settings,
            harness: harness.map_or_else(
                || std::env::var("HYDRALYSIS_HARNESS").unwrap_or_else(|_| "cli".to_string()),
                str::to_string,
            ),
            failed: RefCell::new(None),
        };
        let runtime = NativeRuntime {
            harness,
            host: self,
            settings: &settings,
        };
        let python = python_path();
        let tool = Tool {
            engine: &engine,
            runtime: &runtime,
            state: &self.state,
            settings: &settings,
            python: &python,
        };
        let answered = tool.handle(action, session, options);
        if let Some(detail) = engine.failed.borrow_mut().take() {
            return refused(detail);
        }
        match answered {
            Ok(reply) | Err(Stop::Answer(reply)) => Outcome::Reply(pretty(&reply)),
            Err(Stop::Raise { kind, message }) => refused(format!("{kind}: {message}")),
            Err(Stop::Delegate(_)) => Outcome::Delegate,
        }
    }

    /// The params a delegated call goes to the worker with: a `stop` of a Python-recorded session carries what its `start` said.
    pub fn delegated_params(&self, params: &Map<String, Value>) -> Value {
        let arguments = params.get("arguments").and_then(Value::as_object);
        let is_stop = arguments
            .and_then(|args| args.get("action"))
            .and_then(Value::as_str)
            == Some("stop");
        let name = arguments
            .and_then(|args| args.get("session"))
            .and_then(Value::as_str);
        let known = name
            .filter(|_| is_stop)
            .and_then(|name| lock(&self.python_sessions).get(name).cloned());
        let Some(known) = known else {
            return Value::Object(params.clone());
        };
        let mut arguments = arguments.cloned().unwrap_or_default();
        let mut options = arguments
            .get("options")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (key, value) in known {
            options.entry(key).or_insert(value);
        }
        arguments.insert("options".into(), Value::Object(options));
        let mut out = params.clone();
        out.insert("arguments".into(), Value::Object(arguments));
        Value::Object(out)
    }

    /// After a delegated `trace` call: remember a session the Python runtime records; forget one that stopped.
    pub fn note_delegated(&self, params: &Map<String, Value>, result: &Value) {
        let Some(arguments) = params.get("arguments").and_then(Value::as_object) else {
            return;
        };
        let action = arguments.get("action").and_then(Value::as_str);
        if action == Some("stop") {
            if let Some(name) = arguments.get("session").and_then(Value::as_str) {
                lock(&self.python_sessions).remove(name);
            }
            return;
        }
        if action != Some("start") {
            return;
        }
        let text = result
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("");
        let Ok(reply) = serde_json::from_str::<Value>(text) else {
            return;
        };
        let (Some(name), Some(runtime)) = (
            reply.get("session").and_then(Value::as_str),
            reply.get("runtime"),
        ) else {
            return;
        };
        if let Some(session) = runtime.get("session").and_then(Value::as_str) {
            lock(&self.python_runtime).insert(session.to_string());
        }
        let capture = runtime.get("capture");
        let pick = [
            ("cap", reply.get("cap")),
            ("owner", runtime.get("owner")),
            ("runtime_session", runtime.get("session")),
            ("segment", capture.and_then(|found| found.get("segment"))),
            (
                "segment_id",
                capture.and_then(|found| found.get("segment_id")),
            ),
        ];
        debug_assert!(pick
            .iter()
            .all(|(key, _)| REMEMBERED_FOR_STOP.contains(key)));
        let known: Map<String, Value> = pick
            .into_iter()
            .filter_map(|(key, value)| {
                value
                    .filter(|found| !found.is_null())
                    .map(|found| (key.to_string(), found.clone()))
            })
            .collect();
        lock(&self.python_sessions).insert(name.to_string(), known);
    }

    /// The `runtime` tool. A session of an x64 or a 32-bit target runs here with no Python. What goes to the worker, always for the whole
    /// call: `setup` (the optional backend's installer), `writers` and a read or snapshot region that names a type (the saved
    /// analysis), a session a Python client started, and a root with no agent library or with the test suite's Frida stand-in.
    pub fn runtime_call(&self, arguments: Option<&Value>, harness: Option<&str>) -> Outcome {
        if let Some(early) = tools::argument_check("runtime", arguments) {
            return early;
        }
        let refused =
            |detail: String| Outcome::Refused(tools::refusal_text("runtime", &detail, arguments));
        // `argument_check` let through only an object or nothing. An action that is not text is not one of the names, whatever it is.
        let no_arguments = Map::new();
        let args = arguments
            .and_then(Value::as_object)
            .unwrap_or(&no_arguments);
        let action = args.get("action").and_then(Value::as_str).unwrap_or("");
        let Some(library) = native_recorder() else {
            return Outcome::Delegate;
        };
        let Ok(settings) = config::load() else {
            return Outcome::Delegate;
        };
        if action == "setup" {
            // The recorder is the package's agent library: nothing to fetch. (The Python installed a pinned Frida with pip.)
            let reply = json!({
                "state": "ready",
                "version": Catalog::load().version,
                "path": library.to_string_lossy(),
                "reused": true,
            });
            return Outcome::Reply(dumps(&reply, Dumps::Spaced));
        }
        // `args.get("options") or {}`
        let empty = Map::new();
        let options = match args.get("options") {
            Some(Value::Object(options)) => options,
            Some(other) if config::py_truthy(other) => {
                return refused("ValueError: runtime options must be an object".to_string());
            }
            _ => &empty,
        };
        let python_session = options
            .get("session")
            .and_then(Value::as_str)
            .is_some_and(|session| lock(&self.python_runtime).contains(session));
        if python_session {
            return Outcome::Delegate;
        }
        let Ok(runner) = self.runner(&settings, harness) else {
            return Outcome::Delegate;
        };
        match runner.call(action, options) {
            Ok(reply) => Outcome::Reply(dumps(&reply, Dumps::Spaced)),
            Err(failure) if failure.kind == "NotNative" => Outcome::Delegate,
            Err(failure) => refused(format!("{}: {}", failure.kind, failure.message)),
        }
    }

    /// `prologue`, whose runtime session's live bytes this host's recorder answers.
    pub fn prologue_call(&self, arguments: Option<&Value>, harness: Option<&str>) -> Outcome {
        tools::prologue_call(arguments, &|options: &Map<String, Value>| {
            if native_recorder().is_none() {
                return Err(None);
            }
            let settings = config::load().map_err(|_| None)?;
            let session = options.get("session").and_then(Value::as_str);
            if session.is_some_and(|session| lock(&self.python_runtime).contains(session)) {
                return Err(None);
            }
            let runner = self.runner(&settings, harness).map_err(|_| None)?;
            match runner.call("patches", options) {
                Ok(reply) => Ok(reply),
                Err(failure) if failure.kind == "NotNative" => Err(None),
                Err(failure) => Err(Some(format!("{}: {}", failure.kind, failure.message))),
            }
        })
    }

    /// The params a delegated `runtime` call goes to the worker with: a session this host started has its token here, not there.
    pub fn runtime_delegated_params(&self, params: &Map<String, Value>) -> Value {
        let mut out = params.clone();
        let token = params
            .get("arguments")
            .and_then(|arguments| arguments.get("options"))
            .filter(|options| options.get("owner").is_none())
            .and_then(|options| options.get("session"))
            .and_then(Value::as_str)
            .and_then(recorder::token);
        if let Some(token) = token {
            let options = out
                .get_mut("arguments")
                .and_then(|arguments| arguments.get_mut("options"))
                .and_then(Value::as_object_mut);
            if let Some(options) = options {
                options.insert("owner".into(), Value::String(token));
            }
        }
        Value::Object(out)
    }

    /// After a delegated `runtime` call: a session the worker's client started stays with it.
    pub fn note_runtime_delegated(&self, params: &Map<String, Value>, result: &Value) {
        let action = params
            .get("arguments")
            .and_then(|arguments| arguments.get("action"))
            .and_then(Value::as_str);
        if !matches!(action, Some("spawn" | "attach")) {
            return;
        }
        let text = result
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Ok(reply) = serde_json::from_str::<Value>(text) {
            if let Some(session) = reply.get("session").and_then(Value::as_str) {
                lock(&self.python_runtime).insert(session.to_string());
            }
        }
    }
}

/// The target's saved analysis for a typed read or `writers`: `hy_host::query` on `backends.resolved`.
struct SavedAnalysis {
    settings: Map<String, Value>,
}

impl SavedAnalysis {
    fn resolved(&self) -> Result<Map<String, Value>, RunnerError> {
        let resolved = hy_orch::backends::resolved(&Value::Object(self.settings.clone())).map_err(
            |failure| match failure {
                hy_orch::fail::Fail::Raise { class, message } => RunnerError::new(&class, message),
                hy_orch::fail::Fail::Delegate(why) => RunnerError::new("NotNative", why),
            },
        )?;
        resolved
            .as_object()
            .cloned()
            .ok_or_else(|| RunnerError::new("NotNative", "settings that are not an object"))
    }
}

impl Analysis for SavedAnalysis {
    fn query(
        &self,
        target: &str,
        action: &str,
        address: &str,
        limit: i64,
        options: &Map<String, Value>,
    ) -> Result<Value, RunnerError> {
        let call = hy_host::query::Call {
            target: target.to_string(),
            action: action.to_string(),
            address: address.to_string(),
            limit,
            cursor: String::new(),
            contains: String::new(),
            timeout_s: 30,
            options: (!options.is_empty()).then(|| Value::Object(options.clone())),
        };
        let settings = self.resolved()?;
        let text = hy_host::query::Runner::new(&settings)
            .query(&call)
            .map_err(|stop| match stop {
                hy_host::query::Stop::Error(error) => {
                    RunnerError::new(hy_host::jobs::python_type(&error), error.to_string())
                }
                hy_host::query::Stop::Refused(detail) => match detail.split_once(": ") {
                    Some((kind, message)) => RunnerError::new(kind, message),
                    None => RunnerError::runtime(detail),
                },
                other => RunnerError::new("NotNative", format!("{other:?}")),
            })?;
        serde_json::from_str(&text).map_err(|error| RunnerError::value(error.to_string()))
    }

    fn layout_source(&self, target: &str, view: &str) -> Value {
        let mut source = Map::new();
        source.insert("target".into(), json!(target));
        source.insert(
            "view".into(),
            json!(if view.is_empty() { "shared" } else { view }),
        );
        match self
            .resolved()
            .map_err(|error| ("RuntimeError".to_string(), error.message))
            .and_then(|settings| {
                hy_host::query::view_revision(&settings, target, view).map_err(|error| {
                    (
                        hy_host::jobs::python_type(&error).to_string(),
                        error.to_string(),
                    )
                })
            }) {
            Ok((selected, revision)) => {
                source.insert("view".into(), json!(selected));
                source.insert("revision".into(), revision);
            }
            Err((kind, message)) => {
                source.insert("revision".into(), Value::Null);
                source.insert(
                    "revision_error".into(),
                    json!(format!(
                        "{kind}: {}",
                        message.chars().take(160).collect::<String>()
                    )),
                );
            }
        }
        Value::Object(source)
    }
}

struct NativeRuntime<'a> {
    host: &'a TraceHost,
    settings: &'a Value,
    harness: Option<&'a str>,
}

impl Runtime for NativeRuntime<'_> {
    fn serves(&self, _launch: &Map<String, Value>) -> bool {
        true
    }

    fn call(&self, action: &str, args: Map<String, Value>) -> Result<Value, Stop> {
        let runner = self.host.runner(self.settings, self.harness)?;
        runner.call(action, &args).map_err(|failure| {
            if failure.kind == "NotNative" {
                Stop::Delegate("a target the recorder does not serve")
            } else {
                Stop::Raise {
                    kind: failure.kind,
                    message: failure.message,
                }
            }
        })
    }
}

struct NativeEngine<'a> {
    host: &'a TraceHost,
    settings: &'a Value,
    harness: String,
    /// The launcher's refusal: the reply of this whole call.
    failed: RefCell<Option<String>>,
}

fn refusal(error: &Value, command: &str, ambiguous: bool) -> EngineFailure {
    let code_text = error
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("failed")
        .to_string();
    let mut message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut details = error
        .get("details")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if ambiguous {
        details.insert("ambiguous".into(), Value::Bool(true));
        message = format!("{message}; the connection ended while {command} was in flight, so the engine may or may not have applied it. Read the state back before sending it again");
    }
    let queue = error
        .get("queue")
        .filter(|value| !value.is_null())
        .or_else(|| details.get("queue"));
    let parts = ErrorParts {
        code: &code_text,
        message: &message,
        details: &details,
        command,
        retry_after_ms: error.get("retryAfterMs"),
        next: error.get("next"),
        queue,
    };
    let text = engine_error_text(&parts).unwrap_or_else(|_| message.clone());
    let details = (!details.is_empty()).then(|| Value::Object(details.clone()));
    EngineFailure::Refused {
        code: code_text,
        text,
        details,
    }
}

impl NativeEngine<'_> {
    fn session(&self) -> Option<Arc<Session>> {
        match self.host.connection(self.settings, &self.harness) {
            Ok(found) => Some(found),
            Err(detail) => {
                *self.failed.borrow_mut() = Some(detail);
                None
            }
        }
    }

    fn labels(&self, mut fields: Map<String, Value>) -> Map<String, Value> {
        fields.insert(
            "client".into(),
            Value::String(format!("{ATTRIBUTION}:{}", std::process::id())),
        );
        fields.insert("harness".into(), Value::String(self.harness.clone()));
        fields.insert("parallel".into(), Value::Bool(true));
        fields
    }

    /// `Engine._probe`: a connection idle for a while gets a `ping` before a call that may change something.
    fn probed(&self, session: Arc<Session>) -> Option<Arc<Session>> {
        let idle = lock(&self.host.link)
            .as_ref()
            .is_some_and(|link| link.used.elapsed() >= STALE);
        if !idle || session.call("ping", self.labels(Map::new()), None).is_ok() {
            return Some(session);
        }
        self.host.reset();
        self.session()
    }
}

impl Engine for NativeEngine<'_> {
    fn capabilities(&self) -> Option<Map<String, Value>> {
        let session = self.session()?;
        let hello = session.hello();
        if hello
            .get("protocol")
            .and_then(Value::as_i64)
            .is_some_and(|protocol| protocol < 3)
        {
            return Some(Map::new());
        }
        let found = hello.get("capabilities").and_then(Value::as_object)?;
        Some(
            found
                .iter()
                .filter(|(_, value)| value.is_i64() || value.is_u64())
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        )
    }

    fn call(&self, command: &str, fields: Map<String, Value>) -> Result<Value, EngineFailure> {
        let retry = idempotent_command(command);
        let unreachable = || EngineFailure::Other {
            kind: "RuntimeError".into(),
            message: "the engine connection could not be made".into(),
        };
        let mut attempt = 0;
        loop {
            let session = self.session().ok_or_else(unreachable)?;
            let session = if !retry && attempt == 0 {
                self.probed(session).ok_or_else(unreachable)?
            } else {
                session
            };
            if let Some(link) = lock(&self.host.link).as_mut() {
                link.used = Instant::now();
            }
            let failure = match session.call_raw(command, self.labels(fields.clone()), None) {
                Ok(reply) if reply.value.get("ok") == Some(&Value::Bool(true)) => {
                    return reply.value.get("result").cloned().ok_or_else(|| {
                        EngineFailure::Other {
                            kind: "RuntimeError".into(),
                            message: format!("the answer to {command} has no result"),
                        }
                    });
                }
                Ok(reply) => {
                    let error = reply
                        .value
                        .get("error")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    if error.get("code").and_then(Value::as_str) != Some(code::CLOSED) {
                        return Err(refusal(&error, command, false));
                    }
                    ClientError::closed()
                }
                Err(failure) => failure,
            };
            match &failure {
                ClientError::Session(found) if found.code == code::CLOSED => {
                    self.host.reset();
                    if retry && attempt == 0 {
                        attempt += 1;
                        continue;
                    }
                    let error = json!({"code": found.code, "message": found.message, "details": found.details});
                    return Err(refusal(&error, command, !retry));
                }
                ClientError::Session(found) => {
                    let error = json!({"code": found.code, "message": found.message, "details": found.details});
                    return Err(refusal(&error, command, false));
                }
                ClientError::Io(cause) => {
                    self.host.reset();
                    if retry && attempt == 0 {
                        attempt += 1;
                        continue;
                    }
                    if retry {
                        return Err(EngineFailure::Other {
                            kind: "OSError".into(),
                            message: cause.to_string(),
                        });
                    }
                    let message = format!("the connection to the engine failed while {command} was in flight ({cause}), so the engine may or may not have applied it. Read the state back before sending it again");
                    let details = json!({"ambiguous": true, "cause": "OSError"});
                    let parts = ErrorParts {
                        code: "closed",
                        message: &message,
                        details: details.as_object().expect("an object"),
                        command,
                        retry_after_ms: None,
                        next: None,
                        queue: None,
                    };
                    return Err(EngineFailure::Refused {
                        code: "closed".into(),
                        text: engine_error_text(&parts).unwrap_or(message.clone()),
                        details: Some(details),
                    });
                }
                other => {
                    return Err(EngineFailure::Other {
                        kind: "RuntimeError".into(),
                        message: other.message(),
                    })
                }
            }
        }
    }
}
