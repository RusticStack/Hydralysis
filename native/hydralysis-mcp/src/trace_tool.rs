//! The `trace` tool in the host: `hy_trace::action` over a native engine connection and the native recorder.
//!
//! A trace session of an x64 or a 32-bit target runs with no Python: with no daemon the Rust launcher starts it, and this host joins it.
//! Nothing goes to a Python worker: an input `hy_trace` or the recorder does not model is refused as `NotImplementedError`
//! (`tools::unmodelled`), saying what, and changes nothing.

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
/// The marker of the test suite's Frida stand-in (`runtime_device`): a test root that has one asks for the Python runtime and its
/// fake backend, which this host does not have.
const STAND_IN_MARKER: &str = "HYDRALYSIS_STAND_IN = True";
const STAND_IN_PATH: &str = "runtime-backend/frida-17.24.3/frida/__init__.py";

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
/// or the test suite's Frida stand-in.
pub fn native_recorder() -> Option<std::path::PathBuf> {
    recorder_library().ok()
}

/// [`native_recorder`], or the refusal (`Type: message`) that says why the recorder cannot serve.
fn recorder_library() -> Result<PathBuf, String> {
    let library = recorder::agent_dll().map_err(|failure| {
        format!("RuntimeError: this package has no runtime agent library: {failure}")
    })?;
    let settings = config::load().map_err(|failure| format!("RuntimeError: {failure}"))?;
    let stand_in = config::root_path(&settings).ok().is_some_and(|root| {
        std::fs::read_to_string(root.join(STAND_IN_PATH))
            .is_ok_and(|text| text.contains(STAND_IN_MARKER))
    });
    if stand_in {
        return Err(tools::unmodelled(
            "a root with the test suite's Frida stand-in",
        ));
    }
    Ok(library)
}

impl TraceHost {
    pub fn new(catalog: &Catalog) -> TraceHost {
        TraceHost {
            state: State::default(),
            link: Mutex::new(None),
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

    /// Close the trace connection (a `backend stop` closes this host's connections first); the next call connects again.
    pub(crate) fn reset(&self) {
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

    /// The `trace` tool.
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
            Err(tools::Stop::Delegate) => return refused(tools::unmodelled("this trace call")),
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
            Err(Stop::Delegate(why)) => refused(tools::unmodelled(why)),
        }
    }

    /// The `runtime` tool. A session of an x64 or a 32-bit target runs here with no Python. Refused: a root with no agent library
    /// or with the test suite's Frida stand-in, and what the recorder does not model.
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
        let library = match recorder_library() {
            Ok(library) => library,
            Err(detail) => return refused(detail),
        };
        let settings = match config::load() {
            Ok(settings) => settings,
            Err(failure) => return refused(format!("RuntimeError: {failure}")),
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
        let runner = match self.runner(&settings, harness) {
            Ok(runner) => runner,
            Err(Stop::Raise { kind, message }) => return refused(format!("{kind}: {message}")),
            Err(Stop::Delegate(why)) => return refused(tools::unmodelled(why)),
            Err(Stop::Answer(reply)) => return Outcome::Reply(dumps(&reply, Dumps::Spaced)),
        };
        match runner.call(action, options) {
            Ok(reply) => Outcome::Reply(dumps(&reply, Dumps::Spaced)),
            Err(failure) if failure.kind == "NotNative" => {
                refused(tools::unmodelled(&failure.message))
            }
            Err(failure) => refused(format!("{}: {}", failure.kind, failure.message)),
        }
    }

    /// `prologue`, whose runtime session's live bytes this host's recorder answers.
    pub fn prologue_call(&self, arguments: Option<&Value>, harness: Option<&str>) -> Outcome {
        tools::prologue_call(arguments, &|options: &Map<String, Value>| {
            recorder_library().map_err(Some)?;
            let settings =
                config::load().map_err(|failure| Some(format!("RuntimeError: {failure}")))?;
            let runner = self.runner(&settings, harness).map_err(|stop| {
                Some(match stop {
                    Stop::Raise { kind, message } => format!("{kind}: {message}"),
                    Stop::Delegate(why) => tools::unmodelled(why),
                    Stop::Answer(reply) => format!("RuntimeError: {reply}"),
                })
            })?;
            match runner.call("patches", options) {
                Ok(reply) => Ok(reply),
                Err(failure) if failure.kind == "NotNative" => {
                    Err(Some(tools::unmodelled(&failure.message)))
                }
                Err(failure) => Err(Some(format!("{}: {}", failure.kind, failure.message))),
            }
        })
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
