//! Profile query modules. A declarative `[[queries]]` entry compiles into the `trace_query` request the engine already
//! serves. A contained one is the user's own Python file: `query(rows, params) -> dict` post-processes a bounded page of rows
//! in a separate interpreter (`-I`, reduced environment, a scratch working directory, a timeout), and only if the file still
//! hashes to the value the profile pinned. The module has no handle on the store, the engine connection or the target.

use super::{Profile, hex_sha256, resolve};
use crate::pyfmt::float_repr;
use crate::pyvalue::{dumps_sorted, head, os_error_text, repr_str, truthy};
use serde_json::{Map, Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The most a module receives.
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// The most a module may return.
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// The usual time a module gets, in seconds.
pub const TIMEOUT_S: u64 = 20;

/// How long the pipes of a stopped module may stay open before its output is given up on.
const PIPE_GRACE: Duration = Duration::from_secs(5);
/// How often a running module is looked at.
const POLL: Duration = Duration::from_millis(10);

const RUNNER: &str = r#"
import importlib.util, json, sys
path = sys.argv[1]
spec = importlib.util.spec_from_file_location("profile_query_module", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
request = json.loads(open(sys.argv[2], "rb").read().decode("utf-8"))
result = module.query(request["rows"], request.get("params") or {})
sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False))
"#;

/// Why a query could not be compiled or run; `code` is stable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct QueryModuleError {
    pub code: String,
    pub message: String,
}

impl QueryModuleError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.to_owned(), message: message.into() }
    }

    /// `{error, message}`.
    pub fn payload(&self) -> Value {
        json!({"error": self.code, "message": self.message})
    }
}

fn find<'p>(profile: &'p Profile, query_id: &str) -> Result<&'p Value, QueryModuleError> {
    let queries = profile.data["queries"].as_array().map_or(&[][..], Vec::as_slice);
    queries
        .iter()
        .find(|query| query["id"] == query_id)
        .ok_or_else(|| QueryModuleError::new("query_unknown", format!("profile {} has no query {}", profile.id, repr_str(query_id))))
}

/// The engine `trace_query` fields for a declarative profile query. A zero LIMIT, like none, takes the query's own.
///
/// # Errors
/// `query_unknown`, or `query_is_module` for a query that is a Python module.
pub fn compile_query(
    profile: &Profile,
    query_id: &str,
    session: &str,
    limit: Option<i64>,
    cursor: Option<&str>,
) -> Result<Value, QueryModuleError> {
    let query = find(profile, query_id)?;
    if query.get("module").is_some() {
        return Err(QueryModuleError::new("query_is_module", format!("{query_id} is a Python module: run it over rows with run_module")));
    }
    let chosen = limit.filter(|limit| *limit != 0).or_else(|| query["limit"].as_i64()).unwrap_or(0);
    let mut request = Map::new();
    request.insert("session".into(), json!(session));
    request.insert("kinds".into(), query["kinds"].clone());
    request.insert("filter".into(), query["filter"].clone());
    request.insert("group_by".into(), query["group_by"].clone());
    request.insert("limit".into(), json!(chosen.min(200)));
    if let Some(cursor) = cursor.filter(|cursor| !cursor.is_empty()) {
        request.insert("cursor".into(), json!(cursor));
    }
    Ok(Value::Object(request))
}

/// A scratch folder, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.subsec_nanos());
        let name = format!("hydralysis-query-{}-{}-{stamp:x}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn read_all(mut pipe: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe.read_to_end(&mut bytes);
        let _ = sender.send(bytes);
    });
    receiver
}

/// `timeout_s` as Python's `%s` shows it: a whole number of seconds as an int, as it is usually given.
fn seconds_text(timeout: Duration) -> String {
    if timeout.subsec_nanos() == 0 { timeout.as_secs().to_string() } else { float_repr(timeout.as_secs_f64()) }
}

/// Run a pinned Python query module over ROWS (already bounded by the engine) and return its JSON result. PYTHON is the
/// interpreter it runs under.
///
/// # Errors
/// [`QueryModuleError`]: `query_unknown`, `query_not_module`, `module_unreadable`, `module_changed`, `input_too_large`,
/// `module_timeout`, `module_failed`, `output_too_large`, `module_output_invalid`.
pub fn run_module(
    profile: &Profile,
    query_id: &str,
    rows: &[Value],
    params: &Value,
    python: &Path,
    timeout: Duration,
) -> Result<Value, QueryModuleError> {
    let query = find(profile, query_id)?;
    let (Some(module), Some(directory)) = (query.get("module").and_then(Value::as_str), profile.directory.as_deref()) else {
        return Err(QueryModuleError::new("query_not_module", format!("{query_id} is not a Python query module")));
    };
    let path = resolve(&directory.join(module));
    let root = resolve(directory);
    let unreadable = |reason: String| QueryModuleError::new("module_unreadable", format!("cannot read {module}: {reason}"));
    if !path.starts_with(&root) {
        return Err(unreadable(format!(
            "{} is not in the subpath of {}",
            repr_str(&path.display().to_string()),
            repr_str(&root.display().to_string())
        )));
    }
    let source = std::fs::read(&path).map_err(|error| unreadable(os_error_text(&error, &path)))?;
    if query["sha256"] != hex_sha256(&source).as_str() {
        return Err(QueryModuleError::new(
            "module_changed",
            format!("{module} no longer hashes to the SHA-256 the profile pinned; not run"),
        ));
    }
    let params = if truthy(params) { params.clone() } else { json!({}) };
    let payload = dumps_sorted(&json!({"rows": rows, "params": params}));
    if payload.len() > MAX_INPUT_BYTES {
        return Err(QueryModuleError::new(
            "input_too_large",
            format!("the rows are {} bytes; a module receives at most {MAX_INPUT_BYTES}", payload.len()),
        ));
    }
    let failure = |error: std::io::Error| QueryModuleError::new("module_failed", format!("{module} failed: {error}"));
    let scratch = Scratch::new().map_err(failure)?;
    let request = scratch.0.join("request.json");
    std::fs::write(&request, payload).map_err(failure)?;
    let mut command = Command::new(python);
    command.arg("-I").arg("-c").arg(RUNNER).arg(&path).arg(&request).current_dir(&scratch.0).env_clear();
    for key in ["SystemRoot", "PATH"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    hy_query::proc::configure(&mut command);
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(failure)?;
    let stdout = child.stdout.take().map(read_all);
    let stderr = child.stderr.take().map(read_all);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                // The whole tree: a venv's python.exe is a launcher, and the interpreter is its child.
                let _ = hy_query::proc::terminate_tree(child.id());
                let _ = child.kill();
                let _ = child.wait();
                return Err(QueryModuleError::new(
                    "module_timeout",
                    format!("{module} ran over {}s and was stopped", seconds_text(timeout)),
                ));
            }
            Ok(None) => std::thread::sleep(POLL),
            Err(error) => return Err(failure(error)),
        }
    };
    let collect = |pipe: Option<mpsc::Receiver<Vec<u8>>>| pipe.and_then(|pipe| pipe.recv_timeout(PIPE_GRACE).ok()).unwrap_or_default();
    let (stdout, stderr) = (collect(stdout), collect(stderr));
    if !status.success() {
        let text = String::from_utf8_lossy(&stderr);
        let length = text.chars().count();
        let tail = if length > 800 { text.chars().skip(length - 800).collect() } else { head(&text, 800) };
        return Err(QueryModuleError::new("module_failed", format!("{module} failed: {tail}")));
    }
    if stdout.len() > MAX_OUTPUT_BYTES {
        return Err(QueryModuleError::new(
            "output_too_large",
            format!("{module} returned {} bytes; at most {MAX_OUTPUT_BYTES}", stdout.len()),
        ));
    }
    let invalid = |reason: String| QueryModuleError::new("module_output_invalid", format!("{module} did not return JSON: {reason}"));
    let text = std::str::from_utf8(&stdout).map_err(|_| invalid(hy_core::pyjson::utf8_error(&stdout).unwrap_or_default()))?;
    serde_json::from_str(text).map_err(|error| invalid(hy_core::pyjson::decode_error(text).unwrap_or_else(|| error.to_string())))
}
