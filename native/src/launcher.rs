//! The daemon launcher (`hydra_client::launcher`) for `hydralysis.engine_client`: find, start, stop and kill the shared daemon.
//!
//! One function crosses: `launcher_rs(op, request)`, JSON both ways, because a launcher call happens a few times per process and
//! the values are the launcher's own files and details. The answer is `{"value": ...}` or `{"error": {"kind", "message", "code",
//! "details", "trace"}}`, and `engine_client.py` raises its exception classes from that.

#![expect(
    clippy::result_large_err,
    reason = "a launcher call happens a few times per process, and every error crosses to Python at once"
)]

use hydra_client::error::{code, Error};
use hydra_client::launcher::{Daemon, DaemonOptions, Dict, Force, PyValue, Start, ENDPOINT_WAIT_S};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde_json::{json, Map, Value};

fn text(request: &Map<String, Value>, key: &str) -> Option<String> {
    request.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn number(request: &Map<String, Value>, key: &str, default: f64) -> f64 {
    request.get(key).and_then(Value::as_f64).unwrap_or(default)
}

fn daemon(request: &Map<String, Value>) -> Result<Daemon, Error> {
    let mut overrides = Dict::new();
    if let Some(Value::Object(config)) = request.get("cfg") {
        for (key, value) in config {
            overrides.insert(key.as_str(), PyValue::from_value(value));
        }
    }
    let mut options = DaemonOptions {
        ghidra: text(request, "ghidra"),
        state: text(request, "state"),
        overrides,
        ..DaemonOptions::default()
    };
    if let Some(instance) = text(request, "instance") {
        options.instance = instance;
    }
    Ok(Daemon::new(options)?)
}

fn connect(request: &Map<String, Value>) -> Result<Value, Error> {
    let start = if request.get("start") == Some(&Value::Bool(false)) {
        Start::Never
    } else {
        Start::IfAbsent
    };
    let joined = daemon(request)?.connect(
        &text(request, "client").unwrap_or_default(),
        &text(request, "harness").unwrap_or_default(),
        start,
        ENDPOINT_WAIT_S,
    )?;
    let answer = json!({
        "endpoint": PyValue::Dict(joined.endpoint.clone()).to_value(),
        "launch": joined.launch.as_ref().map(PyValue::to_value),
        "started": joined.started,
        "warnings": joined.warnings.iter().map(PyValue::to_value).collect::<Vec<_>>(),
    });
    joined.close();
    Ok(answer)
}

fn run(op: &str, request: &Map<String, Value>) -> Result<Value, Error> {
    match op {
        "connect" => connect(request),
        "stop" => {
            let force = if request
                .get("force")
                .is_some_and(|value| value == &Value::Bool(true))
            {
                Force::Yes
            } else {
                Force::No
            };
            Ok(Value::Bool(
                daemon(request)?.stop(force, number(request, "timeout", 30.0))?,
            ))
        }
        "kill" => Ok(Value::Bool(daemon(request)?.kill())),
        "health" => Ok(PyValue::Dict(daemon(request)?.health(
            &text(request, "client").unwrap_or_default(),
            &text(request, "harness").unwrap_or_default(),
            number(request, "deadline", 5.0),
        ))
        .to_value()),
        "status" => Ok(daemon(request)?
            .status()?
            .as_ref()
            .map_or(Value::Null, PyValue::to_value)),
        "log_file" => {
            let file = daemon(request)?.log_file()?;
            Ok(Value::String(file.to_string_lossy().into_owned()))
        }
        other => Err(Error::Invalid(format!(
            "unknown launcher operation {other}"
        ))),
    }
}

/// The answer's error object. `kind` picks the Python class.
fn error_object(error: &Error) -> Value {
    let kind = match error {
        Error::Launch(_) => "launch",
        Error::Session(found) if found.code == code::INCOMPATIBLE => "incompatible",
        Error::Session(_) => "session",
        Error::Io(_) => "os",
        _ => "value",
    };
    let message = match error {
        Error::Session(found) => found.message.clone(),
        other => other.to_string(),
    };
    let trace = match error {
        Error::Session(found) => found.trace.clone(),
        _ => None,
    };
    json!({"kind": kind, "message": message, "code": error.code(), "details": error.details(), "trace": trace})
}

/// `launcher_rs(op, request_json)`: the JSON answer, see the module's documentation.
#[pyfunction]
fn launcher_rs(py: Python<'_>, op: &str, request: &str) -> PyResult<String> {
    let parsed: Value =
        serde_json::from_str(request).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let Value::Object(request) = parsed else {
        return Err(PyValueError::new_err("a launcher request is a JSON object"));
    };
    let answer = py.detach(|| run(op, &request));
    Ok(match answer {
        Ok(value) => json!({ "value": value }),
        Err(error) => json!({ "error": error_object(&error) }),
    }
    .to_string())
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(launcher_rs, module)?)
}
