//! `preparation_worker.py`: the background worker of setup and the one initial analysis of a fresh executable.
//!
//! The import runs inside the engine (one long request on this worker's own connection). Cancelling the job cancels that
//! request; if this worker dies, the engine cancels it, and a cancelled import leaves no program in the project.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use hy_query::session::{Engine as EngineClient, EngineError};
use hy_store::config::{py_repr, py_str, py_truthy, read_json, root_path, unix_now};
use serde_json::{Map, Value, json};
use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

use crate::backends::{self, Install, ensure, resolved, sha256};
use crate::connection::Engine;
use crate::fail::Fail;
use crate::http::{Fetch, WinHttp};
use crate::preparation::{locked, process_start_ms, reader_engine, update_job};
use crate::targets;

type Res<T> = Result<T, Fail>;

/// How often a running import looks at `cancel.request` (`waiter.join(0.5)`).
const CANCEL_POLL: Duration = Duration::from_millis(500);
/// How long a cancelled import is given to end (`waiter.join(60)`).
const CANCEL_GRACE: Duration = Duration::from_secs(60);

/// `time.strftime("%H:%M:%S ")`.
fn local_clock() -> String {
    let mut now = SYSTEMTIME { wYear: 0, wMonth: 0, wDayOfWeek: 0, wDay: 0, wHour: 0, wMinute: 0, wSecond: 0, wMilliseconds: 0 };
    // SAFETY: an out-pointer to a local.
    unsafe { GetLocalTime(&raw mut now) };
    format!("{:02}:{:02}:{:02} ", now.wHour, now.wMinute, now.wSecond)
}

/// `_log`: one progress line, in text mode on Windows as Python writes it.
fn log_line(log: &Path, line: &str) {
    use std::io::Write as _;
    let text = format!("{}{}\r\n", local_clock(), line.trim_end_matches(hy_engine::pytext::is_py_space));
    if let Ok(mut output) = std::fs::OpenOptions::new().append(true).create(true).open(log) {
        let _ = output.write_all(text.as_bytes());
    }
}

/// `event.get(key, "")` as `%s` shows it.
fn event_field(event: &Value, key: &str) -> String {
    event.get(key).map(py_str).unwrap_or_default()
}

fn fields(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    pairs.into_iter().map(|(key, value)| (key.to_owned(), value)).collect()
}

/// A project of its own for the job: the engine's `create_project`, or on an engine before that command `RusticSetup.java`.
fn create_project(engine: &Engine, directory: &Path) -> Result<Value, EngineError> {
    let folder = directory.to_string_lossy().into_owned();
    match engine.call("create_project", &fields(vec![("directory", json!(folder)), ("name", json!("analysis"))])) {
        Err(error) if error.code == "unknown_command" => engine.call(
            "script",
            &fields(vec![
                ("script", json!("RusticSetup.java")),
                ("program", Value::Null),
                ("args", json!([folder, "analysis"])),
                ("timeout", json!(120)),
            ]),
        ),
        other => other,
    }
}

fn prepare_job(path: &Path, record: &Map<String, Value>, settings: &Value, cancelled: &dyn Fn() -> bool) -> Res<()> {
    let settings = resolved(settings)?;
    let engine = reader_engine(&settings, "prepare", true)?;
    let root = root_path(&settings)?;
    let digest = record.get("sha256").map(py_str).unwrap_or_default();
    let job_id = record.get("job_id").map(py_str).unwrap_or_default();
    let lease = root.join("preparation").join("build-locks").join(format!("{digest}.lock"));
    let _lease = locked(&lease, 10.0)?;
    let source = PathBuf::from(record.get("exe").map(py_str).unwrap_or_default());
    if sha256(&source)? != digest {
        return Err(Fail::value("binary changed before analysis; no import started"));
    }
    let directory = root.join("projects").join(&digest[..16.min(digest.len())]).join(&job_id);
    if directory.exists() {
        return Err(Fail::raise("FileExistsError", format!("{} exists", directory.display())));
    }
    std::fs::create_dir_all(&directory)?;
    let binary = directory.join(source.file_name().unwrap_or_default());
    std::fs::copy(&source, &binary)?;
    if sha256(&binary)? != digest {
        return Err(Fail::value("binary changed during snapshot; no import started"));
    }
    let project_dir = directory.join("project");
    let created = create_project(&engine, &project_dir)?;
    let gpr = project_dir.join("analysis.gpr");
    if !gpr.is_file() {
        let output = created.get("output").map_or_else(|| "None".to_owned(), py_str);
        return Err(Fail::runtime(format!("project creation did not produce {}: {output}", gpr.display())));
    }
    let opened = engine.call("open_project", &fields(vec![("path", json!(gpr.to_string_lossy())), ("writable", json!(true))]))?;
    update_job(
        path,
        vec![
            ("stage", json!("analysing")),
            ("project_dir", json!(directory.to_string_lossy())),
            ("analysis_started_at", json!(unix_now())),
        ],
    )?;
    let session = engine.session().map_err(|error| Fail::runtime(format!("{error:?}")))?;
    let log = PathBuf::from(read_json(path)?.get("log_path").map(py_str).unwrap_or_default());
    session.set_event_handler(move |event: &Value| {
        log_line(&log, &format!("{} {}/{}", event_field(event, "message"), event_field(event, "progress"), event_field(event, "maximum")));
    });
    // A job waits its turn for one of the engine's long slots rather than failing busy.
    let timeout = record.get("timeout_s").and_then(Value::as_i64).unwrap_or(3600);
    let (session, request) = engine.send(
        "import",
        &fields(vec![
            ("file", json!(binary.to_string_lossy())),
            ("project", opened["id"].clone()),
            ("analyze", json!(true)),
            ("timeout", json!(timeout)),
            ("wait", json!(timeout * 1000)),
        ]),
    )?;
    update_job(path, vec![("engine_request", json!(request))])?;
    let (answer, outcome) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = answer.send(Engine::wait(&session, request, "import"));
    });
    let result = loop {
        match outcome.recv_timeout(CANCEL_POLL) {
            Ok(result) => break result?,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Fail::runtime("the import wait ended without an answer")),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancelled() {
                    engine.cancel(request)?;
                    let _ = outcome.recv_timeout(CANCEL_GRACE);
                    return Err(Fail::interrupted("analysis cancelled; the engine discarded the unsaved import"));
                }
            }
        }
    };
    if !result.get("imported").is_some_and(py_truthy) {
        return Err(Fail::runtime(format!("engine did not import the file: {}", py_repr(&result))));
    }
    let program = result["path"].clone();
    let info = engine.call("info", &fields(vec![("program", result["key"].clone())]))?;
    let reported = info.get("sha256");
    let analyzed = info.get("analyzed").is_some_and(py_truthy);
    if reported.map(py_str).unwrap_or_default().to_lowercase() != digest || !analyzed {
        let shown = |key: &str| info.get(key).map_or_else(|| "None".to_owned(), py_str);
        return Err(Fail::runtime(format!("analysis did not verify: sha256={} analyzed={}", shown("sha256"), shown("analyzed"))));
    }
    if result.get("analysis").and_then(|analysis| analysis.get("cancelled")).is_some_and(py_truthy) {
        return Err(Fail::runtime(format!("analysis was cancelled or timed out inside the engine: {}", py_repr(&result["analysis"]))));
    }
    if sha256(&source)? != digest {
        return Err(Fail::value("original binary changed during analysis; project retained but target not registered"));
    }
    engine.call("close_project", &fields(vec![("project", opened["id"].clone())]))?;
    let got = |key: &str| info.get(key).cloned().unwrap_or(Value::Null);
    update_job(
        path,
        vec![
            ("stage", json!("registering")),
            (
                "verification",
                json!({"sha256": got("sha256"), "functions": got("functions"), "analyzed": got("analyzed"), "program": program}),
            ),
        ],
    )?;
    let project = json!({"gpr": gpr.to_string_lossy(), "program": program, "exe": source.to_string_lossy(), "sha256": digest,
                         "prepared_job": job_id, "functions": got("functions"), "engine": "hydra"});
    let _registering = locked(&root.join(".preparation.lock"), 5.0)?;
    if cancelled() {
        return Err(Fail::interrupted("cancelled before target registration"));
    }
    let latest = read_json(path)?;
    let aliases: Vec<String> = match latest.get("aliases").and_then(Value::as_array) {
        Some(names) => names.iter().map(py_str).collect(),
        None => vec![record.get("target").map(py_str).unwrap_or_default()],
    };
    targets::register(&settings, &aliases, &project)?;
    update_job(
        path,
        vec![
            ("state", json!("done")),
            ("stage", json!("ready")),
            ("project", project),
            ("finished_at", json!(unix_now())),
            ("analysis", result.get("analysis").cloned().unwrap_or(Value::Null)),
            ("import_seconds", result.get("importSeconds").cloned().unwrap_or(Value::Null)),
        ],
    )?;
    Ok(())
}

fn work(path: &Path, record: &Map<String, Value>, settings: &Value, cancelled: &dyn Fn() -> bool, fetch: &dyn Fetch) -> Res<()> {
    if cancelled() {
        return Err(Fail::interrupted("job cancelled before backend setup"));
    }
    let kind = record.get("kind").and_then(Value::as_str);
    if kind == Some("install") && record.get("component").and_then(Value::as_str) == Some("runtime") {
        // The runtime setup is Frida's: the host starts that job through Python, never here.
        return Err(Fail::runtime("the runtime setup runs in the Python worker"));
    }
    let wanted = if record.get("install").is_some_and(py_truthy) { Install::Yes } else { Install::No };
    let settings = ensure(settings, wanted, cancelled, fetch)?;
    if kind == Some("install") {
        update_job(
            path,
            vec![
                ("state", json!("done")),
                ("stage", json!("ready")),
                ("finished_at", json!(unix_now())),
                (
                    "backend",
                    json!({"hydra_dir": settings["hydra_dir"], "hydra_client": settings["hydra_client"], "java_home": settings["java_home"]}),
                ),
            ],
        )?;
        return Ok(());
    }
    prepare_job(path, record, &settings, cancelled)
}

/// `preparation_worker.run`, with the fetch a test chooses.
///
/// # Errors
/// Only what stops the record itself from being read or written.
pub fn run_with(path: &Path, fetch: &dyn Fetch) -> Res<()> {
    let folder = path.parent().ok_or_else(|| Fail::delegate("a job path without a folder"))?.to_path_buf();
    let settings = Value::Object(read_json(&folder.join("settings.json"))?);
    let record = read_json(path)?;
    let request = folder.join("cancel.request");
    let cancelled = move || request.exists();
    let pid = std::process::id();
    update_job(
        path,
        vec![
            ("worker_pid", json!(pid)),
            ("worker_started_ms", json!(process_start_ms(pid))),
            ("state", json!("running")),
            ("stage", json!("setup")),
        ],
    )?;
    match work(path, &record, &settings, &cancelled, fetch) {
        Ok(()) => {}
        Err(fail) if fail.is_interrupted() => {
            let (_, message) = fail.parts();
            update_job(
                path,
                vec![
                    ("state", json!("cancelled")),
                    ("stage", json!("cancelled")),
                    ("error", json!(message)),
                    ("finished_at", json!(unix_now())),
                ],
            )?;
        }
        Err(fail) => {
            let (class, message) = fail.parts();
            // The log line goes out before the record says `failed`: a reader that sees the state finds the message in the log.
            let repr = py_repr(&Value::String(message.to_owned()));
            {
                let mut out = std::io::stdout().lock();
                let _ = write!(out, "Preparation failed: {class}({repr})\r\n");
                let _ = out.flush();
            }
            update_job(
                path,
                vec![
                    ("state", json!("failed")),
                    ("stage", json!("failed")),
                    ("error", json!(format!("{class}: {message}"))),
                    ("finished_at", json!(unix_now())),
                ],
            )?;
        }
    }
    Ok(())
}

/// `python -m hydralysis.preparation_worker <job.json>`: the hidden `--preparation-worker` of the host.
///
/// # Errors
/// What [`run_with`] returns.
pub fn run(path: &Path) -> Res<()> {
    hy_engine::stops::mark_background();
    run_with(&backends::absolute(path), &WinHttp)
}
