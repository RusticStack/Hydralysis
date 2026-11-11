//! `exporting.start` and `export_worker.run`: a bulk export is a job whose worker is this binary
//! (`hydralysis-mcp export-job <job.json> <generation>`). The pure parts (replay, body hash, parity) are `hy_query::export`;
//! `status` and `cancel` are `hy_orch::jobs`.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, UNIX_EPOCH};

use hy_core::json::{Layout, Options};
use hy_host::link::Link;
use hy_orch::fail::Fail;
use hy_orch::jobs::{export_status, export_update};
use hy_orch::preparation::{locked, process_start_ms, ACTIVE};
use hy_pe::Image;
use hy_query::export::{self as pure, BodyHash, MAX_OUTPUT_BYTES, MAX_ROW_BYTES};
use hy_query::pyre::{self, Case, PyRegex, ReError};
use hy_store::config::{py_repr, py_str, read_json, resolved, unix_now, write_json};
use hy_views::layout::{root_path, Settings};
use hy_views::locks::{held, LaneLock};
use hy_views::records::truthy;
use hy_views::store::{expected_state, with_view};
use serde_json::{json, Map, Value};

type Res<T> = Result<T, Fail>;

const OPTION_NAMES: [&str; 10] = [
    "mode",
    "limit",
    "contains",
    "timeout_s",
    "resume",
    "out",
    "start",
    "end",
    "regex",
    "view",
];
const CHECKPOINT: Duration = Duration::from_secs(1);
const SNAPSHOT_VERSION: i64 = 1;
const HASH_BUDGET: u64 = 512 * 1024 * 1024;
const C_SCOPE: &str =
    "exact exported UTF-8 C text; inspect truncated before claiming a complete body";

/// An exception of a library this port calls, as the class Python would raise and its words.
fn raised(error: hy_views::error::Error) -> Fail {
    Fail::raise(hy_host::jobs::error_class(&error), error.to_string())
}

/// `Class: message` text (`hy_store::pyos`) as a raise.
fn os_fail(text: String) -> Fail {
    match text.split_once(": ") {
        Some((class, message)) => Fail::raise(class, message),
        None => Fail::raise("OSError", text),
    }
}

fn text<'v>(map: &'v Map<String, Value>, key: &str) -> &'v str {
    map.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn object(map: &Map<String, Value>, key: &str) -> Map<String, Value> {
    map.get(key)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn dumps(value: &Value, layout: Layout, ensure_ascii: bool) -> String {
    let options = Options {
        layout,
        sort_keys: false,
        ensure_ascii,
    };
    String::from_utf8_lossy(&hy_core::json::dumps(value, options)).into_owned()
}

/// `json.dumps(value, indent=2)`: the reply of `ghidra_query action=export`.
pub fn reply_text(value: &Map<String, Value>) -> String {
    dumps(&Value::Object(value.clone()), Layout::Pretty(2), true)
}

fn settings_value(settings: &Settings) -> Value {
    Value::Object(settings.clone())
}

fn mtime_ns(metadata: &std::fs::Metadata) -> i64 {
    metadata
        .modified()
        .ok()
        .and_then(|stamp| stamp.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |since| {
            i64::try_from(since.as_nanos()).unwrap_or(i64::MAX)
        })
}

fn exe_stat(exe: &str) -> Res<Value> {
    let metadata =
        std::fs::metadata(exe).map_err(|error| os_fail(hy_store::pyos::win_error(&error, exe)))?;
    Ok(json!({"size": metadata.len(), "mtime_ns": mtime_ns(&metadata)}))
}

/// Python `str[:n]`.
fn clipped(message: &str, limit: usize) -> String {
    message.chars().take(limit).collect()
}

// ---- start: `exporting` ---------------------------------------------------------------------------------------------

/// `exporting.job_path`.
fn job_path(settings: &Settings, job_id: &str) -> Res<PathBuf> {
    let valid = job_id.strip_prefix("export-").is_some_and(|rest| {
        rest.len() == 12
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !valid {
        return Err(Fail::value("invalid export job id"));
    }
    Ok(root_path(settings)
        .join("exports")
        .join(job_id)
        .join("job.json"))
}

/// An integer option in LOW..=HIGH: `bool` and anything not an `int` are refused.
fn bounded(
    options: &Map<String, Value>,
    key: &str,
    default: i64,
    low: i64,
    high: i64,
) -> Option<i64> {
    match options.get(key) {
        None => Some(default),
        Some(value) => value
            .as_i64()
            .filter(|number| (low..=high).contains(number)),
    }
}

/// `re.fullmatch(r"(?:va:)?(?:0x)?[0-9a-fA-F]{1,16}", value)`, then `int(value.removeprefix("va:"), 16)`.
fn numeric_va(value: &str) -> Option<u64> {
    let body = value.strip_prefix("va:").unwrap_or(value);
    let digits =
        |text: &str| (1..=16).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_hexdigit());
    let hex = match body.strip_prefix("0x") {
        Some(rest) if digits(rest) => rest,
        _ if digits(body) => body,
        _ => return None,
    };
    u64::from_str_radix(hex, 16).ok()
}

/// `exporting.normalized`.
fn normalized(options: &Map<String, Value>) -> Res<Map<String, Value>> {
    let mut unknown: Vec<&str> = options
        .keys()
        .map(String::as_str)
        .filter(|key| !OPTION_NAMES.contains(key))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(Fail::value(format!(
            "unknown export options: {}",
            unknown.join(", ")
        )));
    }
    let mode = match options.get("mode") {
        None => "decompile",
        Some(value) => match value.as_str() {
            Some(mode @ ("decompile" | "functions" | "types")) => mode,
            _ => {
                return Err(Fail::value(
                    "export mode must be decompile, functions or types",
                ))
            }
        },
    };
    let count = bounded(options, "limit", 100_000, 1, 100_000)
        .ok_or_else(|| Fail::value("export limit must be an integer in 1..100000"))?;
    let timeout = bounded(options, "timeout_s", 30, 1, 300)
        .ok_or_else(|| Fail::value("export timeout_s must be an integer in 1..300"))?;
    let contains = match options.get("contains") {
        None => "",
        Some(Value::String(text)) if text.chars().count() <= 256 && !text.contains('\0') => text,
        Some(_) => {
            return Err(Fail::value(
                "export contains must be text of at most 256 characters",
            ))
        }
    };
    let mut result = Map::new();
    result.insert("mode".into(), json!(mode));
    result.insert("limit".into(), json!(count));
    result.insert("contains".into(), json!(contains));
    result.insert("timeout_s".into(), json!(timeout));
    let view = match options.get("view") {
        None => String::new(),
        Some(Value::String(view)) => view.clone(),
        Some(_) => {
            return Err(Fail::value(
                "view must be a name of 1..64 letters, digits, dots, dashes or underscores",
            ))
        }
    };
    let validation: Map<String, Value> = json!({"key": "validation"})
        .as_object()
        .cloned()
        .unwrap_or_default();
    let view = text(&with_view(&validation, &view).map_err(raised)?, "view").to_string();
    if view != "shared" {
        result.insert("view".into(), json!(view));
    }
    for name in ["start", "end"] {
        if let Some(value) = options.get(name) {
            let Some(address) = value.as_str().and_then(numeric_va) else {
                return Err(Fail::value(format!(
                    "export {name} must be a numeric VA such as 0x140001000"
                )));
            };
            if mode == "types" {
                return Err(Fail::value(
                    "export start/end select functions; types are filtered by contains/regex",
                ));
            }
            result.insert(name.into(), json!(format!("{address:#x}")));
        }
    }
    let bound = |key: &str| result.get(key).and_then(Value::as_str).and_then(numeric_va);
    if let (Some(start), Some(end)) = (bound("start"), bound("end")) {
        if end < start {
            return Err(Fail::value("export end precedes start"));
        }
    }
    if let Some(pattern) = options.get("regex") {
        let pattern = match pattern {
            Value::String(text) if (1..=512).contains(&text.chars().count()) => text,
            _ => {
                return Err(Fail::value(
                    "export regex must be a pattern of at most 512 characters",
                ))
            }
        };
        match pyre::check(pattern) {
            Ok(()) => {}
            Err(ReError::Pattern(words)) => {
                return Err(Fail::value(format!(
                    "export regex does not compile: {words}"
                )))
            }
            Err(ReError::Overflow(words)) => return Err(Fail::raise("OverflowError", words)),
        }
        result.insert("regex".into(), json!(pattern));
    }
    if let Some(out) = options.get("out") {
        let out = match out {
            Value::String(text) if Path::new(text).is_absolute() && text.ends_with(".jsonl") => {
                text
            }
            _ => {
                return Err(Fail::value(
                    "export out must be an absolute path ending in .jsonl",
                ))
            }
        };
        let destination = resolved(Path::new(out));
        let parent = destination
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        if !parent.is_dir() {
            return Err(Fail::value(format!(
                "export out folder does not exist: {}",
                parent.display()
            )));
        }
        if destination
            .components()
            .any(|part| part.as_os_str().to_string_lossy().ends_with(".rep"))
        {
            return Err(Fail::value(
                "export out must not be inside a Ghidra project",
            ));
        }
        result.insert("out".into(), json!(destination.to_string_lossy()));
    }
    Ok(result)
}

/// `exporting.code_sha256`: what answers the export. The Python hashes its own modules; this binary is that code here.
fn code_sha256() -> &'static str {
    static DIGEST: OnceLock<String> = OnceLock::new();
    DIGEST.get_or_init(|| {
        std::env::current_exe()
            .and_then(|exe| pure::sha256_file(&exe))
            .unwrap_or_else(|error| format!("unreadable: {error}"))
    })
}

/// `exporting.master_revision`: the saved state the export reads, as the engine computes it.
fn master_revision(link: &Link, selected: &Map<String, Value>) -> Res<Value> {
    let opened = link
        .ask("open_project", &[("path", json!(text(selected, "gpr")))])
        .map_err(|error| raised(hy_host::copies::engine_err(error)))?;
    Ok(opened.get("revision").cloned().unwrap_or(Value::Null))
}

fn selected_of(settings: &Settings, target: &str, view: &str) -> Res<Map<String, Value>> {
    let found = hy_host::targets::resolve(settings, target).map_err(raised)?;
    with_view(&found, view).map_err(raised)
}

fn overlay_state(settings: &Settings, selected: &Map<String, Value>) -> Res<Value> {
    Ok(json!(expected_state(settings, selected).map_err(raised)?))
}

/// `exporting.provenance`: the configured project and what the export stands on.
fn provenance(
    settings: &Settings,
    link: &Link,
    target: &str,
    view: &str,
) -> Res<(Value, Map<String, Value>)> {
    let selected = selected_of(settings, target, view)?;
    let project = hy_host::targets::configured(settings)
        .map_err(raised)?
        .get(target)
        .cloned()
        .unwrap_or(Value::Null);
    let mut result = Map::new();
    result.insert("version".into(), json!(2));
    result.insert(
        "gpr".into(),
        json!(resolved(Path::new(text(&selected, "gpr"))).to_string_lossy()),
    );
    result.insert(
        "program".into(),
        selected.get("program").cloned().unwrap_or(Value::Null),
    );
    result.insert(
        "sha256".into(),
        selected.get("sha256").cloned().unwrap_or(Value::Null),
    );
    result.insert("master_revision".into(), master_revision(link, &selected)?);
    result.insert("code_sha256".into(), json!(code_sha256()));
    result.insert("overlay_state".into(), overlay_state(settings, &selected)?);
    result.insert("engine_release".into(), json!(hy_host::link::RELEASE));
    result.insert(
        "query_key".into(),
        selected.get("key").cloned().unwrap_or(Value::Null),
    );
    if text(&selected, "view") != "shared" {
        result.insert(
            "view".into(),
            selected.get("view").cloned().unwrap_or(Value::Null),
        );
    }
    if let Some(lineage) = selected.get("lineage").filter(|lineage| truthy(lineage)) {
        result.insert(
            "lineage".into(),
            lineage.get("id").cloned().unwrap_or(Value::Null),
        );
        result.insert(
            "generation".into(),
            lineage.get("generation").cloned().unwrap_or(Value::Null),
        );
    }
    if let Some(exe) = project.get("exe").filter(|exe| truthy(exe)) {
        result.insert("exe_stat".into(), exe_stat(&py_str(exe))?);
    }
    Ok((project, result))
}

/// The `job.json` files of the exports folder, newest first, at most 200 (`sorted(glob, key=mtime, reverse=True)[:200]`).
fn newest(directory: &Path) -> Vec<PathBuf> {
    let mut found: Vec<(u128, PathBuf)> = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("export-"))
        .filter_map(|entry| {
            let path = entry.path().join("job.json");
            let stamp = std::fs::metadata(&path)
                .ok()?
                .modified()
                .ok()?
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_nanos();
            Some((stamp, path))
        })
        .collect();
    found.sort_by_key(|item| std::cmp::Reverse(item.0));
    found.truncate(200);
    found.into_iter().map(|(_, path)| path).collect()
}

fn status(settings: &Settings, job_id: &str) -> Res<Map<String, Value>> {
    export_status(&settings_value(settings), job_id)
}

fn state_in(record: &Map<String, Value>, states: &[&str]) -> bool {
    record
        .get("state")
        .and_then(Value::as_str)
        .is_some_and(|state| states.contains(&state))
}

const REUSABLE: [&str; 4] = ["queued", "running", "cancelling", "done"];

/// How long a resume waits for the run lock of a job whose record already says how it ended.
const ENDING_WORKER_S: u64 = 10;

/// The run lock of a job whose record is not active: still held after the wait, a worker runs. The worker writes its last record
/// (done, paused, failed) and then closes its engine link and releases the lock, so a resume that reads that record at once can
/// find the lock still held by a worker that has finished: that one is waited for, not taken for a running worker.
fn ending_worker_holds(lock: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(ENDING_WORKER_S);
    while held(lock) {
        if Instant::now() >= deadline {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// `exporting.start`: resume a job, reuse an equal one that is running or done, or start a new one.
///
/// # Errors
/// What the original raises.
pub fn start(
    settings: &Settings,
    target: &str,
    options: Option<&Value>,
) -> Res<Map<String, Value>> {
    let options = match options {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Err(Fail::value("export options must be an object")),
    };
    let link = Link::reader(settings);
    let outcome = start_with(settings, &link, target, &options);
    link.reset();
    outcome
}

fn start_with(
    settings: &Settings,
    link: &Link,
    target: &str,
    options: &Map<String, Value>,
) -> Res<Map<String, Value>> {
    let resume = options
        .get("resume")
        .filter(|value| truthy(value))
        .map(py_str)
        .unwrap_or_default();
    if !resume.is_empty() {
        let path = job_path(settings, &resume)?;
        let folder = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let _guard = locked(&folder.join(".control.lock"), 5.0)?;
        let record = status(settings, &resume)?;
        if record.get("target").and_then(Value::as_str) != Some(target) {
            return Err(Fail::value(
                "export resume target differs from the recorded target",
            ));
        }
        if state_in(&record, &ACTIVE) || ending_worker_holds(&folder.join(".run.lock")) {
            return Err(Fail::value(
                "export is already running; no duplicate worker was launched",
            ));
        }
        let recorded = object(&record, "options");
        if options
            .iter()
            .any(|(key, value)| key != "resume" && recorded.get(key) != Some(value))
        {
            return Err(Fail::value(
                "resume cannot change the recorded export mode, filter, limit or timeout",
            ));
        }
        let (_, observed) = provenance(settings, link, target, text(&recorded, "view"))?;
        if record.get("provenance") != Some(&Value::Object(observed)) {
            return Err(Fail::value(
                "export source/build/code/overlays changed; resume refused; old output preserved",
            ));
        }
        // The snapshot taken at export start is part of what a resume stands on: a missing or edited one is refused.
        load_snapshot(&path, &record)?;
        if text(&record, "state") == "done" {
            validate_completed(&path, &record)?;
            let mut reused = record;
            reused.insert("reused".into(), json!(true));
            return Ok(reused);
        }
        replay(&path, &record)?;
        return launch(settings, &path, &record);
    }
    let selected = normalized(options)?;
    let (project, identity) = provenance(settings, link, target, text(&selected, "view"))?;
    let directory = root_path(settings).join("exports");
    std::fs::create_dir_all(&directory)?;
    let _guard = locked(&directory.join(".start.lock"), 5.0)?;
    let wanted = (
        Value::Object(selected.clone()),
        Value::Object(identity.clone()),
    );
    for existing in newest(&directory) {
        let previous = read_json(&existing)?;
        let same = previous.get("target").and_then(Value::as_str) == Some(target)
            && previous.get("options") == Some(&wanted.0)
            && previous.get("provenance") == Some(&wanted.1)
            && state_in(&previous, &REUSABLE);
        if !same {
            continue;
        }
        let mut observed = status(settings, text(&previous, "id"))?;
        if state_in(&observed, &REUSABLE) {
            if text(&observed, "state") == "done" {
                validate_completed(&existing, &observed)?;
            }
            observed.insert("reused".into(), json!(true));
            return Ok(observed);
        }
    }
    new_job(settings, target, project, identity, selected)
}

/// `exporting._new`.
fn new_job(
    settings: &Settings,
    target: &str,
    project: Value,
    identity: Map<String, Value>,
    selected: Map<String, Value>,
) -> Res<Map<String, Value>> {
    let job_id = format!("export-{}", hy_host::copies::random_hex(6));
    let path = job_path(settings, &job_id)?;
    let folder = path.parent().map(Path::to_path_buf).unwrap_or_default();
    if let Some(parent) = folder.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::create_dir(&folder)?;
    let output = match selected.get("out").filter(|out| truthy(out)) {
        Some(out) => py_str(out),
        None => folder
            .join(format!("{}.jsonl", text(&selected, "mode")))
            .to_string_lossy()
            .into_owned(),
    };
    let now = unix_now();
    let mut record = json!({"version": 1, "id": job_id, "target": target, "created_at": now, "updated_at": now,
        "options": selected, "provenance": identity, "settings": hy_host::jobs::worker_settings(settings, target, project),
        "state": "queued", "stage": "starting", "cursor": "", "completed": 0, "succeeded": 0, "failed": 0, "truncated": 0,
        "output_bytes": 0, "cancel_requested": false, "output_path": output,
        "imports_path": folder.join("imports.json").to_string_lossy(), "log_path": folder.join("worker.log").to_string_lossy()});
    let fields = record
        .as_object_mut()
        .ok_or_else(|| Fail::runtime("a job record is an object"))?;
    let who = hy_host::jobs::WorkerLaunch::this_binary()
        .map_err(raised)?
        .who;
    let token = hy_views::jobowner::issue(fields, &who);
    let record = fields.clone();
    write_json(&path, &Value::Object(record.clone()))?;
    let _guard = locked(&folder.join(".control.lock"), 5.0)?;
    let mut shown = launch(settings, &path, &record)?;
    shown.insert("owner_token".into(), json!(token));
    Ok(shown)
}

/// `exporting._launch`: a new generation, and this binary's `export-job` as its worker.
fn launch(
    settings: &Settings,
    path: &Path,
    previous: &Map<String, Value>,
) -> Res<Map<String, Value>> {
    let generation = hy_host::copies::random_hex(16);
    let record = export_update(
        path,
        vec![
            ("state", json!("queued")),
            ("stage", json!("starting")),
            ("generation", json!(generation)),
            ("cancel_requested", json!(false)),
            ("worker_pid", json!(0)),
            ("worker_started_ms", json!(0)),
            ("error", json!("")),
            ("queued_at", json!(unix_now())),
        ],
    )?;
    if record.is_empty() {
        return Err(Fail::value(format!(
            "no export job {}",
            text(previous, "id")
        )));
    }
    let pid = match spawn(path, &generation, Path::new(text(&record, "log_path"))) {
        Ok(pid) => pid,
        Err(error) => {
            let words = error.to_string();
            export_update(
                path,
                vec![
                    ("state", json!("failed")),
                    ("stage", json!("launch")),
                    ("error", json!(words)),
                ],
            )?;
            return Err(Fail::raise("OSError", words));
        }
    };
    // The worker replaces this provisional identity as soon as it holds its run lock.
    {
        let _guard = locked(&path.with_extension("meta.lock"), 5.0)?;
        let mut current = read_json(path)?;
        if text(&current, "generation") == generation && text(&current, "state") == "queued" {
            current.insert("worker_pid".into(), json!(pid));
            current.insert("worker_started_ms".into(), json!(process_start_ms(pid)));
            current.insert("updated_at".into(), json!(unix_now()));
            write_json(path, &Value::Object(current))?;
        }
    }
    status(settings, text(&record, "id"))
}

fn spawn(path: &Path, generation: &str, log: &Path) -> std::io::Result<u32> {
    let (_, harness) = hy_host::link::identity();
    let output = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)?;
    let mut child = std::process::Command::new(std::env::current_exe()?);
    child
        .arg("export-job")
        .arg(path)
        .arg(generation)
        .env("HYDRALYSIS_HARNESS", harness)
        .stdin(std::process::Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(output);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        child.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    Ok(child.spawn()?.id())
}

// ---- the files of a job: `export_worker` ----------------------------------------------------------------------------

/// `output_path`: the job's own file, or the caller's absolute path recorded when the job started.
fn output_path(path: &Path, record: &Map<String, Value>) -> Res<PathBuf> {
    let options = object(record, "options");
    let folder = path.parent().unwrap_or(Path::new(""));
    let expected = match options.get("out").filter(|out| truthy(out)) {
        Some(out) => PathBuf::from(py_str(out)),
        None => folder.join(format!("{}.jsonl", text(&options, "mode"))),
    };
    if resolved(Path::new(text(record, "output_path"))) != resolved(&expected) {
        return Err(Fail::value(
            "export output path differs from the path recorded for this job",
        ));
    }
    Ok(expected)
}

fn build_sha256(record: &Map<String, Value>) -> Value {
    record
        .get("provenance")
        .and_then(|p| p.get("sha256"))
        .cloned()
        .unwrap_or(Value::Null)
}

/// `validate_imports`.
fn validate_imports(path: &Path, record: &Map<String, Value>, required: bool) -> Res<PathBuf> {
    let destination = path.parent().unwrap_or(Path::new("")).join("imports.json");
    let recorded = record
        .get("imports_path")
        .map_or_else(|| destination.clone(), |p| PathBuf::from(py_str(p)));
    if resolved(&recorded) != resolved(&destination) {
        return Err(Fail::value(
            "export imports path differs from the owned job path",
        ));
    }
    if !destination.is_file() {
        if required {
            return Err(Fail::value(
                "recorded export imports metadata is missing; files preserved",
            ));
        }
        return Ok(destination);
    }
    if std::fs::metadata(&destination)?.len() > MAX_ROW_BYTES as u64 {
        return Err(Fail::value(
            "export imports metadata exceeds the 16 MiB validation budget; file preserved",
        ));
    }
    let saved = read_json(&destination)?;
    if saved.get("build_sha256").unwrap_or(&Value::Null) != &build_sha256(record) {
        return Err(Fail::value(
            "export imports metadata is from another build; file preserved",
        ));
    }
    let state_ok = matches!(
        saved.get("state").and_then(Value::as_str),
        Some("done" | "unavailable")
    );
    if !state_ok || !saved.get("imports").is_some_and(Value::is_array) {
        return Err(Fail::value(
            "export imports metadata has an invalid state/import list; file preserved",
        ));
    }
    Ok(destination)
}

/// What a replay found: the keys in file order, a set of them, and the counts.
#[derive(Default)]
struct Progress {
    keys: Vec<String>,
    seen: HashSet<String>,
    completed: u64,
    succeeded: u64,
    failed: u64,
    truncated: u64,
}

impl Progress {
    fn fields(&self) -> Vec<(&'static str, Value)> {
        vec![
            ("completed", json!(self.completed)),
            ("succeeded", json!(self.succeeded)),
            ("failed", json!(self.failed)),
            ("truncated", json!(self.truncated)),
        ]
    }
}

/// `replay`: the rows already written, checked against the job.
fn replay(path: &Path, record: &Map<String, Value>) -> Res<Progress> {
    let output = output_path(path, record)?;
    if !output.exists() {
        if record.get("completed").is_some_and(truthy) {
            return Err(Fail::value(
                "recorded export output is missing; refusing to overwrite or skip completed work",
            ));
        }
        validate_imports(path, record, false)?;
        return Ok(Progress::default());
    }
    let options = object(record, "options");
    let provenance = record.get("provenance").cloned().unwrap_or(Value::Null);
    let found = pure::replay_file(
        &output,
        text(record, "id"),
        provenance
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        text(&options, "mode"),
        &provenance,
        MAX_OUTPUT_BYTES,
        MAX_ROW_BYTES,
    )
    .map_err(Fail::value)?;
    let progress = Progress {
        seen: found.keys.iter().cloned().collect(),
        keys: found.keys,
        completed: found.completed,
        succeeded: found.succeeded,
        failed: found.failed,
        truncated: found.truncated,
    };
    validate_imports(path, record, progress.completed > 0)?;
    Ok(progress)
}

fn sha_text(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `validate_completed`: reusing a completed artifact verifies its recorded file digests.
fn validate_completed(path: &Path, record: &Map<String, Value>) -> Res<()> {
    replay(path, record)?;
    let imports_file = validate_imports(path, record, true)?;
    for (label, file, key) in [
        ("output", output_path(path, record)?, "output_sha256"),
        ("imports", imports_file, "imports_sha256"),
    ] {
        let expected = record
            .get(key)
            .and_then(Value::as_str)
            .filter(|digest| sha_text(digest));
        let Some(expected) = expected else {
            return Err(Fail::value(format!(
                "completed export {label} SHA-256 is missing/invalid; files preserved"
            )));
        };
        if !file.is_file() || pure::sha256_file(&file)? != expected {
            return Err(Fail::value(format!(
                "completed export {label} SHA-256 mismatch; files preserved"
            )));
        }
    }
    Ok(())
}

fn snapshot_path(path: &Path) -> PathBuf {
    path.parent().unwrap_or(Path::new("")).join("snapshot.json")
}

fn keys_sha256(keys: &[String]) -> String {
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    pure::keys_sha256(&keys)
}

/// `load_snapshot`: the snapshot taken at export start, verified against the digest the job recorded; `None` when none
/// was built yet.
fn load_snapshot(path: &Path, record: &Map<String, Value>) -> Res<Option<Map<String, Value>>> {
    let destination = snapshot_path(path);
    let recorded = record
        .get("snapshot_sha256")
        .filter(|digest| truthy(digest));
    if !destination.is_file() {
        if recorded.is_some() {
            return Err(Fail::value(
                "export snapshot is missing; resume refused; output preserved",
            ));
        }
        return Ok(None);
    }
    let snapshot = read_json(&destination)?;
    let invalid =
        || Fail::value("export snapshot changed or is invalid; resume refused; output preserved");
    let keys = match snapshot.get("keys") {
        Some(Value::Array(keys)) => keys,
        _ => return Err(invalid()),
    };
    let Some(keys) = keys
        .iter()
        .map(|key| key.as_str().map(str::to_string))
        .collect::<Option<Vec<String>>>()
    else {
        return Err(Fail::raise(
            "TypeError",
            "sequence item 0: expected str instance",
        ));
    };
    let digest = keys_sha256(&keys);
    let fine = snapshot.get("version").and_then(Value::as_i64) == Some(SNAPSHOT_VERSION)
        && snapshot.get("job").and_then(Value::as_str) == Some(text(record, "id"))
        && snapshot.get("count").and_then(Value::as_u64) == Some(keys.len() as u64)
        && snapshot.get("keys_sha256").and_then(Value::as_str) == Some(digest.as_str())
        && snapshot.get("build_sha256").unwrap_or(&Value::Null) == &build_sha256(record)
        && recorded.is_none_or(|recorded| recorded.as_str() == Some(digest.as_str()));
    if !fine {
        return Err(invalid());
    }
    Ok(Some(snapshot))
}

/// `imports`: the configured binary's import directory, written once per job.
fn imports(path: &Path, record: &Map<String, Value>) -> Res<()> {
    let destination = path.parent().unwrap_or(Path::new("")).join("imports.json");
    if destination.exists() {
        validate_imports(path, record, true)?;
        return Ok(());
    }
    let project = project_of(record);
    let mut result = Map::new();
    result.insert("build_sha256".into(), build_sha256(record));
    result.insert("source".into(), json!("configured binary import directory"));
    result.insert("imports".into(), json!([]));
    match project.get("exe").filter(|exe| truthy(exe)) {
        None => {
            result.insert("state".into(), json!("unavailable"));
            result.insert(
                "reason".into(),
                json!("target has no configured exe; saved project metadata cannot supply PE imports here"),
            );
        }
        Some(exe) => {
            let exe = py_str(exe);
            match Image::open_checked(&exe) {
                Ok(image) => {
                    let rows = image.pefile_imports().unwrap_or_else(|_| image.imports());
                    let rows: Vec<Value> = rows
                        .into_iter()
                        .map(|row| {
                            json!({"library": row.dll, "name": row.name, "ordinal": row.ordinal,
                                   "iat_va": format!("{:#x}", image.base + row.slot_rva)})
                        })
                        .collect();
                    let count = rows.len();
                    result.insert("imports".into(), Value::Array(rows));
                    result.insert("state".into(), json!("done"));
                    result.insert("count".into(), json!(count));
                }
                Err(hy_pe::OpenError::Io(error)) => {
                    return Err(os_fail(hy_store::pyos::open_error(&error, &exe)))
                }
                Err(hy_pe::OpenError::Format(words)) => {
                    let shown = py_repr(&json!(words));
                    result.insert("state".into(), json!("unavailable"));
                    result.insert(
                        "reason".into(),
                        json!(format!("configured binary is not a supported PE: {shown}")),
                    );
                }
                Err(hy_pe::OpenError::Value(words)) => {
                    result.insert("state".into(), json!("unavailable"));
                    result.insert(
                        "reason".into(),
                        json!(format!("configured binary is not a supported PE: {words}")),
                    );
                }
                Err(hy_pe::OpenError::Unsure(_)) => match Image::open(&exe) {
                    Ok(image) => {
                        let rows: Vec<Value> = image
                            .imports()
                            .into_iter()
                            .map(|row| {
                                json!({"library": row.dll, "name": row.name, "ordinal": row.ordinal,
                                       "iat_va": format!("{:#x}", image.base + row.slot_rva)})
                            })
                            .collect();
                        let count = rows.len();
                        result.insert("imports".into(), Value::Array(rows));
                        result.insert("state".into(), json!("done"));
                        result.insert("count".into(), json!(count));
                    }
                    Err(error) => {
                        result.insert("state".into(), json!("unavailable"));
                        result.insert(
                            "reason".into(),
                            json!(format!("configured binary is not a supported PE: {error}")),
                        );
                    }
                },
            }
        }
    }
    write_json(&destination, &Value::Object(result))?;
    Ok(())
}

fn project_of(record: &Map<String, Value>) -> Map<String, Value> {
    let settings = object(record, "settings");
    object(&object(&settings, "targets"), text(record, "target"))
}

// ---- the worker: `export_worker.run` --------------------------------------------------------------------------------

/// Why the worker stopped before the end: `Paused` keeps the output for a resume; `Raised` is an exception of the original.
enum Halt {
    Paused(String),
    Raised(Fail),
}

impl From<Fail> for Halt {
    fn from(fail: Fail) -> Self {
        Halt::Raised(fail)
    }
}

impl From<std::io::Error> for Halt {
    fn from(error: std::io::Error) -> Self {
        Halt::Raised(Fail::raise("OSError", error.to_string()))
    }
}

impl From<hy_core::Error> for Halt {
    fn from(error: hy_core::Error) -> Self {
        Halt::Raised(Fail::from(error))
    }
}

/// How one query ended when it gave no reply.
enum Asked {
    Paused(String),
    /// `RuntimeError`, `ValueError` or `TimeoutError` (`TIMEOUT`): what the export catches and words into a row.
    Caught {
        class: String,
        message: String,
    },
    Other(Fail),
}

impl From<Asked> for Halt {
    fn from(asked: Asked) -> Self {
        match asked {
            Asked::Paused(message) => Halt::Paused(message),
            Asked::Caught { class, message } => Halt::Raised(Fail::raise(&class, message)),
            Asked::Other(fail) => Halt::Raised(fail),
        }
    }
}

/// The classes outside `RuntimeError` and `ValueError` that a query can raise; everything else the export catches.
fn uncaught(class: &str) -> bool {
    matches!(
        class,
        "OSError"
            | "FileNotFoundError"
            | "PermissionError"
            | "NotImplementedError"
            | "TypeError"
            | "KeyError"
            | "Error"
    )
}

fn asked_of(stop: hy_host::query::Stop) -> Asked {
    use hy_host::query::Stop;
    match stop {
        Stop::Error(error) => {
            let timed_out = matches!(&error, hy_views::error::Error::Core(hy_core::Error::Io(io)) if io.kind() == std::io::ErrorKind::TimedOut);
            let class = if timed_out {
                "TimeoutError"
            } else {
                hy_host::jobs::error_class(&error)
            };
            if uncaught(class) {
                return Asked::Other(Fail::raise(class, error.to_string()));
            }
            Asked::Caught {
                class: class.to_string(),
                message: error.to_string(),
            }
        }
        Stop::Defer(reason) => Asked::Caught {
            class: "DeferDecompile".into(),
            message: reason,
        },
        Stop::Capacity(capacity) => Asked::Caught {
            class: "Capacity".into(),
            message: capacity.to_string(),
        },
        Stop::NotNative(why) => Asked::Other(Fail::raise(
            "NotImplementedError",
            format!("no native body: {why}"),
        )),
        Stop::Refused(detail) => {
            let (class, message) = detail
                .split_once(": ")
                .unwrap_or(("RuntimeError", detail.as_str()));
            if uncaught(class) {
                return Asked::Other(Fail::raise(class, message));
            }
            Asked::Caught {
                class: class.to_string(),
                message: message.to_string(),
            }
        }
    }
}

fn busy(message: &str) -> bool {
    let lower = message.to_lowercase();
    [
        "busy",
        "another worker is starting",
        "anotherworkerisstarting",
    ]
    .iter()
    .any(|word| lower.contains(word))
}

struct Worker<'a> {
    path: &'a Path,
    record: Map<String, Value>,
    settings: Settings,
    options: Map<String, Value>,
    link: Link,
    runner: hy_host::query::Runner,
    started: Instant,
}

impl Worker<'_> {
    fn target(&self) -> &str {
        text(&self.record, "target")
    }

    fn mode(&self) -> &str {
        text(&self.options, "mode")
    }

    fn identity(&self) -> Map<String, Value> {
        object(&self.record, "provenance")
    }

    fn update(&self, changes: Vec<(&str, Value)>) -> Res<Map<String, Value>> {
        export_update(self.path, changes)
    }

    /// `finish`: the closing fields, with how long this run took.
    fn finish(&self, changes: Vec<(&str, Value)>) -> Res<Map<String, Value>> {
        let seconds = (self.started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
        let mut all = vec![
            ("finished_at", json!(unix_now())),
            ("elapsed_run_s", json!(seconds)),
        ];
        all.extend(changes);
        self.update(all)
    }

    fn cancelled(&self) -> Res<bool> {
        Ok(read_json(self.path)?
            .get("cancel_requested")
            .is_some_and(truthy))
    }

    /// `frozen`: refuse to go on when what the export stands on moved.
    fn frozen(&self) -> Result<(), Halt> {
        let identity = self.identity();
        if identity.get("code_sha256").and_then(Value::as_str) != Some(code_sha256()) {
            return Err(Halt::Paused(
                "query/export implementation changed during export; old output preserved".into(),
            ));
        }
        let selected = selected_of(&self.settings, self.target(), text(&self.options, "view"))?;
        if Some(&master_revision(&self.link, &selected)?) != identity.get("master_revision") {
            return Err(Halt::Paused(
                "master project was saved during export; old output preserved".into(),
            ));
        }
        if Some(&overlay_state(&self.settings, &selected)?) != identity.get("overlay_state") {
            return Err(Halt::Paused(
                "type overlays changed during export; old output preserved".into(),
            ));
        }
        let project = object(&object(&self.settings, "targets"), self.target());
        if let Some(exe) = project.get("exe").filter(|exe| truthy(exe)) {
            if Some(&exe_stat(&py_str(exe))?) != identity.get("exe_stat") {
                return Err(Halt::Paused(
                    "binary changed during export; old output preserved".into(),
                ));
            }
        }
        Ok(())
    }

    /// `_query`: one question, retried once when the backend is busy.
    fn ask(
        &self,
        action: &str,
        mut arguments: Map<String, Value>,
    ) -> Result<Map<String, Value>, Asked> {
        let view = text(&self.options, "view");
        if !view.is_empty() {
            let mut options = arguments
                .get("options")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            options.insert("view".into(), json!(view));
            arguments.insert("options".into(), Value::Object(options));
        }
        arguments.insert("target".into(), json!(self.target()));
        arguments.insert("action".into(), json!(action));
        let call = hy_host::query::Call::from_arguments(&Value::Object(arguments))
            .map_err(|error| Asked::Other(raised(error)))?;
        let mut outcome = self.ask_once(&call);
        if matches!(&outcome, Err(Asked::Caught { message, .. }) if busy(message)) {
            std::thread::sleep(Duration::from_millis(500));
            outcome = self.ask_once(&call);
            if let Err(Asked::Caught { message, .. }) = &outcome {
                if busy(message) {
                    return Err(Asked::Paused(format!(
                        "backend remained busy after one retry: {message}"
                    )));
                }
            }
        }
        outcome
    }

    fn ask_once(&self, call: &hy_host::query::Call) -> Result<Map<String, Value>, Asked> {
        let reply = self.runner.query(call).map_err(asked_of)?;
        let response: Value = serde_json::from_str(&reply).map_err(|_| Asked::Caught {
            class: "JSONDecodeError".into(),
            message: hy_core::pyjson::decode_error(&reply)
                .unwrap_or_else(|| "a reply that is not JSON".into()),
        })?;
        let Value::Object(response) = response else {
            return Err(Asked::Other(Fail::raise(
                "AttributeError",
                "a reply that is not an object has no attribute 'get'",
            )));
        };
        if response.get("ok") == Some(&Value::Bool(false)) {
            let message = response
                .get("error")
                .filter(|error| truthy(error))
                .map_or_else(|| "query returned failure".to_string(), py_str);
            return Err(Asked::Caught {
                class: "RuntimeError".into(),
                message,
            });
        }
        if response.get("sha256").unwrap_or(&Value::Null) != &build_sha256(&self.record) {
            return Err(Asked::Paused("query returned another program build".into()));
        }
        Ok(response)
    }

    fn page(&self, cursor: &str) -> Result<Map<String, Value>, Asked> {
        let arguments = json!({"limit": 100, "cursor": cursor, "contains": self.options.get("contains").cloned().unwrap_or(json!("")),
                               "timeout_s": self.options.get("timeout_s").cloned().unwrap_or(json!(30))});
        let action = if self.mode() == "types" {
            "types"
        } else {
            "functions"
        };
        self.ask(action, arguments.as_object().cloned().unwrap_or_default())
    }

    /// `item_key`.
    fn item_key(&self, item: &Value) -> String {
        if self.mode() == "types" {
            return py_str(item.get("path").unwrap_or(&Value::Null));
        }
        item.get("address")
            .filter(|address| truthy(address))
            .map(py_str)
            .unwrap_or_default()
    }

    /// `filtered`: the rows of one enumeration page that the options select.
    fn filtered(
        &self,
        page: Map<String, Value>,
        pattern: Option<&PyRegex>,
        end: Option<u128>,
    ) -> Result<(Vec<Value>, Map<String, Value>), Halt> {
        let types = self.mode() == "types";
        let mut page = page;
        let Some(Value::Array(items)) = page.get(if types { "types" } else { "functions" }) else {
            return Err(Halt::Paused("query returned no enumeration rows".into()));
        };
        let mut items = items.clone();
        if let (Some(end), false) = (end, types) {
            let mut kept = Vec::with_capacity(items.len());
            let mut beyond = false;
            for item in items {
                let address = py_str(item.get("address").unwrap_or(&json!("0")));
                let number = py_int16(&address).ok_or_else(|| {
                    Fail::value(format!(
                        "invalid literal for int() with base 16: {}",
                        py_repr(&json!(address))
                    ))
                })?;
                if number > end {
                    beyond = true;
                } else {
                    kept.push(item);
                }
            }
            items = kept;
            if beyond {
                page.insert("truncated".into(), json!(false));
            }
        }
        if let Some(pattern) = pattern {
            items.retain(|item| {
                let shown = if types {
                    py_str(item.get("path").unwrap_or(&Value::Null))
                } else {
                    item.get("name")
                        .filter(|name| truthy(name))
                        .map(py_str)
                        .unwrap_or_default()
                };
                pattern.is_match(&shown)
            });
        }
        Ok((items, page))
    }

    /// `engine_total`: the engine's own count of every function in the program; `None` when it does not say.
    fn engine_total(&self) -> Value {
        let found = (|| -> Option<i64> {
            let target = self.runner.target(self.target()).ok()?;
            let selected = with_view(&target, text(&self.options, "view")).ok()?;
            let options = hy_query::session::OpenOptions::default();
            let row = hy_host::copies::open_named(
                &self.link,
                text(&selected, "gpr"),
                text(&selected, "program"),
                text(&selected, "sha256"),
                &options,
            )
            .ok()?;
            row.functions.as_i64()
        })();
        found.map_or(Value::Null, |total| json!(total))
    }

    /// `build_snapshot`: enumerate the selected corpus once, before the first row. `None` when a cancel arrived.
    fn build_snapshot(
        &self,
        pattern: Option<&PyRegex>,
        end: Option<u128>,
    ) -> Result<Option<Map<String, Value>>, Halt> {
        let mut keys: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut cursor = self
            .options
            .get("start")
            .filter(|start| truthy(start))
            .map(py_str)
            .unwrap_or_default();
        self.update(vec![("stage", json!("taking the export snapshot"))])?;
        loop {
            if self.cancelled()? {
                return Ok(None);
            }
            self.frozen()?;
            let page = self.page(&cursor)?;
            let (items, page) = self.filtered(page, pattern, end)?;
            for item in &items {
                let key = self.item_key(item);
                if key.is_empty() {
                    return Err(Halt::Paused(
                        "enumeration returned a row with no address/path key".into(),
                    ));
                }
                if !seen.insert(key.clone()) {
                    return Err(Halt::Paused(format!(
                        "enumeration returned the same key twice: {key}"
                    )));
                }
                keys.push(key);
            }
            let next = page
                .get("next_cursor")
                .filter(|next| truthy(next))
                .map(py_str)
                .unwrap_or_default();
            if !page.get("truncated").is_some_and(truthy) {
                break;
            }
            if next.is_empty() || next == cursor {
                return Err(Halt::Paused(
                    "enumeration made no cursor progress; export paused".into(),
                ));
            }
            cursor = next;
        }
        let total = if self.mode() == "types" {
            Value::Null
        } else {
            self.engine_total()
        };
        let digest = keys_sha256(&keys);
        let count = keys.len();
        let snapshot = json!({"version": SNAPSHOT_VERSION, "job": text(&self.record, "id"), "build_sha256": build_sha256(&self.record),
                              "mode": self.mode(), "taken_at": unix_now(), "count": count, "keys_sha256": digest,
                              "engine_function_total": total, "keys": keys});
        write_json(&snapshot_path(self.path), &snapshot)?;
        self.update(vec![
            ("snapshot_sha256", json!(digest)),
            ("snapshot_count", json!(count)),
            ("engine_function_total", total),
        ])?;
        Ok(snapshot.as_object().cloned())
    }

    /// One row: the reply for KEY, or the failure the export records.
    fn row(
        &self,
        key: &str,
        item: &Value,
        page: &Map<String, Value>,
        image: Option<&Image>,
    ) -> Result<Map<String, Value>, Halt> {
        let mut row = Map::new();
        row.insert("version".into(), json!(1));
        row.insert(
            "job".into(),
            self.record.get("id").cloned().unwrap_or(Value::Null),
        );
        row.insert("target".into(), json!(self.target()));
        row.insert("mode".into(), json!(self.mode()));
        row.insert("key".into(), json!(key));
        row.insert("build_sha256".into(), build_sha256(&self.record));
        row.insert(
            "provenance".into(),
            self.record
                .get("provenance")
                .cloned()
                .unwrap_or(Value::Null),
        );
        let timeout = self.options.get("timeout_s").cloned().unwrap_or(json!(30));
        let answer = match self.mode() {
            "functions" => {
                let mut response = Map::new();
                for name in ["program", "sha256", "image_base"] {
                    if let Some(value) = page.get(name) {
                        response.insert(name.into(), value.clone());
                    }
                }
                response.insert("function".into(), item.clone());
                Ok(response)
            }
            "types" => self.ask(
                "type",
                json!({"options": {"path": key}, "limit": 200, "timeout_s": timeout}).as_object().cloned().unwrap_or_default(),
            ),
            _ => self.ask(
                "decompile",
                json!({"address": key, "options": {"max_characters": 2_097_152}, "timeout_s": timeout})
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
            ),
        };
        match answer {
            Ok(response) => {
                let response = Value::Object(response);
                row.insert("state".into(), json!("done"));
                row.insert("result".into(), response.clone());
                row.insert("truncated".into(), json!(pure::partial(&response)));
                if self.mode() == "decompile" {
                    extend(&mut row, pure::decompile_row(&response));
                }
                if let Some(c) = response.get("c") {
                    hash_c(&mut row, c)?;
                }
                if self.mode() != "types" {
                    extend(&mut row, body_hash(&response, image)?);
                }
            }
            Err(Asked::Caught { class, message }) => {
                let stopped = if self.mode() == "decompile" {
                    hy_query::decompile::from_error(&message)
                } else {
                    None
                };
                if let Some(Value::Object(stopped)) = stopped {
                    // the engine stopped this decompile on purpose: keep what it emitted as a partial row
                    let mut response = stopped.clone();
                    let c = stopped
                        .get("c")
                        .filter(|c| c.is_string())
                        .cloned()
                        .unwrap_or(json!(""));
                    response.insert("c".into(), c.clone());
                    response.insert("ok".into(), json!(true));
                    let response = Value::Object(response);
                    row.insert("state".into(), json!("done"));
                    row.insert("result".into(), response.clone());
                    row.insert("truncated".into(), json!(true));
                    extend(&mut row, pure::decompile_row(&response));
                    hash_c(&mut row, &c)?;
                    extend(&mut row, body_hash(&response, image)?);
                } else {
                    let lower = message.to_lowercase();
                    let expected = class == "TimeoutError"
                        || [
                            "decompile refused",
                            "no analysed function",
                            "unknown type",
                            "no type",
                        ]
                        .iter()
                        .any(|word| lower.contains(word));
                    if !expected {
                        return Err(Halt::Paused(format!(
                            "backend query failed; output preserved: {message}"
                        )));
                    }
                    row.insert("state".into(), json!("failed"));
                    row.insert("error".into(), json!(clipped(&message, 4000)));
                    row.insert("truncated".into(), json!(false));
                }
            }
            Err(other) => return Err(other.into()),
        }
        Ok(row)
    }

    fn run(&self, generation: &str, progress_slot: &mut Option<Progress>) -> Result<(), Halt> {
        if Some(generation) != self.record.get("generation").and_then(Value::as_str) {
            return Ok(());
        }
        if self.record.get("cancel_requested").is_some_and(truthy) {
            self.finish(vec![
                ("state", json!("cancelled")),
                ("stage", json!("cancelled before backend queries")),
                ("complete", json!(false)),
            ])?;
            return Ok(());
        }
        let pid = std::process::id();
        self.update(vec![
            ("state", json!("running")),
            ("stage", json!("validating saved analysis")),
            ("worker_pid", json!(pid)),
            ("worker_started_ms", json!(process_start_ms(pid))),
        ])?;
        let (_, observed) = provenance(
            &self.settings,
            &self.link,
            self.target(),
            text(&self.options, "view"),
        )?;
        if self.record.get("provenance") != Some(&Value::Object(observed)) {
            return Err(Halt::Paused(
                "export source/build/code/overlays changed before worker startup".into(),
            ));
        }
        if self.cancelled()? {
            self.finish(vec![
                ("state", json!("cancelled")),
                ("stage", json!("cancelled before backend queries")),
                ("complete", json!(false)),
            ])?;
            return Ok(());
        }
        let progress = progress_slot.insert(replay(self.path, &self.record)?);
        self.update(progress.fields())?;
        imports(self.path, &self.record)?;
        let project = project_of(&self.record);
        let mut image = None;
        if let Some(exe) = project.get("exe").filter(|exe| truthy(exe)) {
            let exe = py_str(exe);
            let size = std::fs::metadata(&exe)
                .map_err(|error| os_fail(hy_store::pyos::win_error(&error, &exe)))?
                .len();
            if size <= HASH_BUDGET {
                match Image::open(&exe) {
                    Ok(opened) => image = Some(opened),
                    Err(error) => println!("PE body hash unavailable: {error:?}"),
                }
            }
        }
        let limit = self
            .options
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(100_000);
        let mut cursor = self
            .record
            .get("cursor")
            .filter(|cursor| truthy(cursor))
            .or_else(|| self.options.get("start").filter(|start| truthy(start)))
            .map(py_str)
            .unwrap_or_default();
        let pattern = match self.options.get("regex").filter(|regex| truthy(regex)) {
            Some(regex) => Some(PyRegex::compile(&py_str(regex), Case::Sensitive).map_err(
                |error| match error {
                    ReError::Pattern(words) => Fail::raise("PatternError", words),
                    ReError::Overflow(words) => Fail::raise("OverflowError", words),
                },
            )?),
            None => None,
        };
        let end = match self.options.get("end").filter(|end| truthy(end)) {
            Some(end) => Some(
                py_int16(&py_str(end))
                    .ok_or_else(|| Fail::value("export end is not a hexadecimal number"))?,
            ),
            None => None,
        };
        let output = output_path(self.path, &self.record)?;
        let snapshot = match load_snapshot(self.path, &self.record)? {
            Some(snapshot) => snapshot,
            None => match self.build_snapshot(pattern.as_ref(), end)? {
                Some(snapshot) => snapshot,
                None => {
                    let mut changes = vec![
                        ("state", json!("cancelled")),
                        ("stage", json!("cancelled during the export snapshot")),
                        ("complete", json!(false)),
                        ("all_succeeded", json!(false)),
                    ];
                    changes.extend(progress.fields());
                    self.finish(changes)?;
                    return Ok(());
                }
            },
        };
        let listed: HashSet<String> = snapshot
            .get("keys")
            .and_then(Value::as_array)
            .map(|keys| keys.iter().map(py_str).collect())
            .unwrap_or_default();
        let mut last_checkpoint: Option<Instant> = None;
        let mut exhausted = false;
        let mut handle = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&output)?;
        let cancelled_between = |progress: &Progress| -> Result<(), Halt> {
            let mut changes = vec![
                ("state", json!("cancelled")),
                ("stage", json!("cancelled between bounded queries")),
                ("complete", json!(false)),
            ];
            changes.extend(progress.fields());
            self.finish(changes)?;
            Ok(())
        };
        while progress.completed < limit {
            if self.cancelled()? {
                return cancelled_between(progress);
            }
            self.frozen()?;
            let page = self.page(&cursor)?;
            let (items, page) = self.filtered(page, pattern.as_ref(), end)?;
            for item in &items {
                let key = self.item_key(item);
                if key.is_empty() {
                    return Err(Halt::Paused(
                        "enumeration returned a row with no address/path key".into(),
                    ));
                }
                if !listed.contains(&key) {
                    return Err(Halt::Paused(format!(
                        "enumeration returned {key}, which the export snapshot does not list; the corpus changed"
                    )));
                }
                if progress.seen.contains(&key) {
                    continue;
                }
                if progress.completed >= limit {
                    break;
                }
                if self.cancelled()? {
                    return cancelled_between(progress);
                }
                self.frozen()?;
                let row = self.row(&key, item, &page, image.as_ref())?;
                self.frozen()?;
                let mut encoded = dumps(&Value::Object(row.clone()), Layout::Spaced, false);
                encoded.push('\n');
                if encoded.len() > MAX_ROW_BYTES {
                    return Err(Halt::Paused(
                        "export record exceeds the 16 MiB row/replay budget; preceding rows preserved".into(),
                    ));
                }
                if std::fs::metadata(&output)?.len() + encoded.len() as u64 > MAX_OUTPUT_BYTES {
                    return Err(Halt::Paused(
                        "export reached the 1 GiB output/replay budget; existing rows preserved"
                            .into(),
                    ));
                }
                handle.write_all(encoded.as_bytes())?;
                handle.flush()?;
                handle.sync_all()?;
                progress.seen.insert(key.clone());
                progress.keys.push(key.clone());
                progress.completed += 1;
                if row.get("state").and_then(Value::as_str) == Some("done") {
                    progress.succeeded += 1;
                } else {
                    progress.failed += 1;
                }
                progress.truncated += u64::from(row.get("truncated").is_some_and(truthy));
                // The fsynced row is the durable record (a resume replays the file); job.json is only a progress view,
                // so it is rewritten at most once per CHECKPOINT (the first row always), not once per row.
                if last_checkpoint.is_none_or(|at| at.elapsed() >= CHECKPOINT) {
                    let mut changes = vec![
                        ("stage", json!(format!("exporting {key}"))),
                        ("current", json!(key)),
                        ("output_bytes", json!(std::fs::metadata(&output)?.len())),
                    ];
                    changes.extend(progress.fields());
                    self.update(changes)?;
                    last_checkpoint = Some(Instant::now());
                }
            }
            if items
                .iter()
                .any(|item| !progress.seen.contains(&self.item_key(item)))
            {
                // A requested count cap may stop in the middle of a page. Do not advance past entries that were never exported.
                break;
            }
            let next = page
                .get("next_cursor")
                .filter(|next| truthy(next))
                .map(py_str)
                .unwrap_or_default();
            if !page.get("truncated").is_some_and(truthy) {
                exhausted = true;
                break;
            }
            if next.is_empty() || next == cursor {
                return Err(Halt::Paused(
                    "enumeration made no cursor progress; export paused".into(),
                ));
            }
            cursor = next;
            self.update(vec![("cursor", json!(cursor))])?;
        }
        drop(handle);
        let limited = !exhausted && progress.completed >= limit;
        let keys: Vec<&str> = progress.keys.iter().map(String::as_str).collect();
        let agreement = pure::parity(
            &Value::Object(snapshot),
            i64::try_from(limit).unwrap_or(i64::MAX),
            &keys,
            i64::try_from(progress.succeeded).unwrap_or(i64::MAX),
            i64::try_from(progress.failed).unwrap_or(i64::MAX),
        )
        .ok_or_else(|| {
            Fail::raise(
                "TypeError",
                "the export snapshot is not in the shape parity reads",
            )
        })?;
        let all_succeeded = progress.failed == 0 && progress.truncated == 0;
        let complete = exhausted && all_succeeded && agreement.get("ok") == Some(&json!(true));
        let imports_file = self
            .path
            .parent()
            .unwrap_or(Path::new(""))
            .join("imports.json");
        let mut changes = vec![
            ("state", json!("done")),
            ("stage", json!("finished")),
            ("limited", json!(limited)),
            ("parity", agreement),
            ("all_succeeded", json!(all_succeeded)),
            ("complete", json!(complete)),
            ("output_sha256", json!(pure::sha256_file(&output)?)),
            ("imports_sha256", json!(pure::sha256_file(&imports_file)?)),
        ];
        changes.extend(progress.fields());
        self.finish(changes)?;
        Ok(())
    }
}

/// Python `int(text, 16)` for what an engine writes: an optional `0x` and hexadecimal digits.
fn py_int16(text: &str) -> Option<u128> {
    let body = text.trim();
    let body = body
        .strip_prefix("0x")
        .or_else(|| body.strip_prefix("0X"))
        .unwrap_or(body);
    if body.is_empty() || body.len() > 32 {
        return None;
    }
    u128::from_str_radix(body, 16).ok()
}

fn extend(row: &mut Map<String, Value>, fields: Value) {
    if let Value::Object(fields) = fields {
        for (key, value) in fields {
            row.insert(key, value);
        }
    }
}

fn hash_c(row: &mut Map<String, Value>, c: &Value) -> Result<(), Halt> {
    let Some(c) = c.as_str() else {
        return Err(Halt::Raised(Fail::raise(
            "AttributeError",
            "the decompiled C text is not a str",
        )));
    };
    row.insert("c_sha256".into(), json!(pure::sha256_hex(c.as_bytes())));
    row.insert("c_hash_scope".into(), json!(C_SCOPE));
    Ok(())
}

fn body_hash(response: &Value, image: Option<&Image>) -> Result<Value, Halt> {
    match pure::body_hash(response, image) {
        BodyHash::Done(fields) => Ok(fields),
        BodyHash::Unsupported => Err(Halt::Raised(Fail::raise(
            "TypeError",
            "a function body the export does not read",
        ))),
    }
}

/// `export_worker.run` for `hydralysis-mcp export-job <job.json> <generation>`. The record says how it ended.
pub fn main(path: &Path, generation: &str) -> i32 {
    let path = resolved(path);
    let mut lease = LaneLock::new(path.parent().unwrap_or(Path::new("")).join(".run.lock"));
    if !lease.acquire() {
        return 0;
    }
    let started = Instant::now();
    let record = match read_json(&path) {
        Ok(record) => record,
        Err(error) => {
            println!("EXPORT FAILED: {error}");
            lease.release();
            return 1;
        }
    };
    let settings = object(&record, "settings");
    // The binary was fully hashed at the start and its stat is checked between rows: the queries do not hash it again.
    let mut query_settings = settings.clone();
    if let Some(Value::Object(targets)) = query_settings.get_mut("targets") {
        if let Some(Value::Object(project)) = targets.get_mut(text(&record, "target")) {
            project.remove("exe");
            project.insert("sha256".into(), build_sha256(&record));
        }
    }
    let worker = Worker {
        path: &path,
        options: object(&record, "options"),
        link: Link::reader(&settings),
        runner: hy_host::query::Runner::new(&query_settings).inline(),
        settings,
        record,
        started,
    };
    let mut progress = None;
    let outcome = worker.run(generation, &mut progress);
    let counts = progress.as_ref().map(Progress::fields).unwrap_or_default();
    let code = match outcome {
        Ok(()) => 0,
        Err(Halt::Paused(message)) => {
            let mut changes = vec![
                ("state", json!("paused")),
                ("stage", json!("paused")),
                ("error", json!(clipped(&message, 4000))),
                ("complete", json!(false)),
                ("all_succeeded", json!(false)),
            ];
            changes.extend(counts);
            let _ = worker.finish(changes);
            println!("EXPORT PAUSED: {message}");
            0
        }
        Err(Halt::Raised(fail)) => {
            let (class, message) = fail.parts();
            let _ = worker.finish(vec![
                ("state", json!("failed")),
                ("stage", json!("failed")),
                ("error", json!(format!("{class}: {message}"))),
                ("complete", json!(false)),
            ]);
            println!("EXPORT FAILED: {class}({})", py_repr(&json!(message)));
            0
        }
    };
    // The record says how the job ended and the run lock is still held: what a resume that reads it now meets.
    let _ = hy_core::fault::fault("export.after_last_record");
    worker.link.reset();
    lease.release();
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    fn refusal(value: Value) -> String {
        normalized(&options(value))
            .map(|_| String::new())
            .unwrap_or_else(|fail| fail.to_string())
    }

    #[test]
    fn normalized_options_are_the_pythons() {
        let plain = normalized(&Map::new()).expect("defaults");
        assert_eq!(
            Value::Object(plain),
            json!({"mode": "decompile", "limit": 100000, "contains": "", "timeout_s": 30})
        );
        let full = normalized(&options(
            json!({"mode": "functions", "limit": 5, "start": "va:0x1A", "end": "ff", "regex": "^F",
                                              "view": "alice", "contains": "x"}),
        ))
        .expect("valid");
        assert_eq!(
            Value::Object(full),
            json!({"mode": "functions", "limit": 5, "contains": "x", "timeout_s": 30, "view": "alice", "start": "0x1a",
                   "end": "0xff", "regex": "^F"})
        );
        assert_eq!(
            normalized(&options(json!({"view": "shared"})))
                .expect("shared")
                .get("view"),
            None
        );
    }

    #[test]
    fn every_refusal_is_worded_as_python_words_it() {
        let cases = [
            (json!({"bogus": 1, "alpha": 2}), "ValueError: unknown export options: alpha, bogus"),
            (json!({"mode": "c"}), "ValueError: export mode must be decompile, functions or types"),
            (json!({"limit": 0}), "ValueError: export limit must be an integer in 1..100000"),
            (json!({"limit": true}), "ValueError: export limit must be an integer in 1..100000"),
            (json!({"limit": 2.0}), "ValueError: export limit must be an integer in 1..100000"),
            (json!({"timeout_s": 301}), "ValueError: export timeout_s must be an integer in 1..300"),
            (json!({"contains": "a\u{0}"}), "ValueError: export contains must be text of at most 256 characters"),
            (json!({"view": 3}), "ValueError: view must be a name of 1..64 letters, digits, dots, dashes or underscores"),
            (json!({"view": "-x"}), "ValueError: view must be a name of 1..64 letters, digits, dots, dashes or underscores"),
            (json!({"start": "main"}), "ValueError: export start must be a numeric VA such as 0x140001000"),
            (json!({"end": "0x"}), "ValueError: export end must be a numeric VA such as 0x140001000"),
            (json!({"mode": "types", "start": "0x1"}), "ValueError: export start/end select functions; types are filtered by contains/regex"),
            (json!({"start": "0x2", "end": "0x1"}), "ValueError: export end precedes start"),
            (json!({"regex": ""}), "ValueError: export regex must be a pattern of at most 512 characters"),
            (json!({"regex": "("}), "ValueError: export regex does not compile: missing ), unterminated subpattern at position 0"),
            (json!({"regex": "a{99999999999}"}), "OverflowError: the repetition number is too large"),
            (json!({"out": "x.jsonl"}), "ValueError: export out must be an absolute path ending in .jsonl"),
            (json!({"out": "C:/x.json"}), "ValueError: export out must be an absolute path ending in .jsonl"),
        ];
        for (given, expected) in cases {
            assert_eq!(refusal(given.clone()), expected, "{given}");
        }
    }

    #[test]
    fn an_output_folder_must_exist_and_not_be_a_project() {
        let folder = std::env::temp_dir().join(format!("hy-export-{}", std::process::id()));
        let project = folder.join("p.rep");
        std::fs::create_dir_all(&project).expect("folder");
        let missing = folder.join("none").join("x.jsonl");
        let words = refusal(json!({"out": missing.to_string_lossy()}));
        assert!(
            words.starts_with("ValueError: export out folder does not exist: "),
            "{words}"
        );
        let inside = project.join("x.jsonl");
        assert_eq!(
            refusal(json!({"out": inside.to_string_lossy()})),
            "ValueError: export out must not be inside a Ghidra project"
        );
        let fine = folder.join("x.jsonl");
        assert_eq!(refusal(json!({"out": fine.to_string_lossy()})), "");
        let _ = std::fs::remove_dir_all(&folder);
    }

    /// `export_worker.replay` when the output file is not there: a job that recorded completed rows refuses (its work
    /// would be lost or redone), one that did not starts from nothing once its imports metadata checks out.
    #[test]
    fn a_replay_without_its_output_file_is_pythons() {
        let folder = std::env::temp_dir().join(format!("hy-export-replay-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("folder");
        let path = folder.join("export-0123456789ab.json");
        let output = folder.join("decompile.jsonl");
        let record = |completed: Value| {
            options(
                json!({"id": "export-0123456789ab", "options": {"mode": "decompile"}, "output_path": output.to_string_lossy(),
                           "completed": completed, "provenance": {"sha256": "ab".repeat(32)}}),
            )
        };
        let missing = "ValueError: recorded export output is missing; refusing to overwrite or skip completed work";
        for completed in [json!(3), json!("0"), json!([0])] {
            assert_eq!(
                replay(&path, &record(completed.clone()))
                    .err()
                    .map(|fail| fail.to_string())
                    .as_deref(),
                Some(missing),
                "{completed}"
            );
        }
        for completed in [json!(0), json!(null), json!(""), json!(false)] {
            let progress = replay(&path, &record(completed.clone()))
                .unwrap_or_else(|fail| panic!("{completed}: {fail}"));
            assert_eq!(
                (progress.keys.len(), progress.fields()),
                (0, Progress::default().fields()),
                "{completed}"
            );
        }
        let mut odd = record(json!(0));
        odd.remove("completed");
        assert!(replay(&path, &odd).is_ok(), "no completed count is none");
        // the imports metadata is still checked: another build's is refused, the file kept
        std::fs::write(
            folder.join("imports.json"),
            r#"{"build_sha256": "cd", "state": "done", "imports": []}"#,
        )
        .expect("imports");
        assert_eq!(
            replay(&path, &record(json!(0)))
                .err()
                .map(|fail| fail.to_string())
                .as_deref(),
            Some("ValueError: export imports metadata is from another build; file preserved")
        );
        let elsewhere = {
            let mut moved = record(json!(0));
            moved.insert(
                "imports_path".into(),
                json!(folder.join("other").join("imports.json").to_string_lossy()),
            );
            moved
        };
        assert_eq!(
            replay(&path, &elsewhere)
                .err()
                .map(|fail| fail.to_string())
                .as_deref(),
            Some("ValueError: export imports path differs from the owned job path")
        );
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_job_id_is_checked() {
        let settings = options(json!({"root": "C:/r"}));
        assert_eq!(
            job_path(&settings, "export-0123456789ab").map(|_| ()),
            Ok(())
        );
        assert_eq!(
            job_path(&settings, "export-0123").map(|_| ()),
            Err(Fail::value("invalid export job id"))
        );
        assert_eq!(
            job_path(&settings, "export-0123456789AB").map(|_| ()),
            Err(Fail::value("invalid export job id"))
        );
    }

    #[test]
    fn numeric_vas_follow_the_pattern() {
        assert_eq!(numeric_va("0x140001000"), Some(0x1_4000_1000));
        assert_eq!(numeric_va("va:ff"), Some(0xff));
        assert_eq!(numeric_va("0"), Some(0));
        assert_eq!(numeric_va("0x"), None);
        assert_eq!(numeric_va("0X1"), None);
        assert_eq!(numeric_va("12345678901234567"), None);
    }
}
