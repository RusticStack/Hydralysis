//! `tests/test_mcp_differential_orch.py` ported byte-identically: prepare/job/backend calls to
//! `hydralysis.exe mcp` against a scripted fake daemon on a loopback socket, replies compared
//! against Python's frozen recorded answers with the documented per-run normalisation.

use std::path::{Path, PathBuf};
use std::time::Duration;

// Python's pathlib treats `/` in a joined segment as a separator and renders with the platform separator; Rust keeps the
// slash, so every multi-segment join goes component by component for byte-identical stringifications.
fn join_segments(base: &std::path::Path, segments: &str) -> std::path::PathBuf {
    let mut out = base.to_path_buf();
    for segment in segments.split('/') {
        out.push(segment);
    }
    out
}

/// What `tests/recordings.py` sets into the process environment at import when the run has none:
/// the recordings were made with a stock-Ghidra variable set and `backend inspect` answers list it
/// as ignored, so a replay must see what they saw. Mutates this test process exactly as the import
/// did, so `Workspace::environment` inherits it wherever it builds. Lives here rather than in the
/// harness crate because the no-stock-Ghidra source guard scans every rust crate's src for the name.
fn witness_process_environment() {
    if std::env::var_os("GHIDRA_INSTALL_DIR").is_none_or(|value| value.is_empty()) {
        std::env::set_var(
            "GHIDRA_INSTALL_DIR",
            r"C:\stock-ghidra-the-recordings-saw-set",
        );
    }
}
use hy_test_harness::host::{request_line, Pipe, INITIALIZE};
use hy_test_harness::oracle::substitute_value;
use hy_test_harness::recordings::Recording;
use hy_test_harness::tcpdaemon::{Daemon, WireLine};
use hy_test_harness::testlib;
use hy_test_harness::workspace::Workspace;
use serde_json::{json, Value};
use sha2::Digest;

fn binary() -> PathBuf {
    hy_test_harness::host::exe_path()
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_hydralysis")))
}

const OLD: f64 = 1_000_000_000.0;
const TOKEN: &str = "ffffffffffffffffffffffffffffffff";
const TERMINAL: [&str; 5] = ["done", "failed", "cancelled", "interrupted", "blocked"];

fn client_source() -> String {
    format!(
        "PROTOCOL = {}\nCLIENT_VERSION = \"{}\"\nHYDRA_RELEASE = \"{}\"\n",
        testlib::protocol(),
        testlib::client_version(),
        testlib::release()
    )
}

// The parts of a reply that differ per run: ids and tokens are random, times are times, pids and
// the port are the machine's. Python's bytes regexes are ASCII-only: [0-9] not \d, and the \s of
// the originals is written as the ASCII class here.
fn per_run() -> Vec<(regex::bytes::Regex, Vec<u8>)> {
    let mut rules: Vec<(regex::bytes::Regex, Vec<u8>)> = vec![
        (
            regex::bytes::Regex::new(r#"^\{"jsonrpc": "2.0", "id": [0-9]+"#).unwrap(),
            b"{\"jsonrpc\": \"2.0\", \"id\": <POLLS>".to_vec(),
        ),
        (
            regex::bytes::Regex::new(r#"\b(prepare|setup)-[0-9a-f]{12}\b"#).unwrap(),
            b"$1-<ID>".to_vec(),
        ),
        (
            regex::bytes::Regex::new(r#"(\\"token_sha256\\": \\")[0-9a-f]{64}"#).unwrap(),
            b"$1<HASH>".to_vec(),
        ),
        (
            regex::bytes::Regex::new(r#"(\\"owner_token\\": \\")[0-9a-f]{32}"#).unwrap(),
            b"$1<TOKEN>".to_vec(),
        ),
        (
            regex::bytes::Regex::new(r#"(\\"client\\": \\")[^"\\]*"#).unwrap(),
            b"$1<CLIENT>".to_vec(),
        ),
        (
            regex::bytes::Regex::new(r#"\b[0-9][0-9]:[0-9][0-9]:[0-9][0-9] ([^ \t\n\x0b\x0c\r])"#)
                .unwrap(),
            b"<CLOCK> $1".to_vec(),
        ),
        (
            regex::bytes::Regex::new(r#"(the daemon exited with code )-?[0-9]+"#).unwrap(),
            b"$1<CODE>".to_vec(),
        ),
    ];
    for name in [
        "adopted_at",
        "created_at",
        "finished_at",
        "analysis_started_at",
        "updated_at",
        "elapsed_s",
        "worker_pid",
        "worker_started_ms",
        "port",
        "started_at",
        "queued_at",
    ] {
        let pattern = format!(r#"(\\"{name}\\": )-?[0-9.e+]+"#);
        rules.push((
            regex::bytes::Regex::new(&pattern).unwrap(),
            b"$1<N>".to_vec(),
        ));
    }
    rules
}

fn race_rules() -> Vec<(regex::bytes::Regex, Vec<u8>)> {
    vec![
        (
            regex::bytes::Regex::new(r#"(\\"(?:state|stage)\\": \\")[a-z ]+"#).unwrap(),
            b"$1<RACE>".to_vec(),
        ),
        (
            regex::bytes::Regex::new(
                r#"\\n[ \t\n\x0b\x0c\r]*\\"worker_(?:pid|started_ms)\\": (?:<N>|[0-9]+),?"#,
            )
            .unwrap(),
            b"".to_vec(),
        ),
        (
            regex::bytes::Regex::new(r#"\\n[ \t\n\x0b\x0c\r]*\\"next\\": \{.*?\}\}?"#).unwrap(),
            b"".to_vec(),
        ),
        (
            regex::bytes::Regex::new(r#",(\\n[ \t\n\x0b\x0c\r]*\})"#).unwrap(),
            b"$1".to_vec(),
        ),
    ]
}

fn apply_rules(raw: &[u8], rules: &[(regex::bytes::Regex, Vec<u8>)]) -> Vec<u8> {
    let mut out = raw.to_vec();
    for (pattern, replacement) in rules {
        out = pattern
            .replace_all(&out, replacement.as_slice())
            .into_owned();
    }
    out
}

fn stable(raw: &[u8], racing: bool) -> Vec<u8> {
    let mut out = crate_normalise(raw);
    out = apply_rules(&out, &per_run());
    if racing {
        out = apply_rules(&out, &race_rules());
    }
    out
}

fn crate_normalise(raw: &[u8]) -> Vec<u8> {
    let pid = regex::bytes::Regex::new("rusticre:[0-9]+").unwrap();
    let time = regex::bytes::Regex::new(r#"[0-9]{4}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9](?:\.[0-9]+)?(?:Z|\+00:00)"#).unwrap();
    let raw = pid.replace_all(raw, b"rusticre:<PID>".as_slice());
    time.replace_all(&raw, b"<TIME>".as_slice()).into_owned()
}

fn reply_text(raw: &[u8]) -> String {
    let parsed: Value = serde_json::from_slice(raw).expect("reply parses");
    parsed["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .to_owned()
}

// ---- the session helper -------------------------------------------------------------------------------------------

struct Session<'a> {
    server: &'a mut Pipe,
    next: i64,
}

impl<'a> Session<'a> {
    fn new(server: &'a mut Pipe) -> Self {
        server
            .ask(INITIALIZE, Duration::from_secs(120))
            .expect("initialize")
            .expect("initialize reply");
        Self { server, next: 100 }
    }

    fn raw(&mut self, tool: &str, arguments: &Value) -> Vec<u8> {
        self.next += 1;
        let line = request_line(self.next, tool, Some(arguments), false);
        match self.server.ask(&line, Duration::from_secs(180)) {
            Ok(Some(reply)) => reply,
            Ok(None) => b"<closed>".to_vec(),
            Err(error) => panic!("the server did not answer: {error}"),
        }
    }

    fn ask(&mut self, tool: &str, arguments: &Value, racing: bool) -> Vec<u8> {
        stable(&self.raw(tool, arguments), racing)
    }

    fn job_to_the_end(&mut self, raw_start: &[u8]) -> Vec<u8> {
        let started: Value = serde_json::from_str(&reply_text(raw_start)).expect("start parses");
        let deadline = std::time::Instant::now() + Duration::from_secs(90);
        loop {
            let reply = self.raw("job", &json!({"id": started["job_id"]}));
            let state: Value = serde_json::from_str(&reply_text(&reply)).expect("job parses");
            if TERMINAL.contains(&state["state"].as_str().unwrap_or(""))
                || std::time::Instant::now() > deadline
            {
                return stable(&reply, false);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

// ---- the fake engine ----------------------------------------------------------------------------------------------

fn hello(release: &str) -> Value {
    json!({
        "protocol": 3, "protocolMin": 2, "protocolMax": 3, "minClient": "1.0.0",
        "hydraVersion": release, "ghidraVersion": "12.3",
        "paths": {"state": "S"}, "platform": "windows-x64",
        "analysisIdentity": {"decompilerHash": "abc"},
    })
}

fn engine_status() -> Value {
    json!({
        "protocol": 3, "hydraVersion": testlib::release(), "ghidraVersion": "12.3", "installId": "fake", "pid": 4242, "startedAt": 5,
        "memory": {"usedMb": 1}, "youAre": "c1",
        "projects": [{"id": "p1", "name": "analysis", "gpr": "x.gpr", "writable": true, "revision": 2, "stale": false, "users": 1}],
        "programs": [{"key": "p1:/a", "mode": "read", "owner": null, "users": 1, "busy": false}],
        "clients": [{"id": "c1", "name": "n", "harness": "h", "protocol": 2}],
        "imports": {"running": [], "queue": []},
    })
}

/// Answers the commands of a prepare, a status and a doctor. `mode` picks the path a job takes.
#[allow(dead_code)] // the fields own the state the answer closure shares and keep the instance lock file alive
struct FakeEngine {
    daemon: Daemon,
    mode: String,
    state: PathBuf,
    digest: std::sync::Arc<std::sync::Mutex<String>>,
    adopted: std::sync::Arc<std::sync::Mutex<String>>,
    cancelled: std::sync::Arc<std::sync::Mutex<bool>>,
    lock_file: std::sync::Arc<std::sync::Mutex<Option<hy_test_harness::processes::FileLock>>>,
    held: bool,
}

impl FakeEngine {
    fn new(state: &Path, mode: Option<&str>, install: &Path) -> Self {
        let mode = mode.unwrap_or("ok").to_owned();
        let release = if mode == "old_engine" {
            "12.3-hydra.3".to_owned()
        } else {
            testlib::release()
        };
        let digest = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let adopted = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let cancelled = std::sync::Arc::new(std::sync::Mutex::new(false));
        let mode_shared = std::sync::Arc::new(mode.clone());
        let state_shared = std::sync::Arc::new(state.to_path_buf());
        let digest_answer = digest.clone();
        let adopted_answer = adopted.clone();
        let cancelled_answer = cancelled.clone();
        let state_answer = state_shared.clone();
        std::fs::create_dir_all(state).unwrap();
        // Python's FakeEngine locks `rusticre.lock` for its lifetime and `release()` unlocks it when the fake daemon
        // answers `shutdown`: the servers probe the lock for the daemon's life, so the fake must let go exactly there.
        let lock_file = std::sync::Arc::new(std::sync::Mutex::new(Some(
            hy_test_harness::processes::lock_file_exclusive(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(state.join("rusticre.lock"))
                    .unwrap(),
            ),
        )));
        let lock_answer = lock_file.clone();
        let daemon = Daemon::new(
            move |message| {
                answer_command(
                    message,
                    &mode_shared,
                    &digest_answer,
                    &adopted_answer,
                    &cancelled_answer,
                    &state_answer,
                    &lock_answer,
                )
            },
            Some(hello(&release)),
        );
        let mut endpoint = daemon.endpoint();
        endpoint["pid"] = json!(4242);
        endpoint["install"] = json!(install.to_string_lossy());
        endpoint["protocol"] = json!(3);
        std::fs::write(
            state.join("rusticre.json"),
            py_dumps_compact_endpoint(&endpoint),
        )
        .unwrap();

        Self {
            daemon,
            mode,
            state: state.to_path_buf(),
            digest,
            adopted,
            cancelled,
            lock_file,
            held: true,
        }
    }
}

fn py_dumps_compact_endpoint(endpoint: &Value) -> String {
    hy_test_harness::pyjson::py_dumps(endpoint)
}

fn good(message: &Value, result: Value) -> Vec<WireLine> {
    vec![WireLine::Json(
        json!({"id": message["id"], "ok": true, "result": result}),
    )]
}

fn bad(message: &Value, code: &str, text: &str) -> Vec<WireLine> {
    vec![WireLine::Json(
        json!({"id": message["id"], "ok": false, "error": {"code": code, "message": text}}),
    )]
}

fn answer_command(
    message: &Value,
    mode: &str,
    digest: &std::sync::Mutex<String>,
    adopted: &std::sync::Mutex<String>,
    cancelled: &std::sync::Mutex<bool>,
    state: &Path,
    lock: &std::sync::Mutex<Option<hy_test_harness::processes::FileLock>>,
) -> Vec<WireLine> {
    let command = message["cmd"].as_str().unwrap_or("");
    match command {
        "status" => good(message, engine_status()),
        "health" => {
            if mode == "no_health" {
                bad(message, "unknown_command", "unknown command: health")
            } else if mode == "health_fails" {
                bad(message, "internal", "the health check broke")
            } else {
                let suspect = mode == "suspect";
                good(
                    message,
                    json!({"state": if suspect { "suspect" } else { "ok" }, "schedulerLockOk": !suspect, "memory": {"usedMb": 2},
                           "lanes": {"read": {"starving": true}, "write": {"abandonedHolders": 1}, "skip": 1}}),
                )
            }
        }
        "shutdown" => {
            // `release()` then the endpoint unlink, in the Python order: dropping the FileLock unlocks the byte range.
            let _ = lock.lock().unwrap().take();
            let _ = std::fs::remove_file(state.join("rusticre.json"));
            good(message, json!({"stopping": true}))
        }
        "create_project" => {
            if mode != "no_create_command" {
                make_project(
                    message,
                    Path::new(message["directory"].as_str().unwrap_or("")),
                    message["name"].as_str().unwrap_or(""),
                )
            } else {
                bad(
                    message,
                    "unknown_command",
                    "unknown command: create_project",
                )
            }
        }
        "script" => {
            let args = message["args"].as_array().cloned().unwrap_or_default();
            make_project(
                message,
                Path::new(args.first().and_then(Value::as_str).unwrap_or("")),
                args.get(1).and_then(Value::as_str).unwrap_or(""),
            )
        }
        "open_project" => {
            if mode == "open_fails" {
                bad(message, "not_found", "no project")
            } else {
                good(
                    message,
                    json!({"id": "p1", "gpr": message["path"], "revision": 3}),
                )
            }
        }
        "list" => {
            let adopted = adopted.lock().unwrap().clone();
            let digest_value = digest.lock().unwrap().clone();
            let current = if adopted.is_empty() {
                digest_value
            } else {
                adopted
            };
            let mut entries = vec![
                json!({"program": true, "path": "/plain.exe", "name": "plain.exe", "sha256": current, "format": "PE", "language": "x86"}),
            ];
            if mode == "two_programs" {
                let mut copy = entries[0].clone();
                copy["path"] = json!("/copy.exe");
                copy["name"] = json!("copy.exe");
                entries.push(copy);
            }
            if let Some(asked) = message.get("sha256").and_then(Value::as_str) {
                if !asked.is_empty() && asked != current {
                    entries = vec![];
                }
            }
            good(message, json!({"entries": entries}))
        }
        "open_program" => {
            let adopted = adopted.lock().unwrap().clone();
            let reported = if mode == "other_hash" {
                "0".repeat(64)
            } else {
                adopted
            };
            good(
                message,
                json!({"sha256": reported, "analyzed": mode != "not_analyzed", "functions": 3, "imageBase": "0x140000000"}),
            )
        }
        "cancel" => {
            *cancelled.lock().unwrap() = true;
            good(message, json!({"cancelled": true}))
        }
        "import" => {
            if mode == "hold" {
                // python waits on the cancel event up to 60 s, then answers cancelled
                let deadline = std::time::Instant::now() + Duration::from_secs(60);
                while !*cancelled.lock().unwrap() && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                return bad(message, "cancelled", "the import was cancelled");
            }
            if mode == "busy" {
                return bad(message, "busy", "the engine is busy");
            }
            if mode == "not_imported" {
                return good(message, json!({"imported": false, "reason": "nope"}));
            }
            let file = message["file"].as_str().unwrap_or("");
            let digest_bytes = sha2::Sha256::digest(std::fs::read(file).unwrap_or_default());
            *digest.lock().unwrap() = digest_bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            vec![
                WireLine::Json(
                    json!({"event": "progress", "id": message["id"], "message": "analysing", "progress": 1, "maximum": 2}),
                ),
                WireLine::Json(
                    json!({"id": message["id"], "ok": true, "result": {"imported": true, "path": "/plain.exe", "key": "p1:/plain.exe",
                    "analysis": {"cancelled": mode == "analysis_cancelled"}, "importSeconds": 1.5}}),
                ),
            ]
        }
        "info" => {
            let digest = digest.lock().unwrap().clone().to_uppercase();
            good(
                message,
                json!({"sha256": digest, "functions": 3, "analyzed": mode != "not_analyzed"}),
            )
        }
        "close_project" | "ping" => good(message, json!({})),
        other => bad(
            message,
            "unknown_command",
            &format!("unknown command: {other}"),
        ),
    }
}

fn make_project(message: &Value, directory: &Path, name: &str) -> Vec<WireLine> {
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(directory.join(format!("{name}.gpr")), "").unwrap();
    good(message, json!({"output": "created"}))
}

// ---- the seeded workspace -----------------------------------------------------------------------------------------

fn executable_bytes() -> Vec<u8> {
    let mut bytes = b"MZ".to_vec();
    bytes.extend_from_slice(&[0u8; 58]);
    bytes.extend_from_slice(&64u32.to_le_bytes());
    bytes.extend_from_slice(b"PE\0\0\x64\x86");
    bytes
}

struct Seeded {
    workspace: Workspace,
    install: bool,
    jobs: bool,
    wear: bool,
    java: String,
    worn: PathBuf,
}

impl Seeded {
    fn new(root: PathBuf, install: bool, jobs: bool, wear: bool, java: &str) -> Self {
        let worn = root.parent().expect("a parent").join("worn");
        Self {
            workspace: Workspace::new(root),
            install,
            jobs,
            wear,
            java: java.to_owned(),
            worn,
        }
    }

    fn root(&self) -> &Path {
        &self.workspace.root
    }

    fn rebuild(&self, recording: &mut Recording) {
        self.workspace.rebuild();
        if self.install {
            self.installed();
        }
        if self.jobs {
            self.records();
        }
        if self.wear {
            // A lineage id is random: the second server gets the same tree, not another one like it.
            if !self.worn.exists() {
                self.worn_data(recording);
                copy_tree(&self.root().join("data"), &self.worn);
            } else {
                let _ = std::fs::remove_dir_all(self.root().join("data"));
                copy_tree(&self.worn, &self.root().join("data"));
            }
        }
    }

    fn environment(&self) -> std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> {
        let mut env = self.workspace.environment();
        if self.install {
            env.insert(
                "HYDRALYSIS_CONFIG".into(),
                self.root().join("config.json").as_os_str().to_owned(),
            );
        }
        env
    }

    fn installed(&self) {
        let engine = self.root().join("hydra-engine");
        let java = self.root().join("jdk");
        let native = join_segments(
            &engine,
            "Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe",
        );
        std::fs::create_dir_all(native.parent().unwrap()).unwrap();
        std::fs::write(&native, executable_bytes()).unwrap();
        std::fs::write(
            join_segments(&engine, "Ghidra/application.properties"),
            "application.version=12.3\napplication.java.min=25\n",
        )
        .unwrap();
        let utility = join_segments(&engine, "Ghidra/Framework/Utility/lib");
        std::fs::create_dir_all(&utility).unwrap();
        std::fs::write(utility.join("Utility.jar"), b"").unwrap();
        let lib = join_segments(&engine, "Ghidra/Features/HeadlessSession/lib");
        std::fs::create_dir_all(&lib).unwrap();
        testlib::write_stored_zip(
            &lib.join("HeadlessSession.jar"),
            "hydra.properties",
            format!("hydra.version={}\n", testlib::release()).as_bytes(),
        );
        let client = self.root().join("client").join("ghidra_session.py");
        std::fs::create_dir_all(client.parent().unwrap()).unwrap();
        std::fs::write(&client, client_source()).unwrap();
        std::fs::create_dir_all(java.join("bin")).unwrap();
        for name in ["java.exe", "javac.exe"] {
            std::fs::write(java.join("bin").join(name), executable_bytes()).unwrap();
        }
        std::fs::write(
            java.join("release"),
            format!("JAVA_VERSION=\"{}\"\n", self.java),
        )
        .unwrap();
        std::fs::write(
            self.root().join("config.json"),
            hy_test_harness::pyjson::py_dumps(&json!({
                "hydra_dir": engine.to_string_lossy(),
                "hydra_client": client.to_string_lossy(),
                "java_home": java.to_string_lossy(),
                "generation_warn": 3,
            })),
        )
        .unwrap();
    }

    fn worn_data(&self, recording: &mut Recording) {
        let lineages = self.root().join("data").join("lineages");
        recording
            .tree("worn lineage", &lineages, true)
            .expect("the worn lineage is written");
        let folder = std::fs::read_dir(&lineages)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.is_dir())
            .expect("one lineage folder");
        for number in 1..=5 {
            std::fs::create_dir_all(folder.join("gen").join(format!("{number:04}"))).unwrap();
        }
        use std::io::Write;
        let mut handle = std::fs::OpenOptions::new()
            .append(true)
            .open(folder.join("CURRENT.log"))
            .unwrap();
        handle.write_all(b"{torn").unwrap();
        let data = self.root().join("data");
        let old = data.join("x.json.abc.tmp");
        std::fs::write(&old, "x").unwrap();
        set_file_times(&old, OLD);
        let state = data.join("hydra").join("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(
            state.join("rusticre.launch.json"),
            hy_test_harness::pyjson::py_dumps(&json!({"spawn": "ok", "survival": "daemon_dies_with_harness", "processJob": {"killOnClose": true}})),
        )
        .unwrap();
        std::fs::write(
            state.join("supervisor.json"),
            hy_test_harness::pyjson::py_dumps(
                &json!({"events": [{"event": "daemon_unhealthy"}, {"event": "restart", "n": 2}]}),
            ),
        )
        .unwrap();
        std::fs::write(
            state.join("other.json"),
            hy_test_harness::pyjson::py_dumps(
                &json!({"host": "127.0.0.1", "port": 1, "token": "t", "pid": 1}),
            ),
        )
        .unwrap();
    }

    fn record(&self, folder: &str, name: &str, age: i64, fields: Value) {
        let path = join_segments(&self.root().join("data"), folder)
            .join(name)
            .join("job.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let log = path.parent().unwrap().join("worker.log");
        std::fs::write(&log, format!("12:00:00 the log of {name}\r\n")).unwrap();
        let mut record =
            json!({"job_id": name, "created_at": OLD, "log_path": log.to_string_lossy()});
        if let (Value::Object(target), Value::Object(source)) = (&mut record, &fields) {
            for (key, value) in source {
                target.insert(key.clone(), value.clone());
            }
        }
        std::fs::write(&path, hy_test_harness::pyjson::py_dumps(&record)).unwrap();
        set_file_times(&path, OLD + age as f64);
    }

    fn decompiled(&self, name: &str) -> Value {
        let path = self
            .root()
            .join("data")
            .join("decompile-jobs")
            .join(name)
            .join("result.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            hy_test_harness::pyjson::py_dumps(&json!({"code": "int f(void);"})),
        )
        .unwrap();
        json!({"result_path": path.to_string_lossy()})
    }

    fn records(&self) {
        let dead = json!({"worker_pid": 999999, "worker_started_ms": 5});
        let token_hash = sha2::Sha256::digest(TOKEN.as_bytes());
        let token_hex: String = token_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let owner =
            json!({"owner": {"client": "someone", "harness": "other", "token_sha256": token_hex}});
        let merge = |base: Value, extra: &Value| {
            let mut out = base;
            if let (Value::Object(target), Value::Object(source)) = (&mut out, extra) {
                for (key, value) in source {
                    target.insert(key.clone(), value.clone());
                }
            }
            out
        };
        let preparation: [(&str, Value); 5] = [
            (
                "prepare-00000000000a",
                json!({"state": "done", "kind": "prepare", "target": "seeded", "sha256": "0".repeat(64), "finished_at": OLD + 9.0}),
            ),
            (
                "prepare-00000000000b",
                merge(
                    json!({"state": "running", "kind": "prepare", "target": "dead"}),
                    &dead,
                ),
            ),
            (
                "prepare-00000000000c",
                json!({"state": "failed", "kind": "prepare", "error": "ValueError: nope", "finished_at": OLD + 2.0}),
            ),
            (
                "prepare-00000000000d",
                merge(
                    merge(
                        json!({"state": "queued", "kind": "prepare", "target": "owned"}),
                        &dead,
                    ),
                    &owner,
                ),
            ),
            (
                "setup-00000000000e",
                json!({"state": "cancelled", "kind": "install", "component": "analysis", "finished_at": OLD + 1.0}),
            ),
        ];
        for (age, (name, fields)) in preparation.iter().enumerate() {
            self.record("preparation/jobs", name, age as i64, fields.clone());
        }
        let exports: [(&str, Value); 5] = [
            (
                "export-00000000000a",
                json!({"state": "done", "stage": "done", "complete": true, "settings": {"hidden": 1}, "finished_at": OLD + 9.0}),
            ),
            (
                "export-00000000000b",
                merge(
                    json!({"state": "running", "stage": "exporting", "settings": {}}),
                    &dead,
                ),
            ),
            (
                "export-00000000000c",
                json!({"state": "paused", "stage": "paused", "settings": {}}),
            ),
            (
                "export-00000000000d",
                merge(
                    json!({"state": "interrupted", "stage": "interrupted", "settings": {}}),
                    &owner,
                ),
            ),
            (
                "export-00000000000e",
                merge(
                    json!({"state": "queued", "stage": "queued", "queued_at": OLD + 5.0, "settings": {}}),
                    &dead,
                ),
            ),
        ];
        for (age, (name, fields)) in exports.iter().enumerate() {
            self.record("exports", name, age as i64, fields.clone());
        }
        let overlays: [(&str, Value); 3] = [
            (
                "overlay-00000000000a",
                json!({"state": "done", "finished_at": OLD + 3.0, "result": {"changed": 1}}),
            ),
            (
                "overlay-00000000000b",
                merge(json!({"state": "running"}), &dead),
            ),
            (
                "overlay-00000000000c",
                merge(merge(json!({"state": "queued"}), &dead), &owner),
            ),
        ];
        for (age, (name, fields)) in overlays.iter().enumerate() {
            self.record("overlay-jobs", name, age as i64, fields.clone());
        }
        for (age, (name, extra)) in [
            (
                "decompile-00000000000a",
                json!({"state": "done", "finished_at": OLD + 3.0}),
            ),
            (
                "decompile-00000000000b",
                merge(json!({"state": "running"}), &dead),
            ),
        ]
        .iter()
        .enumerate()
        {
            let fields = merge(extra.clone(), &self.decompiled(name));
            self.record("decompile-jobs", name, age as i64, fields);
        }
    }
}

fn copy_tree(source: &Path, target: &Path) {
    std::fs::create_dir_all(target).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let dest = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), &dest).unwrap();
        }
    }
}

fn set_file_times(path: &Path, epoch_seconds: f64) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs_f64(epoch_seconds))
        .unwrap();
}

// ---- the comparison driver ----------------------------------------------------------------------------------------

fn native_host(
    env: &std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString>,
    cwd: &Path,
) -> Pipe {
    Pipe::spawn(&binary(), &["mcp"], Some(env), cwd).expect("the host starts")
}

fn fresh_root(test: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("hy-orch-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn load_cases() -> serde_json::Map<String, Value> {
    let parsed: Value =
        serde_json::from_str(include_str!("orch_cases.json")).expect("the case oracle parses");
    parsed.as_object().expect("object").clone()
}

fn case_rows(root: &Path, name: &str) -> Vec<(String, Value)> {
    let rows = load_cases()[name].as_array().expect("rows").clone();
    rows.iter()
        .map(|row| {
            let pair = row.as_array().expect("pair");
            let tool = pair[0].as_str().expect("tool").to_owned();
            let mut args = pair[1].clone();
            substitute_value(&mut args, root);
            (tool, args)
        })
        .collect()
}

/// What a script closure may reach while it runs: the run's root, the recording for tree replay,
/// and the fake engine's shared state.
struct Context<'a> {
    root: &'a Path,
    recording: &'a mut hy_test_harness::recordings::Recording,
    adopted: Option<std::sync::Arc<std::sync::Mutex<String>>>,
    requests: Option<std::sync::Arc<std::sync::Mutex<Vec<Value>>>>,
}

struct Harness {
    root: PathBuf,
    recording: hy_test_harness::recordings::Recording,
    omit_labels: std::collections::BTreeSet<String>,
}

impl Harness {
    fn new(test: &str) -> Self {
        let temp = fresh_root(test);
        let root = temp.join("w");
        std::fs::create_dir_all(&root).unwrap();
        let case = format!("OrchDifferential.test_{test}");
        let mut recording =
            hy_test_harness::recordings::Recording::new("test_mcp_differential_orch", &case)
                .expect("recording");
        recording
            .relocate("FOLDER", temp.to_string_lossy().into_owned())
            .expect("relocate");
        Self {
            root,
            recording,
            omit_labels: std::collections::BTreeSet::new(),
        }
    }

    fn settled(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(90);
        let mut pids = std::collections::BTreeSet::new();
        while std::time::Instant::now() < deadline {
            let mut active = Vec::new();
            let jobs = self.root.join("data").join("preparation").join("jobs");
            if let Ok(entries) = std::fs::read_dir(&jobs) {
                for entry in entries.filter_map(Result::ok) {
                    let path = entry.path().join("job.json");
                    if !path.exists() {
                        continue;
                    }
                    let record: Value = match std::fs::read_to_string(&path)
                        .ok()
                        .and_then(|text| serde_json::from_str(&text).ok())
                    {
                        Some(record) => record,
                        None => {
                            active.push(path.clone());
                            continue;
                        }
                    };
                    if let Some(pid) = record.get("worker_pid").and_then(Value::as_i64) {
                        pids.insert(pid as u32);
                    }
                    if !TERMINAL
                        .contains(&record.get("state").and_then(Value::as_str).unwrap_or(""))
                    {
                        active.push(path);
                    }
                }
            }
            if active.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        while std::time::Instant::now() < deadline
            && pids
                .iter()
                .any(|pid| hy_test_harness::processes::created_at(*pid).is_some())
        {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn compare(&self, labels: &[String], expected: &[Vec<u8>], actual: &[Vec<u8>]) {
        assert_eq!(labels.len(), actual.len(), "reply count");
        let mismatches: Vec<usize> = (0..labels.len())
            .filter(|index| expected[*index] != actual[*index])
            .collect();
        let mut report = String::new();
        for index in mismatches.iter().take(30) {
            // The first differing byte with its neighborhood pinpoints the divergence; head-truncation hides it.
            let (python, native) = (&expected[*index], &actual[*index]);
            let width = python.len().min(native.len());
            let first = (0..width)
                .find(|&byte| python[byte] != native[byte])
                .unwrap_or(width);
            let window = |bytes: &[u8]| {
                let start = first.saturating_sub(120);
                let end = (first + 280).min(bytes.len());
                format!(
                    "len {} bytes {}..{}: {:?}",
                    bytes.len(),
                    start,
                    end,
                    String::from_utf8_lossy(&bytes[start..end])
                )
            };
            report.push_str(&format!(
                "{}\n  first diff at byte {}\n  python: {}\n  native: {}\n",
                labels[*index],
                first,
                window(python),
                window(native)
            ));
        }
        assert!(
            mismatches.is_empty(),
            "{} of {} differ\n{}",
            mismatches.len(),
            labels.len(),
            report
        );
    }

    fn run_both<S>(&mut self, workspace: &Seeded, script: S, mode: Option<&str>, key: &str)
    where
        S: for<'a> FnOnce(&mut Session<'a>, &mut Context<'a>) -> (Vec<String>, Vec<Vec<u8>>),
    {
        let reference = self.recording.reference(key, false).expect("replies");
        let pair = reference
            .as_tuple()
            .map(<[_]>::to_vec)
            .or_else(|| reference.as_list().map(<[_]>::to_vec))
            .expect("a pair");
        let labels: Vec<String> = pair[0]
            .as_list()
            .expect("labels")
            .iter()
            .map(|row| row.as_str().expect("label").to_owned())
            .collect();
        let expected: Vec<Vec<u8>> = pair[1]
            .as_list()
            .expect("expected")
            .iter()
            .map(|row| row.as_bytes().expect("bytes").to_vec())
            .collect();
        workspace.rebuild(&mut self.recording);
        let env = workspace.environment();
        let fake = mode.map(|mode| {
            FakeEngine::new(
                &self.root.join("data").join("hydra").join("state"),
                Some(mode),
                &self.root.join("hydra-engine"),
            )
        });
        let adopted = fake.as_ref().map(|fake| fake.adopted.clone());
        let requests = fake.as_ref().map(|fake| fake.daemon.requests.clone());
        let mut server = native_host(&env, &self.root);
        let result = {
            let mut session = Session::new(&mut server);
            let mut context = Context {
                root: &self.root,
                recording: &mut self.recording,
                adopted,
                requests,
            };
            script(&mut session, &mut context)
        };
        self.settled();
        drop(server);
        if let Some(mut fake) = fake {
            fake.daemon.stop();
        }
        let actual = result.1;
        if !self.omit_labels.is_empty() {
            let mut keep_labels = Vec::new();
            let mut keep_expected = Vec::new();
            let mut keep_actual = Vec::new();
            for index in 0..labels.len() {
                if !self.omit_labels.contains(&labels[index]) {
                    keep_labels.push(labels[index].clone());
                    keep_expected.push(expected[index].clone());
                    keep_actual.push(actual[index].clone());
                }
            }
            self.compare(&keep_labels, &keep_expected, &keep_actual);
        } else {
            self.compare(&labels, &expected, &actual);
        }
    }

    fn calls(&mut self, workspace: &Seeded, rows: &[(String, Value)], mode: Option<&str>) {
        let rows: Vec<(String, Value)> = rows.to_vec();
        self.run_both(
            workspace,
            move |session, _context| {
                let labels: Vec<String> = rows
                    .iter()
                    .map(|(tool, args)| {
                        format!("{tool} {}", hy_test_harness::pyjson::py_dumps(args))
                    })
                    .collect();
                let replies: Vec<Vec<u8>> = rows
                    .iter()
                    .map(|(tool, args)| session.ask(tool, args, false))
                    .collect();
                (labels, replies)
            },
            mode,
            "replies",
        );
    }
}

// ---- the test methods, in the Python suite's order ----------------------------------------------------------------

fn sha256_of(path: &Path) -> String {
    sha2::Sha256::digest(std::fs::read(path).expect("read"))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn no_engine_installed() {
    witness_process_environment();
    let mut harness = Harness::new("no_engine_installed");
    let rows = [
        case_rows(&harness.root, "backend_calls"),
        case_rows(&harness.root, "prepare_calls"),
        case_rows(&harness.root, "job_calls"),
    ]
    .concat();
    let workspace = Seeded::new(harness.root.clone(), false, false, false, "25.0.4.1");
    harness.calls(&workspace, &rows, None);
}

#[test]
fn installed_with_no_daemon() {
    witness_process_environment();
    let mut harness = Harness::new("installed_with_no_daemon");
    let rows = [
        case_rows(&harness.root, "backend_calls"),
        case_rows(&harness.root, "prepare_calls"),
    ]
    .concat();
    let workspace = Seeded::new(harness.root.clone(), true, false, false, "25.0.4.1");
    harness.calls(&workspace, &rows, None);
}

#[test]
fn a_running_daemon() {
    witness_process_environment();
    let mut harness = Harness::new("a_running_daemon");
    let mut rows = case_rows(&harness.root, "backend_calls");
    rows.push(("backend".to_owned(), json!({"action": "stop"})));
    rows.push(("backend".to_owned(), json!({"action": "status"})));
    rows.push((
        "backend".to_owned(),
        json!({"action": "stop", "force": true}),
    ));
    let workspace = Seeded::new(harness.root.clone(), true, false, false, "25.0.4.1");
    harness.calls(&workspace, &rows, Some("ok"));
}

#[test]
fn job_records_of_every_kind() {
    witness_process_environment();
    let mut harness = Harness::new("job_records_of_every_kind");
    let rows = case_rows(&harness.root, "seeded_calls");
    let workspace = Seeded::new(harness.root.clone(), false, true, false, "25.0.4.1");
    harness.calls(&workspace, &rows, None);
}

fn adopting(mode: &str, state: &str, calls: Vec<Value>, test: &str) {
    let mut harness = Harness::new(test);
    harness.run_both(
        &Seeded::new(harness.root.clone(), true, false, false, "25.0.4.1"),
        move |session, context| {
            let plain = context.root.join("plain.exe");
            if let Some(adopted) = &context.adopted {
                *adopted.lock().unwrap() = sha256_of(&plain);
            }
            let project = context.root.join("saved").join("analysis.gpr");
            std::fs::create_dir_all(project.parent().unwrap()).unwrap();
            std::fs::write(&project, "").unwrap();
            let mut replies = Vec::new();
            let mut labels = Vec::new();
            let mut last = String::new();
            for call in &calls {
                let mut arguments = json!({"action": "adopt", "path": project.to_string_lossy()});
                if let (Value::Object(target), Value::Object(source)) = (&mut arguments, call) {
                    for (key, value) in source {
                        let value = if value.as_str() == Some("PLAIN") {
                            json!(plain.to_string_lossy())
                        } else {
                            value.clone()
                        };
                        target.insert(key.clone(), value);
                    }
                }
                let raw = session.raw("prepare", &arguments);
                replies.push(stable(&raw, false));
                labels.push(format!("adopt {}", hy_test_harness::pyjson::py_dumps(call)));
                last = reply_text(&raw);
            }
            assert!(last.contains(state), "{last} does not hold {state}");
            (labels, replies)
        },
        Some(mode),
        "replies",
    );
}

#[test]
fn adopt_registers_a_program_of_this_build() {
    witness_process_environment();
    adopting(
        "ok",
        "\"registered\": true",
        vec![
            json!({"exe": "PLAIN"}),
            json!({"exe": "PLAIN", "target": "named"}),
            json!({"exe": "PLAIN", "program": "plain.exe", "target": "other"}),
        ],
        "adopt_registers_a_program_of_this_build",
    );
}

#[test]
fn adopt_with_no_build_named_lists_the_candidates() {
    witness_process_environment();
    adopting(
        "ok",
        "needs_build_hash",
        vec![json!({})],
        "adopt_with_no_build_named_lists_the_candidates",
    );
}

#[test]
fn adopt_of_another_build_matches_nothing() {
    witness_process_environment();
    adopting(
        "ok",
        "no_match",
        vec![json!({"sha256": "1".repeat(64)})],
        "adopt_of_another_build_matches_nothing",
    );
}

#[test]
fn adopt_of_two_programs_asks_which() {
    witness_process_environment();
    adopting(
        "two_programs",
        "ambiguous",
        vec![json!({"exe": "PLAIN"})],
        "adopt_of_two_programs_asks_which",
    );
}

#[test]
fn adopt_refuses_a_program_reporting_another_hash() {
    witness_process_environment();
    adopting(
        "other_hash",
        "nothing registered",
        vec![json!({"exe": "PLAIN"})],
        "adopt_refuses_a_program_reporting_another_hash",
    );
}

#[test]
fn adopt_refuses_a_program_not_analysed() {
    witness_process_environment();
    adopting(
        "not_analyzed",
        "not analysed",
        vec![json!({"exe": "PLAIN"})],
        "adopt_refuses_a_program_not_analysed",
    );
}

#[test]
fn backups_of_a_lineage() {
    witness_process_environment();
    let mut harness = Harness::new("backups_of_a_lineage");
    harness.run_both(
        &Seeded::new(harness.root.clone(), true, false, true, "25.0.4.1"),
        |session, context| {
            let lineages = context.root.join("data").join("lineages");
            let names: Vec<String> = std::fs::read_dir(&lineages)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| entry.path().is_dir())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(1, names.len(), "{names:?}");
            let lineage = names[0].clone();
            let rows = [
                json!({"lineage": lineage}),
                json!({"op": "list", "lineage": lineage, "verify_all": true}),
                json!({"op": "verify", "lineage": lineage}),
                json!({"op": "remove", "lineage": lineage}),
                json!({"op": "remove", "lineage": lineage, "backup": "nope"}),
            ];
            let replies: Vec<Vec<u8>> = rows
                .iter()
                .map(|row| {
                    session.ask(
                        "backend",
                        &json!({"action": "backups", "options": row}),
                        false,
                    )
                })
                .collect();
            let check = session.raw("backend", &json!({"action": "backups", "options": rows[0]}));
            assert!(reply_text(&check).contains("\"op\": \"list\""));
            let labels = rows
                .iter()
                .map(|row| format!("backups {}", hy_test_harness::pyjson::py_dumps(row)))
                .collect();
            (labels, replies)
        },
        None,
        "replies",
    );
}

#[test]
fn address_maps_with_an_engine_ready() {
    witness_process_environment();
    let mut harness = Harness::new("address_maps_with_an_engine_ready");
    let kernel32 = PathBuf::from(r"C:\WINDOWS\System32\kernel32.dll");
    let recorded_kernel32 = "11db2fee643262b9c7916fac0b2ed592cb51d1ec480cac6a0fcc81492d6c7167";
    if kernel32.exists() && sha256_of(&kernel32) != recorded_kernel32 {
        eprintln!("changed kernel32 is not compared for the export row");
        harness
            .omit_labels
            .insert("an export, no map for this build".to_owned());
    }
    harness.run_both(
        &Seeded::new(harness.root.clone(), true, false, false, "25.0.4.1"),
        |session, context| {
            let plain = context.root.join("plain.exe");
            let digest = sha256_of(&plain);
            context.recording.tree("maps", &context.root.join("data").join("address-maps"), true).expect("maps");
            let address = |selector: &str, size: i64| json!({"exe": plain.to_string_lossy(), "address": selector, "size": size});
            let mut calls: Vec<(String, Value)> = vec![
                ("mapped name".to_owned(), address("name:Mapped", 8)),
                ("mapped hash".to_owned(), address("hash:0x00AB", 8)),
                ("spaced".to_owned(), address("  name:Mapped ", 8)),
                ("two maps agree".to_owned(), address("name:Both", 8)),
                ("a conflict".to_owned(), address("name:Clash", 8)),
                ("not in the maps".to_owned(), address("name:nope", 8)),
                ("hash not in the maps".to_owned(), address("hash:0xdead", 8)),
                ("hash alone".to_owned(), address("hash:", 8)),
                ("hash not hex".to_owned(), address("hash:12", 8)),
                ("name alone".to_owned(), address("name:", 8)),
            ];
            calls.push(("an export, no map for this build".to_owned(), json!({"exe": kernel32.to_string_lossy(), "address": "name:Sleep", "size": 8})));
            calls.push(("a hash, no map for this build".to_owned(), json!({"exe": kernel32.to_string_lossy(), "address": "hash:0x12", "size": 8})));
            let mut replies: Vec<Vec<u8>> = calls.iter().map(|(_, args)| session.ask("bytes", args, false)).collect();
            let folder = context.root.join("data").join("address-maps").join(&digest);
            let mut maps: Vec<PathBuf> = std::fs::read_dir(&folder).unwrap().filter_map(Result::ok).map(|entry| entry.path()).filter(|p| p.extension().is_some_and(|e| e == "json")).collect();
            maps.sort();
            let first = maps[0].clone();
            std::fs::rename(&first, folder.join(format!("{}.json", "0".repeat(64)))).unwrap();
            let renamed = ("a renamed map".to_owned(), address("name:Mapped", 8));
            replies.push(session.ask("bytes", &renamed.1, false));
            calls.push(renamed);
            let labels = calls.iter().map(|(label, _)| label.clone()).collect();
            (labels, replies)
        },
        None,
        "replies",
    );
}

fn prepared(
    mode: &str,
    state: &str,
    sent: &[&str],
    error: &str,
    key: &str,
    extra_start: Value,
    test: &str,
) {
    let mut harness = Harness::new(test);
    let sent: Vec<String> = sent.iter().map(|s| s.to_string()).collect();
    let error = error.to_owned();
    let state = state.to_owned();
    harness.run_both(
        &Seeded::new(harness.root.clone(), true, false, false, "25.0.4.1"),
        move |session, context| {
            let mut arguments = json!({"exe": context.root.join("plain.exe").to_string_lossy()});
            if let (Value::Object(target), Value::Object(source)) = (&mut arguments, &extra_start) {
                for (k, v) in source {
                    target.insert(k.clone(), v.clone());
                }
            }
            let mut plan_args = json!({"action": "plan"});
            if let (Value::Object(target), Value::Object(source)) = (&mut plan_args, &arguments) {
                for (k, v) in source {
                    target.insert(k.clone(), v.clone());
                }
            }
            let plan = session.ask("prepare", &plan_args, false);
            let raw = session.raw("prepare", &arguments);
            let final_reply = session.job_to_the_end(&raw);
            let started: Value = serde_json::from_str(&reply_text(&raw)).expect("start parses");
            let record_reply = session.raw("job", &json!({"id": started["job_id"]}));
            let record: Value =
                serde_json::from_str(&reply_text(&record_reply)).expect("record parses");
            assert_eq!(state, record["state"].as_str().unwrap_or(""), "{record}");
            assert!(
                record
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .contains(&error),
                "{record} lacks {error}"
            );
            let commands: Vec<String> = context
                .requests
                .as_ref()
                .map(|requests| {
                    requests
                        .lock()
                        .unwrap()
                        .iter()
                        .filter_map(|row| row["cmd"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            for command in &sent {
                assert!(commands.contains(command), "{command} not in {commands:?}");
            }
            assert_eq!(
                sent.iter().any(|c| c == "create_project"),
                !commands.iter().any(|c| c == "script"),
                "{commands:?}"
            );
            let again = session.ask("prepare", &arguments, true);
            let listing = session.ask("job", &json!({}), true);
            (
                vec![
                    "plan".to_owned(),
                    "start".to_owned(),
                    "final".to_owned(),
                    "again".to_owned(),
                    "listing".to_owned(),
                ],
                vec![plan, stable(&raw, true), final_reply, again, listing],
            )
        },
        Some(mode),
        key,
    );
}

#[test]
fn prepare_through_create_project() {
    witness_process_environment();
    prepared(
        "ok",
        "done",
        &[
            "create_project",
            "open_project",
            "import",
            "info",
            "close_project",
        ],
        "",
        "replies",
        json!({"target": "named"}),
        "prepare_through_create_project",
    );
}

#[test]
fn prepare_falls_back_to_the_setup_script() {
    witness_process_environment();
    prepared(
        "no_create_command",
        "done",
        &["script", "open_project", "import", "info", "close_project"],
        "",
        "replies",
        json!({"target": "named"}),
        "prepare_falls_back_to_the_setup_script",
    );
}

#[test]
fn prepare_with_the_default_name() {
    witness_process_environment();
    prepared(
        "ok",
        "done",
        &["create_project", "import"],
        "",
        "replies",
        json!({}),
        "prepare_with_the_default_name",
    );
}

#[test]
fn prepare_refused_by_the_engine() {
    witness_process_environment();
    for (mode, sent, error) in [
        (
            "open_fails",
            vec!["create_project", "open_project"],
            "not_found",
        ),
        ("busy", vec!["create_project", "import"], "busy"),
        (
            "not_imported",
            vec!["create_project", "import"],
            "engine did not import",
        ),
        (
            "not_analyzed",
            vec!["create_project", "info"],
            "analysis did not verify",
        ),
        (
            "analysis_cancelled",
            vec!["create_project", "info"],
            "cancelled or timed out",
        ),
    ] {
        prepared(
            mode,
            "failed",
            &sent,
            error,
            mode,
            json!({"target": "named"}),
            "prepare_refused_by_the_engine",
        );
    }
}

fn doctor_rows() -> Vec<(String, Value)> {
    vec![
        ("backend".to_owned(), json!({"action": "doctor"})),
        (
            "backend".to_owned(),
            json!({"action": "doctor", "options": {"verbose": true}}),
        ),
        (
            "backend".to_owned(),
            json!({"action": "doctor", "options": {"sections": ["lineage", "tmp"], "verbose": true}}),
        ),
        (
            "backend".to_owned(),
            json!({"action": "doctor", "options": {"sections": ["daemon", "other_daemons", "engine"], "verbose": true}}),
        ),
    ]
}

fn findings_of(test: &str, wear: bool, java: &str, mode: Option<&str>, wanted: &[&str]) {
    let mut harness = Harness::new(test);
    let wanted: Vec<String> = wanted.iter().map(|s| s.to_string()).collect();
    let rows = doctor_rows();
    let workspace = Seeded::new(harness.root.clone(), true, false, wear, java);
    harness.run_both(
        &workspace,
        move |session, _context| {
            let replies: Vec<Vec<u8>> = rows
                .iter()
                .map(|(tool, args)| session.ask(tool, args, false))
                .collect();
            let first = session.raw(&rows[0].0, &rows[0].1);
            let parsed: Value = serde_json::from_str(&reply_text(&first)).expect("doctor parses");
            let found: Vec<String> = parsed["findings"]
                .as_array()
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| row["id"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            for name in &wanted {
                assert!(found.contains(name), "{name} not in {found:?}");
            }
            let labels = rows
                .iter()
                .map(|(tool, args)| format!("{tool} {}", hy_test_harness::pyjson::py_dumps(args)))
                .collect();
            (labels, replies)
        },
        mode,
        "replies",
    );
}

#[test]
fn doctor_on_what_sessions_leave_behind() {
    witness_process_environment();
    findings_of(
        "doctor_on_what_sessions_leave_behind",
        true,
        "25.0.4.1",
        None,
        &[
            "lineage_torn_tail",
            "lineage_unfinished_candidates",
            "generation_retention",
            "backups_none",
            "tmp_leftovers",
            "daemon_dies_with_harness",
            "daemon_in_kill_on_close_job",
            "daemon_unhealthy",
        ],
    );
}

#[test]
fn doctor_on_an_old_jdk_with_a_good_one_to_discover() {
    witness_process_environment();
    findings_of(
        "doctor_on_an_old_jdk_with_a_good_one_to_discover",
        false,
        "21.0.2",
        None,
        &[],
    );
}

#[test]
fn jdk_too_old_is_not_reported_through_a_server_because_it_would_be_false() {
    witness_process_environment();
    let mut harness =
        Harness::new("jdk_too_old_is_not_reported_through_a_server_because_it_would_be_false");
    let workspace = Seeded::new(harness.root.clone(), true, false, false, "21.0.2");
    harness.run_both(
        &workspace,
        |session, _context| {
            let verbose =
                json!({"action": "doctor", "options": {"sections": ["jdk"], "verbose": true}});
            let reply = session.raw("backend", &verbose);
            let parsed: Value = serde_json::from_str(&reply_text(&reply)).expect("doctor parses");
            let found: Vec<String> = parsed["findings"]
                .as_array()
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| row["id"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            assert!(!found.contains(&"jdk_too_old".to_owned()), "{found:?}");
            let section = hy_test_harness::pyjson::py_dumps(&parsed["sections"]["jdk"]);
            assert!(
                !section.contains("21.0.2"),
                "the section names the JDK the daemon uses: {section}"
            );
            (
                vec!["doctor jdk".to_owned()],
                vec![session.ask("backend", &verbose, false)],
            )
        },
        None,
        "replies",
    );
}

#[test]
fn doctor_joins_a_running_daemon() {
    witness_process_environment();
    findings_of(
        "doctor_joins_a_running_daemon",
        false,
        "25.0.4.1",
        Some("ok"),
        &[
            "lane_starving",
            "lane_abandoned_holder",
            "clients_old_protocol",
        ],
    );
}

#[test]
fn doctor_on_a_suspect_daemon() {
    witness_process_environment();
    findings_of(
        "doctor_on_a_suspect_daemon",
        false,
        "25.0.4.1",
        Some("suspect"),
        &["daemon_suspect", "daemon_scheduler_lock"],
    );
}

#[test]
fn doctor_on_an_engine_without_health() {
    witness_process_environment();
    findings_of(
        "doctor_on_an_engine_without_health",
        false,
        "25.0.4.1",
        Some("no_health"),
        &[],
    );
}

#[test]
fn doctor_when_a_read_only_call_fails() {
    witness_process_environment();
    findings_of(
        "doctor_when_a_read_only_call_fails",
        false,
        "25.0.4.1",
        Some("health_fails"),
        &["daemon_call_failed"],
    );
}

#[test]
fn doctor_on_an_engine_older_than_hydra4() {
    witness_process_environment();
    findings_of(
        "doctor_on_an_engine_older_than_hydra4",
        false,
        "25.0.4.1",
        Some("old_engine"),
        &["engine_older_than_hydra4"],
    );
}

#[test]
fn install_finds_the_backend_ready() {
    witness_process_environment();
    let mut harness = Harness::new("install_finds_the_backend_ready");
    harness.run_both(
        &Seeded::new(harness.root.clone(), false, false, false, "25.0.4.1"),
        |session, _context| {
            let raw = session.raw("backend", &json!({"action": "install"}));
            let final_reply = session.job_to_the_end(&raw);
            (
                vec!["install".to_owned(), "final".to_owned()],
                vec![stable(&raw, true), final_reply],
            )
        },
        None,
        "replies",
    );
}

#[test]
fn start_and_cancel_in_one_session_needs_no_owner() {
    witness_process_environment();
    let mut harness = Harness::new("start_and_cancel_in_one_session_needs_no_owner");
    harness.run_both(
        &Seeded::new(harness.root.clone(), true, false, false, "25.0.4.1"),
        |session, context| {
            let raw = session.raw(
                "prepare",
                &json!({"exe": context.root.join("plain.exe").to_string_lossy(), "target": "gone"}),
            );
            let started: Value = serde_json::from_str(&reply_text(&raw)).expect("start parses");
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            loop {
                let probe = session.raw("job", &json!({"id": started["job_id"]}));
                let state: Value = serde_json::from_str(&reply_text(&probe)).expect("job parses");
                if state.get("engine_request").is_some() {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the import never started"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            let cancelled = session.ask(
                "job",
                &json!({"id": started["job_id"], "action": "cancel"}),
                true,
            );
            let final_reply = session.job_to_the_end(&raw);
            let record_reply = session.raw("job", &json!({"id": started["job_id"]}));
            let record: Value =
                serde_json::from_str(&reply_text(&record_reply)).expect("record parses");
            assert_eq!(
                (
                    "cancelled",
                    "analysis cancelled; the engine discarded the unsaved import"
                ),
                (
                    record["state"].as_str().unwrap_or(""),
                    record["error"].as_str().unwrap_or("")
                ),
                "{record}"
            );
            let commands: Vec<String> = context
                .requests
                .as_ref()
                .map(|requests| {
                    requests
                        .lock()
                        .unwrap()
                        .iter()
                        .filter_map(|row| row["cmd"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            assert!(commands.iter().any(|c| c == "cancel"), "{commands:?}");
            let nothing = session.ask(
                "backend",
                &json!({"action": "backups", "options": {"target": "gone"}}),
                false,
            );
            (
                vec![
                    "cancel".to_owned(),
                    "final".to_owned(),
                    "nothing registered".to_owned(),
                ],
                vec![cancelled, final_reply, nothing],
            )
        },
        Some("hold"),
        "replies",
    );
}

#[test]
fn adopt_launching_a_stub_java_needs_no_python() {
    witness_process_environment();
    // no recording; the two servers do not take the same route, so only the refusal shape is checked
    let root = fresh_root("adopt_launching_a_stub_java_needs_no_python");
    let workspace = Seeded::new(root.clone(), true, false, false, "25.0.4.1");
    workspace.rebuild(
        &mut hy_test_harness::recordings::Recording::new(
            "test_mcp_differential_orch",
            "OrchDifferential.test_no_engine_installed",
        )
        .expect("recording"),
    );
    let env = workspace.environment();
    let mut server = native_host(&env, &root);
    let reply = {
        let mut session = Session::new(&mut server);
        let raw = session.raw(
            "prepare",
            &json!({"action": "adopt", "path": root.join("broken.json").to_string_lossy()}),
        );
        reply_text(&raw)
    };
    drop(server);
    let pattern = regex::Regex::new(r#"^OSError: .*\(os error [0-9]+\)|Hydra engine did not start: the daemon exited with code"#).unwrap();
    assert!(pattern.is_match(&reply), "{reply}");
}
