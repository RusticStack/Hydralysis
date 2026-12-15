//! `tests/test_cold_session_native.py` ported: a whole agent session on the Rust host, from a cold
//! start with no daemon, starts no Python — prepare, job, backend, ghidra_query, ghidra_run, trace
//! and runtime, against a real engine. Integration-gated exactly as the python original.

#[path = "engine_prepare_world.rs"]
mod prepare;
use prepare::*;

#[path = "runtime_world.rs"]
mod runtime;
use runtime::{descendants, hy_fixture, MARKER};

use hy_test_harness::workspace::{end_process, is_process};
use serde_json::{json, Value};
use std::path::Path;

const PYTHON_NAMES: [&str; 3] = ["python.exe", "pythonw.exe", "py.exe"];

const SCRIPT: &str = "// a fixture of test_cold_session_native\nimport ghidra.app.script.GhidraScript;\npublic class Hello extends GhidraScript {\n    public void run() throws Exception { println(\"hello from a script\"); }\n}\n";

/// `read_json`: a sealed record of the executable (`hy_core::sealed`), its seal taken off.
fn read_json(path: &Path) -> Value {
    let mut value: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
        .unwrap_or(json!({}));
    if let Value::Object(map) = &mut value {
        map.remove("seal");
    }
    value
}

/// `write_json`: VALUE as a sealed record, as the executable writes one: the SHA-256 of its canonical
/// form under `seal`, the previous version kept as `<file>.bak`, the file replaced whole.
fn write_json(path: &Path, value: &Value) {
    use sha2::Digest;
    let canonical = hy_test_harness::pyjson::py_dumps_canonical_utf8(value);
    let digest = sha2::Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut sealed = value.clone();
    sealed["seal"] = json!({"algo": "sha256", "value": digest});
    let payload = hy_test_harness::pyjson::py_dumps_indent(&sealed, 2).into_bytes();
    let backup = path.with_file_name(format!(
        "{}.bak",
        path.file_name().unwrap().to_string_lossy()
    ));
    if path.is_file() {
        std::fs::write(&backup, std::fs::read(path).unwrap_or_default()).unwrap();
    }
    let temp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().unwrap().to_string_lossy()
    ));
    std::fs::write(&temp, payload).unwrap();
    std::fs::rename(&temp, path).unwrap();
}

struct Cold {
    world: Root,
    agent: Agent,
}

impl Cold {
    fn new() -> Self {
        let world = Root::new(&new_engine());
        let agent = world.host();
        Self { world, agent }
    }

    fn no_python(&self, label: &str) {
        let names: std::collections::HashSet<String> = descendants(self.agent.server.pid())
            .iter()
            .map(|n| n.to_lowercase())
            .collect();
        assert!(
            !PYTHON_NAMES.iter().any(|p| names.contains(*p)),
            "{label} started {names:?}"
        );
    }

    fn ask(&mut self, tool: &str, arguments: &Value) -> String {
        let text = self.agent.call(tool, arguments);
        assert!(
            !text
                .to_lowercase()
                .contains("cannot start the python worker"),
            "{tool} {arguments}"
        );
        self.no_python(&format!("{tool} {arguments}"));
        text
    }

    fn prepared(&mut self, target: &str) {
        let job: Value = serde_json::from_str(&self.ask(
            "prepare",
            &json!({"exe": quick_exe().to_string_lossy(), "target": target}),
        ))
        .unwrap_or(json!({}));
        let ended = self
            .agent
            .until_ended(job["job_id"].as_str().unwrap_or(""), 600.0);
        assert_eq!(
            ended["state"],
            json!("done"),
            "{}",
            serde_json::to_string(&ended).unwrap_or_default()
        );
        self.no_python("the prepare job");
        // the prepared target gets a scripts folder, as a user's configuration gives it
        let scripts = self.world.root().join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(scripts.join("Hello.java"), SCRIPT).unwrap();
        let path = self.world.data.join("targets.json");
        let mut record = read_json(&path);
        record["targets"][target]["scripts"] = json!(scripts.to_string_lossy());
        write_json(&path, &record);
    }

    fn stop_daemon(&mut self) {
        assert!(self
            .ask("backend", &json!({"action": "stop", "force": true}))
            .to_lowercase()
            .contains("true"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            let status = self.ask("backend", &json!({"action": "status"}));
            let tail = status.split("\"daemon\"").last().unwrap_or_default();
            if !tail[..tail.len().min(40)].contains("running") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    fn close(mut self) {
        self.agent.close();
        self.world.close();
    }
}

fn skip() -> bool {
    if hy_test_harness::host::exe_path().is_none() || !have_engines() {
        eprintln!("set HYDRALYSIS_ORCH_REAL: these start real daemons; skipping");
        return true;
    }
    false
}

#[test]
fn a_whole_session_starts_no_python() {
    if skip() {
        return;
    }
    let mut cold = Cold::new();
    assert!(cold
        .ask("backend", &json!({"action": "inspect"}))
        .to_lowercase()
        .contains("hydra"));
    cold.ask("backend", &json!({"action": "status"}));
    cold.ask("backend", &json!({"action": "doctor"}));
    cold.prepared("quick");
    let listed: Value = serde_json::from_str(&cold.ask("job", &json!({}))).unwrap_or(json!(null));
    assert!(py_truthy(&listed));
    assert_eq!(
        serde_json::from_str::<Value>(&cold.ask("job", &json!({"options": {"kind": "commit"}})))
            .unwrap_or(json!({}))["jobs"],
        json!([])
    );
    let status: Value = serde_json::from_str(&cold.ask(
        "ghidra_query",
        &json!({"target": "quick", "action": "status"}),
    ))
    .unwrap_or(json!({}));
    assert_eq!(status["target"]["name"], json!("quick"));
    let found: Value = serde_json::from_str(&cold.ask(
        "ghidra_query",
        &json!({"target": "quick", "action": "functions", "limit": 3}),
    ))
    .unwrap_or(json!({}));
    let first = found["functions"][0]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    for action in [
        "function",
        "xrefs",
        "blocks",
        "pcode",
        "variables",
        "dossier",
    ] {
        let reply = cold.ask(
            "ghidra_query",
            &json!({"target": "quick", "action": action, "address": first, "limit": 3}),
        );
        assert!(
            !regex::Regex::new(r"^[A-Za-z]*Error: ")
                .unwrap()
                .is_match(&reply),
            "{action}"
        );
    }
    cold.ask(
        "ghidra_query",
        &json!({"target": "quick", "action": "types", "limit": 3}),
    );
    let decompiled = cold.ask(
        "ghidra_query",
        &json!({"target": "quick", "address": first}),
    );
    assert!(!decompiled.is_empty());
    let ran = cold.ask("ghidra_run", &json!({"target": "quick", "script": "Hello"}));
    assert!(ran.contains("hello from a script"), "{ran}");
    // the trace tool and the runtime tool on the marked fixture
    assert!(!cold.ask("trace", &json!({"action": "status"})).is_empty());
    let marked = cold.world.root().join("fixture.exe");
    let mut fixture_bytes = std::fs::read(hy_fixture()).unwrap();
    fixture_bytes.extend_from_slice(MARKER);
    std::fs::write(&marked, &fixture_bytes).unwrap();
    use sha2::Digest;
    let digest = sha2::Sha256::digest(&fixture_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let started: Value = serde_json::from_str(&cold.ask(
        "runtime",
        &json!({"action": "spawn", "options": {"exe": marked.to_string_lossy(), "sha256": digest, "argv": ["hits", "1", cold.world.root().join("never").to_string_lossy()]}}),
    ))
    .unwrap_or(json!({}));
    let session = started["session"].as_str().unwrap_or_default().to_string();
    let owner = started["owner"].clone();
    let state = read_json(
        &cold
            .world
            .data
            .join("runtime-sessions")
            .join(&session)
            .join("state.json"),
    );
    let target = (
        state["pid"].as_u64().unwrap_or(0) as u32,
        state["target_created_ms"].as_i64().unwrap_or(0),
    );
    cold.ask(
        "runtime",
        &json!({"action": "status", "options": {"session": session}}),
    );
    cold.ask("runtime", &json!({"action": "detach", "options": {"session": session, "owner": owner, "force_tainted": true}}));
    // A detach leaves the target running, so the test ends what it spawned. A running image cannot be
    // deleted on Windows, so the unlink also proves no other process was left running from it.
    end_process(target.0, target.1);
    assert!(
        !is_process(target.0, target.1),
        "the fixture outlived the session"
    );
    let _ = std::fs::remove_file(&marked);
    cold.ask(
        "ghidra_query",
        &json!({"target": "quick", "action": "stop"}),
    );
    cold.close();
}

#[test]
fn each_engine_path_starts_the_daemon_itself() {
    if skip() {
        return;
    }
    let mut cold = Cold::new();
    cold.prepared("quick");
    let calls = [
        (
            "ghidra_query",
            json!({"target": "quick", "action": "functions", "limit": 1}),
        ),
        ("ghidra_run", json!({"target": "quick", "script": "Hello"})),
        ("trace", json!({"action": "status"})),
    ];
    for (tool, arguments) in calls {
        cold.stop_daemon();
        cold.agent.close();
        cold.agent = cold.world.host();
        cold.ask(tool, &arguments);
        cold.ask(
            "ghidra_query",
            &json!({"target": "quick", "action": "functions", "limit": 1}),
        );
        let status: Value =
            serde_json::from_str(&cold.ask("backend", &json!({"action": "status"})))
                .unwrap_or(json!({}));
        assert!(py_truthy(&status));
    }
    cold.close();
}
