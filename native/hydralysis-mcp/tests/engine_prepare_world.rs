//! `tests/test_engine_prepare_native.py`'s shared machinery, ported: a data root of its own with a
//! real engine behind it, agents as MCP server processes, and the engine's own wire client for what
//! the test asks the daemon itself. Integration-gated: every suite here skips without real engines.
//!
//! Shared by `engine_prepare_native.rs` and the other real-engine suites through `#[path]`, exactly
//! as python's cross-file imports shared it.
#![allow(dead_code)]

use hy_test_harness::engineclient::Engine;
use hy_test_harness::host::{exe_path, request_line, Pipe, INITIALIZE};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub fn env_var(name: &str) -> Option<String> {
    std::env::var(format!("HYDRALYSIS_{name}"))
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var(format!("RUSTICRE_{name}"))
                .ok()
                .filter(|v| !v.is_empty())
        })
}

/// python: os.environ.get("SystemRoot", r"C:\Windows") / "System32"
pub fn system32() -> PathBuf {
    Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string()))
        .join("System32")
}

pub fn new_engine() -> PathBuf {
    PathBuf::from(env_var("ORCH_ENGINE").unwrap_or_else(|| {
        r"C:\dev-overflow\hydra-engines\h8-launcher\ghidra_12.3_DEV".to_string()
    }))
}

pub fn quick_exe() -> PathBuf {
    system32().join("where.exe")
}

pub fn slow_exe() -> PathBuf {
    system32().join("kernel32.dll")
}

pub const CLIENT_SUFFIX: &str = "Ghidra/Features/HeadlessSession/support/ghidra_session.py";

/// python's needs_engines: NEW and OLD are dirs, QUICK and SLOW files, and HYDRALYSIS_ORCH_REAL set.
pub fn have_engines() -> bool {
    new_engine().is_dir()
        && old_engine_dir().is_dir()
        && quick_exe().is_file()
        && slow_exe().is_file()
        && std::env::var("HYDRALYSIS_ORCH_REAL").is_ok()
}

pub fn old_engine_dir() -> PathBuf {
    PathBuf::from(
        env_var("ORCH_OLD_ENGINE")
            .unwrap_or_else(|| r"C:\dev-overflow\hydra-engines\h7-jvm\ghidra_12.3_DEV".to_string()),
    )
}

#[macro_export]
macro_rules! skip_unless_engines {
    () => {
        if !$crate::have_engines() {
            eprintln!("set HYDRALYSIS_ORCH_REAL: these start real daemons; skipping");
            return;
        }
    };
}

/// python truthiness of a JSON value: null, false, 0, "", [] and {} are falsy.
pub fn py_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(rows) => !rows.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// `testlib.INSTANCE` — the engine instance pin.
pub fn instance() -> String {
    hy_test_harness::testlib::instance()
}

/// `test_engine_prepare_native.state_dir`.
pub fn state_dir(settings: &Value) -> PathBuf {
    Path::new(settings["root"].as_str().unwrap_or(""))
        .join("hydra")
        .join("state")
}

/// `engine_session`: a connection of the engine's client protocol to the running daemon of the
/// settings' root (it starts none).
pub fn engine_session(
    settings: &Value,
) -> Result<hy_test_harness::engineclient::SocketSession, hy_test_harness::engineclient::SessionError>
{
    hy_test_harness::engineclient::SocketSession::connect(
        &state_dir(settings).join(format!("{}.json", instance())),
        "hydralysis-tests",
        "tests",
    )
}

pub fn make_engine(settings: &Value) -> Engine {
    Engine::new(settings.clone(), &instance())
}

/// python's Agent: one MCP server, as one agent sees it.
pub struct Agent {
    pub server: Pipe,
    pub next: i64,
}

impl Agent {
    pub fn spawn(
        env: &std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString>,
        cwd: &Path,
    ) -> Option<Self> {
        let exe = exe_path()?;
        let mut server = Pipe::spawn(&exe, &["mcp"], Some(env), cwd).ok()?;
        server.ask(INITIALIZE, Duration::from_secs(60)).ok()?;
        Some(Self { server, next: 1 })
    }

    /// `agent.call`: the text of the answer's first content part; panic-free transcription — python
    /// asserts the reply is not None inside.
    pub fn call(&mut self, tool: &str, arguments: &Value) -> String {
        self.next += 1;
        let line = request_line(self.next, tool, Some(arguments), false);
        let reply = self
            .server
            .ask(&line, Duration::from_secs(300))
            .expect("the server answers")
            .expect("the server closed");
        let reply: Value = serde_json::from_slice(&reply).unwrap_or(json!({}));
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    pub fn record(&mut self, tool: &str, arguments: &Value) -> Value {
        let text = self.call(tool, arguments);
        serde_json::from_str(&text)
            .unwrap_or_else(|_| panic!("not a record: {}", &text[..text.len().min(1500)]))
    }

    pub fn until_ended(&mut self, job_id: &str, timeout_s: f64) -> Value {
        let deadline = Instant::now() + Duration::from_secs_f64(timeout_s);
        loop {
            let status = self.record("job", &json!({"id": job_id}));
            let state = status["state"].as_str().unwrap_or("");
            if !matches!(state, "queued" | "running" | "cancelling" | "starting") {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "still {}: {}",
                state,
                &serde_json::to_string(&status).unwrap_or_default()
                    [..1500.min(serde_json::to_string(&status).unwrap_or_default().len())]
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// `mid_import`: a prepare of EXE, waited on until the engine says the import is running.
    pub fn mid_import(&mut self, root: &Root, exe: &Path, target: &str) -> Value {
        let job = self.record(
            "prepare",
            &json!({"exe": exe.to_string_lossy(), "target": target}),
        );
        let deadline = Instant::now() + Duration::from_secs(300);
        while Instant::now() < deadline {
            let status = self.record("job", &json!({"id": job["job_id"]}));
            let state = status["state"].as_str().unwrap_or("").to_string();
            assert!(
                !matches!(state.as_str(), "done" | "failed" | "blocked"),
                "{}",
                &serde_json::to_string(&status).unwrap_or_default()
                    [..1500.min(serde_json::to_string(&status).unwrap_or_default().len())]
            );
            if status.get("engine_request").is_some_and(|v| !v.is_null()) {
                if let Ok(answer) = make_engine(&root.settings).call("status", json!({})) {
                    if py_truthy(&answer["imports"]["running"]) {
                        let mut out = status.clone();
                        out["owner_token"] = job["owner_token"].clone();
                        return out;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("the import never started")
    }

    pub fn close(&mut self) {
        self.server.close();
    }
}

/// python's Root: a data root of its own, its config, and the servers that use it.
pub struct Root {
    pub temp: PathBuf,
    pub settings: Value,
    pub data: PathBuf,
}

impl Root {
    pub fn new(engine: &Path) -> Self {
        let temp = std::env::temp_dir().join(format!("hyorch-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let client = env_var("ORCH_CLIENT")
            .unwrap_or_else(|| engine.join(CLIENT_SUFFIX).to_string_lossy().into_owned());
        let mut settings = json!({"hydra_dir": engine.to_string_lossy(), "hydra_client": client, "hydra_idle_s": 900});
        if env_var("INTEGRATION_PINNED").is_none() {
            settings["hydra_allow_unpinned"] = json!(true);
        }
        if let Ok(java) = std::env::var("JAVA_HOME") {
            settings["java_home"] = json!(java.trim_end_matches(['\\', '/']));
        }
        // python writes the config before adding root: the file on disk has no root key
        std::fs::write(
            temp.join("config.json"),
            hy_test_harness::pyjson::py_dumps(&settings),
        )
        .unwrap();
        let data = temp.join("data");
        settings["root"] = json!(data.to_string_lossy());
        std::fs::create_dir_all(temp.join("home")).unwrap();
        Self {
            temp,
            settings,
            data,
        }
    }

    pub fn root(&self) -> &Path {
        &self.temp
    }

    pub fn environment(
        &self,
    ) -> std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> {
        let mut env = std::collections::BTreeMap::new();
        for (key, value) in std::env::vars_os() {
            let upper = key.to_string_lossy().to_uppercase();
            if !upper.starts_with("HYDRALYSIS_") && !upper.starts_with("RUSTICRE_") {
                env.insert(key, value);
            }
        }
        let home = self.temp.join("home");
        env.insert("HYDRALYSIS_ROOT".into(), self.data.clone().into_os_string());
        env.insert(
            "HYDRALYSIS_CONFIG".into(),
            self.temp.join("config.json").into_os_string(),
        );
        env.insert("APPDATA".into(), home.clone().into_os_string());
        env.insert("LOCALAPPDATA".into(), home.into_os_string());
        env
    }

    pub fn host(&self) -> Agent {
        Agent::spawn(&self.environment(), &self.temp).expect("the exe exists")
    }

    pub fn engine(&self) -> Engine {
        make_engine(&self.settings)
    }

    pub fn programs_of(&self, digest: &str) -> Vec<Value> {
        let listed = self
            .engine()
            .call("programs", json!({}))
            .ok()
            .and_then(|answer| answer.get("programs").cloned())
            .filter(|v| !v.is_null())
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        listed
            .into_iter()
            .filter(|item| item["sha256"].as_str().unwrap_or("").to_lowercase() == digest)
            .collect()
    }

    pub fn drained(&self, timeout_s: f64) {
        let deadline = Instant::now() + Duration::from_secs_f64(timeout_s);
        while Instant::now() < deadline {
            if let Ok(status) = self.engine().call("status", json!({})) {
                let imports = &status["imports"];
                if !py_truthy(&imports["running"]) && !py_truthy(&imports["queue"]) {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        panic!("the import gate did not drain")
    }

    pub fn imports_finished(&self) -> i64 {
        self.engine().call("status", json!({})).unwrap_or(json!({}))["imports"]["history"]["count"]
            .as_i64()
            .unwrap_or(0)
    }

    /// python's Root.close: a fresh host stops the daemon with force, then the tree is removed.
    pub fn close(&self) {
        let mut agent = self.host();
        agent.call("backend", &json!({"action": "stop", "force": true}));
        agent.close();
        let _ = std::fs::remove_dir_all(&self.temp);
    }
}
