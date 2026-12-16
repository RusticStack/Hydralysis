//! `tests/engine_world.py` ported: a prepared target on the real engine, driven through
//! `hydralysis.exe` only — the shared world of the real-engine modules (engine_real_native,
//! engine_scripts, engine_export, engine_options). Integration-gated exactly as python's:
//! HYDRALYSIS_INTEGRATION_ENGINE names a Hydra install and HYDRALYSIS_INTEGRATION_CLIENT its
//! `ghidra_session.py`.
#![allow(dead_code)]

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "engine_prepare_world.rs"]
mod prepare_world;
use prepare_world::*;

#[allow(unused_imports)]
pub use prepare_world::{env_var, py_truthy};

pub fn engine_dir() -> Option<String> {
    env_var("INTEGRATION_ENGINE")
}

pub fn client_path() -> Option<String> {
    env_var("INTEGRATION_CLIENT")
}

pub fn target_binary() -> String {
    env_var("INTEGRATION_BINARY")
        .unwrap_or_else(|| system32().join("whoami.exe").to_string_lossy().into_owned())
}

pub fn fixtures_dir() -> Option<String> {
    env_var("INTEGRATION_FIXTURES")
}

/// python's READY: the executable exists, ENGINE and CLIENT name a real install.
pub fn ready() -> bool {
    hy_test_harness::host::exe_path().is_some()
        && engine_dir().is_some()
        && client_path().is_some()
        && Path::new(&engine_dir().unwrap_or_default()).is_dir()
        && Path::new(&client_path().unwrap_or_default()).is_file()
}

pub fn skip_unless_real() -> bool {
    if !ready() {
        eprintln!("set HYDRALYSIS_INTEGRATION_ENGINE and HYDRALYSIS_INTEGRATION_CLIENT (a real Hydra install); skipping");
        return true;
    }
    false
}

pub const ACTIVE: [&str; 4] = ["queued", "starting", "running", "cancelling"];

/// python's Refused: a tool answer with isError; the text is the refusal, payload its JSON object.
#[derive(Debug)]
pub struct Refused(pub String);

impl Refused {
    pub fn payload(&self) -> Value {
        let start = self.0.find('{');
        match start {
            Some(at) => serde_json::from_str(&self.0[at..]).unwrap_or(json!({})),
            None => json!({}),
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// engine_world.Host: one `hydralysis.exe mcp`, as one agent sees it. Unlike prepare_world.Agent,
/// a refusal RAISES (isError answers come back as Err(Refused)).
pub struct Host {
    pub server: hy_test_harness::host::Pipe,
    pub next: i64,
}

impl Host {
    pub fn spawn(
        env: &std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString>,
        cwd: &Path,
    ) -> Option<Self> {
        let exe = hy_test_harness::host::exe_path()?;
        let mut server = hy_test_harness::host::Pipe::spawn(&exe, &["mcp"], Some(env), cwd).ok()?;
        server
            .ask(hy_test_harness::host::INITIALIZE, Duration::from_secs(60))
            .ok()?;
        Some(Self { server, next: 1 })
    }

    pub fn tool(
        &mut self,
        name: &str,
        arguments: &Value,
        timeout: Duration,
    ) -> Result<String, Refused> {
        self.next += 1;
        let line = hy_test_harness::host::request_line(self.next, name, Some(arguments), false);
        let reply = self
            .server
            .ask(&line, timeout)
            .expect("the server answers")
            .expect("the server closed");
        let reply: Value = serde_json::from_slice(&reply).unwrap_or(json!({}));
        let result = &reply["result"];
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(Refused(text));
        }
        Ok(text)
    }

    pub fn record(
        &mut self,
        name: &str,
        arguments: &Value,
        timeout: Duration,
    ) -> Result<Value, Refused> {
        let text = self.tool(name, arguments, timeout)?;
        serde_json::from_str(&text)
            .map_err(|_| Refused(format!("not a record: {}", &text[..text.len().min(1500)])))
    }

    pub fn close(&mut self) {
        self.server.close();
    }
}

/// python's tree_hash: every file's relative path and bytes, in path order, without what is state
/// of the engine or of a lock, and with a fork sidecar's lifecycle `state` left out.
pub fn tree_hash(folder: &Path) -> String {
    use sha2::Digest;
    const EXCLUDED: [&str; 4] = [
        "MANIFEST.json",
        "SEALED.json",
        "projectState",
        "backup.json",
    ];
    let mut digest = sha2::Sha256::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in walkdir(folder) {
        if entry.is_file() {
            paths.push(entry);
        }
    }
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if EXCLUDED.contains(&name.as_str()) || name.ends_with(".lock") || name.ends_with(".lock~")
        {
            continue;
        }
        let mut body = std::fs::read(&path).unwrap_or_default();
        if name.ends_with(".fork.json") {
            if let Ok(Value::Object(mut stripped)) = serde_json::from_slice::<Value>(&body) {
                stripped.shift_remove("state");
                body =
                    hy_test_harness::pyjson::py_dumps_sorted(&Value::Object(stripped)).into_bytes();
            }
        }
        let relative = path
            .strip_prefix(folder)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        digest.update(relative.as_bytes());
        digest.update(b"\0");
        digest.update(sha2::Sha256::digest(&body));
    }
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn walkdir(folder: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walkdir(&path));
            } else {
                out.push(path);
            }
        }
    }
    out
}

/// python's data_section_address: the VA of the first initialised non-code section of a PE.
pub fn data_section_address(exe: &Path) -> String {
    let data = std::fs::read(exe).unwrap();
    let header = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(data[header + 6..header + 8].try_into().unwrap()) as usize;
    let optional_size =
        u16::from_le_bytes(data[header + 20..header + 22].try_into().unwrap()) as usize;
    let optional = header + 24;
    let magic = u16::from_le_bytes(data[optional..optional + 2].try_into().unwrap());
    let base = if magic == 0x20B {
        u64::from_le_bytes(data[optional + 24..optional + 32].try_into().unwrap())
    } else {
        u32::from_le_bytes(data[optional + 28..optional + 32].try_into().unwrap()) as u64
    };
    for index in 0..count {
        let at = optional + optional_size + 40 * index;
        let address = u32::from_le_bytes(data[at + 12..at + 16].try_into().unwrap()) as u64;
        let raw_size = u32::from_le_bytes(data[at + 16..at + 20].try_into().unwrap()) as u64;
        let characteristics = u32::from_le_bytes(data[at + 36..at + 40].try_into().unwrap());
        if characteristics & 0x20000000 == 0 && raw_size > 0 {
            return format!("{:#x}", base + address);
        }
    }
    panic!("{} has no initialised data section", exe.display())
}

/// python's entry_bytes: COUNT bytes of the file image at VA, as `AA BB CC`.
pub fn entry_bytes(exe: &Path, va: u64, count: usize) -> String {
    let data = std::fs::read(exe).unwrap();
    let header = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    let sections = u16::from_le_bytes(data[header + 6..header + 8].try_into().unwrap()) as usize;
    let optional_size =
        u16::from_le_bytes(data[header + 20..header + 22].try_into().unwrap()) as usize;
    let optional = header + 24;
    let magic = u16::from_le_bytes(data[optional..optional + 2].try_into().unwrap());
    let base = if magic == 0x20B {
        u64::from_le_bytes(data[optional + 24..optional + 32].try_into().unwrap())
    } else {
        u32::from_le_bytes(data[optional + 28..optional + 32].try_into().unwrap()) as u64
    };
    let rva = va - base;
    for index in 0..sections {
        let at = optional + optional_size + 40 * index;
        let size = u32::from_le_bytes(data[at + 8..at + 12].try_into().unwrap()) as u64;
        let address = u32::from_le_bytes(data[at + 12..at + 16].try_into().unwrap()) as u64;
        let raw_size = u32::from_le_bytes(data[at + 16..at + 20].try_into().unwrap()) as u64;
        let raw = u32::from_le_bytes(data[at + 20..at + 24].try_into().unwrap()) as u64;
        if address <= rva && rva < address + size.max(raw_size) {
            let offset = (raw + rva - address) as usize;
            return data[offset..offset + count]
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
        }
    }
    panic!("VA {va:#x} is in no section")
}

/// python's World: SOURCE prepared once as TARGET under a data root of its own.
pub struct World {
    pub root: PathBuf,
    pub target: String,
    pub exe: PathBuf,
    pub data: PathBuf,
    pub settings: Value,
    pub config: PathBuf,
    pub hosts: Vec<usize>,
    pub main: Host,
    pub prepared: Value,
    pub work_name: String,
}

impl World {
    pub fn new(source: &Path, label: &str, target: &str, extra_settings: Value) -> Option<Self> {
        // One folder per world: the tests of a binary run in one process, so the pid alone is shared between them.
        static WORLDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let serial = WORLDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("hyworld-{label}-{}-{serial}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let exe = root.join(format!(
            "fixture{}",
            source
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default()
        ));
        std::fs::copy(source, &exe).unwrap();
        let data = root.join("data");
        let mut settings = json!({
            "root": data.to_string_lossy(),
            "hydra_dir": engine_dir().unwrap_or_default(),
            "hydra_client": client_path().unwrap_or_default(),
            "hydra_idle_s": 900,
        });
        if env_var("INTEGRATION_UNPINNED").is_some() && env_var("INTEGRATION_PINNED").is_none() {
            settings["hydra_allow_unpinned"] = json!(true);
        }
        let java = env_var("INTEGRATION_JAVA").or_else(|| std::env::var("JAVA_HOME").ok());
        if let Some(java) = java {
            settings["java_home"] = json!(java.trim_end_matches(['\\', '/']));
        }
        if let (Value::Object(target_map), Value::Object(extra)) = (&mut settings, &extra_settings)
        {
            for (key, value) in extra {
                target_map.insert(key.clone(), value.clone());
            }
        }
        let config = root.join("config.json");
        std::fs::write(
            &config,
            hy_test_harness::pyjson::py_dumps_indent(&settings, 2),
        )
        .unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        let env = environment_of(&root, &data, &config);
        let mut main = Host::spawn(&env, &root)?;
        let job = main
            .record(
                "prepare",
                &json!({"exe": exe.to_string_lossy(), "target": target}),
                Duration::from_secs(600),
            )
            .unwrap_or_else(|refused| panic!("prepare was refused: {refused}"));
        let prepared = until_ended(&mut main, job["job_id"].as_str().unwrap_or(""), 900.0, None);
        if prepared["state"] != json!("done") {
            panic!(
                "prepare did not finish: {}",
                &serde_json::to_string(&prepared).unwrap_or_default()
                    [..3000.min(serde_json::to_string(&prepared).unwrap_or_default().len())]
            );
        }
        Some(Self {
            work_name: label.to_string(),
            root,
            target: target.to_string(),
            exe,
            data,
            settings,
            config,
            hosts: Vec::new(),
            main,
            prepared,
        })
    }

    /// python's write_config: the settings record, indent 2, back at CONFIG.
    pub fn write_config(&self) {
        std::fs::write(
            &self.config,
            hy_test_harness::pyjson::py_dumps_indent(&self.settings, 2),
        )
        .unwrap();
    }

    pub fn environment(
        &self,
    ) -> std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> {
        environment_of(&self.root, &self.data, &self.config)
    }

    pub fn host(&mut self) -> Host {
        Host::spawn(&self.environment(), &self.root).expect("the exe exists")
    }

    /// python's ask: a ghidra_query record; `fields` carries limit/cursor/contains verbatim, options
    /// when it is not None.
    pub fn ask(
        &mut self,
        action: &str,
        address: &str,
        target: Option<&str>,
        timeout_s: i64,
        fields: Value,
    ) -> Value {
        let mut arguments = json!({"target": target.unwrap_or(&self.target), "action": action, "timeout_s": timeout_s});
        if !address.is_empty() {
            arguments["address"] = json!(address);
        }
        for key in ["limit", "cursor", "contains"] {
            if let Some(value) = fields.get(key) {
                arguments[key] = value.clone();
            }
        }
        if let Some(options) = fields
            .get("options")
            .cloned()
            .filter(|options| !options.is_null())
        {
            arguments["options"] = options;
        }
        self.main
            .record("ghidra_query", &arguments, Duration::from_secs(600))
            .expect("the query answers")
    }

    /// python's ask(host=...) form: the same query through another host.
    pub fn ask_on(
        &mut self,
        host: &mut Host,
        action: &str,
        address: &str,
        target: Option<&str>,
        timeout_s: i64,
        fields: Value,
    ) -> Value {
        let mut arguments = json!({"target": target.unwrap_or(&self.target), "action": action, "timeout_s": timeout_s});
        if !address.is_empty() {
            arguments["address"] = json!(address);
        }
        for key in ["limit", "cursor", "contains"] {
            if let Some(value) = fields.get(key) {
                arguments[key] = value.clone();
            }
        }
        if let Some(options) = fields
            .get("options")
            .cloned()
            .filter(|options| !options.is_null())
        {
            arguments["options"] = options;
        }
        host.record("ghidra_query", &arguments, Duration::from_secs(600))
            .expect("the query answers")
    }

    pub fn revision(&mut self, view: &str) -> i64 {
        let options = if view.is_empty() {
            json!({})
        } else {
            json!({"view": view})
        };
        self.ask("status", "", None, 300, json!({"options": options}))["view_revision"]
            .as_i64()
            .unwrap_or(0)
    }

    pub fn edit(&mut self, address: &str, view: &str, mut options: Value) -> Value {
        let revision = self.revision(view);
        if let Value::Object(map) = &mut options {
            map.insert("source".to_string(), json!("integration test"));
            map.insert("expect_revision".to_string(), json!(revision));
            if !view.is_empty() {
                map.insert("view".to_string(), json!(view));
            }
        }
        self.ask("type_edit", address, None, 300, json!({"options": options}))
    }

    pub fn engine(&self) -> hy_test_harness::engineclient::Engine {
        make_engine(&self.settings)
    }

    pub fn project_folder(&self) -> PathBuf {
        Path::new(self.prepared["project"]["gpr"].as_str().unwrap_or(""))
            .parent()
            .unwrap_or(Path::new(""))
            .to_path_buf()
    }

    pub fn close(mut self) {
        let _ = self.main.tool(
            "backend",
            &json!({"action": "stop", "force": true}),
            Duration::from_secs(180),
        );
        self.main.close();
        // a daemon that ignored the stop is killed through the engine's own client, as python does
        if engine_session(&self.settings).is_ok() {
            kill_daemon(&self.settings);
        }
        std::thread::sleep(Duration::from_secs(1));
        make_writable_and_remove(&self.root);
    }
}

pub fn environment_of(
    root: &Path,
    data: &Path,
    config: &Path,
) -> std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> {
    let mut env = std::collections::BTreeMap::new();
    for (key, value) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_uppercase();
        if !upper.starts_with("HYDRALYSIS_") && !upper.starts_with("RUSTICRE_") {
            env.insert(key, value);
        }
    }
    let home = root.join("home");
    env.insert("HYDRALYSIS_ROOT".into(), data.as_os_str().to_os_string());
    env.insert(
        "HYDRALYSIS_CONFIG".into(),
        config.as_os_str().to_os_string(),
    );
    env.insert("APPDATA".into(), home.clone().into_os_string());
    env.insert("LOCALAPPDATA".into(), home.into_os_string());
    env
}

/// python's until_ended: poll the job until its state leaves ACTIVE.
pub fn until_ended(host: &mut Host, job_id: &str, timeout_s: f64, _other: Option<()>) -> Value {
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s);
    loop {
        let status = host
            .record("job", &json!({"id": job_id}), Duration::from_secs(600))
            .expect("job answers");
        let state = status["state"].as_str().unwrap_or("");
        if !ACTIVE.contains(&state) {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "still {}: {}",
            state,
            serde_json::to_string(&status).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `module.Daemon(ENGINE, state_dir, "rusticre").kill()` — the last-ditch daemon stop of the close:
/// a `kill` command on the daemon's own endpoint.
pub fn kill_daemon(settings: &Value) {
    if let Ok(mut session) = engine_session(settings) {
        let _ = session.call("kill", json!({}));
    }
    let _ = settings;
}

fn make_writable_and_remove(root: &Path) {
    // a backup's files are read-only (the executable seals them): writable again before removal
    for path in walkdir(root) {
        if let Ok(metadata) = std::fs::metadata(&path) {
            let mut permissions = metadata.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            {
                permissions.set_readonly(false);
            }
            let _ = std::fs::set_permissions(&path, permissions);
        }
    }
    let _ = std::fs::remove_dir_all(root);
}
