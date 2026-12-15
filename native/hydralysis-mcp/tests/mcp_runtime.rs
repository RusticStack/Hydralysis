//! `tests/test_mcp_runtime.py` ported 1:1: the `runtime` tool of `hydralysis.exe mcp` against the
//! real fixture and the native agent — explicit behavioral assertions, Windows-only. Python shares
//! one server per class for speed; the tests are independent of one another, so here each test
//! owns its workdir, server and targets, which keeps the same assertions parallel-safe.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const BUDGET_S: f64 = 10.0;

fn repository() -> PathBuf {
    hy_test_harness::testlib::repository()
}

fn release_dir() -> PathBuf {
    repository().join("target").join("release")
}

fn hy_fixture() -> PathBuf {
    std::env::var("HYDRALYSIS_HY_FIXTURE")
        .map_or_else(|_| release_dir().join("hy-fixture.exe"), PathBuf::from)
}

fn agent_dll() -> PathBuf {
    repository()
        .join("target")
        .join("dev-bin")
        .join("hy_agent_dll.dll")
}

fn exe() -> Option<PathBuf> {
    for candidate in [
        release_dir().join("hydralysis.exe"),
        repository()
            .join("target")
            .join("dev-bin")
            .join("hydralysis.exe"),
    ] {
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn ready() -> bool {
    cfg!(windows) && hy_fixture().is_file() && agent_dll().is_file() && exe().is_some()
}

/// `support.workdir`: test directories under the explicit root, never the ambient TEMP.
fn test_root() -> PathBuf {
    let root = std::env::var("HYDRALYSIS_TEST_ROOT")
        .or_else(|_| std::env::var("RUSTICRE_TEST_ROOT"))
        .map_or_else(|_| repository().join("test-work"), PathBuf::from);
    let root = root.canonicalize().unwrap_or(root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

struct WorkDir {
    name: PathBuf,
}

impl WorkDir {
    fn new(prefix: &str) -> Self {
        let uuid = uuid::Uuid::new_v4().as_simple().to_string();
        let name = test_root().join(format!("{prefix}-{}", &uuid[..12]));
        std::fs::create_dir_all(&name).unwrap();
        Self { name }
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.name);
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        // A killed target releases its working directory a moment later on Windows.
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.name.exists() && Instant::now() < deadline {
            self.cleanup();
            if !self.name.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// `hydralysis.exe mcp` on pipes. Its config is the one given, else an empty one in ROOT.
struct Server {
    child: std::process::Child,
    replies: mpsc::Receiver<Value>,
    ident: i64,
    stdin: std::process::ChildStdin,
}

impl Server {
    fn new(root: &Path, extra: &[(&str, String)]) -> Self {
        let mut command = std::process::Command::new(exe().expect("the exe exists in a ready run"));
        command.arg("mcp").current_dir(root);
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command.env_remove("HYDRALYSIS_CONFIG");
        let mut extra: Vec<(String, String)> = extra
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        if !extra.iter().any(|(k, _)| k == "HYDRALYSIS_CONFIG") {
            let config = root.join("hydralysis.test-config.json");
            if !config.is_file() {
                std::fs::write(&config, "{}").unwrap();
            }
            extra.push((
                "HYDRALYSIS_CONFIG".into(),
                config.to_string_lossy().into_owned(),
            ));
        }
        command.env("HYDRALYSIS_ROOT", root);
        for (key, value) in extra {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("the server starts");
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let stdin = child.stdin.take().unwrap();
        let (sender, replies) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if let Ok(value) = serde_json::from_str(line.trim_end_matches(['\r', '\n']))
                        {
                            if sender.send(value).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        std::thread::spawn(move || {
            let mut stderr = stderr;
            let mut sink = Vec::new();
            let _ = stderr.read_to_end(&mut sink);
        });
        let mut server = Self {
            child,
            replies,
            ident: 0,
            stdin,
        };
        server.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "clientInfo": {"name": "transport-test"}}),
        );
        server
    }

    fn request(&mut self, method: &str, params: Value) -> (Value, f64) {
        self.ident += 1;
        let message =
            json!({"jsonrpc": "2.0", "id": self.ident, "method": method, "params": params});
        self.stdin
            .write_all(hy_test_harness::pyjson::py_dumps(&message).as_bytes())
            .unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
        let started = Instant::now();
        let reply = self
            .replies
            .recv_timeout(Duration::from_secs_f64(BUDGET_S + 20.0))
            .expect("the server answers");
        (reply, started.elapsed().as_secs_f64())
    }

    fn tool(&mut self, name: &str, arguments: Value) -> (Value, f64) {
        let (reply, elapsed) =
            self.request("tools/call", json!({"name": name, "arguments": arguments}));
        (reply["result"].clone(), elapsed)
    }

    fn close(&mut self) {
        let _ = self.stdin.flush();
        drop(std::mem::replace(&mut self.stdin, unsafe {
            std::mem::zeroed()
        }));
        let _ = self.child.wait();
        let _ = self.child.kill();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spaced(hex_text: &str, count: usize) -> String {
    let text = hex_text.replace(' ', "");
    (0..count * 2)
        .step_by(2)
        .map(|i| text.get(i..i + 2).unwrap_or("").to_uppercase())
        .collect::<Vec<_>>()
        .join(" ")
}

fn wait_until<T, F: FnMut() -> Option<T>>(what: &str, mut test: F, timeout: f64) -> T {
    let end = Instant::now() + Duration::from_secs_f64(timeout);
    while Instant::now() < end {
        if let Some(value) = test() {
            return value;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("never: {what}");
}

fn kill_pid(pid: u32) {
    if cfg!(windows) {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output();
    }
}

fn py_int16(text: &str) -> i64 {
    // python int(x, 16) accepts a 0x prefix
    i64::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16).unwrap()
}

/// `FixtureCase`: a work root with its own copy of `hy-fixture.exe`, the targets the test started,
/// and the servers it ends.
struct Fixture {
    work: WorkDir,
    root: PathBuf,
    exe: String,
    module: String,
    digest: String,
    hit_rva: i64,
    spare_rva: i64,
    hit_head: String,
    spare_head: String,
    file_head: String,
    children: Vec<std::process::Child>,
    pids: Vec<u32>,
    servers: Vec<Server>,
}

impl Fixture {
    fn new(prefix: &str) -> Self {
        let work = WorkDir::new(prefix);
        let root = work.name.clone();
        let exe_path = root.join("hy-fixture.exe");
        std::fs::copy(hy_fixture(), &exe_path).unwrap();
        let exe = exe_path.to_string_lossy().into_owned();
        let module = "hy-fixture.exe".to_owned();
        let digest = hex_sha256(&std::fs::read(&exe_path).unwrap());
        // The first run of a file the system has not seen maps apphelp.dll into it: this is that run.
        let out = std::process::Command::new(&exe)
            .arg("info")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("fixture info")
            .stdout;
        let stdout = String::from_utf8_lossy(&out).replace("\r\n", "\n");
        let info: std::collections::HashMap<String, String> = stdout
            .split_whitespace()
            .filter_map(|word| {
                word.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .collect();
        let hit_rva = py_int16(&info["RVA"]);
        let spare_rva = py_int16(&info["SPARE"]);
        let hit_head = spaced(&info["BYTES"], 8);
        let spare_head = spaced(&info["SPAREBYTES"], 5);
        let file_head = std::fs::read(&exe_path).unwrap()[..5]
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        Self {
            work,
            root,
            exe,
            module,
            digest,
            hit_rva,
            spare_rva,
            hit_head,
            spare_head,
            file_head,
            children: Vec::new(),
            pids: Vec::new(),
            servers: Vec::new(),
        }
    }

    fn serve(&mut self, root: Option<&Path>, extra: &[(&str, String)]) -> usize {
        let server = Server::new(root.unwrap_or(&self.root.clone()), extra);
        self.servers.push(server);
        self.servers.len() - 1
    }

    /// A target this test starts itself: `write` waits for a value nobody writes.
    fn running(&mut self, argv: &[&str]) -> (std::process::Child, u32) {
        let args: Vec<&str> = if argv.is_empty() {
            vec!["write"]
        } else {
            argv.to_vec()
        };
        let mut child = std::process::Command::new(&self.exe)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("target starts");
        let pid = child.id();
        // ADDR= or PATCHED: the target is past its start
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        let _ = stdout.read_line(&mut line);
        (child, pid)
    }

    fn tool(&mut self, server: usize, name: &str, arguments: Value, error: bool) -> Value {
        let (result, elapsed) = self.servers[server].tool(name, arguments.clone());
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(
            elapsed < BUDGET_S,
            "{} {} took {:.1} s: {}",
            name,
            arguments
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or(""),
            elapsed,
            &text[..text.len().min(300)]
        );
        assert_eq!(
            result["isError"].as_bool().unwrap_or(false),
            error,
            "{}",
            &text[..text.len().min(2000)]
        );
        if error {
            json!({"__text": text})
        } else {
            serde_json::from_str(&text).unwrap_or(json!({"__text": text}))
        }
    }

    fn on(&mut self, server: usize, action: &str, error: bool, options: Value) -> Value {
        self.tool(
            server,
            "runtime",
            json!({"action": action, "options": options}),
            error,
        )
    }

    fn refusal(&mut self, server: usize, action: &str, options: Value) -> String {
        self.on(server, action, true, options)["__text"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    fn hook_events(&mut self, server: usize, session: &str, hook: &str) -> Vec<Value> {
        let listed = self.on(
            server,
            "status",
            false,
            json!({"session": session, "limit": 200}),
        );
        listed["events"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| {
                e["message"]
                    .get("payload")
                    .and_then(|p| p.get("hook_id"))
                    .and_then(Value::as_str)
                    == Some(hook)
            })
            .map(|e| e["message"]["payload"].clone())
            .collect()
    }

    fn released(&mut self, server: usize, started: Value) -> Value {
        // Detach when the test ends: Fixture::drop detaches every session still owned.
        let _ = server;
        started
    }

    fn finish(&mut self) {
        for server in &mut self.servers {
            server.close();
        }
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        for pid in self.pids.drain(..) {
            kill_pid(pid);
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.finish();
        let _ = &self.work;
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

macro_rules! runtime_test {
    ($name:ident, $prefix:literal, $body:expr) => {
        #[test]
        fn $name() {
            if !ready() {
                eprintln!("skip: needs hydralysis.exe, hy-fixture.exe and the native agent");
                return;
            }
            let mut fixture = Fixture::new($prefix);
            let body: fn(&mut Fixture) = $body;
            body(&mut fixture);
        }
    };
}
