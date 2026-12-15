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
    [
        release_dir().join("hydralysis.exe"),
        repository()
            .join("target")
            .join("dev-bin")
            .join("hydralysis.exe"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

fn ready() -> bool {
    cfg!(windows) && hy_fixture().is_file() && agent_dll().is_file() && exe().is_some()
}

/// `support.workdir`: test directories under the explicit root, never the ambient TEMP.
fn test_root() -> PathBuf {
    let root = std::env::var("HYDRALYSIS_TEST_ROOT")
        .or_else(|_| std::env::var("RUSTICRE_TEST_ROOT"))
        .map_or_else(|_| repository().join("test-work"), PathBuf::from);
    // Python's resolve(): absolute and symlink-free, but without the `\\?\` verbatim
    // prefix Rust's canonicalize adds — the runtime compares this path with a process
    // image path, which never carries the prefix either.
    let resolved = root.canonicalize().unwrap_or(root);
    let text = resolved.to_string_lossy().into_owned();
    let root = PathBuf::from(text.strip_prefix("\\\\?\\").unwrap_or(&text));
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
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        // A killed target releases its working directory a moment later on Windows.
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.name.exists() && Instant::now() < deadline {
            let _ = std::fs::remove_dir_all(&self.name);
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
    stdin: Option<std::process::ChildStdin>,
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
            .map(|(k, v)| ((*k).to_string(), v.clone()))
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
            loop {
                let mut line = String::new();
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
            stdin: Some(stdin),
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
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin
            .write_all(hy_test_harness::pyjson::py_dumps(&message).as_bytes())
            .unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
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
        // stdin closes, the server exits, the readers end
        self.stdin.take();
        let _ = self.child.wait();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spaced(hex_text: &str, count: usize) -> String {
    (0..count * 2)
        .step_by(2)
        .map(|i| hex_text[i..i + 2].to_uppercase())
        .collect::<Vec<_>>()
        .join(" ")
}

fn wait_until<T, F: FnMut() -> Option<T>>(what: &str, mut test: F) -> T {
    let end = Instant::now() + Duration::from_secs(30);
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
    i64::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16).unwrap()
}

fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A target the test started itself: the child, its pid, and its stdout kept open exactly as the
/// Python Popen keeps it.
#[allow(dead_code)] // pid and stdout are held open exactly as the Python Popen holds them
struct Target {
    child: std::process::Child,
    pid: u32,
    stdout: BufReader<std::process::ChildStdout>,
}

/// `FixtureCase`: a work root with its own copy of `hy-fixture.exe`, the targets the test started,
/// the servers it ends, and the sessions it detaches.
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
    targets: Vec<Target>,
    pids: Vec<u32>,
    servers: Vec<Server>,
    owned: Vec<(usize, String, String)>,
}

impl Fixture {
    fn new(prefix: &str) -> Self {
        let work = WorkDir::new(prefix);
        let root = work.name.clone();
        let exe_path = root.join("hy-fixture.exe");
        std::fs::copy(hy_fixture(), &exe_path).unwrap();
        let exe = exe_path.to_string_lossy().into_owned();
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
            module: "hy-fixture.exe".to_owned(),
            digest,
            hit_rva,
            spare_rva,
            hit_head,
            spare_head,
            file_head,
            targets: Vec::new(),
            pids: Vec::new(),
            servers: Vec::new(),
            owned: Vec::new(),
        }
    }

    fn serve(&mut self, root: Option<PathBuf>, extra: &[(&str, String)]) -> usize {
        let root = root.unwrap_or_else(|| self.root.clone());
        self.servers.push(Server::new(&root, extra));
        self.servers.len() - 1
    }

    /// A target this test starts itself: `write` waits for a value nobody writes, so it stays
    /// until it is killed.
    fn running(&mut self, argv: &[String]) -> u32 {
        let default = vec!["write".to_owned()];
        let args = if argv.is_empty() { &default } else { argv };
        let mut child = std::process::Command::new(&self.exe)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("target starts");
        let pid = child.id();
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        // ADDR= or PATCHED: the target is past its start
        let _ = reader.read_line(&mut line);
        let first_line = line.clone();
        self.targets.push(Target {
            child,
            pid,
            stdout: reader,
        });
        let _ = first_line;
        pid
    }

    fn tool(&mut self, server: usize, name: &str, arguments: Value) -> (String, bool) {
        let action = arguments
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let (result, elapsed) = self.servers[server].tool(name, arguments);
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let error = result["isError"].as_bool().unwrap_or(false);
        assert!(
            elapsed < BUDGET_S,
            "{name} {action} took {elapsed:.1} s: {:.300}",
            text
        );
        (text, error)
    }

    /// `on`: one runtime call, error expected or not; the parsed object or the refusal text.
    fn on(&mut self, server: usize, action: &str, error: bool, options: Value) -> Value {
        let (text, is_error) = self.tool(
            server,
            "runtime",
            json!({"action": action, "options": options}),
        );
        assert_eq!(is_error, error, "{:.2000}", text);
        if error {
            json!({"__text": text})
        } else {
            serde_json::from_str(&text)
                .unwrap_or_else(|_| panic!("the reply is not json: {text:.2000}"))
        }
    }

    fn refusal(&mut self, server: usize, action: &str, options: Value) -> String {
        self.on(server, action, true, options)["__text"]
            .as_str()
            .unwrap()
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

    /// `released`: detach when the test ends, so a failing test cannot hold the program for the
    /// next one.
    fn released(&mut self, server: usize, started: Value) -> Value {
        let session = started["session"].as_str().unwrap_or_default().to_owned();
        let owner = started
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        self.owned.push((server, session, owner));
        started
    }

    fn finish(&mut self) {
        for (server, session, owner) in std::mem::take(&mut self.owned) {
            let index = server;
            let _ = self.servers[index].tool(
                "runtime",
                json!({"action": "detach", "options": {"session": session, "owner": owner}}),
            );
        }
        for server in &mut self.servers {
            server.close();
        }
        for target in &mut self.targets {
            let _ = target.child.kill();
            let _ = target.child.wait();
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

// ---- RuntimeOverMCP --------------------------------------------------------------------------------

fn spawned(fixture: &mut Fixture, server: usize, argv: &[String]) -> Value {
    let started = fixture.on(
        server,
        "spawn",
        false,
        json!({"exe": fixture.exe, "sha256": fixture.digest, "argv": argv}),
    );
    fixture.pids.push(started["pid"].as_i64().unwrap() as u32);
    fixture.released(server, started)
}

#[test]
fn processes() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-runtime");
    let server = f.serve(None, &[]);
    let listed = f.on(server, "processes", false, json!({"limit": 5}));
    assert_eq!(listed["processes"].as_array().unwrap().len(), 5);
    assert_eq!(listed["truncated"], json!(true));
    assert!(listed["total"].as_i64().unwrap() > 5);
}

#[test]
fn attach_requires_the_build_hash() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-runtime");
    let server = f.serve(None, &[]);
    let pid = std::process::id();
    let text = f.refusal(server, "attach", json!({"exe": f.exe, "pid": pid}));
    assert!(text.contains("options.sha256"), "{text}");
}

#[test]
fn observe_without_hash_names_the_option() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-runtime");
    let server = f.serve(None, &[]);
    let pid = f.running(&[]);
    let exe = f.exe.clone();
    let digest = f.digest.clone();
    let started = f.on(
        server,
        "attach",
        false,
        json!({"exe": exe, "sha256": digest, "pid": pid}),
    );
    let session = f.released(server, started)["session"]
        .as_str()
        .unwrap()
        .to_owned();
    let hit_rva = format!("{:#x}", f.hit_rva);
    let module = f.module.clone();
    let expect = f.hit_head.clone();
    let text = f.refusal(
        server,
        "observe",
        json!({"session": session, "module": module, "rva": hit_rva, "expect": expect}),
    );
    assert!(text.contains("options.sha256"), "{text}");
    let detached = f.on(server, "detach", false, json!({"session": session}));
    assert_eq!(detached["state"], json!("detached"));
}

#[test]
fn spawn_session_lifecycle() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-runtime");
    let server = f.serve(None, &[]);
    let started = spawned(&mut f, server, &["pause".to_owned()]);
    let session = started["session"].as_str().unwrap().to_owned();
    assert_eq!(started["state"], json!("spawn_paused"));
    assert_eq!(
        f.on(server, "status", false, json!({"session": session}))["state"],
        json!("spawn_paused")
    );
    let modules = f.on(server, "modules", false, json!({"session": session}));
    assert_eq!(modules["modules"][0]["name"], json!(f.module));
    assert!(
        f.on(server, "threads", false, json!({"session": session}))["total"]
            .as_i64()
            .unwrap()
            >= 1
    );
    let read = f.on(
        server,
        "read",
        false,
        json!({"session": session, "module": f.module, "rva": "0x0", "size": 5}),
    );
    assert_eq!(read["bytes"], json!(f.file_head));
    let site = json!({"session": session, "module": f.module, "sha256": f.digest});
    let mut observe_opts = site.clone();
    observe_opts["rva"] = json!(format!("{:#x}", f.spare_rva));
    observe_opts["expect"] = json!(f.spare_head);
    let observed = f.on(server, "observe", false, observe_opts);
    assert_eq!(observed["verified"], json!(true));
    let mut break_opts = site.clone();
    break_opts["rva"] = json!(format!("{:#x}", f.hit_rva));
    break_opts["expect"] = json!(f.hit_head);
    let paused = f.on(server, "break", false, break_opts);
    assert_eq!(paused["verified"], json!(true));
    assert_eq!(
        f.on(server, "resume", false, json!({"session": session}))["state"],
        json!("running")
    );
    let hook_id = paused["hook_id"].as_str().unwrap().to_owned();
    let parked = wait_until("the break parks", || {
        let hooks =
            f.on(server, "status", false, json!({"session": session}))["paused_hooks"].clone();
        if hooks.as_array().is_some_and(|a| !a.is_empty()) {
            Some(hooks)
        } else {
            None
        }
    });
    assert_eq!(parked, json!([hook_id]));
    let events = f.on(
        server,
        "status",
        false,
        json!({"session": session, "limit": 200}),
    )["events"]
        .clone();
    let hits: Vec<Value> = events
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|e| {
            e["message"]
                .get("payload")
                .and_then(|p| p.get("event"))
                .and_then(Value::as_str)
                == Some("break")
        })
        .map(|e| e["message"]["payload"].clone())
        .collect();
    assert_eq!(hits.len(), 1, "{events}");
    assert_eq!(py_int16(hits[0]["arguments"][0].as_str().unwrap()), 7);
    let observed_hook = observed["hook_id"].as_str().unwrap().to_owned();
    let unloaded = f.on(
        server,
        "unload",
        false,
        json!({"session": session, "hook_id": observed_hook}),
    );
    assert_eq!(unloaded["unloaded"], json!(observed["hook_id"]));
    f.on(
        server,
        "continue",
        false,
        json!({"session": session, "hook_id": paused["hook_id"]}),
    );
    assert_eq!(
        f.on(server, "detach", false, json!({"session": session}))["state"],
        json!("detached")
    );
}

#[test]
fn probe_decodes_captured_arguments() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-runtime");
    let server = f.serve(None, &[]);
    let go = f.root.join("go-decode");
    let started = spawned(
        &mut f,
        server,
        &[
            "hits".to_owned(),
            "5".to_owned(),
            go.to_string_lossy().into_owned(),
        ],
    );
    let session = started["session"].as_str().unwrap().to_owned();
    let capture = json!([
        {"arg": 0, "as": "u64", "names": {"0x1": "one"}, "label": "index"},
        {"arg": 0, "deref": [0], "size": 8, "as": "utf8", "label": "path"},
        {"reg": "rcx", "as": "pointer", "label": "rcx"}
    ]);
    let hook = f
        .on(
            server,
            "observe",
            false,
            json!({"session": session, "module": f.module, "rva": format!("{:#x}", f.hit_rva), "sha256": f.digest,
                   "expect": f.hit_head, "limit": 5, "capture": capture}),
        )["hook_id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.on(server, "resume", false, json!({"session": session}));
    std::fs::write(&go, "go").unwrap();
    let entered = wait_until("five enters", || {
        let events = f.hook_events(server, &session, &hook);
        let enters: Vec<Value> = events
            .into_iter()
            .filter(|e| e.get("event").and_then(Value::as_str) == Some("enter"))
            .collect();
        (enters.len() >= 5).then_some(enters)
    });
    for (index, event) in entered.iter().enumerate() {
        let rows: std::collections::HashMap<String, Value> = event["decoded"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|row| (row["label"].as_str().unwrap().to_owned(), row))
            .collect();
        assert_eq!(
            rows["index"]["value"],
            json!({"value": index, "name": if index == 1 { json!("one") } else { Value::Null }}),
            "index row of enter {index}"
        );
        assert_eq!(
            rows["path"],
            json!({"arg": 0, "label": "path", "error": format!("unreadable pointer at {:#x}", index)}),
            "path row of enter {index}"
        );
        assert_eq!(
            (
                rows["rcx"]["reg"].as_str().unwrap(),
                rows["rcx"]["value"].as_str().unwrap()
            ),
            ("rcx", format!("{index:#x}").as_str()),
            "rcx row of enter {index}"
        );
    }
    assert_eq!(
        f.on(server, "detach", false, json!({"session": session}))["state"],
        json!("detached")
    );
}

#[test]
fn probe_samples_a_numeric_capture() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-runtime");
    let server = f.serve(None, &[]);
    let go = f.root.join("go-sample");
    let started = spawned(
        &mut f,
        server,
        &[
            "hits".to_owned(),
            "5".to_owned(),
            go.to_string_lossy().into_owned(),
        ],
    );
    let session = started["session"].as_str().unwrap().to_owned();
    let site = json!({"session": session, "module": f.module, "rva": format!("{:#x}", f.hit_rva), "sha256": f.digest, "expect": f.hit_head});
    let mut first = site.clone();
    first["capture"] = json!([{"arg": 0, "as": "hex", "size": 8}]);
    first["sample"] = json!({"window_s": 1, "capture": 0});
    let refused = f.refusal(server, "observe", first);
    assert!(refused.contains("decoder is a number"), "{refused}");
    let mut second = site.clone();
    second["sample"] = json!({"window_s": 1, "capture": 0});
    let refused = f.refusal(server, "observe", second);
    assert!(refused.contains("decoder is a number"), "{refused}");
    let mut observe = site.clone();
    observe["limit"] = json!(200);
    observe["capture"] = json!([{"arg": 0, "as": "u64"}]);
    observe["sample"] = json!({"window_s": 1, "capture": 0});
    let sampled = f.on(server, "observe", false, observe);
    let hook = sampled["hook_id"].as_str().unwrap().to_owned();
    f.on(server, "resume", false, json!({"session": session}));
    std::fs::write(&go, "go").unwrap();
    let windows = wait_until("a sample window with the five hits", || {
        let events = f.hook_events(server, &session, &hook);
        let samples: Vec<Value> = events
            .into_iter()
            .filter(|e| {
                e.get("event").and_then(Value::as_str) == Some("sample")
                    && e.get("count").is_some_and(|c| c.as_i64() != Some(0))
            })
            .collect();
        (!samples.is_empty()).then_some(samples)
    });
    let first = &windows[0];
    assert_eq!(
        (
            first["count"].as_i64().unwrap(),
            first["min"].as_i64().unwrap(),
            first["max"].as_i64().unwrap(),
            first["last"].as_i64().unwrap()
        ),
        (5, 0, 4, 4),
        "{first}"
    );
    let enters: Vec<Value> = f
        .hook_events(server, &session, &hook)
        .into_iter()
        .filter(|e| e.get("event").and_then(Value::as_str) == Some("enter"))
        .collect();
    assert!(
        enters.is_empty(),
        "a sampling probe aggregates; it sends no per-hit event"
    );
    assert_eq!(
        f.on(server, "detach", false, json!({"session": session}))["state"],
        json!("detached")
    );
}

// ---- TwoHarnessesOneGame ---------------------------------------------------------------------------

#[test]
fn the_second_harness_reads_but_cannot_drive_or_attach() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-owners");
    let first = f.serve(None, &[("HYDRALYSIS_HARNESS", "harness-a".to_owned())]);
    let second = f.serve(None, &[("HYDRALYSIS_HARNESS", "harness-b".to_owned())]);
    let pid = f.running(&[]);
    let exe = f.exe.clone();
    let digest = f.digest.clone();
    let started = f.on(
        first,
        "attach",
        false,
        json!({"exe": exe, "sha256": digest, "pid": pid}),
    );
    let started = f.released(first, started);
    let session = started["session"].as_str().unwrap().to_owned();
    assert!(started["owner"].as_str().is_some_and(|o| !o.is_empty()));
    let exe = f.exe.clone();
    let digest = f.digest.clone();
    let refused = f.refusal(
        second,
        "attach",
        json!({"exe": exe, "sha256": digest, "pid": pid}),
    );
    assert!(refused.contains("harness-a"), "{refused}");
    let modules = f.on(second, "modules", false, json!({"session": session}));
    assert_eq!(modules["modules"][0]["name"], json!(f.module));
    let read = f.on(
        second,
        "read",
        false,
        json!({"session": session, "module": f.module, "rva": "0x0", "size": 2}),
    );
    assert_eq!(read["bytes"], json!("4D 5A"));
    for (action, options) in [
        ("detach", json!({})),
        ("resume", json!({})),
        (
            "observe",
            json!({"module": f.module, "rva": format!("{:#x}", f.hit_rva), "sha256": f.digest, "expect": f.hit_head}),
        ),
    ] {
        let mut options = options;
        options["session"] = json!(session);
        let denied = f.refusal(second, action, options);
        assert!(denied.contains("owned by"), "{action}: {denied}");
        assert!(denied.contains("harness-a"), "{action}: {denied}");
    }
    let detached = f.on(
        second,
        "detach",
        false,
        json!({"session": session, "owner": started["owner"]}),
    );
    assert_eq!(detached["state"], json!("detached"));
    let exe = f.exe.clone();
    let digest = f.digest.clone();
    let again = f.on(
        second,
        "attach",
        false,
        json!({"exe": exe, "sha256": digest, "pid": pid}),
    );
    assert_eq!(
        f.on(
            second,
            "detach",
            false,
            json!({"session": again["session"]})
        )["state"],
        json!("detached")
    );
}

#[test]
fn the_projects_own_game_lock_can_refuse() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-owners");
    let locked_root = f.root.join("locked-root");
    std::fs::create_dir_all(&locked_root).unwrap();
    let refuse = f.root.join("refuse.json");
    let python = std::env::var("PYTHON").unwrap_or_else(|_| "python".to_owned());
    std::fs::write(
        &refuse,
        hy_test_harness::pyjson::py_dumps(&json!({"runtime_lock_check": [python, "-c", "import sys; print('held by agent-x'); sys.exit(2)"]})),
    )
    .unwrap();
    let locked = f.serve(
        Some(locked_root.clone()),
        &[
            ("HYDRALYSIS_CONFIG", refuse.to_string_lossy().into_owned()),
            ("HYDRALYSIS_HARNESS", "harness-c".to_owned()),
        ],
    );
    let pid = f.running(&[]);
    let exe = f.exe.clone();
    let digest = f.digest.clone();
    let refused = f.refusal(
        locked,
        "attach",
        json!({"exe": exe, "sha256": digest, "pid": pid}),
    );
    assert!(refused.contains("held by agent-x"), "{refused}");
    let exe = f.exe.clone();
    let digest = f.digest.clone();
    let refused = f.refusal(
        locked,
        "spawn",
        json!({"exe": exe, "sha256": digest, "argv": ["write"]}),
    );
    assert!(refused.contains("held by agent-x"), "{refused}");
    let sessions = locked_root.join("runtime-sessions");
    let leftover: Vec<_> = std::fs::read_dir(&sessions)
        .map(|d| d.flatten().collect())
        .unwrap_or_default();
    assert!(leftover.is_empty(), "a refused call starts no session");
}

// ---- PatchedFunctionOverMCP ------------------------------------------------------------------------

fn attached_live(f: &mut Fixture, server: usize) -> (String, PathBuf, String) {
    let go = f.root.join(format!("go-{}", f.targets.len()));
    let mut child = std::process::Command::new(&f.exe)
        .args(["patched", &go.to_string_lossy()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("target starts");
    let pid = child.id();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let _ = reader.read_line(&mut line);
    assert!(line.contains("PATCHED"), "{line}");
    let live = spaced(line.split("BYTES=").nth(1).unwrap().trim(), 5);
    f.targets.push(Target {
        child,
        pid,
        stdout: reader,
    });
    let exe = f.exe.clone();
    let digest = f.digest.clone();
    let started = f.on(
        server,
        "attach",
        false,
        json!({"exe": exe, "sha256": digest, "pid": pid}),
    );
    let started = f.released(server, started);
    let session = started["session"].as_str().unwrap().to_owned();
    (session, go, live)
}

#[test]
fn live_patch_is_reported_with_the_file_bytes_and_its_patcher() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-patch");
    let server = f.serve(None, &[]);
    let (session, _go, live) = attached_live(&mut f, server);
    let found = f.on(
        server,
        "patches",
        false,
        json!({"session": session, "sha256": f.digest, "rows": [{"module": f.module, "rva": format!("{:#x}", f.spare_rva), "size": 5}]}),
    );
    let row = &found["rows"][0];
    assert_eq!(row["patched"], json!(true));
    assert_eq!(row["file_bytes"], json!(f.spare_head));
    assert_eq!(row["live_bytes"], json!(live));
    assert_eq!(row["patch"]["jump"], json!("jmp rel32"));
    assert_eq!(row["patch"]["patcher_module"], json!(f.module));
    assert_eq!(
        row["patch"]["hops"][0]["target_rva"],
        json!(format!("{:#x}", f.hit_rva))
    );
    let table = {
        let (text, is_error) = f.tool(
            server,
            "prologue",
            json!({"exe": f.exe, "session": session,
            "checks": [{"address": format!("rva:{:#x}", f.spare_rva), "expect": f.spare_head}]}),
        );
        assert!(!is_error, "{text}");
        serde_json::from_str::<Value>(&text).unwrap()
    };
    assert_eq!(table["matched"], json!(true));
    assert_eq!(table["rows"][0]["live_patched"], json!(true));
    assert_eq!(table["rows"][0]["live_bytes"], json!(live));
    f.on(server, "detach", false, json!({"session": session}));
}

#[test]
fn probe_past_a_detour_only_with_accept_patch_and_the_original_bytes() {
    if !ready() {
        return;
    }
    let mut f = Fixture::new("mcp-patch");
    let server = f.serve(None, &[]);
    let (session, go, _live) = attached_live(&mut f, server);
    let site = json!({"session": session, "module": f.module, "rva": format!("{:#x}", f.spare_rva), "sha256": f.digest});
    let mut plain = site.clone();
    plain["expect"] = json!(f.spare_head);
    let refused = f.refusal(server, "observe", plain);
    assert!(refused.contains("live detour jmp rel32"), "{refused}");
    let mut wrong = site.clone();
    wrong["expect"] = json!("90 90 90 90 90");
    wrong["accept_patch"] = json!(true);
    let refused = f.refusal(server, "observe", wrong);
    assert!(refused.contains("original prologue"), "{refused}");
    let mut good = site.clone();
    good["expect"] = json!(f.spare_head);
    good["accept_patch"] = json!(true);
    good["limit"] = json!(3);
    let probe = f.on(server, "observe", false, good);
    assert_eq!(probe["verified"], json!(true));
    assert_eq!(probe["past_patch"]["jump"], json!("jmp rel32"));
    // the target now calls the detoured function three times, arguments 0..2
    std::fs::write(&go, "go").unwrap();
    let hook = probe["hook_id"].as_str().unwrap().to_owned();
    let entered = wait_until("three enters through the detour", || {
        let events = f.hook_events(server, &session, &hook);
        let enters: Vec<Value> = events
            .into_iter()
            .filter(|e| e.get("event").and_then(Value::as_str) == Some("enter"))
            .collect();
        (enters.len() >= 3).then_some(enters)
    });
    let mut args: Vec<i64> = entered
        .iter()
        .map(|e| py_int16(e["arguments"][0].as_str().unwrap()))
        .collect();
    args.sort_unstable();
    assert_eq!(args, vec![0, 1, 2]);
    f.on(server, "detach", false, json!({"session": session}));
}
