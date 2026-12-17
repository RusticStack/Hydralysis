//! `tests/test_single_exe.py` ported: the single executable on its own — `hydralysis.exe` copied
//! alone into an empty folder, run with no Python on PATH, answers the command line and the MCP
//! server, unpacks its embedded agent libraries, starts no process of its own except the runtime
//! worker. HYDRALYSIS_SINGLE_EXE names the built file; skipped without it, exactly as python.

use serde_json::{json, Value};
use sha2::Digest;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

fn exe() -> Option<PathBuf> {
    std::env::var("HYDRALYSIS_SINGLE_EXE")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn fixtures() -> Option<PathBuf> {
    std::env::var("HYDRALYSIS_SINGLE_EXE_FIXTURES")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn work() -> PathBuf {
    std::env::var("HYDRALYSIS_SINGLE_EXE_WORK")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\dev-overflow\hydralysis-int\exe-empty"))
}

fn version() -> String {
    // python: tomllib of rust/crates/hydralysis-mcp/Cargo.toml ["package"]["version"]
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let text = std::fs::read_to_string(manifest).unwrap_or_default();
    // the first `version = "..."` of the [package] section — the file's own crate version
    let section = text.split("[package]").nth(1).unwrap_or_default();
    regex::Regex::new(r#"(?m)^version = "([^"]+)""#)
        .unwrap()
        .captures(section)
        .map(|found| found[1].to_string())
        .unwrap_or_default()
}

fn skip_unless_single() -> bool {
    if exe().is_none() || !cfg!(windows) {
        eprintln!("HYDRALYSIS_SINGLE_EXE does not name a built hydralysis.exe (cargo xtask dist); skipping");
        return true;
    }
    false
}

/// What a static C runtime and no Python leave out of the import table.
fn forbidden_import(name: &str) -> bool {
    let lower = name.to_lowercase();
    let stem = lower.strip_suffix(".dll").unwrap_or(&lower);
    regex::Regex::new(r"^(python\d*|vcruntime\d*|msvcp\d*|ucrtbase|concrt\d*|api-ms-win-crt-.*)$")
        .unwrap()
        .is_match(stem)
}

/// The DLL names of a PE's import directory (dumpbin /dependents without dumpbin), delay-loaded ones included.
pub fn pe_imports(path: &Path) -> Vec<String> {
    let data = std::fs::read(path).unwrap();
    let header = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    assert_eq!(
        &data[header..header + 4],
        b"PE\0\0",
        "{} is not a PE file",
        path.display()
    );
    let sections_count =
        u16::from_le_bytes(data[header + 6..header + 8].try_into().unwrap()) as usize;
    let optional_size =
        u16::from_le_bytes(data[header + 20..header + 22].try_into().unwrap()) as usize;
    let optional = header + 24;
    let magic = u16::from_le_bytes(data[optional..optional + 2].try_into().unwrap());
    let directories = optional + if magic == 0x20B { 112 } else { 96 };
    let mut sections: Vec<(u32, u32, u32)> = Vec::new();
    for index in 0..sections_count {
        let at = optional + optional_size + 40 * index;
        let size = u32::from_le_bytes(data[at + 8..at + 12].try_into().unwrap());
        let address = u32::from_le_bytes(data[at + 12..at + 16].try_into().unwrap());
        let raw_size = u32::from_le_bytes(data[at + 16..at + 20].try_into().unwrap());
        let raw = u32::from_le_bytes(data[at + 20..at + 24].try_into().unwrap());
        sections.push((address, size.max(raw_size), raw));
    }
    let offset = |rva: u32| -> usize {
        for (address, size, raw) in &sections {
            if *address <= rva && rva < address + size {
                return (raw + rva - address) as usize;
            }
        }
        panic!("RVA {rva:#x} is in no section")
    };
    let text = |rva: u32| -> String {
        let start = offset(rva);
        let end = data[start..]
            .iter()
            .position(|byte| *byte == 0)
            .map(|position| start + position)
            .unwrap_or(start);
        String::from_utf8_lossy(&data[start..end]).into_owned()
    };
    let mut names = Vec::new();
    for (directory, entry_size, name_at) in [(1usize, 20usize, 12usize), (13, 32, 4)] {
        let rva = u32::from_le_bytes(
            data[directories + 8 * directory..directories + 8 * directory + 4]
                .try_into()
                .unwrap(),
        );
        if rva == 0 {
            continue;
        }
        let mut at = offset(rva);
        loop {
            let entry = &data[at..at + entry_size];
            if entry.iter().all(|byte| *byte == 0) {
                break;
            }
            names.push(text(u32::from_le_bytes(
                entry[name_at..name_at + 4].try_into().unwrap(),
            )));
            at += entry_size;
        }
    }
    names
}

/// `(pid, parent pid, image name)` of every process — the toolhelp snapshot. Windows-only; the
/// non-Windows build answers nothing, exactly as the tests never run there.
#[cfg(windows)]
pub fn processes() -> Vec<(u32, u32, String)> {
    // the toolhelp snapshot, as python's ctypes walk — through the harness's own win32-facing crate
    hy_test_harness::processes::snapshot_processes()
}

#[cfg(not(windows))]
pub fn processes() -> Vec<(u32, u32, String)> {
    Vec::new()
}

pub fn descendants(pid: u32) -> Vec<(u32, String)> {
    let rows = processes();
    let mut found: Vec<(u32, String)> = Vec::new();
    let mut frontier: std::collections::HashSet<u32> = [pid].into_iter().collect();
    while !frontier.is_empty() {
        let children: Vec<(u32, String)> = rows
            .iter()
            .filter(|(child, parent, _)| frontier.contains(parent) && !frontier.contains(child))
            .map(|(child, _, name)| (*child, name.clone()))
            .collect();
        found.extend(children.iter().cloned());
        frontier = children.iter().map(|(child, _)| *child).collect();
    }
    found
}

/// PATH without any folder that holds a Python: System32 only (the Windows folder itself holds the
/// py.exe launcher), checked.
fn no_python_path() -> String {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let kept = [
        format!("{system}\\System32"),
        format!("{system}\\System32\\Wbem"),
    ];
    for folder in &kept {
        for name in ["python.exe", "python3.exe", "py.exe", "pythonw.exe"] {
            assert!(
                !Path::new(folder).join(name).exists(),
                "{folder} holds {name}"
            );
        }
    }
    kept.join(";")
}

struct EmptyFolder {
    folder: PathBuf,
    exe: PathBuf,
    root: PathBuf,
    env: Vec<(String, String)>,
    started: Vec<u32>,
}

impl EmptyFolder {
    fn new() -> Self {
        std::fs::create_dir_all(work()).unwrap();
        let folder = work().join(format!("run-{}-{}", std::process::id(), unique()));
        std::fs::create_dir_all(folder.join("bin")).unwrap();
        std::fs::create_dir_all(folder.join("home")).unwrap();
        let source = exe().expect("HYDRALYSIS_SINGLE_EXE");
        let exe = folder.join("bin").join("hydralysis.exe");
        std::fs::copy(&source, &exe).unwrap();
        let root = folder.join("data");
        let home = folder.join("home").to_string_lossy().into_owned();
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let env = vec![
            ("SystemRoot".to_string(), system.clone()),
            ("windir".to_string(), system),
            ("PATH".to_string(), no_python_path()),
            ("TEMP".to_string(), home.clone()),
            ("TMP".to_string(), home.clone()),
            ("USERPROFILE".to_string(), home.clone()),
            ("HOME".to_string(), home.clone()),
            ("APPDATA".to_string(), home.clone()),
            ("LOCALAPPDATA".to_string(), home),
            (
                "HYDRALYSIS_ROOT".to_string(),
                root.to_string_lossy().into_owned(),
            ),
            (
                "HYDRALYSIS_CONFIG".to_string(),
                folder
                    .join("home")
                    .join("hydralysis.local.json")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ("NO_COLOR".to_string(), "1".to_string()),
        ];
        Self {
            folder,
            exe,
            root,
            env,
            started: Vec::new(),
        }
    }

    fn run_exe(&self, args: &[&str], timeout_s: u64) -> std::process::Output {
        let mut child = Command::new(&self.exe)
            .args(args)
            .env_clear()
            .envs(self.env.iter().cloned())
            .current_dir(&self.folder)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the exe spawns");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_s);
        loop {
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("the command timed out");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        child.wait_with_output().expect("output")
    }

    /// `runtime setup`: the agent library this executable injects, unpacked under the root on first use.
    fn agent(&self) -> PathBuf {
        let done = self.run_exe(&["runtime", "setup"], 120);
        assert!(
            done.status.success(),
            "{}",
            String::from_utf8_lossy(&done.stderr)
        );
        let report: Value = serde_json::from_slice(&done.stdout).unwrap_or(json!({}));
        assert_eq!(report["state"], json!("ready"), "{report}");
        PathBuf::from(report["path"].as_str().unwrap_or_default())
    }

    fn spawn_mcp(&self) -> (Child, ChildStdin, BufReader<ChildStdout>) {
        let mut child = Command::new(&self.exe)
            .args(["mcp"])
            .env_clear()
            .envs(self.env.iter().cloned())
            .current_dir(&self.folder)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the server spawns");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        (child, stdin, stdout)
    }

    fn close(self) {
        for pid in &self.started {
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .output();
        }
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn unique() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn sha256_of(path: &Path) -> String {
    sha2::Sha256::digest(std::fs::read(path).unwrap())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn the_folder_holds_one_file_and_no_python_is_on_path() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let mut files: Vec<String> = Vec::new();
    for entry in walk(&empty.folder) {
        if entry.is_file() {
            files.push(entry.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    files.sort();
    assert_eq!(files, ["hydralysis.exe"]);
    // python: shutil.which("python", path=env["PATH"]) is None — the two folders hold no python, checked in no_python_path
    empty.close();
}

fn walk(folder: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                out.extend(walk(&entry.path()));
            } else {
                out.push(entry.path());
            }
        }
    }
    out
}

#[test]
fn the_import_table_names_no_c_runtime_and_no_python() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let imports = pe_imports(&empty.exe);
    assert!(
        imports
            .iter()
            .any(|name| name.to_lowercase() == "kernel32.dll"),
        "{imports:?}"
    );
    let forbidden: Vec<&String> = imports
        .iter()
        .filter(|name| forbidden_import(name))
        .collect();
    assert!(forbidden.is_empty(), "{imports:?}");
    empty.close();
}

#[test]
fn version_answers() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let done = empty.run_exe(&["--version"], 120);
    assert_eq!(done.status.code(), Some(0));
    assert_eq!(
        done.stdout,
        format!("hydralysis {}\n", version()).into_bytes()
    );
    assert!(done.stderr.is_empty());
    empty.close();
}

#[test]
fn there_is_no_mode_command() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let done = empty.run_exe(&["mode"], 120);
    assert_eq!(done.status.code(), Some(2), "{done:?}");
    assert!(
        String::from_utf8_lossy(&done.stderr).contains("invalid choice: 'mode'"),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    empty.close();
}

#[test]
fn runtime_setup_unpacks_the_agent_into_the_root_by_its_hash() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let agent = empty.agent();
    assert_eq!(
        agent.parent().unwrap().parent().unwrap(),
        empty.root.join("unpacked")
    );
    assert_eq!(agent.file_name().unwrap(), "hy_agent_dll.dll");
    assert_eq!(
        sha256_of(&agent),
        agent
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
    );
    empty.close();
}

#[test]
fn sixteen_processes_at_once_unpack_one_whole_file() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let mut children = Vec::new();
    for _ in 0..16 {
        children.push(
            Command::new(&empty.exe)
                .args(["runtime", "setup"])
                .env_clear()
                .envs(empty.env.iter().cloned())
                .current_dir(&empty.folder)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn"),
        );
    }
    let mut agents = std::collections::HashSet::new();
    for child in children {
        let output = child.wait_with_output().expect("output");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or(json!({}));
        agents.insert(report["path"].as_str().unwrap_or_default().to_string());
    }
    assert_eq!(agents.len(), 1);
    let agent = PathBuf::from(agents.iter().next().unwrap());
    let names: Vec<String> = std::fs::read_dir(agent.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["hy_agent_dll.dll"], "no temporary file is left");
    assert_eq!(
        sha256_of(&agent),
        agent
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
    );
    empty.close();
}

#[test]
fn a_damaged_unpacked_agent_is_found_by_its_hash_and_written_again() {
    if skip_unless_single() || fixtures().is_none() {
        eprintln!("HYDRALYSIS_SINGLE_EXE_FIXTURES does not name the runtime fixtures; skipping");
        return;
    }
    let mut empty = EmptyFolder::new();
    let agent = empty.agent();
    std::fs::write(&agent, b"MZ damaged").unwrap();
    let fixture = empty.folder.join("hy-fixture.exe");
    std::fs::copy(fixtures().unwrap().join("hy-fixture.exe"), &fixture).unwrap();
    let replies = runtime_session(&mut empty, &fixture);
    assert!(serde_json::to_string(&replies["modules"])
        .unwrap_or_default()
        .to_lowercase()
        .contains("hy_agent_dll.dll"));
    assert_eq!(
        sha256_of(&agent),
        agent
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
    );
    empty.close();
}

#[test]
fn environment_doctor_answers_without_an_engine() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let done = empty.run_exe(&["environment", "doctor"], 120);
    assert!(
        matches!(done.status.code(), Some(0) | Some(1)),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    let report: Value = serde_json::from_slice(&done.stdout).unwrap_or(json!({}));
    assert!(report.get("findings").is_some());
    assert!(
        report["banner"]
            .as_str()
            .unwrap_or_default()
            .contains(&empty.root.to_string_lossy().into_owned()),
        "{report}"
    );
    empty.close();
}

#[test]
fn a_static_command_on_a_fixture() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let fixture = empty.folder.join("fixture.exe");
    let source = fixtures()
        .map(|folder| folder.join("hy-fixture.exe"))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| empty.exe.clone());
    std::fs::copy(&source, &fixture).unwrap();
    let digest = sha256_of(&fixture);
    let process = Command::new(&empty.exe)
        .args(["fingerprint", "--exe", &fixture.to_string_lossy()])
        .env_clear()
        .envs(empty.env.iter().cloned())
        .current_dir(&empty.folder)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let seen = descendants(process.id());
    let output = process.wait_with_output().expect("output");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains(&digest));
    assert!(seen.is_empty(), "{seen:?}");
    empty.close();
}

fn ask(
    server_stdin: &mut ChildStdin,
    server_stdout: &mut BufReader<ChildStdout>,
    number: i64,
    method: &str,
    params: Value,
) -> Value {
    let request = json!({"jsonrpc": "2.0", "id": number, "method": method, "params": params});
    server_stdin
        .write_all(serde_json::to_string(&request).unwrap().as_bytes())
        .unwrap();
    server_stdin.write_all(b"\n").unwrap();
    server_stdin.flush().unwrap();
    let mut line = String::new();
    server_stdout.read_line(&mut line).unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap_or(json!({}));
    assert_eq!(reply["id"], json!(number), "{reply}");
    reply
}

#[test]
fn the_mcp_server_initializes_lists_and_answers_a_native_tool_with_no_child() {
    if skip_unless_single() {
        return;
    }
    let empty = EmptyFolder::new();
    let fixture = empty.folder.join("fixture.exe");
    std::fs::copy(&empty.exe, &fixture).unwrap();
    let (mut server, mut stdin, mut stdout) = empty.spawn_mcp();
    let initialized = ask(
        &mut stdin,
        &mut stdout,
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "single-exe", "version": "1"}}),
    );
    assert_eq!(
        initialized["result"]["serverInfo"]["name"],
        json!("hydralysis")
    );
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .unwrap();
    stdin.flush().unwrap();
    let listed = ask(&mut stdin, &mut stdout, 2, "tools/list", json!({}));
    let tools = listed["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(names.len(), 21, "{names:?}");
    let called = ask(
        &mut stdin,
        &mut stdout,
        3,
        "tools/call",
        json!({"name": "fingerprint", "arguments": {"exe": fixture.to_string_lossy()}}),
    );
    assert!(
        !called["result"]["isError"].as_bool().unwrap_or(false),
        "{called}"
    );
    assert!(called["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .contains(&sha256_of(&fixture)));
    let refused = ask(
        &mut stdin,
        &mut stdout,
        4,
        "tools/call",
        json!({"name": "nope", "arguments": {}}),
    );
    assert!(
        refused["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .contains("\nnext: "),
        "the server's refusals carry the call to make"
    );
    assert!(descendants(server.id()).is_empty());
    drop(stdin);
    let code = server.wait().ok().and_then(|status| status.code());
    assert_eq!(code, Some(0));
    empty.close();
}

/// spawn, modules, detach over MCP; every process the session starts is a hydralysis.exe or the fixture.
fn runtime_session(empty: &mut EmptyFolder, fixture: &Path) -> Value {
    let digest = sha256_of(fixture);
    let mut replies = json!({});
    let (mut server, mut stdin, mut stdout) = empty.spawn_mcp();
    let mut number = 0i64;
    // initialize handshake first
    stdin
        .write_all(
            serde_json::to_string(&json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "single-exe", "version": "1"}}}))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
    let mut discard = String::new();
    stdout.read_line(&mut discard).unwrap();
    macro_rules! call {
        ($action:expr, $options:expr) => {{
            number += 1;
            let request = json!({"jsonrpc": "2.0", "id": number, "method": "tools/call",
                "params": {"name": "runtime", "arguments": {"action": $action, "options": $options}}});
            stdin.write_all(serde_json::to_string(&request).unwrap().as_bytes()).unwrap();
            stdin.write_all(b"\n").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            let reply: Value = serde_json::from_str(&line).unwrap_or(json!({}));
            let text = reply["result"]["content"][0]["text"].as_str().unwrap_or_default().to_string();
            assert!(!reply["result"]["isError"].as_bool().unwrap_or(false), "{text}");
            serde_json::from_str(&text).unwrap_or(json!({}))
        }};
    }
    let spawned = call!(
        "spawn",
        json!({"exe": fixture.to_string_lossy(), "sha256": digest})
    );
    replies["spawn"] = spawned.clone();
    empty
        .started
        .push(spawned["pid"].as_u64().unwrap_or(0) as u32);
    replies["tree"] = json!(descendants(server.id())
        .iter()
        .map(|(pid, name)| json!([pid, name]))
        .collect::<Vec<_>>());
    replies["modules"] = call!(
        "modules",
        json!({"session": spawned["session"], "limit": 200})
    );
    replies["detach"] = call!("detach", json!({"session": spawned["session"]}));
    drop(stdin);
    let _ = server.wait();
    let images: std::collections::HashSet<String> = replies["tree"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|row| row[1].as_str().unwrap_or_default().to_lowercase())
        .collect();
    assert!(
        !images.iter().any(|name| name.starts_with("python")),
        "{:?}",
        replies["tree"]
    );
    let allowed: std::collections::HashSet<String> = [
        "hydralysis.exe".to_string(),
        fixture
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_lowercase(),
        "conhost.exe".to_string(),
    ]
    .into_iter()
    .collect();
    assert!(images.is_subset(&allowed), "{:?}", replies["tree"]);
    replies
}

#[test]
fn runtime_sessions_inject_the_embedded_agents_x64_and_x86() {
    if skip_unless_single() || fixtures().is_none() {
        eprintln!("HYDRALYSIS_SINGLE_EXE_FIXTURES does not name the runtime fixtures; skipping");
        return;
    }
    let mut empty = EmptyFolder::new();
    for (name, library) in [
        ("hy-fixture.exe", "hy_agent_dll.dll"),
        ("hy-fixture32.exe", "hy_agent_dll32.dll"),
    ] {
        let fixture = empty.folder.join(name);
        std::fs::copy(fixtures().unwrap().join(name), &fixture).unwrap();
        let replies = runtime_session(&mut empty, &fixture);
        let shown = serde_json::to_string(&replies["modules"])
            .unwrap_or_default()
            .to_lowercase();
        assert!(shown.contains(library), "{}", replies["modules"]);
        let unpacked: Vec<PathBuf> = walk(&empty.root.join("unpacked"))
            .into_iter()
            .filter(|path| path.file_name().unwrap().to_string_lossy() == library)
            .collect();
        assert_eq!(unpacked.len(), 1, "{unpacked:?}");
        assert_eq!(
            sha256_of(&unpacked[0]),
            unpacked[0]
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
        );
    }
    empty.close();
}
