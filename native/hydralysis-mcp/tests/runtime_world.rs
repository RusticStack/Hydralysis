//! The world of `test_runtime_native.py` shared as python shared it: the runtime differential machinery
//! (Root, Script, masking, scenarios, drivers) used by `runtime_native`, `analysis_native` and `x86_native`.
//! Included with `#[path]` — suite machinery, not harness crate code.

#![allow(dead_code)] // each consuming suite uses its own subset

//! `tests/test_runtime_native.py` ported 1:1: the `runtime` tool of an x64 session — `hydralysis.exe` against
//! the Python server's recorded answers, and proof the executable starts no Python. Windows-only: skipped
//! elsewhere exactly as Python's `READY` gate skips.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hy_test_harness::host::{request_line, Pipe, INITIALIZE};
use hy_test_harness::processes;
use hy_test_harness::recordings::{RecordedValue, Recording};
use hy_test_harness::testlib;
use hy_test_harness::workspace::{end_process, is_process, Workspace};
use serde_json::{json, Value};

pub const MARKER: &[u8] = b"HYDRALYSIS_FIXTURE_ONLY";

pub fn hy_fixture32() -> PathBuf {
    hy_fixture().with_file_name("hy-fixture32.exe")
}

/// The packaged 32-bit agent library, python's `PACKAGED_DLL32`.
pub fn packaged_dll32() -> PathBuf {
    packaged_dll().with_file_name("hy_agent_dll32.dll")
}

pub fn hy_fixture() -> PathBuf {
    testlib::repository()
        .join("target")
        .join("release")
        .join("hy-fixture.exe")
}

pub fn packaged_dll() -> PathBuf {
    testlib::repository()
        .join("target")
        .join("dev-bin")
        .join("hy_agent_dll.dll")
}

pub fn binary() -> PathBuf {
    hy_test_harness::host::exe_path()
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_hydralysis")))
}

pub fn ready() -> bool {
    cfg!(windows) && binary().is_file() && hy_fixture().is_file() && packaged_dll().is_file()
}

#[macro_export]
macro_rules! skip_unless_ready {
    () => {
        if !ready() {
            eprintln!("skipped: needs target/release/hydralysis.exe, hy-fixture.exe and target/dev-bin/hy_agent_dll.dll");
            return;
        }
    };
}

// Hints of the executable that named tools which no longer exist: the recorded Python answers still hold the
// old words, the executable gives the new ones. Applied to the recorded side only.
pub const RENAMED_HINTS: [(&str, &str); 3] = [
    (
        "reinstall the package, or rebuild it with python tools/build_native.py",
        "reinstall hydralysis.exe with its libraries, or rebuild them with cargo xtask dev",
    ),
    (
        ": run tools/watch_conformance.py --bind-build <exe>; none matches",
        "; none matches",
    ),
    (
        ": run tools/watch_conformance.py; none matches",
        "; none matches",
    ),
];

/// `renamed_hints`: VALUE (a recorded answer) with `RENAMED_HINTS` applied to every text in it.
pub fn renamed_hints(value: &Value) -> Value {
    match value {
        Value::String(text) => {
            let mut out = text.clone();
            for (old, new) in RENAMED_HINTS {
                out = out.replace(old, new);
            }
            Value::String(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(renamed_hints).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| {
                    (
                        renamed_hints(&Value::String(key.clone()))
                            .as_str()
                            .unwrap()
                            .to_string(),
                        renamed_hints(item),
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

pub fn masked_keys() -> HashSet<&'static str> {
    [
        "t_ms",
        "session",
        "owner",
        "pid",
        "target_created_ms",
        "created_ms",
        "started_ms",
        "ended_ms",
        "at_ms",
        "since",
        "log",
        "worker",
        "address",
        "base",
        "pointer",
        "pc",
        "thread",
        "id",
        "head",
        "hash",
        "prev",
        "t",
        "times",
        "hook_id",
        "capture",
        "from_capture",
        "start_hash",
        "end_hash",
        "snapshot",
        "taken_at_ms",
        "log_head",
        "stack",
        "return_address",
        "context",
        "backtrace",
        "dr7",
        "tid",
        "threads_read",
        "unset",
        "attempts",
        "script",
        "unloaded",
        "group_id",
        "port",
        "next_after",
        "last_sequence",
        "sequence",
        "n",
        "from_sequence",
        "to_sequence",
        "records",
        "messages_seen",
        "scripts",
        "paused_hooks",
        "seq",
        "recorded_at",
        "ms",
        "hooks_at_start_ids",
        "at",
        // deliberate: the hash of a probe's parameters here, of its generated script in Python (PORTING.md)
        "script_sha256",
    ]
    .into_iter()
    .collect()
}

pub fn entrypoint_regex() -> regex::Regex {
    regex::Regex::new(r#"("entry_point_rva": ")0x[0-9a-f]+"#).unwrap()
}

pub fn patterns() -> Vec<(regex::Regex, &'static str)> {
    vec![
        (regex::Regex::new(r"snap_[0-9a-f]{64}").unwrap(), "<SNAP>"),
        (regex::Regex::new(r"cap_[0-9a-f]{64}").unwrap(), "<CAP>"),
        (regex::Regex::new(r"\b[0-9a-f]{32}\b").unwrap(), "<ID>"),
        // The fixture is reproducible semantically, but a compiler/linker update can move its entry point while
        // its recorded digest/stamp are already relocated: build metadata, not runtime behavior.
        (entrypoint_regex(), "${1}<ENTRY-RVA>"),
        (
            regex::Regex::new(r"rusticre:\d+").unwrap(),
            "rusticre:<PID>",
        ),
        (
            regex::Regex::new(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d").unwrap(),
            "<TIME>",
        ),
        (regex::Regex::new(r"\bpid \d+").unwrap(), "pid <PID>"),
        (
            regex::Regex::new(r"\b0x[0-9a-f]{9,16}\b").unwrap(),
            "<ADDRESS>",
        ),
        (
            regex::Regex::new(r"\b[0-9a-f]{12}\b").unwrap(),
            "<SHORT-ID>",
        ),
    ]
}

/// `relocate_entrypoint`: the frozen fixture fingerprint's linker-chosen entry RVA, relocated in the strings it appears in.
pub fn relocate_entrypoint(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(
            entrypoint_regex()
                .replace_all(text, "${1}<ENTRY-RVA>")
                .into_owned(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(relocate_entrypoint).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| {
                    (
                        entrypoint_regex()
                            .replace_all(key, "${1}<ENTRY-RVA>")
                            .into_owned(),
                        relocate_entrypoint(item),
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// `stable_apart`: ROWS with every `stable_sha256` masked, and the hashes in their order.
pub fn stable_apart(rows: &Value) -> (Value, Vec<String>) {
    pub fn walk(value: &Value, found: &mut Vec<String>) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, item)| {
                        if key == "stable_sha256"
                            && item.as_str().is_some_and(|text| text != "<STABLE_SHA256>")
                        {
                            found.push(item.as_str().unwrap().to_string());
                            (key.clone(), Value::String("<STABLE_SHA256>".into()))
                        } else {
                            (key.clone(), walk(item, found))
                        }
                    })
                    .collect(),
            ),
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| walk(item, found)).collect())
            }
            other => other.clone(),
        }
    }
    let mut found = Vec::new();
    let out = walk(rows, &mut found);
    (out, found)
}

/// `masked`: a value with per-run keys masked, the root folded to `<ROOT>` and the patterns applied.
pub fn masked(value: &Value, root: &str, extra: &[&str]) -> Value {
    let keys = masked_keys();
    pub fn inner(value: &Value, root: &str, keys: &HashSet<&str>, extra: &[&str]) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, item)| {
                        if key == "arguments" && item.is_array() {
                            // the first is what the fixture passes; the rest is whatever the registers held
                            let first = item.as_array().unwrap();
                            return (
                                key.clone(),
                                Value::Array(first.iter().take(1).cloned().collect()),
                            );
                        }
                        let masked_key = match inner(&Value::String(key.clone()), root, keys, &[]) {
                            Value::String(text) => text,
                            _ => key.clone(),
                        };
                        let masked_item =
                            if keys.contains(key.as_str()) || extra.contains(&key.as_str()) {
                                Value::String("<MASKED>".into())
                            } else {
                                inner(item, root, keys, extra)
                            };
                        (masked_key, masked_item)
                    })
                    .collect(),
            ),
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| inner(item, root, keys, extra))
                    .collect(),
            ),
            Value::String(text) => {
                let mut out = text
                    .replace(root, "<ROOT>")
                    .replace(&root.replace('\\', "\\\\"), "<ROOT>");
                for (pattern, replacement) in patterns() {
                    out = pattern.replace_all(&out, replacement).into_owned();
                }
                Value::String(out)
            }
            other => other.clone(),
        }
    }
    inner(value, root, &keys, extra)
}

/// `paths_apart`: where two replies differ, for a report that can be read.
pub fn paths_apart(left: &Value, right: &Value, at: &str) -> Vec<String> {
    if let (Value::Array(a), Value::Array(b)) = (left, right) {
        if a.len() == b.len() {
            return a
                .iter()
                .zip(b.iter())
                .enumerate()
                .flat_map(|(index, (x, y))| paths_apart(x, y, &format!("{at}/{index}")))
                .collect();
        }
    }
    if let (Value::Object(a), Value::Object(b)) = (left, right) {
        let keys_a: Vec<&String> = a.keys().collect();
        let keys_b: Vec<&String> = b.keys().collect();
        if keys_a != keys_b {
            return vec![format!("{at} keys: python {keys_a:?} native {keys_b:?}")];
        }
        return a
            .keys()
            .flat_map(|key| paths_apart(&a[key], &b[key], &format!("{at}/{key}")))
            .collect();
    }
    if left == right {
        return Vec::new();
    }
    vec![format!(
        "{at}: python {} native {}",
        serde_json::to_string(left)
            .unwrap_or_default()
            .chars()
            .take(400)
            .collect::<String>(),
        serde_json::to_string(right)
            .unwrap_or_default()
            .chars()
            .take(400)
            .collect::<String>()
    )]
}

pub fn alive(pid: u32) -> bool {
    processes::snapshot_processes()
        .iter()
        .any(|row| row.0 == pid)
}

/// `descendants`: every process under PID, by name — with the pid-reuse guard.
pub fn descendants(pid: u32) -> Vec<String> {
    let rows = processes::snapshot_processes();
    let mut found = Vec::new();
    let mut frontier: Vec<(u32, Option<u64>)> = vec![(pid, processes::created_at(pid))];
    while !frontier.is_empty() {
        let ids: HashSet<u32> = frontier.iter().map(|row| row.0).collect();
        let below: Vec<(u32, u32, String)> = rows
            .iter()
            .filter(|row| ids.contains(&row.1) && !ids.contains(&row.0))
            .filter(|row| {
                let parent_created = frontier.iter().find(|f| f.0 == row.1).and_then(|f| f.1);
                processes::started_by(row.0, parent_created)
            })
            .cloned()
            .collect();
        frontier = below
            .iter()
            .map(|row| (row.0, processes::created_at(row.0)))
            .collect();
        found.extend(below.iter().map(|row| row.2.clone()));
    }
    found
}

/// `processes_of_this_test`: the process table without what runs from a known other folder.
pub fn processes_of_this_test(root: &Path) -> Vec<(u32, u32, String)> {
    let inside = format!("{}\\", normcase_realpath(root));
    processes::snapshot_processes()
        .into_iter()
        .filter(|row| {
            if row.2.to_lowercase() != "fixture.exe" {
                return true;
            }
            match processes::image_of(row.0) {
                None => !processes::gone(row.0),
                Some(image) => normcase_realpath(Path::new(&image)).starts_with(&inside),
            }
        })
        .collect()
}

pub fn normcase_realpath(path: &Path) -> String {
    // os.path.normcase(os.path.realpath(root)): lowercase on Windows, symlinks resolved, no verbatim prefix.
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let text = resolved.to_string_lossy().into_owned();
    text.strip_prefix("\\\\?\\").unwrap_or(&text).to_lowercase()
}

pub fn is_python_name(name: &str) -> bool {
    matches!(name, "python.exe" | "pythonw.exe" | "py.exe")
}

// ---- Root: the workspace plus the targets -------------------------------------------------------------------------

/// `Root`: the test workspace plus the targets — a marked fixture (fixture mode) and an unmarked one.
pub struct Root {
    pub workspace: Workspace,
    pub root: PathBuf,
    pub marked: PathBuf,
    pub plain: PathBuf,
    pub digest: String,
    pub plain_digest: String,
    pub site_rva: i64,
    pub cell_rva: i64,
    pub prologue: String,
    /// Python's `FIXTURE` class attribute: which fixture binary this root builds from.
    pub fixture: PathBuf,
    /// Python's `STAMP_ARCH`: the architecture its watch stamp is written under.
    pub stamp_arch: &'static str,
}

impl Root {
    pub fn new(root: PathBuf) -> Self {
        Self {
            workspace: Workspace::new(root.clone()),
            root,
            marked: PathBuf::new(),
            plain: PathBuf::new(),
            digest: String::new(),
            plain_digest: String::new(),
            site_rva: 0,
            cell_rva: 0,
            prologue: String::new(),
            fixture: hy_fixture(),
            stamp_arch: "x64",
        }
    }

    /// `X86Root`: the same root built on the 32-bit fixture, its stamp named x86.
    pub fn new32(root: PathBuf) -> Self {
        let mut root = Self::new(root);
        root.fixture = hy_fixture32();
        root.stamp_arch = "x86";
        root
    }

    pub fn rebuild(&mut self) {
        self.workspace.rebuild();
        self.marked = self.root.join("fixture.exe");
        self.plain = self.root.join("plainfix.exe");
        std::fs::copy(&self.fixture, &self.plain).unwrap();
        let fixture = self.fixture.clone();
        let mut marked_bytes = std::fs::read(&fixture).unwrap();
        marked_bytes.extend_from_slice(MARKER);
        std::fs::write(&self.marked, &marked_bytes).unwrap();
        self.digest = hex_sha256(&std::fs::read(&self.marked).unwrap());
        self.plain_digest = hex_sha256(&std::fs::read(&self.plain).unwrap());
        let info = run_capture(&self.marked, &["info"], 60);
        // The system's application-compatibility check maps apphelp.dll into the first run of a file it has
        // not seen: this run is that one.
        let _ = run_capture(&self.plain, &["info"], 60);
        let fields: std::collections::HashMap<String, String> = info
            .split_whitespace()
            .filter_map(|word| {
                word.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .collect();
        self.site_rva = i64::from_str_radix(fields["RVA"].trim_start_matches("0x"), 16).unwrap();
        self.cell_rva = i64::from_str_radix(fields["CELL"].trim_start_matches("0x"), 16).unwrap();
        self.prologue = fields["BYTES"]
            .as_bytes()
            .chunks(2)
            .take(8)
            .map(|pair| std::str::from_utf8(pair).unwrap().to_uppercase())
            .collect::<Vec<_>>()
            .join(" ");
    }

    pub fn settings(&self, values: Value) {
        let mut map = serde_json::Map::new();
        map.insert("runtime_idle_s".into(), json!(120));
        if let Value::Object(extra) = values {
            for (key, item) in extra {
                map.insert(key, item);
            }
        }
        std::fs::write(
            self.root.join("data").join("backend.json"),
            hy_test_harness::pyjson::py_dumps(&Value::Object(map)),
        )
        .unwrap();
    }

    pub fn stamp(&self) {
        let folder = self.root.join("data").join("watch-stamps");
        std::fs::create_dir_all(&folder).unwrap();
        let stamp = json!({"result": "pass", "arch": self.stamp_arch, "fixture_sha256": self.digest, "frida": "17.24.3", "iterations": 100});
        std::fs::write(
            folder.join(format!("{}.json", self.stamp_arch)),
            serde_json::to_string(&stamp).unwrap(),
        )
        .unwrap();
    }

    pub fn clear_stamp(&self) {
        let _ = std::fs::remove_file(self.root.join("data").join("watch-stamps").join("x64.json"));
    }
}

pub fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

pub fn run_capture(exe: &Path, args: &[&str], _timeout_s: u64) -> String {
    let output = std::process::Command::new(exe)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

// ---- Script: one server through one scenario -----------------------------------------------------------------------

pub type AfterEach = Box<dyn FnMut(&str)>;

/// `Script`: one server through one scenario — every reply, masked, by label.
pub struct Script {
    pub server: Pipe,
    pub root_root: PathBuf,
    pub rows: Vec<(String, bool, Value)>,
    pub number: i64,
    pub pids: HashSet<u32>,
    pub owned: Vec<(String, String)>,
    pub after_each: Option<AfterEach>,
}

impl Script {
    pub fn new(server: Pipe, root: &Root) -> Self {
        Self {
            server,
            root_root: root.root.clone(),
            rows: Vec::new(),
            number: 100,
            pids: HashSet::new(),
            owned: Vec::new(),
            after_each: None,
        }
    }

    pub fn ask(&mut self, arguments: Value) -> (bool, Value) {
        self.number += 1;
        let line = request_line(self.number, "runtime", Some(&arguments), false);
        let reply_bytes = self
            .server
            .ask(&line, Duration::from_secs(90))
            .expect("the server answers")
            .expect("a reply line");
        let reply: Value = serde_json::from_slice(&reply_bytes).unwrap();
        let Some(result) = reply.get("result") else {
            return (true, reply);
        };
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        if let Some(after) = self.after_each.as_mut() {
            let action = arguments
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            after(&action);
        }
        (
            result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            value,
        )
    }

    pub fn raw(&mut self, label: &str, arguments: Value) -> Value {
        let (refused, value) = self.ask(arguments);
        let masked_value = masked(&value, &self.root_root.to_string_lossy(), &[]);
        self.rows.push((label.to_string(), refused, masked_value));
        value
    }

    pub fn call(&mut self, label: &str, action: &str, options: Value, mask: &[&str]) -> Value {
        let (refused, value) = self.ask(json!({"action": action, "options": options}));
        let masked_value = masked(&value, &self.root_root.to_string_lossy(), mask);
        self.rows.push((label.to_string(), refused, masked_value));
        value
    }

    pub fn quiet(&mut self, action: &str, options: Value) -> (bool, Value) {
        self.ask(json!({"action": action, "options": options}))
    }

    pub fn note(&mut self, label: &str, value: Value) {
        self.rows.push((label.to_string(), false, value));
    }

    pub fn spawn(&mut self, label: &str, exe: &Path, digest: &str, argv: &[String]) -> String {
        let started = self.call(
            label,
            "spawn",
            json!({"exe": exe.to_string_lossy(), "sha256": digest, "argv": argv}),
            &[],
        );
        assert!(started.get("session").is_some(), "{label}: {started:?}");
        self.pids.insert(started["pid"].as_i64().unwrap() as u32);
        self.owned.push((
            started["session"].as_str().unwrap().to_string(),
            started["owner"].as_str().unwrap().to_string(),
        ));
        started["session"].as_str().unwrap().to_string()
    }

    /// `until`: TEST() within thirty seconds, python's `Script.until`.
    pub fn until<T, F: FnMut() -> Option<T>>(&self, what: &str, mut test: F) -> T {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(value) = test() {
                return value;
            }
            assert!(Instant::now() < end, "never: {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `gone`: the worker answers its detach and then exits.
    pub fn gone(&mut self, session: &str) {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let (_, status) = self.quiet("status", json!({"session": session}));
            if status.get("worker_alive") == Some(&Value::Bool(false)) {
                return;
            }
            assert!(Instant::now() < end, "never: the worker exits ({status:?})");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn finish(&mut self) {
        let owned = std::mem::take(&mut self.owned);
        for (session, owner) in owned {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.quiet(
                    "detach",
                    json!({"session": session, "owner": owner, "force_tainted": true}),
                );
                self.gone(&session);
            }));
            let _ = result;
        }
        for pid in self.pids.clone() {
            if alive(pid) {
                end_process(
                    pid,
                    processes::created_at(pid).map(filetime_ms).unwrap_or(0),
                );
            }
        }
    }
}

/// FILETIME ticks to the milliseconds `end_process`/`is_process` compare against (unix epoch ms).
pub fn filetime_ms(ticks: u64) -> i64 {
    (ticks / 10_000 - 11_644_473_600_000) as i64
}

// ---- the scenarios -------------------------------------------------------------------------------------------------

pub fn hexu(value: i64) -> String {
    format!("{value:#x}")
}

pub fn refusals_with_no_session(s: &mut Script, root: &Root) {
    let bad = "f".repeat(32);
    s.raw("no arguments", Value::Null);
    s.raw("empty arguments", json!({}));
    s.raw("no action", json!({"options": {}}));
    s.raw("action null", json!({"action": null}));
    s.raw("action a list", json!({"action": ["status"]}));
    s.raw(
        "action not text, options not an object",
        json!({"action": 1, "options": [1]}),
    );
    s.raw("action not text", json!({"action": 1, "options": {}}));
    s.call("unknown action", "nope", json!({}), &[]);
    s.raw(
        "options not an object",
        json!({"action": "status", "options": [1]}),
    );
    s.raw("options text", json!({"action": "status", "options": "x"}));
    s.raw(
        "options false",
        json!({"action": "status", "options": false}),
    );
    s.raw("options null", json!({"action": "status", "options": null}));
    s.call("status needs a session", "status", json!({}), &[]);
    s.call(
        "status bad session",
        "status",
        json!({"session": "ABC"}),
        &[],
    );
    s.call(
        "status of a session nobody knows",
        "status",
        json!({"session": bad}),
        &[],
    );
    s.call(
        "detach of a session nobody knows",
        "detach",
        json!({"session": bad}),
        &[],
    );
    s.call(
        "modules of a session nobody knows",
        "modules",
        json!({"session": bad}),
        &[],
    );
    s.call(
        "compare in a session nobody knows",
        "compare",
        json!({"session": bad, "a": "x"}),
        &[],
    );
    s.call(
        "compare bad other session",
        "compare",
        json!({"session": bad, "other_session": "x"}),
        &[],
    );
    s.call("compare snapshot not there", "compare", json!({"session": bad, "a": format!("snap_{}", "a".repeat(64)), "b": format!("snap_{}", "a".repeat(64))}), &[]);
    s.call(
        "snapshot list of nothing",
        "snapshot",
        json!({"session": bad, "op": "list"}),
        &[],
    );
    s.call(
        "capture list of nothing",
        "capture",
        json!({"session": bad, "op": "list"}),
        &[],
    );
    s.call(
        "capture read of nothing",
        "capture",
        json!({"session": bad, "op": "read"}),
        &[],
    );
    s.call(
        "capture verify of nothing",
        "capture",
        json!({"session": bad, "op": "verify"}),
        &[],
    );
    s.call("processes limit 0", "processes", json!({"limit": 0}), &[]);
    s.call(
        "processes limit text",
        "processes",
        json!({"limit": "x"}),
        &[],
    );
    s.call(
        "processes one",
        "processes",
        json!({"limit": 1}),
        &["processes", "total", "truncated"],
    );
    let fixture = root.marked.to_string_lossy().into_owned();
    let good = json!({"exe": fixture, "sha256": root.digest});
    let with = |extra: Value| {
        let mut map = good.as_object().unwrap().clone();
        for (key, item) in extra.as_object().unwrap() {
            map.insert(key.clone(), item.clone());
        }
        Value::Object(map)
    };
    s.call(
        "spawn unknown option",
        "spawn",
        with(json!({"bad": 1})),
        &[],
    );
    s.call(
        "attach unknown option",
        "attach",
        with(json!({"argv": []})),
        &[],
    );
    s.call("spawn no exe", "spawn", json!({}), &[]);
    s.call(
        "spawn no such exe",
        "spawn",
        json!({"exe": root.root.join("none.exe").to_string_lossy(), "sha256": root.digest}),
        &[],
    );
    s.call("spawn no hash", "spawn", json!({"exe": fixture}), &[]);
    s.call(
        "spawn short hash",
        "spawn",
        json!({"exe": fixture, "sha256": "ab"}),
        &[],
    );
    s.call(
        "spawn wrong hash",
        "spawn",
        json!({"exe": fixture, "sha256": "0".repeat(64)}),
        &[],
    );
    s.call("spawn bad argv", "spawn", with(json!({"argv": "x"})), &[]);
    s.call(
        "spawn bad cwd",
        "spawn",
        with(json!({"cwd": "relative"})),
        &[],
    );
    s.call(
        "spawn bad env",
        "spawn",
        with(json!({"env": {"A=B": "x"}})),
        &[],
    );
    s.call("attach no pid", "attach", good.clone(), &[]);
    s.call("attach bool pid", "attach", with(json!({"pid": true})), &[]);
    s.call(
        "attach of another program",
        "attach",
        with(json!({"pid": std::process::id()})),
        &[],
    );
}

pub fn probes_and_captures(s: &mut Script, root: &Root) {
    let go = root.root.join("go");
    let argv: Vec<String> = vec!["hits".into(), "5".into(), go.to_string_lossy().into_owned()];
    let session = s.spawn("spawn", &root.marked.clone(), &root.digest.clone(), &argv);
    let name = root
        .marked
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let digest = root.digest.clone();
    let site =
        json!({"session": session, "module": name, "rva": hexu(root.site_rva), "sha256": digest});
    let mut good = site.as_object().unwrap().clone();
    good.insert("expect".into(), json!(root.prologue));
    good.insert("limit".into(), json!(3));
    let good = Value::Object(good);
    let merged = |extra: Value| {
        let mut map = good.as_object().unwrap().clone();
        for (key, item) in extra.as_object().unwrap() {
            map.insert(key.clone(), item.clone());
        }
        Value::Object(map)
    };
    s.call(
        "status paused",
        "status",
        json!({"session": session}),
        &["events"],
    );
    s.call(
        "status bad limit",
        "status",
        json!({"session": session, "limit": 0}),
        &[],
    );
    s.call(
        "status bad after",
        "status",
        json!({"session": session, "after": -1}),
        &[],
    );
    s.call(
        "modules limit",
        "modules",
        json!({"session": session, "limit": 0}),
        &[],
    );
    s.call(
        "modules one",
        "modules",
        json!({"session": session, "limit": 1}),
        &["total", "truncated"],
    );
    s.call(
        "threads limit",
        "threads",
        json!({"session": session, "limit": 201}),
        &[],
    );
    s.call(
        "threads one",
        "threads",
        json!({"session": session, "limit": 1}),
        &["threads", "total", "truncated"],
    );
    s.call(
        "read by rva",
        "read",
        json!({"session": session, "module": name, "rva": hexu(root.site_rva), "size": 8}),
        &[],
    );
    s.call(
        "read size",
        "read",
        json!({"session": session, "module": name, "rva": "0x0", "size": 0}),
        &[],
    );
    s.call(
        "read both",
        "read",
        json!({"session": session, "module": name, "address": "0x1000"}),
        &[],
    );
    s.call("read no module", "read", json!({"session": session}), &[]);
    s.call(
        "read outside",
        "read",
        json!({"session": session, "module": name, "rva": "0xfffffff"}),
        &[],
    );
    s.call(
        "read bad rva",
        "read",
        json!({"session": session, "module": name, "rva": "zz"}),
        &[],
    );
    s.call(
        "read wrong hash",
        "read",
        json!({"session": session, "module": name, "rva": "0x0", "sha256": "0".repeat(64)}),
        &[],
    );
    s.call(
        "read overflow",
        "read",
        json!({"session": session, "address": format!("{:#x}", u64::MAX), "size": 64}),
        &[],
    );
    s.call(
        "read bad address",
        "read",
        json!({"session": session, "address": "zz"}),
        &[],
    );
    let fields = json!([
        {"name": "first", "offset": 0, "type": "u32"},
        {"name": "raw", "offset": 4, "type": "bytes", "size": 4},
    ]);
    s.call("read typed by layout", "read", json!({"session": session, "module": name, "rva": hexu(root.site_rva), "size": 8, "layout": fields, "type_name": "Declared", "layout_source": {"by": "test"}}), &[]);
    s.call(
        "read bad layout",
        "read",
        json!({"session": session, "module": name, "rva": "0x0", "layout": 1}),
        &[],
    );
    s.call("read bad layout field", "read", json!({"session": session, "module": name, "rva": "0x0", "layout": [{"name": "x", "offset": 0, "type": "nope"}]}), &[]);
    s.call(
        "patches no rows",
        "patches",
        json!({"session": session}),
        &[],
    );
    s.call("patches clean", "patches", json!({"session": session, "rows": [{"module": name, "rva": hexu(root.site_rva), "size": 8, "name": "site"}]}), &[]);
    s.call(
        "patches size",
        "patches",
        json!({"session": session, "rows": [{"module": name, "rva": "0x0", "size": 65}]}),
        &[],
    );
    s.call(
        "patches row not an object",
        "patches",
        json!({"session": session, "rows": [1]}),
        &[],
    );
    s.call(
        "wrong owner",
        "observe",
        merged(json!({"owner": "wrong"})),
        &[],
    );
    s.call("observe no hash", "observe", json!({"session": session, "module": name, "rva": hexu(root.site_rva), "expect": root.prologue}), &[]);
    s.call("observe no expect", "observe", site.clone(), &[]);
    s.call(
        "observe mismatch",
        "observe",
        merged(json!({"expect": "00 00 00 00 00"})),
        &[],
    );
    s.call("observe limit", "observe", merged(json!({"limit": 0})), &[]);
    s.call(
        "observe bad capture",
        "observe",
        merged(json!({"capture": 1})),
        &[],
    );
    s.call(
        "observe sample for a break",
        "break",
        merged(json!({"sample": {}})),
        &[],
    );
    s.call(
        "observe bad sample",
        "observe",
        merged(json!({"sample": {"window_s": 0}, "capture": [{"arg": 0, "size": 4, "as": "u32"}]})),
        &[],
    );
    s.call(
        "observe bad convention",
        "observe",
        merged(json!({"convention": "pascal"})),
        &[],
    );
    s.call(
        "observe no such export",
        "observe",
        json!({"session": session, "module": name, "export": "nope", "sha256": digest}),
        &[],
    );
    s.call("resume", "resume", json!({"session": session}), &[]);
    s.call("resume twice", "resume", json!({"session": session}), &[]);
    s.call(
        "continue a hook that is not paused",
        "continue",
        json!({"session": session, "hook_id": "x"}),
        &[],
    );
    s.call(
        "continue nothing",
        "continue",
        json!({"session": session}),
        &[],
    );
    s.call("unload nothing", "unload", json!({"session": session}), &[]);
    let captures = json!([{"arg": 0, "as": "u64", "label": "index"}]);
    let hook = s.call(
        "observe",
        "observe",
        merged(json!({"capture": captures})),
        &[],
    )["hook_id"]
        .as_str()
        .unwrap()
        .to_string();
    s.call(
        "capture bad option",
        "capture",
        json!({"session": session, "op": "start", "nope": 1}),
        &[],
    );
    s.call(
        "capture bad op",
        "capture",
        json!({"session": session, "op": "nope"}),
        &[],
    );
    s.call(
        "capture bad name",
        "capture",
        json!({"session": session, "op": "start", "name": ".bad"}),
        &[],
    );
    s.call(
        "capture stop none open",
        "capture",
        json!({"session": session, "op": "stop"}),
        &[],
    );
    s.call(
        "capture start",
        "capture",
        json!({"session": session, "op": "start", "name": "win"}),
        &[],
    );
    s.call(
        "capture start twice",
        "capture",
        json!({"session": session, "op": "start"}),
        &[],
    );
    s.call(
        "capture stop wrong",
        "capture",
        json!({"session": session, "op": "stop", "capture": "other"}),
        &[],
    );
    s.call(
        "capture read while open",
        "capture",
        json!({"session": session, "op": "read", "name": "win", "limit": 0}),
        &[],
    );
    std::fs::write(&go, "go").unwrap();

    let hook_for_count = hook.clone();
    let session_for_count = session.clone();
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let (_, counters) = s.quiet(
            "capture",
            json!({"session": session_for_count, "op": "counters"}),
        );
        if counters["hooks"][&hook_for_count]["seen"].as_i64() == Some(5) {
            break;
        }
        assert!(Instant::now() < end, "never: all five hits counted");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300));
    s.call(
        "capture counters",
        "capture",
        json!({"session": session, "op": "counters"}),
        &["counters", "log"],
    );
    s.call(
        "status has the hook",
        "status",
        json!({"session": session, "limit": 200}),
        &[],
    );
    s.call(
        "capture stop",
        "capture",
        json!({"session": session, "op": "stop", "capture": "win"}),
        &[],
    );
    s.call(
        "capture read",
        "capture",
        json!({"session": session, "op": "read", "capture": "win", "limit": 200}),
        &[],
    );
    s.call(
        "capture read page",
        "capture",
        json!({"session": session, "op": "read", "capture": "win", "limit": 1}),
        &[],
    );
    s.call(
        "capture read bad limit",
        "capture",
        json!({"session": session, "op": "read", "capture": "win", "limit": 0}),
        &[],
    );
    s.call(
        "capture verify",
        "capture",
        json!({"session": session, "op": "verify", "capture": "win"}),
        &[],
    );
    s.call(
        "capture verify log",
        "capture",
        json!({"session": session, "op": "verify"}),
        &[],
    );
    s.call(
        "capture list",
        "capture",
        json!({"session": session, "op": "list"}),
        &[],
    );
    s.call(
        "unload wrong",
        "unload",
        json!({"session": session, "hook_id": "x"}),
        &[],
    );
    s.call(
        "unload",
        "unload",
        json!({"session": session, "hook_id": hook}),
        &[],
    );
    s.call(
        "unload twice",
        "unload",
        json!({"session": session, "hook_id": hook}),
        &[],
    );
    s.call(
        "snapshot bad option",
        "snapshot",
        json!({"session": session, "nope": 1}),
        &[],
    );
    s.call(
        "snapshot bad op",
        "snapshot",
        json!({"session": session, "op": "x"}),
        &[],
    );
    s.call(
        "snapshot bad name",
        "snapshot",
        json!({"session": session, "name": ".x"}),
        &[],
    );
    s.call(
        "snapshot bad regions",
        "snapshot",
        json!({"session": session, "regions": 1}),
        &[],
    );
    s.call(
        "snapshot bad modules limit",
        "snapshot",
        json!({"session": session, "modules_limit": 0}),
        &[],
    );
    s.call(
        "snapshot bad hash modules",
        "snapshot",
        json!({"session": session, "hash_modules": 1}),
        &[],
    );
    s.call(
        "snapshot bad region",
        "snapshot",
        json!({"session": session, "regions": [1]}),
        &[],
    );
    s.call(
        "snapshot unknown region field",
        "snapshot",
        json!({"session": session, "regions": [{"name": "a", "nope": 1}]}),
        &[],
    );
    s.call(
        "snapshot region no name",
        "snapshot",
        json!({"session": session, "regions": [{"size": 4}]}),
        &[],
    );
    s.call(
        "snapshot region size",
        "snapshot",
        json!({"session": session, "regions": [{"name": "a", "size": 0}]}),
        &[],
    );
    s.call(
        "snapshot region twice",
        "snapshot",
        json!({"session": session, "regions": [
            {"name": "a", "module": name, "rva": "0x0", "size": 4, "sha256": digest},
            {"name": "a", "module": name, "rva": "0x0", "size": 4, "sha256": digest},
        ]}),
        &[],
    );
    let region = json!({"name": "cell", "module": name, "rva": hexu(root.cell_rva), "size": 8, "sha256": digest, "layout": [{"name": "value", "offset": 0, "type": "u64"}]});
    let unread = json!({"name": "gone", "address": "0x10", "size": 4});
    let first = s.call(
        "snapshot",
        "snapshot",
        json!({"session": session, "name": "one", "regions": [region.clone(), unread]}),
        &["modules", "counters", "threads"],
    );
    let second = s.call(
        "snapshot again",
        "snapshot",
        json!({"session": session, "name": "two", "regions": [region]}),
        &["modules", "counters", "threads"],
    );
    s.call(
        "snapshot list",
        "snapshot",
        json!({"session": session, "op": "list"}),
        &["stable_sha256"],
    );
    let a = first["snapshot"].as_str().unwrap().to_string();
    let b = second["snapshot"].as_str().unwrap().to_string();
    s.call(
        "compare",
        "compare",
        json!({"session": session, "a": a, "b": b}),
        &["a", "b", "stable_sha256"],
    );
    s.call("compare predicate", "compare", json!({"session": session, "a": a, "b": b, "predicates": [{"path": "name", "op": "changed"}, {"path": "version", "op": "unchanged"}]}), &["a", "b", "stable_sha256"]);
    s.call(
        "compare bad predicate",
        "compare",
        json!({"session": session, "a": a, "b": b, "predicates": [{"path": "x", "op": "nope"}]}),
        &[],
    );
    s.call(
        "compare bad mask",
        "compare",
        json!({"session": session, "a": a, "b": b, "mask": 1}),
        &[],
    );
    s.call(
        "compare unknown option",
        "compare",
        json!({"session": session, "a": a, "b": b, "nope": 1}),
        &[],
    );
    s.call(
        "observe x86 convention",
        "observe",
        merged(json!({"convention": "thiscall"})),
        &[],
    );
    s.call("detach", "detach", json!({"session": session}), &[]);
    s.gone(&session.clone());
    s.call(
        "status after detach",
        "status",
        json!({"session": session}),
        &["state"],
    );
    s.call(
        "modules after detach",
        "modules",
        json!({"session": session}),
        &[],
    );
    s.call(
        "capture list after detach",
        "capture",
        json!({"session": session, "op": "list"}),
        &[],
    );
    s.call(
        "compare after detach",
        "compare",
        json!({"session": session, "a": a, "b": b}),
        &["a", "b", "stable_sha256"],
    );
    s.owned.clear();
}

pub fn breakpoints(s: &mut Script, root: &Root) {
    let argv: Vec<String> = vec!["pause".into()];
    let session = s.spawn(
        "spawn pause",
        &root.marked.clone(),
        &root.digest.clone(),
        &argv,
    );
    let pid = *s.pids.iter().find(|pid| alive(**pid)).unwrap();
    let good = json!({"session": session, "module": root.marked.file_name().unwrap().to_string_lossy(), "rva": hexu(root.site_rva), "sha256": root.digest, "expect": root.prologue, "limit": 3});
    s.call("break", "break", good, &[]);
    s.call(
        "resume into the break",
        "resume",
        json!({"session": session}),
        &[],
    );

    let session_park = session.clone();
    let end = Instant::now() + Duration::from_secs(30);
    let hook = loop {
        let (_, status) = s.quiet("status", json!({"session": session_park}));
        if let Some(hooks) = status.get("paused_hooks").and_then(Value::as_array) {
            if !hooks.is_empty() {
                break hooks[0].as_str().unwrap().to_string();
            }
        }
        assert!(Instant::now() < end, "never: the break parks");
        std::thread::sleep(Duration::from_millis(50));
    };
    s.call(
        "break event",
        "status",
        json!({"session": session, "limit": 200}),
        &["spawn_paused"],
    );
    s.call(
        "capture counters while parked",
        "capture",
        json!({"session": session, "op": "counters"}),
        &["counters", "log"],
    );
    s.call(
        "continue wrong",
        "continue",
        json!({"session": session, "hook_id": "x"}),
        &[],
    );
    s.call(
        "continue",
        "continue",
        json!({"session": session, "hook_id": hook}),
        &["state"],
    );
    let end = Instant::now() + Duration::from_secs(30);
    while alive(pid) {
        assert!(Instant::now() < end, "never: the target goes on and exits");
        std::thread::sleep(Duration::from_millis(50));
    }
    s.note("target exited after continue", json!(true));
    let session_see = session.clone();
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let (_, status) = s.quiet("status", json!({"session": session_see}));
        if status
            .get("detached")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            break;
        }
        assert!(Instant::now() < end, "never: the session sees it");
        std::thread::sleep(Duration::from_millis(50));
    }
    s.call(
        "resume after exit",
        "resume",
        json!({"session": session}),
        &[],
    );
    s.call(
        "detach after exit",
        "detach",
        json!({"session": session}),
        &[],
    );
    s.gone(&session.clone());
    s.owned.clear();
    // c: a paused spawn given up on is resumed, or it would stay suspended for good.
    let session = s.spawn(
        "spawn to give up on",
        &root.marked.clone(),
        &root.digest.clone(),
        &["pause".into()],
    );
    let pid = s
        .pids
        .iter()
        .copied()
        .max_by_key(|pid| alive(*pid))
        .unwrap();
    s.call(
        "detach a paused spawn",
        "detach",
        json!({"session": session}),
        &[],
    );
    s.gone(&session.clone());
    let end = Instant::now() + Duration::from_secs(30);
    while alive(pid) {
        assert!(
            Instant::now() < end,
            "never: the resumed target runs to its end"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    s.note("a paused spawn detached runs to its end", json!(true));
    s.owned.clear();
}

pub fn memory_writes(s: &mut Script, root: &Root) {
    let name = root
        .marked
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let digest = root.digest.clone();
    let argv: Vec<String> = vec![
        "hits".into(),
        "1".into(),
        root.root.join("never").to_string_lossy().into_owned(),
    ];
    let session = s.spawn(
        "spawn for writes",
        &root.marked.clone(),
        &digest.clone(),
        &argv,
    );
    s.call("resume", "resume", json!({"session": session}), &[]);
    let cell = json!({"session": session, "module": name, "rva": hexu(root.cell_rva)});
    let merged_cell = |extra: Value| {
        let mut map = cell.as_object().unwrap().clone();
        for (key, item) in extra.as_object().unwrap() {
            map.insert(key.clone(), item.clone());
        }
        Value::Object(map)
    };
    let before = s.call(
        "read the cell",
        "read",
        merged_cell(json!({"size": 8})),
        &[],
    )["bytes"]
        .as_str()
        .unwrap()
        .to_string();
    let other = "11 22 33 44 55 66 77 88";
    let change = merged_cell(
        json!({"reason": "a test changes this cell", "expect": before, "bytes": other}),
    );
    s.call("write not listed", "write", change.clone(), &[]);
    s.call(
        "watch not listed",
        "watch",
        json!({"session": session}),
        &[],
    );
    root.settings(json!({"runtime_fixture_sha256": [digest]}));
    s.call("write bad op", "write", merged_cell(json!({"reason": "a test changes this cell", "expect": before, "bytes": other, "op": "x"})), &[]);
    s.call(
        "write no reason",
        "write",
        merged_cell(json!({"expect": before, "bytes": other})),
        &[],
    );
    s.call(
        "write short reason",
        "write",
        merged_cell(json!({"reason": "short", "expect": before, "bytes": other})),
        &[],
    );
    s.call(
        "write bad hex",
        "write",
        merged_cell(json!({"reason": "a test changes this cell", "expect": before, "bytes": "zz"})),
        &[],
    );
    s.call("write too long", "write", merged_cell(json!({"reason": "a test changes this cell", "expect": before, "bytes": vec!["00"; 65].join(" ")})), &[]);
    s.call(
        "write lengths differ",
        "write",
        merged_cell(json!({"reason": "a test changes this cell", "expect": before, "bytes": "00"})),
        &[],
    );
    s.call("write both", "write", merged_cell(json!({"reason": "a test changes this cell", "expect": before, "bytes": other, "address": "0x1000"})), &[]);
    s.call("write bad address", "write", json!({"session": session, "address": "zz", "reason": "a test changes this cell", "expect": before, "bytes": other}), &[]);
    s.call("write unmapped", "write", json!({"session": session, "address": "0x10", "reason": "a test changes this cell", "expect": before, "bytes": other}), &[]);
    s.call("write over the top", "write", json!({"session": session, "address": format!("{:#x}", u64::MAX), "reason": "a test changes this cell", "expect": before, "bytes": other}), &[]);
    s.call("write mismatch", "write", merged_cell(json!({"reason": "a test changes this cell", "expect": "99 99 99 99 99 99 99 99", "bytes": other})), &[]);
    s.call("write in code", "write", json!({"session": session, "module": name, "rva": hexu(root.site_rva), "reason": "a test changes this cell", "expect": root.prologue, "bytes": root.prologue}), &[]);
    s.call("write", "write", change.clone(), &[]);
    s.call(
        "the write is there",
        "read",
        merged_cell(json!({"size": 8})),
        &[],
    );
    let log = s.call(
        "write log",
        "write",
        json!({"session": session, "op": "log"}),
        &[],
    );
    s.call(
        "status counts writes",
        "status",
        json!({"session": session, "limit": 1}),
        &["events", "truncated"],
    );
    s.call(
        "undo unknown",
        "write",
        json!({"session": session, "op": "undo", "id": "x"}),
        &[],
    );
    let entry = log["writes"][0]["id"].as_str().unwrap().to_string();
    s.call(
        "undo",
        "write",
        json!({"session": session, "op": "undo", "id": entry}),
        &[],
    );
    s.call(
        "the undo is there",
        "read",
        merged_cell(json!({"size": 8})),
        &[],
    );
    s.call(
        "undo twice",
        "write",
        json!({"session": session, "op": "undo", "id": entry}),
        &[],
    );
    s.call("write again", "write", change.clone(), &[]);
    s.call("change behind it", "write", merged_cell(json!({"reason": "a test changes this cell", "expect": other, "bytes": "01 01 01 01 01 01 01 01"})), &[]);
    let (_, middle_log) = s.quiet("write", json!({"session": session, "op": "log"}));
    let middle = middle_log["writes"][1]["id"].as_str().unwrap().to_string();
    s.call(
        "undo the middle one",
        "write",
        json!({"session": session, "op": "undo", "id": middle}),
        &[],
    );
    s.call(
        "write log after",
        "write",
        json!({"session": session, "op": "log"}),
        &[],
    );
    s.call("detach writes", "detach", json!({"session": session}), &[]);
    s.gone(&session.clone());
    s.owned.clear();
    for pid in s.pids.clone() {
        if alive(pid) {
            end_process(
                pid,
                processes::created_at(pid).map(filetime_ms).unwrap_or(0),
            );
        }
    }
    root.settings(json!({}));
}

pub fn authorized_targets(s: &mut Script, root: &Root) {
    let name = root
        .plain
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let digest = root.plain_digest.clone();
    root.settings(json!({"runtime_fixture_sha256": [digest]}));
    let argv: Vec<String> = vec![
        "hits".into(),
        "1".into(),
        root.root.join("never").to_string_lossy().into_owned(),
    ];
    let session = s.spawn(
        "spawn unmarked",
        &root.plain.clone(),
        &digest.clone(),
        &argv,
    );
    s.call("resume", "resume", json!({"session": session}), &[]);
    let cell = json!({"session": session, "module": name, "rva": hexu(root.cell_rva)});
    let merged_cell = |extra: Value| {
        let mut map = cell.as_object().unwrap().clone();
        for (key, item) in extra.as_object().unwrap() {
            map.insert(key.clone(), item.clone());
        }
        Value::Object(map)
    };
    let before = s.call(
        "read the cell",
        "read",
        merged_cell(json!({"size": 8})),
        &[],
    )["bytes"]
        .as_str()
        .unwrap()
        .to_string();
    let change = merged_cell(
        json!({"reason": "a test changes this cell", "expect": before, "bytes": before}),
    );
    s.call("listed but not marked", "write", change.clone(), &[]);
    s.call(
        "watch listed but not marked",
        "watch",
        json!({"session": session}),
        &[],
    );
    let ranges = json!([{"module": name, "rva_start": hexu(root.cell_rva), "rva_end": hexu(root.cell_rva + 8)}]);
    let allowed = json!({"sha256": digest, "actions": ["write"], "max_size": 8, "ranges": ranges});
    root.settings(json!({"runtime_authorized_targets": [{"sha256": "0".repeat(64), "actions": ["write"], "max_size": 8, "ranges": allowed["ranges"]}]}));
    s.call("another build is authorized", "write", change.clone(), &[]);
    root.settings(json!({"runtime_authorized_targets": [{"sha256": digest}]}));
    s.call("a broken authorization", "write", change.clone(), &[]);
    root.settings(json!({"runtime_authorized_targets": [allowed]}));
    s.call("authorized write", "write", change.clone(), &[]);
    s.call(
        "authorized log",
        "write",
        json!({"session": session, "op": "log"}),
        &[],
    );
    s.call("outside the range", "write", merged_cell(json!({"reason": "a test changes this cell", "expect": before, "bytes": before, "rva": hexu(root.cell_rva + 8)})), &[]);
    s.call("watch without a stamp", "watch", json!({"session": session, "op": "arm", "reason": "watching this cell", "module": name, "rva": hexu(root.cell_rva), "size": 8}), &[]);
    s.call(
        "authorized watch list",
        "watch",
        json!({"session": session}),
        &[],
    );
    s.call(
        "detach authorized",
        "detach",
        json!({"session": session}),
        &[],
    );
    s.gone(&session.clone());
    s.owned.clear();
    for pid in s.pids.clone() {
        if alive(pid) {
            end_process(
                pid,
                processes::created_at(pid).map(filetime_ms).unwrap_or(0),
            );
        }
    }
    root.settings(json!({}));
}

pub fn watches(s: &mut Script, root: &Root) {
    let name = root
        .marked
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let digest = root.digest.clone();
    root.settings(json!({"runtime_fixture_sha256": [digest]}));
    let argv: Vec<String> = vec!["watch".into(), "4000".into()];
    let session = s.spawn(
        "spawn for a watch",
        &root.marked.clone(),
        &digest.clone(),
        &argv,
    );
    let arm = json!({"session": session, "module": name, "rva": hexu(root.cell_rva), "op": "arm", "reason": "watching this cell", "size": 8, "limit": 3});
    let merged_arm = |extra: Value| {
        let mut map = arm.as_object().unwrap().clone();
        for (key, item) in extra.as_object().unwrap() {
            map.insert(key.clone(), item.clone());
        }
        Value::Object(map)
    };
    s.call(
        "watch list empty",
        "watch",
        json!({"session": session}),
        &[],
    );
    s.call(
        "watch bad op",
        "watch",
        json!({"session": session, "op": "x"}),
        &[],
    );
    s.call("arm without a stamp", "watch", arm.clone(), &[]);
    root.stamp();
    s.call(
        "arm short reason",
        "watch",
        merged_arm(json!({"reason": "short"})),
        &[],
    );
    s.call("arm bad size", "watch", merged_arm(json!({"size": 3})), &[]);
    s.call(
        "arm bad access",
        "watch",
        merged_arm(json!({"access": "read"})),
        &[],
    );
    s.call(
        "arm bad limit",
        "watch",
        merged_arm(json!({"limit": 0})),
        &[],
    );
    s.call(
        "arm unaligned",
        "watch",
        merged_arm(json!({"rva": hexu(root.cell_rva + 1)})),
        &[],
    );
    s.call(
        "arm in code",
        "watch",
        merged_arm(json!({"rva": hexu(root.site_rva & !7), "size": 8})),
        &[],
    );
    s.call("arm unmapped", "watch", json!({"session": session, "op": "arm", "reason": "watching this cell", "address": "0x10", "size": 8}), &[]);
    s.call(
        "rearm unknown",
        "watch",
        json!({"session": session, "op": "rearm", "watch": "x"}),
        &[],
    );
    s.call(
        "disarm unknown",
        "watch",
        json!({"session": session, "op": "disarm", "watch": "x"}),
        &[],
    );
    let armed = s.call("arm", "watch", arm.clone(), &["threads"]);
    let watch = armed["watch"]["id"].as_str().unwrap().to_string();
    s.call(
        "status names the watch",
        "status",
        json!({"session": session, "limit": 1}),
        &["events", "truncated"],
    );
    s.call("resume", "resume", json!({"session": session}), &[]);

    let watch_id = watch.clone();
    let session_full = session.clone();
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let (_, listed) = s.quiet("watch", json!({"session": session_full}));
        assert!(listed.is_object(), "the watch list failed: {listed}");
        let full = listed["watches"].as_array().is_some_and(|rows| {
            rows.iter().any(|row| {
                row["id"].as_str() == Some(watch_id.as_str())
                    && row["seen"].as_i64().unwrap_or(0) >= 5
            })
        });
        if full {
            break;
        }
        assert!(
            Instant::now() < end,
            "never: the five writes of the first thread are seen"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(200));
    s.call(
        "watch list",
        "watch",
        json!({"session": session}),
        &["threads", "failed"],
    );
    s.call(
        "hits in the log",
        "status",
        json!({"session": session, "limit": 200}),
        &["spawn_paused"],
    );
    s.call(
        "rearm",
        "watch",
        json!({"session": session, "op": "rearm", "watch": watch}),
        &["threads", "added", "seen"],
    );
    s.call(
        "disarm",
        "watch",
        json!({"session": session, "op": "disarm", "watch": watch}),
        &["threads", "still_enabled", "seen"],
    );
    s.call(
        "disarm again",
        "watch",
        json!({"session": session, "op": "disarm", "watch": watch}),
        &["threads", "still_enabled", "seen"],
    );
    s.call(
        "rearm a clear one",
        "watch",
        json!({"session": session, "op": "rearm", "watch": watch}),
        &[],
    );
    s.call(
        "detach after the watch",
        "detach",
        json!({"session": session}),
        &[],
    );
    s.gone(&session.clone());
    s.owned.clear();
    root.clear_stamp();
    root.settings(json!({}));
    for pid in s.pids.clone() {
        if alive(pid) {
            end_process(
                pid,
                processes::created_at(pid).map(filetime_ms).unwrap_or(0),
            );
        }
    }
}

// ---- the drivers ---------------------------------------------------------------------------------------------------

/// `pe_stamp`: the COFF header's TimeDateStamp as a reply shows it.
pub fn pe_stamp(data: &[u8]) -> String {
    let header = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    format!(
        "{:#x}",
        u32::from_le_bytes(data[header + 8..header + 12].try_into().unwrap())
    )
}

/// `built_values`: what a reply can hold of this machine's build — relocated in a recording.
pub fn built_values() -> Vec<(String, String)> {
    let data = std::fs::read(hy_fixture()).unwrap();
    let mut marked = data.clone();
    marked.extend_from_slice(MARKER);
    vec![
        ("FIXTURE_SHA256".into(), hex_sha256(&marked)),
        ("PLAIN_FIXTURE_SHA256".into(), hex_sha256(&data)),
        (
            "AGENT_SHA256".into(),
            hex_sha256(&std::fs::read(packaged_dll()).unwrap()),
        ),
        ("FIXTURE_STAMP".into(), pe_stamp(&data)),
    ]
}

pub fn native(
    env: &std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString>,
    cwd: &Path,
) -> Pipe {
    Pipe::spawn(&binary(), &["mcp"], Some(env), cwd).expect("the server starts")
}

pub fn tempdir(prefix: &str) -> PathBuf {
    let base = std::env::var("HYDRALYSIS_TEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let folder = base.join(format!("{prefix}-{}", uuid::Uuid::new_v4().as_simple()));
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

pub fn recording(case: &str, temp: &Path) -> Recording {
    let mut recording = Recording::new("test_runtime_native", case).expect("recording");
    recording
        .relocate("FOLDER", temp.to_string_lossy().into_owned())
        .expect("relocate FOLDER");
    for (key, value) in built_values() {
        recording
            .relocate(key, value)
            .expect("relocate build value");
    }
    recording
}

pub fn env_with(
    workspace: &Workspace,
    extra: &[(&str, &str)],
) -> std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> {
    let mut env = workspace.environment();
    env.insert("HYDRALYSIS_WORKER_IDLE_S".into(), "120".into());
    for (key, value) in extra {
        env.insert((*key).into(), (*value).into());
    }
    env
}

/// `run_on`: one scenario on a fresh rebuild; the rows it recorded, masked.
pub fn run_on(
    root: &mut Root,
    scenario: fn(&mut Script, &Root),
    watch: bool,
    python_seen: &mut Vec<String>,
) -> Vec<(String, bool, Value)> {
    root.rebuild();
    root.settings(json!({}));
    let env = env_with(&root.workspace, &[]);
    let server = native(&env, &root.root);
    let mut script = Script::new(server, root);
    server_initialise(&mut script);
    if watch {
        run_scenario_watched(&mut script, root, scenario, python_seen);
    } else {
        scenario(&mut script, root);
    }
    script.finish();
    script.server.close();
    root.workspace.stop_workers();
    script.rows
}

pub fn server_initialise(script: &mut Script) {
    let answered = script
        .server
        .ask(INITIALIZE, Duration::from_secs(90))
        .expect("the server answers");
    assert!(answered.is_some(), "an initialize reply");
}

pub fn run_scenario_watched(
    script: &mut Script,
    root: &Root,
    scenario: fn(&mut Script, &Root),
    python_seen: &mut Vec<String>,
) {
    let pid = script.server.pid();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_in_hook = seen.clone();
    script.after_each = Some(Box::new(move |action| {
        let names = descendants(pid);
        seen_in_hook.lock().unwrap().extend(names.iter().cloned());
        let offenders: Vec<String> = names
            .iter()
            .filter(|name| is_python_name(&name.to_lowercase()))
            .cloned()
            .collect();
        assert!(offenders.is_empty(), "{action} started {offenders:?}");
    }));
    scenario(script, root);
    script.after_each = None;
    python_seen.extend(seen.lock().unwrap().iter().cloned());
}

/// `relocate_fixture_header`: bytes 0x3c..0x3f of the fixture's first page are the linker-chosen
/// PE header offset, which changed with the toolchain.
pub fn relocate_fixture_header(rows: &mut [(String, bool, Value)]) {
    for row in rows.iter_mut() {
        if row.0 == "read bad layout field" {
            if let Some(text) = row.2.get("bytes").and_then(Value::as_str) {
                let mut parts: Vec<String> = text.split(' ').map(str::to_string).collect();
                if parts.len() >= 0x40 {
                    for part in parts.iter_mut().take(0x40).skip(0x3C) {
                        *part = "<PE-OFFSET>".into();
                    }
                    row.2["bytes"] = Value::String(parts.join(" "));
                }
            }
        }
    }
}

/// The recorded rows (a list of (label, refused, value) triples) as plain JSON.
pub fn rows_of(recorded: &RecordedValue) -> Vec<(String, bool, Value)> {
    let items = match recorded {
        RecordedValue::List(items) => items.clone(),
        other => panic!("the recorded rows are a list, not {other:?}"),
    };
    items
        .iter()
        .map(|item| {
            let triple = match item {
                RecordedValue::Tuple(parts) | RecordedValue::List(parts) => parts.clone(),
                other => panic!("a row is a triple, not {other:?}"),
            };
            let label = match &triple[0] {
                RecordedValue::Str(text) => text.clone(),
                other => panic!("a label is text, not {other:?}"),
            };
            let refused = match &triple[1] {
                RecordedValue::Bool(flag) => *flag,
                other => panic!("refused is a bool, not {other:?}"),
            };
            (label, refused, json_of(&triple[2]))
        })
        .collect()
}

/// A recorded value as plain JSON; tuples become arrays (they compare as sequences).
pub fn json_of(value: &RecordedValue) -> Value {
    match value {
        RecordedValue::Null => Value::Null,
        RecordedValue::Bool(flag) => json!(flag),
        RecordedValue::Int(number) => json!(number),
        RecordedValue::Float(number) => json!(number),
        RecordedValue::Str(text) => Value::String(text.clone()),
        RecordedValue::Bytes(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        RecordedValue::List(items) | RecordedValue::Tuple(items) => {
            Value::Array(items.iter().map(json_of).collect())
        }
        RecordedValue::Dict(pairs) => Value::Object(
            pairs
                .iter()
                .map(|(key, item)| {
                    let key = match json_of(key) {
                        Value::String(text) => text,
                        other => panic!("a dict key is text, not {other}"),
                    };
                    (key, json_of(item))
                })
                .collect(),
        ),
    }
}

/// One scenario by name, python's `SCENARIOS` values.
pub type ScenarioFn = fn(&mut Script, &Root);

/// `SCENARIOS`: the six by name, as python's table.
pub fn scenarios() -> [(&'static str, ScenarioFn); 6] {
    [
        ("refusals", refusals_with_no_session),
        ("probes", probes_and_captures),
        ("breakpoints", breakpoints),
        ("writes", memory_writes),
        ("authorized", authorized_targets),
        ("watches", watches),
    ]
}

pub fn differential(case: &str, scenario: fn(&mut Script, &Root)) {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let root_path = temp.join("w");
    let mut root = Root::new(root_path.clone());
    let mut recording = recording(case, &temp);
    let recorded = recording
        .reference("rows", false)
        .expect("the recorded rows");
    let mut python_rows = rows_of(&recorded);
    for row in python_rows.iter_mut() {
        row.2 = renamed_hints(&row.2);
    }
    let host_rows_raw = run_on(&mut root, scenario, false, &mut Vec::new());
    let (host_rows_stable, _) = stable_apart(&json!(host_rows_raw
        .iter()
        .map(|(l, r, v)| json!([l, r, v]))
        .collect::<Vec<_>>()));
    let mut host_rows: Vec<(String, bool, Value)> = host_rows_raw
        .iter()
        .enumerate()
        .map(|(index, (label, refused, _))| {
            let triple = &host_rows_stable[index];
            (label.clone(), *refused, triple[2].clone())
        })
        .collect();
    let mut python_rows = python_rows;
    relocate_fixture_header(&mut python_rows);
    relocate_fixture_header(&mut host_rows);
    let python_labels: Vec<&str> = python_rows.iter().map(|row| row.0.as_str()).collect();
    let host_labels: Vec<&str> = host_rows.iter().map(|row| row.0.as_str()).collect();
    assert_eq!(python_labels, host_labels, "the labels of {case}");
    let mut report = String::new();
    let mut different = Vec::new();
    for (p, h) in python_rows.iter().zip(host_rows.iter()) {
        if p != h {
            different.push(p.0.clone());
            let lines = paths_apart(&json!([p.1, p.2]), &json!([h.1, h.2]), "");
            report.push_str(&format!("{}\n{}\n", p.0, lines.join("\n")));
        }
    }
    if let Ok(out) = std::env::var("HYDRALYSIS_DIFF_REPORT") {
        let _ = std::fs::write(format!("{out}.{case}"), &report);
    }
    assert!(
        different.is_empty(),
        "{} of {} differ\n{:.6000}",
        different.len(),
        python_rows.len(),
        report
    );
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

// ---- RuntimeDifferential -------------------------------------------------------------------------------------------

#[test]
pub fn test_refusals_with_no_session() {
    differential(
        "RuntimeDifferential.test_refusals_with_no_session",
        refusals_with_no_session,
    );
}

#[test]
pub fn test_probes_captures_and_snapshots() {
    differential(
        "RuntimeDifferential.test_probes_captures_and_snapshots",
        probes_and_captures,
    );
}

#[test]
pub fn test_breakpoints() {
    differential("RuntimeDifferential.test_breakpoints", breakpoints);
}

#[test]
pub fn test_memory_writes() {
    differential("RuntimeDifferential.test_memory_writes", memory_writes);
}

#[test]
pub fn test_authorized_targets() {
    differential(
        "RuntimeDifferential.test_authorized_targets",
        authorized_targets,
    );
}

#[test]
pub fn test_watches() {
    differential("RuntimeDifferential.test_watches", watches);
}

/// `test_a_whole_x64_session_starts_no_python`: no process under the executable may ever be Python.
#[test]
pub fn test_a_whole_x64_session_starts_no_python() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let mut root = Root::new(temp.join("w"));
    let mut seen = Vec::new();
    for scenario in [
        refusals_with_no_session as fn(&mut Script, &Root),
        probes_and_captures,
        breakpoints,
        memory_writes,
        authorized_targets,
        watches,
    ] {
        let rows = run_on(&mut root, scenario, true, &mut seen);
        let needed: Vec<String> = rows
            .iter()
            .filter(|(_, _, value)| {
                serde_json::to_string(value)
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains("python worker")
            })
            .map(|(label, _, _)| label.clone())
            .collect();
        assert!(needed.is_empty(), "these calls needed Python: {needed:?}");
    }
    assert!(
        seen.iter().any(|name| name.to_lowercase() == "fixture.exe"),
        "the watcher did see the live tree: {seen:?}"
    );
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

/// `test_the_recorder_has_nothing_to_install`: setup/inspect/install start no Python and name the library.
#[test]
pub fn test_the_recorder_has_nothing_to_install() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let mut root = Root::new(temp.join("w"));
    root.rebuild();
    root.settings(json!({}));
    let env = root.workspace.environment();
    let mut server = native(&env, &root.root);
    server
        .ask(INITIALIZE, Duration::from_secs(90))
        .expect("the server answers");
    let mut texts = Vec::new();
    for (number, (tool, arguments)) in [
        ("runtime", json!({"action": "setup"})),
        (
            "backend",
            json!({"action": "inspect", "component": "runtime"}),
        ),
        (
            "backend",
            json!({"action": "install", "component": "runtime"}),
        ),
    ]
    .iter()
    .enumerate()
    {
        let line = request_line(900 + number as i64, tool, Some(arguments), false);
        let reply: Value = serde_json::from_slice(
            &server
                .ask(&line, Duration::from_secs(30))
                .expect("an answer")
                .expect("a reply line"),
        )
        .unwrap();
        let result = &reply["result"];
        assert!(
            !result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{result}"
        );
        texts.push(
            serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        );
    }
    assert_eq!(texts[0]["state"], json!("ready"));
    assert_eq!(texts[1]["ready"], json!(true));
    assert!(texts[1]["catalog"].get("hash").is_some());
    assert_eq!(texts[2]["state"], json!("ready"));
    assert!(
        texts[0]["path"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .ends_with("hy_agent_dll.dll"),
        "the path names the library: {}",
        texts[0]["path"]
    );
    server.close();
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

/// `test_prologue_with_a_session_starts_no_python`: the live columns are the same as the recorded ones.
#[test]
pub fn test_prologue_with_a_session_starts_no_python() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let mut root = Root::new(temp.join("w"));
    let mut recording = recording(
        "RuntimeDifferential.test_prologue_with_a_session_starts_no_python",
        &temp,
    );
    let recorded = recording
        .reference("rows", false)
        .expect("the recorded rows");
    let reference: Vec<(Value, Value)> = match &recorded {
        RecordedValue::List(items) => items
            .iter()
            .map(|item| {
                let pair = match item {
                    RecordedValue::Tuple(parts) | RecordedValue::List(parts) => parts.clone(),
                    other => panic!("a row is a pair, not {other:?}"),
                };
                (json_of(&pair[0]), json_of(&pair[1]))
            })
            .collect(),
        other => panic!("the recorded rows are a list, not {other:?}"),
    };

    root.rebuild();
    root.settings(json!({}));
    let env = root.workspace.environment();
    let mut server = native(&env, &root.root);
    server
        .ask(INITIALIZE, Duration::from_secs(90))
        .expect("the server answers");
    let mut script = Script::new(server, &root);
    let argv: Vec<String> = vec![
        "hits".into(),
        "1".into(),
        root.root.join("never").to_string_lossy().into_owned(),
    ];
    let marked = root.marked.clone();
    let digest = root.digest.clone();
    let session = script.spawn("spawn", &marked, &digest, &argv);
    let checks = json!([{"name": "site", "address": format!("rva:{:#x}", root.site_rva), "expect": root.prologue}]);
    let exe = root.marked.to_string_lossy().into_owned();
    let mut rows = Vec::new();
    let mut checks_bad = checks[0].clone();
    checks_bad["expect"] = json!("00 00");
    for (number, arguments) in [
        json!({"exe": exe, "checks": checks, "session": session}),
        json!({"exe": exe, "checks": checks, "session": "nope"}),
        json!({"exe": exe, "checks": [checks_bad], "session": session}),
    ]
    .iter()
    .enumerate()
    {
        let line = request_line(800 + number as i64, "prologue", Some(arguments), false);
        let reply: Value = serde_json::from_slice(
            &script
                .server
                .ask(&line, Duration::from_secs(60))
                .expect("an answer")
                .expect("a reply line"),
        )
        .unwrap();
        let result = reply["result"].clone();
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .replace(&session, "<session>");
        rows.push((
            json!(is_error),
            masked(&Value::String(text), &root.root.to_string_lossy(), &[]),
        ));
    }
    script.finish();
    script.server.close();
    let relocated: Vec<(Value, Value)> = reference
        .iter()
        .map(|(a, b)| (a.clone(), relocate_entrypoint(b)))
        .collect();
    assert_eq!(relocated, rows);
    assert!(
        rows[0].1.as_str().unwrap().contains("live_bytes"),
        "the live columns"
    );
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

/// `test_what_used_to_go_to_python_is_answered_by_the_executable`: the calls stay on the host.
#[test]
pub fn test_what_used_to_go_to_python_is_answered_by_the_executable() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let mut root = Root::new(temp.join("w"));
    root.rebuild();
    root.settings(json!({}));
    let env = root.workspace.environment();
    let server = native(&env, &root.root);
    let mut script = Script::new(server, &root);
    server_initialise(&mut script);
    let argv: Vec<String> = vec![
        "hits".into(),
        "1".into(),
        root.root.join("never").to_string_lossy().into_owned(),
    ];
    let marked = root.marked.clone();
    let digest = root.digest.clone();
    let session = script.spawn("spawn", &marked, &digest, &argv);
    let module = json!({"session": session, "module": root.marked.file_name().unwrap().to_string_lossy(), "rva": hexu(root.site_rva)});
    for (action, options) in [
        ("writers", json!({"session": session})),
        (
            "read",
            json!({"session": session, "module": module["module"], "rva": module["rva"], "type": "Declared", "target": "x"}),
        ),
        (
            "snapshot",
            json!({"session": session, "regions": [{"session": session, "module": module["module"], "rva": module["rva"], "type": "Declared", "target": "x"}]}),
        ),
    ] {
        let (_, value) = script.quiet(action, options);
        assert!(
            !serde_json::to_string(&value)
                .unwrap_or_default()
                .to_lowercase()
                .contains("python worker"),
            "{action}: {value}"
        );
    }
    let (_, status) = script.quiet("status", json!({"session": session}));
    assert_eq!(
        status["state"],
        json!("spawn_paused"),
        "handing a call over did not disturb the native session"
    );
    script.finish();
    script.server.close();
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

// ---- WorkersEnd ----------------------------------------------------------------------------------------------------

/// `spawned` (WorkersEnd): a session that nobody detaches — its host, and the worker's and target's identities.
pub struct Spawned {
    pub server: Pipe,
    pub worker_pid: u32,
    pub worker_created_ms: i64,
    pub target_pid: u32,
    pub target_created_ms: i64,
    pub folder: PathBuf,
}

pub fn spawned_workers(workspace: &Workspace, root: &Root, settings: Value) -> Spawned {
    root.settings(settings);
    let mut env = workspace.environment();
    env.insert("HYDRALYSIS_WORKER_IDLE_S".into(), "120".into());
    let mut server = native(&env, &root.root);
    server
        .ask(INITIALIZE, Duration::from_secs(90))
        .expect("the server answers")
        .expect("an initialize reply");
    let gate = root.root.join("never");
    let options = json!({"exe": root.marked.to_string_lossy(), "sha256": root.digest, "argv": ["hits", "1", gate.to_string_lossy()]});
    let line = request_line(
        1,
        "runtime",
        Some(&json!({"action": "spawn", "options": options})),
        false,
    );
    let reply: Value = serde_json::from_slice(
        &server
            .ask(&line, Duration::from_secs(90))
            .expect("an answer")
            .expect("a reply"),
    )
    .unwrap();
    let started: Value =
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(started["state"], json!("spawn_paused"), "{started}");
    let line = request_line(
        2,
        "runtime",
        Some(&json!({"action": "resume", "options": {"session": started["session"]}})),
        false,
    );
    let resumed: Value = serde_json::from_slice(
        &server
            .ask(&line, Duration::from_secs(90))
            .expect("an answer")
            .expect("a reply"),
    )
    .unwrap();
    assert!(
        !resumed["result"]
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{resumed}"
    );
    let folder = root
        .root
        .join("data")
        .join("runtime-sessions")
        .join(started["session"].as_str().unwrap());
    let ready: Value =
        serde_json::from_str(&std::fs::read_to_string(folder.join("ready.json")).unwrap()).unwrap();
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(folder.join("state.json")).unwrap()).unwrap();
    let worker_pid = ready["pid"].as_i64().unwrap() as u32;
    let worker_created_ms = ready["started_ms"].as_i64().unwrap();
    let target_pid = state["pid"].as_i64().unwrap() as u32;
    let target_created_ms = state["target_created_ms"].as_i64().unwrap();
    assert!(is_process(worker_pid, worker_created_ms), "the worker runs");
    assert!(is_process(target_pid, target_created_ms), "the target runs");
    Spawned {
        server,
        worker_pid,
        worker_created_ms,
        target_pid,
        target_created_ms,
        folder,
    }
}

pub fn workers_root() -> (PathBuf, Root) {
    workers_root_as(Root::new)
}

/// The workers root built on either fixture, python's `ROOT` class attribute.
pub fn workers_root_as(make_root: fn(PathBuf) -> Root) -> (PathBuf, Root) {
    let temp = tempdir("hydralysis-workers-");
    let root = make_root(temp.join("w"));
    (temp, root)
}

pub fn wait_gone(worker_pid: u32, worker_created_ms: i64) -> f64 {
    let started = Instant::now();
    while is_process(worker_pid, worker_created_ms) {
        assert!(
            started.elapsed().as_secs() < 30,
            "the worker outlived its idle limit"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    started.elapsed().as_secs_f64()
}

/// `test_the_harness_ends_what_a_failed_test_left`
#[test]
pub fn test_the_harness_ends_what_a_failed_test_left() {
    skip_unless_ready!();
    let (temp, mut root) = workers_root();
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({}));
    spawned.server.close();
    assert!(
        is_process(spawned.worker_pid, spawned.worker_created_ms),
        "a host that goes away leaves the worker: that is what the harness is for"
    );
    let mut ended = root.workspace.stop_workers();
    ended.sort();
    assert_eq!(ended, vec!["target".to_string(), "worker".to_string()]);
    assert!(!is_process(spawned.worker_pid, spawned.worker_created_ms));
    assert!(!is_process(spawned.target_pid, spawned.target_created_ms));
    assert!(
        root.workspace.stop_workers().is_empty(),
        "nothing is left the second time"
    );
    let _ = std::fs::remove_dir_all(&temp);
}

/// `test_the_identity_guards_a_number_used_again`
#[test]
pub fn test_the_identity_guards_a_number_used_again() {
    skip_unless_ready!();
    assert!(
        !end_process(std::process::id(), 1),
        "the same pid with another start time is another process"
    );
    let own = processes::created_at(std::process::id())
        .map(filetime_ms)
        .unwrap_or(0);
    assert!(
        is_process(std::process::id(), own),
        "and the right pair is found"
    );
}

/// `test_the_idle_limit_ends_a_worker_whose_host_and_target_have_gone`
#[test]
pub fn test_the_idle_limit_ends_a_worker_whose_host_and_target_have_gone() {
    skip_unless_ready!();
    let (temp, mut root) = workers_root();
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({"runtime_idle_s": 2}));
    spawned.server.close();
    assert!(end_process(spawned.target_pid, spawned.target_created_ms));
    wait_gone(spawned.worker_pid, spawned.worker_created_ms);
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(spawned.folder.join("state.json")).unwrap())
            .unwrap();
    assert_eq!(state["detached"], json!(true), "{state}");
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

/// `test_the_idle_limit_ends_a_worker_whose_host_has_gone_and_leaves_the_target_running`
#[test]
pub fn test_the_idle_limit_ends_a_worker_whose_host_has_gone_and_leaves_the_target_running() {
    skip_unless_ready!();
    let (temp, mut root) = workers_root();
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({"runtime_idle_s": 2}));
    spawned.server.close();
    wait_gone(spawned.worker_pid, spawned.worker_created_ms);
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(spawned.folder.join("state.json")).unwrap())
            .unwrap();
    assert!(
        state["ended"].as_str().unwrap_or("").contains("idle"),
        "{state}"
    );
    assert!(
        is_process(spawned.target_pid, spawned.target_created_ms),
        "a detach at the idle limit leaves the target as it found it"
    );
    assert_eq!(
        root.workspace.stop_workers(),
        vec!["target".to_string()],
        "only the target is left to end"
    );
    let _ = std::fs::remove_dir_all(&temp);
}

// ---- AgentLibrary --------------------------------------------------------------------------------------------------

pub struct AgentSpawn {
    pub refused: bool,
    pub value: Value,
    pub processes: Vec<(u32, u32, String)>,
}

pub fn agent_spawn(root: &Root, host: Option<&Path>, extra_env: &[(&str, String)]) -> AgentSpawn {
    let mut env = root.workspace.environment();
    for (key, value) in extra_env {
        env.insert((*key).into(), value.clone().into());
    }
    let program = host.map(PathBuf::from).unwrap_or_else(binary);
    let mut server =
        Pipe::spawn(&program, &["mcp"], Some(&env), &root.root).expect("the server starts");
    server
        .ask(INITIALIZE, Duration::from_secs(90))
        .expect("the server answers");
    let options = json!({"exe": root.marked.to_string_lossy(), "sha256": root.digest, "argv": ["hits", "1", root.root.join("never").to_string_lossy()]});
    let line = request_line(
        101,
        "runtime",
        Some(&json!({"action": "spawn", "options": options})),
        false,
    );
    let reply: Value = serde_json::from_slice(
        &server
            .ask(&line, Duration::from_secs(90))
            .expect("an answer")
            .expect("a reply"),
    )
    .unwrap();
    let result = &reply["result"];
    let refused = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result["content"][0]["text"].as_str().unwrap_or("");
    let value = serde_json::from_str(text).unwrap_or(Value::String(text.to_string()));
    let mut script_pids = Vec::new();
    if !refused {
        if let Some(pid) = value["pid"].as_i64() {
            script_pids.push(pid as u32);
        }
        let session = value["session"].as_str().unwrap_or("").to_string();
        let owner = value["owner"].as_str().unwrap_or("").to_string();
        if !session.is_empty() {
            let detach = request_line(
                102,
                "runtime",
                Some(
                    &json!({"action": "detach", "options": {"session": session, "owner": owner, "force_tainted": true}}),
                ),
                false,
            );
            let _ = server.ask(&detach, Duration::from_secs(90));
        }
    }
    let processes = processes_of_this_test(&root.root);
    server.close();
    for pid in script_pids {
        if alive(pid) {
            end_process(
                pid,
                processes::created_at(pid).map(filetime_ms).unwrap_or(0),
            );
        }
    }
    AgentSpawn {
        refused,
        value,
        processes,
    }
}

pub fn agent_library_root() -> (PathBuf, Root, PathBuf, PathBuf) {
    let temp = tempdir("hydralysis-agentdll-");
    let mut root = Root::new(temp.join("w"));
    root.rebuild();
    root.settings(json!({}));
    let library = root.root.join("agent.dll");
    std::fs::copy(packaged_dll(), &library).unwrap();
    let record = root.root.join("agent.dll.sha256");
    (temp, root, library, record)
}

pub fn no_target(rows: &[(u32, u32, String)]) -> bool {
    !rows.iter().any(|row| row.2.to_lowercase() == "fixture.exe")
}

/// `test_a_library_that_does_not_match_its_record_is_refused_before_anything_runs`
#[test]
pub fn test_a_library_that_does_not_match_its_record_is_refused_before_anything_runs() {
    skip_unless_ready!();
    let (temp, root, library, record) = agent_library_root();
    std::fs::write(&record, format!("{}\n", "0".repeat(64))).unwrap();
    let named = [(
        "HYDRALYSIS_AGENT_DLL",
        library.to_string_lossy().into_owned(),
    )];
    let spawn = agent_spawn(&root, None, &named);
    assert!(spawn.refused, "{}", spawn.value);
    let text = serde_json::to_string(&spawn.value)
        .unwrap_or_else(|_| spawn.value.as_str().unwrap_or("").to_string());
    let text = if spawn.value.is_string() {
        spawn.value.as_str().unwrap().to_string()
    } else {
        text
    };
    assert!(
        text.contains(&format!(
            "does not match the hash recorded for it at build time (recorded {},",
            "0".repeat(64)
        )),
        "{text}"
    );
    assert!(
        text.contains("nothing was injected; reinstall hydralysis.exe with its libraries, or rebuild them with cargo xtask dev"),
        "{text}"
    );
    assert!(
        no_target(&spawn.processes),
        "a refused library left a target"
    );
    let mut recording = Recording::new("test_runtime_native", "AgentLibrary.test_a_library_that_does_not_match_its_record_is_refused_before_anything_runs").expect("recording");
    recording
        .relocate("FOLDER", temp.to_string_lossy().into_owned())
        .expect("relocate");
    for (key, value) in built_values() {
        recording
            .relocate(key, value)
            .expect("relocate build value");
    }
    let reference = recording
        .reference("refusal", false)
        .expect("the recorded refusal");
    let reference = renamed_hints(&json_of(&reference));
    let masked_value = masked(&spawn.value, &root.root.to_string_lossy(), &[]);
    assert_eq!(reference, masked_value);
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

/// `test_a_library_that_matches_or_was_named_without_a_record_runs`
#[test]
pub fn test_a_library_that_matches_or_was_named_without_a_record_runs() {
    skip_unless_ready!();
    let (temp, root, library, record) = agent_library_root();
    let named = [(
        "HYDRALYSIS_AGENT_DLL",
        library.to_string_lossy().into_owned(),
    )];
    let spawn = agent_spawn(&root, None, &named);
    assert!(!spawn.refused, "{}", spawn.value);
    std::fs::write(
        &record,
        format!("{}\n", hex_sha256(&std::fs::read(&library).unwrap())),
    )
    .unwrap();
    let spawn = agent_spawn(&root, None, &named);
    assert!(!spawn.refused, "{}", spawn.value);
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

/// `test_a_packaged_library_needs_its_record`
#[test]
pub fn test_a_packaged_library_needs_its_record() {
    skip_unless_ready!();
    let (temp, root, _library, _record) = agent_library_root();
    let package = root.root.join("pkg");
    std::fs::create_dir_all(&package).unwrap();
    let host = package.join("hydralysis.exe");
    std::fs::copy(binary(), &host).unwrap();
    std::fs::copy(packaged_dll(), package.join("hy_agent_dll.dll")).unwrap();
    let spawn = agent_spawn(&root, Some(&host), &[]);
    assert!(spawn.refused, "{}", spawn.value);
    let text = if spawn.value.is_string() {
        spawn.value.as_str().unwrap().to_string()
    } else {
        serde_json::to_string(&spawn.value).unwrap()
    };
    assert!(
        text.contains("has no recorded hash (hy_agent_dll.dll.sha256); nothing was injected"),
        "{text}"
    );
    assert!(no_target(&spawn.processes));
    std::fs::write(
        package.join("hy_agent_dll.dll.sha256"),
        format!("{}\n", hex_sha256(&std::fs::read(packaged_dll()).unwrap())),
    )
    .unwrap();
    let spawn = agent_spawn(&root, Some(&host), &[]);
    assert!(!spawn.refused, "{}", spawn.value);
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

/// `test_the_package_ships_its_record`
#[test]
pub fn test_the_package_ships_its_record() {
    skip_unless_ready!();
    let record = packaged_dll().with_file_name(format!(
        "{}.sha256",
        packaged_dll().file_name().unwrap().to_string_lossy()
    ));
    assert_eq!(
        std::fs::read_to_string(record).unwrap().trim(),
        hex_sha256(&std::fs::read(packaged_dll()).unwrap())
    );
}

// ---- WorkersEnd bodies, shared with the x86 suite as python inherits them --------------------------------------

/// The body of `test_the_harness_ends_what_a_failed_test_left`, on either fixture.
pub fn harness_ends_impl(make_root: fn(PathBuf) -> Root) {
    skip_unless_ready!();
    let (temp, mut root) = workers_root_as(make_root);
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({}));
    spawned.server.close();
    assert!(
        is_process(spawned.worker_pid, spawned.worker_created_ms),
        "a host that goes away leaves the worker: that is what the harness is for"
    );
    let mut ended = root.workspace.stop_workers();
    ended.sort();
    assert_eq!(ended, vec!["target".to_string(), "worker".to_string()]);
    assert!(!is_process(spawned.worker_pid, spawned.worker_created_ms));
    assert!(!is_process(spawned.target_pid, spawned.target_created_ms));
    assert!(
        root.workspace.stop_workers().is_empty(),
        "nothing is left the second time"
    );
    let _ = std::fs::remove_dir_all(&temp);
}

/// The body of the host-and-target idle-limit test, on either fixture.
pub fn idle_both_gone_impl(make_root: fn(PathBuf) -> Root) {
    skip_unless_ready!();
    let (temp, mut root) = workers_root_as(make_root);
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({"runtime_idle_s": 2}));
    spawned.server.close();
    assert!(end_process(spawned.target_pid, spawned.target_created_ms));
    wait_gone(spawned.worker_pid, spawned.worker_created_ms);
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(spawned.folder.join("state.json")).unwrap())
            .unwrap();
    assert_eq!(state["detached"], json!(true), "{state}");
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

/// The body of the host-gone idle-limit test, on either fixture.
pub fn idle_host_gone_impl(make_root: fn(PathBuf) -> Root) {
    skip_unless_ready!();
    let (temp, mut root) = workers_root_as(make_root);
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({"runtime_idle_s": 2}));
    spawned.server.close();
    wait_gone(spawned.worker_pid, spawned.worker_created_ms);
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(spawned.folder.join("state.json")).unwrap())
            .unwrap();
    assert!(
        state["ended"].as_str().unwrap_or("").contains("idle"),
        "{state}"
    );
    assert!(
        is_process(spawned.target_pid, spawned.target_created_ms),
        "a detach at the idle limit leaves the target as it found it"
    );
    assert_eq!(
        root.workspace.stop_workers(),
        vec!["target".to_string()],
        "only the target is left to end"
    );
    let _ = std::fs::remove_dir_all(&temp);
}
