//! `cargo xtask soak` — the multi-agent soak of `hydralysis.exe`, ported 1:1 from the deleted
//! `tools/soak/soak.py`. A measurement harness, windows-only at runtime (PowerShell process sampling,
//! fixture targets); it compiles everywhere. AGENTS agents, each holding its own `hydralysis.exe mcp`,
//! mix engine queries, the static tools, status calls, edits sealed by a publish and runtime sessions on
//! `hy-fixture.exe` for MINUTES minutes against one engine daemon. Recorded in OUT: calls.jsonl,
//! samples.jsonl, report.json and report.md, as the python harness wrote them.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use hy_test_harness::pyjson::py_dumps;

const SAMPLE_S: u64 = 15;
const CALL_TIMEOUT_S: u64 = 600;
const SUBJECTS: usize = 2; // functions each agent renames, in turn
const GOLDEN: &str = "D:/Projects/Hydra/_golden";

const PS: &str = "Get-CimInstance Win32_Process -Filter \"Name='hydralysis.exe' or Name='java.exe' or Name like 'hy-fixture%'\" | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,PrivatePageCount,WorkingSetSize,HandleCount | ConvertTo-Json -Compress";

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

/// python's round(x) with no digits: half to even, and the result is an int
fn round_half_even_int(x: f64) -> i64 {
    let floor = x.floor();
    if (x - floor - 0.5).abs() < f64::EPSILON {
        let base = floor as i64;
        if base % 2 == 0 { base } else { base + 1 }
    } else {
        x.round() as i64
    }
}

fn pyround(x: f64, digits: i32) -> f64 {
    let scale = 10f64.powi(digits);
    (x * scale).round() / scale
}

/// A seeded PRNG standing in for python's random.Random(index): the agents' choices are a load mix,
/// not a recorded oracle, so any seeded stream preserves the harness's meaning.
struct Random {
    state: u64,
}

impl Random {
    fn new(seed: u64) -> Self {
        Random { state: seed.wrapping_add(1).wrapping_mul(0x9E3779B97F4A7C15) | 1 }
    }
    fn next(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }
    fn random(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn uniform(&mut self, low: f64, high: f64) -> f64 {
        low + (high - low) * self.random()
    }
    fn choice<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() as usize) % items.len()]
    }
    /// python's random.choices with weights: one pick of the cumulative distribution.
    fn choices<'a, T>(&mut self, items: &'a [T], weights: &[f64]) -> &'a T {
        let total: f64 = weights.iter().sum();
        let mut pick = self.random() * total;
        for (item, weight) in items.iter().zip(weights) {
            pick -= weight;
            if pick <= 0.0 {
                return item;
            }
        }
        items.last().unwrap()
    }
}

#[derive(Debug)]
enum Failure {
    ServerEnded(String),
    CallTimeout(String),
    /// a tool's error reply: its text and, when it carries one, the refusal's JSON object
    Refused(String, Option<Value>),
}

impl Failure {
    /// python: the refusal's error word, or the class name of the harness failure.
    fn class(&self) -> String {
        match self {
            Failure::ServerEnded(_) => "ServerEnded".to_string(),
            Failure::CallTimeout(_) => "CallTimeout".to_string(),
            Failure::Refused(text, said) => {
                if let Some(err) = said.as_ref().and_then(|v| v.get("error")).and_then(Value::as_str) {
                    return err.to_string();
                }
                let head = text.split(':').next().unwrap_or("").trim();
                if !head.is_empty() && head.len() < 40 && !head.contains(' ') { head.to_string() } else { "error".to_string() }
            }
        }
    }
    fn detail(&self) -> String {
        match self {
            Failure::ServerEnded(text) | Failure::CallTimeout(text) | Failure::Refused(text, _) => text.clone(),
        }
    }
    fn retry_after_ms(&self) -> u64 {
        if let Failure::Refused(_, Some(said)) = self { said.get("retryAfterMs").and_then(Value::as_u64).unwrap_or(1000) } else { 1000 }
    }
    fn is_busy(&self) -> bool {
        matches!(self, Failure::Refused(_, _)) && self.class() == "busy"
    }
    fn is_revision_changed(&self) -> bool {
        matches!(self, Failure::Refused(_, _)) && self.class() == "revision_changed"
    }
}

fn parse_refusal(text: &str) -> Failure {
    let said = text.find('{').and_then(|start| serde_json::from_str::<Value>(&text[start..]).ok());
    Failure::Refused(text.to_string(), said)
}

/// `hydralysis.exe mcp` on pipes; one request at a time, each bounded by CALL_TIMEOUT_S.
struct Mcp {
    child: Child,
    replies: Receiver<Option<Value>>,
    ident: u64,
}

impl Mcp {
    fn new(exe: &str, env: &[(String, String)], log: &Path, name: &str) -> Result<Self, Failure> {
        let errfile =
            std::fs::OpenOptions::new().create(true).append(true).open(log).map_err(|e| Failure::ServerEnded(format!("{e:?}")))?;
        let mut child = Command::new(exe)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(errfile))
            .envs(env.iter().cloned())
            .spawn()
            .map_err(|e| Failure::ServerEnded(format!("{e:?}")))?;
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let line = match line {
                    Ok(line) => line,
                    Err(_) => break,
                };
                if let Ok(value) = serde_json::from_str::<Value>(&line)
                    && tx.send(Some(value)).is_err()
                {
                    return;
                }
            }
            let _ = tx.send(None);
        });
        let mut mcp = Mcp { child, replies: rx, ident: 0 };
        mcp.send(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": name, "version": "1"}}),
            CALL_TIMEOUT_S,
        )?;
        Ok(mcp)
    }

    fn send(&mut self, method: &str, params: Value, timeout: u64) -> Result<Value, Failure> {
        self.ident += 1;
        let ident = self.ident;
        let body = json!({"jsonrpc": "2.0", "id": ident, "method": method, "params": params});
        {
            let stdin = self.child.stdin.as_mut().unwrap();
            writeln!(stdin, "{}", serde_json::to_string(&body).unwrap())
                .and_then(|_| stdin.flush())
                .map_err(|e| Failure::ServerEnded(format!("{e:?}")))?;
        }
        let deadline = Instant::now() + Duration::from_secs(timeout);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.replies.recv_timeout(left) {
                Err(_) => return Err(Failure::CallTimeout(format!("{method}: no reply in {timeout} s"))),
                Ok(None) => {
                    return Err(Failure::ServerEnded(format!(
                        "the server ended during {method} (exit {:?})",
                        self.child.try_wait().ok().flatten().and_then(|s| s.code())
                    )));
                }
                Ok(Some(reply)) => {
                    if reply.get("id").and_then(Value::as_u64) == Some(ident) {
                        return Ok(reply);
                    }
                }
            }
        }
    }

    fn tool(&mut self, name: &str, arguments: Value, timeout: u64) -> Result<Value, Failure> {
        let reply = self.send("tools/call", json!({"name": name, "arguments": arguments}), timeout)?;
        let result = reply.get("result").cloned().unwrap_or(Value::Null);
        let text =
            result.get("content").and_then(|c| c.get(0)).and_then(|c| c.get("text")).and_then(Value::as_str).unwrap_or("").to_string();
        if result.get("isError").and_then(Value::as_bool).unwrap_or(false) {
            return Err(parse_refusal(&text));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    /// python closes stdin and waits up to 60 s; past that the exit is unknown.
    fn close(&mut self) -> Option<i32> {
        if let Some(stdin) = self.child.stdin.take() {
            drop(stdin);
        }
        for _ in 0..600 {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        None
    }
}

/// A jsonl recorder, one python-json line per row, flushed as python flushes.
struct Recorder {
    file: Mutex<std::fs::File>,
}

impl Recorder {
    fn new(path: &Path) -> Self {
        Recorder { file: Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap()) }
    }
    fn row(&self, row: Value) {
        let mut file = self.file.lock().unwrap();
        let _ = writeln!(file, "{}", py_dumps(&row));
        let _ = file.flush();
    }
}

/// Shared run state, as python's module-level Run attributes.
struct Run {
    exe: String,
    env: Vec<(String, String)>,
    bin: PathBuf,
    data: PathBuf,
    logs: PathBuf,
    fixture_sha: String,
    project_exe: String,
    functions: Vec<String>,
    started: f64,
    deadline: f64,
    calls: Arc<Recorder>,
    samples: Arc<Recorder>,
    samples_taken: Mutex<u64>,
    exits: Mutex<Map<String, Value>>,
}

struct Agent {
    run: Arc<Run>,
    name: String,
    random: Random,
    subjects: Vec<String>,
    renames: usize,
    fixture: String,
    targets: Vec<u32>,
}

impl Agent {
    /// One tool call, timed and recorded; `busy` is asked again after its retryAfterMs (a retry, not an error).
    fn call(&mut self, server: &mut Mcp, kind: &str, name: &str, arguments: Value, retry: bool) -> Result<Value, Failure> {
        let started = Instant::now();
        let mut retries = 0u64;
        let mut error: Option<Failure> = None;
        let result = loop {
            match server.tool(name, arguments.clone(), CALL_TIMEOUT_S) {
                Ok(value) => break Ok(value),
                Err(failure) => {
                    if retry && failure.is_busy() && retries < 120 {
                        retries += 1;
                        std::thread::sleep(Duration::from_millis(failure.retry_after_ms()));
                        continue;
                    }
                    error = Some(failure);
                    break Err(error.as_ref().unwrap().detail());
                }
            }
        };
        let mut row = Map::new();
        row.insert("t".into(), json!(pyround(now() - self.run.started, 3)));
        row.insert("agent".into(), json!(self.name));
        row.insert("kind".into(), json!(kind));
        row.insert("ms".into(), json!(pyround(started.elapsed().as_secs_f64() * 1000.0, 2)));
        row.insert("ok".into(), json!(error.is_none()));
        row.insert(
            "error".into(),
            match &error {
                None => Value::Null,
                Some(failure) => json!(failure.class()),
            },
        );
        row.insert(
            "detail".into(),
            match &error {
                None => Value::Null,
                Some(failure) => json!(failure.detail().chars().take(400).collect::<String>()),
            },
        );
        row.insert("retries".into(), json!(retries));
        self.run.calls.row(Value::Object(row));
        match result {
            Ok(value) => Ok(value),
            Err(_) => Err(error.unwrap()),
        }
    }

    fn query(
        &mut self,
        server: &mut Mcp,
        action: &str,
        address: &str,
        kind: Option<&str>,
        options: Map<String, Value>,
    ) -> Result<Value, Failure> {
        let mut arguments = json!({"target": "fx", "action": action, "limit": 40, "timeout_s": 300});
        if !address.is_empty() {
            arguments["address"] = json!(address);
        }
        if !options.is_empty() {
            arguments["options"] = Value::Object(options);
        }
        self.call(server, kind.unwrap_or(&format!("q:{action}")), "ghidra_query", arguments, true)
    }

    fn op_query(&mut self, server: &mut Mcp) {
        let address = self.random.choice(&self.run.functions).clone();
        let actions = ["decompile", "xrefs", "function", "functions", "dossier"];
        let action = self.random.choices(&actions, &[4.0, 3.0, 2.0, 1.0, 1.0]).to_string();
        if action == "functions" {
            let _ = self.query(server, "functions", "", None, Map::new());
        } else {
            let _ = self.query(server, &action, &address, None, Map::new());
        }
    }

    fn op_static(&mut self, server: &mut Mcp) {
        let address = format!("va:0x{}", self.random.choice(&self.run.functions).to_lowercase().trim_start_matches("0x"));
        let tools = ["inspect", "disasm", "xrefs"];
        let tool = self.random.choice(&tools).to_string();
        let _ = self.call(server, &format!("s:{tool}"), &tool, json!({"exe": self.run.project_exe, "address": address}), true);
    }

    fn op_status(&mut self, server: &mut Mcp) {
        if self.random.random() < 0.7 {
            let mut options = Map::new();
            options.insert("as".into(), json!(self.name));
            let _ = self.query(server, "status", "", Some("status"), options);
        } else {
            let _ = self.call(server, "backend_status", "backend", json!({"action": "status"}), true);
        }
    }

    /// A type_edit at the view's current revision; `revision_changed` reads it again (a retry, not an error).
    fn edit(&mut self, server: &mut Mcp, label: &str, address: &str, options: Map<String, Value>) -> Result<Value, Failure> {
        for attempt in 0..20 {
            let mut status_options = Map::new();
            status_options.insert("as".into(), json!(self.name));
            let revision = self
                .query(server, "status", "", Some("status"), status_options)
                .map(|r| r.get("view_revision").and_then(Value::as_u64).unwrap_or(0))
                .unwrap_or(0);
            let mut edit_options = options.clone();
            edit_options.insert("expect_revision".into(), json!(revision));
            edit_options.insert("as".into(), json!(self.name));
            let mut arguments = json!({"target": "fx", "action": "type_edit", "limit": 40, "timeout_s": 300,
                                       "options": Value::Object(edit_options)});
            if !address.is_empty() {
                arguments["address"] = json!(address);
            }
            match self.call(server, label, "ghidra_query", arguments, true) {
                Ok(value) => return Ok(value),
                Err(failure) => {
                    if !failure.is_revision_changed() || attempt == 19 {
                        return Err(failure);
                    }
                    let mut row = Map::new();
                    row.insert("t".into(), json!(pyround(now() - self.run.started, 3)));
                    row.insert("agent".into(), json!(self.name));
                    row.insert("kind".into(), json!(format!("{label}:retry")));
                    row.insert("ms".into(), json!(0));
                    row.insert("ok".into(), json!(true));
                    row.insert("error".into(), Value::Null);
                    row.insert("detail".into(), json!("revision_changed"));
                    row.insert("retries".into(), json!(1));
                    self.run.calls.row(Value::Object(row));
                }
            }
        }
        unreachable!()
    }

    fn op_publish(&mut self, server: &mut Mcp) {
        let subject = self.subjects[self.renames % self.subjects.len()].clone();
        self.renames += 1;
        let started = Instant::now();
        let mut rename_options = Map::new();
        rename_options.insert("kind".into(), json!("rename"));
        rename_options.insert("name".into(), json!(format!("hy_soak_{}_{}", self.name.replace('-', "_"), self.renames)));
        rename_options.insert("source".into(), json!("soak"));
        if self.edit(server, "rename", &subject, rename_options).is_err() {
            return;
        }
        let mut seal_options = Map::new();
        seal_options.insert("kind".into(), json!("publish"));
        seal_options.insert("confirm_one_way_upgrade".into(), json!(true));
        let sealed = match self.edit(server, "publish_seal", "", seal_options) {
            Ok(value) => value,
            Err(_) => return,
        };
        let deadline = Instant::now() + Duration::from_secs(900);
        #[allow(unused_assignments)]
        let state: Map<String, Value> = loop {
            let mut poll = Map::new();
            poll.insert("show".into(), json!("queue"));
            if let Some(csid) = sealed.get("csid") {
                poll.insert("csid".into(), csid.clone());
            }
            poll.insert("as".into(), json!(self.name));
            let current = self
                .query(server, "status", "", Some("publish_poll"), poll)
                .ok()
                .and_then(|reply| reply.get("changeset").and_then(Value::as_object).cloned())
                .unwrap_or_default();

            let state_name = current.get("state").and_then(Value::as_str).unwrap_or("");
            if state_name == "done" || state_name == "unknown" {
                break current;
            }
            if Instant::now() > deadline {
                // python raises CallTimeout here, which the agent loop swallows unrecorded: no publish row at all
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        };
        let outcome = state.get("outcome").and_then(Value::as_str).unwrap_or("");
        let ok = outcome == "applied" || outcome == "rebased"; // rebased: applied on top of a generation that moved under it
        let mut row = Map::new();
        row.insert("t".into(), json!(pyround(now() - self.run.started, 3)));
        row.insert("agent".into(), json!(self.name));
        row.insert("kind".into(), json!("publish"));
        row.insert("ok".into(), json!(ok));
        row.insert("ms".into(), json!(pyround(started.elapsed().as_secs_f64() * 1000.0, 2)));
        row.insert("error".into(), if ok { Value::Null } else { json!(format!("outcome:{outcome}")) });
        row.insert(
            "detail".into(),
            if ok { Value::Null } else { json!(py_dumps(&Value::Object(state.clone())).chars().take(400).collect::<String>()) },
        );
        row.insert("retries".into(), json!(0));
        self.run.calls.row(Value::Object(row));
    }

    /// A session on a target this agent starts (its own copy of the fixture): attach, status, modules,
    /// threads, read, detach; the target is ended after.
    fn op_runtime(&mut self, server: &mut Mcp) {
        let fixture = self.fixture.clone();
        let target = Command::new(&fixture).arg("write").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        let mut target = match target {
            Ok(child) => child,
            Err(_) => return,
        };
        let pid = target.id();
        self.targets.push(pid);
        let started = Instant::now();
        let mut session: Option<String> = None;
        // the fixture announces itself with one stdout line before it serves
        if let Some(stdout) = target.stdout.as_mut() {
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
        }
        let outcome = (|| -> Result<(), Failure> {
            let opened = self.call(
                server,
                "rt:attach",
                "runtime",
                json!({"action": "attach", "options": {"exe": fixture, "sha256": self.run.fixture_sha, "pid": pid}}),
                true,
            )?;
            session = opened.get("session").and_then(Value::as_str).map(str::to_string);
            let sid = session.clone().unwrap_or_default();
            self.call(server, "rt:status", "runtime", json!({"action": "status", "options": {"session": sid}}), true)?;
            let modules = self.call(server, "rt:modules", "runtime", json!({"action": "modules", "options": {"session": sid}}), true)?;
            self.call(server, "rt:threads", "runtime", json!({"action": "threads", "options": {"session": sid}}), true)?;
            let module =
                modules.get("modules").and_then(|m| m.get(0)).and_then(|m| m.get("name")).and_then(Value::as_str).unwrap_or("").to_string();
            self.call(
                server,
                "rt:read",
                "runtime",
                json!({"action": "read", "options": {"session": sid, "module": module, "rva": "0x0", "size": 64}}),
                true,
            )?;
            Ok(())
        })();
        if let Some(sid) = session {
            let _ = self.call(server, "rt:detach", "runtime", json!({"action": "detach", "options": {"session": sid}}), true);
        }
        let _ = target.kill();
        let _ = target.wait();
        self.targets.retain(|t| *t != pid);
        if outcome.is_ok() {
            let mut row = Map::new();
            row.insert("t".into(), json!(pyround(now() - self.run.started, 3)));
            row.insert("agent".into(), json!(self.name));
            row.insert("kind".into(), json!("rt:session"));
            row.insert("ok".into(), json!(true));
            row.insert("ms".into(), json!(pyround(started.elapsed().as_secs_f64() * 1000.0, 2)));
            row.insert("error".into(), Value::Null);
            row.insert("detail".into(), Value::Null);
            row.insert("retries".into(), json!(0));
            self.run.calls.row(Value::Object(row));
        }
    }

    fn main(&mut self) {
        let mut server = match Mcp::new(&self.run.exe, &self.run.env, &self.run.logs.join(format!("{}.log", self.name)), &self.name) {
            Ok(server) => server,
            Err(failure) => {
                let mut row = Map::new();
                row.insert("t".into(), json!(pyround(now() - self.run.started, 3)));
                row.insert("agent".into(), json!(self.name));
                row.insert("kind".into(), json!("server"));
                row.insert("ok".into(), json!(false));
                row.insert("error".into(), json!("ServerEnded"));
                row.insert("detail".into(), json!(failure.detail().chars().take(400).collect::<String>()));
                row.insert("ms".into(), json!(0));
                row.insert("retries".into(), json!(0));
                self.run.calls.row(Value::Object(row));
                return;
            }
        };
        let mut server_ended: Option<Failure> = None;
        {
            let mut status_options = Map::new();
            status_options.insert("as".into(), json!(self.name));
            let _ = self.query(&mut server, "status", "", Some("status"), status_options);
        }
        let names = ["query", "static", "status", "publish", "runtime"];
        let weights = [40.0, 15.0, 15.0, 15.0, 10.0];
        while now() < self.run.deadline {
            let op = self.random.choices(&names, &weights).to_string();
            match op.as_str() {
                "query" => self.op_query(&mut server),
                "static" => self.op_static(&mut server),
                "status" => self.op_status(&mut server),
                "publish" => self.op_publish(&mut server),
                _ => self.op_runtime(&mut server),
            }
            std::thread::sleep(Duration::from_secs_f64(self.random.uniform(0.05, 0.5)));
            // a server that ended surfaces on the next call inside the ops; python catches ServerEnded
            // out of the op and ends the agent. The ops here swallow errors into the record, so probe:
            if server.child.try_wait().map(|s| s.is_some()).unwrap_or(true) {
                server_ended = Some(Failure::ServerEnded("the server ended".to_string()));
                break;
            }
        }
        if let Some(failure) = server_ended {
            let mut row = Map::new();
            row.insert("t".into(), json!(pyround(now() - self.run.started, 3)));
            row.insert("agent".into(), json!(self.name));
            row.insert("kind".into(), json!("server"));
            row.insert("ok".into(), json!(false));
            row.insert("error".into(), json!("ServerEnded"));
            row.insert("detail".into(), json!(failure.detail().chars().take(400).collect::<String>()));
            row.insert("ms".into(), json!(0));
            row.insert("retries".into(), json!(0));
            self.run.calls.row(Value::Object(row));
        }
        let code = server.close();
        self.run.exits.lock().unwrap().insert(self.name.clone(), code.map(|c| json!(c)).unwrap_or(Value::Null));
        for pid in &self.targets {
            end_process(*pid);
        }
    }
}

#[cfg(windows)]
fn end_process(pid: u32) {
    let _ = Command::new("taskkill").args(["/F", "/PID", &pid.to_string()]).output();
}

#[cfg(not(windows))]
fn end_process(pid: u32) {
    let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
}

// -- processes -------------------------------------------------------------------------------------------------------------------

fn role_of(row: &Value) -> String {
    let name = row.get("Name").and_then(Value::as_str).unwrap_or("");
    if name == "java.exe" {
        return "engine".to_string();
    }
    let path = row.get("ExecutablePath").and_then(Value::as_str).unwrap_or("").to_lowercase();
    if path.ends_with(".exe") && path.contains("hy-fixture") {
        return "target".to_string();
    }
    let line = row.get("CommandLine").and_then(Value::as_str).unwrap_or("");
    for word in ["publish-job", "overlay-job", "export-job", "prepare-job"] {
        if line.contains(word) {
            return word.to_string();
        }
    }
    let trimmed = line.trim_end();
    if trimmed.ends_with(" mcp") || trimmed.ends_with("\" mcp") { "mcp".to_string() } else { "other".to_string() }
}

/// This run's hydralysis.exe (the copied executable), JVM (its data root) and runtime targets (the copied fixture).
fn processes(run: &Run) -> Vec<Value> {
    let out = Command::new("pwsh").args(["-NoProfile", "-NonInteractive", "-Command", PS]).stdin(Stdio::null()).output();
    let text = match out {
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_string(),
        Err(_) => return Vec::new(),
    };
    if text.is_empty() {
        return Vec::new();
    }
    let parsed: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let rows: Vec<Value> = match parsed {
        Value::Array(list) => list,
        single @ Value::Object(_) => vec![single],
        _ => Vec::new(),
    };
    let bin_dir = run.bin.to_string_lossy().to_lowercase();
    let data = run.data.to_string_lossy().to_lowercase();
    let mut mine = Vec::new();
    for row in rows {
        let path = row.get("ExecutablePath").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let line = row.get("CommandLine").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let name = row.get("Name").and_then(Value::as_str).unwrap_or("");
        if path.starts_with(&bin_dir) || (name == "java.exe" && line.contains(&data)) {
            let mut entry = Map::new();
            entry.insert("pid".into(), row.get("ProcessId").cloned().unwrap_or(Value::Null));
            entry.insert("ppid".into(), row.get("ParentProcessId").cloned().unwrap_or(Value::Null));
            entry.insert("name".into(), json!(name));
            entry.insert("role".into(), json!(role_of(&row)));
            entry.insert("private".into(), json!(row.get("PrivatePageCount").and_then(Value::as_i64).unwrap_or(0)));
            entry.insert("ws".into(), json!(row.get("WorkingSetSize").and_then(Value::as_i64).unwrap_or(0)));
            entry.insert("handles".into(), json!(row.get("HandleCount").and_then(Value::as_i64).unwrap_or(0)));
            entry.insert(
                "cmd".into(),
                json!(row.get("CommandLine").and_then(Value::as_str).unwrap_or("").chars().take(200).collect::<String>()),
            );
            mine.push(Value::Object(entry));
        }
    }
    mine
}

fn sampler(run: Arc<Run>, stop: Arc<Mutex<bool>>) {
    loop {
        let taken = *run.samples_taken.lock().unwrap();
        let wait = if taken == 0 { 0 } else { SAMPLE_S };
        let mut elapsed = 0u64;
        while elapsed < wait {
            if *stop.lock().unwrap() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
            elapsed += 1; // coarse: 200ms ticks, only the first sample's timing matters as in python
        }
        if *stop.lock().unwrap() {
            return;
        }
        let rows = processes(&run);
        let mut row = Map::new();
        row.insert("t".into(), json!(pyround(now() - run.started, 1)));
        row.insert("procs".into(), Value::Array(rows));
        run.samples.row(Value::Object(row));
        *run.samples_taken.lock().unwrap() += 1;
    }
}

/// (t, private, handles, working-set) samples of one process, keyed by (pid, role)
/// one samples.jsonl datapoint: (t, private bytes, handles, working set) — the handles keep their json number type
type SeriesPoint = (f64, f64, Value, f64);
type ProcessSeries = std::collections::BTreeMap<(i64, String), Vec<SeriesPoint>>;

// -- report ----------------------------------------------------------------------------------------------------------------------

fn as_f64(value: &Value) -> f64 {
    value.as_f64().unwrap_or(0.0)
}

/// python's percentile pick over the original json numbers: the value passes through, so an int stays an int
fn pct(values: &[Value], q: f64) -> Option<Value> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| as_f64(a).partial_cmp(&as_f64(b)).unwrap());
    // python's int(round(x)) rounds half to even (banker's): round(0.5) is 0, round(1.5) is 2
    let x = q * (sorted.len() - 1) as f64;
    let floor = x.floor();
    let bankers =
        if (x - floor - 0.5).abs() < f64::EPSILON { if (floor as i64) % 2 == 0 { floor } else { floor + 1.0 } } else { x.round() };
    Some(sorted[(sorted.len() - 1).min(bankers as usize)].clone())
}

/// statistics.median over json numbers: the middle value passes through for an odd count (int stays int),
/// the mean of the two middle ones is a float for an even count
fn median_values(values: &[Value]) -> Value {
    if values.is_empty() {
        return Value::Null;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| as_f64(a).partial_cmp(&as_f64(b)).unwrap());
    let n = sorted.len();
    if n % 2 == 1 { sorted[n / 2].clone() } else { json!((as_f64(&sorted[n / 2 - 1]) + as_f64(&sorted[n / 2])) / 2.0) }
}

/// least-squares slope of (t, v) per hour; python returns None under 3 points and the callers `or 0` it
fn slope(points: &[(f64, f64)]) -> f64 {
    if points.len() < 3 {
        return 0.0;
    }
    let n = points.len() as f64;
    let mt = points.iter().map(|p| p.0).sum::<f64>() / n;
    let mv = points.iter().map(|p| p.1).sum::<f64>() / n;
    let den: f64 = points.iter().map(|p| (p.0 - mt).powi(2)).sum();
    if den == 0.0 { 0.0 } else { points.iter().map(|p| (p.0 - mt) * (p.1 - mv)).sum::<f64>() / den * 3600.0 }
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = sorted.len();
    if n % 2 == 1 { sorted[n / 2] } else { (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0 }
}

fn read_jsonl(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines().filter(|line| !line.trim().is_empty()).filter_map(|line| serde_json::from_str(line).ok()).collect()
}

/// python's report(): read the two jsonl files, write report.json and report.md, return the dict.
fn report(out: &Path, meta: &Map<String, Value>) -> Map<String, Value> {
    let calls = read_jsonl(&out.join("calls.jsonl"));
    let samples = read_jsonl(&out.join("samples.jsonl"));
    let mut kinds: std::collections::BTreeMap<String, Vec<&Value>> = std::collections::BTreeMap::new();
    for row in &calls {
        kinds.entry(row.get("kind").and_then(Value::as_str).unwrap_or("").to_string()).or_default().push(row);
    }
    let mut latency = Map::new();
    for (kind, rows) in &kinds {
        let ok: Vec<Value> =
            rows.iter().filter(|r| r.get("ok").and_then(Value::as_bool).unwrap_or(false)).filter_map(|r| r.get("ms").cloned()).collect();
        let mut entry = Map::new();
        entry.insert("n".into(), json!(rows.len()));
        entry.insert("ok".into(), json!(ok.len()));
        entry.insert("p50_ms".into(), pct(&ok, 0.5).unwrap_or(Value::Null));
        entry.insert("p95_ms".into(), pct(&ok, 0.95).unwrap_or(Value::Null));
        entry.insert("p99_ms".into(), pct(&ok, 0.99).unwrap_or(Value::Null));
        entry.insert("max_ms".into(), ok.iter().max_by(|a, b| as_f64(a).partial_cmp(&as_f64(b)).unwrap()).cloned().unwrap_or(Value::Null));
        entry.insert("busy_retries".into(), json!(rows.iter().map(|r| r.get("retries").and_then(Value::as_u64).unwrap_or(0)).sum::<u64>()));
        latency.insert(kind.clone(), Value::Object(entry));
    }
    let mut errors: std::collections::BTreeMap<String, Vec<Value>> = std::collections::BTreeMap::new();
    for row in &calls {
        if !row.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            let key = row.get("error").and_then(Value::as_str).unwrap_or("None").to_string();
            errors.entry(key).or_default().push(json!({
                "kind": row.get("kind"), "agent": row.get("agent"), "t": row.get("t"), "detail": row.get("detail")
            }));
        }
    }
    let retries = json!({
        "busy": calls.iter().filter(|r| !r.get("kind").and_then(Value::as_str).unwrap_or("").ends_with(":retry")).map(|r| r.get("retries").and_then(Value::as_u64).unwrap_or(0)).sum::<u64>(),
        "revision_changed": calls.iter().filter(|r| r.get("kind").and_then(Value::as_str).unwrap_or("").ends_with(":retry")).count()
    });
    // memory and handles per process over time; trend over the part after the first 20 %
    let mut series: ProcessSeries = std::collections::BTreeMap::new();
    for sample in &samples {
        if let Some(procs) = sample.get("procs").and_then(Value::as_array) {
            for proc in procs {
                let pid = proc.get("pid").and_then(Value::as_i64).unwrap_or(0);
                let role = proc.get("role").and_then(Value::as_str).unwrap_or("").to_string();
                series.entry((pid, role)).or_default().push((
                    sample.get("t").and_then(Value::as_f64).unwrap_or(0.0),
                    proc.get("private").and_then(Value::as_f64).unwrap_or(0.0),
                    proc.get("handles").cloned().unwrap_or(Value::Null),
                    proc.get("ws").and_then(Value::as_f64).unwrap_or(0.0),
                ));
            }
        }
    }
    let mib = 2f64.powi(20);
    let mut trend = Vec::new();
    // python sorts the series by (role, pid): sorted(series.items(), key=lambda item: (item[0][1], item[0][0]))
    let mut ordered: Vec<(&(i64, String), &Vec<SeriesPoint>)> = series.iter().collect();
    ordered.sort_by(|a, b| a.0.1.cmp(&b.0.1).then(a.0.0.cmp(&b.0.0)));
    for ((pid, role), points) in ordered {
        if role != "mcp" && role != "engine" {
            continue;
        }
        if points.len() < 6 {
            continue;
        }
        let span = points[0].0 + 0.2 * (points[points.len() - 1].0 - points[0].0);
        let settled: Vec<SeriesPoint> = points.iter().filter(|p| p.0 >= span).cloned().collect();
        let quarter = (settled.len() / 4).max(1);
        let first: Vec<SeriesPoint> = settled.iter().take(quarter).cloned().collect();
        let last: Vec<SeriesPoint> = settled.iter().skip(settled.len().saturating_sub(quarter)).cloned().collect();
        let mut row = Map::new();
        row.insert("pid".into(), json!(pid));
        row.insert("role".into(), json!(role));
        row.insert("samples".into(), json!(points.len()));
        row.insert("seconds".into(), json!(round_half_even_int(points[points.len() - 1].0 - points[0].0)));
        row.insert("private_mib_first".into(), json!(pyround(median(&first.iter().map(|p| p.1).collect::<Vec<_>>()) / mib, 2)));
        row.insert("private_mib_last".into(), json!(pyround(median(&last.iter().map(|p| p.1).collect::<Vec<_>>()) / mib, 2)));
        row.insert("private_mib_max".into(), json!(pyround(points.iter().map(|p| p.1).reduce(f64::max).unwrap_or(0.0) / mib, 2)));
        row.insert("private_mib_per_h".into(), json!(pyround(slope(&settled.iter().map(|p| (p.0, p.1)).collect::<Vec<_>>()) / mib, 2)));
        // handles pass the original json numbers through the median and the max, so an int stays an int
        row.insert("handles_first".into(), median_values(&first.iter().map(|p| p.2.clone()).collect::<Vec<_>>()));
        row.insert("handles_last".into(), median_values(&last.iter().map(|p| p.2.clone()).collect::<Vec<_>>()));
        row.insert(
            "handles_max".into(),
            points.iter().map(|p| p.2.clone()).max_by(|a, b| as_f64(a).partial_cmp(&as_f64(b)).unwrap()).unwrap_or(Value::Null),
        );
        row.insert("handles_per_h".into(), json!(pyround(slope(&settled.iter().map(|p| (p.0, as_f64(&p.2))).collect::<Vec<_>>()), 1)));
        trend.push(Value::Object(row));
    }
    let mut unexpected = Map::new();
    for (klass, rows) in &errors {
        unexpected.insert(klass.clone(), json!(rows.len()));
    }
    let mut error_samples = Map::new();
    for (klass, rows) in &errors {
        error_samples.insert(klass.clone(), Value::Array(rows.iter().take(5).cloned().collect()));
    }
    let mut result = meta.clone();
    result.insert("calls".into(), json!(calls.len()));
    result.insert("errors".into(), Value::Object(unexpected));
    result.insert("error_samples".into(), Value::Object(error_samples));
    result.insert("retries".into(), retries.clone());
    result.insert("latency".into(), Value::Object(latency.clone()));
    result.insert("trend".into(), Value::Array(trend.clone()));
    result.insert("span_s".into(), json!(meta.get("minutes").and_then(Value::as_f64).unwrap_or(0.0) * 60.0));
    let text = indent1(&Value::Object(result.clone()));
    let _ = std::fs::write(out.join("report.json"), &text);

    // -- report.md: the same as tables
    let md_num = |v: &Value| -> String {
        match v {
            Value::Null => "None".to_string(),
            other => py_num(other),
        }
    };
    let mut lines = vec![
        format!("# Soak {}", meta.get("label").and_then(Value::as_str).unwrap_or("")),
        String::new(),
        format!(
            "exe `{}` (sha256 {}), engine `{}`, {} agents, {} min, {} calls",
            meta.get("exe").and_then(Value::as_str).unwrap_or(""),
            meta.get("exe_sha256").and_then(Value::as_str).unwrap_or("").chars().take(16).collect::<String>(),
            meta.get("engine").and_then(Value::as_str).unwrap_or(""),
            meta.get("agents").and_then(Value::as_i64).unwrap_or(0),
            py_num(meta.get("minutes").unwrap_or(&Value::Null)),
            calls.len()
        ),
        String::new(),
        "## Errors by class".to_string(),
        String::new(),
        "| class | count | example |".to_string(),
        "|---|---|---|".to_string(),
    ];
    for (klass, rows) in &errors {
        let detail = rows[0]
            .get("detail")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .take(160)
            .collect::<String>()
            .replace('|', "/")
            .replace('\n', " ");
        lines.push(format!("| {} | {} | {} {} |", klass, rows.len(), rows[0].get("kind").and_then(Value::as_str).unwrap_or(""), detail));
    }
    if errors.is_empty() {
        lines.push("| (none) | 0 | |".to_string());
    }
    lines.push(String::new());
    lines.push(format!(
        "Retries (asked again and then answered): busy {}, revision_changed {}",
        retries.get("busy").and_then(Value::as_u64).unwrap_or(0),
        retries.get("revision_changed").and_then(Value::as_u64).unwrap_or(0)
    ));
    lines.push(String::new());
    lines.push("## Latency per call kind (successful calls, ms)".to_string());
    lines.push(String::new());
    lines.push("| kind | n | ok | p50 | p95 | p99 | max |".to_string());
    lines.push("|---|---|---|---|---|---|---|".to_string());
    for (kind, row) in &latency {
        let row = row.as_object().cloned().unwrap_or_default();
        lines.push(format!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            kind,
            row.get("n").and_then(Value::as_u64).unwrap_or(0),
            row.get("ok").and_then(Value::as_u64).unwrap_or(0),
            md_num(row.get("p50_ms").unwrap_or(&Value::Null)),
            md_num(row.get("p95_ms").unwrap_or(&Value::Null)),
            md_num(row.get("p99_ms").unwrap_or(&Value::Null)),
            md_num(row.get("max_ms").unwrap_or(&Value::Null))
        ));
    }
    lines.push(String::new());
    lines.push("## Memory and handles (servers and engine, after the first 20 %)".to_string());
    lines.push(String::new());
    lines.push("| pid | role | samples | private MiB first->last (max) | MiB/h | handles first->last (max) | handles/h |".to_string());
    lines.push("|---|---|---|---|---|---|---|".to_string());
    for row in &trend {
        let row = row.as_object().cloned().unwrap_or_default();
        lines.push(format!(
            "| {} | {} | {} | {:.2} -> {:.2} ({:.2}) | {:+.2} | {} -> {} ({}) | {:+.1} |",
            row.get("pid").and_then(Value::as_i64).unwrap_or(0),
            row.get("role").and_then(Value::as_str).unwrap_or(""),
            row.get("samples").and_then(Value::as_u64).unwrap_or(0),
            row.get("private_mib_first").and_then(Value::as_f64).unwrap_or(0.0),
            row.get("private_mib_last").and_then(Value::as_f64).unwrap_or(0.0),
            row.get("private_mib_max").and_then(Value::as_f64).unwrap_or(0.0),
            row.get("private_mib_per_h").and_then(Value::as_f64).unwrap_or(0.0),
            py_num(row.get("handles_first").unwrap_or(&Value::Null)),
            py_num(row.get("handles_last").unwrap_or(&Value::Null)),
            py_num(row.get("handles_max").unwrap_or(&Value::Null)),
            row.get("handles_per_h").and_then(Value::as_f64).unwrap_or(0.0)
        ));
    }
    lines.push(String::new());
    lines.push("## After the end".to_string());
    lines.push(String::new());
    lines.push("```".to_string());
    lines.push(indent1(&meta.get("after").cloned().unwrap_or(Value::Null)));
    lines.push("```".to_string());
    let _ = std::fs::write(out.join("report.md"), lines.join("\n") + "\n");
    result
}

/// python's str() of a json scalar for the markdown tables
fn py_num(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                if f == f.trunc() && f.abs() < 1e15 { format!("{f:.1}") } else { format!("{f}") }
            }
        }
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// json.dumps(value, indent=1) as python writes it into report.json and the markdown fence
fn indent1(value: &Value) -> String {
    hy_test_harness::pyjson::py_dumps_indent_unsorted(value, 1)
}

fn sha256(path: &Path) -> String {
    use sha2::Digest;
    let bytes = std::fs::read(path).unwrap_or_default();
    format!("{:x}", sha2::Sha256::digest(&bytes))
}

fn copytree(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copytree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Functions no code refers to: renaming one cannot move another agent's caller.
fn free_functions2(server: &mut Mcp, needed: usize) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut cursor = String::new();
    for _ in 0..50 {
        let reply = match server.tool(
            "ghidra_query",
            json!({"target": "fx", "action": "functions", "limit": 200, "cursor": cursor, "timeout_s": 300}),
            CALL_TIMEOUT_S,
        ) {
            Ok(reply) => reply,
            Err(_) => break,
        };
        if let Some(rows) = reply.get("functions").and_then(Value::as_array) {
            for row in rows {
                if let Some(address) = row.get("address").and_then(Value::as_str) {
                    names.push(address.to_string());
                }
            }
        }
        cursor = reply.get("next_cursor").and_then(Value::as_str).unwrap_or("").to_string();
        if cursor.is_empty() {
            break;
        }
    }
    let mut free = Vec::new();
    let mut sorted = names.clone();
    sorted.sort();
    for address in sorted {
        if free.len() >= needed {
            break;
        }
        let refs = server.tool(
            "ghidra_query",
            json!({"target": "fx", "action": "xrefs", "address": address, "limit": 200, "timeout_s": 300}),
            CALL_TIMEOUT_S,
        );
        if let Ok(refs) = refs {
            let any_code = refs
                .get("references")
                .and_then(Value::as_array)
                .map(|list| list.iter().any(|r| r.get("type").and_then(Value::as_str).unwrap_or("DATA") != "DATA"))
                .unwrap_or(false);
            if !any_code {
                free.push(address.clone());
            }
        }
    }
    (names, free)
}

struct Options {
    exe: String,
    engine: String,
    out: String,
    work: String,
    label: String,
    agents: usize,
    minutes: f64,
    client: String,
    java_home: String,
    fixture: String,
    project: String,
    project_exe: String,
}

fn usage() -> &'static str {
    "cargo xtask soak --exe hydralysis.exe --engine <install> --out DIR [--work DIR] [--label soak] [--agents 16] [--minutes 30] \\\n     [--client ghidra_session.py] [--java-home DIR] --fixture hy-fixture.exe [--project <analysed .gpr folder>] [--project-exe EXE]"
}

fn parse_args(argv: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        exe: String::new(),
        engine: String::new(),
        out: String::new(),
        work: "D:/Projects/Hydra/_data/soak".to_string(),
        label: "soak".to_string(),
        agents: 16,
        minutes: 30.0,
        client: String::new(),
        java_home: std::env::var("JAVA_HOME").unwrap_or_else(|_| "C:/dev-overflow/jdk/jdk-25.0.5+8".to_string()),
        fixture: String::new(),
        project: format!("{GOLDEN}/projects/fixtures/fx-x64-diff1"),
        project_exe: format!("{GOLDEN}/fixtures-build/x64/diff1.exe"),
    };
    let mut index = 0;
    while index < argv.len() {
        let value = |i: usize| -> Option<String> { argv.get(i + 1).cloned() };
        match argv[index].as_str() {
            "--exe" => opts.exe = value(index).unwrap_or_default(),
            "--engine" => opts.engine = value(index).unwrap_or_default(),
            "--out" => opts.out = value(index).unwrap_or_default(),
            "--work" => opts.work = value(index).unwrap_or_default(),
            "--label" => opts.label = value(index).unwrap_or_default(),
            "--agents" => opts.agents = value(index).and_then(|v| v.parse().ok()).unwrap_or(16),
            "--minutes" => opts.minutes = value(index).and_then(|v| v.parse().ok()).unwrap_or(30.0),
            "--client" => opts.client = value(index).unwrap_or_default(),
            "--java-home" => opts.java_home = value(index).unwrap_or_default(),
            "--fixture" => opts.fixture = value(index).unwrap_or_default(),
            "--project" => opts.project = value(index).unwrap_or_default(),
            "--project-exe" => opts.project_exe = value(index).unwrap_or_default(),
            other => return Err(format!("unknown argument {other}")),
        }
        index += 2;
    }
    if opts.exe.is_empty() || opts.engine.is_empty() || opts.out.is_empty() || opts.fixture.is_empty() {
        return Err("required: --exe --engine --out --fixture".to_string());
    }
    Ok(opts)
}

pub fn main(argv: &[String]) -> i32 {
    let opts = match parse_args(argv) {
        Ok(opts) => opts,
        Err(error) => {
            eprintln!("soak: {error}\n{}", usage());
            return 2;
        }
    };
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let work = Path::new(&opts.work).join(format!("{}-{}", opts.label, stamp));
    let out = Path::new(&opts.out).to_path_buf();
    let _ = std::fs::create_dir_all(&out);
    for name in ["calls.jsonl", "samples.jsonl"] {
        let _ = std::fs::remove_file(out.join(name));
    }
    let bin = work.join("bin");
    let data = work.join("data");
    let logs = out.join("logs");
    for folder in [&bin, &data, &logs, &work.join("exe")] {
        let _ = std::fs::create_dir_all(folder);
    }
    let exe = bin.join("hydralysis.exe");
    if std::fs::copy(&opts.exe, &exe).is_err() {
        eprintln!("soak: cannot copy {} into the run's bin", opts.exe);
        return 2;
    }
    let fixture = bin.join("hy-fixture.exe");
    if std::fs::copy(&opts.fixture, &fixture).is_err() {
        eprintln!("soak: cannot copy {} into the run's bin", opts.fixture);
        return 2;
    }
    let fixture_sha = sha256(&fixture);
    if copytree(Path::new(&opts.project), &work.join("fx")).is_err() {
        eprintln!("soak: cannot copy the project {}", opts.project);
        return 2;
    }
    let project_exe_name = Path::new(&opts.project_exe).file_name().unwrap().to_string_lossy().into_owned();
    let project_exe = work.join("exe").join(&project_exe_name);
    let _ = std::fs::copy(&opts.project_exe, &project_exe);
    let mut config = json!({
        "root": data.to_string_lossy(),
        "hydra_dir": opts.engine,
        "hydra_idle_s": 1800,
        "java_home": opts.java_home,
        "expected_agents": opts.agents + 2,
    });
    if !opts.client.is_empty() {
        config["hydra_client"] = json!(opts.client);
    } else {
        config["hydra_allow_unpinned"] = json!(true);
    }
    let config_path = work.join("config.json");
    let _ = std::fs::write(&config_path, serde_json::to_string(&config).unwrap());
    // the run's environment: the inherited one, the two overrides, HYDRALYSIS_AGENT_ID dropped
    let mut env: Vec<(String, String)> = std::env::vars().filter(|(key, _)| key != "HYDRALYSIS_AGENT_ID").collect();
    env.push(("HYDRALYSIS_ROOT".to_string(), data.to_string_lossy().into_owned()));
    env.push(("HYDRALYSIS_CONFIG".to_string(), config_path.to_string_lossy().into_owned()));

    let calls = Arc::new(Recorder::new(&out.join("calls.jsonl")));
    let samples = Arc::new(Recorder::new(&out.join("samples.jsonl")));
    let exe_sha256 = sha256(Path::new(&opts.exe));
    let mut meta = Map::new();
    meta.insert("label".into(), json!(opts.label));
    meta.insert("exe".into(), json!(opts.exe));
    meta.insert("exe_sha256".into(), json!(exe_sha256));
    meta.insert("engine".into(), json!(opts.engine));
    meta.insert("agents".into(), json!(opts.agents));
    meta.insert("minutes".into(), json!(opts.minutes));
    meta.insert("work".into(), json!(work.to_string_lossy()));
    meta.insert("started".into(), json!(chrono_free_stamp()));
    println!("work {}", work.display());

    // prepare: adopt the copied project on the setup server, then find the free functions
    let exe_str = exe.to_string_lossy().into_owned();
    let mut setup = match Mcp::new(&exe_str, &env, &logs.join("setup.log"), "soak-setup") {
        Ok(server) => server,
        Err(failure) => {
            eprintln!("soak: the setup server did not start: {}", failure.detail());
            return 2;
        }
    };
    let adopt = setup.tool(
        "prepare",
        json!({"action": "adopt", "path": work.join("fx").join("analysis.gpr").to_string_lossy(), "exe": project_exe.to_string_lossy(), "target": "fx"}),
        1800,
    );
    println!("{}", py_dumps(&adopt.as_ref().ok().cloned().unwrap_or(Value::Null)));
    let (names, free) = free_functions2(&mut setup, opts.agents * SUBJECTS);
    setup.close();
    if free.len() < opts.agents * SUBJECTS {
        eprintln!("soak: only {} functions without code references; {} needed", free.len(), opts.agents * SUBJECTS);
        return 2;
    }
    meta.insert("functions".into(), json!(names.len()));

    // the one shared run state, as python's module-level Run attributes: every thread reads it
    let started = now();
    let deadline = started + opts.minutes * 60.0;
    let run = Arc::new(Run {
        exe: exe_str,
        env,
        bin: bin.clone(),
        data: data.clone(),
        logs: logs.clone(),
        fixture_sha,
        project_exe: project_exe.to_string_lossy().into_owned(),
        functions: names.clone(),
        started,
        deadline,
        calls,
        samples,
        samples_taken: Mutex::new(0),
        exits: Mutex::new(Map::new()),
    });
    let stop = Arc::new(Mutex::new(false));
    let watcher = {
        let run = run.clone();
        let stop = stop.clone();
        std::thread::spawn(move || sampler(run, stop))
    };

    let mut handles = Vec::new();
    for index in 0..opts.agents {
        let subjects: Vec<String> = free[index * SUBJECTS..(index + 1) * SUBJECTS].to_vec();
        let fixture_copy = bin.join(format!("hy-fixture-{index}.exe"));
        let _ = std::fs::copy(&fixture, &fixture_copy);
        let run = run.clone();
        let handle = std::thread::spawn(move || {
            let mut agent = Agent {
                run,
                name: format!("agent-{index}"),
                random: Random::new(index as u64),
                subjects,
                renames: 0,
                fixture: fixture_copy.to_string_lossy().into_owned(),
                targets: Vec::new(),
            };
            agent.main();
        });
        handles.push(handle);
    }
    let join_deadline = Duration::from_secs_f64(opts.minutes * 60.0 + CALL_TIMEOUT_S as f64 + 1200.0);
    let began = Instant::now();
    let mut alive_after_join = 0;
    for handle in handles {
        // python joins each with the full timeout; threads that outlive it are counted alive
        while began.elapsed() < join_deadline && !handle.is_finished() {
            std::thread::sleep(Duration::from_millis(500));
        }
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            alive_after_join += 1;
        }
    }
    meta.insert("agents_alive_after_join".into(), json!(alive_after_join));
    let exits = run.exits.lock().unwrap().clone();
    meta.insert("server_exits".into(), Value::Object(exits));
    *stop.lock().unwrap() = true;
    let _ = watcher.join();
    // one final sample, the phase naming the point as python names it
    let mut final_row = Map::new();
    final_row.insert("t".into(), json!(pyround(now() - started, 1)));
    final_row.insert("procs".into(), Value::Array(processes(&run)));
    final_row.insert("phase".into(), json!("agents-ended"));
    run.samples.row(Value::Object(final_row));

    // stop the run's engine daemon through the executable, then look for anything of the run still alive
    let mut after = Map::new();
    match Mcp::new(&run.exe, &run.env, &logs.join("stop.log"), "soak-stop") {
        Ok(mut stopper) => {
            let t0 = Instant::now();
            match stopper.tool("backend", json!({"action": "stop"}), 300) {
                Ok(reply) => after.insert("stop".into(), reply),
                Err(failure) => after.insert("stop".into(), json!(failure.detail())),
            };
            after.insert("stop_s".into(), json!(pyround(t0.elapsed().as_secs_f64(), 2)));
            let code = stopper.close();
            after.insert("stop_server_exit".into(), code.map(|c| json!(c)).unwrap_or(Value::Null));
        }
        Err(failure) => {
            after.insert("stop_error".into(), json!(failure.detail().chars().take(2000).collect::<String>()));
        }
    }
    let mut left = Vec::new();
    for _ in 0..30 {
        // the servers and workers end at once; the JVM may take a few seconds after its stop answer
        left = processes(&run);
        if left.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    let leftover = |pred: &dyn Fn(&Value) -> bool| -> Value { Value::Array(left.iter().filter(|p| pred(p)).cloned().collect()) };
    after.insert("leftover_hydralysis".into(), leftover(&|p| p.get("name").and_then(Value::as_str) == Some("hydralysis.exe")));
    after.insert("leftover_jvm".into(), leftover(&|p| p.get("name").and_then(Value::as_str) == Some("java.exe")));
    after.insert("leftover_targets".into(), leftover(&|p| p.get("role").and_then(Value::as_str) == Some("target")));
    for proc in &left {
        // this run's own processes only (the copied executable, this run's data root)
        if let Some(pid) = proc.get("pid").and_then(Value::as_i64) {
            end_process(pid as u32);
        }
    }
    meta.insert("after".into(), Value::Object(after.clone()));
    meta.insert("ended".into(), json!(chrono_free_stamp()));
    let result = report(&out, &meta);
    println!(
        "{}",
        py_dumps(&json!({
            "calls": result.get("calls"),
            "errors": result.get("errors"),
            "retries": result.get("retries"),
        }))
    );
    if let Ok(text) = std::fs::read_to_string(out.join("report.md")) {
        print!("{text}");
    }
    let no_errors = result.get("errors").and_then(Value::as_object).map(|e| e.is_empty()).unwrap_or(false);
    if no_errors && left.is_empty() && after.get("stop_error").is_none() {
        let _ = std::fs::remove_dir_all(&work);
        0
    } else {
        println!("kept {}", work.display());
        1
    }
}

/// python's time.strftime("%Y-%m-%d %H:%M:%S") in local time, without a chrono dependency
fn chrono_free_stamp() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    // civil-from-days algorithm, UTC (the harness compares like with like)
    let days = secs / 86400;
    let secs_of_day = secs % 86400;
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 456) / 153;
    let d = doy - (153 * mp + 457) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, secs_of_day / 3600, (secs_of_day % 3600) / 60, secs_of_day % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the report over invented rows, as close to the python shape as a linux test can go:
    /// write the two jsonl files, read the report back, and compare the derived numbers
    #[test]
    fn report_counts_latency_errors_and_retries() {
        let dir = std::env::temp_dir().join(format!("soak-report-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let calls = [
            json!({"t": 0.1, "agent": "agent-0", "kind": "q:decompile", "ms": 10.0, "ok": true, "error": null, "detail": null, "retries": 0}),
            json!({"t": 0.2, "agent": "agent-0", "kind": "q:decompile", "ms": 30.0, "ok": true, "error": null, "detail": null, "retries": 0}),
            json!({"t": 0.3, "agent": "agent-1", "kind": "publish", "ms": 100.0, "ok": false, "error": "outcome:conflict", "detail": "x", "retries": 2}),
            json!({"t": 0.4, "agent": "agent-1", "kind": "rename:retry", "ms": 0, "ok": true, "error": null, "detail": "revision_changed", "retries": 1}),
        ];
        let mut text = String::new();
        for row in calls {
            text.push_str(&py_dumps(&row));
            text.push('\n');
        }
        std::fs::write(dir.join("calls.jsonl"), text).unwrap();
        std::fs::write(dir.join("samples.jsonl"), "").unwrap();
        let mut meta = Map::new();
        meta.insert("label".into(), json!("t"));
        meta.insert("exe".into(), json!("x"));
        meta.insert("exe_sha256".into(), json!("0".repeat(32)));
        meta.insert("engine".into(), json!("e"));
        meta.insert("agents".into(), json!(2));
        meta.insert("minutes".into(), json!(1.0));
        let result = report(&dir, &meta);
        assert_eq!(result.get("calls").and_then(Value::as_u64), Some(4));
        let latency = result.get("latency").and_then(Value::as_object).unwrap();
        let decompile = latency.get("q:decompile").and_then(Value::as_object).unwrap();
        assert_eq!(decompile.get("p50_ms").and_then(Value::as_f64), Some(10.0));
        assert_eq!(decompile.get("max_ms").and_then(Value::as_f64), Some(30.0));
        let errors = result.get("errors").and_then(Value::as_object).unwrap();
        assert_eq!(errors.get("outcome:conflict").and_then(Value::as_u64), Some(1));
        let retries = result.get("retries").and_then(Value::as_object).unwrap();
        assert_eq!(retries.get("busy").and_then(Value::as_u64), Some(2));
        assert_eq!(retries.get("revision_changed").and_then(Value::as_u64), Some(1));
        assert!(dir.join("report.json").is_file());
        assert!(dir.join("report.md").is_file());
        let md = std::fs::read_to_string(dir.join("report.md")).unwrap();
        assert!(md.contains("# Soak t"));
        assert!(md.contains("outcome:conflict"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_refusal_class_comes_from_the_json_or_the_text() {
        let refusal = parse_refusal("busy: {\"error\": \"busy\", \"retryAfterMs\": 250}");
        assert_eq!(refusal.class(), "busy");
        assert_eq!(refusal.retry_after_ms(), 250);
        let plain = parse_refusal("gone: nothing here");
        assert_eq!(plain.class(), "gone");
        let wordy = parse_refusal("a long sentence without a json object");
        assert_eq!(wordy.class(), "error");
    }

    #[test]
    fn slope_is_per_hour_and_flat_is_zero() {
        assert_eq!(slope(&[(0.0, 1.0), (1.0, 1.0)]), 0.0); // two points: python returns None, the callers or-0 it
        let rising = slope(&[(0.0, 0.0), (1800.0, 10.0), (3600.0, 20.0)]);
        assert!((rising - 20.0).abs() < 0.001);
    }

    /// byte-fidelity oracle: the python harness's report.json and report.md on invented rows, frozen.
    /// The inputs are built here exactly as the oracle recording built them; any drift in the report
    /// machinery (rounding, ordering, formats) fails this test.
    #[test]
    fn the_report_is_byte_identical_to_the_python_oracle() {
        let dir = std::env::temp_dir().join(format!("soak-oracle-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rows = [
            json!({"t": 0.1, "agent": "agent-0", "kind": "q:decompile", "ms": 10.0, "ok": true, "error": null, "detail": null, "retries": 0}),
            json!({"t": 0.2, "agent": "agent-0", "kind": "q:decompile", "ms": 30.0, "ok": true, "error": null, "detail": null, "retries": 1}),
            json!({"t": 0.3, "agent": "agent-1", "kind": "publish", "ms": 100.0, "ok": false, "error": "outcome:conflict", "detail": "x|y", "retries": 0}),
            json!({"t": 0.4, "agent": "agent-1", "kind": "rename:retry", "ms": 0, "ok": true, "error": null, "detail": "revision_changed", "retries": 1}),
        ];
        let mut text = String::new();
        for row in rows {
            text.push_str(&py_dumps(&row));
            text.push('\n');
        }
        std::fs::write(dir.join("calls.jsonl"), text).unwrap();
        let mut samples = String::new();
        for i in 0..10 {
            samples.push_str(&py_dumps(&json!({
                "t": 1.0 + i as f64 * 15.0,
                "procs": [{"pid": 100, "role": "mcp", "private": 1000000 + i * 1000, "handles": 100 + i, "ws": 900000, "name": "hydralysis.exe"}]
            })));
            samples.push('\n');
        }
        std::fs::write(dir.join("samples.jsonl"), samples).unwrap();
        let mut meta = Map::new();
        meta.insert("label".into(), json!("verify"));
        meta.insert("exe".into(), json!("x.exe"));
        meta.insert("exe_sha256".into(), json!("ab".repeat(16)));
        meta.insert("engine".into(), json!("eng"));
        meta.insert("agents".into(), json!(2));
        meta.insert("minutes".into(), json!(1.5));
        meta.insert("after".into(), json!({"stop": "ok"}));
        report(&dir, &meta);
        let oracle_json = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/oracle/soak_report.json")).unwrap();
        let oracle_md = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/oracle/soak_report.md")).unwrap();
        let got_json = std::fs::read_to_string(dir.join("report.json")).unwrap();
        let got_md = std::fs::read_to_string(dir.join("report.md")).unwrap();
        if got_json != oracle_json {
            // surface the first differing line for the failure message
            for (a, b) in oracle_json.lines().zip(got_json.lines()) {
                assert_eq!(a, b, "report.json line");
            }
            assert_eq!(oracle_json.lines().count(), got_json.lines().count(), "report.json line count");
        }
        if got_md != oracle_md {
            for (a, b) in oracle_md.lines().zip(got_md.lines()) {
                assert_eq!(a, b, "report.md line");
            }
            assert_eq!(oracle_md.lines().count(), got_md.lines().count(), "report.md line count");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn median_matches_statistics() {
        assert_eq!(median(&[1.0, 3.0, 2.0]), 2.0);
        assert_eq!(median(&[1.0, 4.0]), 2.5);
    }
}
