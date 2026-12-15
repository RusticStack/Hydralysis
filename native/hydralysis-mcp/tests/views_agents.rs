//! `tests/test_views_native_agents.py` ported: views through `hydralysis.exe`, part two — the merge
//! spelled as a publish to a view, MergedFrom, LateRecords, DeadEnds, Storm, Processes, per-agent
//! views and agents in separate processes. Every caller is a real `hydralysis mcp` process, every
//! publish runs in the executable's own `publish-job` worker, and what the old tests read with
//! Python helpers is read here from the files the executable writes under its data root.

use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hy_test_harness::nativehost::Host;
use hy_test_harness::processes::{alive_stem, terminate_stem};
use hy_test_harness::views::{payload, ViewWorld};
use serde_json::{json, Value};

const A: &str = "0x140001000";
const B: &str = "0x140001100";
const C: &str = "0x140001200";

/// The caller's identity comes from these when they are set; a test that is about identity starts
/// its hosts without them.
const CLEAN_IDENTITY: [(&str, &str); 6] = [
    ("HYDRALYSIS_HARNESS", ""),
    ("RUSTICRE_HARNESS", ""),
    ("HYDRALYSIS_AGENT_ID", ""),
    ("RUSTICRE_AGENT_ID", ""),
    ("HYDRALYSIS_TEST_MODE", ""),
    ("HYDRALYSIS_TEST_FAULT", ""),
];

fn address(index: i64) -> String {
    format!("{:#x}", 0x140010000 + index * 0x100)
}

fn fun(where_: &str) -> String {
    format!("FUN_{}", where_.strip_prefix("0x").unwrap_or(where_))
}

fn alive(pid: u32) -> bool {
    alive_stem(pid, "hydralysis")
}

fn terminate(pid: u32) -> bool {
    terminate_stem(pid, "hydralysis")
}

// ---- the host trait both Host and ConcurrentHost satisfy (python's duck typing) -------------------------------------------------

#[allow(dead_code)]
trait McpHost {
    fn call_tool(&mut self, tool: &str, arguments: Value) -> Value;
    fn request_line(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Option<Vec<u8>>;
    fn send_json(&mut self, message: &Value);
    fn close_it(&mut self);
    fn pid_of(&self) -> u32;
}

impl McpHost for Host {
    fn call_tool(&mut self, tool: &str, arguments: Value) -> Value {
        self.call(tool, Some(arguments))
    }

    fn request_line(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Option<Vec<u8>> {
        self.request(method, params, timeout)
    }

    fn send_json(&mut self, message: &Value) {
        Host::send_json(self, message);
    }

    fn close_it(&mut self) {
        self.close();
    }

    fn pid_of(&self) -> u32 {
        self.pid()
    }
}

/// `ConcurrentHost`: a host whose replies are matched by id, so several threads can call it at once.
struct ConcurrentHost {
    process: Mutex<std::process::Child>,
    stdin: Mutex<Option<std::process::ChildStdin>>,
    ready: Arc<(Mutex<serde_json::Map<String, Value>>, Condvar)>,
    counter: Mutex<u64>,
}

impl ConcurrentHost {
    fn new(extra_env: &[(String, String)]) -> Option<Self> {
        let exe = hy_test_harness::exe_path()?;
        let mut command = std::process::Command::new(exe);
        command
            .arg("mcp")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .env("HYDRALYSIS_MCP_ENV_TTL_S", "0")
            .current_dir(hy_test_harness::testlib::repository());
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let mut process = command.spawn().unwrap();
        let stdin = process.stdin.take().unwrap();
        let stdout = process.stdout.take().unwrap();
        let ready = Arc::new((Mutex::new(serde_json::Map::new()), Condvar::new()));
        let pump_ready = Arc::clone(&ready);
        std::thread::spawn(move || {
            use std::io::BufRead;
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(message) =
                            serde_json::from_str::<Value>(line.trim_end_matches(['\r', '\n']))
                        {
                            let (lock, cvar) = &*pump_ready;
                            let mut replies = lock.lock().unwrap();
                            let key = match message.get("id") {
                                Some(Value::Number(n)) => n.to_string(),
                                _ => continue,
                            };
                            replies.insert(key, message);
                            cvar.notify_all();
                        }
                    }
                }
            }
            let (lock, cvar) = &*pump_ready;
            lock.lock()
                .unwrap()
                .insert("<closed>".to_string(), Value::Bool(true));
            cvar.notify_all();
        });
        Some(Self {
            process: Mutex::new(process),
            stdin: Mutex::new(Some(stdin)),
            ready,
            counter: Mutex::new(0),
        })
    }
}

impl ConcurrentHost {
    /// `Host.call`, matched by id: several threads may call at once.
    fn call(&self, tool: &str, arguments: Value) -> Value {
        let params = json!({"name": tool, "arguments": arguments});
        let line = self
            .request("tools/call", Some(params), Duration::from_secs(60))
            .unwrap();
        serde_json::from_slice::<Value>(&line).unwrap()["result"].clone()
    }

    fn request(&self, method: &str, params: Option<Value>, timeout: Duration) -> Option<Vec<u8>> {
        let ident = {
            let mut counter = self.counter.lock().unwrap();
            *counter += 1;
            *counter
        };
        // python serializes the send under a lock; the stdin mutex is held only for the write
        let mut message = json!({"jsonrpc": "2.0", "id": ident, "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        {
            let raw = hy_test_harness::pyjson::py_dumps(&message) + "\n";
            let mut guard = self.stdin.lock().unwrap();
            let stdin = guard.as_mut().expect("stdin open");
            stdin.write_all(raw.as_bytes()).unwrap();
            stdin.flush().unwrap();
        }
        let deadline = Instant::now() + timeout;
        let (lock, cvar) = &*self.ready;
        let mut replies = lock.lock().unwrap();
        loop {
            if let Some(found) = replies.remove(&ident.to_string()) {
                // python: json.dumps(self.replies.pop(ident)).encode — the reply re-serialized
                return Some(hy_test_harness::pyjson::py_dumps(&found).into_bytes());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || replies.contains_key("<closed>") {
                panic!("no reply to {method}");
            }
            let (guard, _) = cvar
                .wait_timeout(replies, left.min(Duration::from_millis(500)))
                .unwrap();
            replies = guard;
        }
    }

    fn send_json_value(&self, message: &Value) {
        let raw = hy_test_harness::pyjson::py_dumps(message) + "\n";
        let mut guard = self.stdin.lock().unwrap();
        let stdin = guard.as_mut().expect("stdin open");
        stdin.write_all(raw.as_bytes()).unwrap();
        stdin.flush().unwrap();
    }

    /// python's close: the stdin pipe drops, the server exits within 30s or is killed.
    fn close(&self) {
        self.stdin.lock().unwrap().take();
        let started = Instant::now();
        let mut process = self.process.lock().unwrap();
        loop {
            match process.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if started.elapsed() < Duration::from_secs(30) => {
                    drop(process);
                    std::thread::sleep(Duration::from_millis(50));
                    process = self.process.lock().unwrap();
                }
                Ok(None) => {
                    let _ = process.kill();
                    let _ = process.wait();
                    return;
                }
                Err(_) => return,
            }
        }
    }

    fn pid(&self) -> u32 {
        self.process.lock().unwrap().id()
    }
}

impl McpHost for Arc<ConcurrentHost> {
    fn call_tool(&mut self, tool: &str, arguments: Value) -> Value {
        self.call(tool, arguments)
    }

    fn request_line(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Option<Vec<u8>> {
        self.request(method, params, timeout)
    }

    fn send_json(&mut self, message: &Value) {
        self.send_json_value(message);
    }

    fn close_it(&mut self) {
        self.close();
    }

    fn pid_of(&self) -> u32 {
        self.pid()
    }
}

impl McpHost for ConcurrentHost {
    fn call_tool(&mut self, tool: &str, arguments: Value) -> Value {
        self.call(tool, arguments)
    }

    fn request_line(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Option<Vec<u8>> {
        self.request(method, params, timeout)
    }

    fn send_json(&mut self, message: &Value) {
        self.send_json_value(message);
    }

    fn close_it(&mut self) {
        self.close();
    }

    fn pid_of(&self) -> u32 {
        self.pid()
    }
}

// ---- AgentsWorld ----------------------------------------------------------------------------------------------------------------

/// `AgentsWorld`: ViewWorld plus what the old tests read from the executable's files, and more host processes.
struct AgentsWorld {
    world: ViewWorld,
    data: PathBuf,
}

macro_rules! agents {
    () => {
        match AgentsWorld::new(serde_json::json!({})) {
            Some(world) => world,
            None => {
                eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
                return;
            }
        }
    };
    ($settings:expr) => {
        match AgentsWorld::new($settings) {
            Some(world) => world,
            None => {
                eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
                return;
            }
        }
    };
}

impl AgentsWorld {
    fn new(extra_settings: Value) -> Option<Self> {
        let world = ViewWorld::new(extra_settings)?;
        let data = PathBuf::from(world.settings["root"].as_str().unwrap_or_default());
        Some(Self { world, data })
    }

    fn spawn_env(&self, env: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = vec![
            (
                "HYDRALYSIS_ROOT".to_string(),
                self.world.settings["root"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            ),
            (
                "HYDRALYSIS_CONFIG".to_string(),
                self.world.config.to_string_lossy().into_owned(),
            ),
            ("HYDRALYSIS_WORKER_IDLE_S".to_string(), "60".to_string()),
        ];
        for (key, value) in CLEAN_IDENTITY {
            out.push((key.to_string(), value.to_string()));
        }
        for (key, value) in env {
            out.push((key.to_string(), value.to_string()));
        }
        out
    }

    /// Another `hydralysis mcp` process on the same data root; CLIENT is the `clientInfo.name` its initialize gives.
    fn spawn(&mut self, client: Option<&str>, env: &[(&str, &str)]) -> Host {
        let extra = self.spawn_env(env);
        let mut host = Host::new(&extra).expect("the exe exists in a ready world");
        if let Some(client) = client {
            let reply = host
                .request(
                    "initialize",
                    Some(json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": client, "version": "1"}})),
                    Duration::from_secs(120),
                )
                .expect("initialize answer");
            let reply: Value = serde_json::from_slice(&reply).unwrap();
            assert!(reply.get("result").is_some(), "{reply}");
            host.send_json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        }
        host
    }

    fn spawn_concurrent(&mut self, client: Option<&str>, env: &[(&str, &str)]) -> ConcurrentHost {
        let extra = self.spawn_env(env);
        let mut host = ConcurrentHost::new(&extra).expect("the exe exists in a ready world");
        if let Some(client) = client {
            let reply = host
                .request(
                    "initialize",
                    Some(json!({"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": client, "version": "1"}})),
                    Duration::from_secs(120),
                )
                .expect("initialize answer");
            let reply: Value = serde_json::from_slice(&reply).unwrap();
            assert!(reply.get("result").is_some(), "{reply}");
            host.send_json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        }
        host
    }

    // ---- what is on disk ----------------------------------------------------------------------------------------------------

    fn lineage(&self) -> PathBuf {
        let mut found: Vec<PathBuf> = std::fs::read_dir(self.data.join("lineages"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("L-"))
            })
            .collect();
        found.sort();
        assert_eq!(found.len(), 1, "{found:?}");
        found.remove(0)
    }

    fn rows(&self) -> Vec<Value> {
        let lineages = self.data.join("lineages");
        let any = std::fs::read_dir(&lineages)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("L-"));
        if !any {
            return Vec::new(); // no publish yet: the lineage is made by the first one that needs it
        }
        let text = std::fs::read_to_string(self.lineage().join("CURRENT.log")).unwrap_or_default();
        // a line is `crc32-hex8 SP json` (hy_core::appendlog)
        text.split('\n')
            .filter(|line| !line.trim().is_empty())
            .filter_map(|line| line.split_once(' '))
            .filter_map(|(_, body)| serde_json::from_str(body).ok())
            .collect()
    }

    fn head(&self) -> i64 {
        self.rows()
            .last()
            .map(|row| row["gen"].as_i64().unwrap_or(0))
            .unwrap_or(0)
    }

    fn manifest(&self, generation: i64) -> Value {
        let path = self
            .lineage()
            .join("gen")
            .join(format!("{generation:04}"))
            .join("MANIFEST.json");
        let body: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
            .unwrap_or(Value::Null);
        if body.get("changesets").is_none() && body.get("value").is_some_and(|v| v.is_object()) {
            body["value"].clone()
        } else {
            body
        }
    }

    #[allow(dead_code)]
    fn done(&self, csid: &str) -> Option<Value> {
        let path = self.lineage().join("done").join(format!("{csid}.json"));
        if !path.is_file() {
            return None;
        }
        let body: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
            .unwrap_or(Value::Null);
        Some(
            if body.get("outcome").is_none() && body.get("value").is_some_and(|v| v.is_object()) {
                body["value"].clone()
            } else {
                body
            },
        )
    }

    fn outcome(&mut self, view: &str, csid: &str) -> Option<String> {
        let body = self.world.ok(
            "status",
            "",
            json!({"view": view, "show": "queue", "csid": csid}),
        );
        let changeset = body.get("changeset").cloned().unwrap_or(json!({}));
        if changeset.get("state").and_then(Value::as_str) == Some("done") {
            changeset
                .get("outcome")
                .and_then(Value::as_str)
                .map(str::to_string)
        } else {
            None
        }
    }

    fn order(&self) -> Vec<String> {
        self.rows()
            .iter()
            .flat_map(|row| {
                row.get("changesets")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|item| item["csid"].as_str().map(str::to_string))
            .collect()
    }

    fn k12(&self, expect_changesets: &[String]) {
        // K12: the log is linear; each generation is its parent plus the changesets its manifest lists; none is applied twice.
        let rows = self.rows();
        let seqs: Vec<i64> = rows
            .iter()
            .map(|row| row["seq"].as_i64().unwrap_or(-1))
            .collect();
        let want_seqs: Vec<i64> = (1..=rows.len() as i64).collect();
        assert_eq!(seqs, want_seqs);
        let gens: Vec<i64> = rows
            .iter()
            .map(|row| row["gen"].as_i64().unwrap_or(-1))
            .collect();
        let want_gens: Vec<i64> = (0..rows.len() as i64).collect();
        assert_eq!(
            gens, want_gens,
            "the generations of CURRENT.log are not consecutive"
        );
        let mut parent = 0i64;
        let mut seen: Vec<String> = Vec::new();
        let mut ids: Vec<String> = Vec::new();
        for row in rows.iter().skip(1) {
            let gen = row["gen"].as_i64().unwrap_or(-1);
            let manifest = self.manifest(gen);
            assert_eq!(
                manifest["base"]["generation"].as_i64().unwrap_or(-1),
                parent,
                "generation {gen} is not a child of {parent}"
            );
            let row_csids: Vec<String> = row["changesets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| item["csid"].as_str().map(str::to_string))
                .collect();
            let manifest_csids: Vec<String> = manifest["changesets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            assert_eq!(manifest_csids, row_csids);
            seen.extend(manifest_csids);
            ids.extend(
                manifest["store"]["ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string),
            );
            parent = gen;
        }
        let unique: std::collections::BTreeSet<&String> = seen.iter().collect();
        assert_eq!(seen.len(), unique.len(), "a changeset was applied twice");
        let mut sorted_seen = seen.clone();
        sorted_seen.sort();
        let mut sorted_want = expect_changesets.to_vec();
        sorted_want.sort();
        assert_eq!(sorted_seen, sorted_want);
        let unique_ids: std::collections::BTreeSet<&String> = ids.iter().collect();
        assert_eq!(
            ids.len(),
            unique_ids.len(),
            "a record is in two generations"
        );
    }
}

fn call_in(
    host: &mut dyn McpHost,
    agent: Option<&str>,
    action: &str,
    address: &str,
    target: &str,
    options: Value,
) -> (bool, Value) {
    let mut options = options;
    if let Some(agent) = agent {
        options["as"] = json!(agent);
    }
    let mut arguments = json!({"target": target, "action": action, "timeout_s": 120});
    if !address.is_empty() {
        arguments["address"] = json!(address);
    }
    if options.as_object().is_some_and(|o| !o.is_empty()) {
        arguments["options"] = options;
    }
    let reply = host.call_tool("ghidra_query", arguments);
    (
        reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        payload(&reply),
    )
}

fn job_in(host: &mut dyn McpHost, sealed: &Value, seconds: f64) -> Value {
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    loop {
        let record = payload(&host.call_tool("job", json!({"id": sealed["id"]})));
        let state = record
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if (state != "queued" && state != "running") || Instant::now() > deadline {
            return record;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn names(world: &mut ViewWorld, addresses: &[&str], view: &str) -> Vec<String> {
    addresses
        .iter()
        .map(|address| world.name_of(address, view))
        .collect()
}

// ---- MergeToView ----------------------------------------------------------------------------------------------------------------

#[test]
fn a_publish_to_a_view_is_the_same_merge_in_the_other_direction() {
    let mut agents = agents!();
    agents.world.edit("One", A, "src", json!({}));
    let merged = agents.world.ok(
        "type_edit",
        "",
        json!({"kind": "publish", "view": "src", "to": "dst", "expect_revision": 0}),
    );
    assert_eq!(merged["merged"], json!(1));
    assert_eq!(agents.world.name_of(A, "dst"), "One");
    assert_eq!(
        agents.world.name_of(A, "shared"),
        fun(A),
        "a publish to a view does not touch the master"
    );
    let gens: Vec<i64> = agents
        .rows()
        .iter()
        .map(|row| row["gen"].as_i64().unwrap_or(-1))
        .collect();
    assert!(
        gens.is_empty() || gens == vec![0],
        "a publish to a view made a generation"
    );
}

// ---- MergedFrom ----------------------------------------------------------------------------------------------------------------

/// A record is matched by the id it was merged from: view one published X; view two holds Y, merged from X.
fn setup_merged(agents: &mut AgentsWorld) -> (String, String) {
    let x = agents.world.edit("Shared", A, "one", json!({}))["overlay_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let (error, merged) = agents.world.merge("one", "two", json!({}));
    assert!(!error, "{merged}");
    assert_eq!(merged["merged"], json!(1));
    let pending = agents.world.pending("two");
    assert_eq!(pending.len(), 1);
    let y = pending[0].clone();
    assert_ne!(x, y);
    assert_eq!(
        agents.world.publish("one", json!({}))["generation"],
        json!(1)
    );
    assert!(agents.manifest(1)["store"]["ids"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|id| id.as_str() == Some(&x)));
    assert!(!agents.manifest(1)["store"]["merged_from_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|id| id.as_str() == Some(&x)));
    (x, y)
}

#[test]
fn a_record_merged_from_a_published_one_is_skipped_by_the_leader() {
    let mut agents = agents!();
    let (_x, y) = setup_merged(&mut agents);
    let result = agents.world.publish("two", json!({}));
    assert_eq!(result["outcome"], json!("skipped"));
    assert_eq!(result["generation"], Value::Null);
    let want_outcomes: Value = serde_json::Map::from_iter([(y.clone(), json!("skipped"))]).into();
    assert_eq!(result["record_outcomes"], want_outcomes);
    let gens: Vec<i64> = agents
        .rows()
        .iter()
        .map(|row| row["gen"].as_i64().unwrap_or(-1))
        .collect();
    assert_eq!(gens, vec![0, 1]);
}

#[test]
fn a_record_merged_from_a_published_one_is_dropped_by_the_rebase() {
    let mut agents = agents!();
    let (_x, y) = setup_merged(&mut agents);
    let (error, result) = agents.world.rebase("two", json!({}));
    assert!(!error, "{result}");
    assert_eq!(result["dropped_in_master"], json!([y]));
    assert_eq!(result["converged"], json!([]));
    assert_eq!(result["kept"], json!([]));
    assert_eq!(agents.world.pending("two"), Vec::<String>::new());
}

// ---- LateRecords ----------------------------------------------------------------------------------------------------------------

/// View two seals on A; view one seals on B, then renames A while its changeset waits. The leader
/// publishes two's changeset as generation 1 and one's as generation 2 (rebased).
fn late_scenario(agents: &mut AgentsWorld) -> (Value, String) {
    agents.world.edit("TwoName", A, "two", json!({}));
    agents.world.edit("OneB", B, "one", json!({}));
    let release = agents.world.hold();
    let sealed_two = agents.world.seal("two", json!({}));
    assert!(release.wait_entered(60), "the leader did not start");
    let sealed_one = agents.world.seal("one", json!({}));
    let late = agents.world.edit("OneLate", A, "one", json!({}))["overlay_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    agents.world.let_go(&release);
    assert_eq!(
        agents.world.job(&sealed_two, 180)["result"]["generation"],
        json!(1)
    );
    let result = agents.world.job(&sealed_one, 180)["result"].clone();
    assert_eq!(result["outcome"], json!("rebased"));
    assert_eq!(result["generation"], json!(2));
    assert_eq!(agents.world.name_of(A, "shared"), "TwoName"); // the master
    (sealed_one, late)
}

#[test]
fn the_base_does_not_jump_over_a_generation_the_remaining_records_were_never_checked_against() {
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    let (_sealed, late) = late_scenario(&mut agents);
    assert_eq!(agents.world.pending("one"), vec![late]);
    let reply = agents.world.ok("decompile", A, json!({"view": "one"}));
    assert_eq!(reply["base"]["generation"], json!(0)); // not 2
    assert_eq!(reply["stale"]["head"], json!(2));
    let revision = agents.world.revision("one");
    let body = agents.world.refused(
        "type_edit",
        C,
        json!({"kind": "rename", "name": "More", "source": "cited", "view": "one", "expect_revision": revision}),
    );
    assert_eq!(body["error"], json!("stale_view"));
    let generations: Vec<i64> = body["editors"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| item["generation"].as_i64().unwrap_or(-1))
        .collect();
    assert_eq!(generations, vec![1, 2]);
}

#[test]
fn rebase_lists_the_late_record_as_a_conflict_and_take_mine_works() {
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    late_scenario(&mut agents);
    let (_error, listed) = agents.world.rebase("one", json!({}));
    assert!(!listed["ok"].as_bool().unwrap_or(false), "{listed}"); // a conflict is an answer, not a refused call
    assert_eq!(listed["outcome"], json!("conflict"));
    let conflict = &listed["conflicts"][0];
    assert_eq!(conflict["subject"], json!(format!("address:{A}")));
    assert_eq!(conflict["theirs"], json!("TwoName"));
    assert_eq!(conflict["mine"], json!("OneLate"));
    let generations: Vec<i64> = conflict["editors"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| item["generation"].as_i64().unwrap_or(-1))
        .collect();
    assert_eq!(generations, vec![1]); // generation 2 did not touch A
    let (error, kept) = agents.world.rebase(
        "one",
        json!({"resolve": {format!("address:{A}"): "take_mine"}}),
    );
    assert!(!error, "{kept}");
    assert_eq!(kept["outcome"], json!("resolved"));
    assert_eq!(kept["to_generation"], json!(2));
    assert_eq!(
        names(&mut agents.world, &[A, B], "one"),
        vec!["OneLate", "OneB"]
    );
    assert_eq!(
        agents.world.publish("one", json!({}))["outcome"],
        json!("applied")
    );
    assert_eq!(
        names(&mut agents.world, &[A, B], "shared"),
        vec!["OneLate", "OneB"]
    );
}

#[test]
fn rebase_keep_drops_the_late_record() {
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    late_scenario(&mut agents);
    let (error, done) = agents
        .world
        .rebase("one", json!({"resolve": {format!("address:{A}"): "keep"}}));
    assert!(!error, "{done}");
    assert_eq!(done["outcome"], json!("resolved"));
    assert_eq!(done["dropped_keep"].as_array().map(Vec::len), Some(1));
    assert_eq!(agents.world.pending("one"), Vec::<String>::new());
    assert_eq!(
        names(&mut agents.world, &[A, B], "one"),
        vec!["TwoName", "OneB"]
    );
}

#[test]
fn the_conflict_of_a_publish_names_a_rebase_call_that_works() {
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    late_scenario(&mut agents);
    let body = agents.world.publish("one", json!({}));
    assert_eq!(body["error"], json!("publish_conflict"), "{body}");
    let call = body["next"]["options"].clone();
    assert_eq!(call["kind"], json!("rebase"));
    assert_eq!(call["expect_revision"], json!(agents.world.revision("one")));
    let mut subjects: Vec<String> = call["resolve"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| k.clone())
        .collect();
    subjects.sort();
    assert_eq!(subjects, vec![format!("address:{A}")]);
    let resolve: Value = serde_json::Map::from_iter(
        call["resolve"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| (k.clone(), json!("take_mine"))),
    )
    .into();
    let (error, done) = agents.world.rebase("one", json!({"resolve": resolve}));
    assert!(!error, "{done}");
    assert_eq!(done["rebased"], json!(true));
    assert_eq!(
        agents.world.publish("one", json!({}))["outcome"],
        json!("applied")
    );
}

#[test]
fn a_view_with_nothing_left_still_moves_to_the_generation_it_published() {
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    agents.world.edit("TwoName", A, "two", json!({}));
    agents.world.edit("OneB", B, "one", json!({}));
    let release = agents.world.hold();
    let sealed_two = agents.world.seal("two", json!({}));
    assert!(release.wait_entered(60));
    let sealed_one = agents.world.seal("one", json!({}));
    agents.world.let_go(&release);
    agents.world.job(&sealed_two, 180);
    assert_eq!(
        agents.world.job(&sealed_one, 180)["result"]["generation"],
        json!(2)
    );
    let reply = agents.world.ok("decompile", B, json!({"view": "one"}));
    assert_eq!(reply["base"]["generation"], json!(2));
    assert!(reply.get("stale").is_none());
}

// ---- helpers python writes as truthiness ----------------------------------------------------------------------------------------

/// python truthiness of a json value: null, false, 0, "", [] and {} are falsy.
fn py_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

// ---- DeadEnds ----------------------------------------------------------------------------------------------------------------

/// `with_second_effect`: the first `apply_overlays` that renames something to NAME reports EFFECT as well.
fn with_second_effect(world: &ViewWorld, name: &str, effect: Value) {
    let used = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let name = name.to_string();
    world.wire.rewrite("script", move |_fields, result| {
        if used.load(std::sync::atomic::Ordering::SeqCst)
            || !result.is_object()
            || result.get("output").is_none()
        {
            return Ok(result);
        }
        let text = result["output"].as_str().unwrap_or_default();
        let Ok(mut out) = serde_json::from_str::<Value>(text) else {
            return Ok(result);
        };
        let mut changed = false;
        if let Some(rows) = out.get_mut("effects").and_then(Value::as_array_mut) {
            for row in rows {
                let matches = row["effects"]
                    .as_array()
                    .and_then(|e| e.first())
                    .is_some_and(|first| {
                        first.get("field").and_then(Value::as_str) == Some("name")
                            && first.get("after").and_then(Value::as_str) == Some(name.as_str())
                    });
                if matches {
                    if let Some(effects) = row["effects"].as_array_mut() {
                        effects.push(effect.clone());
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            return Ok(result);
        }
        used.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut result = result;
        result["output"] = json!(hy_test_harness::pyjson::py_dumps(&out) + "\n");
        Ok(result)
    });
}

#[test]
fn a_partially_converged_record_is_settled_by_take_mine() {
    let mut agents = agents!();
    with_second_effect(
        &agents.world,
        "X",
        json!({"subject": format!("address:{B}"), "field": "name", "before": fun(B), "after": "Y"}),
    );
    let record = agents.world.edit("X", A, "two", json!({}))["overlay_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert_eq!(agents.world.name_of(A, "two"), "X"); // the read applies the record and records its effects
    agents.world.wire.remove_rewrite("script");
    agents.world.edit("Y", B, "one", json!({}));
    assert_eq!(
        agents.world.publish("one", json!({}))["outcome"],
        json!("applied")
    ); // the master now holds B = Y
    let (_error, listed) = agents.world.rebase("two", json!({}));
    assert!(!listed["ok"].as_bool().unwrap_or(false), "{listed}"); // a conflict is an answer, not a refused call
    assert_eq!(listed["outcome"], json!("conflict"));
    assert_eq!(
        listed["conflicts"][0]["reason"],
        json!("partially_converged")
    );
    let (error, done) = agents.world.rebase(
        "two",
        json!({"resolve": {format!("address:{B}"): "take_mine"}}),
    );
    assert!(!error, "{done}");
    assert_eq!(done["outcome"], json!("resolved"));
    assert_eq!(done["reanchored"], json!([record]));
    assert_eq!(
        agents.world.publish("two", json!({}))["outcome"],
        json!("applied")
    );
    assert_eq!(names(&mut agents.world, &[A, B], "shared"), vec!["X", "Y"]);
}

#[test]
fn a_chain_conflict_on_an_up_to_date_view_is_listed_and_settled_by_take_mine() {
    let mut agents = agents!();
    with_second_effect(
        &agents.world,
        "X",
        json!({"subject": format!("address:{A}"), "field": "name", "before": "Z", "after": "X"}),
    );
    let record = agents.world.edit("X", A, "one", json!({}))["overlay_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert_eq!(agents.world.name_of(A, "one"), "X");
    agents.world.wire.remove_rewrite("script");
    let body = agents.world.publish("one", json!({}));
    assert_eq!(
        body.get("error"),
        Some(&json!("publish_conflict")),
        "{body}"
    );
    assert_eq!(body["conflicts"][0]["reason"], json!("chain"));
    // the view is on the head generation: the old answer here was `up_to_date`, a dead end
    let (_error, listed) = agents.world.rebase("one", json!({}));
    assert!(!listed["ok"].as_bool().unwrap_or(false), "{listed}"); // a conflict is an answer, not a refused call
    assert_eq!(listed["outcome"], json!("conflict"));
    assert_eq!(listed["conflicts"][0]["reason"], json!("chain"));
    let (error, done) = agents.world.rebase(
        "one",
        json!({"resolve": {format!("address:{A}"): "take_mine"}}),
    );
    assert!(!error, "{done}");
    assert_eq!(done["rebased"], json!(true));
    assert_eq!(done["outcome"], json!("resolved"));
    assert_eq!(done["reanchored"], json!([record]));
    assert_eq!(
        agents.world.publish("one", json!({}))["outcome"],
        json!("applied")
    );
    assert_eq!(
        agents.world.rebase("one", json!({})).1["outcome"],
        json!("up_to_date")
    );
}

#[test]
fn an_up_to_date_view_with_records_that_do_not_conflict_is_still_up_to_date() {
    let mut agents = agents!();
    agents.world.edit("X", A, "one", json!({}));
    assert_eq!(
        agents.world.rebase("one", json!({})).1["outcome"],
        json!("up_to_date")
    );
    agents.world.publish("one", json!({}));
    agents.world.edit("More", B, "one", json!({}));
    assert_eq!(
        agents.world.rebase("one", json!({})).1["outcome"],
        json!("up_to_date")
    );
}

// ---- Storm ---------------------------------------------------------------------------------------------------------------------

const PUBLISHERS: usize = 24;
const HOSTS: usize = 4;

type Plan = Vec<(String, String, String)>;

/// PLAN: (view, address, name) rows. Each host edits and seals its share at once with the others; then every job is awaited.
fn run_publishers(
    agents: &mut AgentsWorld,
    plan: &Plan,
) -> std::collections::BTreeMap<String, (String, Value)> {
    let mut extra_hosts: Vec<Host> = (0..HOSTS - 1).map(|_| agents.spawn(None, &[])).collect();
    let shares: Vec<Vec<(String, String, String)>> = (0..HOSTS)
        .map(|index| plan.iter().skip(index).step_by(HOSTS).cloned().collect())
        .collect();
    let sealed: Arc<Mutex<serde_json::Map<String, Value>>> =
        Arc::new(Mutex::new(serde_json::Map::new()));
    let outcomes: Arc<Mutex<serde_json::Map<String, Value>>> =
        Arc::new(Mutex::new(serde_json::Map::new()));
    let errors: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        // python: hosts = [self.host] + spawned — slot 0 drives the world's own host
        {
            let share = shares[0].clone();
            let sealed = Arc::clone(&sealed);
            let outcomes = Arc::clone(&outcomes);
            let errors = Arc::clone(&errors);
            let world = &mut agents.world;
            handles.push(scope.spawn(move || {
                publisher(&mut world.host, &share, &sealed, &outcomes, &errors);
                None
            }));
        }
        for share in shares.iter().skip(1) {
            let share = share.clone();
            let sealed = Arc::clone(&sealed);
            let outcomes = Arc::clone(&outcomes);
            let errors = Arc::clone(&errors);
            let host = extra_hosts.remove(0);
            handles.push(scope.spawn(move || {
                let mut host = host;
                publisher(&mut host, &share, &sealed, &outcomes, &errors);
                Some(host)
            }));
        }
        let mut returned = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(host) => returned.push(host),
                Err(_) => errors
                    .lock()
                    .unwrap()
                    .push(json!(["host", "publisher thread panicked"])),
            }
        }
        returned
    });
    let errors = errors.lock().unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    drop(errors);
    // outcomes: view -> [csid, result]: reshaped into the rust map type
    let outcomes = outcomes.lock().unwrap();
    let mut out = std::collections::BTreeMap::new();
    for (view, pair) in outcomes.iter() {
        let csid = pair[0].as_str().unwrap_or_default().to_string();
        out.insert(view.clone(), (csid, pair[1].clone()));
    }
    out
}

fn publisher(
    host: &mut dyn McpHost,
    share: &[(String, String, String)],
    sealed: &Arc<Mutex<serde_json::Map<String, Value>>>,
    outcomes: &Arc<Mutex<serde_json::Map<String, Value>>>,
    errors: &Arc<Mutex<Vec<Value>>>,
) {
    let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for (view, where_, name) in share {
            let (_e, status) = call_in(host, None, "status", "", "owned", json!({"view": view}));
            let revision = status["overlays"]["revision"].clone();
            let (error, edited) = call_in(
                host,
                None,
                "type_edit",
                where_,
                "owned",
                json!({"kind": "rename", "name": name, "source": "cited test evidence", "view": view, "expect_revision": revision}),
            );
            if error {
                errors.lock().unwrap().push(json!([view, edited]));
                return;
            }
        }
        for (view, _, _) in share {
            let (_e, status) = call_in(host, None, "status", "", "owned", json!({"view": view}));
            let revision = status["overlays"]["revision"].clone();
            let (error, seal) = call_in(
                host,
                None,
                "type_edit",
                "",
                "owned",
                json!({"kind": "publish", "confirm_one_way_upgrade": true, "view": view, "expect_revision": revision}),
            );
            if error {
                errors.lock().unwrap().push(json!([view, seal]));
                return;
            }
            sealed.lock().unwrap().insert(view.clone(), seal);
        }
        for (view, _, _) in share {
            let seal = sealed
                .lock()
                .unwrap()
                .get(view)
                .cloned()
                .unwrap_or(Value::Null);
            let record = job_in(host, &seal, 180.0);
            let result = if py_truthy(&record["result"]) {
                record["result"].clone()
            } else if py_truthy(&record["error_payload"]) {
                record["error_payload"].clone()
            } else {
                record.clone()
            };
            outcomes
                .lock()
                .unwrap()
                .insert(view.clone(), json!([seal["csid"], result]));
        }
    }));
    if let Err(payload) = guarded {
        let text = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "panic".to_string());
        errors.lock().unwrap().push(json!(["host", text]));
    }
}

/// K16: fold the changesets in CURRENT.log order against a model of the names; the model equals the head.
fn k16(
    agents: &mut AgentsWorld,
    plan: &Plan,
    outcomes: &std::collections::BTreeMap<String, (String, Value)>,
) -> Vec<String> {
    let by_view: std::collections::BTreeMap<&str, (&str, &str)> = plan
        .iter()
        .map(|(v, w, n)| (v.as_str(), (w.as_str(), n.as_str())))
        .collect();
    let mut model: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut applied: Vec<String> = Vec::new();
    for csid in agents.order() {
        let view = outcomes
            .iter()
            .find(|(_, (c, _))| c == &csid)
            .map(|(v, _)| v.clone())
            .unwrap_or_else(|| panic!("no outcome for {csid}"));
        let (where_, name) = by_view[view.as_str()];
        let current = model.get(where_).cloned().unwrap_or_else(|| fun(where_));
        assert_eq!(
            current,
            fun(where_),
            "the engine applied a changeset the model rejects: {view}"
        );
        model.insert(where_.to_string(), name.to_string());
        applied.push(view);
    }
    for (view, (_, result)) in outcomes {
        if !applied.contains(view) {
            assert_eq!(
                result.get("error"),
                Some(&json!("publish_conflict")),
                "({view}, {result})"
            );
            assert!(
                !agents.world.pending(view).is_empty(),
                "a rejected changeset's records must stay pending"
            );
        }
    }
    let subjects: std::collections::BTreeSet<&str> =
        plan.iter().map(|(_, w, _)| w.as_str()).collect();
    for where_ in subjects {
        let want = model.get(where_).cloned().unwrap_or_else(|| fun(where_));
        assert_eq!(agents.world.name_of(where_, "shared"), want);
    }
    applied
}

fn storm_plan_24() -> Plan {
    (0..PUBLISHERS as i64)
        .map(|index| {
            (
                format!("v{index:02}"),
                address(index),
                format!("Name{index:02}"),
            )
        })
        .collect()
}

#[test]
fn storm_24_publishers_on_24_subjects_make_24_linear_generations() {
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    let plan = storm_plan_24();
    let outcomes = run_publishers(&mut agents, &plan);
    let all_applied: std::collections::BTreeMap<String, bool> = outcomes
        .iter()
        .map(|(view, (_, result))| {
            (
                view.clone(),
                matches!(
                    result.get("outcome").and_then(Value::as_str),
                    Some("applied") | Some("rebased")
                ),
            )
        })
        .collect();
    let want: std::collections::BTreeMap<String, bool> =
        plan.iter().map(|(v, _, _)| (v.clone(), true)).collect();
    assert_eq!(all_applied, want, "{outcomes:?}");
    assert_eq!(agents.head(), PUBLISHERS as i64);
    agents.lineage(); // 24 first publishers made one lineage
    let csids: Vec<String> = outcomes.values().map(|(c, _)| c.clone()).collect();
    agents.k12(&csids);
    let mut applied = k16(&mut agents, &plan, &outcomes);
    applied.sort();
    let mut views: Vec<String> = plan.iter().map(|(v, _, _)| v.clone()).collect();
    views.sort();
    assert_eq!(applied, views);
    for (view, _, _) in &plan {
        // every view was finalized in its own store, once
        assert_eq!(
            agents.world.status(view)["overlays"]["committed"],
            json!(1),
            "{view}"
        );
        assert_eq!(agents.world.pending(view), Vec::<String>::new(), "{view}");
    }
}

#[test]
fn storm_24_publishers_on_6_subjects_exactly_one_per_subject_wins_and_the_model_agrees() {
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    let plan: Plan = (0..PUBLISHERS as i64)
        .map(|index| {
            (
                format!("w{index:02}"),
                address(index % 6),
                format!("Winner{index:02}"),
            )
        })
        .collect();
    let outcomes = run_publishers(&mut agents, &plan);
    let applied = k16(&mut agents, &plan, &outcomes);
    assert_eq!(applied.len(), 6); // one winner per subject
    let in_log: std::collections::BTreeSet<String> = agents.order().into_iter().collect();
    let bad: Vec<String> = outcomes
        .iter()
        .filter(|(_, (csid, result))| in_log.contains(csid) && result.get("error").is_some())
        .map(|(view, _)| view.clone())
        .collect();
    assert!(
        bad.is_empty(),
        "a changeset is in the log but its publisher was told it failed: {bad:?}"
    );
    let clean: Vec<String> = outcomes
        .values()
        .filter(|(_, result)| result.get("error").is_none())
        .map(|(c, _)| c.clone())
        .collect();
    agents.k12(&clean);
    assert_eq!(agents.head(), 6);
    for (view, (csid, result)) in outcomes.clone() {
        if !applied.contains(&view) {
            assert_eq!(agents.outcome(&view, &csid).as_deref(), Some("conflict"));
            assert!(result["conflicts"][0]["editors"]
                .as_array()
                .is_some_and(|e| !e.is_empty()));
        }
    }
}

#[test]
fn storm_a_reader_and_an_unrelated_view_never_wait_for_the_leader() {
    // K13: while the leader is stopped inside its build, a read of the master, a read and an edit of another view, an edit of a
    // new view, the sealing of a new changeset and `status show=queue` all complete.
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    agents.world.edit("Publish", A, "writer", json!({}));
    agents.world.edit("Other", B, "other", json!({}));
    let pause = agents.world.root.join("pause");
    std::fs::create_dir(&pause).unwrap();
    let fault = format!("publish.after_fork:pause:{}", pause.display());
    let mut writer = agents.spawn(
        None,
        &[
            ("HYDRALYSIS_TEST_MODE", "1"),
            ("HYDRALYSIS_TEST_FAULT", &fault),
        ],
    );
    let (error, sealed) = call_in(
        &mut writer,
        None,
        "type_edit",
        "",
        "owned",
        json!({"kind": "publish", "confirm_one_way_upgrade": true, "view": "writer", "expect_revision": agents.world.revision("writer")}),
    );
    assert!(!error, "{sealed}");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !pause.join("reached").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        pause.join("reached").exists(),
        "the leader did not reach its build"
    );
    let mut probes = serde_json::Map::new();
    let started = Instant::now();
    let mut elapsed = Duration::from_secs(0);
    // python's try/finally: the probes run, then `go` is written no matter what
    let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        probes.insert("master".into(), json!(agents.world.name_of(A, "shared")));
        probes.insert("other".into(), json!(agents.world.name_of(B, "other")));
        probes.insert(
            "edit".into(),
            agents.world.edit("Edited", C, "other", json!({}))["revision"].clone(),
        );
        agents.world.edit("Late", &address(9), "late", json!({}));
        let late = agents.world.seal("late", json!({}));
        probes.insert("seal".into(), late["position"].clone());
        probes.insert("late".into(), late.clone());
        probes.insert(
            "status".into(),
            agents
                .world
                .ok("status", "", json!({"view": "writer", "show": "queue"}))["queue"]["leader"]
                .clone(),
        );
        elapsed = started.elapsed();
        probes.insert(
            "held".into(),
            json!(job_in(&mut writer, &sealed, 0.0)["state"].clone()),
        );
    }));
    std::fs::write(pause.join("go"), "go").unwrap();
    if let Err(payload) = guarded {
        std::panic::resume_unwind(payload);
    }
    assert!(
        elapsed < Duration::from_secs(30),
        "a reader or a view waited for the leader"
    );
    assert_eq!(probes["master"], json!(fun(A))); // the sealed master, until the publish lands
    assert_eq!(probes["other"], json!("Other"));
    assert_eq!(probes["edit"], json!(2));
    assert_eq!(probes["seal"], json!(2));
    assert_eq!(probes["status"], json!(true));
    assert_eq!(probes["held"], json!("running"));
    assert_eq!(
        job_in(&mut writer, &sealed, 180.0)["result"]["generation"],
        json!(1)
    );
    let late = probes["late"].clone();
    assert_eq!(
        agents.world.job(&late, 180)["result"]["generation"],
        json!(2)
    );
    assert_eq!(agents.world.name_of(A, "shared"), "Publish");
}

// ---- more disk readers (used by the later classes) -----------------------------------------------------------------------------

impl AgentsWorld {
    fn record_files(&self) -> Vec<PathBuf> {
        let folder = self.lineage().join("views");
        if !folder.is_dir() {
            return Vec::new();
        }
        let mut found: Vec<PathBuf> = std::fs::read_dir(&folder)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        found.sort();
        found
    }

    fn view_record(&self, name: &str) -> Value {
        let path = self.lineage().join("views").join(format!("{name}.json"));
        let body: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
            .unwrap_or(Value::Null);
        if body.get("agent").is_none() && body.get("value").is_some_and(|v| v.is_object()) {
            body["value"].clone()
        } else {
            body
        }
    }

    fn tree(&self, folder: &std::path::Path) -> std::collections::BTreeMap<String, u64> {
        let mut out = std::collections::BTreeMap::new();
        let mut stack = vec![folder.to_path_buf()];
        let mut entries = Vec::new();
        while let Some(dir) = stack.pop() {
            if let Ok(read) = std::fs::read_dir(&dir) {
                for entry in read.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if path.is_file() {
                        entries.push(path);
                    }
                }
            }
        }
        entries.sort();
        for path in entries {
            if let Ok(relative) = path.strip_prefix(folder) {
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                out.insert(relative.to_string_lossy().into_owned(), size);
            }
        }
        out
    }
}

// ---- Processes -----------------------------------------------------------------------------------------------------------------

/// `overlay-jobs/<id>/job.json`'s worker pid, with the value-unwrap idiom.
fn worker_pid(agents: &AgentsWorld, sealed: &Value) -> Option<u32> {
    let path = agents
        .data
        .join("overlay-jobs")
        .join(sealed["id"].as_str().unwrap_or_default())
        .join("job.json");
    let job: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let job = if job.get("worker_pid").is_none() && job.get("value").is_some_and(|v| v.is_object())
    {
        job["value"].clone()
    } else {
        job
    };
    job.get("worker_pid")
        .and_then(Value::as_u64)
        .map(|p| p as u32)
}

fn leader_pid(agents: &AgentsWorld) -> Option<u32> {
    let path = agents.lineage().join("publish.leader.json");
    let body: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    body.get("pid").and_then(Value::as_u64).map(|p| p as u32)
}

#[test]
fn a_storm_of_24_publisher_processes_with_leaders_killed() {
    let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
    let (count, leader_kills, other_kills) = (24i64, 4, 2);
    let plan: Plan = (0..count)
        .map(|index| {
            (
                format!("p{index:02}"),
                address(index % 12),
                format!("Proc{index:02}"),
            )
        })
        .collect();
    for (view, where_, name) in &plan {
        agents.world.edit(name, where_, view, json!({}));
    }
    let sealed: std::collections::BTreeMap<String, Value> = plan
        .iter()
        .map(|(view, _, _)| (view.clone(), agents.world.seal(view, json!({}))))
        .collect();
    let workers: std::collections::BTreeMap<String, Option<u32>> = sealed
        .iter()
        .map(|(view, s)| (view.clone(), worker_pid(&agents, s)))
        .collect();
    assert!(!workers.values().any(|w| w.is_none()), "{workers:?}");
    let mine: std::collections::BTreeSet<u32> = workers.values().flatten().copied().collect();
    let mut killed: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut leaders_killed = 0;
    let deadline = Instant::now() + Duration::from_secs(180);
    while leaders_killed < leader_kills && Instant::now() < deadline {
        // only a worker of this test, still alive, whose own job is not decided yet, and only after its build has begun
        if let Some(leader) = leader_pid(&agents) {
            if mine.contains(&leader) && !killed.contains(&leader) && alive(leader) {
                std::thread::sleep(Duration::from_millis(20));
                if leader_pid(&agents) == Some(leader) && terminate(leader) {
                    killed.insert(leader);
                    leaders_killed += 1;
                    continue;
                }
            }
        }
        if mine.difference(&killed).all(|pid| !alive(*pid)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    for pid in mine.difference(&killed).copied().collect::<Vec<_>>() {
        // then two of any kind: a follower's kill must cost nothing
        if killed.len() >= (leader_kills + other_kills) as usize {
            break;
        }
        if alive(pid) && terminate(pid) {
            killed.insert(pid);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    while mine.iter().any(|pid| alive(*pid)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !mine.iter().any(|pid| alive(*pid)),
        "a publish worker did not end"
    );
    // whatever the killed workers left in the queue is drained by one more leader: the publish of an undecided changeset again
    for _ in 0..3 {
        let undecided: Vec<String> = sealed
            .keys()
            .filter(|view| {
                agents
                    .outcome(view, sealed[*view]["csid"].as_str().unwrap_or_default())
                    .is_none()
            })
            .cloned()
            .collect();
        if undecided.is_empty() {
            break;
        }
        let mut again = std::collections::BTreeMap::new();
        for view in &undecided {
            let reply = agents.world.seal(view, json!({}));
            assert_eq!(
                reply["csid"], sealed[view]["csid"],
                "the same records are the same changeset"
            );
            again.insert(view.clone(), reply);
        }
        for reply in again.values() {
            agents.world.job(reply, 180);
        }
    }
    let left: Vec<String> = sealed
        .keys()
        .filter(|view| {
            agents
                .outcome(view, sealed[*view]["csid"].as_str().unwrap_or_default())
                .is_none()
        })
        .cloned()
        .collect();
    assert!(left.is_empty(), "a changeset was never decided");
    let order = agents.order();
    let unique: std::collections::BTreeSet<&String> = order.iter().collect();
    assert_eq!(order.len(), unique.len(), "a changeset was applied twice");
    let mut model: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut applied: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for csid in &order {
        let view = sealed
            .iter()
            .find(|(_, item)| item["csid"].as_str() == Some(csid.as_str()))
            .map(|(v, _)| v.clone())
            .expect("the csid's view");
        let (_, where_, name) = plan
            .iter()
            .find(|(v, _, _)| v == &view)
            .expect("the view's plan row");
        let current = model.get(where_).cloned().unwrap_or_else(|| fun(where_));
        assert_eq!(current, fun(where_));
        model.insert(where_.clone(), name.clone());
        applied.insert(view);
    }
    for view in sealed.keys() {
        let outcome = agents.outcome(view, sealed[view]["csid"].as_str().unwrap_or_default());
        let is_applied = matches!(outcome.as_deref(), Some("applied") | Some("rebased"));
        assert_eq!(is_applied, applied.contains(view), "({view}, {outcome:?})");
        if !applied.contains(view) {
            assert_eq!(outcome.as_deref(), Some("conflict"));
            assert!(
                !agents.world.pending(view).is_empty(),
                "a rejected changeset's records must stay pending"
            );
        }
    }
    assert_eq!(applied.len(), 12); // one winner per subject, whoever was killed
    for (where_, name) in &model {
        assert_eq!(&agents.world.name_of(where_, "shared"), name);
    }
    let gens: Vec<i64> = agents
        .rows()
        .iter()
        .map(|row| row["gen"].as_i64().unwrap_or(-1))
        .collect();
    let want_gens: Vec<i64> = (0..agents.rows().len() as i64).collect();
    assert_eq!(gens, want_gens, "a killed leader left a gap in the log");
    assert!(
        leaders_killed >= leader_kills,
        "fewer kills of the leader than planned: the test did not exercise it"
    );
    assert!(killed.len() >= (leader_kills + 1) as usize);
}

/// `check_exit_point`: the worker faulted with `publish.<point>:exit` ends; the next leader finishes the queue.
fn check_exit_point(agents: &mut AgentsWorld, point: &str) {
    let fault = format!("publish.{point}:exit");
    let mut faulty = agents.spawn(
        None,
        &[
            ("HYDRALYSIS_TEST_MODE", "1"),
            ("HYDRALYSIS_TEST_FAULT", &fault),
        ],
    );
    agents.world.edit("Mine", A, "one", json!({}));
    let revision = agents.world.revision("one");
    let (error, sealed) = call_in(
        &mut faulty,
        None,
        "type_edit",
        "",
        "owned",
        json!({"kind": "publish", "confirm_one_way_upgrade": true, "view": "one", "expect_revision": revision}),
    );
    assert!(!error, "{sealed}");
    let pid = worker_pid(agents, &sealed);
    let deadline = Instant::now() + Duration::from_secs(120);
    while pid.is_some_and(alive) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!pid.is_some_and(alive), "the faulted worker did not end");
    let first = job_in(&mut faulty, &sealed, 180.0);
    if point == "after_done" {
        // the generation is committed and its done record written before the worker exited: the job is done (not
        // `interrupted`), and reading it settles the view, so nothing is left to seal again
        assert_eq!(
            first.get("state").and_then(Value::as_str),
            Some("done"),
            "{first}"
        );
        assert_eq!(
            first
                .get("result")
                .and_then(|r| r.get("outcome"))
                .and_then(Value::as_str),
            Some("applied"),
            "{first}"
        );
    } else {
        assert_ne!(
            first.get("state").and_then(Value::as_str),
            Some("done"),
            "({point}, {first})"
        );
        let again = agents.world.seal("one", json!({})); // the next leader: a host without the fault
        let result = agents
            .world
            .job(&again, 180)
            .get("result")
            .cloned()
            .unwrap_or(json!({}));
        if again["csid"] == sealed["csid"] {
            assert_eq!(
                result.get("outcome").and_then(Value::as_str),
                Some("applied"),
                "({point}, {result})"
            );
        } else {
            // the first leader decided the changeset before it exited, but did not finalize the view: its records are still
            // pending, sealed again as a new changeset, which the next leader finds already in the master (by record id) and skips
            assert_eq!(point, "after_append", "({point}, {result})");
            assert_eq!(
                result.get("outcome").and_then(Value::as_str),
                Some("skipped"),
                "({point}, {result})"
            );
            assert!(
                result.get("generation").is_none_or(Value::is_null),
                "({point}, {result})"
            );
        }
    }
    let rows: Vec<Vec<String>> = agents
        .rows()
        .iter()
        .filter(|row| {
            row.get("changesets")
                .and_then(Value::as_array)
                .is_some_and(|c| !c.is_empty())
        })
        .map(|row| {
            row["changesets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| item["csid"].as_str().map(str::to_string))
                .collect()
        })
        .collect();
    assert_eq!(
        rows,
        vec![vec![sealed["csid"]
            .as_str()
            .unwrap_or_default()
            .to_string()]],
        "{point}"
    );
    assert_eq!(
        agents
            .outcome("one", sealed["csid"].as_str().unwrap_or_default())
            .as_deref(),
        Some("applied"),
        "{point}"
    );
    assert_eq!(agents.world.name_of(A, "shared"), "Mine");
    assert_eq!(agents.world.pending("one"), Vec::<String>::new());
}

macro_rules! exit_point_test {
    ($name:ident, $point:literal) => {
        #[test]
        fn $name() {
            let mut agents = agents!(serde_json::json!({"publish_batch_max": 1}));
            check_exit_point(&mut agents, $point);
        }
    };
}

exit_point_test!(
    a_leader_process_that_exits_at_after_fork_is_replaced_by_the_next_one,
    "after_fork"
);
exit_point_test!(
    a_leader_process_that_exits_at_after_save_is_replaced_by_the_next_one,
    "after_save"
);
exit_point_test!(
    a_leader_process_that_exits_at_after_manifest_is_replaced_by_the_next_one,
    "after_manifest"
);
exit_point_test!(
    a_leader_process_that_exits_at_after_seal_is_replaced_by_the_next_one,
    "after_seal"
);
exit_point_test!(
    a_leader_process_that_exits_at_before_append_is_replaced_by_the_next_one,
    "before_append"
);
exit_point_test!(
    a_leader_process_that_exits_at_after_append_is_replaced_by_the_next_one,
    "after_append"
);
exit_point_test!(
    a_leader_process_that_exits_at_after_done_is_replaced_by_the_next_one,
    "after_done"
);

// ---- AgentViews helpers --------------------------------------------------------------------------------------------------------

fn av_ask(
    host: &mut dyn McpHost,
    agent: Option<&str>,
    action: &str,
    address: &str,
    options: Value,
) -> (bool, Value) {
    call_in(host, agent, action, address, "owned", options)
}

fn av_answer(
    host: &mut dyn McpHost,
    agent: Option<&str>,
    action: &str,
    address: &str,
    options: Value,
) -> Value {
    let (error, body) = av_ask(host, agent, action, address, options);
    assert!(!error, "{body}");
    body
}

/// `rename`: when options lacks expect_revision it is the view_revision of the agent's own status.
fn av_rename(
    host: &mut dyn McpHost,
    agent: Option<&str>,
    name: &str,
    address: &str,
    options: Value,
) -> Value {
    let mut options = options;
    if options.get("expect_revision").is_none() {
        let status = av_answer(host, agent, "status", "", json!({}));
        options["expect_revision"] = status["view_revision"].clone();
    }
    let mut fields = json!({"kind": "rename", "name": name, "source": "cited test evidence"});
    if let (Value::Object(target), Value::Object(extra)) = (&mut fields, &options) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    av_answer(host, agent, "type_edit", address, fields)
}

fn av_seen(host: &mut dyn McpHost, agent: Option<&str>, address: &str, options: Value) -> String {
    av_answer(host, agent, "decompile", address, options)["function"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn av_session(host: &mut dyn McpHost) -> Value {
    av_answer(host, None, "status", "", json!({}))["session"].clone()
}

/// python `x in value`: array membership or substring containment, by the value's type.
fn py_contains(container: &Value, needle: &str) -> bool {
    match container {
        Value::Array(rows) => rows.iter().any(|row| row.as_str() == Some(needle)),
        Value::String(text) => text.contains(needle),
        Value::Object(map) => map.contains_key(needle),
        _ => false,
    }
}

fn epoch_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn overlays_listing(data: &std::path::Path) -> Vec<String> {
    let folder = data.join("overlays");
    if !folder.is_dir() {
        return Vec::new();
    }
    let mut names: Vec<String> = std::fs::read_dir(&folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ---- PerAgentViews -------------------------------------------------------------------------------------------------------------

#[test]
fn an_edit_names_its_view_and_agent_and_scope_master_reads_the_master() {
    let mut agents = agents!();
    let host = &mut agents.world.host as &mut dyn McpHost;
    let edited = av_rename(host, Some("agent-1"), "Mine", A, json!({}));
    assert_eq!(edited["view"], json!("agent-1"));
    assert_eq!(edited["agent"], json!("agent-1"));
    let host = &mut agents.world.host as &mut dyn McpHost;
    assert_eq!(
        av_seen(host, None, A, json!({})),
        fun(A),
        "a caller with no id reads the master, not another agent's view"
    );
    assert_eq!(
        av_seen(host, Some("agent-1"), A, json!({"scope": "master"})),
        fun(A)
    );
    assert_eq!(
        av_answer(host, Some("agent-2"), "decompile", A, json!({}))["view"],
        json!("master")
    );
    assert_eq!(
        av_answer(host, Some("agent-1"), "decompile", A, json!({}))["view"],
        json!("agent-1")
    );
}

#[test]
fn a_caller_without_a_view_reads_the_master_and_creates_nothing() {
    let mut agents = agents!();
    let gpr_dir = agents.world.gpr().parent().unwrap().to_path_buf();
    let before = (agents.tree(&gpr_dir), overlays_listing(&agents.data));
    let reply = {
        let host = &mut agents.world.host as &mut dyn McpHost;
        av_answer(host, Some("nobody"), "decompile", A, json!({}))
    };
    assert_eq!(reply["view"], json!("master"));
    assert_eq!(reply["agent"], json!("nobody"));
    let lineages = agents.data.join("lineages");
    let any = std::fs::read_dir(&lineages)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("L-"));
    assert!(!any, "a read made a lineage");
    let host = &mut agents.world.host as &mut dyn McpHost;
    let status = av_answer(host, Some("nobody"), "status", "", json!({}));
    assert_eq!(status["view_revision"], json!(0));
    assert_eq!(status["overlays"]["pending"], json!(0));
    assert_eq!(
        av_answer(
            host,
            Some("nobody"),
            "status",
            "",
            json!({"show": "changes"})
        )
        .get("changes")
        .cloned()
        .unwrap_or(json!([])),
        json!([])
    );
    let after = (agents.tree(&gpr_dir), overlays_listing(&agents.data));
    assert_eq!(after, before, "a read changed the master or made a store");
}

#[test]
fn the_first_edit_creates_the_view_with_its_record_and_the_master_is_untouched() {
    let mut agents = agents!();
    let gpr_dir = agents.world.gpr().parent().unwrap().to_path_buf();
    let master = agents.tree(&gpr_dir);
    let (session, edited) = {
        let host = &mut agents.world.host as &mut dyn McpHost;
        let session = av_session(host);
        let edited = av_rename(
            host,
            Some("agent-1"),
            "Mine",
            A,
            json!({"expect_revision": 0}),
        );
        (session, edited)
    };
    let record = agents.view_record("agent-1");
    assert_eq!(record["agent"], json!("agent-1"));
    assert_eq!(record["id_kind"], json!("explicit"));
    assert_eq!(record["boot_id"], session["boot_id"]);
    assert_eq!(record["pid"], json!(agents.world.host.pid()));
    assert!(record["lease_until"].as_f64().unwrap_or(0.0) > epoch_secs());
    assert!(py_contains(
        &record["holders"],
        session["boot_id"].as_str().unwrap_or_default()
    ));
    assert_eq!(edited["base"]["generation"], json!(0));
    assert_eq!(agents.tree(&gpr_dir), master);
    let gens: Vec<i64> = agents
        .rows()
        .iter()
        .map(|row| row["gen"].as_i64().unwrap_or(-1))
        .collect();
    assert_eq!(gens, vec![0], "an edit made a generation");
}

#[test]
fn the_first_edit_names_the_lineage_it_was_made_on() {
    let mut agents = agents!();
    let host = &mut agents.world.host as &mut dyn McpHost;
    let edited = av_rename(
        host,
        Some("agent-1"),
        "Mine",
        A,
        json!({"expect_revision": 0}),
    );
    let lineage_name = agents
        .lineage()
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    assert_eq!(
        edited["base"],
        json!({"lineage": lineage_name, "generation": 0})
    );
    let host = &mut agents.world.host as &mut dyn McpHost;
    let again = av_rename(
        host,
        Some("agent-1"),
        "Mine2",
        A,
        json!({"expect_revision": edited["revision"].clone()}),
    );
    let lineage_name = agents
        .lineage()
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    assert_eq!(
        again["base"],
        json!({"lineage": lineage_name, "generation": 0})
    );
}

#[test]
fn the_default_id_is_the_client_name_at_the_boot_id_and_never_a_process_id() {
    let mut agents = agents!();
    let mut host = agents.spawn(Some("claude-code"), &[]);
    let host = &mut host as &mut dyn McpHost;
    let session = av_session(host);
    let boot_id = session["boot_id"].as_str().unwrap_or_default().to_string();
    assert!(
        regex::Regex::new(r"^[0-9a-f]{16}$")
            .unwrap()
            .is_match(&boot_id),
        "{boot_id}"
    );
    let agent = format!("claude-code@{boot_id}");
    assert_eq!(session["agent"], json!(agent));
    assert_eq!(session["agent_kind"], json!("default"));
    assert!(!boot_id.contains(&host.pid_of().to_string()));
    let edited = av_rename(host, None, "Default", A, json!({}));
    assert_eq!(edited["agent"], json!(agent));
    assert_eq!(av_seen(host, None, A, json!({})), "Default");
    assert_eq!(av_seen(host, Some("someone-else"), A, json!({})), fun(A));
    let listed = av_answer(host, None, "status", "", json!({"show": "views"}));
    let agents_rows: Vec<&str> = listed["views"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["agent"].as_str())
        .collect();
    assert_eq!(agents_rows, vec![agent.as_str()]);
    assert_eq!(listed["boot_id"], json!(boot_id));
    assert_eq!(listed["default_agent"], json!(agent));
    assert_eq!(listed["default_kind"], json!("default"));
    let mut stable = agents.spawn(Some("claude-code"), &[("HYDRALYSIS_AGENT_ID", "stable-1")]);
    let listed = av_answer(&mut stable, None, "status", "", json!({"show": "views"}));
    assert_eq!(listed["default_agent"], json!("stable-1"));
    assert_eq!(listed["default_kind"], json!("stable"));
    let mut fresh = agents.spawn(Some("claude-code"), &[]);
    assert_eq!(
        av_seen(&mut fresh, None, A, json!({})),
        fun(A),
        "a new process is a new default id"
    );
}

#[test]
fn two_ids_that_look_alike_never_share_a_view() {
    let mut agents = agents!();
    let ids = ["a@b", "a-b", "a.at.b", "A@b", "a b"];
    for (index, agent) in ids.iter().enumerate() {
        let host = &mut agents.world.host as &mut dyn McpHost;
        av_rename(
            host,
            Some(agent),
            &format!("Look{index}"),
            &address(index as i64),
            json!({}),
        );
    }
    for (index, agent) in ids.iter().enumerate() {
        for other in 0..ids.len() {
            let host = &mut agents.world.host as &mut dyn McpHost;
            let want = if other == index {
                format!("Look{index}")
            } else {
                fun(&address(other as i64))
            };
            assert_eq!(
                av_seen(host, Some(agent), &address(other as i64), json!({})),
                want,
                "({agent}, {other})"
            );
        }
    }
    let host = &mut agents.world.host as &mut dyn McpHost;
    assert_eq!(
        av_seen(host, Some("a@b "), &address(0), json!({})),
        "Look0",
        "an id is trimmed: `a@b ` is `a@b`"
    );
    let names: Vec<String> = agents
        .record_files()
        .iter()
        .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .collect();
    assert_eq!(names.len(), ids.len());
    let lowered: std::collections::BTreeSet<String> =
        names.iter().map(|n| n.to_lowercase()).collect();
    assert_eq!(lowered.len(), ids.len());
    assert!(
        names.iter().any(|n| n == "a-b"),
        "a lower-case id that is a view name is the name itself"
    );
}

#[test]
fn two_ids_that_differ_only_in_case_get_two_view_files_even_where_file_names_ignore_case() {
    let mut agents = agents!();
    let host = &mut agents.world.host as &mut dyn McpHost;
    av_rename(host, Some("Alice"), "FromUpper", A, json!({}));
    av_rename(host, Some("alice"), "FromLower", B, json!({}));
    assert_eq!(av_seen(host, Some("Alice"), A, json!({})), "FromUpper");
    assert_eq!(av_seen(host, Some("alice"), B, json!({})), "FromLower");
    assert_eq!(
        av_seen(host, Some("alice"), A, json!({})),
        fun(A),
        "the lower-case agent does not see the upper-case agent's edit"
    );
    assert_eq!(av_seen(host, Some("Alice"), B, json!({})), fun(B));
    let names: Vec<String> = agents
        .record_files()
        .iter()
        .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .collect();
    assert_eq!(names.len(), 2);
    let lowered: std::collections::BTreeSet<String> =
        names.iter().map(|n| n.to_lowercase()).collect();
    assert_eq!(lowered.len(), 2, "no two record files differ only in case");
    assert!(names.iter().any(|n| n == "alice"));
    let mut agents_named: Vec<String> = names
        .iter()
        .map(|name| {
            agents.view_record(name)["agent"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    agents_named.sort();
    assert_eq!(agents_named, vec!["Alice", "alice"]);
    let status = av_answer(
        &mut agents.world.host,
        Some("Alice"),
        "status",
        "",
        json!({"show": "views"}),
    );
    let mut rows: Vec<String> = status["views"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["agent"].as_str().map(str::to_string))
        .collect();
    rows.sort();
    assert_eq!(rows, vec!["Alice", "alice"]);
}

#[test]
fn an_explicit_view_wins_over_the_agent_and_shared_is_named_explicitly() {
    let mut agents = agents!();
    let host = &mut agents.world.host as &mut dyn McpHost;
    av_rename(host, Some("agent-1"), "Mine", A, json!({}));
    let team = av_answer(
        host,
        Some("agent-1"),
        "type_edit",
        A,
        json!({"kind": "rename", "name": "Team", "source": "cited", "view": "shared", "expect_revision": 0}),
    );
    assert_eq!(team["view"], json!("shared"));
    assert_eq!(
        av_seen(host, Some("agent-1"), A, json!({"view": "shared"})),
        "Team"
    );
    assert_eq!(
        av_seen(host, Some("agent-2"), A, json!({"view": "shared"})),
        "Team"
    );
    assert_eq!(
        av_seen(host, Some("agent-2"), A, json!({})),
        fun(A),
        "the shared view is not anyone's default"
    );
    assert_eq!(
        av_seen(host, Some("shared"), A, json!({})),
        "Team",
        "as:'shared' names the collaboration view"
    );
    assert_eq!(av_seen(host, Some("agent-1"), A, json!({})), "Mine");
}

#[test]
fn status_show_views_lists_every_view_with_its_holder_and_pending_records() {
    let mut agents = agents!();
    let host = &mut agents.world.host as &mut dyn McpHost;
    av_rename(host, Some("agent-1"), "One", A, json!({}));
    av_rename(host, Some("agent-2"), "Two", B, json!({}));
    av_rename(host, Some("agent-2"), "Three", C, json!({}));
    let listed = av_answer(
        host,
        Some("agent-1"),
        "status",
        "",
        json!({"show": "views"}),
    );
    let rows: std::collections::BTreeMap<String, Value> = listed["views"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| {
            (
                row["agent"].as_str().unwrap_or_default().to_string(),
                row.clone(),
            )
        })
        .collect();
    let keys: Vec<&String> = rows.keys().collect();
    assert_eq!(keys, vec!["agent-1", "agent-2"]);
    assert_eq!(rows["agent-1"]["pending"], json!(1));
    assert_eq!(rows["agent-2"]["pending"], json!(2));
    let states: std::collections::BTreeSet<&str> = rows
        .values()
        .filter_map(|row| row["state"].as_str())
        .collect();
    assert_eq!(states, std::collections::BTreeSet::from(["mine"]));
    assert_eq!(
        listed["you"],
        json!({"agent": "agent-1", "view": "agent-1"})
    );
    assert_eq!(listed["adoptable"], json!([]));
}

#[test]
fn agents_24_get_24_views_and_none_sees_anothers_tag() {
    let mut agents = agents!();
    let mut extra: Vec<Host> = (0..3).map(|_| agents.spawn(None, &[])).collect();
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        // slot 0 works through the world's own host, as python's hosts[0] = self.host
        {
            let errors = Arc::clone(&errors);
            let world = &mut agents.world;
            handles.push(scope.spawn(move || {
                let host = &mut world.host as &mut dyn McpHost;
                for index in (0..24).step_by(4) {
                    let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        av_rename(
                            host,
                            Some(&format!("k11-{index:02}")),
                            &format!("Tag{index:02}"),
                            &address(index),
                            json!({}),
                        );
                    }));
                    if let Err(payload) = guarded {
                        errors.lock().unwrap().push(format!("{payload:?}"));
                        break;
                    }
                }
            }));
        }
        for slot in 1..4usize {
            let errors = Arc::clone(&errors);
            let mut host = extra.remove(0);
            handles.push(scope.spawn(move || {
                let host = &mut host as &mut dyn McpHost;
                for index in (slot..24).step_by(4) {
                    let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        av_rename(
                            host,
                            Some(&format!("k11-{index:02}")),
                            &format!("Tag{index:02}"),
                            &address(index as i64),
                            json!({}),
                        );
                    }));
                    if let Err(payload) = guarded {
                        errors.lock().unwrap().push(format!("{payload:?}"));
                        break;
                    }
                }
            }));
        }
        for handle in handles {
            let _ = handle.join();
        }
    });
    assert!(
        errors.lock().unwrap().is_empty(),
        "{:?}",
        errors.lock().unwrap()
    );
    for index in 0..24i64 {
        let agent = format!("k11-{index:02}");
        for other in [index, (index + 1) % 24, (index + 7) % 24] {
            let host = &mut agents.world.host as &mut dyn McpHost;
            let want = if other == index {
                format!("Tag{index:02}")
            } else {
                fun(&address(other))
            };
            assert_eq!(
                av_seen(host, Some(&agent), &address(other), json!({})),
                want,
                "({agent}, {other})"
            );
        }
    }
    let host = &mut agents.world.host as &mut dyn McpHost;
    assert_eq!(
        av_seen(host, None, &address(3), json!({})),
        fun(&address(3)),
        "the master shows no unpublished tag"
    );
    assert_eq!(
        av_answer(host, Some("k11-00"), "status", "", json!({"show": "views"}))["views"]
            .as_array()
            .map(Vec::len),
        Some(24)
    );
}

#[test]
fn a_default_id_view_of_a_live_process_is_refused_with_view_in_use_and_adopted_once_it_is_gone() {
    let mut agents = agents!();
    let mut owner = agents.spawn(Some("cli-agent"), &[]);
    let agent = av_session(&mut owner)["agent"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    av_rename(&mut owner, None, "Orphan", A, json!({}));
    let owner_pid = owner.pid_of();
    let (error, refused) = {
        let host = &mut agents.world.host as &mut dyn McpHost;
        av_ask(host, Some(&agent), "decompile", A, json!({}))
    };
    assert!(error, "{refused}");
    assert_eq!(refused["error"], json!("view_in_use"));
    assert_eq!(refused["owner"]["pid"], json!(owner_pid));
    assert_eq!(refused["owner"]["agent_name"], json!("cli-agent"));
    {
        let host = &mut agents.world.host as &mut dyn McpHost;
        assert_eq!(
            av_seen(host, None, A, json!({})),
            fun(A),
            "without the id the caller reads the master meanwhile"
        );
    }
    owner.close(); // its process is gone: the view is an orphan
    let host = &mut agents.world.host as &mut dyn McpHost;
    assert_eq!(
        av_seen(host, Some(&agent), A, json!({})),
        "Orphan",
        "an orphan is re-attached with options.as"
    );
    let name = av_answer(host, Some(&agent), "status", "", json!({"show": "views"}))["you"]["view"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let adopted = agents.view_record(&name);
    assert_eq!(
        adopted["adopted_from"]["boot_id"],
        json!(agent.split('@').nth(1).unwrap_or_default())
    );
    let boot = av_session(&mut agents.world.host)["boot_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(py_contains(&adopted["holders"], &boot));
}

#[test]
fn a_default_id_view_whose_lease_ended_is_adopted_while_its_process_lives() {
    let mut agents = agents!();
    let mut settings = agents.world.settings.clone();
    settings["view_lease_s"] = json!(5);
    std::fs::write(
        &agents.world.config,
        hy_test_harness::pyjson::py_dumps_indent(&settings, 2),
    )
    .unwrap();
    let mut owner = agents.spawn(Some("cli-agent"), &[]);
    let agent = av_session(&mut owner)["agent"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    av_rename(&mut owner, None, "Leased", A, json!({}));
    let owner_pid = owner.pid_of();
    let mut reader = agents.spawn(None, &[]);
    let (_error, refused) = av_ask(&mut reader, Some(&agent), "decompile", A, json!({}));
    assert_eq!(
        refused.get("error"),
        Some(&json!("view_in_use")),
        "{refused}"
    );
    std::thread::sleep(Duration::from_secs_f64(5.5)); // the lease ends; the owner makes no call meanwhile
    assert_eq!(av_seen(&mut reader, Some(&agent), A, json!({})), "Leased");
    assert!(alive(owner_pid), "the owner still runs");
}

#[test]
fn the_first_reply_of_a_default_id_process_lists_the_orphans_of_the_same_agent_once() {
    let mut agents = agents!();
    let mut first = agents.spawn(Some("cli"), &[]);
    let old = av_session(&mut first)["agent"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    av_rename(&mut first, None, "Orphan", A, json!({}));
    first.close();
    {
        let host = &mut agents.world.host as &mut dyn McpHost;
        av_rename(host, Some("other-agent-name-ok"), "Alive", A, json!({}));
    }
    let mut second = agents.spawn(Some("cli"), &[]);
    let reply = av_answer(&mut second, None, "decompile", A, json!({}));
    let rows: Vec<(String, i64)> = reply["adoptable"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| {
            (
                row["agent"].as_str().unwrap_or_default().to_string(),
                row["pending"].as_i64().unwrap_or(-1),
            )
        })
        .collect();
    assert_eq!(rows, vec![(old.clone(), 1)]);
    assert_eq!(
        reply["adoptable"][0]["use"],
        json!({"options": {"as": old}})
    );
    assert_eq!(
        reply["function"]["name"],
        json!(fun(A)),
        "reads the master until it adopts"
    );
    assert!(
        av_answer(&mut second, None, "decompile", A, json!({}))
            .get("adoptable")
            .is_none(),
        "listed once per lineage"
    );
    let listed = av_answer(&mut second, None, "status", "", json!({"show": "views"}));
    let adoptable: Vec<&str> = listed["adoptable"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["agent"].as_str())
        .collect();
    assert_eq!(adoptable, vec![old.as_str()], "status always lists them");
    assert_eq!(av_seen(&mut second, Some(&old), A, json!({})), "Orphan");
    let mut third = agents.spawn(Some("cli"), &[]);
    assert!(
        av_answer(&mut third, None, "decompile", A, json!({}))
            .get("adoptable")
            .is_none(),
        "an adopted view is no longer an orphan"
    );
}

#[test]
fn native_tools_without_an_options_bag_read_the_master_and_never_a_view() {
    let mut agents = agents!();
    {
        let host = &mut agents.world.host as &mut dyn McpHost;
        av_rename(host, Some("agent-1"), "Mine", A, json!({}));
        assert_eq!(av_seen(host, Some("agent-1"), A, json!({})), "Mine");
    }
    let overlays = agents.data.join("overlays");
    let working = agents.data.join("working");
    let before = (
        agents.tree(&overlays),
        agents
            .record_files()
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect::<Vec<_>>(),
        if working.is_dir() {
            agents.tree(&working)
        } else {
            std::collections::BTreeMap::new()
        },
    );
    let exe_text = agents.world.exe.to_string_lossy().into_owned();
    for tool in ["fingerprint", "inspect"] {
        let reply = agents.world.host.call(tool, Some(json!({"exe": exe_text})));
        let text = reply["content"][0]["text"].as_str().unwrap_or_default();
        let echoed = text
            .replace(&exe_text.replace('\\', "\\\\"), "")
            .replace(&exe_text, "");
        assert!(
            !echoed.contains("view"),
            "({tool}, {})",
            &echoed[..echoed.len().min(400)]
        );
    }
    let after = (
        agents.tree(&overlays),
        agents
            .record_files()
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect::<Vec<_>>(),
        if working.is_dir() {
            agents.tree(&working)
        } else {
            std::collections::BTreeMap::new()
        },
    );
    assert_eq!(after, before, "a native tool touched a view");
}

// ---- AgentProcesses ------------------------------------------------------------------------------------------------------------
// Agents in separate `hydralysis mcp` processes: K11 with 12 and 24 agents on 3 projects, a killed
// agent (K15), one-shot processes, sub-agents of one server, and a restart that adopts or keeps its view.

/// The AgentProcesses setUp: the same build imported as three projects.
fn adopt_extra_projects(agents: &mut AgentsWorld) {
    let digest = {
        use sha2::Digest;
        sha2::Sha256::digest(std::fs::read(&agents.world.exe).unwrap())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    for name in ["owned2", "owned3"] {
        let gpr = agents
            .world
            .root
            .join("analysed")
            .join(name)
            .join(format!("{name}.gpr"));
        {
            let shared = hy_test_harness::fakehydra::daemon();
            let mut daemon = shared.lock().unwrap();
            daemon.add_project(
                &gpr,
                &[("/owned.exe", json!({"sha256": digest, "functions": 3}))],
            );
        }
        let adopted = agents.world.host.call(
            "prepare",
            Some(json!({"action": "adopt", "path": gpr.to_string_lossy(), "exe": agents.world.exe.to_string_lossy(), "target": name})),
        );
        assert!(
            !adopted
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{adopted}"
        );
    }
}

/// `k11`: every agent edits its own address on its own project, then reads every agent's address on
/// every project; the only unpublished tag an agent ever sees is its own, on the project it edited.
fn k11(agents: &mut AgentsWorld, agent_count: i64, projects: usize) {
    let names: Vec<&str> = ["owned", "owned2", "owned3"][..projects].to_vec();
    let results: Arc<Mutex<serde_json::Map<String, Value>>> =
        Arc::new(Mutex::new(serde_json::Map::new()));
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let root = agents.world.settings["root"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let config = agents.world.config.to_string_lossy().into_owned();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for index in 0..agent_count {
            let results = Arc::clone(&results);
            let errors = Arc::clone(&errors);
            let names = names.clone();
            let root = root.clone();
            let config = config.clone();
            handles.push(scope.spawn(move || {
                let me = format!("agent-{index:02}");
                let own = names[(index as usize) % names.len()];
                let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // each agent process is spawned inside its thread, as python does
                    let env: Vec<(String, String)> = [
                        ("HYDRALYSIS_ROOT".to_string(), root),
                        ("HYDRALYSIS_CONFIG".to_string(), config),
                        ("HYDRALYSIS_WORKER_IDLE_S".to_string(), "60".to_string()),
                    ]
                    .into_iter()
                    .chain(CLEAN_IDENTITY.iter().map(|(k, v)| (k.to_string(), v.to_string())))
                    .collect();
                    let mut host = Host::new(&env).expect("the exe exists");
                    let host = &mut host as &mut dyn McpHost;
                    let (_e, status) = call_in(host, Some(&me), "status", "", own, json!({}));
                    let revision = status["view_revision"].clone();
                    let (error, edited) = call_in(
                        host,
                        Some(&me),
                        "type_edit",
                        &address(index),
                        own,
                        json!({"kind": "rename", "name": format!("Tag{index:02}"), "source": "cited test evidence", "expect_revision": revision}),
                    );
                    let mut lines = vec![json!([error, edited])];
                    // every agent reads every agent's address on every project
                    for other in 0..agent_count {
                        for name in &names {
                            let (error, body) = call_in(host, Some(&me), "decompile", &address(other), name, json!({}));
                            lines.push(json!([error, body]));
                        }
                    }
                    results.lock().unwrap().insert(index.to_string(), json!(lines));
                    host.close_it();
                }));
                if let Err(payload) = guarded {
                    errors.lock().unwrap().push(format!("{me}: {payload:?}"));
                }
            }));
        }
        for handle in handles {
            let _ = handle.join();
        }
    });
    assert!(
        errors.lock().unwrap().is_empty(),
        "{:?}",
        errors.lock().unwrap()
    );
    let results = results.lock().unwrap();
    for index in 0..agent_count {
        let lines = results[&index.to_string()]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(!lines[0][0].as_bool().unwrap_or(false), "{}", lines[0]);
        assert!(
            !serde_json::to_string(&lines)
                .unwrap_or_default()
                .contains("no_project"),
            "{index}"
        );
        let mut reads = lines[1..].iter();
        for other in 0..agent_count {
            for name in &names {
                let line = reads.next().expect("a read line");
                let error = line[0].as_bool().unwrap_or(false);
                let body = &line[1];
                assert!(!error, "({index}, {name}, {other}, {body})");
                let mine = *name == names[(index as usize) % names.len()] && other == index;
                let want = if mine {
                    format!("Tag{index:02}")
                } else {
                    fun(&address(other))
                };
                assert_eq!(
                    body["function"]["name"].as_str().unwrap_or_default(),
                    want,
                    "({index}, {name}, {other})"
                );
            }
        }
    }
    drop(results);
    for index in 0..agent_count {
        // the master shows none of them
        for name in &names {
            let host = &mut agents.world.host as &mut dyn McpHost;
            let (_error, body) = call_in(
                host,
                None,
                "decompile",
                &address(index),
                name,
                json!({"scope": "master"}),
            );
            assert_eq!(
                body["function"]["name"].as_str().unwrap_or_default(),
                fun(&address(index))
            );
        }
    }
}

#[test]
fn k11_12_agents_in_separate_processes_on_3_projects_see_no_unpublished_tag_of_another() {
    let mut agents = agents!();
    adopt_extra_projects(&mut agents);
    k11(&mut agents, 12, 3);
}

#[test]
fn k11_24_agents_in_separate_processes_get_no_no_project_error_and_share_no_state() {
    let mut agents = agents!();
    adopt_extra_projects(&mut agents);
    k11(&mut agents, 24, 3);
}

#[test]
fn a_killed_agent_process_rebuilds_its_view_from_the_store() {
    let mut agents = agents!();
    let mut victim = agents.spawn(None, &[]);
    av_rename(
        &mut victim,
        Some("victim"),
        "Kept",
        A,
        json!({"expect_revision": 0}),
    );
    av_rename(
        &mut victim,
        Some("victim"),
        "Kept2",
        B,
        json!({"expect_revision": 1}),
    );
    victim.kill();
    {
        let host = &mut agents.world.host as &mut dyn McpHost;
        assert_eq!(
            av_answer(
                host,
                Some("victim"),
                "status",
                "",
                json!({"show": "changes"})
            )["changes"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );
        assert_eq!(av_seen(host, Some("victim"), A, json!({})), "Kept");
        assert_eq!(av_seen(host, Some("victim"), B, json!({})), "Kept2");
    }
    let boot = av_session(&mut agents.world.host)["boot_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        py_contains(&agents.view_record("victim")["holders"], &boot),
        "the reader that took it over now holds it"
    );
    let mut fresh = agents.spawn(None, &[]);
    assert_eq!(
        av_seen(&mut fresh, Some("victim"), A, json!({})),
        "Kept",
        "a new process rebuilds the same answer"
    );
}

#[test]
fn a_one_shot_cli_process_is_a_fresh_agent_unless_it_sets_an_id() {
    // D59: every process is a new default id `cli@<boot id>`; an edit then a read through two processes only works with
    // HYDRALYSIS_AGENT_ID or `options.as`; without them the second one reads the master and is told where the edit went.
    let mut agents = agents!();
    let mut first = agents.spawn(None, &[]);
    let edited = av_rename(
        &mut first,
        None,
        "CliEdit",
        A,
        json!({"expect_revision": 0}),
    );
    let edited_agent = edited["agent"].as_str().unwrap_or_default().to_string();
    assert!(edited_agent.starts_with("cli@"), "{edited_agent}");
    first.close();
    let mut second = agents.spawn(None, &[]);
    let reply = av_answer(&mut second, None, "decompile", A, json!({}));
    assert_eq!(reply["function"]["name"], json!(fun(A)));
    assert_eq!(reply["view"], json!("master"));
    assert_ne!(reply["agent"], json!(edited_agent));
    let adoptable: Vec<&str> = reply["adoptable"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["agent"].as_str())
        .collect();
    assert_eq!(
        adoptable,
        vec![edited_agent.as_str()],
        "and it is told where the edit went"
    );
    let stable: &[(&str, &str)] = &[("HYDRALYSIS_AGENT_ID", "cli-user")]; // the documented way to keep edits across invocations
    let mut once = agents.spawn(None, stable);
    av_rename(&mut once, None, "Kept", B, json!({"expect_revision": 0}));
    once.close();
    let mut again_host = agents.spawn(None, stable);
    let again = av_answer(&mut again_host, None, "decompile", B, json!({}));
    assert_eq!(again["function"]["name"], json!("Kept"));
    assert_eq!(again["agent"], json!("cli-user"));
    let mut scripted = agents.spawn(None, &[]);
    av_rename(
        &mut scripted,
        Some("scripted"),
        "ByAs",
        C,
        json!({"expect_revision": 0}),
    );
    scripted.close();
    let mut last = agents.spawn(None, &[]);
    assert_eq!(av_seen(&mut last, Some("scripted"), C, json!({})), "ByAs");
}

// ---- subagents / restarts ------------------------------------------------------------------------------------------------------

/// python's `both`: run two calls in threads, joined immediately unless together; errors collected.
fn both(
    first: impl FnOnce() -> (bool, Value) + Send + 'static,
    second: impl FnOnce() -> (bool, Value) + Send + 'static,
    together: bool,
    errors: &Arc<Mutex<Vec<String>>>,
) -> std::collections::BTreeMap<String, (bool, Value)> {
    let out: Arc<Mutex<std::collections::BTreeMap<String, (bool, Value)>>> =
        Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    fn spawn_one(
        key: &'static str,
        call: Box<dyn FnOnce() -> (bool, Value) + Send>,
        out: &Arc<Mutex<std::collections::BTreeMap<String, (bool, Value)>>>,
        errors: &Arc<Mutex<Vec<String>>>,
    ) -> std::thread::JoinHandle<()> {
        let out = Arc::clone(out);
        let errors = Arc::clone(errors);
        std::thread::spawn(move || {
            let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call));
            match guarded {
                Ok(value) => {
                    out.lock().unwrap().insert(key.to_string(), value);
                }
                Err(payload) => {
                    errors.lock().unwrap().push(format!("{payload:?}"));
                }
            }
        })
    }
    if together {
        let p = spawn_one("P", Box::new(first), &out, errors);
        let q = spawn_one("Q", Box::new(second), &out, errors);
        let _ = p.join();
        let _ = q.join();
    } else {
        let _ = spawn_one("P", Box::new(first), &out, errors).join();
        let _ = spawn_one("Q", Box::new(second), &out, errors).join();
    }
    let result = out.lock().unwrap().clone();
    result
}

fn assert_no_errors(errors: &Arc<Mutex<Vec<String>>>) {
    assert!(
        errors.lock().unwrap().is_empty(),
        "{:?}",
        errors.lock().unwrap()
    );
}

#[test]
fn subagents_one_process() {
    // D59, K11p: two sub-agents of one MCP server process (one clientInfo, one boot id).
    let mut agents = agents!();
    let server = Arc::new(agents.spawn_concurrent(Some("claude-code"), &[]));
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // (1) neither passes `as`: one id, one view, and Q sees P's unpublished rename
    let session = {
        let mut host = Arc::clone(&server);
        av_session(&mut host)
    };
    let boot_id = session["boot_id"].as_str().unwrap_or_default().to_string();
    let default = format!("claude-code@{boot_id}");
    assert_eq!(session["agent"], json!(default));
    let edited = {
        let p = {
            let server = Arc::clone(&server);
            move || {
                let mut host = server;
                av_ask(
                    &mut host,
                    None,
                    "type_edit",
                    A,
                    json!({"kind": "rename", "name": "FromP", "source": "cited", "expect_revision": 0}),
                )
            }
        };
        let q = {
            let server = Arc::clone(&server);
            move || {
                let mut host = server;
                av_ask(&mut host, None, "decompile", A, json!({}))
            }
        };
        both(p, q, false, &errors)
    };
    assert_no_errors(&errors);
    assert_eq!(edited["P"].1["agent"], json!(default));
    assert_eq!(
        edited["Q"].1["function"]["name"],
        json!("FromP"),
        "a shared identity shares the view: documented, not a failure"
    );
    let listed = {
        let mut host = Arc::clone(&server);
        av_answer(&mut host, None, "status", "", json!({"show": "views"}))
    };
    let agents_rows: Vec<&str> = listed["views"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["agent"].as_str())
        .collect();
    assert_eq!(agents_rows, vec![default.as_str()], "one view");
    // a Q edit that carries a stale expect_revision is rebased subject-aware or refused naming P, never applied over P's
    let (failed, stale) = {
        let mut host = Arc::clone(&server);
        av_ask(
            &mut host,
            None,
            "type_edit",
            A,
            json!({"kind": "rename", "name": "FromQ", "source": "cited", "expect_revision": 0}),
        )
    };
    assert!(failed);
    let stale_text = serde_json::to_string(&stale).unwrap_or_default();
    assert!(
        stale_text.contains("overlay revision changed"),
        "{stale_text}"
    );
    assert!(
        stale_text.contains(&format!("address:{A}")),
        "the conflict names the subject P changed: {stale_text}"
    );
    assert!(stale_text.contains("latest_editor"));
    {
        let mut host = Arc::clone(&server);
        assert_eq!(
            av_seen(&mut host, None, A, json!({})),
            "FromP",
            "no lost update"
        );
        let rebased = av_answer(
            &mut host,
            None,
            "type_edit",
            B,
            json!({"kind": "rename", "name": "FromQ2", "source": "cited", "expect_revision": 0}),
        );
        assert_eq!(
            rebased["rebased"],
            json!(true),
            "a stale edit on another subject is rebased"
        );
    }
    // (2) P passes as:"P", Q passes as:"Q": two views, no tag crosses until a publish (K11)
    {
        let p = {
            let server = Arc::clone(&server);
            move || {
                let mut host = server;
                av_ask(
                    &mut host,
                    Some("P"),
                    "type_edit",
                    &address(3),
                    json!({"kind": "rename", "name": "TagP", "source": "cited", "expect_revision": 0}),
                )
            }
        };
        let q = {
            let server = Arc::clone(&server);
            move || {
                let mut host = server;
                av_ask(
                    &mut host,
                    Some("Q"),
                    "type_edit",
                    &address(4),
                    json!({"kind": "rename", "name": "TagQ", "source": "cited", "expect_revision": 0}),
                )
            }
        };
        both(p, q, true, &errors);
    }
    let seen = {
        let p = {
            let server = Arc::clone(&server);
            move || {
                let mut host = server;
                av_ask(&mut host, Some("P"), "decompile", &address(4), json!({}))
            }
        };
        let q = {
            let server = Arc::clone(&server);
            move || {
                let mut host = server;
                av_ask(&mut host, Some("Q"), "decompile", &address(3), json!({}))
            }
        };
        both(p, q, true, &errors)
    };
    assert_no_errors(&errors);
    assert_eq!(seen["P"].1["function"]["name"], json!(fun(&address(4))));
    assert_eq!(seen["Q"].1["function"]["name"], json!(fun(&address(3))));
    {
        let mut host = Arc::clone(&server);
        assert_eq!(
            av_seen(&mut host, Some("P"), &address(3), json!({})),
            "TagP"
        );
        assert_eq!(
            av_seen(&mut host, Some("Q"), &address(4), json!({})),
            "TagQ"
        );
        let listed = av_answer(&mut host, Some("P"), "status", "", json!({"show": "views"}));
        let mut rows: Vec<&str> = listed["views"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["agent"].as_str())
            .collect();
        rows.sort();
        let mut want = vec![default.as_str(), "P", "Q"];
        want.sort();
        assert_eq!(rows, want);
    }
    // (3) no schema change: the bags are free-form and `backend help` lists `as`
    let tools_line = server
        .request("tools/list", Some(json!({})), Duration::from_secs(60))
        .expect("tools/list answer");
    let tools: Value = serde_json::from_slice(&tools_line).unwrap();
    let table: std::collections::BTreeMap<String, Value> = tools["result"]["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|tool| {
            (
                tool["name"].as_str().unwrap_or_default().to_string(),
                tool["inputSchema"].clone(),
            )
        })
        .collect();
    for tool in ["ghidra_query", "ghidra_run"] {
        assert!(table[tool]["properties"].get("as").is_none(), "{tool}");
        assert_eq!(
            table[tool]["properties"]["options"],
            json!({"type": "object"})
        );
    }
    let helped = payload(&server.call("backend", json!({"action": "help"})));
    assert!(serde_json::to_string(&helped["option_bags"])
        .unwrap_or_default()
        .contains("options.as"));
    let catalog_keys: std::collections::BTreeSet<&str> = helped["catalog"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(
        catalog_keys,
        std::collections::BTreeSet::from(["epoch", "hash"])
    );
    // (4) a native tool call (no options bag) takes no identity: it never reaches a store
    let exe_text = agents.world.exe.to_string_lossy().into_owned();
    let native = server.call("fingerprint", json!({"exe": exe_text}));
    let text = native["content"][0]["text"].as_str().unwrap_or_default();
    let echoed = text
        .replace(&exe_text.replace('\\', "\\\\"), "")
        .replace(&exe_text, "");
    assert!(!echoed.contains("view"));
}

#[test]
fn restart_adopts_orphaned_view() {
    let mut agents = agents!();
    let mut first = agents.spawn(Some("claude-code"), &[]);
    let status = av_session(&mut first);
    let old = status["agent"].as_str().unwrap_or_default().to_string();
    av_rename(
        &mut first,
        None,
        "Orphaned",
        A,
        json!({"expect_revision": 0}),
    );
    let mut second = agents.spawn(Some("claude-code"), &[]); // same clientInfo name, a new boot id, while the first still lives
    let reply = av_answer(&mut second, None, "decompile", A, json!({}));
    assert_eq!(reply["function"]["name"], json!(fun(A)), "reads the master");
    assert!(
        reply.get("adoptable").is_none(),
        "a live holder is not an orphan"
    );
    let (failed, refused) = av_ask(&mut second, Some(&old), "decompile", A, json!({}));
    assert!(failed);
    assert_eq!(
        refused["error"],
        json!("view_in_use"),
        "a live lease refuses"
    );
    assert_eq!(refused["owner"]["agent_name"], json!("claude-code"));
    first.kill();
    let mut third = agents.spawn(Some("claude-code"), &[]); // the restart: a new process after the first one died
    let reply = av_answer(&mut third, None, "status", "", json!({}));
    let rows: Vec<(String, i64)> = reply["adoptable"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| {
            (
                row["agent"].as_str().unwrap_or_default().to_string(),
                row["pending"].as_i64().unwrap_or(-1),
            )
        })
        .collect();
    assert_eq!(rows, vec![(old.clone(), 1)], "reported on its first call");
    assert_ne!(reply["session"]["boot_id"], status["boot_id"]);
    assert_eq!(
        av_seen(&mut third, None, A, json!({})),
        fun(A),
        "it reads the master until it adopts"
    );
    assert_eq!(
        av_seen(&mut third, Some(&old), A, json!({})),
        "Orphaned",
        "options.as re-attaches and sees the edits"
    );
    let listed = av_answer(&mut third, None, "status", "", json!({"show": "views"}));
    assert_eq!(listed["adoptable"], json!([]));
    let row = listed["views"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|item| item["agent"].as_str() == Some(old.as_str()))
        .expect("the adopted row");
    assert_eq!(row["state"], json!("mine"));
    assert_eq!(row["adopted_from"]["boot_id"], status["boot_id"]);
}

#[test]
fn restart_with_a_stable_agent_id_keeps_the_view_without_adopting() {
    let mut agents = agents!();
    let env: &[(&str, &str)] = &[("HYDRALYSIS_AGENT_ID", "long-lived-agent")];
    let mut first = agents.spawn(Some("claude-code"), env);
    let edited = av_rename(&mut first, None, "Stable", A, json!({"expect_revision": 0}));
    assert_eq!(edited["agent"], json!("long-lived-agent"));
    first.kill();
    let mut second = agents.spawn(Some("claude-code"), env);
    let reply = av_answer(&mut second, None, "decompile", A, json!({}));
    assert_eq!(
        reply["function"]["name"],
        json!("Stable"),
        "the same id: the same view"
    );
    assert!(reply.get("adoptable").is_none());
    let status = av_answer(&mut second, None, "status", "", json!({"show": "views"}));
    assert_eq!(status["default_agent"], json!("long-lived-agent"));
    assert_eq!(status["default_kind"], json!("stable"));
    assert_eq!(status["adoptable"], json!([]));
}
