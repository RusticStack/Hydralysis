//! `cargo xtask dist --pgo`: profile-guided optimisation of `hydralysis.exe`.
//!
//! 1. An instrumented host (`-Cprofile-generate` on every crate of the target, its own target folder `<target>/pgo/gen`).
//! 2. The training workload below, run with that executable against a real engine: every process of it (the MCP servers, the CLI,
//!    the publish and overlay job workers it starts) writes its counters to `<target>/pgo/raw` when it ends (`hy_core::process::exit`
//!    writes them in an instrumented build, `cfg(hy_pgo_gen)`).
//! 3. `llvm-profdata merge` from the toolchain's own `llvm-tools` component (the same LLVM as rustc) into
//!    `<target>/pgo/hydralysis.profdata`.
//! 4. The shipped host again, with `-Cprofile-use` on every crate of the target (`<target>/pgo/use`). The same profile and toolchain
//!    give the same bytes: `--pgo-profile FILE` rebuilds from a kept profile without training.
//!
//! The agent libraries are not instrumented (they run inside the debugged process, not in Hydralysis). No profile is committed: it
//! is bound to the sources and the toolchain's LLVM, so a release trains its own.
//!
//! The training (`train`): the CLI's version, help pages and tool list; MCP start-ups (initialize, tools/list); two targets imported by `prepare start` (the
//! two agent libraries this build made, x64 and x86, unless `--pgo-binaries A B` names others); the static tools (fingerprint,
//! imports, strings, sigscan, disasm, function, xrefs, callers, callees, bytes, inspect); engine queries (functions, decompile, xrefs,
//! function, blocks, variables, dossier); a cross-build `diff` job (the overlay-job worker); four agents, each its own MCP server,
//! editing and publishing at once (status, type_edit, publish, queue polls, the publish-job workers); then `backend stop`.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// What `--pgo` was given.
#[derive(Default)]
pub struct Pgo {
    pub engine: Option<PathBuf>,
    pub client: Option<PathBuf>,
    pub java_home: Option<PathBuf>,
    pub profile: Option<PathBuf>,
    pub binaries: Option<(PathBuf, PathBuf)>,
}

/// The publishing agents of the training and the functions each renames.
const AGENTS: usize = 4;
const ROUNDS: usize = 2;
/// Functions the queries look at.
const SAMPLE: usize = 24;

/// `llvm-profdata` of the toolchain that builds: `<sysroot>/lib/rustlib/<host>/bin`, from `rustup component add llvm-tools`.
fn profdata_tool() -> Result<PathBuf, String> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(&rustc).args(["--print", "sysroot"]).output().map_err(|error| format!("cannot run rustc: {error}"))?;
    let sysroot = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let tool = Path::new(&sysroot).join("lib/rustlib/x86_64-pc-windows-msvc/bin/llvm-profdata.exe");
    if tool.is_file() { Ok(tool) } else { Err(format!("{} is missing; run `rustup component add llvm-tools`", tool.display())) }
}

/// Merges every `.profraw` of `raw` into `profile`.
pub fn merge(raw: &Path, profile: &Path) -> Result<usize, String> {
    let tool = profdata_tool()?;
    let mut inputs: Vec<PathBuf> = std::fs::read_dir(raw)
        .map_err(|error| format!("cannot list {}: {error}", raw.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension == "profraw"))
        .collect();
    inputs.sort();
    if inputs.is_empty() {
        return Err(format!("the training wrote no profile into {}", raw.display()));
    }
    let list = raw.join("inputs.txt");
    let text: String = inputs.iter().map(|path| format!("{}\n", path.display())).collect();
    std::fs::write(&list, text).map_err(|error| format!("cannot write {}: {error}", list.display()))?;
    let mut command = Command::new(tool);
    command.arg("merge").arg("-o").arg(profile).arg("--input-files").arg(&list);
    crate::run(command)?;
    Ok(inputs.len())
}

/// The empty `.profraw` folder of a training.
pub fn fresh_raw(raw: &Path) -> Result<(), String> {
    if raw.exists() {
        std::fs::remove_dir_all(raw).map_err(|error| format!("cannot empty {}: {error}", raw.display()))?;
    }
    std::fs::create_dir_all(raw).map_err(|error| format!("cannot create {}: {error}", raw.display()))
}

/// A path as a TOML string inside `--config` (forward slashes: rustc takes them, TOML needs no escapes).
pub fn toml_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// The environment of every process of the training: its own data root and configuration, its profile file name.
struct Setup {
    exe: PathBuf,
    root: PathBuf,
    config: PathBuf,
    profile_file: PathBuf,
    logs: PathBuf,
}

impl Setup {
    fn command(&self, log: &str) -> Result<Command, String> {
        let mut command = Command::new(&self.exe);
        let log = self.logs.join(format!("{log}.log"));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .map_err(|error| format!("cannot open {}: {error}", log.display()))?;
        command
            .env("HYDRALYSIS_ROOT", &self.root)
            .env("HYDRALYSIS_CONFIG", &self.config)
            .env("LLVM_PROFILE_FILE", &self.profile_file)
            .env_remove("HYDRALYSIS_AGENT_ID")
            .stderr(file);
        Ok(command)
    }
}

/// One `hydralysis.exe mcp`, as an agent holds it.
struct Mcp {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    id: u64,
}

impl Mcp {
    fn start(setup: &Setup, name: &str) -> Result<Mcp, String> {
        let mut command = setup.command(name)?;
        command.arg("mcp").stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn().map_err(|error| format!("cannot start {}: {error}", setup.exe.display()))?;
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().ok_or("no stdout")?);
        let mut server = Mcp { child, input, output, id: 0 };
        server.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "xtask-pgo", "version": "1"}}),
        )?;
        Ok(server)
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.id += 1;
        let line = json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}).to_string();
        let input = self.input.as_mut().ok_or("the server's input is closed")?;
        writeln!(input, "{line}").and_then(|()| input.flush()).map_err(|error| format!("cannot write to the server: {error}"))?;
        let mut reply = String::new();
        loop {
            reply.clear();
            let read = self.output.read_line(&mut reply).map_err(|error| format!("cannot read the server: {error}"))?;
            if read == 0 {
                return Err(format!("the server ended during {method}"));
            }
            let value: Value = serde_json::from_str(&reply).map_err(|error| format!("a reply that is not JSON ({error}): {reply}"))?;
            if value.get("id").and_then(Value::as_u64) == Some(self.id) {
                return Ok(value);
            }
        }
    }

    /// A tool call: the reply's text, parsed when it is JSON; `Err` with the text when the tool refused.
    fn tool(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        let reply = self.request("tools/call", json!({"name": name, "arguments": arguments}))?;
        let result = reply.get("result").ok_or_else(|| format!("{name}: no result: {reply}"))?;
        let text = result.pointer("/content/0/text").and_then(Value::as_str).unwrap_or_default();
        if result.get("isError").and_then(Value::as_bool).unwrap_or(false) {
            return Err(text.to_owned());
        }
        Ok(serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned())))
    }

    /// A tool call as an agent makes it: a `busy` refusal is asked again after its `retryAfterMs`.
    fn ask(&mut self, name: &str, arguments: &Value) -> Result<Value, String> {
        for _ in 0..120 {
            match self.tool(name, arguments.clone()) {
                Err(text) if refusal(&text).is_some_and(|said| said["error"] == "busy") => {
                    let wait = refusal(&text).and_then(|said| said["retryAfterMs"].as_u64()).unwrap_or(1000);
                    std::thread::sleep(Duration::from_millis(wait));
                }
                done => return done,
            }
        }
        Err(format!("{name}: still busy after 120 tries"))
    }

    fn close(mut self) -> Result<(), String> {
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.child.try_wait().map_err(|error| error.to_string())? {
                return if status.success() { Ok(()) } else { Err(format!("the server ended with {status}")) };
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                return Err("the server did not end within 60 s of its input closing".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The JSON object a refusal carries after its `Type: ` prefix.
fn refusal(text: &str) -> Option<Value> {
    text.find('{').and_then(|start| serde_json::from_str(&text[start..]).ok())
}

/// A query of `target` through `ghidra_query`.
fn query(server: &mut Mcp, target: &str, action: &str, address: &str, extra: Value) -> Result<Value, String> {
    let mut arguments = json!({"target": target, "action": action, "limit": 40, "timeout_s": 300});
    if !address.is_empty() {
        arguments["address"] = json!(address);
    }
    if let (Some(arguments), Value::Object(extra)) = (arguments.as_object_mut(), extra) {
        arguments.extend(extra);
    }
    server.ask("ghidra_query", &arguments)
}

/// Waits for every job of the data root to end; `Err` names a job that did not end `done`.
fn jobs_done(server: &mut Mcp, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    loop {
        let listed = server.ask("job", &json!({"action": "status"}))?;
        let jobs = listed["jobs"].as_array().cloned().unwrap_or_default();
        let ended = |job: &Value| matches!(job["state"].as_str(), Some("done" | "failed" | "cancelled" | "error"));
        if jobs.iter().all(ended) {
            return match jobs.iter().find(|job| job["state"] != "done") {
                Some(job) => Err(format!("a job did not end done: {job}")),
                None => Ok(()),
            };
        }
        if Instant::now() > deadline {
            return Err(format!("jobs still running after {} s: {listed}", limit.as_secs()));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// `0x180001000` (or `180001000`) as the static tools take it.
fn va(address: &str) -> String {
    let digits = address.trim_start_matches("0x");
    format!("va:0x{digits}")
}

/// Counts the calls that failed: the training goes on (a profile of the paths that ran is still a profile), the report says so.
#[derive(Default)]
struct Tally {
    calls: usize,
    failed: Vec<String>,
}

impl Tally {
    fn note(&mut self, what: &str, result: Result<Value, String>) -> Option<Value> {
        self.calls += 1;
        match result {
            Ok(value) => Some(value),
            Err(text) => {
                self.failed.push(format!("{what}: {}", text.chars().take(300).collect::<String>()));
                None
            }
        }
    }
}

/// One publishing agent: `ROUNDS` renames, each sealed by a publish and followed in the queue until it is done.
fn agent(setup: &Setup, name: &str, subjects: &[String]) -> Result<usize, String> {
    let mut server = Mcp::start(setup, name)?;
    let me = json!(name);
    let mut retries = 0;
    for (n, subject) in subjects.iter().enumerate() {
        let tag = format!("hy_pgo_{}_{n}", name.replace('-', "_"));
        for step in [json!({"kind": "rename", "name": tag, "source": "pgo"}), json!({"kind": "publish", "confirm_one_way_upgrade": true})] {
            let mut sealed = None;
            for _ in 0..20 {
                let status = query(&mut server, "a", "status", "", json!({"options": {"as": me}}))?;
                let mut options = step.clone();
                options["expect_revision"] = json!(status["view_revision"].as_u64().unwrap_or(0));
                options["as"] = me.clone();
                let address = if step["kind"] == "rename" { subject.as_str() } else { "" };
                match query(&mut server, "a", "type_edit", address, json!({"options": options})) {
                    Err(text) if refusal(&text).is_some_and(|said| said["error"] == "revision_changed") => retries += 1,
                    done => {
                        sealed = Some(done?);
                        break;
                    }
                }
            }
            let sealed = sealed.ok_or("the view's revision kept changing")?;
            if step["kind"] == "publish" {
                let csid = sealed["csid"].clone();
                let deadline = Instant::now() + Duration::from_secs(900);
                loop {
                    let state = query(&mut server, "a", "status", "", json!({"options": {"as": me, "show": "queue", "csid": csid}}))?;
                    let changeset = &state["changeset"];
                    if matches!(changeset["state"].as_str(), Some("done" | "unknown")) {
                        if changeset["outcome"] != "applied" {
                            return Err(format!("{name}: publish {n} ended {changeset}"));
                        }
                        break;
                    }
                    if Instant::now() > deadline {
                        return Err(format!("{name}: publish {n} not done after 900 s: {changeset}"));
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
    server.close()?;
    Ok(retries)
}

/// The training workload; `binaries` are copied into `work`, which the training owns (emptied first).
pub fn train(exe: &Path, pgo: &Pgo, binaries: (&Path, &Path), work: &Path, raw: &Path) -> Result<(), String> {
    let engine = pgo.engine.as_ref().ok_or("--pgo trains against a real engine: pass --engine <Hydra Engine install>")?;
    if work.exists() {
        std::fs::remove_dir_all(work).map_err(|error| format!("cannot empty {}: {error}", work.display()))?;
    }
    let (bin, root, logs) = (work.join("bin"), work.join("data"), work.join("logs"));
    for folder in [&bin, &root, &logs] {
        std::fs::create_dir_all(folder).map_err(|error| format!("cannot create {}: {error}", folder.display()))?;
    }
    let (a, b) = (bin.join("a.dll"), bin.join("b.dll"));
    crate::copy(binaries.0, &a)?;
    crate::copy(binaries.1, &b)?;
    let mut config = json!({"root": root, "hydra_dir": engine, "hydra_idle_s": 600, "expected_agents": AGENTS + 2});
    match &pgo.client {
        Some(client) => config["hydra_client"] = json!(client),
        None => config["hydra_allow_unpinned"] = json!(true),
    }
    if let Some(java) = pgo.java_home.clone().or_else(|| std::env::var_os("JAVA_HOME").map(PathBuf::from)) {
        config["java_home"] = json!(java);
    }
    let config_path = work.join("config.json");
    std::fs::write(&config_path, config.to_string()).map_err(|error| format!("cannot write {}: {error}", config_path.display()))?;
    let setup = Setup { exe: exe.to_path_buf(), root, config: config_path, profile_file: raw.join("%p-%m.profraw"), logs: logs.clone() };
    let started = Instant::now();
    let mut tally = Tally::default();

    // The CLI: version and help pages.
    for args in [&["--version"][..], &["--help"], &["tools"], &["ghidra-query", "--help"], &["prepare", "--help"], &["backend", "--help"]] {
        let status = setup.command("cli")?.args(args).stdout(Stdio::null()).stdin(Stdio::null()).status();
        tally.note(&format!("cli {args:?}"), status.map(|_| Value::Null).map_err(|error| error.to_string()));
    }
    // MCP start-up: initialize, tools/list, the end of input.
    for n in 0..10 {
        let mut server = Mcp::start(&setup, "startup")?;
        let listed = server.request("tools/list", json!({}));
        tally.note(&format!("tools/list {n}"), listed);
        tally.note("startup close", server.close().map(|()| Value::Null));
    }

    // Two imported targets, then the queries an agent makes.
    let mut server = Mcp::start(&setup, "main")?;
    for (target, path) in [("a", &a), ("b", &b)] {
        server.ask("prepare", &json!({"action": "start", "exe": path, "target": target}))?;
    }
    jobs_done(&mut server, Duration::from_secs(3600))?;
    let mut functions: Vec<String> = Vec::new();
    let mut cursor = String::new();
    for _ in 0..50 {
        let page = query(&mut server, "a", "functions", "", json!({"limit": 200, "cursor": cursor}))?;
        functions.extend(page["functions"].as_array().into_iter().flatten().filter_map(|row| row["address"].as_str().map(str::to_owned)));
        cursor = page["next_cursor"].as_str().unwrap_or_default().to_owned();
        if cursor.is_empty() {
            break;
        }
    }
    if functions.len() < SAMPLE {
        return Err(format!("target a lists {} functions; the training needs {SAMPLE}", functions.len()));
    }
    let step = functions.len() / SAMPLE;
    let sample: Vec<String> = functions.iter().step_by(step).take(SAMPLE).cloned().collect();
    let exe_a = json!(a);
    for (tool, extra) in [
        ("fingerprint", json!({"detail": "header"})),
        ("fingerprint", json!({"detail": "sections"})),
        ("fingerprint", json!({"detail": "exports"})),
        ("fingerprint", json!({"detail": "functions", "limit": 200})),
        ("imports", json!({"limit": 200})),
        ("strings", json!({"pattern": "hy", "limit": 100})),
        ("sigscan", json!({"pattern": "48 89 5C 24 ??", "limit": 50})),
    ] {
        let mut arguments = extra;
        arguments["exe"] = exe_a.clone();
        let result = server.ask(tool, &arguments);
        tally.note(tool, result);
    }
    for address in &sample {
        let at = va(address);
        for tool in ["disasm", "function", "xrefs", "callers", "callees", "bytes", "inspect"] {
            let result = server.ask(tool, &json!({"exe": exe_a, "address": at}));
            tally.note(tool, result);
        }
        for action in ["decompile", "function", "xrefs", "blocks", "variables"] {
            let result = query(&mut server, "a", action, address, json!({}));
            tally.note(action, result);
        }
    }
    for address in sample.iter().take(4) {
        let result = query(&mut server, "a", "dossier", address, json!({}));
        tally.note("dossier", result);
    }
    let result = query(&mut server, "a", "types", "", json!({"limit": 100}));
    tally.note("types", result);
    let result = query(&mut server, "b", "functions", "", json!({"limit": 200}));
    tally.note("functions b", result);

    // A cross-build diff: the overlay-job worker.
    let diff = query(&mut server, "a", "diff", "", json!({"options": {"against": "b"}}));
    tally.note("diff", diff);
    tally.note("diff job", jobs_done(&mut server, Duration::from_secs(1800)).map(|()| Value::Null));

    // Functions no code refers to: renaming one cannot move another agent's view of a caller.
    let mut free = Vec::new();
    for address in &functions {
        if free.len() == AGENTS * ROUNDS {
            break;
        }
        let refs = query(&mut server, "a", "xrefs", address, json!({"limit": 200}))?;
        if !refs["references"].as_array().into_iter().flatten().any(|reference| reference["type"].as_str().unwrap_or("DATA") != "DATA") {
            free.push(address.clone());
        }
    }
    if free.len() < AGENTS * ROUNDS {
        return Err(format!(
            "only {} functions of target a have no code references; the publish training needs {}",
            free.len(),
            AGENTS * ROUNDS
        ));
    }
    server.close()?;

    // Agents publishing at once, each through its own server.
    let results: Vec<Result<usize, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = free
            .chunks(ROUNDS)
            .enumerate()
            .map(|(index, subjects)| {
                let setup = &setup;
                scope.spawn(move || agent(setup, &format!("agent-{index}"), subjects))
            })
            .collect();
        handles.into_iter().map(|handle| handle.join().unwrap_or_else(|_| Err("an agent thread panicked".into()))).collect()
    });
    for (index, result) in results.into_iter().enumerate() {
        tally.note(&format!("agent-{index}"), result.map(|retries| json!(retries)));
    }

    // The daemon this training started.
    let mut server = Mcp::start(&setup, "stop")?;
    let stopped = server.ask("backend", &json!({"action": "stop"}));
    let stopped_ok = matches!(&stopped, Ok(value) if value["stopped"] == true);
    tally.note("backend stop", stopped);
    server.close()?;

    println!(
        "pgo training: {} calls, {} failed, {:.0} s; logs in {}",
        tally.calls,
        tally.failed.len(),
        started.elapsed().as_secs_f64(),
        logs.display()
    );
    for failure in tally.failed.iter().take(20) {
        println!("  failed: {failure}");
    }
    if !stopped_ok {
        return Err("the training's engine daemon did not stop".into());
    }
    if tally.failed.len() * 10 > tally.calls {
        return Err(format!("{} of {} training calls failed", tally.failed.len(), tally.calls));
    }
    Ok(())
}
