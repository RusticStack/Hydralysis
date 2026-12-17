//! `tests/test_skill_calls.py` ported: what an agent sees on `hydralysis.exe` — every call the
//! skills show runs, and the agent-facing surface around it (listings that say whether more
//! exists, refusals that name the next call, descriptions, help topics, the command-line flags
//! the skills use).
//!
//! Behavioral, not byte-differential: the same calls with the same assertions as the python
//! suite. Under nextest every test is its own process. Tests skip when the executable is missing
//! (python: `needs_binary`), as the other native suites do — never gated at compile time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use hy_test_harness::nativehost::Host;
use hy_test_harness::testlib::{repository, scratch};
use regex::Regex;
use serde_json::{json, Value};

fn flow() -> PathBuf {
    repository()
        .join("rust")
        .join("crates")
        .join("hy-static")
        .join("tests")
        .join("fixtures")
        .join("flow_fixture.exe")
}

const SHOWN_FLOW: &str = "D:/re/flow_fixture.exe";

fn kernel32() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:/Windows".to_owned());
    Path::new(&root).join("System32").join("kernel32.dll")
}

fn trace_app() -> Option<PathBuf> {
    let fixtures = std::env::var("HY_FIXTURES_X86").ok()?;
    let candidate = Path::new(&fixtures).join("trace_app.exe");
    candidate.is_file().then_some(candidate)
}

/// python's read_text(encoding="utf-8"): universal newlines — CRLF becomes LF, which the regexes assume.
fn read_unix(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

fn skills() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(repository().join("skills"))
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path().join("SKILL.md"))
        .filter(|path| path.is_file())
        .collect();
    found.sort();
    found
}

const FILE_TOOLS: [&str; 10] = [
    "fingerprint",
    "imports",
    "strings",
    "inspect",
    "function",
    "xrefs",
    "sigscan",
    "prologue",
    "disasm",
    "bytes",
];

fn more_re() -> Regex {
    Regex::new(
        r"(?m)^\[limit reached; results may be incomplete\] truncated=true next_cursor=(\d+)$",
    )
    .unwrap()
}

fn form_re() -> Regex {
    Regex::new(
        r"(?i)unknown tool|action must be|must be one of|invalid literal|must be an? (object|string|integer|boolean|list|array)\b|unknown [\w ]*options?\b|accepted: |requires options\.|is required|no help topic|unexpected argument",
    )
    .unwrap()
}

fn error_re() -> Regex {
    Regex::new(r"^[A-Z]\w*(Error|Exception|Busy): ").unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// ---- the call form of the skills and of `next:` lines ---------------------------------------------------

/// `tool key=value key="a b" key={"json":1}`, the form the skills and `next:` lines write calls in.
fn parse_call(line: &str) -> (String, Value) {
    use serde_json::Deserializer;
    let (tool, rest) = line.split_once(' ').unwrap_or((line, ""));
    let mut arguments = json!({});
    let mut at = 0;
    let bytes = rest.as_bytes();
    let key_re = Regex::new(r"^\s*(\w+)=").unwrap();
    while at < rest.len() {
        let capture = key_re
            .captures(&rest[at..])
            .unwrap_or_else(|| panic!("{line:?} {:?}", &rest[at..]));
        let key = capture[1].to_owned();
        at += capture[0].len();
        let first = bytes[at];
        if first == b'{' || first == b'[' || first == b'"' {
            let mut stream = Deserializer::from_str(&rest[at..]).into_iter::<Value>();
            let value: Value = stream.next().unwrap().unwrap();
            at += stream.byte_offset();
            arguments[&key] = value;
        } else {
            let end = rest[at..]
                .find(' ')
                .map(|offset| at + offset)
                .unwrap_or(rest.len());
            let raw = &rest[at..end];
            at = end;
            let value = match raw {
                "true" => json!(true),
                "false" => json!(false),
                _ if raw.chars().all(|c| c.is_ascii_digit()) && !raw.is_empty() => {
                    json!(raw.parse::<u64>().unwrap())
                }
                _ => json!(raw),
            };
            arguments[&key] = value;
        }
    }
    (tool.to_owned(), arguments)
}

/// The worked examples of a SKILL.md: (tool, arguments, pasted reply lines) of each `> tool
/// key=value` line in a text block.
fn skill_calls(text: &str) -> Vec<(String, Value, Vec<String>)> {
    let mut calls = Vec::new();
    let block_re = Regex::new(r"(?s)```text\n(.*?)```").unwrap();
    let chunk_re = Regex::new(r"(?m)^> ").unwrap();
    for block in block_re.captures_iter(text) {
        let body = &block[1];
        for chunk in chunk_re.split(body).skip(1) {
            let (line, _, reply) = chunk.partition('\n');
            let (tool, arguments) = parse_call(line);
            calls.push((tool, arguments, reply.lines().map(str::to_owned).collect()));
        }
    }
    calls
}

/// "" when the pasted lines appear in order and exactly, `...` standing for any number of lines;
/// else what differs.
fn matches_pasted(actual: &[String], pasted: &[String]) -> String {
    let mut position = 0;
    let mut skipping = false;
    for line in pasted {
        if line == "..." {
            skipping = true;
            continue;
        }
        if skipping {
            while position < actual.len() && actual[position] != *line {
                position += 1;
            }
        }
        if position >= actual.len() || actual[position] != *line {
            let shown: Vec<String> = actual.iter().take(position + 2).cloned().collect();
            return format!("expected {line:?} at line {position} of {shown:?}");
        }
        position += 1;
        skipping = false;
    }
    if !skipping && position != actual.len() {
        return format!("unexpected {:?}", actual[position]);
    }
    String::new()
}

/// A pasted line, `...` inside it standing for any text (an id, an owner, a time).
fn line_matches(actual: &str, pasted: &str) -> bool {
    let parts: Vec<String> = pasted.split("...").map(regex::escape).collect();
    let pattern = format!("^{}$", parts.join(".*"));
    Regex::new(&pattern).unwrap().is_match(actual)
}

/// The rows of a PE listing: no `# header`, count line or continuation line.
fn body(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| line.starts_with("rva:"))
        .map(str::to_owned)
        .collect()
}

/// VALUE with each shown path or placeholder replaced by this run's (strings, keys untouched).
fn substitute(value: &Value, mapping: &HashMap<&str, String>) -> Value {
    match value {
        Value::String(text) => {
            let mut out = text.clone();
            for (shown, real) in mapping {
                out = out.replace(shown, real);
            }
            json!(out)
        }
        Value::Array(items) => json!(items
            .iter()
            .map(|item| substitute(item, mapping))
            .collect::<Vec<_>>()),
        Value::Object(map) => {
            let mut out = json!({});
            for (key, item) in map {
                out[key] = substitute(item, mapping);
            }
            out
        }
        other => other.clone(),
    }
}

// ---- the executable ---------------------------------------------------------------------------------------------------

/// One `hydralysis.exe mcp` with its own data root and configuration: `call` gives (refused, text).
struct Exe {
    #[allow(dead_code)]
    folder: PathBuf,
    settings: Value,
    host: Host,
    #[allow(dead_code)]
    scratch: hy_test_harness::testlib::Scratch,
}

impl Exe {
    fn new(settings: Value) -> Option<Self> {
        let scratch = scratch();
        let folder = scratch.path().to_path_buf();
        let mut merged = json!({"root": folder.join("data").to_string_lossy()});
        if let (Value::Object(target), Value::Object(extra)) = (&mut merged, &settings) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        let config = folder.join("config.json");
        // python: json.dumps(self.settings, indent=2) — no trailing newline
        std::fs::write(
            &config,
            hy_test_harness::pyjson::py_dumps_indent(&merged, 2),
        )
        .unwrap();
        let host = Host::new(&[
            (
                "HYDRALYSIS_ROOT".to_owned(),
                merged["root"].as_str().unwrap().to_owned(),
            ),
            (
                "HYDRALYSIS_CONFIG".to_owned(),
                config.to_string_lossy().to_string(),
            ),
        ])?;
        Some(Self {
            folder,
            settings: merged,
            host,
            scratch,
        })
    }

    fn call(&mut self, tool: &str, arguments: Value) -> (bool, String) {
        let result = self.host.call(tool, Some(arguments));
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        (
            result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            text,
        )
    }

    fn text(&mut self, tool: &str, arguments: Value) -> String {
        let (refused, text) = self.call(tool, arguments.clone());
        if refused {
            panic!("{tool} {arguments} refused: {:.600}", text);
        }
        text
    }
}

/// The tools of the executable, from its own `tools/list`.
fn tool_list() -> Option<Vec<Value>> {
    let mut host = Host::new(&[])?;
    let line = host.request(
        "tools/list",
        Some(json!({})),
        std::time::Duration::from_secs(60),
    )?;
    let reply: Value = serde_json::from_slice(&line).unwrap();
    Some(reply["result"]["tools"].as_array().unwrap().clone())
}

/// The tools of the executable, from its own `tools/list`.
fn tool_table() -> Option<HashMap<String, Value>> {
    let mut table = HashMap::new();
    for tool in tool_list()? {
        table.insert(tool["name"].as_str().unwrap().to_owned(), tool.clone());
    }
    Some(table)
}

trait Partition {
    fn partition(&self, needle: char) -> (&str, &str, &str);
}

impl Partition for str {
    /// python's str.partition: (before, sep, after); sep empty when absent.
    fn partition(&self, needle: char) -> (&str, &str, &str) {
        match self.find(needle) {
            Some(at) => (
                &self[..at],
                &self[at..at + needle.len_utf8()],
                &self[at + needle.len_utf8()..],
            ),
            None => (self, "", ""),
        }
    }
}

// ---- the skills ------------------------------------------------------------------------------------------------------

fn all_calls() -> Vec<(String, String, Value, Vec<String>)> {
    let mut out = Vec::new();
    for path in skills() {
        let text = read_unix(&path);
        let skill = path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        for (tool, arguments, pasted) in skill_calls(&text) {
            out.push((skill.clone(), tool, arguments, pasted));
        }
    }
    out
}

#[test]
fn calls_use_real_tools_and_real_arguments() {
    let Some(tools) = tool_table() else { return };
    let calls = all_calls();
    for (skill, tool, arguments, _) in &calls {
        assert!(tools.contains_key(tool), "{skill} {tool}");
        let properties = tools[tool]["inputSchema"]["properties"]
            .as_object()
            .unwrap();
        for key in arguments.as_object().unwrap().keys() {
            assert!(
                properties.contains_key(key),
                "{skill} {tool}: {key} not in schema"
            );
        }
        if let (Some(action), Some(allowed)) = (
            arguments.get("action").and_then(Value::as_str),
            tools[tool]["inputSchema"]["properties"]
                .get("action")
                .and_then(|p| p.get("enum"))
                .and_then(Value::as_array),
        ) {
            assert!(
                allowed.iter().any(|one| one.as_str() == Some(action)),
                "{skill} {tool}: action {action}"
            );
        }
    }
    assert!(calls.len() > 25, "{}", calls.len());
}

#[test]
fn every_skill_says_when_to_trigger_and_how_to_call() {
    let description_re = Regex::new(r"(?m)^description: (.*)$").unwrap();
    for path in skills() {
        let skill = path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let text = read_unix(&path);
        let description = description_re
            .captures(&text)
            .unwrap()
            .get(1)
            .unwrap()
            .as_str();
        assert!(description.contains("Use "), "{skill}: {description}");
        assert!(text.contains("hydralysis call <tool> --args"), "{skill}");
        assert!(!skill_calls(&text).is_empty(), "{skill}: a worked example");
    }
}

#[test]
fn the_file_tool_examples_reproduce_their_pasted_replies() {
    let Some(mut exe) = Exe::new(json!({})) else {
        return;
    };
    let mut checked = 0;
    for (skill, tool, arguments, pasted) in all_calls() {
        if !FILE_TOOLS.contains(&tool.as_str()) {
            continue;
        }
        checked += 1;
        assert_eq!(arguments["exe"], json!(SHOWN_FLOW), "{skill} {tool}");
        let mut call = arguments.clone();
        call["exe"] = json!(flow().to_string_lossy());
        let (_, text) = exe.call(&tool, call);
        let actual: Vec<String> = text
            .replace(&flow().to_string_lossy().to_string(), SHOWN_FLOW)
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(matches_pasted(&actual, &pasted), "", "{skill} {tool}");
    }
    assert!(checked >= 10, "{checked}");
}

/// The call is taken as written: no refusal of its form, and a pasted refusal is the same refusal.
fn assert_taken(
    skill: &str,
    tool: &str,
    arguments: &Value,
    pasted: &[String],
    refused: bool,
    text: &str,
) {
    let first = pasted.first().cloned().unwrap_or_default();
    if error_re().is_match(&first) {
        assert!(
            refused,
            "{skill} {tool}: the skill shows a refusal: {first}"
        );
        assert_eq!(text.lines().next().unwrap_or(""), first);
        return;
    }
    if refused {
        let line = text.lines().next().unwrap_or("");
        assert!(
            !form_re().is_match(line),
            "{skill} {tool} {arguments} refused for its form: {:.400}",
            text
        );
    }
}

#[test]
fn the_evidence_examples_run_in_order() {
    // Each skill's evidence calls in their own root, in the order shown: claims are numbered as pasted.
    let evidence_id_re = Regex::new(r" evidence_id=\S+").unwrap();
    let mut ran = 0;
    for path in skills() {
        let text = read_unix(&path);
        let calls: Vec<(String, Value, Vec<String>)> = skill_calls(&text)
            .into_iter()
            .filter(|(tool, _, _)| tool.starts_with("evidence_"))
            .collect();
        if calls.is_empty() {
            continue;
        }
        let Some(mut exe) = Exe::new(json!({})) else {
            return;
        };
        let skill = path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        for (tool, arguments, pasted) in calls {
            ran += 1;
            let (refused, text) = exe.call(&tool, arguments.clone());
            assert_taken(&skill, &tool, &arguments, &pasted, refused, &text);
            if !refused {
                // the claims as numbered and worded; the evidence id is a digest that includes the time
                let actual: Vec<String> = text
                    .lines()
                    .map(|line| evidence_id_re.replace(line, "").to_string())
                    .collect();
                for (index, shown) in pasted.iter().enumerate() {
                    let shown = evidence_id_re.replace(shown, "").to_string();
                    assert!(
                        index < actual.len(),
                        "the pasted reply has more lines: {pasted:?}"
                    );
                    assert!(
                        line_matches(&actual[index], &shown),
                        "{:?} is not the pasted {shown:?}",
                        actual[index]
                    );
                }
            }
        }
    }
    assert!(ran >= 6, "{ran}");
}

#[test]
fn the_engine_examples_run_on_an_engine() {
    // `prepare`, `job`, `ghidra_query` and `trace` on the fake engine of the suite, with the shown
    // target `flow` registered.
    use hy_test_harness::{fakehydra, fakewire};
    let flow_path = flow();
    let digest = sha256_hex(&std::fs::read(&flow_path).unwrap());
    fakehydra::reset();
    let scratch = scratch();
    let root = scratch.path().to_path_buf();
    let gpr = root.join("analysed").join("Flow").join("Flow.gpr");
    {
        let shared = fakehydra::daemon();
        let mut daemon = shared.lock().unwrap();
        daemon.add_project(&gpr, &[("/flow_fixture.exe", json!({"sha256": digest}))]);
        daemon.hello_extra = json!({"protocol": 3, "capabilities": {"scriptIsolation": 2, "attemptedChanges": 1, "scriptSha256": 1}});
    }
    let install = fakewire::fake_install(&root.join("install"));
    let mut settings = json!({
        "hydra_dir": install.to_string_lossy(),
        "hydra_client": "x",
        "targets": {"flow": {"gpr": gpr.to_string_lossy(), "program": "/flow_fixture.exe", "exe": flow_path.to_string_lossy()}},
    });
    if let (Value::Object(target), Value::Object(runtime)) = (
        &mut settings,
        &fakewire::fake_runtime(&root.join("runtime")),
    ) {
        for (key, value) in runtime {
            target.insert(key.clone(), value.clone());
        }
    }
    let Some(mut exe) = Exe::new(settings) else {
        return;
    };
    // the wire daemon on this host's data root, as python wires it after the Exe exists
    let wire = fakehydra::wire_daemon(Path::new(exe.settings["root"].as_str().unwrap()), &install);
    let mapping: HashMap<&str, String> = [(SHOWN_FLOW, flow_path.to_string_lossy().to_string())]
        .into_iter()
        .collect();
    let mut ran = 0;
    let mut answered = 0;
    for (skill, tool, arguments, pasted) in all_calls() {
        if !["prepare", "job", "ghidra_query", "trace"].contains(&tool.as_str()) {
            continue;
        }
        ran += 1;
        let mut call = substitute(&arguments, &mapping);
        if tool == "ghidra_query" && call.get("action").and_then(Value::as_str) == Some("type_edit")
        {
            // the example shows the edit as the skill tells it: after a status, at that revision
            let agent = call["options"]["as"].clone();
            let status_text = exe.text(
                "ghidra_query",
                json!({"target": "flow", "action": "status", "options": {"as": agent}}),
            );
            let status: Value = serde_json::from_str(&status_text).unwrap();
            call["options"]["expect_revision"] =
                status.get("view_revision").cloned().unwrap_or(json!(0));
        }
        let (refused, text) = exe.call(&tool, call.clone());
        assert_taken(&skill, &tool, &arguments, &pasted, refused, &text);
        if tool == "ghidra_query"
            && ["status", "type_edit", "functions"]
                .contains(&call.get("action").and_then(Value::as_str).unwrap_or(""))
        {
            assert!(!refused, "{:.400}", text);
        }
        answered += !refused as u32;
    }
    drop(wire);
    assert!(ran >= 15, "{ran}");
    assert!(
        answered > 0,
        "the fake engine answered none of the engine examples"
    );
}

#[test]
fn the_runtime_examples_run_on_a_live_session() {
    // The `runtime` examples on a real session of the x86 trace_app.exe fixture. The skill pasted
    // an x64 build, so a shown `expect` is not the bytes of this build: an observe is refused for
    // its bytes, never for its form.
    let Some(trace) = trace_app() else {
        eprintln!(
            "HY_FIXTURES_X86 names no built trace_app.exe (tests/fixtures/build_fixtures.py)"
        );
        return;
    };
    let digest = sha256_hex(&std::fs::read(&trace).unwrap());
    let Some(mut exe) = Exe::new(json!({})) else {
        return;
    };
    let scratch = scratch();
    let mapping: HashMap<&str, String> = [
        ("D:/re/trace_app.exe", trace.to_string_lossy().to_string()),
        ("D:/re/work", scratch.path().to_string_lossy().to_string()),
        ("<sha256>", digest),
    ]
    .into_iter()
    .collect();
    let mut ran = 0;
    let mut session: Option<String> = None;
    for (skill, tool, arguments, pasted) in all_calls() {
        if tool != "runtime" {
            continue;
        }
        ran += 1;
        let mut call = substitute(&arguments, &mapping);
        let options = call.get("options").cloned().unwrap_or(json!({}));
        let ours = json!(&options).to_string().contains("<session>");
        if call["action"].as_str() == Some("spawn") && session.is_some() {
            exe.call(
                "runtime",
                json!({"action": "detach", "options": {"session": session.clone().unwrap()}}),
            );
            session = None;
        }
        if ours {
            let Some(held) = session.clone() else {
                continue; // no session of ours to act on (the spawn of this example was refused)
            };
            call["options"]["session"] = json!(held);
        }
        let (refused, text) = exe.call(&tool, call.clone());
        assert_taken(&skill, &tool, &arguments, &pasted, refused, &text);
        if call["action"].as_str() == Some("spawn") {
            assert!(!refused, "{:.400}", text);
            session = Some(
                serde_json::from_str::<Value>(&text).unwrap()["session"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
        } else if ours
            && ["resume", "status", "detach"].contains(&call["action"].as_str().unwrap_or(""))
        {
            assert!(!refused, "{:.400}", text);
            if call["action"].as_str() == Some("detach") {
                session = None;
            }
        }
    }
    if let Some(held) = session {
        exe.call(
            "runtime",
            json!({"action": "detach", "options": {"session": held}}),
        );
    }
    assert!(ran >= 5, "{ran}");
}

#[test]
fn the_shell_form_the_skills_name_works() {
    let Some(binary) = hy_test_harness::host::exe_path() else {
        return;
    };
    let mut child = std::process::Command::new(binary)
        .args([
            "call",
            "fingerprint",
            "--args",
            &hy_test_harness::pyjson::py_dumps(
                &json!({"exe": flow().to_string_lossy(), "detail": "sections"}),
            ),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // python: timeout=60 — a simple poll loop with a kill at the deadline
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                panic!("the call ran out of its 60 s");
            }
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["ok"]
            .as_bool()
            .unwrap_or(false)
    );
}

// ---- the surface around the calls: listings -------------------------------------------------------------------------

/// One host over the flow fixture for the listing tests (python shares it per class; the tests
/// are independent of one another's state).
struct Listing {
    host: Host,
    exe: String,
}

impl Listing {
    fn new() -> Option<Self> {
        Some(Self {
            host: Host::new(&[])?,
            exe: flow().to_string_lossy().to_string(),
        })
    }

    fn call(&mut self, tool: &str, arguments: Value) -> String {
        let mut merged = json!({"exe": self.exe});
        if let (Value::Object(target), Value::Object(extra)) = (&mut merged, &arguments) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        let result = self.host.call(tool, Some(merged));
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            panic!("{}", result["content"][0]["text"].as_str().unwrap_or(""));
        }
        result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }

    fn refusal(&mut self, tool: &str, arguments: Value) -> String {
        let mut merged = json!({"exe": self.exe});
        if let (Value::Object(target), Value::Object(extra)) = (&mut merged, &arguments) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        let result = self.host.call(tool, Some(merged));
        assert!(
            result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{result}"
        );
        result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }

    fn walk(&mut self, tool: &str, arguments: Value, limit: u64) -> (Vec<String>, usize) {
        let mut rows = Vec::new();
        let mut cursor: Option<u64> = None;
        let mut calls = 0;
        loop {
            let mut merged = arguments.clone();
            merged["limit"] = json!(limit);
            if let Some(at) = cursor {
                merged["cursor"] = json!(at);
            }
            let text = self.call(tool, merged);
            calls += 1;
            rows.extend(body(&text));
            let Some(found) = more_re().captures(&text) else {
                return (rows, calls);
            };
            cursor = Some(found[1].parse().unwrap());
        }
    }
}

#[test]
fn following_next_cursor_gives_the_whole_listing_once() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    for (tool, arguments) in [
        ("imports", json!({})),
        ("sigscan", json!({"pattern": "48 89 5C 24 ??"})),
        ("strings", json!({"pattern": "^[a-z]{5,}$"})),
        ("callers", json!({"address": "rva:0x1000"})),
        ("xrefs", json!({"address": "rva:0x10008"})),
    ] {
        let mut whole_args = arguments.clone();
        whole_args["limit"] = json!(200);
        let whole = body(&listing.call(tool, whole_args));
        assert!(
            whole.len() < 200,
            "{tool}: the fixture must fit one page for this comparison"
        );
        assert!(
            !whole.is_empty(),
            "{tool}: the listing is empty on this fixture"
        );
        let (pages, calls) = listing.walk(tool, arguments, 3);
        assert_eq!(pages, whole, "{tool}");
        assert_eq!(calls, whole.len().div_ceil(3), "{tool}");
    }
}

#[test]
fn a_page_that_holds_everything_is_not_marked_truncated() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let whole = body(&listing.call("imports", json!({"limit": 200})));
    let exact = listing.call("imports", json!({"limit": whole.len()}));
    assert!(!exact.contains("truncated"));
    assert_eq!(body(&exact), whole);
    let short = listing.call("imports", json!({"limit": whole.len() - 1}));
    assert_eq!(
        more_re().captures(&short).unwrap().get(1).unwrap().as_str(),
        (whole.len() - 1).to_string()
    );
}

#[test]
fn a_cursor_past_the_end_says_so() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    for (tool, arguments) in [
        ("imports", json!({})),
        ("sigscan", json!({"pattern": "48 89 5C 24 ??"})),
    ] {
        let mut merged = arguments.clone();
        merged["cursor"] = json!(100000);
        let text = listing.call(tool, merged);
        assert!(body(&text).is_empty(), "{tool}");
        assert!(!text.contains("truncated"), "{tool}");
    }
}

#[test]
fn the_header_is_two_lines() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let text = listing.call("imports", json!({"limit": 1}));
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0].starts_with("# exe flow_fixture.exe"),
        "{}",
        lines[0]
    );
    assert!(lines[1].starts_with("# bits 64"), "{}", lines[1]);
    assert!(!lines[2].starts_with('#'), "{}", lines[2]);
}

#[test]
fn imports_with_a_filter_says_nothing_matched() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    assert!(listing
        .call("imports", json!({"pattern": "NoSuchImport"}))
        .contains("(no imports match NoSuchImport)"));
}

#[test]
fn xrefs_finds_the_calls_through_an_import_slot() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let slot = listing
        .call("imports", json!({"pattern": "Sleep"}))
        .lines()
        .find(|line| line.starts_with("rva:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let rows = body(&listing.call("xrefs", json!({"address": slot})));
    assert!(
        !rows.is_empty(),
        "an import slot's callers go through rip-relative FF 15"
    );
    let start = u64::from_str_radix(
        rows[0]
            .split_whitespace()
            .next()
            .unwrap()
            .split(':')
            .nth(1)
            .unwrap()
            .strip_prefix("0x")
            .unwrap(),
        16,
    )
    .unwrap();
    let disasm = listing.call(
        "disasm",
        json!({"address": format!("rva:{start:#x}"), "count": 1}),
    );
    assert!(
        Regex::new(r"(call|jmp|mov|lea).*rip")
            .unwrap()
            .is_match(&disasm),
        "{disasm}"
    );
}

#[test]
fn strings_lists_data_sections_before_code() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let rows = body(&listing.call("strings", json!({"pattern": ".", "limit": 40})));
    assert_eq!(rows.len(), 40);
    let first = u64::from_str_radix(
        rows[0]
            .split_whitespace()
            .next()
            .unwrap()
            .split(':')
            .nth(1)
            .unwrap()
            .strip_prefix("0x")
            .unwrap(),
        16,
    )
    .unwrap();
    assert!(!(0x1000..0x10000).contains(&first), "{first:#x}");
}

#[test]
fn strings_min_length_is_the_floor() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let lengths = |text: &str| -> Vec<usize> {
        body(text)
            .iter()
            .map(|line| line.splitn(3, ' ').nth(2).unwrap().len())
            .collect()
    };
    let text = listing.call(
        "strings",
        json!({"pattern": "^[a-z]+$", "limit": 200, "min_length": 8}),
    );
    assert!(*lengths(&text).iter().min().unwrap() >= 8);
    let text = listing.call("strings", json!({"pattern": "^[a-z]+$", "limit": 200}));
    assert_eq!(*lengths(&text).iter().min().unwrap(), 4);
    let text = listing.call(
        "strings",
        json!({"pattern": "^[a-z]+$", "limit": 200, "min_length": 2}),
    );
    assert!(*lengths(&text).iter().min().unwrap() <= 3);
    assert!(listing
        .refusal(
            "strings",
            json!({"pattern": "^[a-z]+$", "limit": 200, "min_length": 0})
        )
        .contains("min_length must be 1..4096"));
}

#[test]
fn functions_enumerates_pdata_without_an_engine() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let text = listing.call("fingerprint", json!({"detail": "functions", "limit": 2}));
    assert!(
        text.contains("341 pdata function(s); leaf functions have no row; limit 2"),
        "{text}"
    );
    assert_eq!(
        body(&text),
        vec![
            "rva:0x1030-0x1075 size 0x45".to_owned(),
            "rva:0x10f0-0x1271 size 0x181".to_owned()
        ]
    );
    assert_eq!(
        more_re().captures(&text).unwrap().get(1).unwrap().as_str(),
        "2"
    );
    assert_eq!(
        body(&listing.call(
            "fingerprint",
            json!({"detail": "functions", "limit": 1, "cursor": 2})
        )),
        vec!["rva:0x1280-0x1336 size 0xb6".to_owned()]
    );
}

#[test]
fn callees_of_a_leaf_stop_at_its_padding() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let text = listing.call("callees", json!({"address": "rva:0x1000"}));
    assert!(text.contains("stops at int3 padding"), "{text}");
    assert!(text.contains("0 decoded direct call(s)"), "{text}");
}

#[test]
fn disasm_says_where_to_continue() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let text = listing.call("disasm", json!({"address": "rva:0x1000", "count": 2}));
    let last = text.lines().last().unwrap();
    assert!(
        Regex::new(r"^\[count reached; continue at rva:0x[0-9a-f]+\]$")
            .unwrap()
            .is_match(last),
        "{last}"
    );
    let follow = Regex::new(r"continue at (rva:0x[0-9a-f]+)")
        .unwrap()
        .captures(&text)
        .unwrap()
        .get(1)
        .unwrap()
        .as_str()
        .to_owned();
    assert!(!listing
        .call("disasm", json!({"address": follow, "count": 1}))
        .is_empty());
}

#[test]
fn a_start_that_does_not_decode_says_where_to_start() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    // 0x06 is no instruction in 64-bit code; sigscan finds one inside an instruction.
    let rva = listing
        .call("sigscan", json!({"pattern": "06"}))
        .lines()
        .find(|line| line.starts_with("rva:"))
        .unwrap()
        .to_owned();
    let text = listing.call("disasm", json!({"address": rva.clone(), "count": 1}));
    let address = u64::from_str_radix(rva[4..].strip_prefix("0x").unwrap(), 16).unwrap();
    assert!(
        text.contains(&format!("(no instructions at {address:#x})\nnext: ")),
        "{text}"
    );
}

#[test]
fn function_outside_pdata_says_what_reads_it() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    assert!(listing
        .call("function", json!({"address": "rva:0x1000"}))
        .contains("disasm reads it"));
}

#[test]
fn inspect_repeats_no_header() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let text = listing.call("inspect", json!({"address": "rva:0x1030"}));
    assert_eq!(text.matches("# exe ").count(), 1);
    assert!(!text.contains("next: "));
}

#[test]
fn empty_results_say_why_and_what_next() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    assert!(listing
        .call("strings", json!({"pattern": "NoSuchTextAnywhere"}))
        .contains("next: "));
    assert!(listing
        .call("xrefs", json!({"address": "rva:0x1000"}))
        .contains("next: "));
}

#[test]
fn the_refused_regex_names_the_pattern_problem() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    assert!(listing
        .refusal("strings", json!({"pattern": "["}))
        .contains("pattern is not a valid regular expression"));
    assert!(listing
        .refusal("imports", json!({"pattern": "("}))
        .contains("pattern is not a valid regular expression"));
}

#[test]
fn not_a_pe_is_a_plain_refusal() {
    let Some(mut listing) = Listing::new() else {
        return;
    };
    let own = std::fs::canonicalize("tests/skill_calls.rs")
        .unwrap_or_else(|_| repository().join("rust/crates/hydralysis-mcp/tests/skill_calls.rs"));
    let result = listing
        .host
        .call("fingerprint", Some(json!({"exe": own.to_string_lossy()})));
    assert!(result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false));
    assert!(result["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("is not a PE file"));
}

// ---- exports --------------------------------------------------------------------------------------------------------

/// python's Exports.setUp: an Exe with a configured fake engine install in its settings.
fn exports_world() -> Option<Exe> {
    if !kernel32().is_file() {
        eprintln!("no system image with exports");
        return None;
    }
    let install_scratch = scratch();
    let install = hy_test_harness::fakewire::fake_install(&install_scratch.path().join("install"));
    let mut settings = json!({"hydra_dir": install.to_string_lossy()});
    if let (Value::Object(target), Value::Object(runtime)) = (
        &mut settings,
        &hy_test_harness::fakewire::fake_runtime(&install_scratch.path().join("runtime")),
    ) {
        for (key, value) in runtime {
            target.insert(key.clone(), value.clone());
        }
    }
    // the scratch holding the install must outlive the Exe: leak it as python's addCleanup does
    // (the test process exits soon after; the tempdir crate in python cleans at test end — the
    // files are never read after the host spawns, but the engine may probe them at any call)
    std::mem::forget(install_scratch);
    Exe::new(settings)
}

#[test]
fn exports_page_past_any_cap_and_filter() {
    let Some(mut exe) = exports_world() else {
        return;
    };
    let k32 = kernel32().to_string_lossy().to_string();
    let first = exe.text(
        "fingerprint",
        json!({"exe": k32, "detail": "exports", "limit": 2}),
    );
    let second = exe.text(
        "fingerprint",
        json!({"exe": k32, "detail": "exports", "limit": 2, "cursor": 2}),
    );
    assert_eq!(
        more_re().captures(&first).unwrap().get(1).unwrap().as_str(),
        "2"
    );
    assert_eq!(
        more_re()
            .captures(&second)
            .unwrap()
            .get(1)
            .unwrap()
            .as_str(),
        "4"
    );
    let first_rows: std::collections::HashSet<String> = body(&first).into_iter().collect();
    let second_rows: std::collections::HashSet<String> = body(&second).into_iter().collect();
    assert!(first_rows.intersection(&second_rows).next().is_none());
    let filtered = exe.text(
        "fingerprint",
        json!({"exe": k32, "detail": "exports", "pattern": "^CreateFileW$"}),
    );
    assert_eq!(body(&filtered).len(), 1);
    assert!(exe
        .text(
            "fingerprint",
            json!({"exe": k32, "detail": "exports", "pattern": "zzzqq"})
        )
        .contains("(no exports match zzzqq)"));
}

#[test]
fn name_resolves_an_export_of_the_file() {
    let Some(mut exe) = exports_world() else {
        return;
    };
    let k32 = kernel32().to_string_lossy().to_string();
    let row = body(&exe.text(
        "fingerprint",
        json!({"exe": k32, "detail": "exports", "pattern": "^CreateFileW$"}),
    ))[0]
        .clone();
    let by_name = exe.text(
        "bytes",
        json!({"exe": k32, "address": "name:CreateFileW", "size": 8}),
    );
    let by_rva = exe.text(
        "bytes",
        json!({"exe": k32, "address": row.split_whitespace().next().unwrap(), "size": 8}),
    );
    assert_eq!(
        by_name.lines().last().unwrap(),
        by_rva.lines().last().unwrap()
    );
    assert!(
        by_name.contains("\"source\": \"PE export table\""),
        "the reply says where the address came from: {by_name}"
    );
}

#[test]
fn an_unknown_name_is_refused_with_where_names_are() {
    let Some(mut exe) = exports_world() else {
        return;
    };
    let k32 = kernel32().to_string_lossy().to_string();
    let (refused, text) = exe.call("bytes", json!({"exe": k32, "address": "name:NoSuchExport"}));
    assert!(refused);
    let hint = text.split("\nnext: ").nth(1).unwrap();
    assert!(hint.contains("detail=exports"), "{hint}");
    assert!(hint.contains(&k32), "{hint}");
}

// ---- refusals -------------------------------------------------------------------------------------------------------

/// A common mistake is refused with the call to make next, after `Type: message`.
fn expect_refusal(exe: &mut Exe, tool: &str, arguments: Value, needle: &str) {
    let (refused, text) = exe.call(tool, arguments);
    assert!(refused, "{text}");
    assert!(text.contains("\nnext: "), "{text}");
    let hint = text.split("\nnext: ").nth(1).unwrap();
    assert!(hint.contains(needle), "{hint} lacks {needle}");
    assert!(
        Regex::new(r"^[A-Z]\w*: ").unwrap().is_match(&text),
        "{text}"
    );
}

#[test]
fn every_common_mistake_names_the_next_call() {
    if !flow().is_file() {
        eprintln!("flow_fixture.exe is not in this checkout");
        return;
    }
    let Some(mut exe) = Exe::new(json!({})) else {
        return;
    };
    let flow_text = flow().to_string_lossy().to_string();
    let own = repository()
        .join("rust/crates/hydralysis-mcp/tests/skill_calls.rs")
        .to_string_lossy()
        .to_string();
    expect_refusal(&mut exe, "fingerprint", json!({}), "fingerprint exe=");
    expect_refusal(
        &mut exe,
        "fingerprint",
        json!({"exe": "D:/nope/absent.exe"}),
        "check the path",
    );
    expect_refusal(&mut exe, "fingerprint", json!({"exe": own}), "PE");
    expect_refusal(
        &mut exe,
        "job",
        json!({"id": "bad id"}),
        "job with no arguments",
    );
    expect_refusal(
        &mut exe,
        "prepare",
        json!({"action": "nonsense"}),
        "prepare action=plan",
    );
    expect_refusal(
        &mut exe,
        "backend",
        json!({"action": "nonsense"}),
        "backend action=",
    );
    expect_refusal(
        &mut exe,
        "disasm",
        json!({"exe": flow_text, "address": "main"}),
        "name:<export>",
    );
    expect_refusal(&mut exe, "disasm", json!({"exe": flow_text}), "rva:0x1000");
    expect_refusal(
        &mut exe,
        "disasm",
        json!({"exe": flow_text, "address": "rva:0x900000"}),
        "fingerprint",
    );
    expect_refusal(
        &mut exe,
        "sigscan",
        json!({"exe": flow_text, "pattern": "zz"}),
        "pattern=\"48 8B ?? 24 10\"",
    );
    expect_refusal(
        &mut exe,
        "strings",
        json!({"exe": flow_text, "pattern": "[", "limit": 3}),
        "Python",
    );
    expect_refusal(
        &mut exe,
        "prologue",
        json!({"exe": flow_text, "address": "rva:0x1000"}),
        "function exe=",
    );
    expect_refusal(
        &mut exe,
        "prologue",
        json!({"exe": flow_text, "address": "rva:0x1000", "expect": "90 90"}),
        "do not hook",
    );
}

#[test]
fn a_hint_quotes_the_callers_arguments_and_never_a_placeholder_it_has() {
    if !flow().is_file() {
        return;
    }
    let Some(mut exe) = Exe::new(json!({})) else {
        return;
    };
    let (refused, text) = exe.call(
        "sigscan",
        json!({"exe": flow().to_string_lossy(), "pattern": "zz"}),
    );
    assert!(refused);
    let hint = text.split("\nnext: ").nth(1).unwrap();
    assert!(!hint.contains("{exe}"), "{hint}");
    let without_empty = hint.replace("{}", "");
    assert!(
        !Regex::new(r"\{\w+\}").unwrap().is_match(&without_empty),
        "{hint}"
    );
}

#[test]
fn an_unknown_message_has_no_next_line() {
    let Some(mut exe) = Exe::new(json!({})) else {
        return;
    };
    let (refused, text) = exe.call(
        "evidence_list",
        json!({"include_superseded": true, "subsystem": "nothing-here"}),
    );
    assert!(!refused, "{text}");
    assert!(!text.contains("\nnext: "));
}

#[test]
fn the_server_sends_the_next_line() {
    let Some(mut exe) = Exe::new(json!({})) else {
        return;
    };
    let (refused, text) = exe.call("fingerprint", json!({}));
    assert!(refused);
    assert_eq!(
        text,
        "ValueError: exe is required\nnext: fingerprint exe=<absolute path of a PE>"
    );
}

#[test]
fn hints_are_well_formed() {
    let catalog: Value = serde_json::from_str(
        &std::fs::read_to_string(repository().join("rust/crates/hydralysis-mcp/catalog.json")).unwrap(),
    )
    .unwrap();
    let names: std::collections::HashSet<&str> = catalog["tool_names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    // a hint fills its `{field}`s from the caller's arguments: each is an argument of some tool,
    // or the tool's name
    let mut fields: std::collections::HashSet<String> = catalog["tools"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|tool| {
            tool["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
        })
        .collect();
    fields.insert("tool".to_owned());
    let field_re = Regex::new(r"\{(\w+)\}").unwrap();
    for hint_row in catalog["error_hints"].as_array().unwrap() {
        let scope = hint_row[0].as_str().unwrap();
        let needle = hint_row[1].as_str().unwrap();
        let hint = hint_row[2].as_str().unwrap();
        assert!(!needle.is_empty() && !hint.is_empty());
        assert!(
            scope == "*"
                || names.contains(scope)
                || scope == "evidence-add"
                || scope == "evidence-list",
            "{scope}"
        );
        for capture in field_re.captures_iter(hint) {
            assert!(fields.contains(&capture[1]), "{hint}");
        }
    }
}

// ---- descriptions ---------------------------------------------------------------------------------------------------

#[test]
fn each_description_says_when_to_use_and_promotes_nothing() {
    let Some(tools) = tool_table() else { return };
    assert_eq!(tools.len(), 22);
    let promotion = Regex::new(
        r"(?i)\b(best|always use|prefer this|powerful|must use|never use another|superior)\b",
    )
    .unwrap();
    for (name, tool) in &tools {
        let description = tool["description"].as_str().unwrap();
        assert!(
            description.starts_with("Use ")
                || description.starts_with("Use to ")
                || description.starts_with("Use for "),
            "{name}: {:.40}",
            description
        );
        assert!(!promotion.is_match(description), "{name}: {description}");
    }
}

#[test]
fn the_listed_tools_are_the_catalog_file() {
    let Some(listed) = tool_list() else { return };
    let catalog: Value = serde_json::from_str(
        &std::fs::read_to_string(repository().join("rust/crates/hydralysis-mcp/catalog.json")).unwrap(),
    )
    .unwrap();
    // python: list(tool_table().values()) == catalog["tools"] — the same objects in list order
    assert_eq!(json!(listed), catalog["tools"]);
}

// ---- help -----------------------------------------------------------------------------------------------------------

fn help(host: &mut Host, topic: Option<&str>) -> String {
    let mut arguments = json!({"action": "help"});
    if let Some(topic) = topic {
        arguments["options"] = json!({"topic": topic});
    }
    let result = host.call("backend", Some(arguments));
    if result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        panic!("{}", result["content"][0]["text"].as_str().unwrap_or(""));
    }
    result["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_owned()
}

#[test]
fn a_topic_returns_one_section_at_a_fraction_of_the_whole() {
    let Some(mut host) = Host::new(&[]) else {
        return;
    };
    let whole = help(&mut host, None);
    for topic in ["type_edit", "trace", "runtime", "actions"] {
        let part = help(&mut host, Some(topic));
        assert!((part.len() as f64) < whole.len() as f64 * 0.7, "{topic}");
        serde_json::from_str::<Value>(&part).unwrap();
    }
}

#[test]
fn a_topic_answers_to_each_name_of_its_section() {
    let Some(mut host) = Host::new(&[]) else {
        return;
    };
    let helped = |host: &mut Host, topic: &str| -> Value {
        serde_json::from_str::<Value>(&help(host, Some(topic))).unwrap()["help"].clone()
    };
    assert_eq!(helped(&mut host, "decompile"), helped(&mut host, "xrefs"));
    assert!(
        helped(&mut host, "spawn").to_string().contains("exe"),
        "a runtime action needs no component=runtime"
    );
    assert!(helped(&mut host, "runtime")
        .to_string()
        .contains("runtime_actions"));
}

#[test]
fn the_trace_topic_covers_the_tool_and_the_query_action() {
    let Some(mut host) = Host::new(&[]) else {
        return;
    };
    let helped: Value =
        serde_json::from_str::<Value>(&help(&mut host, Some("trace"))).unwrap()["help"].clone();
    assert!(helped["trace tool"]["explain"]
        .to_string()
        .contains("event_id"));
    assert!(helped["ghidra_query action=trace"]
        .to_string()
        .contains("seed"));
}

#[test]
fn every_action_of_the_trace_tool_is_documented() {
    let Some(mut host) = Host::new(&[]) else {
        return;
    };
    let Some(tools) = tool_table() else { return };
    let listed: Vec<&str> = tools["trace"]["inputSchema"]["properties"]["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let text = serde_json::from_str::<Value>(&help(&mut host, Some("trace"))).unwrap()["help"]
        ["trace tool"]
        .to_string();
    for action in listed {
        assert!(text.contains(action), "{action}");
    }
}

#[test]
fn an_unknown_topic_lists_the_topics() {
    let Some(mut host) = Host::new(&[]) else {
        return;
    };
    let result = host.call(
        "backend",
        Some(json!({"action": "help", "options": {"topic": "nope"}})),
    );
    assert!(result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false));
    let text = result["content"][0]["text"].as_str().unwrap_or("");
    for topic in ["actions", "trace", "type_edit"] {
        assert!(text.contains(topic), "{topic}");
    }
}

// ---- the command line -----------------------------------------------------------------------------------------------

fn run_cli(args: &[String]) -> (bool, String) {
    let Some(binary) = hy_test_harness::host::exe_path() else {
        return (false, String::new());
    };
    let output = std::process::Command::new(binary)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
    )
}

#[test]
fn paging_flags() {
    if !flow().is_file() || hy_test_harness::host::exe_path().is_none() {
        return;
    }
    let exe = flow().to_string_lossy().to_string();
    let (code, text) = run_cli(&[
        "imports".to_owned(),
        "--exe".to_owned(),
        exe.clone(),
        "--limit".to_owned(),
        "1".to_owned(),
        "--cursor".to_owned(),
        "1".to_owned(),
        "--pattern".to_owned(),
        "KERNEL32".to_owned(),
    ]);
    assert!(code);
    let mut host = Host::new(&[]).unwrap();
    let mcp = host.call(
        "imports",
        Some(json!({"exe": exe, "limit": 1, "cursor": 1, "pattern": "KERNEL32"})),
    );
    let mcp_text = mcp["content"][0]["text"].as_str().unwrap_or("");
    assert_eq!(body(&text), body(mcp_text));
    let (_, text) = run_cli(&[
        "fingerprint".to_owned(),
        "--exe".to_owned(),
        exe.clone(),
        "--detail".to_owned(),
        "functions".to_owned(),
        "--limit".to_owned(),
        "1".to_owned(),
        "--cursor".to_owned(),
        "1".to_owned(),
    ]);
    assert_eq!(body(&text), vec!["rva:0x10f0-0x1271 size 0x181".to_owned()]);
    let (code, text) = run_cli(&[
        "strings".to_owned(),
        "--exe".to_owned(),
        exe.clone(),
        "^[a-z]+$".to_owned(),
        "--min-length".to_owned(),
        "8".to_owned(),
        "--limit".to_owned(),
        "1".to_owned(),
        "--cursor".to_owned(),
        "1".to_owned(),
    ]);
    assert!(code);
    assert_eq!(body(&text).len(), 1);
    let (code, _) = run_cli(&[
        "xrefs".to_owned(),
        "--exe".to_owned(),
        exe.clone(),
        "rva:0x10008".to_owned(),
        "--limit".to_owned(),
        "1".to_owned(),
        "--cursor".to_owned(),
        "1".to_owned(),
    ]);
    assert!(code);
}
