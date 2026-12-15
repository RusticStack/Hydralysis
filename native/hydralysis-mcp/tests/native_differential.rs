//! `tests/test_mcp_native.py` ported byte-identically: the executable's MCP server against the
//! Python server it replaced, the same wire bytes for the same requests. Python's replies are the
//! frozen recordings of `tests/recordings/test_mcp_native`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hy_test_harness::host::Pipe;
use hy_test_harness::pe::build_pe;
use hy_test_harness::pyjson::{py_dumps, py_dumps_utf8};
use hy_test_harness::recordings::{RecordedValue, Recording};
use hy_test_harness::workdir::WorkDir;
use serde_json::{json, Value};
use sha2::Digest;

fn binary() -> PathBuf {
    hy_test_harness::host::exe_path()
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_hydralysis")))
}

fn repository() -> PathBuf {
    hy_test_harness::workdir::repository()
}

// ---- the host on pipes --------------------------------------------------------------------------------------------

struct Host {
    pipe: Pipe,
    counter: i64,
}

impl Host {
    fn new(extra_env: &BTreeMap<String, String>) -> Self {
        let mut env: BTreeMap<std::ffi::OsString, std::ffi::OsString> =
            std::env::vars_os().collect();
        env.insert("HYDRALYSIS_MCP_ENV_TTL_S".into(), "0".into());
        for (key, value) in extra_env {
            env.insert(key.into(), value.into());
        }
        let pipe =
            Pipe::spawn(&binary(), &["mcp"], Some(&env), &repository()).expect("the host starts");
        Self { pipe, counter: 0 }
    }

    fn send(&mut self, raw: &[u8]) {
        self.pipe.write(raw).expect("write");
    }

    fn send_json(&mut self, message: &Value) {
        let mut raw = py_dumps(message).into_bytes();
        raw.push(b'\n');
        self.send(&raw);
    }

    fn line(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        self.pipe.read_line(timeout).expect("read")
    }

    fn request(&mut self, method: &str, params: Option<&Value>) -> Vec<u8> {
        self.counter += 1;
        let mut message = json!({"jsonrpc": "2.0", "id": self.counter, "method": method});
        if let Some(params) = params {
            message["params"] = params.clone();
        }
        self.send_json(&message);
        self.line(Duration::from_secs(60)).expect("a reply line")
    }

    fn call(&mut self, tool: &str, arguments: Option<&Value>) -> Value {
        let mut params = json!({"name": tool});
        if let Some(arguments) = arguments {
            params["arguments"] = arguments.clone();
        }
        let reply = self.request("tools/call", Some(&params));
        let parsed: Value = serde_json::from_slice(&reply).expect("reply parses");
        parsed["result"].clone()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.pipe.close();
    }
}

fn recorded(recording: &mut Recording, tool: &str, arguments: &Value) -> String {
    let key = format!("{} {}", tool, py_dumps_sorted(arguments));
    as_text(recording.reference(&key, false).expect("recorded answer"))
}

fn py_dumps_sorted(value: &Value) -> String {
    // json.dumps(arguments, sort_keys=True) with Python's default separators
    hy_test_harness::pyjson::dump_sorted_spaced(value)
}

fn as_text(value: RecordedValue) -> String {
    match value {
        RecordedValue::Str(text) => text,
        RecordedValue::Bytes(bytes) => String::from_utf8(bytes).expect("utf-8"),
        other => panic!("expected a string recording, got {other:?}"),
    }
}

fn environment_meta() -> regex::bytes::Regex {
    regex::bytes::Regex::new(r#""hydralysis/environment": (\{.*\})(\}\}\}\n)$"#).unwrap()
}

fn apart(raw: &[u8]) -> (Vec<u8>, Option<Value>) {
    let pattern = environment_meta();
    if let Some(found) = pattern.captures(raw) {
        let report: Value = serde_json::from_slice(&found[1]).expect("environment parses");
        let mut out = raw[..found.get(1).unwrap().start()].to_vec();
        out.extend_from_slice(b"<ENVIRONMENT>");
        out.extend_from_slice(&raw[found.get(2).unwrap().start()..]);
        (out, Some(report))
    } else {
        (raw.to_vec(), None)
    }
}

fn as_bytes(value: &RecordedValue) -> Vec<u8> {
    match value {
        RecordedValue::Bytes(bytes) => bytes.clone(),
        RecordedValue::Str(text) => text.clone().into_bytes(),
        other => panic!("expected bytes, got {other:?}"),
    }
}

// ---- the catalog file ---------------------------------------------------------------------------------------------

#[test]
fn catalog_epoch_and_budget_are_unchanged() {
    let data: Value = serde_json::from_str(
        &std::fs::read_to_string(
            repository()
                .join("native")
                .join("hydralysis-mcp")
                .join("catalog.json"),
        )
        .expect("catalog"),
    )
    .expect("catalog parses");
    let mut recording = Recording::new(
        "test_mcp_native",
        "CatalogFile.test_catalog_epoch_and_budget_are_unchanged",
    )
    .expect("recording");
    let python = recording
        .reference("epoch and hash", false)
        .expect("epoch and hash");
    let pair = python
        .as_tuple()
        .map(<[_]>::to_vec)
        .or_else(|| python.as_list().map(<[_]>::to_vec))
        .expect("a pair");
    assert_eq!(
        data["epoch"].as_i64().expect("epoch"),
        pair[0].as_i64().expect("recorded epoch")
    );
    assert_eq!(
        data["hash"].as_str().expect("hash"),
        pair[1].as_str().expect("recorded hash")
    );
    assert!(py_dumps(&data["tools"]).len() < 13312);
}

// ---- the wire -----------------------------------------------------------------------------------------------------

#[test]
fn control_messages_are_byte_identical_to_the_python_server() {
    let work = WorkDir::new("wire").expect("workdir");
    let root = work.path().join("data").to_string_lossy().into_owned();
    let config = work
        .path()
        .join("config.json")
        .to_string_lossy()
        .into_owned();
    let mut recording = Recording::new(
        "test_mcp_native",
        "Wire.test_control_messages_are_byte_identical_to_the_python_server",
    )
    .expect("recording");
    recording
        .relocate("HYDRALYSIS_ROOT", root.clone())
        .expect("relocate");
    recording
        .relocate("HYDRALYSIS_CONFIG", config.clone())
        .expect("relocate");
    let mut extra = BTreeMap::new();
    extra.insert("HYDRALYSIS_ROOT".to_owned(), root);
    extra.insert("HYDRALYSIS_CONFIG".to_owned(), config);
    let mut host = Host::new(&extra);
    let rows: Vec<(&str, Option<Value>)> = vec![
        ("ping", None),
        ("tools/list", None),
        ("resources/list", None),
        ("resources/templates/list", None),
        ("prompts/list", None),
        ("nonsense/method", None),
        ("initialize", Some(json!({"protocolVersion": "2025-06-18"}))),
        (
            "initialize",
            Some(json!({"protocolVersion": "1999-01-01", "capabilities": {}})),
        ),
    ];
    for (method, params) in rows {
        let mut message = json!({"jsonrpc": "2.0", "id": 1, "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        host.send_json(&message);
        let mine = apart(&host.line(Duration::from_secs(60)).expect("a reply"));
        let theirs = apart(&as_bytes(
            &recording
                .reference(&py_dumps(&message), false)
                .expect("recorded"),
        ));
        assert_eq!(mine.0, theirs.0, "{method}");
        // the environment describes the machine and the data root of the run: the same report keys, not the same machine
        let mine_keys: Vec<&str> = mine
            .1
            .as_ref()
            .and_then(Value::as_object)
            .map(|map| map.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let theirs_keys: Vec<&str> = theirs
            .1
            .as_ref()
            .and_then(Value::as_object)
            .map(|map| map.keys().map(String::as_str).collect())
            .unwrap_or_default();
        assert_eq!(mine_keys, theirs_keys, "{method} environment keys");
    }
}

#[test]
fn notifications_and_requests_without_a_reply_stay_silent() {
    let mut host = Host::new(&BTreeMap::new());
    host.send_json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    host.send_json(&json!({"jsonrpc": "2.0", "id": 9, "method": "notifications/initialized"}));
    host.send_json(&json!({"jsonrpc": "2.0", "id": Value::Null, "method": "no/such"}));
    host.send_json(&json!({"jsonrpc": "2.0", "method": "no/such"}));
    let reply = host.request("ping", None);
    let parsed: Value = serde_json::from_slice(&reply).expect("ping parses");
    assert_eq!(
        parsed["id"].as_i64().expect("id"),
        1,
        "the first line out is the ping's"
    );
}

#[test]
fn ids_of_every_json_type_are_echoed_like_python() {
    let mut recording = Recording::new(
        "test_mcp_native",
        "Wire.test_ids_of_every_json_type_are_echoed_like_python",
    )
    .expect("recording");
    let mut host = Host::new(&BTreeMap::new());
    for ident in [
        json!("a"),
        json!(7),
        json!(Value::Null),
        json!(1.5),
        json!("ü"),
    ] {
        let message = json!({"jsonrpc": "2.0", "id": ident, "method": "ping"});
        host.send_json(&message);
        let expected = as_bytes(
            &recording
                .reference(&py_dumps(&message), false)
                .expect("recorded"),
        );
        assert_eq!(
            host.line(Duration::from_secs(60)).expect("a reply"),
            expected
        );
    }
}

#[test]
fn tools_list_is_the_python_table_with_the_python_separators() {
    let line = {
        let mut host = Host::new(&BTreeMap::new());
        host.request("tools/list", None)
    };
    let mut recording = Recording::new(
        "test_mcp_native",
        "Wire.test_tools_list_is_the_python_table_with_the_python_separators",
    )
    .expect("recording");
    let table = recording
        .reference("tool table", false)
        .expect("tool table");
    let table_json = table.to_json_value().expect("table json");
    let envelope = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": table_json}});
    let expected = py_dumps_utf8(&envelope) + "\n";
    assert_eq!(String::from_utf8(line).expect("utf-8"), expected);
}

#[test]
fn malformed_input_gets_the_json_rpc_errors_of_the_python_server() {
    let mut host = Host::new(&BTreeMap::new());
    host.send(b"{not json\n");
    let reply: Value =
        serde_json::from_slice(&host.line(Duration::from_secs(60)).expect("a reply"))
            .expect("parses");
    assert_eq!(reply["error"]["code"].as_i64().expect("code"), -32700);
    host.send(b"[]\n");
    assert_eq!(
        host.line(Duration::from_secs(60)).expect("a reply"),
        b"{\"jsonrpc\": \"2.0\", \"id\": null, \"error\": {\"code\": -32600, \"message\": \"invalid request\"}}\n".to_vec()
    );
    host.send(b"null\n");
    let reply: Value =
        serde_json::from_slice(&host.line(Duration::from_secs(60)).expect("a reply"))
            .expect("parses");
    assert_eq!(reply["error"]["code"].as_i64().expect("code"), -32600);
    host.send(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\",\"params\":[1]}\n");
    assert_eq!(
        host.line(Duration::from_secs(60)).expect("a reply"),
        b"{\"jsonrpc\": \"2.0\", \"id\": 5, \"error\": {\"code\": -32602, \"message\": \"params must be an object\"}}\n".to_vec()
    );
    host.send(b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"nope\"}}\n");
    let reply: Value =
        serde_json::from_slice(&host.line(Duration::from_secs(60)).expect("a reply"))
            .expect("parses");
    let result = &reply["result"];
    let mut recording = Recording::new(
        "test_mcp_native",
        "Wire.test_malformed_input_gets_the_json_rpc_errors_of_the_python_server",
    )
    .expect("recording");
    let refusal = as_text(
        recording
            .reference("unknown tool", false)
            .expect("unknown tool"),
    );
    assert!(result["isError"].as_bool().expect("isError"));
    assert_eq!(
        result["content"][0]["text"].as_str().expect("text"),
        refusal
    );
    let ping = host.request("ping", None);
    let parsed: Value = serde_json::from_slice(&ping).expect("ping parses");
    assert_eq!(
        parsed["result"],
        json!({}),
        "the session survives all of it"
    );
}

#[test]
fn framed_input_gets_a_framed_reply() {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    let mut command = Command::new(binary());
    command
        .args(["mcp"])
        .current_dir(repository())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut process = command.spawn().expect("the host starts");
    let body = b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}";
    let mut framed = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    framed.extend_from_slice(body);
    process
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&framed)
        .expect("write");
    process
        .stdin
        .as_mut()
        .expect("stdin")
        .flush()
        .expect("flush");
    let reply = b"{\"jsonrpc\": \"2.0\", \"id\": 3, \"result\": {}}";
    let mut expected = format!("Content-Length: {}\r\n\r\n", reply.len()).into_bytes();
    expected.extend_from_slice(reply);
    let mut got = vec![0u8; expected.len()];
    process
        .stdout
        .as_mut()
        .expect("stdout")
        .read_exact(&mut got)
        .expect("the framed reply");
    assert_eq!(got, expected);
    drop(process.stdin.take());
    let _ = process.wait();
}

// ---- the native tools ---------------------------------------------------------------------------------------------

fn native_cases(exe: &Path) -> Vec<(String, Value)> {
    let e = exe.to_string_lossy().into_owned();
    let rows: Vec<(&str, Value)> = vec![
        ("fingerprint", json!({"exe": e})),
        ("fingerprint", json!({"exe": e, "detail": "sections"})),
        ("imports", json!({"exe": e})),
        ("imports", json!({"exe": e, "pattern": "exit", "limit": 1})),
        ("imports", json!({"exe": e, "pattern": "^nothing$"})),
        ("imports", json!({"exe": e, "limit": 1})),
        ("function", json!({"exe": e, "address": "rva:0x1004"})),
        ("function", json!({"exe": e, "address": "va:0x140001100"})),
        ("function", json!({"exe": e, "address": "0x1100"})),
        ("function", json!({"exe": e, "address": 4352})),
        ("function", json!({"exe": e, "address": "rva:0x2000"})),
        ("bytes", json!({"exe": e, "address": "rva:0x1000"})),
        (
            "bytes",
            json!({"exe": e, "address": "rva:0x1000", "size": 64}),
        ),
        ("bytes", json!({"exe": e, "address": "0x2000", "size": 5})),
        ("strings", json!({"exe": e, "pattern": "Hello|Wide"})),
        ("strings", json!({"exe": e, "pattern": "Wide", "limit": 1})),
        ("strings", json!({"exe": e, "pattern": "^[A-Z]"})),
        ("strings", json!({"exe": e, "pattern": "zzzz"})),
        ("strings", json!({"exe": e, "pattern": ""})),
        ("sigscan", json!({"exe": e, "pattern": "48 89 5C 24 ??"})),
        (
            "sigscan",
            json!({"exe": e, "pattern": "48895c24", "limit": 1}),
        ),
        ("sigscan", json!({"exe": e, "pattern": "de ad be ef"})),
        ("callers", json!({"exe": e, "address": "rva:0x1100"})),
        (
            "callers",
            json!({"exe": e, "address": "0x1100", "limit": 1}),
        ),
        ("xrefs", json!({"exe": e, "address": "rva:0x2000"})),
        (
            "xrefs",
            json!({"exe": e, "address": "rva:0x2040", "limit": 1}),
        ),
        ("xrefs", json!({"exe": e, "address": "va:0x140002000"})),
        ("imports", json!({"exe": e, "limit": 1, "cursor": 1})),
        ("imports", json!({"exe": e, "cursor": 1000})),
        (
            "strings",
            json!({"exe": e, "pattern": "Hello|Wide", "limit": 1, "cursor": 1}),
        ),
        (
            "strings",
            json!({"exe": e, "pattern": "Hello|Wide", "min_length": 12}),
        ),
        (
            "strings",
            json!({"exe": e, "pattern": "^.+$", "min_length": 1, "limit": 3}),
        ),
        (
            "sigscan",
            json!({"exe": e, "pattern": "48 89 5C 24 ??", "limit": 1}),
        ),
        (
            "sigscan",
            json!({"exe": e, "pattern": "48 89 5C 24 ??", "limit": 1, "cursor": 1}),
        ),
        (
            "callers",
            json!({"exe": e, "address": "rva:0x1100", "cursor": 1}),
        ),
        (
            "xrefs",
            json!({"exe": e, "address": "rva:0x2000", "cursor": 1}),
        ),
    ];
    rows.into_iter()
        .map(|(tool, args)| (tool.to_owned(), args))
        .collect()
}

#[test]
fn ported_tools_equal_the_python_replies() {
    let work = WorkDir::new("native").expect("workdir");
    let plain = work.path().join("plain.exe");
    build_pe(&plain, None).expect("plain");
    let versioned = work.path().join("versioned.exe");
    build_pe(&versioned, Some("9.8.7.6")).expect("versioned");
    let mut recording = Recording::new(
        "test_mcp_native",
        "NativeTools.test_ported_tools_equal_the_python_replies",
    )
    .expect("recording");
    recording
        .relocate("WORK", work.path().to_string_lossy().into_owned())
        .expect("relocate");
    let mut host = Host::new(&BTreeMap::new());
    for exe in [plain, versioned] {
        for (tool, arguments) in native_cases(&exe) {
            let expected = recorded(&mut recording, &tool, &arguments);
            let reply = host.call(&tool, Some(&arguments));
            assert!(
                !reply["isError"].as_bool().unwrap_or(false),
                "{} {}: {}",
                tool,
                arguments,
                reply["content"][0]["text"]
            );
            assert_eq!(
                reply["content"][0]["text"].as_str().expect("text"),
                expected,
                "{tool} {arguments}"
            );
        }
    }
}

#[test]
fn the_version_resource_reaches_the_header() {
    let work = WorkDir::new("native").expect("workdir");
    let versioned = work.path().join("versioned.exe");
    build_pe(&versioned, Some("9.8.7.6")).expect("versioned");
    let mut host = Host::new(&BTreeMap::new());
    let reply = host.call(
        "fingerprint",
        Some(&json!({"exe": versioned.to_string_lossy()})),
    );
    let text = reply["content"][0]["text"].as_str().expect("text");
    assert!(text.contains(" version 9.8.7.6\n"), "{text}");
    assert!(text.contains("\"file_version\": \"9.8.7.6\""), "{text}");
}

#[test]
fn system_images_match_when_present() {
    let root =
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned()))
            .join("System32");
    let names: Vec<String> = [
        "notepad.exe",
        "kernel32.dll",
        "ntdll.dll",
        "calc.exe",
        "cmd.exe",
        "user32.dll",
    ]
    .iter()
    .filter(|name| root.join(name).is_file())
    .map(|name| name.to_string())
    .collect();
    if names.is_empty() {
        eprintln!("no system images");
        return;
    }
    let mut recording = Recording::new(
        "test_mcp_native",
        "NativeTools.test_system_images_match_when_present",
    )
    .expect("recording");
    // a recording on a system image holds for its bytes only: one a Windows update changed is left out, by name
    let digests: BTreeMap<String, String> = names
        .iter()
        .map(|name| {
            let digest = sha2::Sha256::digest(std::fs::read(root.join(name)).expect("read"));
            (
                name.clone(),
                digest.iter().map(|byte| format!("{byte:02x}")).collect(),
            )
        })
        .collect();
    let recorded_digests = recording
        .reference("system images", false)
        .expect("system images");
    let changed: Vec<String> = names
        .iter()
        .filter(|name| {
            let recorded = recorded_digests
                .get(name)
                .and_then(|row| row.as_str())
                .unwrap_or("");
            recorded != digests[*name]
        })
        .cloned()
        .collect();
    if !changed.is_empty() {
        eprintln!("changed system images {changed:?} are not compared");
    }
    let names: Vec<String> = names
        .into_iter()
        .filter(|name| !changed.contains(name))
        .collect();
    if names.is_empty() {
        eprintln!("every system image changed since the recording");
        return;
    }
    let mut host = Host::new(&BTreeMap::new());
    for name in names {
        let exe = root.join(&name).to_string_lossy().into_owned();
        let header = recorded(&mut recording, "fingerprint", &json!({"exe": exe}));
        let entry = header
            .split("entry_rva ")
            .nth(1)
            .expect("entry")
            .split_whitespace()
            .next()
            .expect("entry value")
            .to_owned();
        let rows: Vec<(String, Value)> = vec![
            ("fingerprint".to_owned(), json!({"exe": exe})),
            ("imports".to_owned(), json!({"exe": exe, "limit": 200})),
            (
                "function".to_owned(),
                json!({"exe": exe, "address": format!("rva:{entry}")}),
            ),
            (
                "bytes".to_owned(),
                json!({"exe": exe, "address": format!("rva:{entry}"), "size": 48}),
            ),
            (
                "strings".to_owned(),
                json!({"exe": exe, "pattern": "Microsoft", "limit": 5}),
            ),
            (
                "strings".to_owned(),
                json!({"exe": exe, "pattern": "Microsoft", "limit": 5, "cursor": 2, "min_length": 12}),
            ),
            (
                "imports".to_owned(),
                json!({"exe": exe, "limit": 5, "cursor": 5}),
            ),
            (
                "sigscan".to_owned(),
                json!({"exe": exe, "pattern": "48 89 5C 24 ??", "limit": 5}),
            ),
            (
                "sigscan".to_owned(),
                json!({"exe": exe, "pattern": "48 89 5C 24 ??", "limit": 5, "cursor": 5}),
            ),
            (
                "callers".to_owned(),
                json!({"exe": exe, "address": format!("rva:{entry}"), "limit": 5}),
            ),
            (
                "xrefs".to_owned(),
                json!({"exe": exe, "address": format!("rva:{entry}"), "limit": 5}),
            ),
        ];
        for (tool, arguments) in rows {
            let reply = host.call(&tool, Some(&arguments));
            assert_eq!(
                reply["content"][0]["text"].as_str().expect("text"),
                recorded(&mut recording, &tool, &arguments),
                "{name} {tool}"
            );
        }
    }
}

// ---- the error paths ----------------------------------------------------------------------------------------------

#[test]
fn unported_tools_and_error_paths_equal_the_python_replies() {
    let work = WorkDir::new("delegate").expect("workdir");
    let exe = work.path().join("plain.exe");
    build_pe(&exe, None).expect("plain");
    let e = exe.to_string_lossy().into_owned();
    let calls: Vec<(&str, Value)> = vec![
        (
            "disasm",
            json!({"exe": e, "address": "rva:0x1000", "count": 4}),
        ),
        ("inspect", json!({"exe": e, "address": "rva:0x1100"})),
        ("callees", json!({"exe": e, "address": "rva:0x1000"})),
        ("fingerprint", json!({"exe": e, "detail": "exports"})),
        (
            "fingerprint",
            json!({"exe": e, "detail": "functions", "limit": 1}),
        ),
        ("disasm", json!({"exe": e, "address": "main"})),
        ("disasm", json!({"exe": e})),
        ("fingerprint", json!({})),
        (
            "strings",
            json!({"exe": e, "pattern": "x", "min_length": 0}),
        ),
        ("function", json!({"exe": e, "address": "rva:0xffffffff"})), // not in a section: a ValueError
        (
            "function",
            json!({"exe": format!("{e}.missing"), "address": "rva:0x1000"}),
        ),
        (
            "bytes",
            json!({"exe": e, "address": "rva:0x1000", "size": 0}),
        ), // limit out of range
        ("strings", json!({"exe": e, "pattern": "(?i)hello"})),
        ("strings", json!({"exe": e, "pattern": "("})),
        ("sigscan", json!({"exe": e, "pattern": "zz"})),
        (
            "evidence_list",
            json!({"db": work.path().join("evidence.db").to_string_lossy()}),
        ),
    ];
    let mut recording = Recording::new(
        "test_mcp_native",
        "ErrorPaths.test_unported_tools_and_error_paths_equal_the_python_replies",
    )
    .expect("recording");
    recording
        .relocate("WORK", work.path().to_string_lossy().into_owned())
        .expect("relocate");
    let mut host = Host::new(&BTreeMap::new());
    for (tool, arguments) in calls {
        let reply = host.call(tool, Some(&arguments));
        let key = format!("{} {}", tool, py_dumps_sorted(&arguments));
        let pair = recording
            .reference(&key, false)
            .unwrap_or_else(|error| panic!("{key}: {error}"));
        let pair = pair
            .as_tuple()
            .map(<[_]>::to_vec)
            .or_else(|| pair.as_list().map(<[_]>::to_vec))
            .expect("a pair");
        let expected = as_text(pair[0].clone());
        let succeeds = pair[1].as_bool().expect("succeeds");
        assert_eq!(
            reply["content"][0]["text"].as_str().expect("text"),
            expected,
            "{tool} {arguments}"
        );
        assert_eq!(
            reply["isError"].as_bool().unwrap_or(false),
            !succeeds,
            "{tool} {arguments}"
        );
    }
}
