//! `tests/test_mcp_native.py` ported: the executable's MCP server against the Python server it
//! replaced: the same wire bytes for the same requests. Python's replies are the ones recorded
//! at b8dd152 (`tests/recordings`).

use std::path::{Path, PathBuf};

use hy_test_harness::nativehost::{build_pe, Host};
use hy_test_harness::pyjson::{py_dumps, py_dumps_sorted, py_dumps_utf8};
use hy_test_harness::recordings::{RecordedValue, Recording};
use hy_test_harness::testlib::{repository, scratch};
use serde_json::{json, Value};

fn as_text(value: &RecordedValue) -> String {
    match value {
        RecordedValue::Str(text) => text.clone(),
        RecordedValue::Bytes(bytes) => String::from_utf8_lossy(bytes).to_string(),
        other => panic!("expected text, got {other:?}"),
    }
}

fn to_json(value: &RecordedValue) -> Value {
    match value {
        RecordedValue::Null => Value::Null,
        RecordedValue::Bool(value) => json!(value),
        RecordedValue::Int(value) => json!(value),
        RecordedValue::Float(value) => json!(value),
        RecordedValue::Str(text) => json!(text),
        RecordedValue::Bytes(bytes) => json!(String::from_utf8_lossy(bytes).to_string()),
        RecordedValue::List(items) | RecordedValue::Tuple(items) => {
            Value::Array(items.iter().map(to_json).collect())
        }
        RecordedValue::Dict(entries) => Value::Object(
            entries
                .iter()
                .map(|(key, item)| (as_text(key), to_json(item)))
                .collect(),
        ),
    }
}

fn as_bytes(value: &RecordedValue) -> Vec<u8> {
    match value {
        RecordedValue::Str(text) => text.as_bytes().to_vec(),
        RecordedValue::Bytes(bytes) => bytes.clone(),
        other => panic!("expected bytes, got {other:?}"),
    }
}

/// What the Python server said for the call (the text, or `Type: message` and `next:` of the
/// error it raised), recorded under the call itself.
fn recorded(recording: &mut Recording, tool: &str, arguments: &Value) -> RecordedValue {
    recording
        .reference(&format!("{tool} {}", py_dumps_sorted(arguments)), false)
        .expect("recorded")
}

macro_rules! host_or_skip {
    () => {{
        if hy_test_harness::host::exe_path().is_none() {
            eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
            return;
        }
    }};
}

// ---- CatalogFile -----------------------------------------------------------------------------------

#[test]
fn catalog_epoch_and_budget_are_unchanged() {
    let data: Value = serde_json::from_str(
        &std::fs::read_to_string(repository().join("rust/crates/hydralysis-mcp/catalog.json")).unwrap(),
    )
    .unwrap();
    let mut recording = Recording::new(
        "test_mcp_native",
        "CatalogFile.test_catalog_epoch_and_budget_are_unchanged",
    )
    .expect("recording");
    let reference = recording
        .reference("epoch and hash", false)
        .expect("epoch and hash");
    let tuple = reference.as_tuple().expect("a tuple");
    let epoch = match &tuple[0] {
        RecordedValue::Int(value) => *value,
        other => panic!("epoch is an int: {other:?}"),
    };
    assert_eq!(
        (
            data["epoch"].as_i64().unwrap(),
            data["hash"].as_str().unwrap()
        ),
        (epoch, tuple[1].as_str().unwrap())
    );
    // python: len(json.dumps(data["tools"]).encode()) — the catalog is pure ASCII, so the
    // ensure_ascii flavors agree
    assert!(
        py_dumps(&data["tools"]).len() < 13312,
        "{}",
        py_dumps(&data["tools"]).len()
    );
}

// ---- Wire ------------------------------------------------------------------------------------------

fn apart(raw: &[u8]) -> (Vec<u8>, Option<Value>) {
    // An `initialize` reply as its bytes with the environment report (the last item of `_meta`)
    // taken out, and that report.
    let pattern =
        regex::bytes::Regex::new(r#""hydralysis/environment": (\{.*\})(\}\}\}\n)$"#).unwrap();
    let Some(found) = pattern.captures(raw) else {
        return (raw.to_vec(), None);
    };
    let report: Value = serde_json::from_slice(&found[1]).unwrap();
    let mut out = raw[..found.get(1).unwrap().start()].to_vec();
    out.extend_from_slice(b"<ENVIRONMENT>");
    out.extend_from_slice(&found[2]);
    (out, Some(report))
}

fn control_cases() -> Vec<(&'static str, Option<Value>)> {
    vec![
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
    ]
}

#[test]
fn control_messages_are_byte_identical_to_the_python_server() {
    host_or_skip!();
    let scratch = scratch();
    let root = scratch.path().join("data").to_string_lossy().to_string();
    let config = scratch
        .path()
        .join("config.json")
        .to_string_lossy()
        .to_string();
    let mut recording = Recording::new(
        "test_mcp_native",
        "Wire.test_control_messages_are_byte_identical_to_the_python_server",
    )
    .expect("recording");
    recording
        .relocate("HYDRALYSIS_ROOT", &root)
        .expect("relocate");
    recording
        .relocate("HYDRALYSIS_CONFIG", &config)
        .expect("relocate");
    let env = vec![
        ("HYDRALYSIS_ROOT".to_owned(), root),
        ("HYDRALYSIS_CONFIG".to_owned(), config),
    ];
    let mut host = Host::new(&env).expect("host");
    for (method, params) in control_cases() {
        let mut message = json!({"jsonrpc": "2.0", "id": 1, "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        host.send_json(&message);
        let mine = apart(
            &host
                .line(std::time::Duration::from_secs(60))
                .expect("a reply line"),
        );
        let reference = recording
            .reference(&py_dumps(&message), false)
            .expect("reference");
        let theirs = apart(&as_bytes(&reference));
        assert_eq!(mine.0, theirs.0, "{method}");
        // the environment describes the machine and the data root of the run: the same report,
        // not the same machine
        assert_eq!(
            mine.1
                .as_ref()
                .and_then(|report| report.as_object())
                .map(|map| map.keys().collect::<Vec<_>>()),
            theirs
                .1
                .as_ref()
                .and_then(|report| report.as_object())
                .map(|map| map.keys().collect::<Vec<_>>()),
            "{method}"
        );
    }
}

#[test]
fn notifications_and_requests_without_a_reply_stay_silent() {
    host_or_skip!();
    let mut host = Host::new(&[]).expect("host");
    host.send_json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    host.send_json(&json!({"jsonrpc": "2.0", "id": 9, "method": "notifications/initialized"}));
    host.send_json(&json!({"jsonrpc": "2.0", "id": null, "method": "no/such"}));
    host.send_json(&json!({"jsonrpc": "2.0", "method": "no/such"}));
    let reply = host
        .request("ping", None, std::time::Duration::from_secs(60))
        .expect("ping reply");
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["id"], json!(1)); // the first line out is the ping's
}

#[test]
fn ids_of_every_json_type_are_echoed_like_python() {
    host_or_skip!();
    let mut recording = Recording::new(
        "test_mcp_native",
        "Wire.test_ids_of_every_json_type_are_echoed_like_python",
    )
    .expect("recording");
    let mut host = Host::new(&[]).expect("host");
    for ident in [json!("a"), json!(7), json!(null), json!(1.5), json!("ü")] {
        let message = json!({"jsonrpc": "2.0", "id": ident, "method": "ping"});
        host.send_json(&message);
        let reference = recording
            .reference(&py_dumps(&message), false)
            .expect("reference");
        assert_eq!(
            host.line(std::time::Duration::from_secs(60))
                .expect("a reply line"),
            as_bytes(&reference),
            "{ident}"
        );
    }
}

#[test]
fn tools_list_is_the_python_table_with_the_python_separators() {
    host_or_skip!();
    let mut host = Host::new(&[]).expect("host");
    let line = host
        .request("tools/list", None, std::time::Duration::from_secs(60))
        .expect("a reply");
    let mut recording = Recording::new(
        "test_mcp_native",
        "Wire.test_tools_list_is_the_python_table_with_the_python_separators",
    )
    .expect("recording");
    let table = recording
        .reference("tool table", false)
        .expect("tool table");
    let table = to_json(&table);
    let expected = py_dumps_utf8(&json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": table}}));
    assert_eq!(String::from_utf8_lossy(&line), format!("{expected}\n"));
}

#[test]
fn malformed_input_gets_the_json_rpc_errors_of_the_python_server() {
    host_or_skip!();
    let mut recording = Recording::new(
        "test_mcp_native",
        "Wire.test_malformed_input_gets_the_json_rpc_errors_of_the_python_server",
    )
    .expect("recording");
    let mut host = Host::new(&[]).expect("host");
    host.send(b"{not json\n");
    let line = host
        .line(std::time::Duration::from_secs(60))
        .expect("a reply");
    assert_eq!(
        serde_json::from_slice::<Value>(&line).unwrap()["error"]["code"],
        json!(-32700)
    );
    host.send(b"[]\n");
    assert_eq!(
        host.line(std::time::Duration::from_secs(60)).expect("a reply"),
        b"{\"jsonrpc\": \"2.0\", \"id\": null, \"error\": {\"code\": -32600, \"message\": \"invalid request\"}}\n".to_vec()
    );
    host.send(b"null\n");
    let line = host
        .line(std::time::Duration::from_secs(60))
        .expect("a reply");
    assert_eq!(
        serde_json::from_slice::<Value>(&line).unwrap()["error"]["code"],
        json!(-32600)
    );
    host.send(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\",\"params\":[1]}\n");
    assert_eq!(
        host.line(std::time::Duration::from_secs(60)).expect("a reply"),
        b"{\"jsonrpc\": \"2.0\", \"id\": 5, \"error\": {\"code\": -32602, \"message\": \"params must be an object\"}}\n".to_vec()
    );
    host.send(b"{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"nope\"}}\n");
    let line = host
        .line(std::time::Duration::from_secs(60))
        .expect("a reply");
    let reply = serde_json::from_slice::<Value>(&line).unwrap();
    let reference = recording
        .reference("unknown tool", false)
        .expect("unknown tool");
    assert_eq!(
        (
            reply["result"]["isError"].as_bool().unwrap(),
            reply["result"]["content"][0]["text"].as_str().unwrap()
        ),
        (true, as_text(&reference).as_str())
    );
    // the session survives all of it
    let ping = host
        .request("ping", None, std::time::Duration::from_secs(60))
        .expect("ping reply");
    assert_eq!(
        serde_json::from_slice::<Value>(&ping).unwrap()["result"],
        json!({})
    );
}

#[test]
fn framed_input_gets_a_framed_reply() {
    if hy_test_harness::host::exe_path().is_none() {
        eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
        return;
    }
    let exe = hy_test_harness::host::exe_path().unwrap();
    let mut process = std::process::Command::new(exe)
        .arg("mcp")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .current_dir(repository())
        .spawn()
        .unwrap();
    let body = b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}";
    use std::io::Write;
    let mut stdin = process.stdin.take().unwrap();
    stdin
        .write_all(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes())
        .unwrap();
    stdin.write_all(body).unwrap();
    stdin.flush().unwrap();
    let reply = b"{\"jsonrpc\": \"2.0\", \"id\": 3, \"result\": {}}";
    let mut expected = format!("Content-Length: {}\r\n\r\n", reply.len()).into_bytes();
    expected.extend_from_slice(reply);
    use std::io::Read;
    let mut got = vec![0u8; expected.len()];
    let mut stdout = process.stdout.take().unwrap();
    stdout.read_exact(&mut got).unwrap();
    assert_eq!(got, expected);
    drop(stdin);
    let _ = process.wait();
}

// ---- NativeTools -----------------------------------------------------------------------------------

fn tool_cases(exe: &Path) -> Vec<(&'static str, Value)> {
    let e = exe.to_string_lossy().to_string();
    vec![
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
    ]
}

fn build_pair(scratch_path: &Path) -> (PathBuf, PathBuf) {
    let plain = scratch_path.join("plain.exe");
    build_pe(&plain, None);
    let versioned = scratch_path.join("versioned.exe");
    build_pe(&versioned, Some("9.8.7.6"));
    (plain, versioned)
}

#[test]
fn ported_tools_equal_the_python_replies() {
    host_or_skip!();
    let scratch = scratch();
    let (plain, versioned) = build_pair(scratch.path());
    let mut recording = Recording::new(
        "test_mcp_native",
        "NativeTools.test_ported_tools_equal_the_python_replies",
    )
    .expect("recording");
    recording
        .relocate("WORK", scratch.path().to_string_lossy())
        .expect("relocate");
    let mut host = Host::new(&[]).expect("host");
    for exe in [plain, versioned] {
        for (tool, arguments) in tool_cases(&exe) {
            let expected = recorded(&mut recording, tool, &arguments);
            let reply = host.call(tool, Some(arguments.clone()));
            assert!(
                !reply["isError"].as_bool().unwrap_or(false),
                "{}",
                reply["content"][0]["text"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(200)
                    .collect::<String>()
            );
            assert_eq!(
                reply["content"][0]["text"].as_str().unwrap_or(""),
                as_text(&expected),
                "{tool} {arguments}"
            );
        }
    }
}

#[test]
fn the_version_resource_reaches_the_header() {
    host_or_skip!();
    let scratch = scratch();
    let (_plain, versioned) = build_pair(scratch.path());
    let mut host = Host::new(&[]).expect("host");
    let reply = host.call(
        "fingerprint",
        Some(json!({"exe": versioned.to_string_lossy()})),
    );
    let text = reply["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains(" version 9.8.7.6\n"), "{text}");
    assert!(text.contains("\"file_version\": \"9.8.7.6\""), "{text}");
}

#[test]
fn system_images_match_when_present() {
    host_or_skip!();
    if !cfg!(windows) {
        eprintln!("no system images on this host; skipping");
        return;
    }
    let root =
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned()))
            .join("System32");
    let names: Vec<&str> = [
        "notepad.exe",
        "kernel32.dll",
        "ntdll.dll",
        "calc.exe",
        "cmd.exe",
        "user32.dll",
    ]
    .into_iter()
    .filter(|name| root.join(name).is_file())
    .collect();
    if names.is_empty() {
        eprintln!("no system images; skipping");
        return;
    }
    let scratch = scratch();
    let mut recording = Recording::new(
        "test_mcp_native",
        "NativeTools.test_system_images_match_when_present",
    )
    .expect("recording");
    recording
        .relocate("WORK", scratch.path().to_string_lossy())
        .expect("relocate");
    // a recording on a system image holds for its bytes only: one a Windows update changed is
    // left out, by name
    let recorded_digests = recording
        .reference("system images", false)
        .expect("system images");
    let recorded_digests = recorded_digests.as_dict().expect("a dict");
    let mut host = Host::new(&[]).expect("host");
    for name in names {
        let digest = hy_test_harness::views::sha256_hex(&std::fs::read(root.join(name)).unwrap());
        let matches_record = recorded_digests.iter().any(|(key, value)| {
            key.as_str() == Some(name) && value.as_str() == Some(digest.as_str())
        });
        if !matches_record {
            eprintln!("changed system image {name} is not compared");
            continue;
        }
        let exe = root.join(name).to_string_lossy().to_string();
        let header = as_text(&recorded(
            &mut recording,
            "fingerprint",
            &json!({"exe": exe}),
        ));
        let entry = header
            .split("entry_rva ")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned();
        let cases: Vec<(&str, Value)> = vec![
            ("fingerprint", json!({"exe": exe})),
            ("imports", json!({"exe": exe, "limit": 200})),
            (
                "function",
                json!({"exe": exe, "address": format!("rva:{entry}")}),
            ),
            (
                "bytes",
                json!({"exe": exe, "address": format!("rva:{entry}"), "size": 48}),
            ),
            (
                "strings",
                json!({"exe": exe, "pattern": "Microsoft", "limit": 5}),
            ),
            (
                "strings",
                json!({"exe": exe, "pattern": "Microsoft", "limit": 5, "cursor": 2, "min_length": 12}),
            ),
            ("imports", json!({"exe": exe, "limit": 5, "cursor": 5})),
            (
                "sigscan",
                json!({"exe": exe, "pattern": "48 89 5C 24 ??", "limit": 5}),
            ),
            (
                "sigscan",
                json!({"exe": exe, "pattern": "48 89 5C 24 ??", "limit": 5, "cursor": 5}),
            ),
            (
                "callers",
                json!({"exe": exe, "address": format!("rva:{entry}"), "limit": 5}),
            ),
            (
                "xrefs",
                json!({"exe": exe, "address": format!("rva:{entry}"), "limit": 5}),
            ),
        ];
        for (tool, arguments) in cases {
            let expected = recorded(&mut recording, tool, &arguments);
            let reply = host.call(tool, Some(arguments.clone()));
            assert_eq!(
                reply["content"][0]["text"].as_str().unwrap_or(""),
                as_text(&expected),
                "{name} {tool}"
            );
        }
    }
}

// ---- ErrorPaths ------------------------------------------------------------------------------------

#[test]
fn unported_tools_and_error_paths_equal_the_python_replies() {
    host_or_skip!();
    let scratch = scratch();
    let exe = scratch.path().join("plain.exe");
    build_pe(&exe, None);
    let e = exe.to_string_lossy().to_string();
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
            json!({"db": scratch.path().join("evidence.db").to_string_lossy()}),
        ),
    ];
    let mut recording = Recording::new(
        "test_mcp_native",
        "ErrorPaths.test_unported_tools_and_error_paths_equal_the_python_replies",
    )
    .expect("recording");
    recording
        .relocate("WORK", scratch.path().to_string_lossy())
        .expect("relocate");
    let mut host = Host::new(&[]).expect("host");
    for (tool, arguments) in calls {
        let reply = host.call(tool, Some(arguments.clone()));
        let reference = recording
            .reference(&format!("{tool} {}", py_dumps_sorted(&arguments)), false)
            .expect("reference");
        let tuple = reference.as_tuple().expect("a (expected, succeeds) tuple");
        let expected = as_text(&tuple[0]);
        let succeeds = tuple[1].as_bool().unwrap();
        assert_eq!(
            reply["content"][0]["text"].as_str().unwrap_or(""),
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

// ---- Lanes -----------------------------------------------------------------------------------------

/// The CPU count the server inherits, following the Python implementation's lane sizing.
fn granted_cpus() -> u64 {
    if let Ok(override_) = std::env::var("PYTHON_CPU_COUNT") {
        if let Ok(count) = override_.parse::<u64>() {
            if count > 0 {
                return count;
            }
        }
    }
    std::thread::available_parallelism()
        .map(|count| count.get() as u64)
        .unwrap_or(1)
        .max(1)
}

fn fast_lane_limit() -> u64 {
    let fast = granted_cpus().clamp(4, 16);
    (2 * fast).max(8)
}

fn lane_env(scratch_path: &Path) -> Vec<(String, String)> {
    std::fs::write(scratch_path.join("config.json"), "{}").unwrap();
    vec![
        (
            "HYDRALYSIS_ROOT".to_owned(),
            scratch_path.join("data").to_string_lossy().to_string(),
        ),
        (
            "HYDRALYSIS_CONFIG".to_owned(),
            scratch_path
                .join("config.json")
                .to_string_lossy()
                .to_string(),
        ),
    ]
}

fn claim(db: &str, ident: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": ident, "method": "tools/call",
           "params": {"name": "evidence_add", "arguments": {"db": db, "game": "g", "build": "b", "kind": "function",
                                                            "name": format!("n{ident}"), "note": "x", "source": "s"}}})
}

/// The ledger, created and then held exclusively until the returned connection commits.
fn held(db: &str, scratch_path: &Path) -> rusqlite::Connection {
    let env = lane_env(scratch_path);
    {
        let mut host = Host::new(&env).expect("host");
        let arguments = claim(db, 1);
        let reply = host.call(
            "evidence_add",
            Some(arguments["params"]["arguments"].clone()),
        );
        assert!(!reply["isError"].as_bool().unwrap_or(false), "{reply}");
    }
    let holder = rusqlite::Connection::open(db).unwrap();
    holder.execute_batch("BEGIN EXCLUSIVE").unwrap();
    holder
}

#[test]
fn no_call_starts_a_worker() {
    host_or_skip!();
    // The calls a Python worker used to answer: each is answered, and the server starts no
    // process for any of them.
    let scratch = scratch();
    let exe = scratch.path().join("plain.exe");
    build_pe(&exe, None);
    let e = exe.to_string_lossy().to_string();
    let calls: Vec<(&str, Value)> = vec![
        ("ghidra_run", json!({"target": "nope", "script": "S"})),
        (
            "ghidra_query",
            json!({"target": "nope", "action": "decompile", "address": "rva:0x1000"}),
        ),
        (
            "ghidra_query",
            json!({"target": "nope", "action": "export"}),
        ),
        ("runtime", json!({"action": "status"})),
        ("runtime", json!({})),
        ("trace", json!({"action": "status", "session": "nope"})),
        ("backend", json!({})),
        (
            "backend",
            json!({"action": "help", "options": {"topic": 3}}),
        ),
        ("job", json!({})),
        ("prepare", json!({"action": "plan", "exe": e})),
        ("disasm", json!({"exe": e, "address": "hash:0x12"})),
        (
            "imports",
            json!({"exe": e, "cursor": (2u128.pow(80)).to_string()}),
        ),
        (
            "prologue",
            json!({"exe": e, "address": "rva:0x1000", "expect": "48", "session": "nope"}),
        ),
    ];
    let env = lane_env(scratch.path());
    let mut host = Host::new(&env).expect("host");
    let initialize = host
        .request("initialize", None, std::time::Duration::from_secs(60))
        .expect("initialize");
    let initialize: Value = serde_json::from_slice(&initialize).unwrap();
    assert!(
        initialize["result"]["_meta"]
            .as_object()
            .is_some_and(|meta| meta.contains_key("hydralysis/environment")),
        "{initialize}"
    );
    for (tool, arguments) in &calls {
        let reply = host.call(tool, Some(arguments.clone()));
        assert!(reply.get("content").is_some(), "{tool}");
    }
    assert!(hy_test_harness::processes::children_of(host.pid()).is_empty());
}

#[test]
fn cancelled_calls_are_not_answered() {
    host_or_skip!();
    let scratch = scratch();
    let db = scratch
        .path()
        .join("ledger.db")
        .to_string_lossy()
        .to_string();
    let holder = held(&db, scratch.path());
    let env = lane_env(scratch.path());
    let mut host = Host::new(&env).expect("host");
    host.send_json(&claim(&db, 41));
    std::thread::sleep(std::time::Duration::from_millis(500));
    host.send_json(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 41, "reason": "test"}}));
    let reply = host
        .request("ping", None, std::time::Duration::from_secs(60))
        .expect("ping reply");
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["id"], json!(host.counter)); // the next line is the ping, not 41
    holder.execute_batch("COMMIT").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    // no line for 41 arrived even after the ledger was released: python's `host.lines.empty()`
    assert!(
        host.line(std::time::Duration::from_millis(100)).is_none(),
        "a cancelled call was answered"
    );
}

#[test]
fn a_full_lane_answers_server_busy_with_the_retry_hint() {
    host_or_skip!();
    let scratch = scratch();
    let db = scratch
        .path()
        .join("ledger.db")
        .to_string_lossy()
        .to_string();
    let holder = held(&db, scratch.path());
    // Lane capacity is sized from the CPUs granted to this process, so the frozen 16-CPU
    // recording cannot be replayed literally on a smaller runner. The formula itself is fixed by
    // the Python implementation.
    let limit = fast_lane_limit();
    let retry_ms = 2000;
    let env = lane_env(scratch.path());
    let mut host = Host::new(&env).expect("host");
    for number in 0..limit {
        host.send_json(&claim(&db, 100 + number));
    }
    host.send_json(&claim(&db, 200));
    let line = host
        .line(std::time::Duration::from_secs(60))
        .expect("the busy reply");
    let reply: Value = serde_json::from_slice(&line).unwrap();
    assert_eq!(reply["id"], json!(200));
    assert!(reply["result"]["isError"].as_bool().unwrap());
    assert_eq!(
        reply["result"]["structuredContent"],
        json!({"error": "busy", "lane": "fast", "outstanding": limit, "retryAfterMs": retry_ms})
    );
    assert!(
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains(&format!("retryAfterMs={retry_ms}")),
        "{reply}"
    );
    // the engine lane is separate: an engine tool is still answered
    let reply = host.call("job", Some(json!({})));
    assert!(reply.get("content").is_some(), "{reply}");
    holder.execute_batch("COMMIT").unwrap();
    let mut answered: Vec<u64> = (0..limit)
        .map(|_| {
            let line = host
                .line(std::time::Duration::from_secs(60))
                .expect("an answer");
            serde_json::from_slice::<Value>(&line).unwrap()["id"]
                .as_u64()
                .unwrap()
        })
        .collect();
    answered.sort_unstable();
    assert_eq!(answered, (100..100 + limit).collect::<Vec<u64>>());
}
