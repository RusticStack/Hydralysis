//! `hydralysis mcp` serves MCP like the bare host: a refusal ends with the `next:` line agents follow (tool_golden
//! `dispatch-adb-rejected`, `bytes-size-bad`), while a command-line call prints the bare exception.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/data/tool_golden/fixtures/cc_issues_pe.exe")
        .to_string_lossy()
        .into_owned()
}

/// A command for the built host in its own work folder. `renamed` copies it there as `hydralysis-mcp.exe` first: under that old name,
/// with no arguments, it is the server (a registration kept from before the rename); `hydralysis` with no arguments prints its help.
fn isolated(name: &str, renamed: bool) -> (Command, PathBuf) {
    let work = std::env::temp_dir().join(format!("hy-mcp-refusal-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(work.join("root")).unwrap();
    let config = work.join("config.json");
    std::fs::write(&config, "{}").unwrap();
    let mut program = PathBuf::from(env!("CARGO_BIN_EXE_hydralysis"));
    if renamed {
        let copy = work.join(format!("hydralysis-mcp{}", std::env::consts::EXE_SUFFIX));
        std::fs::copy(&program, &copy).expect("the host copies");
        program = copy;
    }
    let mut command = Command::new(program);
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if key.starts_with("HYDRALYSIS_") || key.starts_with("RUSTICRE_") {
            command.env_remove(key.as_ref());
        }
    }
    command
        .env("HYDRALYSIS_ROOT", work.join("root"))
        .env("HYDRALYSIS_CONFIG", &config)
        .current_dir(&work);
    (command, work)
}

/// The text of each `tools/call` reply of an `mcp` server started with ARGS.
fn refusals(args: &[&str], calls: &[Value]) -> Vec<String> {
    let (mut command, work) = isolated(
        if args.is_empty() { "bare" } else { "mcp" },
        args.is_empty(),
    );
    let mut child = command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the host starts");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut send = |message: Value| {
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    };
    let mut read = || {
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).expect("a JSON-RPC line")
    };
    send(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "clientInfo": {"name": "refusal-test", "version": "1"}, "capabilities": {}}}),
    );
    assert!(read().get("result").is_some());
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let mut texts = Vec::new();
    for (index, params) in calls.iter().enumerate() {
        send(json!({"jsonrpc": "2.0", "id": index + 2, "method": "tools/call", "params": params}));
        let reply = read();
        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        texts.push(
            reply["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        );
    }
    drop(send);
    // end of input stops the server
    drop(stdin);
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(work);
    texts
}

#[test]
fn the_mcp_command_keeps_the_next_line_of_a_refusal() {
    let calls = [
        json!({"name": "adb", "arguments": {}}),
        json!({"name": "bytes", "arguments": {"exe": fixture(), "address": "rva:0x1000", "size": 65537}}),
    ];
    let want = [
        "ValueError: unknown tool adb\nnext: the tools are in tools/list; decompilation and analysed queries are ghidra_query, \
         for example ghidra_query target=<name> action=decompile address=<VA>",
        "ValueError: size must be 1..65536\nnext: use size=65536 at most and read the rest from the next address",
    ];
    // `hydralysis mcp` (the registered command of the single executable) and the bare host under its old name answer alike.
    assert_eq!(refusals(&["mcp"], &calls), want);
    assert_eq!(refusals(&[], &calls), want);
}

#[test]
fn a_command_line_refusal_stays_the_bare_exception() {
    let (mut command, work) = isolated("cli", false);
    let output = command
        .args([
            "bytes",
            "--exe",
            &fixture(),
            "rva:0x1000",
            "--size",
            "65537",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("the CLI runs");
    let _ = std::fs::remove_dir_all(work);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("size must be 1..65536"), "{err}");
    assert!(!err.contains("next:"), "{err}");
}
