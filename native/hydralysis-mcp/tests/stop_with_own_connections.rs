//! `backend action=stop` stops the engine while this host still holds its own connections to it (tool_golden's closing
//! stop): Python's `Engine.stop` closes its pool first, and so must the host, or the engine refuses with "N other client(s)
//! are connected" and the JVM is left running.
//!
//! Live: needs the released engine in `HYDRALYSIS_INTEGRATION_ENGINE`, its client in `HYDRALYSIS_INTEGRATION_CLIENT` (the
//! release's `ghidra_session.py`) and a JDK in `HYDRALYSIS_INTEGRATION_JAVA` or `JAVA_HOME`; without the engine the test
//! passes without running and says so.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

#[test]
fn a_stop_is_not_refused_for_the_hosts_own_connections() {
    let Some(engine) =
        std::env::var_os("HYDRALYSIS_INTEGRATION_ENGINE").filter(|value| !value.is_empty())
    else {
        eprintln!("skipped: HYDRALYSIS_INTEGRATION_ENGINE is not set");
        return;
    };
    let work = tempfile_dir();
    let root = work.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let mut config = json!({"hydra_dir": engine.to_string_lossy()});
    if let Some(java) =
        std::env::var_os("HYDRALYSIS_INTEGRATION_JAVA").filter(|value| !value.is_empty())
    {
        config["java_home"] = json!(java.to_string_lossy());
    }
    if let Some(client) =
        std::env::var_os("HYDRALYSIS_INTEGRATION_CLIENT").filter(|value| !value.is_empty())
    {
        config["hydra_client"] = json!(client.to_string_lossy());
    }
    let config_path = work.join("config.json");
    std::fs::write(&config_path, config.to_string()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_hydralysis-mcp"));
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if key.starts_with("HYDRALYSIS_") || key.starts_with("RUSTICRE_") {
            command.env_remove(key.as_ref());
        }
    }
    command.env_remove("GHIDRA_INSTALL_DIR");
    let mut child = command
        .arg("mcp")
        .env("HYDRALYSIS_ROOT", &root)
        .env("HYDRALYSIS_CONFIG", &config_path)
        .current_dir(&work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the host starts");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut next = 0;
    let mut call = |method: &str, params: Value| -> Value {
        next += 1;
        let message = json!({"jsonrpc": "2.0", "id": next, "method": method, "params": params});
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("a JSON-RPC line")
    };
    call(
        "initialize",
        json!({"protocolVersion": "2025-11-25", "clientInfo": {"name": "stop-test", "version": "1"}, "capabilities": {}}),
    );
    // `trace status` starts the engine and keeps the host's trace connection open.
    let status = call(
        "tools/call",
        json!({"name": "trace", "arguments": {"action": "status"}}),
    );
    assert_ne!(status["result"]["isError"], json!(true), "{status}");
    let stop = call(
        "tools/call",
        json!({"name": "backend", "arguments": {"action": "stop"}}),
    );
    let text = stop["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if stop["result"]["isError"] == json!(true) {
        // never leave the JVM of a failed run behind
        call(
            "tools/call",
            json!({"name": "backend", "arguments": {"action": "stop", "force": true}}),
        );
    }
    drop(call);
    drop(stdin);
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&work);
    let stopped: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    assert_eq!(stopped, json!({"stopped": true}), "{text}");
}

fn tempfile_dir() -> std::path::PathBuf {
    let work = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("stop-own-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    work
}
