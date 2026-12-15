//! Stdio JSON-RPC client for driving `hydralysis.exe mcp` (and generic line-oriented pipes).
//!
//! Ported from `Pipe` / `INITIALIZE` / `request_line` in `tests/test_mcp_differential.py`
//! and `Host` / `Refused` in `tests/engine_world.py`.

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;
use wait_timeout::ChildExt;

/// The MCP `initialize` request sent by differential and integration suites, newline-terminated:
/// the server reads line-delimited JSON and a line that never ends is never answered.
pub const INITIALIZE: &[u8] =
    br#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"difftest/1"}}}
"#;

/// The executable the suites drive, exactly as `tests/testlib.py`'s `exe_path`:
/// HYDRALYSIS_MCP_BIN when it names a file, else the release build, else the dev build.
/// (The debug binary `CARGO_BIN_EXE` points at is far too slow to answer pipe requests
/// in time; Python never used it either.)
pub fn exe_path() -> Option<std::path::PathBuf> {
    if let Ok(explicit) = std::env::var("HYDRALYSIS_MCP_BIN")
        && std::path::Path::new(&explicit).is_file()
    {
        return Some(std::path::PathBuf::from(explicit));
    }
    let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    [repository.join("target/release/hydralysis.exe"), repository.join("target/dev-bin/hydralysis.exe")]
        .into_iter()
        .find(|candidate| candidate.is_file())
}

/// Formats a single JSON-RPC `tools/call` request line terminated by `\n`.
pub fn request_line(id: i64, tool: &str, arguments: Option<&Value>, omit_arguments: bool) -> Vec<u8> {
    let mut params = Map::new();
    params.insert("name".into(), Value::String(tool.to_owned()));
    if !omit_arguments {
        params.insert("arguments".into(), arguments.cloned().unwrap_or(Value::Null));
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": params,
    });
    // Python's json.dumps default separators, not serde_json's compact form: the line is
    // byte-identical to what the deleted test sent.
    let mut bytes = crate::pyjson::py_dumps(&body).into_bytes();
    bytes.push(b'\n');
    bytes
}

/// A tool answer with `isError: true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub message: String,
}

impl Refused {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }

    /// Parses the embedded JSON object payload if the refusal text carries one.
    pub fn payload(&self) -> Option<Value> {
        let start = self.message.find('{')?;
        serde_json::from_str(&self.message[start..]).ok()
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

#[derive(Debug)]
pub enum HostError {
    Refused(Refused),
    Io(String),
    Protocol(String),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refused) => write!(f, "{refused}"),
            Self::Io(message) | Self::Protocol(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for HostError {}

/// A child process on stdin/stdout pipes with a background line reader so calls can time out.
pub struct Pipe {
    process: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Option<Vec<u8>>>,
}

impl Pipe {
    /// Spawns `command` with explicit `env` (replacing the inherited environment when `clear_env` is true).
    pub fn spawn(program: &Path, args: &[&str], env: Option<&BTreeMap<OsString, OsString>>, cwd: &Path) -> Result<Self, String> {
        let mut command = Command::new(program);
        command.args(args).current_dir(cwd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        if let Some(vars) = env {
            command.env_clear();
            for (key, value) in vars {
                command.env(key, value);
            }
        }
        let mut process = command.spawn().map_err(|error| format!("cannot start {}: {error}", program.display()))?;
        let stdin = process.stdin.take().ok_or("child process has no stdin")?;
        let stdout = process.stdout.take().ok_or("child process has no stdout")?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut buf = Vec::new();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = tx.send(None);
                        break;
                    }
                    Ok(_) => {
                        if tx.send(Some(buf)).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Self { process, stdin: Some(stdin), lines: rx })
    }

    pub fn pid(&self) -> u32 {
        self.process.id()
    }

    /// Writes `raw` to stdin and waits up to `timeout` for one `\n`-terminated stdout line.
    pub fn ask(&mut self, raw: &[u8], timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        let stdin = self.stdin.as_mut().ok_or("pipe stdin is already closed")?;
        stdin.write_all(raw).map_err(|error| format!("write to child stdin failed: {error}"))?;
        stdin.flush().map_err(|error| format!("flush of child stdin failed: {error}"))?;
        match self.lines.recv_timeout(timeout) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => Err(format!("child did not answer within {} ms", timeout.as_millis())),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    /// Writes `raw` to stdin without waiting for a reply.
    pub fn write(&mut self, raw: &[u8]) -> Result<(), String> {
        let stdin = self.stdin.as_mut().ok_or("pipe stdin is already closed")?;
        stdin.write_all(raw).map_err(|error| format!("write to child stdin failed: {error}"))?;
        stdin.flush().map_err(|error| format!("flush of child stdin failed: {error}"))
    }

    /// Reads one `\n`-terminated stdout line, waiting up to `timeout`.
    pub fn read_line(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        match self.lines.recv_timeout(timeout) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => Err(format!("child did not answer within {} ms", timeout.as_millis())),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    /// Closes stdin and waits up to 30 seconds for exit before killing the child.
    pub fn close(&mut self) {
        self.stdin.take();
        match self.process.wait_timeout(Duration::from_secs(30)) {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.process.kill();
                let _ = self.process.wait();
            }
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.close();
    }
}

/// One `hydralysis.exe mcp` session, as one agent sees it.
pub struct Host {
    server: Pipe,
    next_id: i64,
}

impl Host {
    pub fn start(exe: &Path, env: Option<&BTreeMap<OsString, OsString>>, cwd: &Path) -> Result<Self, HostError> {
        let mut server = Pipe::spawn(exe, &["mcp"], env, cwd).map_err(HostError::Io)?;
        let mut init = Vec::with_capacity(INITIALIZE.len() + 1);
        init.extend_from_slice(INITIALIZE);
        init.push(b'\n');
        let reply = server
            .ask(&init, Duration::from_secs(120))
            .map_err(HostError::Io)?
            .ok_or_else(|| HostError::Protocol("the server closed during initialize".into()))?;
        let parsed: Value =
            serde_json::from_slice(&reply).map_err(|error| HostError::Protocol(format!("invalid initialize JSON: {error}")))?;
        if parsed.get("result").is_none() {
            return Err(HostError::Protocol(format!("initialize returned no result: {parsed}")));
        }
        Ok(Self { server, next_id: 1 })
    }

    pub fn pid(&self) -> u32 {
        self.server.pid()
    }

    /// Calls `tools/call` for `name` and returns the first content block's text, or [`HostError::Refused`].
    pub fn tool(&mut self, name: &str, arguments: &Value, timeout: Duration) -> Result<String, HostError> {
        self.next_id += 1;
        let line = request_line(self.next_id, name, Some(arguments), false);
        let reply =
            self.server.ask(&line, timeout).map_err(HostError::Io)?.ok_or_else(|| HostError::Protocol("the server closed".into()))?;
        let envelope: Value =
            serde_json::from_slice(&reply).map_err(|error| HostError::Protocol(format!("invalid JSON-RPC reply: {error}")))?;
        let result = envelope.get("result").ok_or_else(|| HostError::Protocol(format!("reply has no result: {envelope}")))?;
        let text = result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str)
            .ok_or_else(|| HostError::Protocol(format!("reply has no text content: {result}")))?
            .to_owned();
        if result.get("isError").and_then(Value::as_bool).unwrap_or(false) {
            return Err(HostError::Refused(Refused::new(text)));
        }
        Ok(text)
    }

    /// Calls [`Host::tool`] and parses the returned text as JSON.
    pub fn record(&mut self, name: &str, arguments: &Value, timeout: Duration) -> Result<Value, HostError> {
        let text = self.tool(name, arguments, timeout)?;
        serde_json::from_str(&text).map_err(|_| {
            let preview: String = text.chars().take(1500).collect();
            HostError::Protocol(format!("not a record: {preview}"))
        })
    }

    pub fn close(&mut self) {
        self.server.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_line_formats_with_and_without_arguments() {
        let with_args = request_line(101, "bytes", Some(&json!({"exe": "a.exe"})), false);
        assert!(with_args.ends_with(b"\n"));
        let parsed: Value = serde_json::from_slice(&with_args).expect("valid json");
        assert_eq!(parsed["id"], 101);
        assert_eq!(parsed["method"], "tools/call");
        assert_eq!(parsed["params"]["name"], "bytes");
        assert_eq!(parsed["params"]["arguments"]["exe"], "a.exe");

        let omitted = request_line(102, "bytes", None, true);
        let parsed_omitted: Value = serde_json::from_slice(&omitted).expect("valid json");
        assert!(parsed_omitted["params"].get("arguments").is_none());
    }

    #[test]
    fn refused_extracts_embedded_json_payload() {
        let refused = Refused::new("RuntimeError: {\"error_kind\": \"not_found\", \"detail\": \"missing\"}\nnext: try again");
        assert!(refused.payload().is_none(), "trailing text after brace is not pure JSON");
        let clean = Refused::new("RuntimeError: {\"error_kind\": \"not_found\"}");
        assert_eq!(clean.payload().unwrap()["error_kind"], "not_found");
    }

    #[cfg(unix)]
    #[test]
    fn pipe_round_trips_lines_and_closes_cleanly() {
        let mut pipe = Pipe::spawn(Path::new("/bin/cat"), &[], None, Path::new("/tmp")).expect("spawn cat");
        let reply = pipe.ask(b"hello world\n", Duration::from_secs(5)).expect("ask");
        assert_eq!(reply.as_deref(), Some(b"hello world\n".as_slice()));
        pipe.close();
    }
}
