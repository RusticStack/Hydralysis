//! A client of the engine's own wire protocol: the endpoint file under `<root>/hydra/state` names host, port and token;
//! one JSON line per message, a `hello` with the token first, then commands answered by matching `id`. The fake wire
//! daemon (`fakewire`) is the other end of the same protocol. Its users need a real engine and skip without one.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};

/// A refusal the daemon answered, with its `code`.
#[derive(Debug)]
pub struct SessionError {
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for SessionError {}

/// One connection to the running daemon. It starts none: connecting when nothing answers is an error.
pub struct SocketSession {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    next: u64,
    /// The hello answer: the engine's capabilities and the protocol it speaks. The engine lists its capabilities only to a client
    /// that says it speaks protocol 3.
    pub hello: Value,
}

impl SocketSession {
    pub fn connect(endpoint_file: &Path, client: &str, harness: &str) -> Result<Self, SessionError> {
        let endpoint = serde_json::from_str::<Value>(
            &std::fs::read_to_string(endpoint_file)
                .map_err(|error| SessionError { code: "no_endpoint".to_string(), message: error.to_string() })?,
        )
        .unwrap_or(json!({}));
        let host = endpoint["host"].as_str().unwrap_or("127.0.0.1").to_string();
        let port = endpoint["port"].as_u64().unwrap_or(0) as u16;
        let token = endpoint["token"].as_str().unwrap_or("").to_string();
        let writer = TcpStream::connect((host.as_str(), port))
            .map_err(|error| SessionError { code: "connect".to_string(), message: error.to_string() })?;
        let reader =
            BufReader::new(writer.try_clone().map_err(|error| SessionError { code: "connect".to_string(), message: error.to_string() })?);
        let mut session = Self { reader, writer, next: 0, hello: json!({}) };
        let mut hello = json!({"cmd": "hello", "client": client, "harness": harness, "token": token, "protocol": 3});
        let reply = session.roundtrip(&mut hello)?;
        if reply.get("protocol").and_then(Value::as_i64).is_none() {
            return Err(SessionError { code: "protocol".to_string(), message: format!("the daemon answers no protocol: {reply}") });
        }
        session.hello = reply;
        Ok(session)
    }

    fn roundtrip(&mut self, message: &mut Value) -> Result<Value, SessionError> {
        self.next += 1;
        message["id"] = json!(self.next);
        let mut data = crate::pyjson::py_dumps(message).into_bytes();
        data.push(b'\n');
        self.writer.write_all(&data).map_err(|error| SessionError { code: "write".to_string(), message: error.to_string() })?;
        let want = self.next;
        loop {
            let mut line = String::new();
            let read =
                self.reader.read_line(&mut line).map_err(|error| SessionError { code: "read".to_string(), message: error.to_string() })?;
            if read == 0 {
                return Err(SessionError { code: "closed".to_string(), message: "the daemon closed".to_string() });
            }
            let reply: Value = serde_json::from_str(line.trim()).unwrap_or(json!({}));
            if reply.get("id").and_then(Value::as_u64) == Some(want) {
                return payload(reply);
            }
        }
    }

    /// The answer's payload, or the refusal as a SessionError carrying its `error.code`.
    pub fn call(&mut self, command: &str, fields: Value) -> Result<Value, SessionError> {
        let mut message = json!({"cmd": command});
        if let (Value::Object(target), Value::Object(source)) = (&mut message, &fields) {
            for (key, value) in source {
                target.insert(key.clone(), value.clone());
            }
        }
        self.roundtrip(&mut message)
    }
}

/// The payload of a reply `{id, ok, result}`, or the refusal of `{id, ok: false, error}`.
fn payload(mut reply: Value) -> Result<Value, SessionError> {
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(SessionError {
            code: reply["error"]["code"].as_str().unwrap_or("").to_string(),
            message: reply["error"]["message"].as_str().unwrap_or("").to_string(),
        });
    }
    Ok(reply["result"].take())
}

impl Drop for SocketSession {
    fn drop(&mut self) {
        let mut bye = json!({"cmd": "bye"});
        let _ = self.roundtrip(&mut bye);
    }
}

/// The running daemon on the endpoint of the settings' data root, one connection per call.
pub struct Engine {
    pub settings: Value,
    pub instance: String,
}

impl Engine {
    pub fn new(settings: Value, instance: &str) -> Self {
        Self { settings, instance: instance.to_string() }
    }

    pub fn state_dir(&self) -> PathBuf {
        Path::new(self.settings["root"].as_str().unwrap_or("")).join("hydra").join("state")
    }

    pub fn session(&self) -> Result<SocketSession, SessionError> {
        SocketSession::connect(&self.state_dir().join(format!("{}.json", self.instance)), "hydralysis-tests", "tests")
    }

    pub fn call(&self, command: &str, fields: Value) -> Result<Value, SessionError> {
        self.session()?.call(command, fields)
    }
}
