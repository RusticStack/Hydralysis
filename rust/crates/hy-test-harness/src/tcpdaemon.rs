//! The scripted TCP daemon of `tests/test_mcp_differential_orch.py`: one loopback socket, the
//! engine's line protocol, an answer per request, one thread per request so that a request the
//! script holds back does not hold back the ones behind it.

use std::io::Read;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};

use crate::pyjson::py_dumps;

pub struct Daemon {
    pub token: String,
    pub port: u16,
    pub requests: Arc<Mutex<Vec<Value>>>,
    pub raw: Arc<Mutex<Vec<String>>>,
    connections: Arc<Mutex<Vec<TcpStream>>>,
    stopped: Arc<Mutex<bool>>,
    listener: Option<TcpListener>,
    hello: Value,
    answer: Arc<dyn Fn(&Value) -> Vec<WireLine> + Send + Sync>,
    write_lock: Arc<Mutex<()>>,
}

/// A reply line: either structured (serialized with Python's json.dumps) or raw text written as-is.
pub enum WireLine {
    Json(Value),
    Raw(String),
}

impl Daemon {
    /// The default answer of the Python class: echo the message back as the result.
    pub fn echo() -> Self {
        Self::new(|message| vec![WireLine::Json(json!({"id": message["id"], "ok": true, "result": {"echo": message}}))], None)
    }

    pub fn new(answer: impl Fn(&Value) -> Vec<WireLine> + Send + Sync + 'static, hello: Option<Value>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the daemon socket");
        let port = listener.local_addr().expect("local addr").port();
        let hello = hello.unwrap_or_else(|| {
            json!({"protocol": 3, "protocolMin": 2, "protocolMax": 3, "minClient": "1.0.0", "hydraVersion": "12.3-test", "ghidraVersion": "12.3"})
        });
        let daemon = Self {
            token: "tok".to_owned(),
            port,
            requests: Arc::new(Mutex::new(Vec::new())),
            raw: Arc::new(Mutex::new(Vec::new())),
            connections: Arc::new(Mutex::new(Vec::new())),
            stopped: Arc::new(Mutex::new(false)),
            listener: Some(listener),
            hello,
            answer: Arc::new(answer),
            write_lock: Arc::new(Mutex::new(())),
        };
        daemon.start_acceptor();
        daemon
    }

    pub fn endpoint(&self) -> Value {
        json!({"host": "127.0.0.1", "port": self.port, "token": self.token, "pid": 1})
    }

    fn start_acceptor(&self) {
        let listener = self.listener.as_ref().expect("listener").try_clone().expect("clone listener");
        let stopped = self.stopped.clone();
        let connections = self.connections.clone();
        let requests = self.requests.clone();
        let raw = self.raw.clone();
        let answer = self.answer.clone();
        let hello = self.hello.clone();
        let write_lock = self.write_lock.clone();
        thread::spawn(move || {
            loop {
                if *stopped.lock().unwrap() {
                    return;
                }
                let connection = match listener.accept() {
                    Ok((connection, _)) => connection,
                    Err(_) => return,
                };
                connections.lock().unwrap().push(connection.try_clone().expect("clone connection"));
                let requests = requests.clone();
                let raw = raw.clone();
                let answer = answer.clone();
                let hello = hello.clone();
                let write_lock = write_lock.clone();
                thread::spawn(move || serve(connection, requests, raw, answer, hello, write_lock));
            }
        });
    }

    pub fn drop_all(&self) {
        for connection in self.connections.lock().unwrap().iter() {
            let _ = connection.shutdown(Shutdown::Both);
        }
        self.connections.lock().unwrap().clear();
    }

    pub fn stop(&mut self) {
        *self.stopped.lock().unwrap() = true;
        if let Some(listener) = self.listener.take() {
            drop(listener);
        }
        self.drop_all();
    }
}

fn serve(
    mut connection: TcpStream,
    requests: Arc<Mutex<Vec<Value>>>,
    raw: Arc<Mutex<Vec<String>>>,
    answer: Arc<dyn Fn(&Value) -> Vec<WireLine> + Send + Sync>,
    hello: Value,
    write_lock: Arc<Mutex<()>>,
) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        let read = match connection.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };
        buffer.extend_from_slice(&chunk[..read]);
        while let Some(at) = buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = buffer.drain(..=at).take(at).collect();
            let Ok(text) = String::from_utf8(line) else { return };
            raw.lock().unwrap().push(text.clone());
            let Ok(message) = serde_json::from_str::<Value>(&text) else { return };
            requests.lock().unwrap().push(message.clone());
            let Ok(mut writer) = connection.try_clone() else { return };
            let answer = answer.clone();
            let hello = hello.clone();
            let write_lock = write_lock.clone();
            thread::spawn(move || {
                let lines = if message["cmd"] == "hello" {
                    vec![WireLine::Json(json!({"id": message["id"], "ok": true, "result": hello}))]
                } else {
                    answer(&message)
                };
                use std::io::Write;
                for item in lines {
                    let text = match item {
                        WireLine::Json(value) => py_dumps(&value),
                        WireLine::Raw(text) => text,
                    };
                    let _guard = write_lock.lock().unwrap();
                    if writer.write_all(text.as_bytes()).and_then(|()| writer.write_all(b"\n")).is_err() {
                        return;
                    }
                }
            });
        }
    }
}
