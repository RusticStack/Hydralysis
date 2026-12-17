//! A scripted daemon for the session tests: a loopback socket that speaks the session protocol's JSON lines.
//!
//! The Rust twin of `Daemon` in tests/test_engine_client.py: `hello` is answered with [`HELLO`] (or the given hello), every
//! other request with what the script returns for it, each request on its own thread so that one the script holds back
//! does not hold back the ones behind it. Every request line is kept raw and parsed.

#![allow(dead_code)] // each test binary uses its own subset

use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use hydra_client::{ConnectOptions, Endpoint, Result, Session};
use serde_json::{Map, Value, json};

/// The hello answer of the Python test (`HELLO`), in its order.
pub fn hello() -> Value {
    json!({"protocol": 3, "protocolMin": 2, "protocolMax": 3, "minClient": "1.0.0", "hydraVersion": "12.3-test", "ghidraVersion": "12.3"})
}

/// One line the daemon writes: a value (serialised by serde_json) or the exact text.
pub enum Line {
    Json(Value),
    Raw(String),
}

type Script = Arc<dyn Fn(&Value) -> Vec<Line> + Send + Sync>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the daemon's threads share.
pub struct Shared {
    script: Mutex<Script>,
    hello: Value,
    requests: Mutex<Vec<Value>>,
    raw: Mutex<Vec<String>>,
    connections: Mutex<Vec<TcpStream>>,
    ended: AtomicUsize,
    stopped: AtomicBool,
}

impl Shared {
    /// Shuts every connection down (the Python `drop_all`).
    pub fn drop_all(&self) {
        for connection in lock(&self.connections).iter() {
            let _ = connection.shutdown(Shutdown::Both);
        }
    }
}

pub struct Daemon {
    shared: Arc<Shared>,
    port: u16,
    accepting: Mutex<Option<thread::JoinHandle<()>>>,
}

/// The default script: `{"id", "ok": true, "result": {"echo": <the request>}}`.
pub fn echo(message: &Value) -> Vec<Line> {
    vec![Line::Json(
        json!({"id": message["id"], "ok": true, "result": {"echo": message}}),
    )]
}

impl Daemon {
    pub fn new(script: impl Fn(&Value) -> Vec<Line> + Send + Sync + 'static) -> Self {
        Self::with_hello(script, hello())
    }

    pub fn echoing() -> Self {
        Self::new(echo)
    }

    pub fn with_hello(
        script: impl Fn(&Value) -> Vec<Line> + Send + Sync + 'static,
        hello: Value,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("the bound address").port();
        let shared = Arc::new(Shared {
            script: Mutex::new(Arc::new(script)),
            hello,
            requests: Mutex::new(Vec::new()),
            raw: Mutex::new(Vec::new()),
            connections: Mutex::new(Vec::new()),
            ended: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
        });
        let accepting = Arc::clone(&shared);
        let accepting = thread::spawn(move || accept(&accepting, &listener));
        Self {
            shared,
            port,
            accepting: Mutex::new(Some(accepting)),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The handle a script uses to act on the daemon (`drop_all`).
    pub fn shared(&self) -> Arc<Shared> {
        Arc::clone(&self.shared)
    }

    /// Replaces the script (the Python test assigns `daemon.answer`).
    pub fn set_script(&self, script: impl Fn(&Value) -> Vec<Line> + Send + Sync + 'static) {
        *lock(&self.shared.script) = Arc::new(script);
    }

    pub fn endpoint_value(&self) -> Value {
        json!({"host": "127.0.0.1", "port": self.port, "token": "tok", "pid": 1})
    }

    pub fn endpoint(&self) -> Endpoint {
        Endpoint::from_value(self.endpoint_value()).expect("a complete endpoint")
    }

    /// The requests received so far, parsed, in arrival order.
    pub fn requests(&self) -> Vec<Value> {
        lock(&self.shared.requests).clone()
    }

    /// The request lines received so far, as written (without the newline).
    pub fn raw(&self) -> Vec<String> {
        lock(&self.shared.raw).clone()
    }

    /// How many connections have ended (the client closed or dropped them).
    pub fn ended(&self) -> usize {
        self.shared.ended.load(Ordering::SeqCst)
    }

    pub fn drop_all(&self) {
        self.shared.drop_all();
    }

    pub fn stop(&self) {
        if !self.shared.stopped.swap(true, Ordering::SeqCst) {
            // Wake the accept loop, then wait for it to let the listener go. Without the join a caller that drops
            // the daemon and immediately reuses its port races the loop's next iteration.
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(accepting) = lock(&self.accepting).take() {
                let _ = accepting.join();
            }
        }
        self.drop_all();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept(shared: &Arc<Shared>, listener: &TcpListener) {
    for connection in listener.incoming() {
        if shared.stopped.load(Ordering::SeqCst) {
            return;
        }
        let Ok(connection) = connection else { return };
        let Ok(kept) = connection.try_clone() else {
            return;
        };
        lock(&shared.connections).push(kept);
        let serving = Arc::clone(shared);
        thread::spawn(move || serve(&serving, connection));
    }
}

fn serve(shared: &Arc<Shared>, connection: TcpStream) {
    let writer = Arc::new(Mutex::new(connection.try_clone().expect("a second handle")));
    let mut reader = BufReader::new(connection);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.last() != Some(&b'\n') {
            break;
        }
        let text =
            String::from_utf8(line[..line.len() - 1].to_vec()).expect("a UTF-8 request line");
        let message: Value = serde_json::from_str(&text).expect("a JSON request line");
        lock(&shared.raw).push(text);
        lock(&shared.requests).push(message.clone());
        let answering = Arc::clone(shared);
        let writer = Arc::clone(&writer);
        thread::spawn(move || answer(&answering, &writer, &message));
    }
    shared.ended.fetch_add(1, Ordering::SeqCst);
}

fn answer(shared: &Shared, writer: &Mutex<TcpStream>, message: &Value) {
    let lines = if message["cmd"] == "hello" {
        vec![Line::Json(
            json!({"id": message["id"], "ok": true, "result": shared.hello}),
        )]
    } else {
        let script = Arc::clone(&lock(&shared.script));
        script(message)
    };
    for item in lines {
        let mut text = match item {
            Line::Json(value) => serde_json::to_string(&value).expect("serialisable"),
            Line::Raw(text) => text,
        };
        text.push('\n');
        if lock(writer).write_all(text.as_bytes()).is_err() {
            return;
        }
    }
}

/// `native.connect_endpoint(endpoint, "c", "h", None)`: labels "c" and "h", no hello deadline.
pub fn connect(daemon: &Daemon) -> Result<Session> {
    Session::connect(daemon.endpoint(), &ConnectOptions::new("c", "h"))
}

/// A field map from a JSON object.
pub fn fields(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// Waits up to five seconds for CONDITION (the daemon records a line a moment after the client wrote it).
pub fn eventually(mut condition: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if condition() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    condition()
}

/// A `threading.Event`.
#[derive(Clone, Default)]
pub struct Event(Arc<(Mutex<bool>, Condvar)>);

impl Event {
    pub fn set(&self) {
        *lock(&self.0.0) = true;
        self.0.1.notify_all();
    }

    pub fn wait(&self, timeout: Duration) -> bool {
        let guard = lock(&self.0.0);
        let (guard, _) = self
            .0
            .1
            .wait_timeout_while(guard, timeout, |set| !*set)
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }
}

/// `json.dumps(value)` with Python's defaults (`ensure_ascii`, ", " and ": ", the map's own key order), for comparing with
/// the text Python wrote. Scalars are written by the crate's `python_dumps` (Python's float `repr`, its escaping).
pub fn py_dumps(value: &Value) -> String {
    match value {
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(py_dumps).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => {
            let entries: Vec<String> = map
                .iter()
                .map(|(key, item)| {
                    format!(
                        "{}: {}",
                        hydra_client::json::python_dumps(&Value::String(key.clone())),
                        py_dumps(item)
                    )
                })
                .collect();
            format!("{{{}}}", entries.join(", "))
        }
        scalar => hydra_client::json::python_dumps(scalar),
    }
}

/// The keys of an object, in its order (a `Map` compares equal whatever the order; Python's `list(d)` does not).
pub fn keys(value: &Value) -> Vec<String> {
    value
        .as_object()
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default()
}

/// The `value` of fixture NAME in rust/tests-data/python-parity.
pub fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../rust/tests-data/python-parity")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).expect("a JSON fixture");
    assert_eq!(document["fixture"], Value::from(name));
    document["value"].take()
}
