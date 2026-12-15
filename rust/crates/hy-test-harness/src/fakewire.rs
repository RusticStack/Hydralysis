//! `tests/fakewire.py` ported: the seeding half — what makes a folder read as a Hydra release and
//! as a runtime configuration to `backends.resolved`. The wire daemon itself lands with the
//! `fakehydra` engine it serves (the two are coupled through the shared daemon state).

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::testlib;

/// `MZ` + the PE header the Python module writes for every fake executable: enough for the
/// format sniffers to read PE, x86-64.
pub const EXECUTABLE: &[u8] = &{
    let mut bytes = [0u8; 70];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[60] = 64;
    bytes[64] = b'P';
    bytes[65] = b'E';
    bytes[68] = 0x64;
    bytes[69] = 0x86;
    bytes
};

fn join_segments(base: &Path, segments: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for segment in segments.split('/') {
        out.push(segment);
    }
    out
}

/// The files that make a folder look like a Hydra release to `install_ok`, and to
/// `backends.resolved`: the properties file, the two jars and the decompiler executable.
pub fn fake_install(folder: &Path) -> PathBuf {
    let ghidra = folder.join("Ghidra");
    let utility = join_segments(&ghidra, "Framework/Utility/lib");
    let session = join_segments(&ghidra, "Features/HeadlessSession/lib");
    let decompiler = join_segments(&ghidra, "Features/Decompiler/os/win_x86_64");
    for directory in [&utility, &session, &decompiler] {
        std::fs::create_dir_all(directory).unwrap();
    }
    std::fs::write(ghidra.join("application.properties"), "application.version=12.3\napplication.java.min=25\n").unwrap();
    std::fs::write(utility.join("Utility.jar"), b"fake").unwrap();
    testlib::write_stored_zip(
        &session.join("HeadlessSession.jar"),
        "hydra.properties",
        format!("hydra.version={}\n", testlib::release()).as_bytes(),
    );
    std::fs::write(decompiler.join("decompile.exe"), EXECUTABLE).unwrap();
    folder.to_path_buf()
}

/// The rest of what `backends.resolved` wants of a configuration: a pinned client file and a JDK.
/// Their settings, to merge, exactly the Python dict's shape.
pub fn fake_runtime(folder: &Path) -> Value {
    std::fs::create_dir_all(folder).unwrap();
    let client = folder.join("ghidra_session.py");
    std::fs::write(
        &client,
        format!(
            "PROTOCOL = {}\nCLIENT_VERSION = \"{}\"\nHYDRA_RELEASE = \"{}\"\n",
            testlib::protocol(),
            testlib::client_version(),
            testlib::release()
        ),
    )
    .unwrap();
    let java = folder.join("jdk");
    std::fs::create_dir_all(java.join("bin")).unwrap();
    for name in ["java.exe", "javac.exe"] {
        std::fs::write(java.join("bin").join(name), EXECUTABLE).unwrap();
    }
    std::fs::write(java.join("release"), "JAVA_VERSION=\"25.0.1\"\n").unwrap();
    json!({"hydra_client": client.to_string_lossy(), "java_home": java.to_string_lossy()})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_header_is_the_python_bytes() {
        // python: b"MZ" + b"\0" * 58 + (64).to_bytes(4, "little") + b"PE\0\0\x64\x86"
        assert_eq!(EXECUTABLE.len(), 70);
        assert_eq!(&EXECUTABLE[..2], b"MZ");
        assert_eq!(&EXECUTABLE[60..64], &64u32.to_le_bytes());
        assert_eq!(&EXECUTABLE[64..70], b"PE\0\0\x64\x86");
    }

    #[test]
    fn install_lays_the_release_tree() {
        let dir = std::env::temp_dir().join(format!("hy-fakewire-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let install = fake_install(&dir.join("engine"));
        let properties = std::fs::read_to_string(join_segments(&install, "Ghidra/application.properties")).unwrap();
        assert_eq!(properties, "application.version=12.3\napplication.java.min=25\n");
        assert!(join_segments(&install, "Ghidra/Features/Decompiler/os/win_x86_64").join("decompile.exe").is_file());
        let jar = std::fs::read(join_segments(&install, "Ghidra/Features/HeadlessSession/lib").join("HeadlessSession.jar")).unwrap();
        assert!(jar.windows(16).any(|window| window == b"hydra.properties"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_names_client_and_jdk_in_python_key_order() {
        let dir = std::env::temp_dir().join(format!("hy-fakewire-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let merged = fake_runtime(&dir.join("runtime"));
        let keys: Vec<&str> = merged.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["hydra_client", "java_home"]);
        let release = std::fs::read_to_string(dir.join("runtime").join("jdk").join("release")).unwrap();
        assert_eq!(release, "JAVA_VERSION=\"25.0.1\"\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// An engine refusal: its code, message and details, as the wire puts them. `tests/fakehydra.py`'s
/// EngineError, defined here because the wire layer is what serializes it.
#[derive(Debug)]
pub struct EngineError {
    pub code: String,
    pub message: String,
    pub details: Value,
    pub retry_after_ms: Option<i64>,
    pub next: Option<Value>,
    pub queue: Option<Value>,
}

impl EngineError {
    pub fn new(code: &str, message: &str) -> Self {
        Self { code: code.to_owned(), message: message.to_owned(), details: json!({}), retry_after_ms: None, next: None, queue: None }
    }
}

/// One connection's engine, as `fakehydra.FakeEngine` is constructed per connection: `call` answers
/// one command with its fields, `reset` runs when the connection ends so what it left unsaved stays
/// in the shared daemon exactly as in the real one.
pub trait Engine {
    fn call(&mut self, command: &str, fields: Value) -> Result<Value, Box<EngineError>>;
    fn reset(&mut self);
}

// ---- the wire daemon ----------------------------------------------------------------------------------------------

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::processes::lock_file_exclusive;
use crate::pyjson::py_dumps;

/// `secrets.token_hex(16)`: sixteen bytes of randomness as hex, from whatever the platform gives.
fn token_hex_16() -> String {
    use sha2::Digest;
    use std::time::SystemTime;
    let mut seed = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos().to_le_bytes().to_vec();
    seed.extend(std::process::id().to_le_bytes());
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    seed.extend(COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst).to_le_bytes());
    let digest = sha2::Sha256::digest(&seed);
    digest[..16].iter().map(|byte| format!("{byte:02x}")).collect()
}

type Hooks = Arc<Mutex<HashMap<String, Box<dyn FnOnce() + Send>>>>;
type Before = Arc<Mutex<HashMap<String, Arc<dyn Fn(&mut Value) + Send + Sync>>>>;
type Rewrites = Arc<Mutex<HashMap<String, Arc<dyn Fn(&Value, Value) -> Result<Value, Box<EngineError>> + Send + Sync>>>>;
type HelloOf = Arc<Mutex<Box<dyn FnMut(&Value) -> Result<Value, Box<EngineError>> + Send>>>;
pub type EngineFactory = Arc<dyn Fn(&str) -> Box<dyn Engine + Send> + Send + Sync>;

/// The keys the wire strips out of a message before the rest becomes the command's fields.
pub const LABELS: [&str; 5] = ["id", "cmd", "client", "harness", "parallel"];

struct Shared {
    commands: Vec<(String, String)>,
    clients: Vec<String>,
    next: u64,
    closing: bool,
}

/// What the fake install claims to be, over one JSON line per message: an endpoint file under
/// `<root>/hydra/state`, a held lock file, and one engine per connection. Hooks fire once before
/// the first such command, `before` before each, `rewrites` post-process the result.
pub struct WireDaemon {
    pub token: String,
    pub port: u16,
    shared: Arc<Mutex<Shared>>,
    hooks: Hooks,
    before: Before,
    rewrites: Rewrites,
    hello: HelloOf,
    endpoint: PathBuf,
    // dropped when the daemon closes, exactly as python's close() unlocks and closes the lock file:
    // the servers probe the byte-range lock to tell a live daemon from a dead one
    lock: Arc<Mutex<Option<crate::processes::FileLock>>>,
    streams: Arc<Mutex<Vec<TcpStream>>>,
}

impl WireDaemon {
    /// `release` answers hello's hydraVersion; `make_engine` is the per-connection engine factory,
    /// given the connection's role name exactly as Python passes `role=`.
    pub fn new(root: &Path, install: &Path, instance: &str, release: &str, make_engine: EngineFactory) -> Self {
        let token = token_hex_16();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = root.join("hydra").join("state");
        std::fs::create_dir_all(&state).unwrap();
        let lock = lock_file_exclusive(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(state.join(format!("{instance}.lock")))
                .unwrap(),
        );
        let endpoint = state.join(format!("{instance}.json"));
        std::fs::write(
            &endpoint,
            py_dumps(&json!({
                "host": "127.0.0.1",
                "port": port,
                "token": token,
                "protocol": 2,
                "install": install.to_string_lossy(),
                "pid": std::process::id(),
            })),
        )
        .unwrap();
        let shared = Arc::new(Mutex::new(Shared { commands: Vec::new(), clients: Vec::new(), next: 0, closing: false }));
        let daemon = Self {
            token: token.clone(),
            port,
            shared: shared.clone(),
            hooks: Arc::new(Mutex::new(HashMap::new())),
            before: Arc::new(Mutex::new(HashMap::new())),
            rewrites: Arc::new(Mutex::new(HashMap::new())),
            hello: Arc::new(Mutex::new(Box::new({
                let release = release.to_owned();
                move |message: &Value| {
                    if message.get("token").and_then(Value::as_str) != Some(token.as_str()) {
                        return Err(Box::new(EngineError::new("unauthorized", "the token does not match")));
                    }
                    Ok(json!({"protocol": 2, "hydraVersion": release, "installId": "fake"}))
                }
            }))),
            endpoint,
            lock: Arc::new(Mutex::new(Some(lock))),
            streams: Arc::new(Mutex::new(Vec::new())),
        };
        // The acceptor thread: one thread per connection, each with its own engine.
        let accept_shared = shared.clone();
        let accept_streams = daemon.streams.clone();
        let (hooks, before, rewrites, hello) = (daemon.hooks.clone(), daemon.before.clone(), daemon.rewrites.clone(), daemon.hello.clone());
        thread::spawn(move || {
            loop {
                if accept_shared.lock().unwrap().closing {
                    return;
                }
                match listener.accept() {
                    Ok((connection, _)) => {
                        accept_streams.lock().unwrap().push(connection.try_clone().unwrap());
                        let (shared, hooks, before, rewrites, hello, make_engine) =
                            (accept_shared.clone(), hooks.clone(), before.clone(), rewrites.clone(), hello.clone(), make_engine.clone());
                        thread::spawn(move || serve(connection, shared, hooks, before, rewrites, hello, make_engine));
                    }
                    Err(_) => {
                        thread::sleep(std::time::Duration::from_millis(2));
                    }
                }
            }
        });
        daemon
    }

    /// The (client, command) pairs as the wire saw them, in order.
    /// `wire.commands.clear()`.
    pub fn clear_commands(&self) {
        self.shared.lock().unwrap().commands.clear();
    }

    pub fn commands(&self) -> Vec<(String, String)> {
        self.shared.lock().unwrap().commands.clone()
    }

    /// The client names hello introduced, as Python exposes them on the daemon.
    pub fn clients(&self) -> Vec<String> {
        self.shared.lock().unwrap().clients.clone()
    }

    /// Replaces the hello handler — `fakehydra::wire_daemon` installs one that reads the live
    /// daemon release and hello_extra on every call, as python's module-global coupling does.
    pub fn set_hello(&self, handler: impl FnMut(&Value) -> Result<Value, Box<EngineError>> + Send + 'static) {
        *self.hello.lock().unwrap() = Box::new(handler);
    }

    /// `wire.before[command] = before`: runs before each such command, with its fields.
    pub fn before(&self, command: &str, before: impl Fn(&mut Value) + Send + Sync + 'static) {
        self.before.lock().unwrap().insert(command.to_owned(), Arc::new(before));
    }

    /// `wire.before.pop(command, None)`.
    pub fn remove_before(&self, command: &str) {
        self.before.lock().unwrap().remove(command);
    }

    /// `wire.rewrites[command] = rewrite`: post-processes (fields, reply) into the answer, or
    /// refuses it — python's "(fields, reply) -> reply, or raises".
    pub fn rewrite(&self, command: &str, rewrite: impl Fn(&Value, Value) -> Result<Value, Box<EngineError>> + Send + Sync + 'static) {
        self.rewrites.lock().unwrap().insert(command.to_owned(), Arc::new(rewrite));
    }

    /// `wire.rewrites.pop(command, None)`.
    pub fn remove_rewrite(&self, command: &str) {
        self.rewrites.lock().unwrap().remove(command);
    }

    /// Whether the daemon has been closed: python's `wire.closing`.
    pub fn closing(&self) -> bool {
        self.shared.lock().unwrap().closing
    }

    /// A cloneable handle that closes the daemon, for a rewrite that ends it on a timer the way
    /// python's `threading.Timer(0.2, wire.close)` does.
    pub fn close_handle(&self) -> CloseHandle {
        CloseHandle { shared: self.shared.clone(), streams: self.streams.clone(), endpoint: self.endpoint.clone(), lock: self.lock.clone() }
    }

    /// Runs once, before the first command of this name is answered.
    pub fn hook(&self, command: &str, hook: impl FnOnce() + Send + 'static) {
        self.hooks.lock().unwrap().insert(command.to_owned(), Box::new(hook));
    }

    pub fn close(&self) {
        {
            let mut shared = self.shared.lock().unwrap();
            if shared.closing {
                return;
            }
            shared.closing = true;
        }
        for stream in self.streams.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
        let _ = std::fs::remove_file(&self.endpoint);
        // python: `msvcrt.locking(LK_UNLCK)` then the lock file closes — the lock is released here,
        // not when the test eventually drops the daemon
        self.lock.lock().unwrap().take();
    }
}

impl Drop for WireDaemon {
    fn drop(&mut self) {
        self.close();
    }
}

/// The cloneable closing half of a wire daemon (see `close_handle`).
#[derive(Clone)]
pub struct CloseHandle {
    shared: Arc<Mutex<Shared>>,
    streams: Arc<Mutex<Vec<TcpStream>>>,
    endpoint: PathBuf,
    lock: Arc<Mutex<Option<crate::processes::FileLock>>>,
}

impl CloseHandle {
    pub fn close(&self) {
        {
            let mut shared = self.shared.lock().unwrap();
            if shared.closing {
                return;
            }
            shared.closing = true;
        }
        for stream in self.streams.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
        let _ = std::fs::remove_file(&self.endpoint);
        // python: `msvcrt.locking(LK_UNLCK)` then the lock file closes — the lock is released here,
        // not when the test eventually drops the daemon
        self.lock.lock().unwrap().take();
    }
}

fn serve(
    connection: TcpStream,
    shared: Arc<Mutex<Shared>>,
    hooks: Hooks,
    before: Before,
    rewrites: Rewrites,
    hello: HelloOf,
    make_engine: EngineFactory,
) {
    let name = {
        let mut shared = shared.lock().unwrap();
        shared.next += 1;
        format!("wire{}", shared.next)
    };
    let mut engine = make_engine(&name);
    let mut client = String::new();
    let writer = connection.try_clone().unwrap();
    let writer = Arc::new(Mutex::new(writer));
    let answer = |message: &Value, reply: Value| {
        let mut envelope = json!({"id": message.get("id").cloned().unwrap_or(Value::Null)});
        if let (Value::Object(target), Value::Object(source)) = (&mut envelope, &reply) {
            for (key, value) in source {
                target.insert(key.clone(), value.clone());
            }
        }
        let mut data = py_dumps(&envelope).into_bytes();
        data.push(b'\n');
        let _ = writer.lock().unwrap().write_all(&data);
    };
    let reader = BufReader::new(connection);
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            break;
        };
        let command = message.get("cmd").and_then(Value::as_str).unwrap_or("").to_owned();
        if let Some(name) = message.get("client").and_then(Value::as_str) {
            client = name.to_owned();
        }
        shared.lock().unwrap().commands.push((client.clone(), command.clone()));
        let outcome: Result<Value, Box<EngineError>> = (|| {
            let once = hooks.lock().unwrap().remove(&command);
            if let Some(hook) = once {
                hook();
            }
            if command == "hello" {
                let reply = (hello.lock().unwrap())(&message);
                if reply.is_ok() {
                    let client = message.get("client").and_then(Value::as_str).unwrap_or("").to_owned();
                    let mut clients = shared.lock().unwrap().clients.clone();
                    if !clients.contains(&client) {
                        clients.push(client);
                        shared.lock().unwrap().clients = clients;
                    }
                }
                return reply;
            }
            if command == "cancel" {
                return Ok(json!({"cancelled": false}));
            }
            let mut fields = json!({});
            if let (Value::Object(target), Value::Object(source)) = (&mut fields, &message) {
                for (key, value) in source {
                    if !LABELS.contains(&key.as_str()) {
                        target.insert(key.clone(), value.clone());
                    }
                }
            }
            // the lock is dropped before the hook runs: a blocking hook (the publish hold) must not
            // hold the map mutex, or remove_before/let_go deadlocks against it — python's plain dict
            // has no such lock
            let before_hook = before.lock().unwrap().get(&command).cloned();
            if let Some(hook) = before_hook {
                hook(&mut fields);
            }
            let result = engine.call(&command, fields.clone())?;
            let rewrite_fn = rewrites.lock().unwrap().get(&command).cloned();
            if let Some(rewrite) = rewrite_fn {
                return rewrite(&fields, result);
            }
            Ok(result)
        })();
        // a fake's bug must reach the test as a failed call, not as a hung client: panics land in
        // the fake_bug envelope exactly like python's generic-Exception arm
        let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| outcome)) {
            Ok(outcome) => outcome,
            Err(_) => {
                answer(&message, json!({"ok": false, "error": {"code": "fake_bug", "message": "panic in the fake engine", "details": {}}}));
                continue;
            }
        };
        match outcome {
            Ok(result) => answer(&message, json!({"ok": true, "result": result})),
            Err(error) => {
                let mut payload = json!({"code": error.code, "message": error.message, "details": error.details});
                if let Some(ms) = error.retry_after_ms {
                    payload["retryAfterMs"] = json!(ms);
                }
                answer(&message, json!({"ok": false, "error": payload}));
            }
        }
    }
    engine.reset();
}

/// The wire end to end, on a real socket: hello answers the release, a command reaches the engine,
/// the envelope carries the id first, and the log pairs client with command.
#[test]
fn the_daemon_answers_over_a_socket() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    struct Echo;
    impl Engine for Echo {
        fn call(&mut self, command: &str, fields: Value) -> Result<Value, Box<EngineError>> {
            if command == "openProject" {
                return Ok(json!({"echo": fields}));
            }
            Err(Box::new(EngineError::new("no_command", "unknown")))
        }
        fn reset(&mut self) {}
    }

    let root = crate::testlib::scratch();
    let daemon =
        WireDaemon::new(root.path(), Path::new("C:\\Hydra\\install"), "rusticre", "12.3.0.1", std::sync::Arc::new(|_role| Box::new(Echo)));
    let endpoint: Value = serde_json::from_slice(&std::fs::read(root.path().join("hydra/state/rusticre.json")).unwrap()).unwrap();
    assert_eq!(endpoint["port"], json!(daemon.port));
    assert_eq!(endpoint["token"], json!(daemon.token));
    assert_eq!(endpoint["protocol"], json!(2));
    assert!(endpoint["pid"].as_u64().unwrap() > 0);

    let mut client = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
    client
        .write_all(format!("{{\"cmd\":\"hello\",\"token\":\"{}\",\"client\":\"the-suite\",\"id\":1}}\n", daemon.token).as_bytes())
        .unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["ok"], json!(true));
    assert_eq!(reply["id"], json!(1));
    assert_eq!(reply["result"]["hydraVersion"], json!("12.3.0.1"));
    assert_eq!(reply["result"]["installId"], json!("fake"));
    assert_eq!(reply["result"]["protocol"], json!(2));

    client.write_all(b"{\"cmd\":\"openProject\",\"program\":\"/a.exe\",\"client\":\"the-suite\",\"id\":2}\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["ok"], json!(true));
    assert_eq!(reply["result"]["echo"]["program"], json!("/a.exe"));
    // the label keys are stripped out of the fields
    assert_eq!(reply["result"]["echo"]["id"], Value::Null);
    assert_eq!(reply["result"]["echo"]["client"], Value::Null);

    // an engine refusal comes back in the error envelope
    client.write_all(b"{\"cmd\":\"bogus\",\"client\":\"the-suite\",\"id\":3}\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["ok"], json!(false));
    assert_eq!(reply["error"]["code"], json!("no_command"));

    // a wrong token is refused
    client.write_all(b"{\"cmd\":\"hello\",\"token\":\"wrong\",\"client\":\"the-suite\",\"id\":4}\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["ok"], json!(false));
    assert_eq!(reply["error"]["code"], json!("unauthorized"));

    daemon.close();
    assert!(!root.path().join("hydra/state/rusticre.json").exists());
    let commands = daemon.commands();
    assert_eq!(
        commands.iter().map(|(_client, command)| command.as_str()).collect::<Vec<_>>(),
        vec!["hello", "openProject", "bogus", "hello"]
    );
    assert!(commands.iter().all(|(client, _)| client == "the-suite"));
    drop(client);
    drop(root);
}
