//! `tests/fake_trace_daemon.py` ported 1:1: a stand-in for the Hydra daemon's `trace_*` commands,
//! speaking the real wire (one JSON object per line, `hello` with the endpoint's token), writing
//! the endpoint file `<state>/rusticre.json`, answering from the same script and appending every
//! request to `<state>/calls.jsonl`. Python runs it as a subprocess; here it is a thread of the
//! test process — what says a daemon lives is its held byte-range lock and its endpoint file,
//! both of which are exactly as Python writes them.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};

use crate::pyjson::{py_dumps, py_dumps_sorted};

pub const LABELS: [&str; 3] = ["client", "harness", "parallel"];

/// Python truthiness for the JSON shapes a request field can hold.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(t)) => !t.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `ROWS`: forty core.marker rows, `café` and all, exactly as the comprehension builds them.
pub fn rows() -> Vec<Value> {
    (0..40)
        .map(|n| {
            json!({"event_id": format!("ev_{n}"), "kind": "core.marker", "seq": n, "t_mono_ns": 100 + n,
                   "payload": {"note": format!("café {n}")}})
        })
        .collect()
}

fn row(n: i64, kind: &str, payload: Value, thread: Option<i64>, va: Option<i64>) -> Value {
    let mut row = json!({"event_id": format!("ev_{n}"), "kind": kind, "seq": n, "t_mono_ns": 1000 * n,
                         "process_gen": 1, "thread_gen": thread, "payload": payload});
    if thread.is_none() {
        row.as_object_mut().unwrap().insert("thread_gen".into(), Value::Null);
    }
    if let Some(va) = va {
        row.as_object_mut().unwrap().insert("va".into(), json!(va));
    }
    row
}

/// `REPORT_PAGES`: the two pages over the shapes the report builders read.
pub fn report_pages() -> Vec<Vec<Value>> {
    vec![
        vec![
            row(
                1,
                "core.state.write",
                json!({"key": "hp", "frame": 1, "phase": "update", "role": "owner", "site": "hook.a", "ours": true, "value": 5}),
                Some(2),
                None,
            ),
            row(
                2,
                "core.state.read",
                json!({"state_key": "hp", "frame": 1, "phase": "render", "site": "render.use", "value": 5}),
                Some(2),
                None,
            ),
            row(
                3,
                "core.state.write",
                json!({"key": "hp", "frame": 2, "phase": "update", "site": "other.b", "value": 6}),
                Some(2),
                Some(0x140001000),
            ),
            row(
                4,
                "core.state.read",
                json!("{\"key\": \"hp\", \"frame\": 2, \"phase\": \"render\", \"site\": \"render.use\", \"value\": 6}"),
                Some(2),
                None,
            ),
            row(5, "core.state.read", json!({"key": "hp", "frame": 3, "phase": "render", "site": "render.use", "value": 6}), Some(2), None),
        ],
        vec![
            row(
                6,
                "core.state.write",
                json!({"object": 4096, "offset": 16, "size": 4, "site": "writer.c", "callee": "callee.x"}),
                Some(3),
                None,
            ),
            row(7, "app.escape", json!({"object": 4096, "offset": 0, "size": 8, "site": "escape.d", "callee": "callee.y"}), Some(3), None),
            row(8, "app.dispatch", json!({"site": "disp.a", "receiver": 8192, "frame": 4}), Some(4), None),
            row(
                9,
                "core.function.enter",
                json!({"site": "target.b", "rva": "0x1000", "buf": {"preview": "Spawn now"}, "script_function_id": "0x77"}),
                Some(4),
                None,
            ),
            row(
                10,
                "app.edge",
                json!({"site": "disp.z", "target": "target.q", "receiver_class": "Actor", "slot": 3, "frame": 5}),
                Some(5),
                None,
            ),
            row(11, "core.marker", json!({"site": "hook.a", "name_hash": "0xaf63dc4c8601ec8c", "other": [1]}), None, None),
            row(12, "core.function.enter", json!({"site": "target.c", "rva": 8192, "buf": {"preview": "Absent call"}}), Some(4), None),
            row(13, "core.marker", Value::Null, Some(2), None),
        ],
    ]
}

pub fn report_symbols() -> Value {
    json!({"rows": [{"seq": 1, "function": "FUN_1400", "stack": ["FUN_1400", "", "main"]}, {"seq": 3, "function": "FUN_zz", "stack": []}]})
}

/// `PAIR_ROWS`: what a session named pair* holds, by the kind asked for.
pub fn pair_rows() -> Vec<(String, Vec<Value>)> {
    vec![
        (
            "app.sync".into(),
            vec![
                json!({"event_id": "o1", "kind": "app.sync", "seq": 1, "t_mono_ns": 100, "payload": {"n": 1}}),
                json!({"event_id": "o2", "kind": "app.sync", "seq": 2, "t_mono_ns": 200, "payload": "{\"n\": 2}"}),
            ],
        ),
        ("app.sync_recv".into(), vec![json!({"event_id": "r1", "kind": "app.sync_recv", "seq": 1, "t_mono_ns": 150, "payload": {"n": 1}})]),
        (
            "app.truth".into(),
            vec![
                json!({"event_id": "o3", "kind": "app.truth", "seq": 3, "t_mono_ns": 300, "payload": {"obj": "a", "seq": 1, "value": 1.5}}),
            ],
        ),
        (
            "app.mirror".into(),
            vec![
                json!({"event_id": "r2", "kind": "app.mirror", "seq": 2, "t_mono_ns": 350, "payload": {"obj": "a", "seq": 1, "value": 2.0}}),
            ],
        ),
        ("app.create".into(), vec![json!({"event_id": "o4", "kind": "app.create", "seq": 4, "t_mono_ns": 90, "payload": {"obj": "a"}})]),
    ]
}

fn report_query(session: &str, fields: &Value) -> Value {
    if session.starts_with("pair") {
        let pairs = pair_rows();
        let mut rows = Vec::new();
        for kind in fields.get("kinds").and_then(Value::as_array).cloned().unwrap_or_default() {
            if let Some((_, list)) = pairs.iter().find(|(k, _)| *k == kind.as_str().unwrap_or_default()) {
                rows.extend(list.iter().cloned());
            }
        }
        return json!({"rows": rows, "revision": if session.ends_with('o') { 8 } else { 9 }});
    }
    let page = if truthy(fields.get("after")) { 1usize } else { 0usize };
    let pages = report_pages();
    let wanted: Option<Vec<String>> =
        fields.get("kinds").and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect());
    let rows: Vec<Value> = pages[page]
        .iter()
        .filter(|r| wanted.as_ref().is_none_or(|w| w.contains(&r["kind"].as_str().unwrap_or_default().to_string())))
        .cloned()
        .collect();
    let mut reply = json!({"rows": rows, "revision": 5, "up_to": 13});
    if page == 0 {
        reply.as_object_mut().unwrap().insert("next".into(), json!("page-2"));
    }
    if truthy(fields.get("with_symbols")) {
        reply.as_object_mut().unwrap().insert("symbols".into(), report_symbols());
    }
    reply
}

/// `answer`: (result, error) of one command. A session named `denied` is refused the way the
/// engine refuses a non-owner.
pub fn answer(command: &str, fields: &Value) -> (Option<Value>, Option<Value>) {
    if fields.get("session").and_then(Value::as_str) == Some("denied") {
        return (
            None,
            Some(json!({"code": "not_owner", "message": "only the owner may do that", "details": {"holder": "someone", "heldMs": 5},
                                  "retryAfterMs": 250, "next": {"tool": "trace", "arguments": {"action": "status"}}})),
        );
    }
    if fields.get("session").and_then(Value::as_str) == Some("missing") {
        return (None, Some(json!({"code": "not_found", "message": "no such session", "details": {}})));
    }
    let session = fields.get("session").and_then(Value::as_str).unwrap_or("auto_1");
    match command {
        "trace_open" => (
            Some(
                json!({"session": session, "lease": {"cap": "cap_fixed", "expires_ms": 1000}, "symbols": {"functions": 3}, "created": true}),
            ),
            None,
        ),
        "trace_close" => (Some(json!({"closed": true, "was_open": true, "revision": 7, "events": 2, "sources": ["agent"]})), None),
        "trace_append" => {
            let accepted = fields.get("events").and_then(Value::as_array).map_or(0, Vec::len);
            (Some(json!({"accepted": accepted, "rejected": []})), None)
        }
        "trace_mark" => (Some(json!({"accepted": 1, "event_id": "ev_mark", "revision": 6})), None),
        "trace_query" => {
            if session.starts_with("report") || session.starts_with("pair") {
                return (Some(report_query(session, fields)), None);
            }
            if fields.get("group_by").is_some() {
                return (
                    Some(json!({"groups": [{"key": "core.marker", "count": 40, "representative": "ev_0"}], "revision": 5,
                                    "coverage": {"revision": 5, "gaps": []}})),
                    None,
                );
            }
            (
                Some(json!({"rows": rows(), "next": "cursor-1", "up_to": 5, "revision": 5,
                         "coverage": {"revision": 5, "gaps": [{"reason": "ring-overflow", "dropped": 3}]}})),
                None,
            )
        }
        "trace_info" => (
            Some(json!({"session": session, "revision": 5, "events": 10, "writer_open": true, "gaps": [], "sources": [{"id": "agent"}]})),
            None,
        ),
        "trace_list" => {
            let sessions: Vec<Value> = (0..30).map(|n| json!({"session": format!("s{n}")})).collect();
            (Some(json!({"sessions": sessions, "count": 30})), None)
        }
        "trace_diff" => (
            Some(json!({"diff": {"entries": [{"key": "core.marker", "class": "same", "first_a": "ev_1", "first_b": "ev_2"}],
                                     "gaps_a": [], "gaps_b": [], "revision_a": 1, "revision_b": 2}, "revision": 3})),
            None,
        ),
        "trace_explain" => {
            let event_id = fields.get("event_id").cloned().unwrap_or(Value::Null);
            (Some(json!({"root": event_id, "nodes": [{"event_id": event_id}], "edges": [], "boundaries": [], "revision": 4})), None)
        }
        "trace_check" => {
            let persisted = truthy(fields.get("cap"));
            (
                Some(
                    json!({"results": [{"name": "a", "verdict": "pass", "counterexamples": ["ev_3"]}], "persisted": persisted, "revision": 4}),
                ),
                None,
            )
        }
        "trace_export" => (Some(json!({"bundle_id": "b1", "out": "C:/nowhere/export", "files": ["manifest.json"], "revision": 4})), None),
        "trace_reprocess" | "trace_relations" | "trace_resymbolize" | "trace_evict" | "trace_bundle" => {
            (Some(json!({"job": "job-1", "state": "queued", "command": command})), None)
        }
        "open_project" => (Some(json!({"id": "project-1"})), None),
        "open_program" => (Some(json!({"key": "program-1"})), None),
        "ping" => (Some(json!({"pong": true})), None),
        _ => (None, Some(json!({"code": "failed", "message": format!("unknown command {command}"), "details": {}}))),
    }
}

/// The daemon in-process: the TCP listener, the endpoint file and the held lock. Drop closes it.
pub struct FakeTrace {
    pub state: PathBuf,
    pub token: String,
    pub port: u16,
    stop: Arc<Mutex<bool>>,
    lock: Arc<Mutex<Option<crate::processes::FileLock>>>,
    listener: Option<TcpListener>,
    log_lock: Arc<Mutex<()>>,
}

fn random_token() -> String {
    // secrets.token_hex(16): 32 hex chars; the value is never compared, only passed back.
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut x = nanos ^ (std::process::id() as u128) << 64;
    let mut out = String::new();
    for _ in 0..32 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.push(char::from_digit((x >> 60) as u32 & 0xf, 16).unwrap());
    }
    out
}

impl FakeTrace {
    /// `fake_trace_daemon.serve`: the endpoint file atomically in place, the lock held, then serving.
    pub fn start(state: &Path, install: &Path, release: &str, capabilities: Value) -> Self {
        std::fs::create_dir_all(state).unwrap();
        let _ = std::fs::remove_file(state.join("rusticre.json"));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let token = random_token();
        let endpoint = json!({"host": "127.0.0.1", "port": port, "token": token, "install": install.to_string_lossy(),
                              "pid": std::process::id(), "protocol": 3, "protocolMin": 2, "protocolMax": 3});
        // What says a daemon lives is its held lock, as for the real one: without it the client goes to the launcher.
        let lock_file =
            std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(state.join("rusticre.lock")).unwrap();
        let lock = crate::processes::lock_file_exclusive(lock_file);
        let scratch = state.join("rusticre.json.tmp");
        std::fs::write(&scratch, py_dumps(&endpoint)).unwrap();
        std::fs::rename(&scratch, state.join("rusticre.json")).unwrap();

        let stop = Arc::new(Mutex::new(false));
        let daemon = Self {
            state: state.to_path_buf(),
            token: token.clone(),
            port,
            stop: stop.clone(),
            lock: Arc::new(Mutex::new(Some(lock))),
            listener: Some(listener),
            log_lock: Arc::new(Mutex::new(())),
        };
        daemon.serve(release.to_owned(), capabilities);
        daemon
    }

    fn serve(&self, release: String, capabilities: Value) {
        let listener = self.listener.as_ref().unwrap().try_clone().unwrap();
        let stop = self.stop.clone();
        let state = self.state.clone();
        let token = self.token.clone();
        let self_log_lock = self.log_lock.clone();
        thread::spawn(move || {
            loop {
                if *stop.lock().unwrap() {
                    return;
                }
                let (stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => return,
                };
                let stop = stop.clone();
                let state = state.clone();
                let token = token.clone();
                let release = release.clone();
                let capabilities = capabilities.clone();
                let log_lock = self_log_lock.clone();
                thread::spawn(move || handle(stream, state, token, release, capabilities, stop, log_lock));
            }
        });
    }

    /// `close`/`kill` of the python process: stop accepting, release the byte-range lock.
    pub fn close(&self) {
        *self.stop.lock().unwrap() = true;
        // wake the acceptor
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        // python's process exit releases the lock
        self.lock.lock().unwrap().take();
    }
}

impl Drop for FakeTrace {
    fn drop(&mut self) {
        self.close();
    }
}

fn handle(
    stream: TcpStream,
    state: PathBuf,
    token: String,
    release: String,
    capabilities: Value,
    stop: Arc<Mutex<bool>>,
    log_lock: Arc<Mutex<()>>,
) {
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    loop {
        if *stop.lock().unwrap() {
            return;
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let line = line.trim_end_matches(['\n', '\r']);
        if line.is_empty() {
            continue;
        }
        let mut request: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return,
        };
        let object = request.as_object_mut().unwrap();
        let ident = object.shift_remove("id");
        let command = object.shift_remove("cmd").and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        let reply = if command == "hello" {
            if request.get("token").and_then(Value::as_str) != Some(token.as_str()) {
                json!({"id": ident, "ok": false, "error": {"code": "bad_token", "message": "bad token"}})
            } else {
                json!({"id": ident, "ok": true, "result": {"protocol": 3, "protocolMin": 2, "protocolMax": 3, "hydraVersion": release,
                                                           "ghidraVersion": "12.3", "capabilities": capabilities}})
            }
        } else {
            let mut fields = serde_json::Map::new();
            for (key, value) in request.as_object().unwrap() {
                if !LABELS.contains(&key.as_str()) {
                    fields.insert(key.clone(), value.clone());
                }
            }
            {
                let _guard = log_lock.lock().unwrap();
                let mut log = std::fs::OpenOptions::new().create(true).append(true).open(state.join("calls.jsonl")).unwrap();
                let entry = json!({"command": command, "fields": Value::Object(fields.clone())});
                log.write_all(py_dumps_sorted(&entry).as_bytes()).unwrap();
                log.write_all(b"\n").unwrap();
            }
            let (result, error) = answer(&command, &Value::Object(fields));
            let mut reply = json!({"id": ident, "ok": error.is_none()});
            if let Some(error) = error {
                reply.as_object_mut().unwrap().insert("error".into(), error);
            } else {
                reply.as_object_mut().unwrap().insert("result".into(), result.unwrap_or(Value::Null));
            }
            reply
        };
        if writer.write_all(py_dumps(&reply).as_bytes()).is_err() || writer.write_all(b"\n").is_err() {
            return;
        }
        let _ = writer.flush();
    }
}

/// `read_calls`: the daemon's calls, one parsed JSON object per line.
pub fn read_calls(state: &Path) -> Vec<Value> {
    let path = state.join("calls.jsonl");
    if !path.is_file() {
        return Vec::new();
    }
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// `install`: a fake engine install and JDK that pass `backends.inspect`, with the settings that
/// name them. The executables are any 64-bit PE.
pub fn install(folder: &Path, release: &str, protocol: i64, client_version: &str, capabilities: Option<Value>) -> Vec<(String, String)> {
    let engine = folder.join("engine");
    for relative in [
        "Ghidra/Framework/Utility/lib",
        "Ghidra/Features/HeadlessSession/lib",
        "Ghidra/Features/HeadlessSession/support",
        "Ghidra/Features/Decompiler/os/win_x86_64",
    ] {
        std::fs::create_dir_all(engine.join(relative)).unwrap();
    }
    std::fs::write(engine.join("Ghidra/application.properties"), "application.version=12.3\napplication.java.min=21\n").unwrap();
    std::fs::write(engine.join("Ghidra/Framework/Utility/lib/Utility.jar"), b"PK").unwrap();
    crate::testlib::write_stored_zip(
        &engine.join("Ghidra/Features/HeadlessSession/lib/HeadlessSession.jar"),
        "hydra.properties",
        format!("hydra.version={release}\n").as_bytes(),
    );
    std::fs::write(engine.join("Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe"), b"MZ").unwrap();
    let client = engine.join("Ghidra/Features/HeadlessSession/support/ghidra_session.py");
    let caps = py_dumps(&capabilities.clone().unwrap_or_else(|| json!({"trace": 1})));
    std::fs::write(&client, client_script(protocol, client_version, release, &caps)).unwrap();
    let jdk = folder.join("jdk");
    std::fs::create_dir_all(jdk.join("bin")).unwrap();
    std::fs::write(jdk.join("release"), "JAVA_VERSION=\"25.0.1\"\n").unwrap();
    crate::nativehost::build_pe(&jdk.join("bin/java.exe"), None);
    crate::nativehost::build_pe(&jdk.join("bin/javac.exe"), None);
    vec![
        ("hydra_dir".into(), engine.to_string_lossy().into_owned()),
        ("hydra_client".into(), client.to_string_lossy().into_owned()),
        ("java_home".into(), jdk.to_string_lossy().into_owned()),
    ]
}

/// The CLIENT script, interpolated as Python's `%` formatting does. Never executed on the native
/// side: the file must exist for the backend inspection, not run.
fn client_script(protocol: i64, client_version: &str, release: &str, capabilities_json: &str) -> String {
    CLIENT_TEMPLATE
        .replace("%(protocol)d", &protocol.to_string())
        .replace("%(client_version)s", client_version)
        .replace("%(release)s", release)
        .replace("%(capabilities)r", &format!("\"{}\"", capabilities_json.replace('\\', "\\\\").replace('"', "\\\"")))
        .replace("%(script)r", "'fake_trace_daemon.py'")
}

const CLIENT_TEMPLATE: &str = include_str!("faketrace_client.txt");

#[cfg(test)]
mod tests {
    use super::*;

    /// The statics are transcribed, not copied: the oracle JSON the suite's case tables were
    /// extracted with carries the same data CPython computed, so compare the two exactly.
    #[test]
    fn the_statics_match_the_python_oracle() {
        let oracle: Value = serde_json::from_str(
            &std::fs::read_to_string(crate::testlib::repository().join("rust/crates/hydralysis-mcp/tests/trace_cases.json")).unwrap(),
        )
        .unwrap();
        let daemon = &oracle["daemon"];
        assert_eq!(Value::Array(rows()), daemon["rows"]);
        assert_eq!(json!(report_pages()), daemon["report_pages"]);
        assert_eq!(report_symbols(), daemon["report_symbols"]);
        let pairs: serde_json::Map<String, Value> = pair_rows().into_iter().map(|(k, v)| (k, Value::Array(v))).collect();
        assert_eq!(Value::Object(pairs), daemon["pair_rows"]);
    }

    #[test]
    fn the_daemon_answers_over_the_wire() {
        let scratch = crate::testlib::scratch();
        let state = scratch.path().join("state");
        let install = scratch.path().join("install");
        let daemon = FakeTrace::start(&state, &install, "12.3-hydra.6", json!({"trace": 1}));
        assert!(state.join("rusticre.json").is_file());
        let endpoint: Value = crate::testlib::read_json(&state.join("rusticre.json"));
        assert_eq!(endpoint["port"].as_u64().unwrap(), daemon.port as u64);
        let stream = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let ask = |writer: &mut TcpStream, reader: &mut BufReader<TcpStream>, text: &str| -> Value {
            writer.write_all(text.as_bytes()).unwrap();
            writer.write_all(b"\n").unwrap();
            writer.flush().unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        };
        let bad = ask(&mut writer, &mut reader, &py_dumps(&json!({"id": 1, "cmd": "hello", "token": "wrong"})));
        assert_eq!(bad["ok"], json!(false));
        let hello = ask(&mut writer, &mut reader, &py_dumps(&json!({"id": 2, "cmd": "hello", "token": daemon.token})));
        assert_eq!(hello["result"]["hydraVersion"], json!("12.3-hydra.6"));
        let open = ask(&mut writer, &mut reader, &py_dumps(&json!({"id": 3, "cmd": "trace_open", "session": "s1", "client": "c"})));
        assert_eq!(open["result"]["session"], json!("s1"));
        let calls = read_calls(&state);
        // hello is not logged; the open is, minus the LABELS keys
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["command"], json!("trace_open"));
        assert!(calls[0]["fields"].get("client").is_none());
        assert_eq!(calls[0]["fields"]["session"], json!("s1"));
        daemon.close();
    }
}
