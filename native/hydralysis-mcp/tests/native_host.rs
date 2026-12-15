//! `tests/test_native_host.py` ported: `hydralysis.exe` against the Python server it replaced, on
//! one world: `ghidra_run` here, `ghidra_query` in `query_native` (which uses this world's shape).
//!
//! `fakewire` puts the fake daemon behind the wire `hydra-client` speaks, so what runs is the
//! code a real daemon gets. Python's answers are the ones recorded at b8dd152.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use hy_test_harness::fakehydra::{self, IsolatingEngine};
use hy_test_harness::fakewire::{fake_install, fake_runtime, Engine, WireDaemon};
use hy_test_harness::nativehost::Host;
use hy_test_harness::pyjson::py_dumps_sorted;
use hy_test_harness::recordings::Recording;
use hy_test_harness::testlib::scratch;
use regex::Regex;
use serde_json::{json, Value};

/// What differs between two runs of the same call: the job's id and the clock.
fn normal(text: &str, root: &std::path::Path) -> String {
    let raw = root.to_string_lossy().to_string();
    let escaped = raw.replace('\\', "\\\\");
    let text = text.replace(&raw, "<root>").replace(&escaped, "<root>");
    let text = Regex::new(r"job-[0-9a-f]{12}")
        .unwrap()
        .replace_all(&text, "job-<id>");
    let text = Regex::new(r"basedOn=rev-\d+")
        .unwrap()
        .replace_all(&text, "basedOn=<rev>");
    Regex::new(r"duration=[0-9.]+s")
        .unwrap()
        .replace_all(&text, "duration=<s>")
        .to_string()
}

/// The questions of a call. The opens are not among them: a host keeps its connection and its
/// program open between calls.
fn asked(commands: &[String]) -> Vec<String> {
    commands
        .iter()
        .filter(|command| !matches!(command.as_str(), "hello" | "open_project" | "open_program"))
        .cloned()
        .collect()
}

fn calls_table() -> Vec<(&'static str, Value)> {
    vec![
        // the sealed master, then a view; the isolation the engine is asked for follows
        (
            "no view of mine, the master",
            json!({"script": "Names", "options": {"as": "nobody"}}),
        ),
        ("no bag", json!({"script": "Names.java"})),
        (
            "arguments as a line",
            json!({"script": "Names", "args": "a  b", "view": "alice"}),
        ),
        (
            "arguments as a list",
            json!({"script": "Names", "args": ["a", 3, true, null], "view": "alice"}),
        ),
        (
            "no arguments",
            json!({"script": "Names", "args": [], "view": "alice"}),
        ),
        (
            "my view by name",
            json!({"script": "Names", "options": {"as": "alice"}}),
        ),
        (
            "worker on a view with overlays",
            json!({"script": "Names", "view": "alice", "timeout_s": 30}),
        ),
        (
            "exclusive",
            json!({"script": "Names", "view": "alice", "options": {"isolation": "exclusive"}}),
        ),
        (
            "private",
            json!({"script": "Names", "view": "alice", "options": {"isolation": "private"}}),
        ),
        (
            "shared",
            json!({"script": "Names", "view": "alice", "options": {"isolation": "shared"}}),
        ),
        (
            "readonly that changes nothing",
            json!({"script": "Names", "view": "alice", "options": {"readonly": true}}),
        ),
        (
            "readonly that changes something",
            json!({"script": "Names", "args": ["mutate"], "view": "alice", "options": {"readonly": true}}),
        ),
        (
            "a script that fails",
            json!({"script": "Deaf", "view": "alice"}),
        ),
        // refusals, each before anything runs
        ("no such script", json!({"script": "Missing"})),
        ("a script of another kind", json!({"script": "x.txt"})),
        ("a path", json!({"script": "../x.java"})),
        ("no script", json!({})),
        ("no target", json!({"target": "", "script": "Names"})),
        (
            "unknown target",
            json!({"target": "nope", "script": "Names"}),
        ),
        ("unsafe view", json!({"script": "Names", "view": "../up"})),
        (
            "timeout zero means the default",
            json!({"script": "Names", "timeout_s": 0}),
        ),
        ("timeout under", json!({"script": "Names", "timeout_s": -1})),
        (
            "timeout over",
            json!({"script": "Names", "timeout_s": 14401}),
        ),
        (
            "too many arguments",
            json!({"script": "Names", "args": (0..65).map(|_| "a").collect::<Vec<_>>()}),
        ),
        (
            "a long argument",
            json!({"script": "Names", "args": ["x".repeat(32769)]}),
        ),
        (
            "options not an object",
            json!({"script": "Names", "options": 3}),
        ),
        (
            "isolation unknown",
            json!({"script": "Names", "options": {"isolation": "global"}}),
        ),
        (
            "readonly not a boolean",
            json!({"script": "Names", "options": {"readonly": "yes"}}),
        ),
        (
            "an agent name that is refused",
            json!({"script": "Names", "options": {"as": "../x"}}),
        ),
    ]
}

fn old_engine_table() -> Vec<(&'static str, Value)> {
    vec![
        (
            "isolation on an engine without it",
            json!({"script": "Names", "options": {"isolation": "private"}}),
        ),
        (
            "readonly on an engine without it",
            json!({"script": "Names", "options": {"readonly": true}}),
        ),
        (
            "no options on an engine without it",
            json!({"script": "Names"}),
        ),
    ]
}

const CAPS: &str = r#"{"scriptIsolation": 2, "attemptedChanges": 1, "scriptSha256": 1}"#;

/// `test_userscripts.ModesCase`'s world on the socket, with a config file the host loads, and an
/// overlay in the view `alice`.
struct RunWorld {
    root: PathBuf,
    settings: Value,
    config: PathBuf,
    editor: Option<Host>,
    caps: Arc<Mutex<Value>>,
    #[allow(dead_code)]
    wire: WireDaemon,
    #[allow(dead_code)]
    scratch: hy_test_harness::testlib::Scratch,
}

impl RunWorld {
    fn new() -> Option<Self> {
        let scratch = scratch();
        let root = scratch.path().to_path_buf();
        let exe = root.join("owned.exe");
        std::fs::write(&exe, b"MZ a small owned executable").unwrap();
        let digest = hy_test_harness::views::sha256_hex(&std::fs::read(&exe).unwrap());
        {
            let shared = fakehydra::reset();
            let mut daemon = shared.lock().unwrap();
            let gpr = root.join("analysed").join("Owned").join("Owned.gpr");
            daemon.add_project(&gpr, &[("/owned.exe", json!({"sha256": digest}))]);
            daemon.hello_extra = json!({"protocol": 3, "capabilities": serde_json::from_str::<Value>(CAPS).unwrap()});
        }
        let scripts = root.join("scripts");
        std::fs::create_dir(&scripts).unwrap();
        for name in ["Names.java", "Deaf.java"] {
            std::fs::write(scripts.join(name), format!("// fixture {name}")).unwrap();
        }
        let gpr = root.join("analysed").join("Owned").join("Owned.gpr");
        let mut settings = json!({
            "root": root.join("data").to_string_lossy(),
            "hydra_dir": "x",
            "hydra_client": "x",
            "targets": {"owned": {"gpr": gpr.to_string_lossy(), "program": "/owned.exe", "exe": exe.to_string_lossy(),
                                  "scripts": scripts.to_string_lossy()}},
        });
        let install = fake_install(&root.join("install"));
        settings["hydra_dir"] = json!(install.to_string_lossy());
        if let (Value::Object(target), Value::Object(runtime)) =
            (&mut settings, &fake_runtime(&root.join("runtime")))
        {
            for (key, value) in runtime {
                target.insert(key.clone(), value.clone());
            }
        }
        let caps = Arc::new(Mutex::new(serde_json::from_str::<Value>(CAPS).unwrap()));
        let runs: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let factory = {
            let caps = caps.clone();
            let runs = runs.clone();
            std::sync::Arc::new(move |role: &str| {
                Box::new(IsolatingEngine::new(
                    json!({}),
                    role,
                    "",
                    caps.lock().unwrap().clone(),
                    runs.clone(),
                )) as Box<dyn Engine + Send>
            })
        };
        let wire = fakehydra::wire_daemon_with(
            std::path::Path::new(settings["root"].as_str().unwrap()),
            &install,
            factory,
        );
        let config = root.join("config.json");
        // python: json.dumps(settings, indent=2), no trailing newline
        std::fs::write(
            &config,
            hy_test_harness::pyjson::py_dumps_indent(&settings, 2),
        )
        .unwrap();
        let mut world = Self {
            root,
            settings,
            config,
            editor: None,
            caps,
            wire,
            scratch,
        };
        world.edit("alice", "Edited");
        fakehydra::daemon().lock().unwrap().calls.clear();
        Some(world)
    }

    fn environment(&self) -> Vec<(String, String)> {
        vec![
            (
                "HYDRALYSIS_ROOT".to_owned(),
                self.settings["root"].as_str().unwrap().to_owned(),
            ),
            (
                "HYDRALYSIS_CONFIG".to_owned(),
                self.config.to_string_lossy().to_string(),
            ),
        ]
    }

    fn host(&self) -> Option<Host> {
        let mut env = self.environment();
        env.push(("HYDRALYSIS_WORKER_IDLE_S".to_owned(), "60".to_owned()));
        Host::new(&env)
    }

    /// A rename in VIEW from its current revision, by the world's own host.
    fn edit(&mut self, view: &str, name: &str) -> Value {
        let mut options =
            json!({"source": "cited test evidence", "kind": "rename", "name": name, "view": view});
        if self.editor.is_none() {
            // Python's runner keeps its connection, and the view's program open with the edit
            // unsaved, for the whole test: so does this host.
            self.editor = self.host();
            assert!(self.editor.is_some(), "hydralysis.exe is not built");
        }
        let host = self.editor.as_mut().unwrap();
        let status = host.call(
            "ghidra_query",
            Some(json!({"target": "owned", "action": "status", "options": {"view": view}})),
        );
        assert!(
            !status
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{status}"
        );
        options["expect_revision"] =
            serde_json::from_str::<Value>(status["content"][0]["text"].as_str().unwrap()).unwrap()
                ["overlays"]["revision"]
                .clone();
        let reply = host.call(
            "ghidra_query",
            Some(json!({"target": "owned", "action": "type_edit", "address": "0x140001000", "options": options})),
        );
        assert!(
            !reply
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{reply}"
        );
        // Python's edit is in the view's program at once (unsaved); the host's is applied by the
        // next read of the view
        let synced = host.call(
            "ghidra_query",
            Some(json!({"target": "owned", "action": "function", "address": "0x140001000", "options": {"view": view}})),
        );
        assert!(
            !synced
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{synced}"
        );
        serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    fn calls(&self) -> Vec<String> {
        fakehydra::daemon()
            .lock()
            .unwrap()
            .calls
            .iter()
            .map(|(_, command, _)| command.clone())
            .collect()
    }

    fn records(&self) -> Vec<Value> {
        let jobs = std::path::Path::new(self.settings["root"].as_str().unwrap()).join("jobs");
        let mut rows: Vec<Value> = std::fs::read_dir(&jobs)
            .map(|entries| {
                entries
                    .filter_map(|entry| {
                        let path = entry.ok()?.path();
                        let name = path.file_name()?.to_string_lossy().to_string();
                        if name.starts_with("job-") && name.ends_with(".json") {
                            Some(
                                serde_json::from_str::<Value>(
                                    &std::fs::read_to_string(&path).unwrap(),
                                )
                                .unwrap(),
                            )
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        rows.sort_by_key(|row| row["created_at"].as_f64().unwrap_or(0.0).to_bits());
        rows
    }

    fn native(host: &mut Host, arguments: &Value) -> (bool, String) {
        let mut call = json!({"target": "owned"});
        if let (Value::Object(target), Value::Object(extra)) = (&mut call, arguments) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        let reply = host.call("ghidra_run", Some(call));
        (
            reply
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            reply["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
        )
    }

    fn recording(&self, case: &str) -> Recording {
        let mut recording = Recording::new("test_native_host", case).expect("recording");
        recording
            .relocate("ROOT", self.root.to_string_lossy())
            .expect("relocate");
        recording
    }

    fn compare(&mut self, case: &str, table: &[(&str, Value)]) {
        let mut recording = self.recording(case);
        let mut host = self.host().expect("host");
        Self::native(&mut host, &json!({"script": "Names", "view": "alice"})); // the view's one save is its own test
        for (label, arguments) in table {
            let before = fakehydra::daemon().lock().unwrap().calls.len();
            let (native_error, native_text) = Self::native(&mut host, arguments);
            let native_calls = self.calls()[before..].to_vec();
            assert!(
                hy_test_harness::processes::children_of(host.pid()).is_empty(),
                "a native ghidra_run started a worker"
            );
            let reference = recording
                .reference(label, false)
                .unwrap_or_else(|error| panic!("{label}: {error}"));
            let tuple = reference.as_tuple().expect("a (error, text, calls) tuple");
            let python_error = tuple[0].as_bool().unwrap();
            let python_text = tuple[1].as_str().unwrap();
            let python_calls: Vec<String> = tuple[2]
                .as_list()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect();
            assert_eq!(
                (python_error, normal(python_text, &self.root)),
                (native_error, normal(&native_text, &self.root)),
                "{label}"
            );
            assert_eq!(python_calls, asked(&native_calls), "{label}");
        }
    }
}

macro_rules! world {
    () => {{
        if hy_test_harness::host::exe_path().is_none() {
            eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
            return;
        }
        RunWorld::new().expect("the world builds")
    }};
}

// ---- GhidraRunDifferential -----------------------------------------------------------------------------

#[test]
fn a_worker_saves_the_unsaved_view_first_on_both() {
    let mut world = world!();
    let arguments = json!({"script": "Names", "view": "alice"});
    let (error, native) = {
        let mut host = world.host().expect("host");
        RunWorld::native(&mut host, &arguments)
    };
    assert!(!error, "{native}");
    assert!(native.contains("view_saved=yes"), "{native}");
    let native_calls = world.calls();
    assert!(
        native_calls.iter().any(|command| command == "save"),
        "{native_calls:?}"
    );
    world.edit("alice", "Again");
    fakehydra::daemon().lock().unwrap().calls.clear();
    let mut recording =
        world.recording("GhidraRunDifferential.test_a_worker_saves_the_unsaved_view_first_on_both");
    let reference = recording
        .reference("the saving run", false)
        .expect("reference");
    let tuple = reference.as_tuple().expect("tuple");
    let python_calls: Vec<String> = tuple[2]
        .as_list()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert!(
        !tuple[0].as_bool().unwrap(),
        "{}",
        tuple[1].as_str().unwrap_or("")
    );
    assert_eq!(
        normal(tuple[1].as_str().unwrap(), &world.root).replace("Again", "Edited"),
        normal(&native, &world.root)
    );
    assert_eq!(python_calls, asked(&native_calls));
}

#[test]
fn every_reply_and_refusal_matches_the_python_server() {
    let mut world = world!();
    world.compare(
        "GhidraRunDifferential.test_every_reply_and_refusal_matches_the_python_server",
        &calls_table(),
    );
}

#[test]
fn an_engine_without_isolation_gets_the_same_answers() {
    let mut world = world!();
    fakehydra::daemon().lock().unwrap().hello_extra = json!({});
    *world.caps.lock().unwrap() = json!({});
    world.compare(
        "GhidraRunDifferential.test_an_engine_without_isolation_gets_the_same_answers",
        &old_engine_table(),
    );
}

#[test]
fn the_job_records_carry_the_same_fields() {
    let world = world!();
    let wanted = [
        "worker on a view with overlays",
        "readonly that changes something",
        "a script that fails",
    ];
    let calls: Vec<Value> = calls_table()
        .into_iter()
        .filter(|(label, _)| wanted.contains(label))
        .map(|(_, arguments)| arguments)
        .collect();
    {
        let mut host = world.host().expect("host");
        for arguments in &calls {
            RunWorld::native(&mut host, arguments);
        }
    }
    let native = world.records();
    // `seal`: the digest of the record, which holds the moving fields
    let moving = [
        "job_id",
        "started_at",
        "created_at",
        "finished_at",
        "duration_s",
        "program",
        "view_saves",
        "based_on",
        "seal",
    ];
    let mut recording =
        world.recording("GhidraRunDifferential.test_the_job_records_carry_the_same_fields");
    let reference = recording.reference("records", false).expect("records");
    let python = reference.as_list().expect("a list of records");
    assert_eq!(native.len(), python.len());
    for (mine, theirs) in native.iter().zip(python.iter()) {
        let theirs = theirs.as_dict().expect("a record");
        let mut their_keys: Vec<&str> = theirs.iter().filter_map(|(key, _)| key.as_str()).collect();
        let mut my_keys: Vec<&str> = mine
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        their_keys.sort();
        my_keys.sort();
        assert_eq!(their_keys, my_keys);
        for (key, their_value) in theirs {
            let key = key.as_str().unwrap();
            if moving.contains(&key) {
                continue;
            }
            assert_eq!(
                their_value.as_str().unwrap(),
                normal(&py_dumps_sorted(&mine[key]), &world.root),
                "{key}"
            );
        }
    }
}

// ---- GhidraRunStartsNoPython (win32-only in python; the snapshot is a stub elsewhere) ---------

#[test]
fn a_session_of_ghidra_run_starts_no_process_and_is_the_only_client() {
    let world = world!();
    let mut host = world.host().expect("host");
    let initialize = host.request(
        "initialize",
        Some(json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})),
        std::time::Duration::from_secs(30),
    );
    assert!(initialize
        .map(|reply| reply.windows(8).any(|w| w == b"\"result\""))
        .unwrap_or(false));
    assert!(hy_test_harness::processes::children_of(host.pid()).is_empty());
    world.wire.clear_commands();
    for (_label, arguments) in calls_table() {
        RunWorld::native(&mut host, &arguments);
        assert!(
            hy_test_harness::processes::children_of(host.pid()).is_empty(),
            "{_label}"
        );
    }
    let commands = world.wire.commands();
    assert!(commands.iter().any(|(_, command)| command == "script"));
    let clients: std::collections::HashSet<String> =
        commands.iter().map(|(client, _)| client.clone()).collect();
    assert_eq!(
        clients,
        std::collections::HashSet::from([format!("rusticre:{}", host.pid())])
    );
}

#[test]
fn with_no_daemon_the_launcher_answers_and_no_worker_starts() {
    // Starting a daemon is the Rust launcher's. On an install it cannot start, its refusal is the
    // reply, with no worker.
    let world = world!();
    world.wire.close();
    let mut host = world.host().expect("host");
    let reply = host.call(
        "ghidra_run",
        Some(json!({"target": "owned", "options": {"isolation": "global"}})),
    );
    assert!(
        reply["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("options.isolation"),
        "{reply}"
    );
    assert!(
        hy_test_harness::processes::children_of(host.pid()).is_empty(),
        "a refusal of the arguments needs no daemon"
    );
    let reply = host.call(
        "ghidra_run",
        Some(json!({"target": "owned", "script": "Names"})),
    );
    assert!(
        reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert!(
        hy_test_harness::processes::children_of(host.pid()).is_empty(),
        "no daemon is the launcher's, not a worker's"
    );
}
