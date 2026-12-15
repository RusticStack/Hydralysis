//! `tests/test_backend_stop_native.py` ported: `backend action=stop` through `hydralysis.exe`
//! when the engine refuses because other clients are connected.
//!
//! A refused stop must say so: the daemon is still running, who keeps it, and the stop record
//! that keeps background jobs from starting the daemon again is taken back (nothing was stopped).
//! A client that is only leaving does not make the stop fail: the refusal is asked again for a
//! short while. The engine is the fake daemon behind a real socket, whose `shutdown` answers as
//! the test says.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hy_test_harness::fakehydra;
use hy_test_harness::fakewire::{fake_install, fake_runtime, EngineError, WireDaemon};
use hy_test_harness::nativehost::Host;
use hy_test_harness::pyjson::py_dumps;
use hy_test_harness::testlib::scratch;
use serde_json::{json, Value};

fn other() -> Value {
    json!({"id": 7, "name": "hydralysis:4242", "harness": "agent-7", "connectedMs": 1500, "launcher": false, "running": []})
}

struct StopWorld {
    settings: Value,
    config: PathBuf,
    wire: WireDaemon,
    marker: PathBuf,
    shutdowns: Arc<Mutex<u64>>,
    #[allow(dead_code)]
    scratch: hy_test_harness::testlib::Scratch,
}

impl StopWorld {
    fn new() -> Option<Self> {
        let scratch = scratch();
        let root = scratch.path().to_path_buf();
        fakehydra::reset();
        let install = fake_install(&root.join("install"));
        let mut settings = json!({
            "root": root.join("data").to_string_lossy(),
            "hydra_dir": install.to_string_lossy(),
        });
        if let (Value::Object(target), Value::Object(runtime)) =
            (&mut settings, &fake_runtime(&root.join("runtime")))
        {
            for (key, value) in runtime {
                target.insert(key.clone(), value.clone());
            }
        }
        let wire = fakehydra::wire_daemon(
            std::path::Path::new(settings["root"].as_str().unwrap()),
            &install,
        );
        let config = root.join("config.json");
        // python writes json.dumps(settings): spaced, one line, no trailing newline
        std::fs::write(&config, py_dumps(&settings)).unwrap();
        let marker = std::path::Path::new(settings["root"].as_str().unwrap())
            .join("hydra")
            .join("state")
            .join("rusticre.stopped");
        // the launcher's own connection is never one of the reported clients
        wire.rewrite("status", |_fields, reply| {
            let mut reply = reply;
            reply["clients"] = json!([other(), {"id": 8, "name": "cli", "launcher": true}]);
            Ok(reply)
        });
        Some(Self {
            settings,
            config,
            wire,
            marker,
            shutdowns: Arc::new(Mutex::new(0)),
            scratch,
        })
    }

    /// `shutdown` refused TIMES times for one other client, then accepted: the daemon goes
    /// (its lock is released).
    fn refuse(&self, times: u64) {
        let shutdowns = self.shutdowns.clone();
        let handle = self.wire.close_handle();
        self.wire.rewrite("shutdown", move |_fields, reply| {
            let mut count = shutdowns.lock().unwrap();
            *count += 1;
            if *count <= times {
                let mut error = EngineError::new(
                    "conflict",
                    r#"1 other client(s) are connected; pass "force":true to stop anyway"#,
                );
                error.details = json!({"clients": 1});
                return Err(Box::new(error));
            }
            let handle = handle.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                handle.close();
            });
            Ok(reply)
        });
    }

    fn stop(&self, force: Option<bool>) -> (Value, f64) {
        let env = vec![
            (
                "HYDRALYSIS_ROOT".to_owned(),
                self.settings["root"].as_str().unwrap().to_owned(),
            ),
            (
                "HYDRALYSIS_CONFIG".to_owned(),
                self.config.to_string_lossy().to_string(),
            ),
        ];
        let Some(mut host) = Host::new(&env) else {
            return (json!({"unavailable": true}), 0.0);
        };
        let started = Instant::now();
        let mut arguments = json!({"action": "stop"});
        if let Some(force) = force {
            arguments["force"] = json!(force);
        }
        let reply = host.call("backend", Some(arguments));
        (reply, started.elapsed().as_secs_f64())
    }
}

macro_rules! world {
    () => {{
        if hy_test_harness::host::exe_path().is_none() {
            eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
            return;
        }
        StopWorld::new().expect("the world builds on any host")
    }};
}

#[test]
fn a_client_that_stays_is_reported_and_the_daemon_still_runs() {
    let world = world!();
    world.refuse(10_000);
    let (reply, took) = world.stop(None);
    let text = reply["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert!(
        text.contains("EngineError: conflict: the daemon was not stopped and is still running: 1 other client(s) are connected"),
        "{text}"
    );
    assert!(text.contains("hydralysis:4242"), "{text}"); // who keeps it
    assert!(!text.contains(r#""launcher": true"#), "{text}"); // the launcher's own connection is not one of them
    assert!(
        took >= 9.5,
        "a refusal is asked again for the grace before it is reported: {took}"
    );
    assert!(*world.shutdowns.lock().unwrap() > 5);
    assert!(
        !world.marker.exists(),
        "nothing was stopped: the stop record is taken back"
    );
    assert!(!world.wire.closing(), "the daemon still runs");
}

#[test]
fn an_earlier_stop_record_is_put_back() {
    let world = world!();
    std::fs::create_dir_all(world.marker.parent().unwrap()).unwrap();
    std::fs::write(&world.marker, r#"{"at_ms": 1, "pid": 1}"#).unwrap();
    world.refuse(10_000);
    let (reply, _took) = world.stop(None);
    assert!(
        reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert_eq!(
        r#"{"at_ms": 1, "pid": 1}"#,
        std::fs::read_to_string(&world.marker).unwrap()
    );
}

#[test]
fn a_client_that_is_leaving_does_not_fail_the_stop() {
    let world = world!();
    world.refuse(3);
    let (reply, took) = world.stop(None);
    assert!(
        !reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert!(
        reply["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains(r#""stopped": true"#),
        "{reply}"
    );
    assert_eq!(4, *world.shutdowns.lock().unwrap());
    assert!(took < 9.0, "{took}");
    assert!(
        world.marker.exists(),
        "a stop that stopped the daemon is recorded"
    );
}

#[test]
fn force_is_not_asked_again() {
    let world = world!();
    world.refuse(10_000);
    let (reply, took) = world.stop(Some(true));
    assert!(
        reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    assert_eq!(1, *world.shutdowns.lock().unwrap());
    assert!(took < 5.0, "{took}");
}
