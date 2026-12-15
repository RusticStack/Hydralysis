//! `ViewWorld`: one target on the fake daemon behind a real socket, registered in the
//! configuration the executable loads, and one MCP host every call of a test goes through —
//! python's `test_views_native.ViewWorld`, shared by every view suite the way the python
//! suites imported it from `test_views_native`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::fakehydra;
use crate::nativehost::Host;

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The JSON of a reply's text: a result, or the object after a refusal's `Type: ` prefix.
pub fn payload(reply: &Value) -> Value {
    let text = reply["content"][0]["text"].as_str().unwrap_or("");
    let start = text.find('{');
    match start {
        None => json!({"text": text}),
        Some(at) => serde_json::from_str(&text[at..]).unwrap_or(json!({"text": text})),
    }
}

/// One target on the fake daemon (with effects), registered in the configuration the executable
/// loads, and one MCP host every call of a test goes through. python's setUp, in the constructor.
pub struct ViewWorld {
    pub root: PathBuf,
    pub exe: PathBuf,
    pub settings: Value,
    pub config: PathBuf,
    pub host: Host,
    #[allow(dead_code)] // held for its drop: closing the wire releases the daemon lock
    pub wire: crate::fakewire::WireDaemon,
    #[allow(dead_code)]
    pub scratch: crate::testlib::Scratch,
}

impl ViewWorld {
    pub fn new(extra_settings: Value) -> Option<Self> {
        let scratch = crate::testlib::scratch();
        let root = scratch.path().to_path_buf();
        let exe = root.join("owned.exe");
        std::fs::write(&exe, b"MZ a small owned executable").unwrap();
        let digest = sha256_hex(&std::fs::read(&exe).unwrap());
        fakehydra::reset();
        {
            let shared = fakehydra::daemon();
            let mut daemon = shared.lock().unwrap();
            daemon.effects = true;
            let gpr = root.join("analysed").join("Owned").join("Owned.gpr");
            daemon.add_project(
                &gpr,
                &[("/owned.exe", json!({"sha256": digest, "functions": 3}))],
            );
            daemon.hello_extra = json!({"protocol": 3, "capabilities": {"scriptIsolation": 2, "attemptedChanges": 1, "scriptSha256": 1}});
        }
        let install = crate::fakewire::fake_install(&root.join("install"));
        let mut settings = json!({
            "root": root.join("data").to_string_lossy(),
            "hydra_dir": install.to_string_lossy(),
            "backup_roots": [{"path": root.join("backups").to_string_lossy()}],
        });
        if let (Value::Object(target), Value::Object(runtime)) = (
            &mut settings,
            &crate::fakewire::fake_runtime(&root.join("runtime")),
        ) {
            for (key, value) in runtime {
                target.insert(key.clone(), value.clone());
            }
        }
        if let (Value::Object(target), Value::Object(extra)) = (&mut settings, &extra_settings) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        let wire = fakehydra::wire_daemon(Path::new(settings["root"].as_str().unwrap()), &install);
        let config = root.join("config.json");
        std::fs::write(
            &config,
            format!(
                "{}\n",
                crate::pyjson::py_dumps_indent(&settings, 2)
            ),
        )
        .unwrap();
        let host = Host::new(&[
            (
                "HYDRALYSIS_ROOT".to_owned(),
                settings["root"].as_str().unwrap().to_owned(),
            ),
            (
                "HYDRALYSIS_CONFIG".to_owned(),
                config.to_string_lossy().to_string(),
            ),
            ("HYDRALYSIS_WORKER_IDLE_S".to_owned(), "60".to_owned()),
        ])?;
        let mut world = Self {
            root,
            exe,
            settings,
            config,
            host,
            wire,
            scratch,
        };
        // registered as a caller registers an analysed project: adopted in place (targets.json)
        let adopted = world.host.call(
            "prepare",
            Some(json!({"action": "adopt", "path": world.gpr().to_string_lossy(), "exe": world.exe.to_string_lossy(), "target": "owned"})),
        );
        assert!(
            !adopted
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{adopted}"
        );
        Some(world)
    }

    pub fn gpr(&self) -> PathBuf {
        self.root.join("analysed").join("Owned").join("Owned.gpr")
    }

    // ---- calls ---------------------------------------------------------------

    pub fn query(&mut self, action: &str, address: &str, options: Value) -> (bool, Value) {
        let mut arguments = json!({"target": "owned", "action": action, "timeout_s": 120});
        if !address.is_empty() {
            arguments["address"] = json!(address);
        }
        if !options.is_null() && options != json!({}) {
            arguments["options"] = options;
        }
        let reply = self.host.call("ghidra_query", Some(arguments));
        (
            reply
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            payload(&reply),
        )
    }

    pub fn ok(&mut self, action: &str, address: &str, options: Value) -> Value {
        let (error, body) = self.query(action, address, options);
        assert!(!error, "{body}");
        body
    }

    pub fn refused(&mut self, action: &str, address: &str, options: Value) -> Value {
        let (error, body) = self.query(action, address, options);
        assert!(error, "{body}");
        body
    }

    pub fn status(&mut self, view: &str) -> Value {
        self.ok("status", "", json!({"view": view}))
    }

    pub fn revision(&mut self, view: &str) -> u64 {
        self.status(view)["overlays"]["revision"].as_u64().unwrap()
    }

    pub fn edit(&mut self, name: &str, address: &str, view: &str, extra: Value) -> Value {
        let revision = self.revision(view);
        let mut options = json!({
            "kind": "rename",
            "name": name,
            "source": "cited test evidence",
            "view": view,
            "expect_revision": revision,
        });
        if let (Value::Object(target), Value::Object(extra)) = (&mut options, &extra) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        self.ok("type_edit", address, options)
    }

    pub fn seal(&mut self, view: &str, extra: Value) -> Value {
        let revision = self.revision(view);
        let mut options = json!({
            "kind": "publish",
            "confirm_one_way_upgrade": true,
            "view": view,
            "expect_revision": revision,
        });
        if let (Value::Object(target), Value::Object(extra)) = (&mut options, &extra) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        self.ok("type_edit", "", options)
    }

    /// The publish job's record once it has ended: `result` when decided, `error_payload` when refused.
    pub fn job(&mut self, sealed: &Value, seconds: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        loop {
            let record = payload(&self.host.call("job", Some(json!({"id": sealed["id"]}))));
            let state = record.get("state").and_then(Value::as_str).unwrap_or("");
            if !matches!(state, "queued" | "running") || Instant::now() > deadline {
                return record;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// What `status show=queue` says of the changeset, once its job ended.
    pub fn decided(&mut self, sealed: &Value, view: &str) -> Value {
        self.job(sealed, 120);
        self.ok(
            "status",
            "",
            json!({"view": view, "show": "queue", "csid": sealed["csid"]}),
        )["changeset"]
            .clone()
    }

    /// Seal and wait: the decision (`result`), or the refusal (`error_payload`).
    pub fn publish(&mut self, view: &str, extra: Value) -> Value {
        let sealed = self.seal(view, extra);
        let record = self.job(&sealed, 120);
        record
            .get("result")
            .filter(|value| !value.is_null())
            .cloned()
            .or_else(|| {
                record
                    .get("error_payload")
                    .filter(|value| !value.is_null())
                    .cloned()
            })
            .unwrap_or(record)
    }

    pub fn rebase(&mut self, view: &str, extra: Value) -> (bool, Value) {
        let mut extra = extra;
        let revision = match extra.get("expect_revision") {
            Some(value) if !value.is_null() => {
                let revision = value.clone();
                if let Value::Object(map) = &mut extra {
                    map.remove("expect_revision");
                }
                revision
            }
            _ => json!(self.revision(view)),
        };
        let mut options = json!({"kind": "rebase", "view": view, "expect_revision": revision});
        if let (Value::Object(target), Value::Object(extra)) = (&mut options, &extra) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        self.query("type_edit", "", options)
    }

    pub fn merge(&mut self, source: &str, destination: &str, extra: Value) -> (bool, Value) {
        let mut extra = extra;
        let revision = match extra.get("expect_revision") {
            Some(value) if !value.is_null() => {
                let revision = value.clone();
                if let Value::Object(map) = &mut extra {
                    map.remove("expect_revision");
                }
                revision
            }
            _ => json!(self.revision(destination)),
        };
        let mut options = json!({"kind": "merge", "view": destination, "expect_revision": revision, "from": source});
        if let (Value::Object(target), Value::Object(extra)) = (&mut options, &extra) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        self.query("type_edit", "", options)
    }

    pub fn name_of(&mut self, address: &str, view: &str) -> String {
        self.ok("decompile", address, json!({"view": view}))["function"]["name"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    pub fn changes(&mut self, view: &str) -> Vec<Value> {
        self.ok("status", "", json!({"view": view, "show": "changes"}))["changes"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    pub fn pending(&mut self, view: &str) -> Vec<String> {
        self.changes(view)
            .iter()
            .filter(|change| change["state"] == json!("pending"))
            .map(|change| change["id"].as_str().unwrap().to_owned())
            .collect()
    }
}

/// The publish leader stopped at its first engine call until released: a queue forms behind it.
pub struct Hold {
    entered: Arc<(Mutex<bool>, Condvar)>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl ViewWorld {
    pub fn hold(&self) -> Hold {
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let entered2 = entered.clone();
        let release2 = release.clone();
        self.wire.before("fork_project", move |_fields| {
            let (lock, condvar) = &*entered2;
            *lock.lock().unwrap() = true;
            condvar.notify_all();
            let (lock, condvar) = &*release2;
            let mut released = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            while !*released {
                let (guard, _timeout) = condvar
                    .wait_timeout(released, Duration::from_millis(200))
                    .unwrap();
                released = guard;
                if Instant::now() > deadline {
                    break;
                }
            }
        });
        Hold { entered, release }
    }

    pub fn let_go(&self, hold: &Hold) {
        self.wire.remove_before("fork_project");
        let (lock, condvar) = &*hold.release;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }
}

impl Hold {
    pub fn wait_entered(&self, seconds: u64) -> bool {
        let (lock, condvar) = &*self.entered;
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut entered = lock.lock().unwrap();
        while !*entered {
            let (guard, _timeout) = condvar
                .wait_timeout(entered, Duration::from_millis(200))
                .unwrap();
            entered = guard;
            if Instant::now() > deadline {
                return false;
            }
        }
        true
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let (lock, condvar) = &*self.release;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }
}

