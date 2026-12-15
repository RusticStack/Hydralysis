//! `tests/test_views_native.py` ported: views, publish, rebase and merge (PROTOCOL-3.md 4.7, 4.8,
//! 4.10, D45) through `hydralysis.exe`, on the fake daemon behind a real socket.
//!
//! Behavioral, not byte-differential: the same calls with the same assertions as the python suite.
//! Under nextest every test is its own process, so the fakehydra singleton is naturally isolated
//! the way python's reset-per-test isolated it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hy_test_harness::fakehydra;
use hy_test_harness::nativehost::Host;
use hy_test_harness::testlib::scratch;
use serde_json::{json, Value};

const A: &str = "0x140001000";
const B: &str = "0x140001100";
const C: &str = "0x140001200";

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The JSON of a reply's text: a result, or the object after a refusal's `Type: ` prefix.
fn payload(reply: &Value) -> Value {
    let text = reply["content"][0]["text"].as_str().unwrap_or("");
    let start = text.find('{');
    match start {
        None => json!({"text": text}),
        Some(at) => serde_json::from_str(&text[at..]).unwrap_or(json!({"text": text})),
    }
}

/// One target on the fake daemon (with effects), registered in the configuration the executable
/// loads, and one MCP host every call of a test goes through. python's setUp, in the constructor.
struct ViewWorld {
    root: PathBuf,
    exe: PathBuf,
    settings: Value,
    config: PathBuf,
    host: Host,
    #[allow(dead_code)] // held for its drop: closing the wire releases the daemon lock
    wire: hy_test_harness::fakewire::WireDaemon,
    #[allow(dead_code)]
    scratch: hy_test_harness::testlib::Scratch,
}

impl ViewWorld {
    fn new(extra_settings: Value) -> Option<Self> {
        let scratch = scratch();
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
        let install = hy_test_harness::fakewire::fake_install(&root.join("install"));
        let mut settings = json!({
            "root": root.join("data").to_string_lossy(),
            "hydra_dir": install.to_string_lossy(),
            "backup_roots": [{"path": root.join("backups").to_string_lossy()}],
        });
        if let (Value::Object(target), Value::Object(runtime)) = (
            &mut settings,
            &hy_test_harness::fakewire::fake_runtime(&root.join("runtime")),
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
                hy_test_harness::pyjson::py_dumps_indent(&settings, 2)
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

    fn gpr(&self) -> PathBuf {
        self.root.join("analysed").join("Owned").join("Owned.gpr")
    }

    // ---- calls ---------------------------------------------------------------

    fn query(&mut self, action: &str, address: &str, options: Value) -> (bool, Value) {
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

    fn ok(&mut self, action: &str, address: &str, options: Value) -> Value {
        let (error, body) = self.query(action, address, options);
        assert!(!error, "{body}");
        body
    }

    fn refused(&mut self, action: &str, address: &str, options: Value) -> Value {
        let (error, body) = self.query(action, address, options);
        assert!(error, "{body}");
        body
    }

    fn status(&mut self, view: &str) -> Value {
        self.ok("status", "", json!({"view": view}))
    }

    fn revision(&mut self, view: &str) -> u64 {
        self.status(view)["overlays"]["revision"].as_u64().unwrap()
    }

    fn edit(&mut self, name: &str, address: &str, view: &str, extra: Value) -> Value {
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

    fn seal(&mut self, view: &str, extra: Value) -> Value {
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
    fn job(&mut self, sealed: &Value, seconds: u64) -> Value {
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
    fn decided(&mut self, sealed: &Value, view: &str) -> Value {
        self.job(sealed, 120);
        self.ok(
            "status",
            "",
            json!({"view": view, "show": "queue", "csid": sealed["csid"]}),
        )["changeset"]
            .clone()
    }

    /// Seal and wait: the decision (`result`), or the refusal (`error_payload`).
    fn publish(&mut self, view: &str, extra: Value) -> Value {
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

    fn rebase(&mut self, view: &str, extra: Value) -> (bool, Value) {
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

    fn merge(&mut self, source: &str, destination: &str, extra: Value) -> (bool, Value) {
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

    fn name_of(&mut self, address: &str, view: &str) -> String {
        self.ok("decompile", address, json!({"view": view}))["function"]["name"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn changes(&mut self, view: &str) -> Vec<Value> {
        self.ok("status", "", json!({"view": view, "show": "changes"}))["changes"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    fn pending(&mut self, view: &str) -> Vec<String> {
        self.changes(view)
            .iter()
            .filter(|change| change["state"] == json!("pending"))
            .map(|change| change["id"].as_str().unwrap().to_owned())
            .collect()
    }
}

/// The publish leader stopped at its first engine call until released: a queue forms behind it.
struct Hold {
    entered: Arc<(Mutex<bool>, Condvar)>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl ViewWorld {
    fn hold(&self) -> Hold {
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

    fn let_go(&self, hold: &Hold) {
        self.wire.remove_before("fork_project");
        let (lock, condvar) = &*hold.release;
        *lock.lock().unwrap() = true;
        condvar.notify_all();
    }
}

impl Hold {
    fn wait_entered(&self, seconds: u64) -> bool {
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

/// python's `@needs_binary`: the test body returns early where the executable cannot run.
macro_rules! world {
    () => {
        match ViewWorld::new(json!({})) {
            Some(world) => world,
            None => {
                eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
                return;
            }
        }
    };
    ($settings:expr) => {
        match ViewWorld::new($settings) {
            Some(world) => world,
            None => {
                eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
                return;
            }
        }
    };
}

fn names(world: &mut ViewWorld, addresses: &[&str], view: &str) -> Vec<String> {
    addresses
        .iter()
        .map(|address| world.name_of(address, view))
        .collect()
}

// ---- Publish ---------------------------------------------------------------------------------------------

#[test]
fn a_publish_makes_one_generation_that_the_manifest_and_the_log_name() {
    let mut world = world!();
    world.edit("Mine", A, "one", json!({}));
    let sealed = world.seal("one", json!({}));
    assert_eq!(sealed["publish_pending"]["state"], json!("publish_pending"));
    assert_eq!(sealed["position"], json!(1));
    assert!(sealed["csid"].as_str().unwrap().starts_with("c-"));
    let result = world.job(&sealed, 120)["result"].clone();
    assert_eq!(result["outcome"], json!("applied"));
    assert_eq!(result["generation"], json!(1));
    assert_eq!(result["base_generation"], json!(0));
    let outcomes: Vec<&str> = result["record_outcomes"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(outcomes, vec!["applied"]);
    let changeset = world.ok(
        "status",
        "",
        json!({"view": "one", "show": "queue", "csid": sealed["csid"]}),
    )["changeset"]
        .clone();
    assert_eq!(changeset["state"], json!("done"));
    assert_eq!(changeset["outcome"], json!("applied"));
    assert_eq!(changeset["generation"], json!(1));
    assert_eq!(world.name_of(A, "shared"), "Mine"); // the master now answers with it
}

#[test]
fn the_publishing_view_is_finalized_in_one_store_write() {
    let mut world = world!();
    let record = world.edit("Mine", A, "one", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    let status = world.status("one");
    assert_eq!(status["overlays"]["pending"], json!(0));
    assert_eq!(status["overlays"]["committed"], json!(1));
    let changes = world.changes("one");
    let rows: Vec<(&str, &str)> = changes
        .iter()
        .map(|change| {
            (
                change["id"].as_str().unwrap(),
                change["state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(rows, vec![(record.as_str().unwrap(), "committed")]);
    assert_eq!(status["base"]["generation"], json!(1));
    assert!(status.get("stale").is_none());
    assert_eq!(world.name_of(A, "one"), "Mine");
}

#[test]
fn an_edit_read_before_the_finalize_of_its_view_is_rebased_when_its_subject_was_not_published() {
    let mut world = world!();
    world.edit("Mine", A, "one", json!({}));
    let before = world.revision("one");
    world.publish("one", json!({}));
    let result = world.ok(
        "type_edit",
        B,
        json!({"kind": "rename", "name": "Other", "source": "test", "view": "one", "expect_revision": before}),
    );
    assert_eq!(result["revision"], json!(3));
    assert_eq!(result["rebased"], json!(true));
}

#[test]
fn an_edit_read_before_the_finalize_of_its_view_still_conflicts_on_a_published_subject() {
    let mut world = world!();
    world.edit("Mine", A, "one", json!({}));
    let before = world.revision("one");
    world.publish("one", json!({}));
    let body = world.refused(
        "type_edit",
        A,
        json!({"kind": "rename", "name": "Again", "source": "test", "view": "one", "expect_revision": before}),
    );
    assert_eq!(body["conflict"], json!("overlay revision changed"));
    assert_eq!(body["overlapping"], json!([format!("address:{A}")]));
}

#[test]
fn the_same_pending_records_sealed_twice_are_one_changeset() {
    let mut world = world!();
    world.edit("Mine", A, "one", json!({}));
    let hold = world.hold();
    let first = world.seal("one", json!({}));
    let second = world.seal("one", json!({}));
    world.let_go(&hold);
    assert_eq!(first["csid"], second["csid"]);
    assert_eq!(second["reused"], json!(true));
    assert_eq!(world.decided(&first, "one")["outcome"], json!("applied"));
}

#[test]
fn a_publish_needs_the_confirmation_the_revision_and_records() {
    let mut world = world!();
    world.edit("Mine", A, "one", json!({}));
    let revision = world.revision("one");
    let body = world.refused(
        "type_edit",
        "",
        json!({"kind": "publish", "view": "one", "expect_revision": revision}),
    );
    assert_eq!(body["error"], json!("confirmation_required"));
    let body = world.refused(
        "type_edit",
        "",
        json!({"kind": "publish", "confirm_one_way_upgrade": true, "view": "one", "expect_revision": 0}),
    );
    assert_eq!(body["error"], json!("revision_changed"));
    world.refused(
        "type_edit",
        "",
        json!({"kind": "publish", "confirm_one_way_upgrade": true, "view": "one"}),
    );
    world.refused(
        "type_edit",
        "",
        json!({"kind": "publish", "confirm_one_way_upgrade": true, "view": "one", "expect_revision": 1, "surprise": 1}),
    );
    let body = world.refused(
        "type_edit",
        "",
        json!({"kind": "publish", "confirm_one_way_upgrade": true, "view": "two", "expect_revision": 0}),
    );
    assert_eq!(body["error"], json!("nothing_to_commit")); // a view with no records
}

#[test]
fn records_added_while_a_changeset_waits_stay_pending() {
    let mut world = world!();
    let first = world.edit("First", A, "one", json!({}))["overlay_id"].clone();
    let hold = world.hold();
    let sealed = world.seal("one", json!({}));
    let later = world.edit("Later", B, "one", json!({}))["overlay_id"].clone();
    world.let_go(&hold);
    let result = world.job(&sealed, 120)["result"].clone();
    let ids: Vec<&str> = result["record_outcomes"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(ids, vec![first.as_str().unwrap()]);
    assert_eq!(
        world.pending("one"),
        vec![later.as_str().unwrap().to_owned()]
    );
}

#[test]
fn two_views_on_different_subjects_publish_one_after_the_other_and_the_second_is_rebased() {
    let mut world = world!();
    world.edit("FromOne", A, "one", json!({}));
    world.edit("FromTwo", B, "two", json!({}));
    let sealed_one = world.seal("one", json!({}));
    assert_eq!(
        world.job(&sealed_one, 120)["result"]["outcome"],
        json!("applied")
    );
    let sealed_two = world.seal("two", json!({}));
    assert!(sealed_one["csid"].as_str().unwrap() < sealed_two["csid"].as_str().unwrap());
    let result = world.job(&sealed_two, 120)["result"].clone();
    assert_eq!(result["outcome"], json!("rebased"));
    assert_eq!(result["generation"], json!(2));
    assert_eq!(result["base_generation"], json!(1));
    assert_eq!(
        names(&mut world, &[A, B], "shared"),
        vec!["FromOne", "FromTwo"]
    );
    assert_eq!(world.status("two")["base"]["generation"], json!(2));
}

#[test]
fn a_conflict_publishes_nothing_names_the_editor_and_keeps_the_records_pending() {
    let mut world = world!();
    world.edit("Theirs", A, "one", json!({}));
    let record = world.edit("Mine", A, "two", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    let sealed = world.seal("two", json!({}));
    let job = world.job(&sealed, 120);
    assert_eq!(job["state"], json!("failed"), "{job}");
    let body = &job["error_payload"];
    assert_eq!(body["error"], json!("publish_conflict"));
    let conflict = &body["conflicts"][0];
    assert_eq!(conflict["subject"], json!(format!("address:{A}")));
    assert_eq!(conflict["field"], json!("name"));
    assert_eq!(conflict["theirs"], json!("Theirs"));
    assert_eq!(conflict["mine"], json!("Mine"));
    let generations: Vec<u64> = conflict["editors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["generation"].as_u64().unwrap())
        .collect();
    assert_eq!(generations, vec![1]);
    assert_eq!(conflict["editors"][0]["views"], json!(["one"]));
    let queue = world.ok(
        "status",
        "",
        json!({"view": "two", "show": "queue", "csid": sealed["csid"]}),
    );
    assert_eq!(queue["changeset"]["outcome"], json!("conflict"));
    let recent: Vec<u64> = queue["recent"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row.get("generation").and_then(Value::as_u64))
        .collect();
    assert_eq!(recent, vec![1]); // no generation was made
    assert_eq!(
        world.pending("two"),
        vec![record.as_str().unwrap().to_owned()]
    ); // never dropped
    assert_eq!(world.name_of(A, "shared"), "Theirs");
}

#[test]
fn a_changeset_with_a_conflict_and_a_clean_record_publishes_the_clean_one_and_reports_the_conflict()
{
    let mut world = world!();
    world.edit("Theirs", A, "one", json!({}));
    let mine = world.edit("Mine", A, "two", json!({}))["overlay_id"].clone();
    let other = world.edit("Other", B, "two", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    let sealed = world.seal("two", json!({}));
    let job = world.job(&sealed, 120);
    let refusal = &job["error_payload"];
    assert_eq!(job["state"], json!("failed"));
    assert_eq!(refusal["error"], json!("publish_conflict"));
    assert_eq!(refusal["generation"], json!(2));
    assert_eq!(refusal["published"], json!([other]));
    let conflict_rows: Vec<(&str, String)> = refusal["conflicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["id"].as_str().unwrap(),
                row["subject"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        conflict_rows,
        vec![(mine.as_str().unwrap(), format!("address:{A}"))]
    );
    assert!(refusal["message"]
        .as_str()
        .unwrap()
        .contains("published in generation 2"));
    assert!(!refusal["message"]
        .as_str()
        .unwrap()
        .contains("nothing was published"));
    let changeset = world.ok(
        "status",
        "",
        json!({"view": "two", "show": "queue", "csid": sealed["csid"]}),
    )["changeset"]
        .clone();
    assert_eq!(changeset["outcome"], json!("conflict"));
    assert_eq!(changeset["generation"], json!(2));
    assert_eq!(
        names(&mut world, &[A, B], "shared"),
        vec!["Theirs", "Other"]
    );
    let changes = world.changes("two");
    let rows: Vec<(String, &str)> = changes
        .iter()
        .map(|change| {
            (
                change["address"].as_str().unwrap().to_owned(),
                change["state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![(A.to_owned(), "pending"), (B.to_owned(), "committed")]
    );
    let (error, rebased) = world.rebase("two", json!({}));
    assert!(!error, "{rebased}");
    assert_eq!(rebased["outcome"], json!("conflict"));
    let subjects: Vec<&str> = rebased["conflicts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["subject"].as_str().unwrap())
        .collect();
    assert_eq!(subjects, vec![format!("address:{A}")]);
}

#[test]
fn done_means_settled_a_read_and_an_edit_right_after_it_need_no_wait() {
    let mut world = world!();
    for cycle in 0..5 {
        world.edit(&format!("Mine{cycle}"), A, "one", json!({}));
        let sealed = world.seal("one", json!({}));
        let deadline = Instant::now() + Duration::from_secs(60);
        let changeset = loop {
            let changeset = world.ok(
                "status",
                "",
                json!({"view": "one", "show": "queue", "csid": sealed["csid"]}),
            )["changeset"]
                .clone();
            if changeset["state"] == json!("done") {
                break changeset;
            }
            assert!(Instant::now() < deadline, "{changeset}");
        };
        assert_eq!(changeset["outcome"], json!("applied"));
        let status = world.status("one");
        assert_eq!(
            status["base"]["generation"], changeset["generation"],
            "cycle {cycle}"
        );
        let revision = status["overlays"]["revision"].as_u64().unwrap();
        assert_eq!(world.name_of(A, "one"), format!("Mine{cycle}"));
        world.ok(
            "type_edit",
            B,
            json!({"kind": "rename", "name": format!("Next{cycle}"), "source": "cited test evidence", "view": "one", "expect_revision": revision}),
        );
        assert_eq!(
            world.revision("one"),
            revision + 1,
            "only the edit moved the revision"
        );
    }
}

#[test]
fn values_the_master_already_holds_converge_and_the_records_leave_the_view() {
    let mut world = world!();
    world.edit("Same", A, "one", json!({}));
    let record = world.edit("Same", A, "two", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    let result = world.publish("two", json!({}));
    assert_eq!(result["outcome"], json!("converged"));
    assert_eq!(result["generation"], json!(null));
    assert_eq!(result["converged"], json!([record]));
    assert!(world.pending("two").is_empty());
}

#[test]
fn a_record_published_from_another_view_matches_by_merged_from() {
    let mut world = world!();
    world.edit("Shared", A, "one", json!({}));
    let (error, merged) = world.merge("one", "two", json!({}));
    assert!(!error, "{merged}");
    assert_eq!(merged["merged"], json!(1));
    assert_eq!(world.publish("two", json!({}))["generation"], json!(1));
    // the first view still holds its record; publishing it again is "already in the master"
    let result = world.publish("one", json!({}));
    assert_eq!(result["outcome"], json!("skipped"));
    assert_eq!(result["generation"], json!(null));
}

#[test]
fn a_pending_view_edit_after_the_publish_sees_the_new_generation_as_its_base() {
    let mut world = world!();
    world.edit("One", A, "one", json!({}));
    world.publish("one", json!({}));
    assert_eq!(
        world.edit("More", B, "one", json!({}))["revision"],
        json!(3)
    ); // the view is not stale
    assert_eq!(names(&mut world, &[A, B], "one"), vec!["One", "More"]);
}

#[test]
fn a_publish_is_refused_by_a_tampered_generation() {
    let mut world = world!();
    world.edit("One", A, "one", json!({}));
    let first = world.publish("one", json!({}));
    std::fs::write(first["gpr"].as_str().unwrap(), "someone wrote here").unwrap();
    world.edit("Two", B, "two", json!({}));
    let sealed = world.seal("two", json!({}));
    let job = world.job(&sealed, 30);
    assert_ne!(
        job.get("result")
            .and_then(|result| result.get("outcome"))
            .cloned()
            .unwrap_or(Value::Null),
        json!("applied"),
        "{job}"
    );
    let changeset = world
        .ok(
            "status",
            "",
            json!({"view": "two", "show": "queue", "csid": sealed["csid"]}),
        )
        .get("changeset")
        .cloned()
        .unwrap_or(json!({}));
    assert_ne!(
        changeset.get("state").cloned().unwrap_or(Value::Null),
        json!("done"),
        "{changeset}"
    );
    assert!(!world.pending("two").is_empty());
}

// ---- Queue (publish_batch_max 1) -------------------------------------------------------------------------

macro_rules! queue_world {
    () => {
        match ViewWorld::new(json!({"publish_batch_max": 1})) {
            Some(world) => world,
            None => {
                eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
                return;
            }
        }
    };
}

#[test]
fn the_queue_is_first_in_first_out_and_position_and_eta_are_reported() {
    let mut world = queue_world!();
    let addresses = [A, B, C];
    for (index, view) in ["v0", "v1", "v2"].iter().enumerate() {
        world.edit(&format!("Name{index}"), addresses[index], view, json!({}));
    }
    let hold = world.hold();
    let sealed: Vec<Value> = ["v0", "v1", "v2"]
        .iter()
        .map(|view| world.seal(view, json!({})))
        .collect();
    assert!(hold.wait_entered(60), "the leader never reached the engine");
    let positions: Vec<u64> = sealed
        .iter()
        .map(|item| item["position"].as_u64().unwrap())
        .collect();
    assert_eq!(positions, vec![1, 2, 3]);
    assert!(sealed[2]["etaMs"].is_null()); // nothing was measured yet
    let status = world.ok("status", "", json!({"show": "queue", "view": "v2"}));
    let queued: Vec<&str> = status["queue"]["changesets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["csid"].as_str().unwrap())
        .collect();
    let expected: Vec<&str> = sealed
        .iter()
        .map(|item| item["csid"].as_str().unwrap())
        .collect();
    assert_eq!(queued, expected);
    world.let_go(&hold);
    let decided: Vec<Value> = sealed
        .iter()
        .zip(["v0", "v1", "v2"].iter())
        .map(|(item, view)| world.decided(item, view))
        .collect();
    let rows: Vec<(&str, &str, u64)> = decided
        .iter()
        .map(|item| {
            (
                item["state"].as_str().unwrap(),
                item["outcome"].as_str().unwrap(),
                item["generation"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("done", "applied", 1),
            ("done", "rebased", 2),
            ("done", "rebased", 3)
        ]
    );
    assert_eq!(
        world.ok("status", "", json!({"show": "queue", "view": "v0"}))["queue"]["changesets"],
        json!([])
    );
    assert_eq!(
        names(&mut world, &[A, B, C], "shared"),
        vec!["Name0", "Name1", "Name2"]
    );
}

// ---- Batch (publish_batch_max 3) -------------------------------------------------------------------------

macro_rules! batch_world {
    () => {
        match ViewWorld::new(json!({"publish_batch_max": 3})) {
            Some(world) => world,
            None => {
                eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
                return;
            }
        }
    };
}

/// The changesets of VIEWS sealed while the leader of a first one (view `zero`, subject C) is held
/// inside its build: when it is let go, they are what the queue holds.
fn gathered(world: &mut ViewWorld, views: &[&str]) -> Vec<Value> {
    world.edit("Blocker", C, "zero", json!({}));
    let hold = world.hold();
    let blocker = world.seal("zero", json!({}));
    assert!(hold.wait_entered(60), "the leader never reached the engine");
    let sealed: Vec<Value> = views
        .iter()
        .map(|view| world.seal(view, json!({})))
        .collect();
    world.let_go(&hold);
    assert_eq!(world.job(&blocker, 120)["result"]["generation"], json!(1));
    sealed
        .iter()
        .zip(views.iter())
        .map(|(item, view)| world.decided(item, view))
        .collect()
}

#[test]
fn a_batch_makes_one_generation_for_several_changesets_and_rejects_the_conflicting_one_alone() {
    let mut world = batch_world!();
    world.edit("First", A, "one", json!({}));
    world.edit("Second", B, "two", json!({}));
    world.edit("Clash", A, "three", json!({})); // the same subject as `one`, sealed after it
    let decided = gathered(&mut world, &["one", "three", "two"]);
    let outcomes: Vec<&str> = decided
        .iter()
        .map(|item| item["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, vec!["rebased", "conflict", "rebased"]);
    let generations: Vec<Value> = decided
        .iter()
        .map(|item| item.get("generation").cloned().unwrap_or(Value::Null))
        .collect();
    assert_eq!(generations, vec![json!(2), json!(null), json!(2)]); // one generation for the two that applied
    assert_eq!(
        names(&mut world, &[A, B, C], "shared"),
        vec!["First", "Second", "Blocker"]
    );
    assert!(!world.pending("three").is_empty()); // the loser's record is pending still
}

#[test]
fn a_later_changeset_in_a_batch_is_checked_against_the_one_before_it() {
    let mut world = batch_world!();
    world.edit("Early", A, "one", json!({}));
    world.edit("Late", A, "two", json!({}));
    let decided = gathered(&mut world, &["one", "two"]);
    // `two` rests on the original value, which `one` changes inside the same batch: a conflict
    let outcomes: Vec<&str> = decided
        .iter()
        .map(|item| item["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, vec!["rebased", "conflict"]);
    assert_eq!(world.name_of(A, "shared"), "Early");
}

// ---- Rebase ----------------------------------------------------------------------------------------------

/// View `two` holds a record on generation 0; view `one` publishes generation 1 meanwhile.
fn stale_view(world: &mut ViewWorld) -> Value {
    world.edit("FromOne", A, "one", json!({}));
    let record = world.edit("FromTwo", B, "two", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    record
}

#[test]
fn a_view_is_stale_after_a_publish_refuses_edits_with_next_and_the_editors_and_keeps_answering() {
    let mut world = world!();
    world.edit("FromOne", A, "one", json!({}));
    world.edit("FromTwo", B, "two", json!({}));
    world.edit("AlsoTwo", A, "two", json!({}));
    world.publish("one", json!({}));
    assert_eq!(world.name_of(B, "two"), "FromTwo"); // reads keep answering from its working copy
    let revision = world.revision("two");
    let body = world.refused(
        "type_edit",
        C,
        json!({"kind": "rename", "name": "More", "source": "cited test evidence", "view": "two", "expect_revision": revision}),
    );
    assert_eq!(body["error"], json!("stale_view"));
    assert_eq!(body["stale"], json!("master_generation_changed"));
    assert_eq!(body["next"]["options"]["kind"], json!("rebase"));
    assert_eq!(body["next"]["options"]["expect_revision"], json!(revision));
    let editors: Vec<(u64, &str)> = body["editors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["generation"].as_u64().unwrap(),
                item["views"][0].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(editors, vec![(1, "one")]);
    assert_eq!(body["head"]["generation"], json!(1));
}

#[test]
fn a_clean_rebase_keeps_the_record_and_moves_the_base() {
    let mut world = world!();
    let record = stale_view(&mut world);
    let (error, result) = world.rebase("two", json!({}));
    assert!(!error, "{result}");
    assert_eq!(result["rebased"], json!(true));
    assert_eq!(result["outcome"], json!("clean"));
    assert_eq!(result["kept"], json!([record]));
    assert_eq!(result["verified"], json!(true));
    assert_eq!(result["from_generation"], json!(0));
    assert_eq!(result["to_generation"], json!(1));
    assert_eq!(world.status("two")["base"]["generation"], json!(1));
    assert_eq!(
        names(&mut world, &[A, B], "two"),
        vec!["FromOne", "FromTwo"]
    ); // the new base plus the replayed record
    assert_eq!(
        world.edit("Again", C, "two", json!({}))["revision"],
        json!(3)
    ); // not stale any more
    assert_eq!(
        world.rebase("two", json!({})).1["outcome"],
        json!("up_to_date")
    );
}

#[test]
fn a_rebased_view_publishes_as_applied() {
    let mut world = world!();
    stale_view(&mut world);
    assert!(!world.rebase("two", json!({})).0);
    assert_eq!(world.publish("two", json!({}))["outcome"], json!("applied"));
}

#[test]
fn the_value_the_master_already_holds_converges() {
    let mut world = world!();
    world.edit("Same", A, "one", json!({}));
    let record = world.edit("Same", A, "two", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    let (error, result) = world.rebase("two", json!({}));
    assert!(!error, "{result}");
    assert_eq!(result["converged"], json!([record]));
    assert_eq!(result["kept"], json!([]));
    assert!(world.pending("two").is_empty());
    assert_eq!(world.status("two")["base"]["generation"], json!(1));
}

#[test]
fn a_conflict_changes_nothing_and_lists_what_the_master_holds() {
    let mut world = world!();
    world.edit("Theirs", A, "one", json!({}));
    let record = world.edit("Mine", A, "two", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    let before = (world.changes("two"), world.revision("two"));
    let (_error, result) = world.rebase("two", json!({}));
    assert_eq!(result["ok"], json!(false));
    assert_eq!(result["rebased"], json!(false));
    assert_eq!(result["outcome"], json!("conflict"));
    let conflict = &result["conflicts"][0];
    assert_eq!(conflict["id"], record);
    assert_eq!(conflict["subject"], json!(format!("address:{A}")));
    assert_eq!(conflict["field"], json!("name"));
    assert_eq!(conflict["master_now"], json!("Theirs"));
    assert_eq!(conflict["after"], json!("Mine"));
    assert_eq!(
        conflict["before"],
        json!(format!("FUN_{}", A.trim_start_matches("0x")))
    );
    assert_eq!(conflict["editors"][0]["generation"], json!(1));
    assert_eq!((world.changes("two"), world.revision("two")), before); // untouched
    assert_eq!(world.name_of(A, "two"), "Mine"); // and the view still answers from its own copy
}

#[test]
fn resolve_take_mine_keeps_the_record_re_anchored_to_the_master_value() {
    let mut world = world!();
    world.edit("Theirs", A, "one", json!({}));
    let record = world.edit("Mine", A, "two", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    let (error, result) = world.rebase(
        "two",
        json!({"resolve": {format!("address:{A}"): "take_mine"}}),
    );
    assert!(!error, "{result}");
    assert_eq!(result["outcome"], json!("resolved"));
    assert_eq!(result["kept"], json!([record]));
    assert_eq!(result["reanchored"], json!([record]));
    assert_eq!(
        world.changes("two")[0]["effects"][0]["before"],
        json!("Theirs")
    );
    assert_eq!(world.name_of(A, "two"), "Mine");
    assert_eq!(world.publish("two", json!({}))["outcome"], json!("applied")); // it now rests on the master's value
    assert_eq!(world.name_of(A, "shared"), "Mine");
}

#[test]
fn resolve_keep_drops_the_record_and_the_records_that_rest_on_it() {
    let mut world = world!();
    world.edit("Theirs", A, "one", json!({}));
    let first = world.edit("Mine", A, "two", json!({}))["overlay_id"].clone();
    let second = world.edit("MineAgain", A, "two", json!({}))["overlay_id"].clone();
    let other = world.edit("Unrelated", B, "two", json!({}))["overlay_id"].clone();
    world.publish("one", json!({}));
    let (error, result) = world.rebase("two", json!({"resolve": {format!("address:{A}"): "keep"}}));
    assert!(!error, "{result}");
    let mut dropped: Vec<String> = result["dropped_keep"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect();
    dropped.sort();
    let mut expected: Vec<String> = [first, second]
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect();
    expected.sort();
    assert_eq!(dropped, expected);
    assert_eq!(result["kept"], json!([other.clone()]));
    assert_eq!(
        world.pending("two"),
        vec![other.as_str().unwrap().to_owned()]
    );
    assert_eq!(
        names(&mut world, &[A, B], "two"),
        vec!["Theirs", "Unrelated"]
    );
}

#[test]
fn the_expected_revision_must_match() {
    let mut world = world!();
    stale_view(&mut world);
    let (error, body) = world.rebase("two", json!({"expect_revision": 0}));
    assert!(error, "{body}");
    assert!(body.get("conflict").is_some());
}

#[test]
fn a_view_with_no_lineage_has_nothing_to_rebase() {
    let mut world = world!();
    world.edit("Mine", A, "one", json!({}));
    assert_eq!(
        world.rebase("one", json!({})).1["outcome"],
        json!("up_to_date")
    );
}

// ---- Merge -----------------------------------------------------------------------------------------------

#[test]
fn records_move_to_the_destination_with_new_ids_and_merged_from() {
    let mut world = world!();
    let first = world.edit("One", A, "src", json!({}));
    let second = world.edit("Two", B, "src", json!({}));
    let (error, result) = world.merge("src", "dst", json!({}));
    assert!(!error, "{result}");
    assert_eq!(result["outcome"], json!("merged"));
    assert_eq!(result["merged"], json!(2));
    let new_ids: Vec<&str> = result["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    assert!(!new_ids.contains(&first["overlay_id"].as_str().unwrap()));
    assert!(!new_ids.contains(&second["overlay_id"].as_str().unwrap()));
    let afters: Vec<String> = world
        .changes("dst")
        .iter()
        .map(|item| item["effects"][0]["after"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(afters, vec!["One".to_owned(), "Two".to_owned()]);
    assert_eq!(names(&mut world, &[A, B], "dst"), vec!["One", "Two"]);
    assert_eq!(world.revision("dst"), 2);
}

#[test]
fn a_second_merge_is_idempotent_and_the_next_one_takes_only_what_is_new() {
    let mut world = world!();
    world.edit("One", A, "src", json!({}));
    assert!(!world.merge("src", "dst", json!({})).0);
    assert_eq!(world.merge("src", "dst", json!({})).1["merged"], json!(0));
    world.edit("Two", B, "src", json!({}));
    assert_eq!(world.merge("src", "dst", json!({})).1["merged"], json!(1));
    assert_eq!(world.changes("dst").len(), 2);
}

#[test]
fn a_conflict_is_returned_with_theirs_and_mine_and_nothing_is_merged() {
    let mut world = world!();
    world.edit("Source", A, "src", json!({}));
    world.edit("Destination", A, "dst", json!({}));
    let before = world.changes("dst");
    let (_error, result) = world.merge("src", "dst", json!({}));
    assert_eq!(result["ok"], json!(false));
    assert_eq!(result["outcome"], json!("conflict"));
    assert_eq!(result["merged"], json!(0));
    let conflict = &result["conflicts"][0];
    assert_eq!(conflict["subject"], json!(format!("address:{A}")));
    assert_eq!(conflict["theirs"], json!("Destination"));
    assert_eq!(conflict["mine"], json!("Source"));
    assert_eq!(world.changes("dst"), before);
}

#[test]
fn resolve_take_mine_applies_over_the_destination_and_keep_leaves_it() {
    let mut world = world!();
    world.edit("Source", A, "src", json!({}));
    world.edit("Destination", A, "dst", json!({}));
    let (error, kept) = world.merge(
        "src",
        "dst",
        json!({"resolve": {format!("address:{A}"): "keep"}}),
    );
    assert!(!error, "{kept}");
    assert_eq!(kept["merged"], json!(0));
    assert_ne!(kept["kept_destination"], json!([]));
    assert_eq!(world.name_of(A, "dst"), "Destination");
    assert_eq!(world.merge("src", "dst", json!({})).1["merged"], json!(0)); // decided, so not offered again
    world.edit("Again", A, "src", json!({}));
    let (error, taken) = world.merge(
        "src",
        "dst",
        json!({"resolve": {format!("address:{A}"): "take_mine"}}),
    );
    assert!(!error, "{taken}");
    assert_eq!(taken["merged"], json!(1));
    assert_eq!(world.name_of(A, "dst"), "Again");
}

#[test]
fn a_value_the_destination_already_holds_is_converged_not_appended() {
    let mut world = world!();
    world.edit("Same", A, "src", json!({}));
    world.edit("Same", A, "dst", json!({}));
    let (error, result) = world.merge("src", "dst", json!({}));
    assert!(!error, "{result}");
    assert_eq!(result["merged"], json!(0));
    assert_eq!(result["converged"].as_array().unwrap().len(), 1);
    assert_eq!(world.changes("dst").len(), 1);
}

#[test]
fn two_opposite_merges_at_once_do_not_deadlock() {
    let mut world = world!();
    world.edit("One", A, "left", json!({}));
    world.edit("Two", B, "right", json!({}));
    let Some(mut other) = Host::new(&[
        (
            "HYDRALYSIS_ROOT".to_owned(),
            world.settings["root"].as_str().unwrap().to_owned(),
        ),
        (
            "HYDRALYSIS_CONFIG".to_owned(),
            world.config.to_string_lossy().to_string(),
        ),
        ("HYDRALYSIS_WORKER_IDLE_S".to_owned(), "60".to_owned()),
    ]) else {
        eprintln!("no executable; skipping");
        return;
    };
    let revision_right = world.revision("right");
    let revision_left = world.revision("left");
    let args_left = json!({"target": "owned", "action": "type_edit", "timeout_s": 120,
        "options": {"kind": "merge", "from": "left", "view": "right", "expect_revision": revision_right}});
    let args_right = json!({"target": "owned", "action": "type_edit", "timeout_s": 120,
        "options": {"kind": "merge", "from": "right", "view": "left", "expect_revision": revision_left}});
    let outcomes: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let outcomes_left = outcomes.clone();
    let outcomes_right = outcomes.clone();
    // left runs on this world's host — the host is not Sync, so its half runs inline after starting
    // the other thread, exactly the interleaving python gets from its two threads
    let right_thread = std::thread::spawn(move || {
        let reply = other.call("ghidra_query", Some(args_right));
        let merged = payload(&reply)
            .get("merged")
            .cloned()
            .unwrap_or(Value::Null);
        outcomes_right
            .lock()
            .unwrap()
            .push(("right".to_owned(), merged));
    });
    let reply = world.host.call("ghidra_query", Some(args_left));
    let merged = payload(&reply)
        .get("merged")
        .cloned()
        .unwrap_or(Value::Null);
    outcomes_left
        .lock()
        .unwrap()
        .push(("left".to_owned(), merged));
    let joined = right_thread.join();
    assert!(joined.is_ok(), "a merge deadlocked or panicked");
    let outcomes = outcomes.lock().unwrap();
    let left = outcomes
        .iter()
        .find(|(name, _)| name == "left")
        .map(|(_, value)| value.clone())
        .unwrap_or(Value::Null);
    let right = outcomes
        .iter()
        .find(|(name, _)| name == "right")
        .map(|(_, value)| value.clone())
        .unwrap_or(Value::Null);
    assert_eq!(left, json!(1), "outcomes: {outcomes:?}");
    assert_eq!(right, json!(1), "outcomes: {outcomes:?}");
    assert_eq!(names(&mut world, &[A, B], "left"), vec!["One", "Two"]);
    assert_eq!(names(&mut world, &[A, B], "right"), vec!["One", "Two"]);
}

#[test]
fn a_stale_view_is_refused_with_stale_view() {
    let mut world = world!();
    world.edit("One", A, "src", json!({}));
    world.edit("Mine", B, "dst", json!({}));
    world.edit("Head", C, "other", json!({}));
    world.publish("other", json!({}));
    let (error, body) = world.merge("src", "dst", json!({}));
    assert!(error, "{body}");
    assert_eq!(body["error"], json!("stale_view"));
}

// ---- PerAgentViews: callers that name themselves with `options.as` -----------------------------------------

fn ask(
    world: &mut ViewWorld,
    agent: &str,
    action: &str,
    address: &str,
    options: Value,
) -> (bool, Value) {
    let mut options = options;
    if let Value::Object(map) = &mut options {
        map.insert("as".to_owned(), json!(agent));
    } else {
        options = json!({"as": agent});
    }
    world.query(action, address, options)
}

fn revision_of(world: &mut ViewWorld, agent: &str) -> u64 {
    ask(world, agent, "status", "", json!({})).1["view_revision"]
        .as_u64()
        .unwrap()
}

fn rename(world: &mut ViewWorld, agent: &str, name: &str, address: &str, extra: Value) -> Value {
    let mut extra = extra;
    let revision = match extra.get("expect_revision") {
        Some(value) if !value.is_null() => {
            let revision = value.as_u64().unwrap();
            if let Value::Object(map) = &mut extra {
                map.remove("expect_revision");
            }
            revision
        }
        _ => revision_of(world, agent),
    };
    let mut options = json!({
        "kind": "rename",
        "name": name,
        "source": "cited test evidence",
        "expect_revision": revision,
    });
    if let (Value::Object(target), Value::Object(extra)) = (&mut options, &extra) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    let (error, body) = ask(world, agent, "type_edit", address, options);
    assert!(!error, "{body}");
    body
}

fn seen(world: &mut ViewWorld, agent: &str, address: &str, options: Value) -> String {
    let (error, body) = ask(world, agent, "decompile", address, options);
    assert!(!error, "{body}");
    body["function"]["name"].as_str().unwrap().to_owned()
}

fn publish_as(world: &mut ViewWorld, agent: &str) -> Value {
    let revision = revision_of(world, agent);
    let (error, sealed) = ask(
        world,
        agent,
        "type_edit",
        "",
        json!({"kind": "publish", "confirm_one_way_upgrade": true, "expect_revision": revision}),
    );
    assert!(!error, "{sealed}");
    world.job(&sealed, 120)
}

#[test]
fn an_edit_goes_to_the_agents_own_view_and_every_other_caller_reads_the_master() {
    let mut world = world!();
    rename(&mut world, "agent-1", "Mine", A, json!({}));
    assert_eq!(seen(&mut world, "agent-1", A, json!({})), "Mine");
    assert_eq!(seen(&mut world, "agent-2", A, json!({})), "FUN_140001000");
    assert_eq!(world.name_of(A, "shared"), "FUN_140001000");
}

#[test]
fn the_shared_view_and_every_agent_view_keep_the_mandatory_expect_revision() {
    let mut world = world!();
    for options in [json!({"view": "shared"}), json!({})] {
        let mut full = json!({"kind": "rename", "name": "X", "source": "cited"});
        if let (Value::Object(target), Value::Object(extra)) = (&mut full, &options) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        let (error, refused) = ask(&mut world, "agent-1", "type_edit", A, full);
        assert!(error, "{refused}");
        assert_eq!(refused["error"], json!("expect_revision_required"));
        assert_eq!(refused["current_revision"], json!(0));
    }
}

#[test]
fn a_stale_expect_revision_is_rebased_or_refused_naming_the_other_editor() {
    let mut world = world!();
    rename(&mut world, "agent-1", "One", A, json!({}));
    let revision = revision_of(&mut world, "agent-1");
    rename(&mut world, "agent-1", "Two", A, json!({})); // a second caller of the same id edits the same subject
    assert!(
        rename(
            &mut world,
            "agent-1",
            "Three",
            C,
            json!({"expect_revision": revision})
        )["rebased"]
            .as_bool()
            .unwrap(),
        "a different subject is rebased"
    );
    let (error, refused) = ask(
        &mut world,
        "agent-1",
        "type_edit",
        A,
        json!({"kind": "rename", "name": "Mine-too", "source": "cited", "expect_revision": revision}),
    );
    assert!(error, "{refused}");
    assert_eq!(refused["conflict"], json!("overlay revision changed"));
    let subjects: Vec<&str> = refused["subjects_changed_since"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(subjects.contains(&format!("address:{A}").as_str()));
    assert!(
        refused["latest_editor"].is_object() || refused["latest_editor"].is_string(),
        "the conflict names the editor"
    );
    assert_eq!(
        seen(&mut world, "agent-1", A, json!({})),
        "Two",
        "the stale edit was not applied over the other caller's"
    );
}

#[test]
fn a_reply_names_view_agent_base_and_the_staleness_when_the_view_is_behind() {
    let mut world = world!();
    rename(&mut world, "agent-1", "Mine", A, json!({}));
    rename(&mut world, "agent-2", "Theirs", B, json!({}));
    assert_eq!(
        publish_as(&mut world, "agent-2")["result"]["outcome"],
        json!("applied")
    );
    let reply = ask(&mut world, "agent-1", "decompile", A, json!({})).1;
    assert_eq!(reply["stale"], json!({"base": 0, "head": 1, "behind": 1}));
    assert_eq!(reply["base"]["generation"], json!(0));
    assert_eq!(reply["function"]["name"], json!("Mine"));
    let master = ask(&mut world, "agent-3", "decompile", A, json!({})).1;
    assert!(
        master.get("stale").is_none(),
        "a master read is never stale"
    );
    assert_eq!(master["base"]["generation"], json!(1));
}

#[test]
fn an_edit_in_a_view_that_is_behind_is_rebased_first_when_that_is_clean() {
    let mut world = world!();
    rename(&mut world, "agent-1", "Mine", A, json!({}));
    rename(&mut world, "agent-2", "Theirs", B, json!({}));
    publish_as(&mut world, "agent-2");
    let edited = rename(&mut world, "agent-1", "More", C, json!({}));
    assert_eq!(edited["auto_rebased"]["to_generation"], json!(1));
    assert_eq!(edited["base"]["generation"], json!(1));
    assert!(edited.get("stale").is_none());
    assert_eq!(seen(&mut world, "agent-1", A, json!({})), "Mine");
    assert_eq!(seen(&mut world, "agent-1", B, json!({})), "Theirs");
    assert_eq!(seen(&mut world, "agent-1", C, json!({})), "More");
}

#[test]
fn an_edit_that_would_conflict_with_the_head_is_refused_with_stale_view_naming_the_editors() {
    let mut world = world!();
    rename(&mut world, "agent-1", "Mine", A, json!({}));
    rename(&mut world, "agent-2", "Theirs", A, json!({}));
    publish_as(&mut world, "agent-2");
    let revision = revision_of(&mut world, "agent-1");
    let (error, refused) = ask(
        &mut world,
        "agent-1",
        "type_edit",
        B,
        json!({"kind": "rename", "name": "More", "source": "cited", "expect_revision": revision}),
    );
    assert!(error, "{refused}");
    assert_eq!(refused["error"], json!("stale_view"));
    assert!(
        refused["editors"]
            .as_array()
            .is_some_and(|editors| !editors.is_empty()),
        "stale_view names the editors that moved the head"
    );
    assert_eq!(refused["next"]["options"]["kind"], json!("rebase"));
    assert_eq!(
        seen(&mut world, "agent-1", A, json!({})),
        "Mine",
        "the view keeps answering from what it has"
    );
}

#[test]
fn follow_head_moves_a_clean_view_and_rebases_a_dirty_one_when_that_is_clean() {
    let mut world = world!();
    rename(&mut world, "agent-1", "Mine", A, json!({}));
    rename(&mut world, "agent-2", "Theirs", B, json!({}));
    publish_as(&mut world, "agent-2");
    let reply = ask(
        &mut world,
        "agent-1",
        "decompile",
        B,
        json!({"follow": "head"}),
    )
    .1;
    assert_eq!(reply["function"]["name"], json!("Theirs"));
    assert_eq!(reply["base"]["generation"], json!(1));
    assert!(reply.get("stale").is_none());
    assert_eq!(
        seen(&mut world, "agent-9", B, json!({"follow": "head"})),
        "Theirs"
    );
}

#[test]
fn status_with_follow_head_answers_from_the_store_the_rebase_wrote() {
    let mut world = world!();
    rename(&mut world, "agent-1", "Mine", A, json!({}));
    rename(&mut world, "agent-2", "Theirs", B, json!({}));
    publish_as(&mut world, "agent-2");
    let reply = ask(
        &mut world,
        "agent-1",
        "status",
        "",
        json!({"follow": "head"}),
    )
    .1;
    assert_eq!(reply["base"]["generation"], json!(1));
    assert!(reply.get("stale").is_none());
    // python reads the revision AFTER the follow=head status: the rebase the read wrote is in it
    assert_eq!(
        reply["view_revision"],
        json!(revision_of(&mut world, "agent-1"))
    );
}
