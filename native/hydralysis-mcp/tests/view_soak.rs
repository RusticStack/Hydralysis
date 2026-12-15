//! `tests/test_view_soak.py` ported: gate 9.17 (soak) on `hydralysis.exe` — a view behind the head
//! is built from its own base generation (H), a read of such a view with no working copy answers
//! from that base (G), and publish and rebase cycles leave no superseded working copy open in the
//! engine (round 2, A). The real-engine halves (`RealEngine*`, `@needs_engines`) are not ported:
//! they are integration-only and skip in CI in python too.
//!
//! Behavioral, not byte-differential: the same calls with the same assertions as the python suite.
//! Under nextest every test is its own process, so the fakehydra singleton is naturally isolated
//! the way python's reset-per-test isolated it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hy_test_harness::fakehydra::{self, FakeEngine};
use hy_test_harness::fakewire::{Engine, EngineError};
use hy_test_harness::nativehost::Host;
use hy_test_harness::testlib::scratch;
use serde_json::{json, Value};

const A: &str = "0x140001000";
const B: &str = "0x140002000";
const C: &str = "0x140003000";

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// python's `str(Path(gpr).resolve()).lower()` for paths inside the test's own root.
fn norm(gpr: &Path) -> String {
    let resolved = gpr.canonicalize().unwrap_or_else(|_| gpr.to_path_buf());
    // rust canonicalize on windows yields `\\?\C:\...` verbatim paths; python's resolve does not.
    let text = resolved.to_string_lossy().replace("\\\\?\\", "");
    text.to_lowercase()
}

/// The JSON of a reply's text: a result, or the object after a refusal's `Type: ` prefix.
fn parse(text: &str) -> Value {
    let start = text.find('{');
    match start {
        None => json!({"text": text}),
        Some(at) => serde_json::from_str(&text[at..]).unwrap_or(json!({"text": text})),
    }
}

// ---- CallerEngine: test_view_soak's caller-aware engine subclass ---------------------------------------------------

fn callee_lines(view: &Value, callees: &[&str]) -> String {
    let mut out = String::new();
    for callee in callees {
        let fallback = format!("FUN_{}", callee.strip_prefix("0x").unwrap_or(callee));
        let name = view["names"]
            .get(*callee)
            .and_then(Value::as_str)
            .unwrap_or(&fallback);
        out.push_str(&format!("  {name}();\n"));
    }
    out
}

/// python's CallerEngine (`test_backups.CallerEngine` of b8dd152): CALLEES[address] lists the
/// functions it calls (its decompile prints their current names) and ROWS replaces the one-row
/// `functions` listing. Composition over FakeEngine, intercepting decompile and script, as the
/// python subclass does over super().
struct CallerEngine {
    inner: FakeEngine,
}

impl CallerEngine {
    const CALLEES: [(&'static str, &'static [&'static str]); 1] = [(B, &[A])];

    fn rows() -> Value {
        json!([
            {"address": A, "name": "FUN_140001000"},
            {"address": B, "name": "FUN_140002000"},
            {"address": C, "name": "FUN_140003000"},
        ])
    }

    fn factory() -> hy_test_harness::fakewire::EngineFactory {
        Arc::new(|role| {
            Box::new(CallerEngine {
                inner: FakeEngine::new(json!({}), role, ""),
            }) as Box<dyn Engine + Send>
        })
    }

    /// `_calls` of the python subclass: the callee lines of the view the program shows.
    fn calls_text(&self, program: &str, address: &str) -> Option<String> {
        let (_, callees) = Self::CALLEES.iter().find(|(key, _)| *key == address)?;
        let shared = fakehydra::daemon();
        let daemon = shared.lock().unwrap();
        let (ident, path) = program.split_once(':').unwrap_or((program, ""));
        let project = daemon
            .projects
            .values()
            .find(|project| project.get("id").and_then(Value::as_str) == Some(ident))?;
        let entry = &project["programs"][path];
        // python: self._view(entry) if program in self.writable or entry["live"] is not None else entry["saved"]
        let view = if self.inner.writable.contains(&program.to_owned()) || !entry["live"].is_null()
        {
            if entry["live"].is_null() {
                entry["saved"].clone()
            } else {
                entry["live"].clone()
            }
        } else {
            entry["saved"].clone()
        };
        Some(callee_lines(&view, callees))
    }
}

impl Engine for CallerEngine {
    fn call(&mut self, command: &str, fields: Value) -> Result<Value, Box<EngineError>> {
        if command == "decompile" {
            let mut out = self.inner.call(command, fields.clone())?;
            let program = fields
                .get("program")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let address = fields
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let max_chars = fields
                .get("maxChars")
                .and_then(Value::as_u64)
                .unwrap_or(32000) as usize;
            if let Some(calls) = self.calls_text(&program, &address) {
                let name = out["name"].as_str().unwrap_or("");
                let text = format!("void {name}(void) {{\n{calls}}}\n");
                // as the engine answers: the length of the whole text (gate 9.17)
                out["chars"] = json!(text.chars().count());
                out["c"] = json!(text.chars().take(max_chars).collect::<String>());
            }
            return Ok(out);
        }
        if command == "script" {
            let script = fields
                .get("script")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let program = fields
                .get("program")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let mut result = self.inner.call(command, fields)?;
            if script != "RusticQuery.java" {
                return Ok(result);
            }
            let output = result["output"].as_str().unwrap_or("");
            let mut out: Value = serde_json::from_str(output.trim_end()).unwrap_or(json!({}));
            if let Some(address) = out
                .get("function")
                .and_then(|function| function.get("address"))
                .and_then(Value::as_str)
                .map(str::to_owned)
            {
                if let Some(calls) = self.calls_text(&program, &address) {
                    let name = out["function"]["name"].as_str().unwrap_or("");
                    let text = format!("void {name}(void) {{\n{calls}}}\n");
                    out["c"] = json!(text.clone());
                    out["total_characters"] = json!(text.chars().count());
                    out["truncated"] = json!(false);
                }
            } else if out.get("functions").is_some() {
                out["functions"] = Self::rows();
            }
            result["output"] = json!(format!("{}\n", hy_test_harness::pyjson::py_dumps(&out)));
            return Ok(result);
        }
        self.inner.call(command, fields)
    }

    fn reset(&mut self) {
        self.inner.reset();
    }
}

// ---- the world ------------------------------------------------------------------------------------------------------

/// A target adopted by `hydralysis.exe` on the fake daemon behind the wire: three functions,
/// effects on, a lineage. `host` is one agent's MCP server for the whole test.
struct ExeWorld {
    root: PathBuf,
    settings: Value,
    host: Host,
    keys: HashMap<String, PathBuf>,
    #[allow(dead_code)] // held for its drop: closing the wire releases the daemon lock
    wire: hy_test_harness::fakewire::WireDaemon,
    #[allow(dead_code)]
    scratch: hy_test_harness::testlib::Scratch,
}

fn world() -> Option<ExeWorld> {
    ExeWorld::new(fakehydra::wire_daemon)
}

fn caller_world() -> Option<ExeWorld> {
    ExeWorld::new(|root, install| {
        fakehydra::wire_daemon_with(root, install, CallerEngine::factory())
    })
}

impl ExeWorld {
    fn new(wire: impl Fn(&Path, &Path) -> hy_test_harness::fakewire::WireDaemon) -> Option<Self> {
        let scratch = scratch();
        let root = scratch.path().to_path_buf();
        let exe = root.join("owned.exe");
        std::fs::write(&exe, b"MZ a small owned executable").unwrap();
        let digest = sha256_hex(&std::fs::read(&exe).unwrap());
        fakehydra::reset();
        let gpr = root.join("analysed").join("Owned").join("Owned.gpr");
        {
            let shared = fakehydra::daemon();
            let mut daemon = shared.lock().unwrap();
            daemon.effects = true;
            daemon.add_project(
                &gpr,
                &[("/owned.exe", json!({"sha256": digest, "functions": 3}))],
            );
            daemon.hello_extra = json!({"protocol": 3, "capabilities": {}});
        }
        let install = hy_test_harness::fakewire::fake_install(&root.join("install"));
        let mut settings = json!({
            "root": root.join("data").to_string_lossy(),
            "hydra_dir": install.to_string_lossy(),
        });
        if let (Value::Object(target), Value::Object(runtime)) = (
            &mut settings,
            &hy_test_harness::fakewire::fake_runtime(&root.join("runtime")),
        ) {
            for (key, value) in runtime {
                target.insert(key.clone(), value.clone());
            }
        }
        let wire = wire(Path::new(settings["root"].as_str().unwrap()), &install);
        let config = root.join("config.json");
        // python: json.dumps(self.settings) — the one-line spaced flavor, no trailing newline
        std::fs::write(&config, hy_test_harness::pyjson::py_dumps(&settings)).unwrap();
        let host = Self::new_host(&settings, &config)?;
        let mut world = Self {
            root,
            settings,
            host,
            keys: HashMap::new(),
            wire,
            scratch,
        };
        // adopted in place, as a caller registers an analysed project
        let gpr_text = world.gpr().to_string_lossy().to_string();
        let exe_text = exe.to_string_lossy().to_string();
        let adopted = world.host.call(
            "prepare",
            Some(json!({"action": "adopt", "path": gpr_text, "exe": exe_text, "target": "owned"})),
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

    fn new_host(settings: &Value, config: &Path) -> Option<Host> {
        Host::new(&[
            (
                "HYDRALYSIS_ROOT".to_owned(),
                settings["root"].as_str().unwrap().to_owned(),
            ),
            (
                "HYDRALYSIS_CONFIG".to_owned(),
                config.to_string_lossy().to_string(),
            ),
            ("HYDRALYSIS_WORKER_IDLE_S".to_owned(), "60".to_owned()),
        ])
    }

    fn end_host(&mut self) {
        // This agent's process ends; the next call is a new process (a new connection).
        self.host.close();
        let config = self.root.join("config.json");
        self.host =
            Self::new_host(&self.settings.clone(), &config).expect("the executable is present");
    }

    fn gpr(&self) -> PathBuf {
        self.root.join("analysed").join("Owned").join("Owned.gpr")
    }

    // ---- calls ---------------------------------------------------------------------

    fn call(&mut self, action: &str, address: &str, options: Value) -> (bool, String) {
        let mut arguments = json!({"target": "owned", "action": action, "options": options});
        if !address.is_empty() {
            arguments["address"] = json!(address);
        }
        let reply = self.host.call("ghidra_query", Some(arguments));
        let text = reply["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        (
            reply
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            text,
        )
    }

    fn ask(&mut self, action: &str, address: &str, options: Value) -> Value {
        let (error, text) = self.call(action, address, options);
        assert!(!error, "{text}");
        parse(&text)
    }

    fn refusal(&mut self, action: &str, address: &str, options: Value) -> Value {
        let (error, text) = self.call(action, address, options);
        assert!(error, "{text}");
        parse(&text)
    }

    fn revision(&mut self, view: &str) -> Value {
        self.ask("status", "", json!({"view": view}))["view_revision"].clone()
    }

    fn type_edit(&mut self, address: &str, view: &str, mut options: Value) -> Value {
        // A type_edit at the view's current revision, asked once: a publish reported `done` is
        // settled in its view, so nothing moves the revision after it.
        let revision = self.ask("status", "", json!({"view": view}))["view_revision"].clone();
        options["view"] = json!(view);
        options["expect_revision"] = revision;
        let (error, text) = self.call("type_edit", address, options);
        assert!(!error, "{text}");
        parse(&text)
    }

    fn edit(&mut self, name: &str, address: &str, view: &str) -> Value {
        self.type_edit(
            address,
            view,
            json!({"kind": "rename", "name": name, "source": "gate 9.17 soak test"}),
        )
    }

    fn seal(&mut self, view: &str) -> Value {
        self.type_edit(
            "",
            view,
            json!({"kind": "publish", "confirm_one_way_upgrade": true}),
        )
    }

    fn decided(&mut self, view: &str, csid: &str, timeout_s: f64) -> Value {
        let deadline = Instant::now() + Duration::from_secs_f64(timeout_s);
        while Instant::now() < deadline {
            let changeset = self
                .ask(
                    "status",
                    "",
                    json!({"view": view, "show": "queue", "csid": csid}),
                )
                .get("changeset")
                .cloned()
                .unwrap_or(json!({}));
            let state = changeset.get("state").and_then(Value::as_str).unwrap_or("");
            if state == "done" || state == "unknown" {
                return changeset;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("publish {csid} not decided in {timeout_s} s");
    }

    fn publish(&mut self, view: &str) -> Value {
        // Seal VIEW's records and wait for the decision: `done` means settled, so the view's own
        // store shows it at once.
        let csid = self.seal(view)["csid"].as_str().unwrap().to_owned();
        let decided = self.decided(view, &csid, 60.0);
        self.settled(view, &decided);
        decided
    }

    fn settled(&mut self, view: &str, decided: &Value) {
        // The view a `done` changeset was published from is already on its generation: no wait.
        if decided.get("outcome").and_then(Value::as_str) == Some("applied") {
            let base = self.ask("status", "", json!({"view": view}))["base"]["generation"].clone();
            assert_eq!(
                base, decided["generation"],
                "a publish reported done is settled in its view"
            );
        }
    }

    fn rebase(&mut self, view: &str) -> Value {
        self.type_edit("", view, json!({"kind": "rebase"}))
    }

    fn stop(&mut self, view: &str) -> Value {
        self.ask("stop", "", json!({"view": view}))
    }

    fn name_of(&mut self, address: &str, view: &str) -> String {
        self.ask("decompile", address, json!({"view": view}))["function"]["name"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn names(&mut self, addresses: &[&str], view: &str) -> HashMap<String, String> {
        addresses
            .iter()
            .map(|address| (address.to_string(), self.name_of(address, view)))
            .collect()
    }

    // ---- the data root ---------------------------------------------------------------

    fn data(&self) -> PathBuf {
        PathBuf::from(self.settings["root"].as_str().unwrap())
    }

    fn lineage_id(&self) -> String {
        let lineages = self.data().join("lineages");
        let mut found: Vec<String> = std::fs::read_dir(&lineages)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .filter(|name| name.starts_with("L-"))
            .collect();
        assert_eq!(found.len(), 1);
        found.remove(0)
    }

    fn rows(&self) -> Vec<Value> {
        let text = std::fs::read_to_string(
            self.data()
                .join("lineages")
                .join(self.lineage_id())
                .join("CURRENT.log"),
        )
        .unwrap();
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let (_, payload) = line.split_once(' ').unwrap_or((line, "{}"));
                serde_json::from_str(payload).unwrap()
            })
            .collect()
    }

    fn generation_dir(&self, number: u64) -> PathBuf {
        self.data()
            .join("lineages")
            .join(self.lineage_id())
            .join("gen")
            .join(format!("{number:04}"))
    }

    fn revision_of(&self, number: u64) -> String {
        // The engine's revision of generation NUMBER's project (generation 0 is the adopted one).
        let row = self
            .rows()
            .into_iter()
            .rev()
            .find(|row| row["gen"].as_u64() == Some(number))
            .unwrap();
        let gpr = norm(Path::new(row["gpr"].as_str().unwrap()));
        let shared = fakehydra::daemon();
        let daemon = shared.lock().unwrap();
        // daemon keys are python-fakehydra-normalized paths; the rows carry the same textual paths
        let key = daemon
            .projects
            .keys()
            .find(|key| {
                key.as_str().to_lowercase().replace('/', "\\")
                    == gpr.to_lowercase().replace('/', "\\")
                    || key.as_str().to_lowercase() == gpr
            })
            .cloned()
            .unwrap_or_else(|| gpr.clone());
        daemon.projects[&key]["revision"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn working(&self, view: &str) -> PathBuf {
        // The folder of VIEW's working copies, found by a sync whose edit named it.
        self.keys[view].clone()
    }

    fn remember(&mut self, view: &str, reply: &Value) {
        // An edit names the view's working copy: its folder is the view's.
        let working_copy = PathBuf::from(reply["working_copy"].as_str().unwrap());
        let folder = working_copy
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        self.keys.insert(view.to_owned(), folder);
    }

    fn state(&self, view: &str) -> Value {
        serde_json::from_str(
            &std::fs::read_to_string(self.working(view).join("state.json")).unwrap(),
        )
        .unwrap()
    }

    fn forks_on_disk(&self, view: &str) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = std::fs::read_dir(self.working(view))
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .filter(|entry| entry.file_name().to_string_lossy().starts_with("w-"))
                    .filter_map(|entry| {
                        std::fs::read_dir(entry.path()).ok().map(|inner| {
                            inner
                                .filter_map(|item| item.ok())
                                .map(|item| item.path())
                                .filter(|path| path.extension().is_some_and(|ext| ext == "gpr"))
                                .collect::<Vec<_>>()
                        })
                    })
                    .flat_map(|paths| paths.into_iter())
                    .collect()
            })
            .unwrap_or_default();
        found.sort();
        found
    }

    fn drop_copy(&mut self, view: &str) {
        // The view has no working copy any more: the executable closes it (`stop`), and its
        // folder and state file are gone.
        self.stop(view);
        std::fs::remove_dir_all(self.working(view)).unwrap();
        assert!(!self.working(view).exists());
    }
}

// ---- leak checks ------------------------------------------------------------------------------------------------------

/// The current working copy of every view that held pending records at its last sync.
fn current_copies(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let working = root.join("working");
    if let Ok(entries) = std::fs::read_dir(&working) {
        for entry in entries.filter_map(|entry| entry.ok()) {
            let state_file = entry.path().join("state.json");
            if let Ok(text) = std::fs::read_to_string(&state_file) {
                if let Ok(state) = serde_json::from_str::<Value>(&text) {
                    if state.get("fork_gpr").is_some() && state.get("edits").is_some() {
                        let edits_empty = state["edits"]
                            .as_array()
                            .is_some_and(|edits| edits.is_empty())
                            || state["edits"]
                                .as_object()
                                .is_some_and(|edits| edits.is_empty());
                        if !edits_empty {
                            found.push(norm(Path::new(state["fork_gpr"].as_str().unwrap())));
                        }
                    }
                }
            }
        }
    }
    found
}

fn orphans() -> Vec<Value> {
    let shared = fakehydra::daemon();
    let mut daemon = shared.lock().unwrap();
    daemon.orphans()
}

fn assert_no_leak(world: &ExeWorld, orphan_rows: &[Value], note: &str) {
    let allowed = current_copies(&world.root.join("data"));
    let stray: Vec<&Value> = orphan_rows
        .iter()
        .filter(|row| !allowed.contains(&norm(Path::new(row["gpr"].as_str().unwrap_or("")))))
        .collect();
    assert!(
        stray.is_empty(),
        "copies no view uses are left in the daemon with unsaved work {note}: {stray:?}"
    );
    assert!(orphan_rows.len() <= allowed.len(), "{note}");
}

fn check(world: &ExeWorld, note: &str) {
    assert_no_leak(world, &orphans(), note);
}

// ---- H and G: the Behind fixture --------------------------------------------------------------------------------------

/// View `h` holds an edit on generation 1; view `one` then publishes generations 2 and 3 on the
/// same function.
fn behind(world: &mut ExeWorld) {
    world.edit("Gen1", A, "one");
    assert_eq!(world.publish("one")["generation"], json!(1));
    let reply = world.edit("Mine", B, "h");
    world.remember("h", &reply);
    assert_eq!(
        world.names(&[A, B], "h"),
        HashMap::from([
            (A.to_owned(), "Gen1".to_owned()),
            (B.to_owned(), "Mine".to_owned())
        ])
    );
    for number in [2, 3] {
        world.edit(&format!("Gen{number}"), A, "one");
        assert_eq!(world.publish("one")["generation"], json!(number));
    }
    assert_eq!(
        world.ask("status", "", json!({"view": "h"}))["base"]["generation"],
        json!(1)
    );
    assert_eq!(world.name_of(A, "reader"), "Gen3", "the head");
}

fn assert_on_base(world: &mut ExeWorld, note: &str) {
    assert_eq!(
        world.names(&[A, B], "h"),
        HashMap::from([
            (A.to_owned(), "Gen1".to_owned()),
            (B.to_owned(), "Mine".to_owned())
        ]),
        "generation 1 plus the view's own edit {note}"
    );
    let state = world.state("h");
    assert_eq!(
        state["master_revision"],
        json!(world.revision_of(1)),
        "the copy was built from generation 1 {note}"
    );
    assert_eq!(
        (
            state["base"]["generation"].clone(),
            world.ask("status", "", json!({"view": "h"}))["base"]["generation"].clone()
        ),
        (json!(1), json!(1)),
        "{note}"
    );
}

// ---- ViewBase (H and G) --------------------------------------------------------------------------------------------

#[test]
fn generations_have_their_own_revision() {
    let Some(mut world) = world() else { return };
    behind(&mut world);
    let distinct: std::collections::HashSet<String> = [0, 1, 2, 3]
        .iter()
        .map(|number| world.revision_of(*number))
        .collect();
    assert_eq!(distinct.len(), 4);
}

#[test]
fn a_new_process_rebuilds_a_view_behind_the_head_on_its_own_base_generation() {
    // The daemon dropped the unsaved replay with the connection that made it: the next process
    // replays onto generation 1.
    let Some(mut world) = world() else { return };
    behind(&mut world);
    world.end_host();
    assert_on_base(&mut world, "in a new process");
}

#[test]
fn a_lost_state_file_rebuilds_the_view_on_its_own_base_generation() {
    let Some(mut world) = world() else { return };
    behind(&mut world);
    std::fs::remove_file(world.working("h").join("state.json")).unwrap(); // K15
    world.end_host();
    assert_on_base(&mut world, "after K15");
}

#[test]
fn a_stopped_view_replays_onto_its_own_base_generation() {
    let Some(mut world) = world() else { return };
    behind(&mut world);
    world.stop("h");
    assert_on_base(&mut world, "after a stop");
}

#[test]
fn only_a_rebase_moves_the_view() {
    let Some(mut world) = world() else { return };
    behind(&mut world);
    world.end_host();
    let result = world.rebase("h");
    assert_eq!(
        (
            result["rebased"].clone(),
            result["from_generation"].clone(),
            result["to_generation"].clone()
        ),
        (json!(true), json!(1), json!(3)),
        "{result}"
    );
    assert_eq!(
        world.names(&[A, B], "h"),
        HashMap::from([
            (A.to_owned(), "Gen3".to_owned()),
            (B.to_owned(), "Mine".to_owned())
        ])
    );
    assert_eq!(
        world.state("h")["master_revision"],
        json!(world.revision_of(3))
    );
}

#[test]
fn a_view_on_generation_zero_is_rebuilt_from_the_adopted_project() {
    let Some(mut world) = world() else { return };
    let reply = world.edit("Mine", B, "h");
    world.remember("h", &reply);
    world.edit("Gen1", A, "one");
    world.publish("one");
    world.end_host();
    assert_eq!(
        world.names(&[A, B], "h"),
        HashMap::from([
            (A.to_owned(), "FUN_140001000".to_owned()),
            (B.to_owned(), "Mine".to_owned())
        ])
    );
    assert_eq!(
        world.state("h")["master_revision"],
        json!(world.revision_of(0))
    );
}

#[test]
fn a_base_generation_that_was_removed_is_refused_naming_the_rebase() {
    let Some(mut world) = world() else { return };
    behind(&mut world);
    world.drop_copy("h");
    std::fs::remove_dir_all(world.generation_dir(1)).unwrap();
    // a base built from it before is gone with it
    let bases = world.data().join("bases");
    if let Ok(entries) = std::fs::read_dir(&bases) {
        for first in entries.filter_map(|entry| entry.ok()) {
            if let Ok(second) = std::fs::read_dir(first.path()) {
                for folder in second.filter_map(|entry| entry.ok()) {
                    let cached = folder.path().join("COMPLETE.json");
                    if let Ok(text) = std::fs::read_to_string(&cached) {
                        if serde_json::from_str::<Value>(&text)
                            .ok()
                            .and_then(|row| row["generation"].as_u64())
                            == Some(1)
                        {
                            std::fs::remove_dir_all(folder.path()).unwrap();
                        }
                    }
                }
            }
        }
    }
    world.end_host();
    let body = world.refusal("decompile", A, json!({"view": "h"}));
    assert_eq!(
        (
            body["error"].clone(),
            body["base"]["generation"].clone(),
            body["head"]["generation"].clone()
        ),
        (json!("base_unavailable"), json!(1), json!(3)),
        "{body}"
    );
    assert_eq!(body["next"]["options"]["kind"], json!("rebase"));
    assert_eq!(
        body["next"]["options"]["expect_revision"],
        world.revision("h")
    );
    assert_eq!(world.rebase("h")["to_generation"], json!(3)); // the rebase settles it
    assert_eq!(
        world.names(&[A, B], "h"),
        HashMap::from([
            (A.to_owned(), "Gen3".to_owned()),
            (B.to_owned(), "Mine".to_owned())
        ])
    );
}

#[test]
fn a_read_of_a_view_behind_the_head_without_a_working_copy_answers_from_its_base() {
    let Some(mut world) = world() else { return };
    behind(&mut world);
    world.drop_copy("h");
    let reply = world.ask("decompile", B, json!({"view": "h"}));
    assert_ne!(
        reply.get("error").cloned().unwrap_or(json!(null)),
        json!("stale_view"),
        "{reply}"
    );
    assert_eq!(reply["function"]["name"], json!("Mine"));
    assert_eq!(reply["stale"], json!({"base": 1, "head": 3, "behind": 2}));
    assert_on_base(&mut world, "after a read rebuilt the copy");
}

#[test]
fn a_view_whose_records_are_all_committed_reads_its_base_not_the_head() {
    let Some(mut world) = world() else { return };
    world.edit("Gen1", A, "one");
    world.publish("one");
    let reply = world.edit("Mine", B, "h");
    world.remember("h", &reply);
    world.publish("h"); // generation 2: h's record is committed, nothing pending
    world.edit("Gen3", A, "one");
    world.publish("one"); // generation 3
    if world
        .ask("decompile", A, json!({"view": "h"}))
        .get("stale")
        .is_none()
    {
        eprintln!("a view with nothing pending follows the head (python: skipTest)");
        return;
    }
    assert_eq!(
        world.names(&[A, B], "h"),
        HashMap::from([
            (A.to_owned(), "Gen1".to_owned()),
            (B.to_owned(), "Mine".to_owned())
        ])
    );
}

// ---- FakeViewLeak (A) -----------------------------------------------------------------------------------------------

/// The copy a publish retired is let go when the publish is reported `done` to the process that
/// reads VIEW: none is left before the next use, and none after it.
fn let_go_by_use(world: &mut ExeWorld, address: &str, view: &str, note: &str) -> String {
    assert_eq!(orphans(), Vec::<Value>::new(), "drained at retire: {note}");
    let name = world.name_of(address, view);
    assert_eq!(orphans(), Vec::<Value>::new(), "{note}");
    name
}

#[test]
fn publish_cycles_leave_no_superseded_copy_in_the_daemon() {
    let Some(mut world) = world() else { return };
    for cycle in 0..5 {
        world.edit(&format!("One{cycle}"), A, "one");
        assert_eq!(world.name_of(A, "one"), format!("One{cycle}"));
        assert_eq!(world.publish("one")["outcome"], json!("applied"));
        assert!(
            orphans().len() <= 1,
            "at most the copy this process still reads, cycle {cycle}"
        );
        // nothing is pending in the view now: it reads the head, and the copy the publish worker
        // retired is let go
        assert_eq!(
            let_go_by_use(&mut world, A, "one", &format!("cycle {cycle}")),
            format!("One{cycle}")
        );
        check(&world, &format!("after publish {cycle}"));
    }
}

#[test]
fn a_copy_retired_by_the_publish_worker_is_let_go_by_the_process_that_reads_it() {
    // The publish worker is another process: it discards the view's copy but cannot end this
    // process's reading of it, so the daemon may keep the edits for that reader. The next use of
    // the view in this process closes it.
    let Some(mut world) = world() else { return };
    world.edit("One", A, "one");
    assert_eq!(world.name_of(A, "one"), "One"); // this process reads the view's copy
    assert_eq!(world.publish("one")["outcome"], json!("applied"));
    assert!(
        orphans().len() <= 1,
        "at most the copy the reader still holds"
    );
    assert_eq!(let_go_by_use(&mut world, A, "one", ""), "One");
}

#[test]
fn a_discarded_copy_another_reader_still_holds_is_not_reused() {
    // The daemon keeps a discarded program's edits for a reader of another connection, and its
    // marker no longer says what it holds (soak K8): the view forks a new copy instead of
    // replaying into it.
    let Some(mut world) = world() else { return };
    let reply = world.edit("One", A, "one");
    world.remember("one", &reply);
    let old = world.state("one")["fork_gpr"].as_str().unwrap().to_owned();
    let mut other = FakeEngine::new(world.settings.clone(), "reader", "another-process");
    let project = other.call("open_project", json!({"path": old})).unwrap();
    other
        .call(
            "open_program",
            json!({"project": project["id"], "path": "/owned.exe"}),
        )
        .unwrap();
    world.stop("one");
    assert!(
        world.state("one").get("fork_gpr").is_none(),
        "the held copy is not the view's any more"
    );
    assert_eq!(world.name_of(A, "one"), "One");
    assert_ne!(
        norm(Path::new(world.state("one")["fork_gpr"].as_str().unwrap())),
        norm(Path::new(&old))
    );
    other
        .call("close_project", json!({"project": project["id"]}))
        .unwrap();
}

#[test]
fn a_discarded_copy_nobody_holds_is_reused() {
    let Some(mut world) = world() else { return };
    let reply = world.edit("One", A, "one");
    world.remember("one", &reply);
    let old = world.state("one")["fork_gpr"].as_str().unwrap().to_owned();
    world.stop("one");
    assert_eq!(world.name_of(A, "one"), "One");
    assert_eq!(
        norm(Path::new(world.state("one")["fork_gpr"].as_str().unwrap())),
        norm(Path::new(&old)),
        "replayed into the same fork (D61)"
    );
}

#[test]
fn rebase_cycles_leave_no_superseded_copy_in_the_daemon() {
    let Some(mut world) = world() else { return };
    world.edit("Two", B, "two");
    for cycle in 0..4 {
        world.edit(&format!("One{cycle}"), A, "one");
        world.publish("one");
        let result = world.rebase("two");
        assert_eq!(result["rebased"], json!(true), "{result}");
        assert_eq!(world.name_of(B, "two"), "Two");
        assert_eq!(world.name_of(A, "two"), format!("One{cycle}"));
        check(&world, &format!("after rebase {cycle}"));
        assert!(orphans().len() <= 1, "only view two holds records");
    }
}

#[test]
fn a_publish_with_records_left_in_the_view_closes_the_copy_its_base_moved_from() {
    let Some(mut world) = world() else { return };
    world.edit("Theirs", C, "two");
    world.publish("two"); // generation 1
    world.edit("First", A, "one");
    let sealed = world.seal("one");
    for _ in 0..100 {
        // stays pending: the view's base moves to generation 2 with it
        let revision = world.revision("one");
        let (error, text) = world.call(
            "type_edit",
            B,
            json!({"view": "one", "kind": "rename", "name": "Later", "source": "gate 9.17 soak test", "expect_revision": revision}),
        );
        if !error {
            break;
        }
        assert!(text.contains("\"busy\""), "{text}"); // the seal's worker is finishing: retry
        std::thread::sleep(Duration::from_millis(100));
    }
    let decided = world.decided("one", sealed["csid"].as_str().unwrap(), 60.0);
    assert_eq!(decided["outcome"], json!("applied"));
    world.settled("one", &decided);
    check(&world, "after the publish");
    assert_eq!(world.name_of(B, "one"), "Later");
    check(&world, "after the rebuild");
}

#[test]
fn a_lost_state_file_does_not_strand_the_copy_it_named() {
    // K15 removes the state file and the next read rebuilds the view: the copy the file named is
    // found on disk.
    let Some(mut world) = world() else { return };
    let reply = world.edit("Mine", A, "one");
    world.remember("one", &reply);
    let state_file = world.working("one").join("state.json");
    let old = serde_json::from_str::<Value>(&std::fs::read_to_string(&state_file).unwrap())
        .unwrap()["fork_gpr"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::remove_file(&state_file).unwrap();
    assert_eq!(world.name_of(A, "one"), "Mine");
    let orphan_gprs: Vec<String> = orphans()
        .iter()
        .map(|row| norm(Path::new(row["gpr"].as_str().unwrap())))
        .collect();
    assert!(!orphan_gprs.contains(&norm(Path::new(&old))));
    check(&world, "");
}

#[test]
fn a_sync_that_fails_after_forking_closes_the_fork_it_made() {
    let Some(mut world) = world() else { return };
    let reply = world.edit("Mine", A, "one");
    world.remember("one", &reply);
    std::fs::remove_file(world.working("one").join("state.json")).unwrap(); // the next edit forks a new copy
    let before: Vec<String> = world
        .forks_on_disk("one")
        .iter()
        .map(|path| norm(path))
        .collect();
    let revision = world.revision("one");
    let (error, text) = world.call(
        "type_edit",
        B,
        json!({"view": "one", "kind": "rename", "name": "FAIL", "source": "gate 9.17 soak test", "expect_revision": revision}),
    );
    assert!(error, "{text}"); // the fake refuses this record: the replay fails after the fork
    assert!(text.contains("refused"), "{text}");
    let made: Vec<PathBuf> = world
        .forks_on_disk("one")
        .into_iter()
        .filter(|path| !before.contains(&norm(path)))
        .collect();
    assert_eq!(made.len(), 1, "{made:?}");
    let orphan_gprs: Vec<String> = orphans()
        .iter()
        .map(|row| norm(Path::new(row["gpr"].as_str().unwrap())))
        .collect();
    assert!(!orphan_gprs.contains(&norm(&made[0])));
}

#[test]
fn the_end_of_the_session_closes_every_view_the_process_used() {
    let Some(mut world) = world() else { return };
    world.edit("One", A, "one");
    world.edit("Two", B, "two");
    assert_eq!(
        orphans().len(),
        2,
        "each view's current copy is kept while the process uses it"
    );
    world.host.close(); // the session ends
    let deadline = Instant::now() + Duration::from_secs(30);
    while !orphans().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(orphans(), Vec::<Value>::new());
    let config = world.root.join("config.json");
    world.host =
        ExeWorld::new_host(&world.settings.clone(), &config).expect("the executable is present");
    assert_eq!(
        (world.name_of(A, "one"), world.name_of(B, "two")),
        ("One".to_owned(), "Two".to_owned()),
        "replayed from the store"
    );
}

#[test]
fn stop_closes_the_views_copy_with_discard() {
    let Some(mut world) = world() else { return };
    world.edit("One", A, "one");
    assert_eq!(orphans().len(), 1);
    let answer = world.stop("one");
    assert_eq!(answer["ok"], json!(true), "{answer}");
    assert_eq!(orphans(), Vec::<Value>::new());
    let shared = fakehydra::daemon();
    let daemon = shared.lock().unwrap();
    let discards: Vec<&Value> = daemon
        .calls
        .iter()
        .filter(|(_, name, fields)| name == "close_project" && fields.get("discard").is_some())
        .map(|(_, _, fields)| fields)
        .collect();
    assert!(!discards.is_empty(), "the copy is closed with discard");
}

#[test]
fn a_program_the_engine_closed_under_the_reader_is_opened_again() {
    // c1139d7: a program that is gone (the engine's per-connection cap closed it) drops only its
    // own rows.
    let Some(mut world) = world() else { return };
    world.edit("One", A, "one");
    assert_eq!(world.name_of(A, "shared"), "FUN_140001000");
    assert_eq!(world.name_of(A, "one"), "One");
    {
        let shared = fakehydra::daemon();
        let mut daemon = shared.lock().unwrap();
        daemon.fail_next.insert(
            "script".to_owned(),
            EngineError::new("no_program", "closed by the cap"),
        );
    }
    assert_eq!(world.name_of(A, "one"), "One");
    assert_eq!(world.name_of(A, "shared"), "FUN_140001000");
}

// ---- the publish spot check and renamed callees ------------------------------------------------------------------------

#[test]
fn a_rename_of_a_called_function_is_published() {
    let Some(mut world) = caller_world() else {
        return;
    };
    let decompiled = world.ask("decompile", B, json!({"view": "reader"}));
    assert!(
        decompiled["c"]
            .as_str()
            .unwrap()
            .contains("FUN_140001000();"),
        "{}",
        decompiled["c"]
    );
    world.edit("renamed_callee", A, "one");
    let sealed = world.seal("one");
    let csid = sealed["csid"].as_str().unwrap().to_owned();
    assert_eq!(
        world.decided("one", &csid, 60.0)["outcome"],
        json!("applied")
    );
    let done_text = std::fs::read_to_string(
        world
            .data()
            .join("lineages")
            .join(world.lineage_id())
            .join("done")
            .join(format!("{csid}.json")),
    )
    .unwrap();
    let done: Value = serde_json::from_str(&done_text).unwrap();
    let spot = done["spot_check"].clone();
    assert_eq!(
        spot["explained_by_renames"],
        json!([B]),
        "the caller differs by the new name only: {spot}"
    );
    assert_eq!(
        spot["compared"],
        json!(2),
        "B (rewritten) and C (unchanged) are both compared"
    );
    assert_eq!(world.name_of(A, "reader"), "renamed_callee");
    let after = world.ask("decompile", B, json!({"view": "reader"}));
    assert!(
        after["c"].as_str().unwrap().contains("renamed_callee();"),
        "{}",
        after["c"]
    );
}
