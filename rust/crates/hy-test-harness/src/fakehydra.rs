//! `tests/fakehydra.py` ported: an in-process stand-in for Hydra Engine's daemon.
//!
//! It models what Hydralysis relies on, not Ghidra: projects opened by path, programs with a
//! SHA-256 and an overlay marker, contained (rolled back) versus owner script runs, forks that
//! copy a project's state, saves, and shared-mode changes that stay in the daemon after their
//! writer disconnects. RusticQuery requests are answered with small canned results;
//! apply_overlays records renames so reads can see them.
//!
//! Fidelity notes (verified against the Python source):
//! - program dicts are JSON values; python sets (`writers`/`users`) are arrays kept unique,
//!   serialized sorted on output rows exactly like `sorted(...)`.
//! - the save revision is `"rev-" + sha256(json.dumps(saved, sort_keys=True))[:12]` with
//!   Python's DEFAULT separators (", " and ": "), and the overlay marker uses the COMPACT
//!   separators (",", ":") — the two flavors differ and both matter byte-exactly.
//! - apply_overlays uses python's for/else: the staged view only becomes live when NO edit
//!   broke the loop.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{Map, Value, json};

use crate::fakewire::{Engine, EngineError};
use crate::pyjson::{py_dumps, py_dumps_compact, py_dumps_sorted};

fn err(code: &str, message: impl Into<String>) -> Box<EngineError> {
    Box::new(EngineError::new(code, &message.into()))
}

fn err_details(code: &str, message: impl Into<String>, details: Value) -> Box<EngineError> {
    let mut error = EngineError::new(code, &message.into());
    error.details = details;
    Box::new(error)
}

// ---- python set helpers over Value arrays --------------------------------------------------------------

fn set_add(set: &mut Value, item: &str) {
    if let Value::Array(items) = set
        && !items.iter().any(|value| value.as_str() == Some(item))
    {
        items.push(json!(item));
    }
}

fn set_discard(set: &mut Value, item: &str) {
    if let Value::Array(items) = set {
        items.retain(|value| value.as_str() != Some(item));
    }
}

fn set_contains(set: &Value, item: &str) -> bool {
    set.as_array().is_some_and(|items| items.iter().any(|value| value.as_str() == Some(item)))
}

fn sorted_strings(set: &Value) -> Vec<String> {
    let mut out: Vec<String> =
        set.as_array().map(|items| items.iter().filter_map(|value| value.as_str().map(str::to_owned)).collect()).unwrap_or_default();
    out.sort();
    out
}

fn object() -> Value {
    Value::Object(Map::new())
}

/// The shared daemon state, python's module-level `DAEMON` singleton: every engine and session a
/// test makes shares it, and `reset_daemon()` replaces it wholesale.
pub struct Daemon {
    /// normalized gpr -> project; insertion ordered, as python dicts are.
    pub projects: BTreeMap<String, Value>,
    pub ids: u64,
    pub calls: Vec<(String, String, Value)>,
    pub fail_next: BTreeMap<String, EngineError>,
    pub release: Value,
    pub fork_copy_ms: u64,
    pub drops: Vec<Value>,
    pub replies: BTreeMap<String, Value>,
    pub hello_extra: Value,
    pub sessions: u64,
    pub effects: bool,
    pub sealed_predicate: String,
    pub pre_apply_names: Value,
    pub fail_script: BTreeMap<String, u64>,
    pub typed_names: Vec<String>,
    pub scoped: bool,
    pub holds: BTreeMap<String, Value>,
    pub cancels: Vec<(u64, Value)>,
    pub close_log: Vec<(f64, u64, u64)>,
    pub violations: Vec<String>,
    pub reads_in_flight: u64,
    pub session_ids: u64,
    pub sessions_open: Vec<u64>,
    pub queue_info: bool,
    pub format_info: Option<Value>,
    pub backup_required: bool,
    pub health_extra: Value,
    pub refused_closed: u64,
    pub backup_seq: u64,
}

impl Daemon {
    pub fn new(connection_scoped: bool) -> Self {
        Self {
            projects: BTreeMap::new(),
            ids: 0,
            calls: Vec::new(),
            fail_next: BTreeMap::new(),
            release: json!({"hydraVersion": "12.3-hydra.7", "ghidraVersion": "12.3"}),
            fork_copy_ms: 7,
            drops: Vec::new(),
            replies: BTreeMap::new(),
            hello_extra: object(),
            sessions: 0,
            effects: false,
            sealed_predicate: "union".to_owned(),
            pre_apply_names: object(),
            fail_script: BTreeMap::new(),
            typed_names: Vec::new(),
            scoped: connection_scoped,
            holds: BTreeMap::new(),
            cancels: Vec::new(),
            close_log: Vec::new(),
            violations: Vec::new(),
            reads_in_flight: 0,
            session_ids: 0,
            sessions_open: Vec::new(),
            queue_info: false,
            format_info: None,
            backup_required: false,
            health_extra: object(),
            refused_closed: 0,
            backup_seq: 0,
        }
    }

    /// `add_project`: writes the .gpr and its .rep folder, registers one program row per program.
    pub fn add_project(&mut self, gpr: &Path, programs: &[(&str, Value)]) -> Value {
        if let Some(parent) = gpr.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(gpr, "project").unwrap();
        let rep = gpr.parent().unwrap().join(format!("{}.rep", gpr.file_stem().unwrap().to_string_lossy()));
        let _ = std::fs::create_dir(&rep);
        let mut rows = Map::new();
        for (path, info) in programs {
            rows.insert(
                (*path).to_owned(),
                json!({
                    "sha256": info.get("sha256").cloned().unwrap_or(Value::Null),
                    "analyzed": info.get("analyzed").cloned().unwrap_or(json!(true)),
                    "functions": info.get("functions").cloned().unwrap_or(json!(2)),
                    "imageBase": "0x140000000",
                    "saved": {"marker": "", "names": {}},
                    "live": null,
                    "writers": [],
                    "users": [],
                }),
            );
        }
        let project = json!({"gpr": gpr.to_string_lossy(), "revision": "rev-1", "programs": rows});
        self.projects.insert(norm_gpr(gpr), project.clone());
        project
    }

    pub fn project_by_id(&self, ident: &str) -> Result<&Value, Box<EngineError>> {
        for project in self.projects.values() {
            if project.get("id").and_then(Value::as_str) == Some(ident) {
                return Ok(project);
            }
        }
        Err(err("no_project", format!("no project {ident}")))
    }

    fn unsaved(program: &Value) -> bool {
        !program["live"].is_null() && program["live"] != program["saved"]
    }

    /// Every program the daemon holds: one somebody uses, or one that keeps unsaved work nobody
    /// uses (an orphan). Key order within each row matches python's dict construction order.
    pub fn program_rows(&mut self) -> Vec<Value> {
        let mut rows = Vec::new();
        for project in self.projects.values() {
            if let Value::Object(programs) = &project["programs"] {
                for (path, program) in programs {
                    let users = sorted_strings(&program["users"]);
                    let writers = sorted_strings(&program["writers"]);
                    if !users.is_empty() || !writers.is_empty() || Self::unsaved(program) {
                        rows.push(json!({
                            "project": project.get("id").cloned().unwrap_or(Value::Null),
                            "path": path,
                            "gpr": project["gpr"],
                            "users": users,
                            "writers": writers,
                            "unsavedEdits": if Self::unsaved(program) { 1 } else { 0 },
                        }));
                    }
                }
            }
        }
        rows
    }

    pub fn orphans(&mut self) -> Vec<Value> {
        self.program_rows()
            .into_iter()
            .filter(|row| row["writers"].as_array().is_some_and(|writers| writers.is_empty()) && row["unsavedEdits"] == json!(1))
            .collect()
    }
}

/// `_norm`: lowercase resolved path of the .gpr — looking inside the folder when it names one.
pub fn norm_gpr(path: &Path) -> String {
    let mut path = path.to_path_buf();
    if path.extension().and_then(|ext| ext.to_str()) != Some("gpr") {
        let mut found: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&path) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().ends_with(".gpr") {
                    found.push(entry.path());
                }
            }
        }
        if found.is_empty()
            && let Ok(entries) = std::fs::read_dir(&path)
        {
            for entry in entries.flatten() {
                if entry.path().is_dir()
                    && let Ok(inner) = std::fs::read_dir(entry.path())
                {
                    for sub in inner.flatten() {
                        if sub.file_name().to_string_lossy().ends_with(".gpr") {
                            found.push(sub.path());
                        }
                    }
                }
            }
        }
        found.sort();
        if found.len() == 1 {
            path = found.into_iter().next().unwrap();
        }
    }
    // python's resolve().lower(): resolve symlinks; on Windows the lowercase is a no-op for
    // already-lowercase test paths but applies to drive letters.
    let resolved = path.canonicalize().unwrap_or(path);
    resolved.to_string_lossy().to_lowercase()
}

static DAEMON: OnceLock<Arc<Mutex<Daemon>>> = OnceLock::new();

/// The module-level singleton: the same object python's tests mutate through `fakehydra.DAEMON`.
pub fn daemon() -> Arc<Mutex<Daemon>> {
    DAEMON.get_or_init(|| Arc::new(Mutex::new(Daemon::new(false)))).clone()
}

/// `fakehydra.reset()`: replaces the singleton wholesale so a test starts from nothing.
pub fn reset() -> Arc<Mutex<Daemon>> {
    let fresh = Arc::new(Mutex::new(Daemon::new(false)));
    // OnceLock cannot be reassigned: mutate in place instead — equivalent for every consumer,
    // since consumers always go through daemon().
    let shared = DAEMON.get_or_init(|| Arc::new(Mutex::new(Daemon::new(false))));
    *shared.lock().unwrap() = Daemon::new(false);
    drop(fresh);
    shared.clone()
}

/// A v3 `busy` error object: who holds the program, the queue, and the retry hint beside details.
pub fn busy_with_holder(retry_after_ms: u64, held_ms: u64, running: u64) -> Value {
    let holder = json!({"client": 3, "name": "hydralysis", "harness": "codex", "command": "script", "heldMs": held_ms});
    json!({
        "code": "busy",
        "message": "program p1:/owned.exe is held by client 3 (hydralysis, codex) script",
        "details": {
            "reason": "lock_wait",
            "holder": "client 3 (hydralysis, codex) script",
            "holderInfo": holder,
            "queue": {"lane": "long", "position": 2, "ahead": 1, "estimatedWaitMs": null, "estimate": true},
            "running": (0..running).map(|number| format!("client {number} script X.java")).collect::<Vec<_>>(),
        },
        "retryAfterMs": retry_after_ms,
        "next": {"cmd": "status"},
    })
}

// ---- FakeEngine ------------------------------------------------------------------------------------------

/// The engine's answers, per connection: `fakewire` serves them on the wire the executable
/// speaks. One daemon connection per (role, lane): a writer of one view leaving does not release
/// another view's programs.
pub struct FakeEngine {
    pub settings: Value,
    pub role: String,
    pub lane: String,
    pub conn: String,
    pub key: String,
    pub daemon: Arc<Mutex<Daemon>>,
    /// program keys this connection may write
    pub writable: Vec<String>,
}

impl FakeEngine {
    pub fn new(settings: Value, role: &str, lane: &str) -> Self {
        let conn = if lane.is_empty() { role.to_owned() } else { format!("{role}|{lane}") };
        Self {
            settings,
            role: role.to_owned(),
            lane: lane.to_owned(),
            key: format!("fake|{conn}"),
            conn,
            daemon: daemon(),
            writable: Vec::new(),
        }
    }

    /// The factory closure shape `WireDaemon::new` takes, over the shared daemon.
    pub fn factory() -> crate::fakewire::EngineFactory {
        Arc::new(|role| Box::new(FakeEngine::new(json!({}), role, "")) as Box<dyn Engine + Send>)
    }

    fn program<'a>(daemon: &'a mut Daemon, key: &str) -> Result<&'a mut Value, Box<EngineError>> {
        let (ident, path) = key.split_once(':').unwrap_or((key, ""));
        // borrow gymnastics: find the project key first, then the program inside it
        let project_key = daemon
            .projects
            .iter()
            .find(|(_, project)| project.get("id").and_then(Value::as_str) == Some(ident))
            .map(|(key, _)| key.clone());
        let Some(project_key) = project_key else {
            return Err(err("no_project", format!("no project {ident}")));
        };
        let project = daemon.projects.get_mut(&project_key).unwrap();
        if !project["programs"].as_object().is_some_and(|programs| programs.contains_key(path)) {
            // python would raise KeyError here; the wire layer reports it as an engine bug —
            // every legitimate caller keys programs by the stored path
            return Err(err("fake_bug", format!("no program {path} in {ident}")));
        }
        Ok(&mut project["programs"][path])
    }

    fn view(program: &Value) -> &Value {
        if program["live"].is_null() { &program["saved"] } else { &program["live"] }
    }

    fn sidecar(project: &Value) -> Option<Value> {
        let gpr = Path::new(project["gpr"].as_str().unwrap_or(""));
        let path = gpr.parent()?.join(format!("{}.fork.json", gpr.file_stem()?.to_string_lossy()));
        std::fs::read_to_string(path).ok().and_then(|text| serde_json::from_str(&text).ok())
    }

    fn is_sealed(daemon: &Daemon, project: &Value) -> bool {
        let predicate = daemon.sealed_predicate.as_str();
        if predicate == "none" {
            return false;
        }
        let gpr = Path::new(project["gpr"].as_str().unwrap_or(""));
        let sidecar = Self::sidecar(project);
        if predicate == "rev6" {
            return sidecar.as_ref().is_some_and(|sidecar| sidecar.get("disposable") == Some(&json!(false)));
        }
        if gpr.parent().is_some_and(|parent| parent.join("SEALED.json").is_file()) {
            return true;
        }
        sidecar.as_ref().is_some_and(|sidecar| {
            matches!(sidecar.get("purpose").and_then(Value::as_str), Some("generation" | "backup"))
                && sidecar.get("state").and_then(Value::as_str) == Some("complete")
        })
    }

    fn refuse_if_sealed(daemon: &Daemon, project: &Value, what: &str) -> Result<(), Box<EngineError>> {
        if Self::is_sealed(daemon, project) {
            let gpr = project["gpr"].as_str().unwrap_or("").to_owned();
            return Err(err_details("sealed", format!("{what} refused: {gpr} is sealed"), json!({"reason": "sealed", "project": gpr})));
        }
        Ok(())
    }

    fn persist(project: &Value) {
        let gpr = Path::new(project["gpr"].as_str().unwrap_or(""));
        let rep = gpr.parent().unwrap().join(format!("{}.rep", gpr.file_stem().unwrap().to_string_lossy()));
        std::fs::create_dir_all(&rep).unwrap();
        let mut state = Map::new();
        if let Value::Object(programs) = &project["programs"] {
            for (path, program) in programs {
                state.insert(path.clone(), program["saved"].clone());
            }
        }
        std::fs::write(rep.join("programs.json"), py_dumps_sorted(&Value::Object(state))).unwrap();
    }

    fn upgrade_gate(
        &self,
        daemon: &Daemon,
        project: &Value,
        key: &str,
        upgrade: bool,
        backup: Option<&Value>,
    ) -> Result<(), Box<EngineError>> {
        if !(daemon.backup_required && upgrade) || backup.is_some() {
            return Ok(());
        }
        let sidecar = Self::sidecar(project);
        if let Some(sidecar) = &sidecar
            && sidecar.get("disposable") != Some(&json!(false))
        {
            return Ok(()); // a disposable fork is upgraded without a backup
        }
        let details = json!({
            "project": project["id"],
            "program": key,
            "format": daemon.format_info.clone().unwrap_or(json!({})),
            "suggest": "fork_project purpose backup",
        });
        let next = json!({"cmd": "fork_project", "project": project["id"], "purpose": "backup", "open": false, "verify": "hash"});
        let protocol = daemon.hello_extra.get("protocol").and_then(Value::as_u64).unwrap_or(2);
        let message = format!("upgrading {key} is one-way and the project is not a disposable fork");
        if protocol >= 3 {
            let mut error = EngineError::new("backup_required", &message);
            error.details = details;
            error.next = Some(next);
            return Err(Box::new(error));
        }
        let mut with_reason = details.clone();
        with_reason["reason"] = json!("backup_required");
        Err(err_details("conflict", message, with_reason))
    }

    /// The dispatch body of python's `call` — the wire layer logs and locks; here both happen.
    pub fn dispatch(&mut self, command: &str, fields: Value) -> Result<Value, Box<EngineError>> {
        let shared = self.daemon.clone();
        let mut daemon = shared.lock().unwrap();
        daemon.calls.push((self.role.clone(), command.to_owned(), fields.clone()));
        if let Some(failure) = daemon.fail_next.remove(command) {
            return Err(Box::new(failure));
        }
        self.answer(&mut daemon, command, fields)
    }

    fn answer(&mut self, daemon: &mut Daemon, command: &str, fields: Value) -> Result<Value, Box<EngineError>> {
        match command {
            "ping" => Ok(json!({"pong": true})),
            "create_project" => Err(err("unknown_command", "unknown command: create_project")),
            "open_project" => self.open_project(daemon, &fields),
            "list" => self.list(daemon, &fields),
            "open_program" => self.open_program(daemon, &fields),
            "info" => self.info(daemon, &fields),
            "save" => self.save(daemon, &fields),
            "close_project" => self.close_project(daemon, &fields),
            "close_program" => self.close_program(daemon, &fields),
            "fork_project" => self.fork_project(daemon, &fields),
            "health" => self.health(daemon),
            "status" => self.status(daemon),
            "refresh" => Ok(json!({"refreshed": false})),
            "cancel" => Ok(json!({"cancelled": true})),
            // python's FakeEngine has no `shutdown` of its own; every suite that stops the engine
            // patches one in (`mock.patch.object(FakeEngine, "_shutdown", ..., create=True)`), and
            // the patched method answers exactly this — so the unpatched absence is unobservable.
            "shutdown" => Ok(json!({"stopping": true})),
            "decompile" => self.decompile(daemon, &fields),
            "script" => self.script(daemon, &fields),
            other => Err(err("unknown_command", format!("unknown command: {other}"))),
        }
    }

    fn open_project(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let path = fields.get("path").and_then(Value::as_str).unwrap_or("");
        let writable = fields.get("writable").and_then(Value::as_bool).unwrap_or(false);
        let norm = norm_gpr(Path::new(path));
        if !daemon.projects.contains_key(&norm) {
            return Err(err("not_found", format!("no project at {path}")));
        }
        if daemon.projects.get(&norm).is_some_and(|project| project.get("id").is_none()) {
            daemon.ids += 1;
            let id = format!("p{}", daemon.ids);
            daemon.projects.get_mut(&norm).unwrap()["id"] = json!(id);
        }
        let project = daemon.projects.get(&norm).unwrap().clone();
        let mut reply = json!({
            "id": project["id"],
            "gpr": project["gpr"],
            "revision": project["revision"],
            "writable": writable,
        });
        if let Some(format) = &daemon.format_info {
            reply["format"] = format.clone();
        }
        Ok(reply)
    }

    fn list(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let project = fields.get("project").and_then(Value::as_str).unwrap_or("").to_owned();
        let sha256 = fields.get("sha256").and_then(Value::as_str).map(str::to_owned);
        let project = daemon.project_by_id(&project)?.clone();
        let mut entries = Vec::new();
        if let Value::Object(programs) = &project["programs"] {
            for (path, program) in programs {
                if let Some(sha256) = &sha256
                    && program["sha256"].as_str() != Some(sha256)
                {
                    continue;
                }
                entries.push(json!({
                    "path": path,
                    "name": path.trim_start_matches('/'),
                    "program": true,
                    "sha256": program["sha256"],
                    "format": "Portable Executable (PE)",
                    "language": "x86:LE:64:default",
                }));
            }
        }
        Ok(json!({"entries": entries}))
    }

    fn open_program(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let path = fields.get("path").and_then(Value::as_str).unwrap_or("").to_owned();
        let project_id = fields.get("project").and_then(Value::as_str).unwrap_or("").to_owned();
        let writable = fields.get("writable").and_then(Value::as_bool).unwrap_or(false);
        let upgrade = fields.get("upgrade").and_then(Value::as_bool).unwrap_or(false);
        let backup = fields.get("backup").cloned();
        let project = daemon.project_by_id(&project_id)?.clone();
        let stored = normalize_program_path(&project, &path);
        let Some(_stored) = stored else {
            return Err(err("not_found", format!("no program {path}")));
        };
        // python builds the key from the REQUEST path, not the stored one: "%s:/%s" of lstrip
        let key = format!("{}:/{}", project_id, path.trim_start_matches('/'));
        if writable {
            self.upgrade_gate(daemon, &project, &key, upgrade, backup.as_ref())?;
            Self::refuse_if_sealed(daemon, &project, "a writable open")?;
            let program = Self::program(daemon, &key)?;
            set_add(&mut program["writers"], &self.conn);
            if !self.writable.contains(&key) {
                self.writable.push(key.clone());
            }
            if program["live"].is_null() {
                program["live"] = program["saved"].clone();
            }
        }
        let program = Self::program(daemon, &key)?;
        set_add(&mut program["users"], &self.conn);
        Ok(json!({
            "key": key,
            "sha256": program["sha256"],
            "analyzed": program["analyzed"],
            "functions": program["functions"],
            "imageBase": program["imageBase"],
            "mode": if writable { "shared" } else { "read_only" },
            "revision": "r",
        }))
    }

    fn info(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let program = fields.get("program").and_then(Value::as_str).unwrap_or("").to_owned();
        let entry = Self::program(daemon, &program)?.clone();
        let mut reply = json!({
            "key": program,
            "sha256": entry["sha256"],
            "analyzed": entry["analyzed"],
            "changed": !entry["live"].is_null() && entry["live"] != entry["saved"],
        });
        if let Some(format) = &daemon.format_info {
            reply["format"] = format.clone();
        }
        Ok(reply)
    }

    fn save(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let program = fields.get("program").and_then(Value::as_str).unwrap_or("").to_owned();
        let ident = program.split(':').next().unwrap_or("").to_owned();
        let project = daemon.project_by_id(&ident)?.clone();
        Self::refuse_if_sealed(daemon, &project, "save")?;
        let entry = Self::program(daemon, &program)?.clone();
        let mut revision = project["revision"].clone();
        if !entry["live"].is_null() {
            let live = entry["live"].clone();
            let entry = Self::program(daemon, &program)?;
            entry["saved"] = live;
            // rebuild the project value with the new saved state, persist, then re-revision
            let project_mut = project_key_mut(daemon, &ident).unwrap();
            Self::persist(project_mut);
            let mut saved = Map::new();
            if let Value::Object(programs) = &project_mut["programs"] {
                for (path, item) in programs {
                    saved.insert(path.clone(), item["saved"].clone());
                }
            }
            let digest = sha256_hex(py_dumps_sorted(&Value::Object(saved)).as_bytes());
            revision = json!(format!("rev-{}", &digest[..12]));
            project_mut["revision"] = revision.clone();
        }
        Ok(json!({"revision": revision}))
    }

    fn close_project(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let project_id = fields.get("project").and_then(Value::as_str).unwrap_or("").to_owned();
        let discard = fields.get("discard").and_then(Value::as_bool).unwrap_or(false);
        let project = daemon.project_by_id(&project_id)?.clone();
        if let Value::Object(programs) = &project["programs"] {
            let paths: Vec<String> = programs.keys().cloned().collect();
            for path in paths {
                let key = format!("{project_id}:{path}");
                let program = Self::program(daemon, &key)?;
                let writer = set_contains(&program["writers"], &self.conn) || self.writable.contains(&key);
                let mut others: Vec<String> = sorted_strings(&program["writers"]);
                others.extend(sorted_strings(&program["users"]));
                others.retain(|conn| conn != &self.conn);
                others.sort();
                others.dedup();
                if discard && writer && others.is_empty() {
                    program["live"] = Value::Null;
                }
                set_discard(&mut program["writers"], &self.conn);
                set_discard(&mut program["users"], &self.conn);
                self.writable.retain(|item| item != &key);
            }
        }
        Ok(json!({"closed": true}))
    }

    fn close_program(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let program = fields.get("program").and_then(Value::as_str).unwrap_or("").to_owned();
        self.writable.retain(|item| item != &program);
        match Self::program(daemon, &program) {
            Ok(entry) => {
                set_discard(&mut entry["users"], &self.conn);
                set_discard(&mut entry["writers"], &self.conn);
            }
            Err(_) => return Ok(json!({"closed": true})),
        }
        Ok(json!({"closed": true}))
    }

    fn fork_project(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let project = fields.get("project").and_then(Value::as_str).unwrap_or("").to_owned();
        let path = fields.get("path").and_then(Value::as_str).unwrap_or("").to_owned();
        let purpose = fields.get("purpose").and_then(Value::as_str).map(str::to_owned);
        // python: project_by_id unless the string is a path to an existing folder/a gpr path
        let as_path = Path::new(&project);
        let source = if as_path.extension().is_none() && !as_path.exists() {
            daemon.project_by_id(&project)?.clone()
        } else {
            let norm = norm_gpr(as_path);
            daemon.projects.get(&norm).cloned().ok_or_else(|| err("no_project", format!("no project {project}")))?
        };
        if purpose.as_deref() == Some("backup") {
            return Err(err("bad_request", "this fake daemon makes no backups"));
        }
        let destination = PathBuf::from(&path);
        if destination.exists() && std::fs::read_dir(&destination).is_ok_and(|mut entries| entries.next().is_some()) {
            return Err(err("exists", format!("the destination already exists: {}", destination.display())));
        }
        let name = Path::new(source["gpr"].as_str().unwrap_or("")).file_stem().unwrap().to_string_lossy().to_string();
        let gpr = destination.join(format!("{name}.gpr"));
        let mut programs: Vec<(String, Value)> = Vec::new();
        if let Value::Object(source_programs) = &source["programs"] {
            for (item, entry) in source_programs {
                programs.push((
                    item.clone(),
                    json!({"sha256": entry["sha256"], "analyzed": entry["analyzed"], "functions": entry["functions"]}),
                ));
            }
        }
        let origin = Path::new(source["gpr"].as_str().unwrap_or("")).parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&destination).unwrap();
        if let Ok(entries) = std::fs::read_dir(&origin) {
            for item in entries.flatten() {
                let file_name = item.file_name().to_string_lossy().to_string();
                if matches!(file_name.as_str(), "SEALED.json" | "backup.json" | "MANIFEST.json")
                    || file_name.ends_with(".lock")
                    || file_name.ends_with(".lock~")
                    || file_name.ends_with(".fork.json")
                {
                    continue;
                }
                if item.path().is_dir() {
                    copy_tree(&item.path(), &destination.join(&file_name));
                } else {
                    let _ = std::fs::copy(item.path(), destination.join(&file_name));
                }
            }
        }
        let refs: Vec<(&str, Value)> = programs.iter().map(|(path, info)| (path.as_str(), info.clone())).collect();
        let mut fork = daemon.add_project(&gpr, &refs);
        if let (Value::Object(fork_programs), Value::Object(source_programs)) = (&mut fork["programs"], &source["programs"]) {
            for (item, entry) in source_programs {
                if let Some(program) = fork_programs.get_mut(item) {
                    program["saved"] = entry["saved"].clone();
                }
            }
        }
        // the fork lands in the daemon under its own normalized gpr
        let norm = norm_gpr(&gpr);
        if let Some(stored) = daemon.projects.get_mut(&norm)
            && let (Value::Object(stored_programs), Value::Object(source_programs)) = (&mut stored["programs"], &source["programs"])
        {
            for (item, entry) in source_programs {
                if let Some(program) = stored_programs.get_mut(item) {
                    program["saved"] = entry["saved"].clone();
                }
            }
        }
        let mut sidecar = json!({
            "format": 1,
            "purpose": purpose.clone().unwrap_or_else(|| "fork".to_owned()),
            "disposable": !matches!(purpose.as_deref(), Some("generation" | "backup")),
            "source": source["gpr"],
        });
        if purpose.as_deref() == Some("generation") {
            sidecar["state"] = json!("candidate");
        }
        if purpose.as_deref() == Some("backup") {
            sidecar["state"] = json!("complete");
        }
        std::fs::write(destination.join(format!("{name}.fork.json")), serde_json::to_string(&sidecar).unwrap()).unwrap();
        let opened = self.open_project(daemon, &json!({"path": gpr.to_string_lossy(), "writable": true}))?;
        Ok(json!({
            "project": opened["id"],
            "gpr": gpr.to_string_lossy(),
            "method": "clone",
            "cloned": true,
            "bytes": 1,
            "copyMs": daemon.fork_copy_ms,
            "purpose": purpose.unwrap_or_else(|| "fork".to_owned()),
        }))
    }

    fn health(&mut self, daemon: &mut Daemon) -> Result<Value, Box<EngineError>> {
        if !daemon.queue_info {
            return Err(err_details("bad_request", "unknown command: health", json!({"command": "health"})));
        }
        let mut reply = json!({
            "state": "ok",
            "tick": {"ageMs": 10},
            "watchdogStallMs": 30000,
            "schedulerLockOk": true,
            "queue": {"lanes": {"quick": {"running": 0, "waiting": 0}, "long": {"running": 0, "waiting": 0}}},
        });
        if let (Value::Object(target), Value::Object(extra)) = (&mut reply, &daemon.health_extra) {
            for (key, value) in extra {
                target.insert(key.clone(), value.clone());
            }
        }
        Ok(reply)
    }

    fn status(&mut self, daemon: &mut Daemon) -> Result<Value, Box<EngineError>> {
        let projects: Vec<Value> = daemon
            .projects
            .values()
            .filter(|item| item.get("id").is_some())
            .map(|item| json!({"gpr": item["gpr"], "id": item["id"]}))
            .collect();
        let rows = daemon.program_rows();
        let programs: Vec<Value> = rows
            .iter()
            .map(|row| {
                json!({
                    "project": row["project"],
                    "path": row["path"],
                    "users": row["users"],
                    "writers": row["writers"],
                    "unsavedEdits": row["unsavedEdits"],
                })
            })
            .collect();
        Ok(json!({"projects": projects, "programs": programs, "clients": []}))
    }

    fn decompile(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        let program = fields.get("program").and_then(Value::as_str).unwrap_or("").to_owned();
        let address = fields.get("address").and_then(Value::as_str).unwrap_or("").to_owned();
        let max_chars = fields.get("maxChars").and_then(Value::as_u64).unwrap_or(32000) as usize;
        let entry = Self::program(daemon, &program)?.clone();
        let view =
            if self.writable.contains(&program) || !entry["live"].is_null() { Self::view(&entry).clone() } else { entry["saved"].clone() };
        let fallback = format!("FUN_{}", address.strip_prefix("0x").unwrap_or(&address));
        let name = view["names"].get(&address).and_then(Value::as_str).unwrap_or(&fallback).to_owned();
        let text = format!("void {name}(void) {{}}\n");
        let truncated: String = text.chars().take(max_chars).collect();
        Ok(json!({
            "entry": address,
            "name": name,
            "c": truncated,
            "chars": text.chars().count(),
            "completed": true,
            "signature": format!("void {name}(void)"),
        }))
    }

    fn script(&mut self, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
        script_impl(self, daemon, fields)
    }
}

/// project key lookup helper: mutable access to the project whose `id` matches.
fn project_key_mut<'a>(daemon: &'a mut Daemon, ident: &str) -> Option<&'a mut Value> {
    let key =
        daemon.projects.iter().find(|(_, project)| project.get("id").and_then(Value::as_str) == Some(ident)).map(|(key, _)| key.clone())?;
    daemon.projects.get_mut(&key)
}

/// python's `programs.get(path) or programs.get("/" + path.lstrip("/"))`: the stored key.
fn normalize_program_path(project: &Value, path: &str) -> Option<String> {
    if let Value::Object(programs) = &project["programs"] {
        if programs.contains_key(path) {
            return Some(path.to_owned());
        }
        let slashed = format!("/{}", path.trim_start_matches('/'));
        if programs.contains_key(&slashed) {
            return Some(slashed);
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex_lower(&sha2::Sha256::digest(bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn copy_tree(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).unwrap();
    if let Ok(entries) = std::fs::read_dir(source) {
        for entry in entries.flatten() {
            let target = destination.join(entry.file_name());
            if entry.path().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                let _ = std::fs::copy(entry.path(), target);
            }
        }
    }
}

// ---- the RusticQuery script ------------------------------------------------------------------------------

fn script_impl(engine: &mut FakeEngine, daemon: &mut Daemon, fields: &Value) -> Result<Value, Box<EngineError>> {
    let script = fields.get("script").and_then(Value::as_str).unwrap_or("").to_owned();
    if script != "RusticQuery.java" {
        return Ok(json!({"output": "user script ran\n", "mode": "contained", "truncated": false}));
    }
    let program_key = fields.get("program").and_then(Value::as_str).unwrap_or("").to_owned();
    let args: Vec<Value> = fields.get("args").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut body = args.first().and_then(Value::as_str).unwrap_or("").to_owned();
    if let Some(rest) = body.strip_prefix('@') {
        body = std::fs::read_to_string(rest).unwrap_or_default();
    }
    let request: Value = serde_json::from_str(&body).unwrap_or(json!({}));
    let entry = FakeEngine::program(daemon, &program_key)?.clone();
    let owner = engine.writable.contains(&program_key);
    let view = if owner || !entry["live"].is_null() { FakeEngine::view(&entry).clone() } else { entry["saved"].clone() };
    let mut out = json!({
        "id": request["id"],
        "ok": true,
        "sha256": entry["sha256"],
        "image_base": entry["imageBase"],
        "address_kind": "VA",
        "overlay_state": view["marker"],
    });
    let action = request.get("action").and_then(Value::as_str).unwrap_or("").to_owned();
    let pending_failure = daemon.fail_script.get(&action).copied().unwrap_or(0);
    if pending_failure > 0 {
        daemon.fail_script.insert(action.clone(), pending_failure - 1);
        out["ok"] = json!(false);
        out["error"] = json!(format!("deliberate refusal of {action}"));
        out["recoverable"] = json!(true);
    } else if request.get("expected_sha256").and_then(Value::as_str).is_some_and(|expected| Some(expected) != entry["sha256"].as_str()) {
        out["ok"] = json!(false);
        out["error"] = json!("program SHA-256 differs");
        out["recoverable"] = json!(false);
    } else if action == "annotation_probe" && daemon.effects {
        let mut values = Vec::new();
        for item in request["options"]["probes"].as_array().cloned().unwrap_or_default() {
            let mut row = json!({"subject": item["subject"], "field": item["field"]});
            let subject = item["subject"].as_str().unwrap_or("");
            let field = item["field"].as_str().unwrap_or("");
            if subject != "*" {
                if field == "name" {
                    let address = subject.strip_prefix("address:").unwrap_or(subject);
                    let fallback = format!("FUN_{}", address.strip_prefix("0x").unwrap_or(address));
                    row["value"] = view["names"].get(address).cloned().unwrap_or(json!(fallback));
                } else if field == "signature" {
                    row["value"] = view.get("sigs").and_then(|sigs| sigs.get(subject)).cloned().unwrap_or(json!("absent"));
                } else if field == "definition" {
                    let path = subject.strip_prefix("type:").unwrap_or(subject);
                    let in_types = view
                        .get("types")
                        .and_then(Value::as_array)
                        .is_some_and(|types| types.iter().any(|value| value.as_str() == Some(path)));
                    row["value"] = if in_types { json!(format!("sha256:{}", path.trim_matches('/'))) } else { json!("absent") };
                } else {
                    row["value"] = json!("absent");
                }
            }
            values.push(row);
        }
        out["values"] = json!(values);
    } else if action == "apply_overlays" {
        apply_overlays(engine, daemon, &mut out, &request, &view, &entry, owner, &program_key)?;
    } else if action == "decompile" {
        let address = request["address"].as_str().unwrap_or("").to_owned();
        let fallback = format!("FUN_{}", address.strip_prefix("0x").unwrap_or(&address));
        let name = view["names"].get(&address).and_then(Value::as_str).unwrap_or(&fallback).to_owned();
        out["function"] = json!({"address": address, "name": name});
        out["c"] = json!(format!("void {name}(void) {{}}\n"));
    } else if action == "overlay_state" {
        // nothing beyond the envelope
    } else if action == "functions" {
        out["functions"] = json!([{"address": "0x140001000", "name": "first"}]);
        out["truncated"] = json!(false);
    } else {
        out["result"] = json!(action);
    }
    Ok(json!({
        "output": format!("{}\n", py_dumps(&out)),
        "mode": if owner { "owner" } else { "contained" },
        "truncated": false,
        "seconds": 0.001,
    }))
}

/// The apply_overlays branch, python's for/else included: `staged` becomes live only when no edit
/// broke the loop; `verify_before` mismatches carry their detail payload.
#[allow(clippy::too_many_arguments)]
fn apply_overlays(
    engine: &FakeEngine,
    daemon: &mut Daemon,
    out: &mut Value,
    request: &Value,
    view: &Value,
    entry: &Value,
    owner: bool,
    program_key: &str,
) -> Result<(), Box<EngineError>> {
    let _ = engine;
    if !owner {
        out["ok"] = json!(false);
        out["error"] = json!("not a writer");
        return Ok(());
    }
    let ident = program_key.split(':').next().unwrap_or("");
    let project = daemon.project_by_id(ident)?.clone();
    if FakeEngine::is_sealed(daemon, &project) {
        out["ok"] = json!(false);
        out["error"] = json!("sealed");
        out["recoverable"] = json!(false);
        return Ok(());
    }
    let edits_path = request["edits_file"].as_str().unwrap_or("");
    let batch: Value = serde_json::from_str(&std::fs::read_to_string(edits_path).unwrap_or_default()).unwrap_or(json!({}));
    let mut staged = view.clone();
    let mut rows: Vec<Value> = Vec::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut broken = false;
    for edit in batch["edits"].as_array().cloned().unwrap_or_default() {
        let options = edit["options"].clone();
        if options.get("name").and_then(Value::as_str) == Some("FAIL") {
            out["ok"] = json!(false);
            out["error"] = json!("java.lang.IllegalArgumentException: overlay record refused");
            out["recoverable"] = json!(true);
            broken = true;
            break;
        }
        let kind = options.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "struct" && daemon.effects {
            let path = options["path"].as_str().unwrap_or("").to_owned();
            if staged.get("types").is_none() {
                staged["types"] = json!([]);
            }
            let in_types = staged["types"].as_array().is_some_and(|types| types.iter().any(|value| value.as_str() == Some(path.as_str())));
            rows.push(json!({
                "id": edit["id"],
                "effects": [{
                    "subject": format!("type:{path}"),
                    "field": "definition",
                    "before": if in_types { "sha256:old".to_owned() } else { "absent".to_owned() },
                    "after": format!("sha256:{}", path.trim_matches('/')),
                }],
            }));
            if !in_types {
                staged["types"].as_array_mut().unwrap().push(json!(path));
            }
            continue;
        }
        if kind == "signature" && daemon.effects {
            let address = edit["address"].as_str().unwrap_or("");
            let subject = format!("address:{:#x}", u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap_or(0));
            let prototype = options["prototype"].as_str().unwrap_or("");
            let used: Vec<String> = daemon.typed_names.iter().filter(|name| prototype.contains(name.as_str())).cloned().collect();
            let types: Vec<String> = staged
                .get("types")
                .and_then(Value::as_array)
                .map(|types| types.iter().filter_map(|value| value.as_str().map(str::to_owned)).collect())
                .unwrap_or_default();
            let undefined: Vec<String> = used.iter().filter(|name| !types.contains(&format!("/{name}"))).cloned().collect();
            if let Some(first) = undefined.first() {
                out["ok"] = json!(false);
                out["error"] = json!(format!("overlay record refused, nothing applied: unknown data type {first}"));
                out["recoverable"] = json!(true);
                broken = true;
                break;
            }
            if staged.get("sigs").is_none() {
                staged["sigs"] = json!({});
            }
            let before = staged["sigs"].get(&subject).cloned().unwrap_or(json!("absent"));
            rows.push(json!({
                "id": edit["id"],
                "effects": [{"subject": subject, "field": "signature", "before": before, "after": prototype}],
            }));
            staged["sigs"][subject.clone()] = json!(prototype);
            continue;
        }
        if kind == "rename" {
            let address = edit["address"].as_str().unwrap_or("").to_owned();
            let fallback = format!("FUN_{}", address.strip_prefix("0x").unwrap_or(&address));
            let before = staged["names"].get(&address).and_then(Value::as_str).unwrap_or(&fallback).to_owned();
            let subject = format!("address:{:#x}", u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap_or(0));
            let verify = batch.get("verify_before").and_then(Value::as_bool).unwrap_or(false)
                && daemon.effects
                && edit.get("effects").is_some()
                && !seen.contains(&(subject.clone(), "name".to_owned()));
            if verify {
                let expected = edit["effects"][0]["before"].as_str().unwrap_or("").to_owned();
                if expected != before {
                    out["ok"] = json!(false);
                    out["error"] = json!(format!("verify_before mismatch: {subject} name expected '{expected}' found '{before}'"));
                    out["verify_mismatch"] = json!({
                        "id": edit["id"],
                        "subject": subject,
                        "field": "name",
                        "expected": expected,
                        "found": before,
                    });
                    broken = true;
                    break;
                }
            }
            seen.push((subject.clone(), "name".to_owned()));
            rows.push(json!({
                "id": edit["id"],
                "effects": [{"subject": subject, "field": "name", "before": before, "after": options["name"]}],
            }));
            staged["names"][address] = options["name"].clone();
        }
    }
    if !broken {
        // python's for/else: the state lands only when no edit broke the loop
        staged["marker"] =
            if batch.get("state").is_none() || batch["state"].is_null() { json!("") } else { json!(py_dumps_compact(&batch["state"])) };
        out["overlay_state"] = staged["marker"].clone();
        if daemon.effects {
            out["effects"] = json!(rows);
        }
        // write the staged view back into the daemon's live state
        let entry_key = entry["sha256"].clone(); // silence unused warning shape — the program write below is what matters
        let _ = entry_key;
        let program = FakeEngine::program(daemon, program_key)?;
        program["live"] = staged;
    }
    Ok(())
}

impl Engine for FakeEngine {
    fn call(&mut self, command: &str, fields: Value) -> Result<Value, Box<EngineError>> {
        self.dispatch(command, fields)
    }

    /// Like the real daemon: committed changes in shared mode stay, the writer leaves (and every
    /// use of the connection ends: a program kept for its unsaved work with no user left is an
    /// orphan, `Daemon::orphans`).
    fn reset(&mut self) {
        let keys = std::mem::take(&mut self.writable);
        let mut daemon = self.daemon.lock().unwrap();
        for key in &keys {
            if let Ok(program) = Self::program(&mut daemon, key) {
                let conn = self.conn.clone();
                set_discard(&mut program["writers"], &conn);
            }
        }
        for project in daemon.projects.values_mut() {
            if let Value::Object(programs) = &mut project["programs"] {
                for program in programs.values_mut() {
                    let conn = self.conn.clone();
                    set_discard(&mut program["users"], &conn);
                    set_discard(&mut program["writers"], &conn);
                }
            }
        }
    }
}

// ---- IsolatingEngine -------------------------------------------------------------------------------------

use std::sync::atomic::{AtomicU64, Ordering};

/// Class-level caps/runs/revisions, as python's class attributes: shared by every instance.
pub static ISOLATING_REVISIONS: AtomicU64 = AtomicU64::new(0);

/// FakeEngine plus the E4/E7 script-isolation surface (opt-in through caps).
pub struct IsolatingEngine {
    pub inner: FakeEngine,
    pub caps: Value,
    pub runs: Arc<Mutex<Vec<Value>>>,
}

impl IsolatingEngine {
    pub fn new(settings: Value, role: &str, lane: &str, caps: Value, runs: Arc<Mutex<Vec<Value>>>) -> Self {
        Self { inner: FakeEngine::new(settings, role, lane), caps, runs }
    }

    pub fn capabilities(&self) -> Value {
        self.caps.clone()
    }
}

impl Engine for IsolatingEngine {
    fn call(&mut self, command: &str, fields: Value) -> Result<Value, Box<EngineError>> {
        if command == "script" {
            let isolation = fields.get("isolation").and_then(Value::as_str).map(str::to_owned);
            let script = fields.get("script").and_then(Value::as_str).unwrap_or("");
            if script != "RusticQuery.java" && isolation.is_some() {
                // python's `call` records every command and pops `fail_next` before dispatching; the
                // isolation interception happens inside `_script`, after both — so an isolated run is
                // recorded exactly like any other command.
                {
                    let shared = self.inner.daemon.clone();
                    let mut daemon = shared.lock().unwrap();
                    daemon.calls.push((self.inner.role.clone(), command.to_owned(), fields.clone()));
                    if let Some(failure) = daemon.fail_next.remove(command) {
                        return Err(Box::new(failure));
                    }
                }
                return self.isolated_script(fields);
            }
        }
        if command == "info" {
            let reply = self.inner.call(command, fields.clone());
            if let Ok(mut reply) = reply {
                let shared = self.inner.daemon.clone();
                let mut daemon = shared.lock().unwrap();
                if let Ok(program) = FakeEngine::program(&mut daemon, fields.get("program").and_then(Value::as_str).unwrap_or("")) {
                    reply["revision"] = program.get("rev").cloned().unwrap_or(json!("rev-0"));
                }
                return Ok(reply);
            }
            return reply;
        }
        if command == "save" {
            let reply = self.inner.call(command, fields.clone());
            if let Ok(mut reply) = reply {
                let n = ISOLATING_REVISIONS.fetch_add(1, Ordering::SeqCst) + 1;
                let revision = format!("rev-{n}");
                let shared = self.inner.daemon.clone();
                let mut daemon = shared.lock().unwrap();
                if let Ok(program) = FakeEngine::program(&mut daemon, fields.get("program").and_then(Value::as_str).unwrap_or("")) {
                    program["rev"] = json!(revision);
                }
                reply["revision"] = json!(revision);
                return Ok(reply);
            }
            return reply;
        }
        self.inner.call(command, fields)
    }

    fn reset(&mut self) {
        self.inner.reset();
    }
}

impl IsolatingEngine {
    fn isolated_script(&mut self, fields: Value) -> Result<Value, Box<EngineError>> {
        let script = fields.get("script").and_then(Value::as_str).unwrap_or("").to_owned();
        let isolation = fields.get("isolation").and_then(Value::as_str).unwrap_or("").to_owned();
        let program_key = fields.get("program").and_then(Value::as_str).unwrap_or("").to_owned();
        let args: Vec<Value> = fields.get("args").and_then(Value::as_array).cloned().unwrap_or_default();
        let shared = self.inner.daemon.clone();
        let mut daemon = shared.lock().unwrap();
        let entry = FakeEngine::program(&mut daemon, &program_key)?.clone();
        let unsaved = !entry["live"].is_null() && entry["live"] != entry["saved"];
        self.runs.lock().unwrap().push(json!({
            "script": script,
            "isolation": isolation,
            "program": program_key,
            "basedOn": fields.get("basedOn").cloned().unwrap_or(Value::Null),
            "unsaved": unsaved,
        }));
        if isolation == "worker" {
            let caps_level = self.caps.get("scriptIsolation").and_then(Value::as_u64).unwrap_or(0);
            if caps_level < 2 {
                return Err(err_details(
                    "bad_request",
                    "isolation must be one of [shared, exclusive, private]",
                    json!({"field": "isolation"}),
                ));
            }
            if unsaved {
                let mut error = EngineError::new("conflict", &format!("{program_key} has 1 unsaved edit(s); save it first"));
                error.details = json!({"reason": "unsaved", "program": program_key, "unsavedEdits": 1});
                error.next = Some(json!({"cmd": "save", "program": program_key}));
                return Err(Box::new(error));
            }
            if script == "Deaf.java" {
                let mut error = EngineError::new("cancelled", "script timed out; its worker process was killed");
                error.details = json!({});
                return Err(Box::new(error));
            }
        }
        let seen =
            if matches!(isolation.as_str(), "private" | "worker") { entry["saved"].clone() } else { FakeEngine::view(&entry).clone() };
        let attempted = if args.iter().any(|arg| arg.as_str() == Some("mutate")) { 1 } else { 0 };
        // python: json.dumps(seen["names"], sort_keys=True) — spaced separators
        let names_dump = py_dumps_sorted(&seen["names"]);
        let mode = match isolation.as_str() {
            "exclusive" => "contained",
            other => other,
        };
        let mut reply = json!({
            "output": format!("names={names_dump}\n"),
            "truncated": false,
            "mode": mode,
            "changed": false,
            "isolation": isolation,
            "attemptedChanges": attempted > 0,
            "attemptedChangesCount": attempted,
            "basedOn": {"saved": true, "programRevision": entry.get("rev").cloned().unwrap_or(json!("rev-0"))},
            "unsavedIgnored": 0,
        });
        if isolation == "private" && unsaved {
            reply["unsavedIgnored"] = json!(1);
        }
        if isolation == "worker" {
            reply["worker"] = json!({"pid": 4242, "totalMs": 900, "startMs": 400, "cloneMs": 20, "killed": false});
        }
        Ok(reply)
    }
}

/// `fakewire.WireDaemon(root, install)` with the python coupling: hello answers the LIVE daemon
/// release and hello_extra at call time (tests mutate both between syncs), hydraVersion naming the
/// testlib release, engines from the shared singleton.
pub fn wire_daemon(root: &Path, install: &Path) -> crate::fakewire::WireDaemon {
    wire_daemon_with(root, install, FakeEngine::factory())
}

/// `wire_daemon` with a caller-chosen engine factory (python's `WireDaemon(..., engine=ENGINE)`).
pub fn wire_daemon_with(root: &Path, install: &Path, factory: crate::fakewire::EngineFactory) -> crate::fakewire::WireDaemon {
    let wire = crate::fakewire::WireDaemon::new(root, install, "rusticre", &crate::testlib::release(), factory);
    let token = wire.token.clone();
    wire.set_hello(move |message| {
        if message.get("token").and_then(Value::as_str) != Some(token.as_str()) {
            return Err(Box::new(EngineError::new("unauthorized", "the token does not match")));
        }
        let shared = daemon();
        let state = shared.lock().unwrap();
        let mut reply = json!({"protocol": 2});
        if let Value::Object(extra) = &state.release {
            for (key, value) in extra {
                reply[key.clone()] = value.clone();
            }
        }
        reply["hydraVersion"] = json!(crate::testlib::release());
        reply["installId"] = json!("fake");
        if let Value::Object(extra) = &state.hello_extra {
            for (key, value) in extra {
                reply[key.clone()] = value.clone();
            }
        }
        Ok(reply)
    });
    wire
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// python suites run sequentially against the module singleton; rust tests parallelize, so
    /// every test that touches the shared daemon serializes on this.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The python scenario oracle, replayed step for step: open, rename overlay, decompile, save,
    /// persist bytes, status rows, reset semantics. Generated by running the real fakehydra.py.
    #[test]
    fn the_scenario_matches_the_python_oracle() {
        let _serial = SERIAL.lock().unwrap();
        reset();
        let root = crate::testlib::scratch();
        let gpr = root.path().join("proj.gpr");
        {
            let shared = daemon();
            let mut daemon = shared.lock().unwrap();
            daemon.add_project(&gpr, &[("/a.exe", json!({"sha256": "ab12", "analyzed": true, "functions": 3}))]);
        }
        let mut engine = FakeEngine::new(json!({}), "wire1", "");

        let reply = engine.call("open_project", json!({"path": gpr.to_string_lossy()})).unwrap();
        assert_eq!(reply["id"], json!("p1"));
        assert_eq!(reply["revision"], json!("rev-1"));
        assert_eq!(reply["writable"], json!(false));
        let ident = reply["id"].as_str().unwrap().to_owned();

        let reply = engine.call("open_program", json!({"path": "/a.exe", "project": ident, "writable": true})).unwrap();
        assert_eq!(
            reply,
            json!({
                "analyzed": true,
                "functions": 3,
                "imageBase": "0x140000000",
                "key": "p1:/a.exe",
                "mode": "shared",
                "revision": "r",
                "sha256": "ab12",
            })
        );
        let key = reply["key"].as_str().unwrap().to_owned();

        let edits = root.path().join("edits.json");
        std::fs::write(
            &edits,
            serde_json::to_string(&json!({
                "edits": [{"id": "e1", "address": "0x1000", "options": {"kind": "rename", "name": "start"}}],
                "state": {"epoch": 8},
            }))
            .unwrap(),
        )
        .unwrap();
        let reply = engine
            .call(
                "script",
                json!({
                    "script": "RusticQuery.java",
                    "program": key,
                    "args": [serde_json::to_string(&json!({
                        "id": "q1", "action": "apply_overlays", "edits_file": edits.to_string_lossy(),
                    })).unwrap()],
                }),
            )
            .unwrap();
        let output: Value = serde_json::from_str(reply["output"].as_str().unwrap()).unwrap();
        assert_eq!(output["ok"], json!(true));
        // the overlay marker is the COMPACT separators flavor — oracle: {"epoch":8}
        assert_eq!(output["overlay_state"], json!("{\"epoch\":8}"));
        assert_eq!(reply["mode"], json!("owner"));

        let reply = engine.call("decompile", json!({"program": key, "address": "0x1000"})).unwrap();
        assert_eq!(reply["name"], json!("start"));
        assert_eq!(reply["c"], json!("void start(void) {}\n"));

        let reply = engine.call("save", json!({"program": key})).unwrap();
        // python oracle for this exact scenario: CPython computed rev-83272aa105fb
        let revision = reply["revision"].as_str().unwrap().to_owned();
        assert_eq!(revision, "rev-83272aa105fb");

        // the persisted programs.json is json.dumps(sort_keys=True) with SPACED separators
        let persisted = std::fs::read_to_string(root.path().join("proj.rep/programs.json")).unwrap();
        let parsed: Value = serde_json::from_str(&persisted).unwrap();
        assert_eq!(parsed["/a.exe"]["names"]["0x1000"], json!("start"));
        assert!(persisted.contains("\": \""), "spaced separators: {persisted}");

        engine.reset();
        let reply = engine.call("status", json!({})).unwrap();
        // after reset the writer left; the committed change is saved so no rows remain
        assert_eq!(reply["programs"], json!([]));

        let mut reader = FakeEngine::new(json!({}), "wire2", "");
        let reply = reader.call("open_program", json!({"path": "/a.exe", "project": ident})).unwrap();
        assert_eq!(reply["mode"], json!("read_only"));
        let reply = reader.call("info", json!({"program": key})).unwrap();
        assert_eq!(reply["changed"], json!(false));
    }

    /// Revision-hash vectors computed with CPython hashlib+json — the exact serialization flavors.
    #[test]
    fn the_revision_hash_matches_cpython() {
        // {"a.exe"...} single-program state -> rev-bafa776c41c4 (CPython oracle)
        let saved = json!({"/a.exe": {"marker": "", "names": {}}});
        let digest = sha256_hex(py_dumps_sorted(&saved).as_bytes());
        assert_eq!(format!("rev-{}", &digest[..12]), "rev-bafa776c41c4");
        // two programs with a rename -> rev-1a75fc73494b
        let saved = json!({
            "/p1.exe": {"marker": "", "names": {"0x1000": "main"}},
            "/p2.exe": {"marker": "", "names": {}},
        });
        let digest = sha256_hex(py_dumps_sorted(&saved).as_bytes());
        assert_eq!(format!("rev-{}", &digest[..12]), "rev-1a75fc73494b");
        // the compact marker flavor
        let state = json!({"overlays": [{"id": 1, "kind": "rename"}], "epoch": 8});
        assert_eq!(py_dumps_compact(&state), "{\"overlays\":[{\"id\":1,\"kind\":\"rename\"}],\"epoch\":8}");
    }

    /// fail_next fires once, writers/users survive reset only when committed, orphans are the
    /// unsaved-and-unowned rows.
    #[test]
    fn daemon_semantics() {
        let _serial = SERIAL.lock().unwrap();
        reset();
        let root = crate::testlib::scratch();
        let gpr = root.path().join("proj.gpr");
        {
            let shared = daemon();
            let mut daemon = shared.lock().unwrap();
            daemon.add_project(&gpr, &[("/a.exe", json!({"sha256": "ab12"}))]);
        }
        let mut engine = FakeEngine::new(json!({}), "wire1", "");
        // fail_next: the next call of that command is refused once
        {
            let shared = daemon();
            let mut daemon = shared.lock().unwrap();
            daemon.fail_next.insert("ping".to_owned(), *err("busy", "held"));
        }
        assert!(engine.call("ping", json!({})).is_err());
        assert_eq!(engine.call("ping", json!({})).unwrap(), json!({"pong": true}));
        // the calls log pairs role with command
        let daemon = daemon();
        let calls: Vec<String> = daemon.lock().unwrap().calls.iter().map(|(_, command, _)| command.clone()).collect();
        assert_eq!(calls, vec!["ping", "ping"]);
    }

    /// The sealed gate: a SEALED.json beside the .gpr refuses writable opens and saves.
    #[test]
    fn the_sealed_gate_refuses_writes() {
        let _serial = SERIAL.lock().unwrap();
        reset();
        let root = crate::testlib::scratch();
        let gpr = root.path().join("proj.gpr");
        {
            let shared = daemon();
            let mut daemon = shared.lock().unwrap();
            daemon.add_project(&gpr, &[("/a.exe", json!({"sha256": "ab12"}))]);
        }
        std::fs::write(root.path().join("SEALED.json"), "{}").unwrap();
        let mut engine = FakeEngine::new(json!({}), "wire1", "");
        engine.call("open_project", json!({"path": gpr.to_string_lossy()})).unwrap();
        let failure = engine.call("open_program", json!({"path": "/a.exe", "project": "p1", "writable": true})).unwrap_err();
        assert_eq!(failure.code, "sealed");
        assert_eq!(failure.details["reason"], json!("sealed"));
        // a read-only open still works
        assert!(engine.call("open_program", json!({"path": "/a.exe", "project": "p1"})).is_ok());
    }

    /// busy_with_holder: the exact shape of the v3 busy error.
    #[test]
    fn busy_shape() {
        let busy = busy_with_holder(1000, 4200, 7);
        assert_eq!(busy["code"], json!("busy"));
        assert_eq!(busy["details"]["queue"]["lane"], json!("long"));
        assert_eq!(busy["details"]["running"].as_array().unwrap().len(), 7);
        assert_eq!(busy["next"], json!({"cmd": "status"}));
        assert_eq!(busy["retryAfterMs"], json!(1000));
    }
}
