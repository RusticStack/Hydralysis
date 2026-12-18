//! Bounded, address-based queries on saved analysis.
//!
//! The analysed project opens in place through the engine's read-only view, every process on the root shares one daemon, and a
//! query is one `query` command of the engine (or an answer of the static read plane, no engine at all). A target with cited
//! overlays is answered from its working copy.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use hy_core::json::{Layout, Options};
use hy_query::analysis::{Invalid, validate_options};
use hy_query::session::{self, DecompileError, OpenOptions, Row, ScriptError, engine_decompile, public, run_script};
use hy_views::error::{Error, Result};
use hy_views::layout::{BOOT_ID, Settings, root_path};
use hy_views::lifecycle;
use hy_views::locks::held;
use hy_views::records::{self, Kind, Selected, Who, truthy};
use hy_views::settle::py_dumps;
use hy_views::store::{Target, directory, expected_state, lineage_binding, load_store, pending_of, stale_reason, with_view};
use hy_views::viewgov::{Capacity, EntryInfo, GOVERNOR, Release, limits};
use hy_views::views::{Host as _, merge, rebase, seal_changeset};
use hy_views::workcopy::{self, forks_on_disk, master_target, norm, read_gpr, require_revision, view_exists, view_folders};
use serde_json::{Map, Value, json};

use crate::copies::{self, GONE, engine_err, open_program, random_hex};
use crate::host::NativeHost;
use crate::jobs;
use crate::link::{Cancel, Link, identity};
use crate::run::program_for;
use crate::targets;

/// What a [`Runner`] answers; `export` and `address_map` are not its actions.
const ACTIONS: [&str; 22] = [
    "decompile",
    "function",
    "functions",
    "xrefs",
    "status",
    "stop",
    "types",
    "type",
    "variables",
    "dossier",
    "blocks",
    "pcode",
    "trace",
    "type_edit",
    "data",
    "scan",
    "diff",
    "vcalls",
    "vtables",
    "writes",
    "orphans",
    "overlay_state",
];
const ADDRESS_ACTIONS: [&str; 11] =
    ["decompile", "function", "xrefs", "variables", "dossier", "blocks", "pcode", "trace", "data", "scan", "vtables"];
const BULK_KINDS: [&str; 2] = ["import_types", "import_archive"];
/// Edits that make no new record, so a view is not created by them.
const NO_NEW_RECORDS: [&str; 6] = ["revert", "commit", "commit_revert", "commit_abort", "publish", "rebase"];
const STATUS_WAIT_S: f64 = 0.5;
/// A lineage found stays found; "none" is asked again after this.
const NO_LINEAGE_S: f64 = 5.0;
const DEADLINE_S: f64 = 60.0;
const READER_GONE: [&str; 4] = ["no_program", "not_found", "no_project", "closed"];
/// A decompile's engine errors that do not fall back to the engine's own command.
const DECOMPILE_FATAL: [&str; 7] = ["no_program", "not_found", "no_project", "closed", "busy", "sealed", "corrupt_newest"];

/// As Python's `json.dumps(value, ensure_ascii=False)` writes it.
#[must_use]
pub fn py_dumps_text(value: &Value) -> String {
    let options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: false };
    String::from_utf8_lossy(&hy_core::json::dumps(value, options)).into_owned()
}

#[derive(Debug, Clone)]
pub struct Call {
    pub target: String,
    pub action: String,
    pub address: String,
    pub limit: i64,
    pub cursor: String,
    pub contains: String,
    pub timeout_s: i64,
    /// `None` when absent; anything else is what the caller gave.
    pub options: Option<Value>,
}

impl Call {
    /// What a `next` call and a decompile job carry.
    #[must_use]
    pub fn arguments(&self) -> Value {
        let mut call = Map::new();
        call.insert("target".into(), json!(self.target));
        call.insert("action".into(), json!(self.action));
        call.insert("address".into(), json!(self.address));
        call.insert("limit".into(), json!(self.limit));
        call.insert("cursor".into(), json!(self.cursor));
        call.insert("contains".into(), json!(self.contains));
        call.insert("timeout_s".into(), json!(self.timeout_s));
        if let Some(options) = self.options.as_ref().filter(|options| truthy(options)) {
            call.insert("options".into(), options.clone());
        }
        Value::Object(call)
    }

    /// The call of a job's record.
    ///
    /// # Errors
    /// `ValueError` for a record that is not a call.
    pub fn from_arguments(value: &Value) -> Result<Call> {
        let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default().to_string();
        let number = |key: &str, default: i64| value.get(key).and_then(Value::as_i64).unwrap_or(default);
        if !value.is_object() {
            return Err(Error::value("a query call is an object"));
        }
        Ok(Call {
            target: text("target"),
            action: value.get("action").and_then(Value::as_str).unwrap_or("decompile").to_string(),
            address: text("address"),
            limit: number("limit", 40),
            cursor: text("cursor"),
            contains: text("contains"),
            timeout_s: number("timeout_s", 30),
            options: value.get("options").filter(|options| !options.is_null()).cloned(),
        })
    }
}

/// What ends a query short of a reply.
#[derive(Debug)]
pub enum Stop {
    Error(Error),
    /// The engine's long path runs as a job.
    Defer(String),
    Capacity(Capacity),
    /// This entry point does not do that call: the caller handles it elsewhere or refuses it. Nothing has been changed.
    NotNative(&'static str),
    /// `Type: message` of an exception `Error` has no class for.
    Refused(String),
}

impl From<Error> for Stop {
    fn from(error: Error) -> Stop {
        Stop::Error(error)
    }
}

impl From<hy_core::Error> for Stop {
    fn from(error: hy_core::Error) -> Stop {
        Stop::Error(error.into())
    }
}

/// What a run knows about the store it is using.
struct Context {
    selected: Target,
    mode: Mode,
    who: Who,
    pin: Option<Rebuilt>,
    store: Option<Map<String, Value>>,
    store_fresh: bool,
    replayed: usize,
    followed: Option<bool>,
}

/// The one-time `view_rebuilt` of a pin.
struct Rebuilt {
    rebuilt: bool,
    started: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Master,
    Agent,
    Shared,
    Named,
}

#[derive(Default)]
struct Memory {
    announced: HashSet<String>,
    /// origin key -> (lineage id or none, when it was looked up).
    lineages: HashMap<String, (Option<String>, Instant)>,
    /// What a session's end closes.
    session: Option<Settings>,
}

fn memory() -> &'static Mutex<Memory> {
    static MEMORY: OnceLock<Mutex<Memory>> = OnceLock::new();
    MEMORY.get_or_init(Mutex::default)
}

fn remember() -> std::sync::MutexGuard<'static, Memory> {
    memory().lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The views this process used are closed when its input ends. Does nothing when no view was used.
pub fn end_session() {
    let settings = remember().session.clone();
    if settings.is_some() {
        hy_views::viewgov::end_session(settings, None);
    }
}

fn text_of<'a>(target: &'a Target, key: &str) -> &'a str {
    target.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// An option that must be one of ALLOWED; empty when absent.
fn one_of(options: &mut Map<String, Value>, key: &str, allowed: &[&str], message: &str) -> Result<String> {
    match options.remove(key) {
        None => Ok(String::new()),
        Some(Value::String(found)) if allowed.contains(&found.as_str()) => Ok(found),
        Some(_) => Err(Error::value(message)),
    }
}

/// `(rva:|va:)?(0x)?` and hexadecimal digits.
fn is_address(text: &str) -> bool {
    let rest = text.strip_prefix("rva:").or_else(|| text.strip_prefix("va:")).unwrap_or(text);
    is_cursor(rest)
}

/// `(0x)?` and hexadecimal digits.
fn is_cursor(text: &str) -> bool {
    let rest = text.strip_prefix("0x").unwrap_or(text);
    !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn parse_rva_value(value: &Value) -> std::result::Result<u32, Error> {
    let parse = |text: &str| {
        let trimmed = text.trim();
        let digits = trimmed.strip_prefix("rva:").unwrap_or(trimmed);
        if let Some(hex) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()
        } else {
            // Bare address text follows the rest of Hydralysis: hexadecimal digits. JSON numbers are the decimal input.
            u32::from_str_radix(digits, 16).ok()
        }
    };
    let parsed = match value {
        Value::Number(number) => number.as_u64().and_then(|value| u32::try_from(value).ok()),
        Value::String(text) => parse(text),
        _ => None,
    };
    parsed.ok_or_else(|| Error::value(format!("not an RVA: {value}")))
}

type SharedDiffRequest = Option<(Vec<u32>, Vec<String>)>;

fn shared_diff_request(call: &Call) -> std::result::Result<SharedDiffRequest, Error> {
    let Some(options) = call.options.as_ref().and_then(Value::as_object) else {
        return Ok(None);
    };
    let mode = options.get("mode").or_else(|| options.get("engine")).and_then(Value::as_str).unwrap_or_default();
    let explicit = options.contains_key("rvas") || options.contains_key("type_names") || options.contains_key("types");
    let shared = matches!(mode, "shared" | "facts" | "cross-engine" | "cross_engine");
    if !explicit && !shared {
        return Ok(None);
    }
    let mut rvas = Vec::new();
    match options.get("rvas") {
        Some(Value::Array(rows)) => {
            for row in rows {
                rvas.push(parse_rva_value(row)?);
            }
        }
        Some(Value::String(text)) => {
            for part in text.split(',').map(str::trim).filter(|part| !part.is_empty()) {
                rvas.push(parse_rva_value(&Value::String(part.to_owned()))?);
            }
        }
        Some(other) => return Err(Error::value(format!("rvas must be an array or comma-separated text, not {other}"))),
        None => {}
    }
    if rvas.is_empty() && !call.address.trim().is_empty() {
        for part in call.address.split(',').map(str::trim).filter(|part| !part.is_empty()) {
            rvas.push(parse_rva_value(&Value::String(part.to_owned()))?);
        }
    }
    let mut type_names = Vec::new();
    for key in ["type_names", "types"] {
        if let Some(Value::Array(rows)) = options.get(key) {
            for row in rows {
                let Some(name) = row.as_str() else {
                    return Err(Error::value(format!("{key} entries must be type names")));
                };
                type_names.push(name.to_owned());
            }
        }
    }
    if rvas.is_empty() && type_names.is_empty() {
        return Err(Error::value("shared diff requires at least one RVA or type name"));
    }
    Ok(Some((rvas, type_names)))
}

fn fact_address_rva(text: &str, image_base: u64) -> std::result::Result<u32, Error> {
    if text.trim_start().starts_with("rva:") {
        return parse_rva_value(&Value::String(text.to_owned()));
    }
    let digits = text.trim().strip_prefix("va:").unwrap_or(text.trim());
    let value = hex_value(digits)?;
    let rva = if value >= u128::from(image_base) { value - u128::from(image_base) } else { value };
    u32::try_from(rva).map_err(|_| Error::value(format!("address {text} is outside the 32-bit RVA space")))
}

fn decompile_both_requested(call: &Call) -> bool {
    call.action == "decompile"
        && call.options.as_ref().and_then(Value::as_object).and_then(|options| options.get("engine")).and_then(Value::as_str)
            == Some("both")
}

fn hex_value(text: &str) -> Result<u128> {
    u128::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16).map_err(|_| Error::value(format!("address {text} is too large")))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn cut(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn rounded(value: f64, places: i32) -> f64 {
    let scale = 10_f64.powi(places);
    (value * scale).round() / scale
}

/// Everything a query of this process needs from the engine. Cheap to make: the connections and rows live in the process.
pub struct Runner {
    settings: Settings,
    host: NativeHost,
    cancelled: Option<Cancel>,
    /// A decompile job's worker: a long engine decompile runs here instead of becoming a job.
    inline: bool,
}

impl Runner {
    #[must_use]
    pub fn new(settings: &Settings) -> Self {
        Self { settings: settings.clone(), host: NativeHost::new(settings), cancelled: None, inline: false }
    }

    /// This runner's engine requests end when FLAG says so.
    #[must_use]
    pub fn cancelled_by(mut self, flag: Option<Cancel>) -> Self {
        self.cancelled = flag;
        self
    }

    #[must_use]
    pub fn inline(mut self) -> Self {
        self.inline = true;
        self
    }

    /// # Errors
    /// What [`targets::resolve`] raises.
    pub fn target(&self, name: &str) -> Result<Target> {
        targets::resolve(&self.settings, name)
    }

    fn with_cancel(&self, link: Link) -> Link {
        match &self.cancelled {
            Some(flag) => link.cancelled_by(Arc::clone(flag)),
            None => link,
        }
    }

    fn engine(&self) -> Link {
        self.with_cancel(self.host.link().clone())
    }

    /// The connection that reads TARGET. A view always reads on the same lane; lane 0 is the shared one.
    fn reader(&self, target: &Target) -> Link {
        let lanes = session::reader_lanes(&Value::Object(self.settings.clone()));
        if lanes < 2 {
            return self.engine();
        }
        let key = target.get("key").and_then(Value::as_str).filter(|key| !key.is_empty()).unwrap_or_else(|| text_of(target, "name"));
        let lane = i64::from(crc32(key.as_bytes())) % lanes;
        if lane == 0 {
            return self.engine();
        }
        self.with_cancel(Link::new(&self.settings, "reader", &format!("shard-{lane}"), true))
    }

    /// The shared connection and the lanes beside it.
    fn readers(&self) -> Vec<Link> {
        let lanes = session::reader_lanes(&Value::Object(self.settings.clone()));
        let mut found = vec![self.engine()];
        found.extend((1..lanes).map(|lane| Link::new(&self.settings, "reader", &format!("shard-{lane}"), true)).filter(Link::connected));
        found
    }

    /// # Errors
    /// Every [`Stop`] but [`Stop::Capacity`], which is worded as a busy refusal.
    pub fn query(&self, call: &Call) -> std::result::Result<String, Stop> {
        let arguments = call.arguments();
        for attempt in 0..2 {
            let engine_failure = match self.query_once(call) {
                Ok(reply) => return Ok(reply),
                Err(Stop::Defer(reason)) => {
                    if reason.contains("no analysed function contains") {
                        // no engine path can decompile an address outside every function: a job would only fail later
                        return Err(Error::value(format!("no analysed function contains {}", call.address)).into());
                    }
                    if self.inline {
                        return Err(Stop::Defer(reason));
                    }
                    let job = jobs::start_decompile(&self.settings, &arguments, &reason)?;
                    return Ok(py_dumps_text(&Value::Object(job)));
                }
                Err(Stop::Capacity(error)) => {
                    let payload = json!({"error": "busy", "reason": "capacity", "message": error.to_string(), "retryAfterMs": error.retry_after_ms,
                                         "next": {"tool": "ghidra_query", "after_ms": error.retry_after_ms, "arguments": arguments}});
                    return Err(Error::Runtime(py_dumps(&payload)).into());
                }
                Err(Stop::Error(Error::Engine(failure))) => failure,
                Err(other) => return Err(other),
            };
            let capacity = engine_failure.details.get("reason").and_then(Value::as_str) == Some("capacity");
            if attempt == 0
                && engine_failure.code == "busy"
                && capacity
                && GOVERNOR.evict_lru(Some(&self.release_callback()), None).is_some()
            {
                continue; // the engine refused a view for capacity: an idle one of ours was closed, so try once more
            }
            if ["busy", "sealed", "corrupt_newest"].contains(&engine_failure.code.as_str()) {
                return Err(Error::Runtime(structured(&engine_failure, &arguments)).into());
            }
            return Err(Error::Engine(engine_failure).into());
        }
        Err(Error::Runtime("unreachable".into()).into())
    }

    fn query_once(&self, call: &Call) -> std::result::Result<String, Stop> {
        if !ACTIONS.contains(&call.action.as_str()) {
            return Err(Error::value("unknown saved-analysis query action; use backend help").into());
        }
        let mut options = match &call.options {
            None => Map::new(),
            Some(Value::Object(options)) => options.clone(),
            Some(other) if !truthy(other) && other.is_array() => return Err(Error::value("options must be an object").into()),
            Some(_) => return Err(Error::value("options must be an object").into()),
        };
        let explicit = options.remove("view").unwrap_or_else(|| json!(""));
        let scope = one_of(
            &mut options,
            "scope",
            &["", "master", "view"],
            "options.scope must be 'master' (the sealed master) or 'view' (the caller's view, the default)",
        )?;
        let follow = one_of(&mut options, "follow", &["", "head"], "options.follow must be 'head'")?;
        let who = records::identify(&mut options)?;
        let base = self.target(&call.target)?;
        self.housekeeping(&base);
        let (mut selected, mode) = self.route(&base, &who, &explicit, &scope, &call.action)?;
        if mode == Mode::Master {
            let mut context =
                Context { selected, mode, who: who.clone(), pin: None, store: None, store_fresh: false, replayed: 0, followed: None };
            let reply = self.run(call, &mut context, options, &follow)?;
            return Ok(self.announce(reply, &base, &who));
        }
        let kind = options.get("kind").and_then(Value::as_str);
        let made = if call.action == "type_edit" && !kind.is_some_and(|kind| NO_NEW_RECORDS.contains(&kind)) {
            self.register(&call.target, selected.clone(), &who, mode).map(|changed| selected = changed)
        } else {
            self.touch(&selected, &who, mode)
        };
        made.map_err(|error| match error {
            Error::View(view) => Error::Runtime(py_dumps(&view.payload())),
            other => other,
        })?;
        {
            let mut known = remember();
            known.session = Some(self.settings.clone());
        }
        let release = self.release_callback();
        let pin = GOVERNOR.pin(&selected, Some(&self.settings), Some(release), None).map_err(Stop::Capacity)?;
        struct Unpin<'a>(&'a hy_views::viewgov::Pin);
        impl Drop for Unpin<'_> {
            fn drop(&mut self) {
                GOVERNOR.unpin(self.0);
            }
        }
        let _unpin = Unpin(&pin);
        let key = text_of(&selected, "key").to_string();
        // A read that cannot move the view may hand its store to the reply frame: one load per call, not three.
        let mut context = Context {
            selected,
            mode,
            who: who.clone(),
            pin: Some(Rebuilt { rebuilt: pin.rebuilt, started: pin.started }),
            store: None,
            store_fresh: call.action != "type_edit" && follow != "head",
            replayed: 0,
            followed: None,
        };
        if let Ok(store) = self.store_of(&mut context) {
            GOVERNOR.note(&key, pending_of(store).len() as u64);
        }
        let reply = self.run(call, &mut context, options, &follow);
        // the keep-warm rule counts the records the view holds now, edits included
        if call.action == "type_edit" {
            context.store = None;
        }
        if let Ok(store) = self.store_of(&mut context) {
            GOVERNOR.note(&key, pending_of(store).len() as u64);
        }
        Ok(self.announce(reply?, &base, &who))
    }

    /// The view's store, loaded once for this call.
    fn store_of<'a>(&self, context: &'a mut Context) -> Result<&'a Map<String, Value>> {
        if context.store.is_none() {
            context.store = Some(load_store(&self.settings, &context.selected)?);
        }
        Ok(context.store.as_ref().expect("the store was just loaded"))
    }

    /// The governor's callback, closing this process's programs of one view.
    fn release_callback(&self) -> Release {
        let settings = self.settings.clone();
        Arc::new(move |entry: &EntryInfo| {
            let Some(target) = entry.target.as_object() else {
                return Ok(());
            };
            release(&settings, target).map(|_| ()).map_err(|error| error.to_string())
        })
    }

    fn route(&self, base: &Target, who: &Who, explicit: &Value, scope: &str, action: &str) -> std::result::Result<(Target, Mode), Stop> {
        let writes = action == "type_edit";
        if scope == "master" && writes {
            return Err(Error::value("options.scope 'master' reads the sealed master; an edit always goes to a view").into());
        }
        if explicit.as_str() == Some("master") {
            return Err(Error::value("view 'master' is reserved: it labels reads of the sealed master").into());
        }
        let (selected, mode);
        if truthy(explicit) {
            let Some(named) = explicit.as_str() else {
                return Err(Error::value("view must be a name of 1..64 letters, digits, dots, dashes or underscores").into());
            };
            selected = with_view(base, named)?;
            mode = if text_of(&selected, "view") == "shared" { Mode::Shared } else { Mode::Named };
        } else if who.shared {
            selected = with_view(base, "shared")?;
            mode = Mode::Shared;
        } else {
            selected = with_view(base, &who.name)?;
            mode = Mode::Agent;
            if !writes && !view_exists(&self.settings, &selected)? {
                return Ok((master_target(base), Mode::Master));
            }
        }
        if scope == "master" && !writes {
            return Ok((master_target(base), Mode::Master));
        }
        Ok((selected, mode))
    }

    /// The first edit of an agent creates its view: the lineage, then the view's record.
    fn register(&self, base_name: &str, selected: Target, who: &Who, mode: Mode) -> Result<Target> {
        if mode != Mode::Agent {
            return Ok(selected);
        }
        let linked =
            selected.get("lineage").filter(|link| truthy(link)).and_then(|link| link.get("id")).and_then(Value::as_str).map(str::to_string);
        let (lineage_id, selected) = match linked {
            Some(id) => (id, selected),
            None => {
                let record = self.host.ensure_lineage(&self.settings, &selected)?;
                let id = record.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
                let view = text_of(&selected, "view").to_string();
                (id, with_view(&self.target(base_name)?, &view)?)
            }
        };
        claim(&self.settings, &selected, who, &lineage_id, self.lease(), true)?;
        Ok(selected)
    }

    /// The lineage that holds the view records of this target.
    fn lineage_id(&self, selected: &Target) -> Option<String> {
        if let Some(id) = selected.get("lineage").filter(|link| truthy(link)).and_then(|link| link.get("id")).and_then(Value::as_str) {
            return Some(id.to_string());
        }
        let origin = selected
            .get("origin_key")
            .and_then(Value::as_str)
            .filter(|key| !key.is_empty())
            .unwrap_or_else(|| text_of(selected, "key"))
            .to_string();
        let known = remember().lineages.get(&origin).cloned();
        match known {
            Some((Some(id), _)) => Some(id),
            Some((None, when)) if when.elapsed().as_secs_f64() <= NO_LINEAGE_S => None,
            _ => {
                let found = lifecycle::find_lineage(&self.settings, &origin).ok().flatten();
                remember().lineages.insert(origin, (found.clone(), Instant::now()));
                found
            }
        }
    }

    fn lease(&self) -> f64 {
        let value = self.settings.get("viewLeaseS").or_else(|| self.settings.get("view_lease_s"));
        value.filter(|value| !value.is_boolean()).and_then(Value::as_f64).filter(|value| *value >= 5.0).unwrap_or(records::LEASE_S)
    }

    /// A read of an agent's existing view keeps its lease (never creates a record).
    fn touch(&self, selected: &Target, who: &Who, mode: Mode) -> Result<()> {
        if mode != Mode::Agent {
            return Ok(());
        }
        if let Some(lineage_id) = self.lineage_id(selected) {
            claim(&self.settings, selected, who, &lineage_id, self.lease(), false)?;
        }
        Ok(())
    }

    /// What every reply says about where it came from.
    fn frame(&self, context: &Context, store: Option<&Map<String, Value>>) -> Map<String, Value> {
        let selected = &context.selected;
        let link = selected.get("lineage").filter(|link| truthy(link));
        let head = link.map_or(Value::Null, |link| json!({"lineage": link.get("id"), "generation": link.get("generation")}));
        let mut frame = Map::new();
        frame.insert("view".into(), selected.get("view").cloned().unwrap_or(Value::Null));
        frame.insert("agent".into(), json!(context.who.agent));
        if context.mode == Mode::Master {
            frame.insert("base".into(), head);
            return frame;
        }
        let owned;
        let store = match store {
            Some(store) => store,
            None => match load_store(&self.settings, selected) {
                Ok(found) => {
                    owned = found;
                    &owned
                }
                Err(_) => {
                    frame.insert("base".into(), head);
                    return frame;
                }
            },
        };
        let base = store.get("base").cloned().unwrap_or(Value::Null);
        frame.insert("base".into(), base.clone());
        if stale_reason(store, selected).is_some() {
            let from = base.get("generation").and_then(Value::as_i64).unwrap_or(0);
            let generation = link.and_then(|link| link.get("generation")).and_then(Value::as_i64).unwrap_or(0);
            frame.insert("stale".into(), json!({"base": from, "head": generation, "behind": generation - from}));
        }
        frame
    }

    /// Add the frame (without overwriting what the reply already says) and the one-time `view_rebuilt`.
    fn stamp(&self, payload: Value, context: &Context) -> Value {
        let store = if context.store_fresh { context.store.as_ref() } else { None };
        let frame = self.frame(context, store);
        let Value::Object(mut payload) = payload else {
            return payload;
        };
        for (key, value) in frame {
            payload.entry(key).or_insert(value);
        }
        if let Some(pin) = context.pin.as_ref().filter(|pin| pin.rebuilt)
            && !payload.contains_key("view_rebuilt")
        {
            let ms = (pin.started.elapsed().as_secs_f64() * 1000.0).round() as i64;
            payload.insert("view_rebuilt".into(), json!({"replayed": context.replayed, "ms": ms}));
        }
        Value::Object(payload)
    }

    /// The first reply of a default-id process on a lineage names the orphaned views of the same agent with records.
    fn announce(&self, response: String, base: &Target, who: &Who) -> String {
        if who.kind != Kind::Default {
            return response;
        }
        let Some(lineage_id) = self.lineage_id(base) else {
            return response;
        };
        if !remember().announced.insert(lineage_id.clone()) {
            return response;
        }
        let orphans = hy_views::views::adoptable(&self.settings, base, &lineage_id, None);
        if orphans.is_empty() {
            return response;
        }
        let Ok(Value::Object(mut decoded)) = serde_json::from_str::<Value>(&response) else {
            return response;
        };
        decoded.insert("adoptable".into(), Value::Array(orphans));
        decoded.insert(
            "adoptable_note".into(),
            json!("these views of an earlier process of the same agent still hold pending records; pass options.as with one of the listed agent ids to adopt it, or set HYDRALYSIS_AGENT_ID so a restarted server keeps its id"),
        );
        py_dumps_text(&Value::Object(decoded))
    }

    /// Close the views idle past `viewIdleEvictS`, and now and then delete the folders of views nobody holds. A failure here never
    /// fails the call.
    fn housekeeping(&self, base: &Target) {
        GOVERNOR.sweep(Some(&self.settings), Some(&self.release_callback()));
        if let Some(lineage_id) = self.lineage_id(base)
            && GOVERNOR.due_for_delete_sweep(&lineage_id)
        {
            let window = limits(Some(&self.settings));
            let _ = crate::copies::delete_idle_folders(&self.settings, base, &lineage_id, window.idle_delete_s, self.host.copies());
        }
    }

    /// A view that is behind the head and holds records is rebased first, clean-only.
    fn auto_rebase(&self, selected: &Target, expect: Option<i64>, timeout_s: i64) -> Result<(Option<Value>, Option<i64>)> {
        let store = load_store(&self.settings, selected)?;
        if stale_reason(&store, selected).is_none() {
            return Ok((None, expect));
        }
        let revision = store.get("revision").and_then(Value::as_i64);
        let options = json!({"kind": "rebase", "expect_revision": revision});
        let result = match rebase(&self.host, &self.settings, selected, &options, timeout_s) {
            Ok(result) => result,
            Err(Error::View(_) | Error::Runtime(_) | Error::Engine(_)) => return Ok((None, expect)),
            Err(other) => return Err(other),
        };
        if !result.get("ok").is_some_and(truthy) || !result.get("rebased").is_some_and(truthy) {
            return Ok((None, expect));
        }
        // The caller read the revision before the rebase and nothing else has moved the view: its edit follows the rebase.
        let follows = if expect == revision { result.get("revision").and_then(Value::as_i64) } else { expect };
        Ok((Some(result), follows))
    }

    #[allow(clippy::too_many_lines)]
    fn run(&self, call: &Call, context: &mut Context, options: Map<String, Value>, follow: &str) -> std::result::Result<String, Stop> {
        let action = call.action.as_str();
        let selected = context.selected.clone();
        let view = selected.get("view").cloned().unwrap_or(Value::Null);
        let kind = options.get("kind").and_then(Value::as_str).unwrap_or_default().to_string();
        if action == "type_edit" && matches!(kind.as_str(), "commit" | "commit_revert" | "commit_abort") {
            return Ok(self.commit(&options, &selected, call.timeout_s)?);
        }
        if action == "type_edit" && matches!(kind.as_str(), "publish" | "merge" | "rebase") {
            return Ok(self.views(&call.target, &options, &selected, call.timeout_s)?);
        }
        let show = options.get("show").and_then(Value::as_str).unwrap_or_default();
        if action == "status" && show == "views" {
            let status =
                hy_views::views::views_status(&self.settings, &selected, self.lineage_id(&selected).as_deref(), Some(&context.who))?;
            return Ok(py_dumps_text(&public(&status)));
        }
        if action == "status" && matches!(show, "queue" | "publish") {
            return Ok(py_dumps_text(&public(&self.queue(&selected, options.get("csid").and_then(Value::as_str))?)));
        }
        if action == "status" && show == "lineage" {
            let settings = Value::Object(self.settings.clone());
            let status = hy_store::lineage::status(&settings, &Value::Object(selected.clone())).map_err(crate::proof::store_err)?;
            let mut out = Map::new();
            let picked: Map<String, Value> = ["name", "program", "sha256", "view"]
                .iter()
                .map(|key| ((*key).to_string(), selected.get(*key).cloned().unwrap_or(Value::Null)))
                .collect();
            out.insert("target".into(), Value::Object(picked));
            out.extend(status.as_object().cloned().unwrap_or_default());
            return Ok(py_dumps_text(&public(&Value::Object(out))));
        }
        let mut valid = match validate_options(action, Some(&options), false) {
            Ok(Value::Object(valid)) => valid,
            Ok(_) => Map::new(),
            Err(Invalid::Value(message)) => return Err(Error::value(message).into()),
            Err(raised @ Invalid::Raise { .. }) => return Err(Stop::Refused(raised.to_string())),
        };
        // Batch and corpus normalization construct a new object; the validated revision is kept for the eventual write.
        if action == "type_edit"
            && let Some(expect) = options.get("expect_revision")
        {
            valid.insert("expect_revision".into(), expect.clone());
        }
        let options = valid;
        if !(1..=200).contains(&call.limit) || !(1..=300).contains(&call.timeout_s) {
            return Err(Error::value("limit must be 1..200; timeout_s must be 1..300").into());
        }
        let valid_kind = options.get("kind").and_then(Value::as_str).unwrap_or_default().to_string();
        let requires_address = ADDRESS_ACTIONS.contains(&action)
            || (action == "type_edit" && !matches!(valid_kind.as_str(), "struct" | "batch" | "revert" | "import_types" | "import_archive"));
        if requires_address && call.address.is_empty() {
            return Err(Error::value("address is required (a VA such as 0x140001000, or rva:0x1000)").into());
        }
        if action == "type" && call.address.is_empty() && !options.get("path").is_some_and(truthy) {
            return Err(Error::value("type requires options.path or a typed-data address").into());
        }
        if !call.address.is_empty() && !is_address(&call.address) {
            return Err(Error::value("use a numeric VA or an rva:/va: prefix, not a symbol name").into());
        }
        if !call.cursor.is_empty() && !is_cursor(&call.cursor) {
            return Err(Error::value("use a numeric VA or hexadecimal row cursor, not a symbol name").into());
        }
        if context.mode != Mode::Master && action != "stop" {
            if self.host.copies().heal(&self.settings, &selected)? {
                context.store = None; // the heal wrote the store: the copy read above the run is old
            }
            copies::close_superseded_readers(&self.settings, &selected, self.host.copies());
            if follow == "head" && action != "type_edit" {
                let (followed, _) = self.auto_rebase(&selected, None, call.timeout_s)?;
                if followed.is_some() {
                    context.store = None; // the rebase rewrote the store (revision, base)
                }
                let current = stale_reason(&load_store(&self.settings, &selected)?, &selected).is_none();
                context.followed = Some(followed.is_some() || current);
            }
        }
        let expect = options.get("expect_revision").and_then(Value::as_i64);
        if action == "type_edit" {
            // Every mutation, on the shared view and on named views, names the revision it read.
            require_revision(&self.settings, &selected, options.get("expect_revision").map(|_| expect.unwrap_or(0)), "type_edit")?;
        }
        if action == "status" {
            context.store_fresh = true; // after any follow=rebase: the copy used for the reply is the current one
            let store = if context.mode == Mode::Master { None } else { Some(self.store_of(context)?.clone()) };
            let status = self.status(&selected, &options, call.limit, context, store)?;
            return Ok(py_dumps_text(&public(&self.stamp(status, context))));
        }
        if action == "stop" {
            // The caller's own view is released and the master stays open; a caller with no view releases the master (and the shared
            // view's copy).
            let mut stopping = selected.clone();
            if context.mode == Mode::Master {
                stopping.insert("view".into(), json!("shared"));
            }
            let released = self.stop(&stopping)?;
            GOVERNOR.forget(text_of(&selected, "key"));
            return Ok(py_dumps(&released));
        }
        if action == "diff" {
            self.target(options.get("against").and_then(Value::as_str).unwrap_or_default())?;
            let view = view.as_str().unwrap_or_default();
            let job = jobs::start_overlay(&self.settings, text_of(&selected, "name"), "diff", "", &Value::Object(options.clone()), view)?;
            return Ok(py_dumps_text(&Value::Object(job)));
        }
        if action == "type_edit" && valid_kind == "revert" {
            let ids: Vec<String> = options
                .get("ids")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|id| id.as_str().map(str::to_string))
                .collect();
            let cascade = options.get("cascade").is_some_and(truthy);
            let reverted = workcopy::revert(&self.host, &self.settings, &selected, &ids, expect, cascade)?;
            let mut out = reverted.as_object().cloned().unwrap_or_default();
            out.insert("view".into(), view);
            return Ok(py_dumps(&self.stamp(Value::Object(out), context)));
        }
        if action == "type_edit" && BULK_KINDS.contains(&valid_kind.as_str()) {
            let job = jobs::start_overlay(
                &self.settings,
                text_of(&selected, "name"),
                "edit",
                &call.address,
                &Value::Object(options),
                view.as_str().unwrap_or_default(),
            )?;
            // The job applies the edit later, under the revision it was started with; report the revision seen now.
            let mut out = job;
            out.insert("view_revision".into(), load_store(&self.settings, &selected)?.get("revision").cloned().unwrap_or(Value::Null));
            return Ok(py_dumps_text(&self.stamp(Value::Object(out), context)));
        }
        if action == "type_edit" {
            let mut address = call.address.clone();
            let plain = address
                .strip_prefix("rva:")
                .map(|rest| (rest.to_string(), true))
                .or_else(|| address.strip_prefix("va:").map(|rest| (rest.to_string(), false)));
            if let Some((rest, relative)) = plain {
                // Overlay records hold plain VAs, so replay never depends on how an edit was typed.
                let row = open_program(&self.engine(), text_of(&selected, "gpr"), &selected, &OpenOptions::default())?;
                let image = row.image_base.as_str().map_or(Ok(0), hex_value)?;
                let value = hex_value(&rest)?;
                address = format!("{:#x}", if relative { image + value } else { value });
            }
            let (rebased, revision) = self.auto_rebase(&selected, expect, call.timeout_s)?;
            let mut with_revision = options;
            with_revision.insert("expect_revision".into(), revision.map_or(Value::Null, |value| json!(value)));
            let shared_rename = if matches!(valid_kind.as_str(), "rename" | "label") {
                with_revision.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()).map(str::to_owned)
            } else {
                None
            };
            let edited = workcopy::edit(&self.host, &self.settings, &selected, &address, Value::Object(with_revision), call.timeout_s)?;
            if let Some(name) = shared_rename
                && let Ok(va) = hex_value(&address)
                && let Ok(va) = u64::try_from(va)
            {
                // Best-effort: the overlay edit is already durable in Hydra's store; a propagation failure must not change the reply.
                let target_value = Value::Object(selected.clone());
                let _ = crate::facts::record_shared_rename(&target_value, va, &name);
            }
            let mut out = edited.as_object().cloned().unwrap_or_default();
            if let Some(rebased) = rebased {
                let picked: Map<String, Value> = ["outcome", "from_generation", "to_generation", "kept", "dropped_in_master"]
                    .iter()
                    .map(|key| ((*key).to_string(), rebased.get(*key).cloned().unwrap_or(Value::Null)))
                    .collect();
                out.insert("auto_rebased".into(), Value::Object(picked));
            }
            out.insert("view".into(), view);
            return Ok(py_dumps_text(&public(&self.stamp(Value::Object(out), context))));
        }
        let mut request = Map::new();
        request.insert("id".into(), json!(random_hex(16)));
        request.insert("action".into(), json!(action));
        request.insert("address".into(), json!(call.address));
        request.insert("limit".into(), json!(call.limit));
        request.insert("cursor".into(), json!(call.cursor));
        request.insert("contains".into(), json!(call.contains));
        request.insert("timeout_s".into(), json!(call.timeout_s));
        request.insert("options".into(), Value::Object(options));
        request.insert("expected_sha256".into(), selected.get("sha256").cloned().unwrap_or(Value::Null));
        let started = Instant::now();
        let mut response = self.ask(&selected, &Value::Object(request), call.timeout_s, context)?;
        if let Some(object) = response.as_object_mut() {
            object.insert("target".into(), selected.get("name").cloned().unwrap_or(Value::Null));
            object.insert("view".into(), view);
            object.insert("query_s".into(), json!(rounded(started.elapsed().as_secs_f64(), 3)));
        }
        let mut response = session::accepted(action, &response).map_err(Error::Runtime)?;
        if context.followed == Some(false)
            && let Some(object) = response.as_object_mut()
        {
            object.insert(
                "follow".into(),
                json!({"followed": false, "reason": "the view holds records the head would conflict with; rebase it"}),
            );
        }
        Ok(py_dumps_text(&public(&self.stamp(response, context))))
    }

    /// A commit is a job; a dry run and a revert answer at once.
    fn commit(&self, options: &Map<String, Value>, selected: &Target, timeout_s: i64) -> Result<String> {
        let view = selected.get("view").cloned().unwrap_or(Value::Null);
        let with_view = |value: Value| {
            let mut out = value.as_object().cloned().unwrap_or_default();
            out.insert("view".into(), view.clone());
            Value::Object(out)
        };
        let answer = (|| -> Result<Value> {
            let mut clean = hy_views::commits::validate(&Value::Object(options.clone()))?;
            match clean.get("kind").and_then(Value::as_str).unwrap_or_default() {
                "commit_revert" => return Ok(with_view(lifecycle::revert(&self.settings, selected, &Value::Object(clean))?)),
                "commit_abort" => {
                    let cid = clean.get("cid").and_then(Value::as_str).unwrap_or_default();
                    return Ok(with_view(lifecycle::request_abort(&self.settings, selected, cid)?));
                }
                _ => {}
            }
            if clean.get("dry_run").is_some_and(truthy) {
                return Ok(with_view(crate::commit::run_commit(
                    &self.host,
                    &self.settings,
                    selected,
                    &Value::Object(clean),
                    timeout_s,
                    None,
                )?));
            }
            // Everything that can be refused before a worker is started is refused here: it creates nothing.
            crate::commit::check_preconditions(&self.settings, selected, &clean)?;
            crate::commit::require_confirmation(&clean)?;
            if let Some(id) = selected.get("lineage").filter(|link| truthy(link)).and_then(|link| link.get("id")).and_then(Value::as_str)
                && held(&lifecycle::commit_lock_path(&self.settings, id)?)
            {
                return Err(hy_views::commits::CommitError::new(
                    "commit_busy",
                    "another commit holds this lineage's commit lock; retry when it finishes",
                )
                .with("retryAfterMs", json!(5000))
                .into());
            }
            let cid = clean
                .get("cid")
                .and_then(Value::as_str)
                .filter(|cid| !cid.is_empty())
                .map_or_else(hy_views::commits::new_cid, str::to_string);
            clean.insert("cid".into(), json!(cid));
            let job = jobs::start_overlay(
                &self.settings,
                text_of(selected, "name"),
                "commit",
                "",
                &Value::Object(clean),
                view.as_str().unwrap_or_default(),
            )?;
            let mut out = job;
            out.insert("cid".into(), json!(cid));
            out.insert("view".into(), view.clone());
            out.insert("view_revision".into(), load_store(&self.settings, selected)?.get("revision").cloned().unwrap_or(Value::Null));
            Ok(Value::Object(out))
        })();
        match answer {
            Ok(value) if value.get("job").is_none() && value.get("id").is_none() => Ok(py_dumps(&value)),
            Ok(value) => Ok(py_dumps_text(&value)),
            Err(Error::View(view)) => Err(Error::Runtime(py_dumps(&view.payload()))),
            Err(other) => Err(other),
        }
    }

    /// Rebase and the merge of a view into another answer at once; a publish to the master seals a changeset and answers with a job
    /// and its position in the queue.
    fn views(&self, target: &str, options: &Map<String, Value>, selected: &Target, timeout_s: i64) -> Result<String> {
        let view = selected.get("view").cloned().unwrap_or(Value::Null);
        let mut sealed: Option<Value> = None;
        let answer = (|| -> Result<String> {
            let clean = hy_views::options::validate(&Value::Object(options.clone()))?;
            let clean_value = Value::Object(clean.clone());
            let kind = clean.get("kind").and_then(Value::as_str).unwrap_or_default();
            if kind == "rebase" {
                return Ok(py_dumps_text(&public(&rebase(&self.host, &self.settings, selected, &clean_value, timeout_s)?)));
            }
            let to = clean.get("to").filter(|to| truthy(to));
            if kind == "merge" || to.is_some() {
                let other_name = if kind == "merge" { clean.get("from") } else { to };
                let other = with_view(&self.target(target)?, other_name.and_then(Value::as_str).unwrap_or_default())?;
                let (source, destination) = if kind == "merge" { (&other, selected) } else { (selected, &other) };
                return Ok(py_dumps_text(&public(&merge(&self.host, &self.settings, source, destination, &clean, timeout_s)?)));
            }
            let found = seal_changeset(&self.host, &self.settings, selected, &clean_value)?;
            sealed = Some(found.clone());
            if found.get("state").and_then(Value::as_str) == Some("done") {
                // the same records were decided while this call was being made
                let mut out = found.as_object().cloned().unwrap_or_default();
                out.insert("view".into(), view.clone());
                return Ok(py_dumps_text(&Value::Object(out)));
            }
            let job = jobs::start_publish(
                &self.settings,
                text_of(selected, "name"),
                &Map::from_iter(["csid", "lineage"].map(|key| (key.to_string(), found.get(key).cloned().unwrap_or(Value::Null)))),
                view.as_str().unwrap_or_default(),
                &jobs::WorkerLaunch::this_binary()?,
            )?;
            let pick = |key: &str| found.get(key).cloned().unwrap_or(Value::Null);
            let pending: Map<String, Value> =
                ["state", "csid", "position", "etaMs", "leader"].iter().map(|key| ((*key).to_string(), pick(key))).collect();
            let mut out = job;
            out.insert("csid".into(), pick("csid"));
            out.insert("reused".into(), pick("reused"));
            out.insert("view".into(), view.clone());
            out.insert("publish_pending".into(), Value::Object(pending));
            out.insert("position".into(), pick("position"));
            out.insert("etaMs".into(), pick("etaMs"));
            out.insert("view_revision".into(), load_store(&self.settings, selected)?.get("revision").cloned().unwrap_or(Value::Null));
            Ok(py_dumps_text(&Value::Object(out)))
        })();
        match answer {
            Ok(text) => Ok(text),
            Err(Error::View(view)) => Err(Error::Runtime(py_dumps(&view.payload()))),
            Err(Error::Core(hy_core::Error::LockBusy { what, lock, waited_s, retry_after_ms, .. })) => {
                // The changeset was sealed but its worker could not be started. It stays pending and the next publish leads the queue.
                let mut payload = Map::new();
                payload.insert("error".into(), json!("busy"));
                payload.insert("what".into(), json!(what));
                payload.insert("lock".into(), json!(lock));
                payload.insert("waited_s".into(), json!(waited_s));
                payload.insert("retryAfterMs".into(), json!(retry_after_ms));
                payload.insert("suggest".into(), json!("another client holds this lock; retry after retryAfterMs, nothing was changed"));
                if let Some(found) = &sealed {
                    payload.insert("csid".into(), found.get("csid").cloned().unwrap_or(Value::Null));
                    payload.insert("sealed".into(), json!(true));
                    let revision = load_store(&self.settings, selected)?.get("revision").cloned().unwrap_or(Value::Null);
                    payload.insert(
                        "next".into(),
                        json!({"tool": "ghidra_query", "action": "type_edit",
                               "options": {"kind": "publish", "confirm_one_way_upgrade": true, "expect_revision": revision}}),
                    );
                }
                Err(Error::Runtime(py_dumps(&Value::Object(payload))))
            }
            Err(other) => Err(other),
        }
    }

    /// `status show=queue`, the publish queue of the target's lineage.
    fn queue(&self, selected: &Target, csid: Option<&str>) -> Result<Value> {
        let target: Map<String, Value> =
            ["name", "view"].iter().map(|key| ((*key).to_string(), selected.get(*key).cloned().unwrap_or(Value::Null))).collect();
        let Some(id) = selected.get("lineage").filter(|link| truthy(link)).and_then(|link| link.get("id")).and_then(Value::as_str) else {
            return Ok(json!({"target": target, "lineage": null, "queue": {"length": 0, "leader": false, "changesets": []},
                             "note": "no publish has been made on this target; there is no queue"}));
        };
        let csid = csid.filter(|csid| !csid.is_empty());
        if let Some(csid) = csid {
            hy_views::publish::wait_decision(&self.settings, id, csid, STATUS_WAIT_S)?; // a still-queued changeset: answer when it is decided, or in 0.5 s
        }
        let status = hy_views::queue::queue_status(&self.settings, id, csid, self.host.jobs())?;
        if let Some(csid) = csid {
            // `done` means settled: a decided changeset of this view is final in its store before it is reported (the leader and the
            // publish job settle it too, idempotently by csid), so no later finalization moves the view under its owner. This comes
            // after the status is read: a decision between a settle and a later read would be reported `done` and not be settled.
            let own = hy_views::queue::read_changeset(&self.settings, id, csid)
                .is_ok_and(|cs| cs.get("view_key").and_then(Value::as_str) == selected.get("key").and_then(Value::as_str));
            if own && hy_views::publish::settle_decided(&self.host, &self.settings, id, csid)?.is_some() {
                // and the copies the settle retired are let go by this process too, as a read of the view would do first
                copies::close_superseded_readers(&self.settings, selected, self.host.copies());
            }
        }
        let mut out = Map::new();
        out.insert("target".into(), Value::Object(target));
        out.extend(status.as_object().cloned().unwrap_or_default());
        Ok(Value::Object(out))
    }

    /// The engine's query answer, with its decompile command where the query cannot answer.
    fn scripted(
        &self,
        engine: &Link,
        program: &Row,
        request: &Value,
        timeout_s: i64,
        deadline: Option<f64>,
    ) -> std::result::Result<(Value, Value), Stop> {
        let decompile = request.get("action").and_then(Value::as_str) == Some("decompile");
        let requests = root_path(&self.settings).join("hydra").join("requests");
        let failure = match run_script(engine, &program.key, request, timeout_s, Some(&requests), 0, deadline) {
            Ok((response, raw)) => return Ok((self.complete(engine, program, request, timeout_s, &response)?, raw)),
            Err(ScriptError::Engine(error)) => {
                if !decompile || DECOMPILE_FATAL.contains(&error.code.as_str()) {
                    return Err(engine_err(error).into());
                }
                ScriptError::Engine(error)
            }
            Err(error @ ScriptError::Incomplete { .. }) => {
                if !decompile {
                    return Err(Error::Runtime(error.to_string()).into());
                }
                error
            }
            Err(ScriptError::Io(error)) => return Err(Error::from(error).into()),
            Err(other) => return Err(Error::value(other.to_string()).into()),
        };
        let stub = json!({"ok": false, "error": cut(&failure_text(&failure), 2000)});
        let answer = self.complete(engine, program, request, timeout_s, &stub)?;
        if answer == stub {
            return Err(match failure {
                ScriptError::Engine(error) => engine_err(error).into(),
                other => Error::Runtime(other.to_string()).into(),
            });
        }
        Ok((answer, json!({})))
    }

    fn complete(
        &self,
        engine: &Link,
        program: &Row,
        request: &Value,
        timeout_s: i64,
        response: &Value,
    ) -> std::result::Result<Value, Stop> {
        engine_decompile(engine, &program.key, request, timeout_s, response, self.inline).map_err(|error| match error {
            DecompileError::Defer(deferred) => Stop::Defer(deferred.reason),
            DecompileError::Type(message) => Stop::Refused(format!("TypeError: {message}")),
            DecompileError::Value(message) => Error::value(message).into(),
            // the engine cannot hold such a number either
            DecompileError::Unsupported(what) => Stop::Refused(format!("OverflowError: a decompile option is an {what}")),
        })
    }

    /// The answer of the static read plane, or `None` and the engine answers. Only for a read that no overlay touches, and only for
    /// what the plane answers exactly.
    fn static_answer(&self, selected: &Target, request: &Value, expected: Option<&str>) -> Result<Option<Value>> {
        if expected.is_some() || std::env::var_os("HYDRALYSIS_TEST_FAULT").is_some_and(|fault| !fault.is_empty()) {
            return Ok(None);
        }
        let master = selected.get("master_read").is_some_and(truthy);
        let gpr = if master { text_of(selected, "gpr").to_string() } else { read_gpr(&self.settings, selected)? };
        let action = request.get("action").and_then(Value::as_str).unwrap_or_default();
        if !hy_static::call("supports", &[json!(action)]).is_ok_and(|supported| truthy(&supported)) {
            return Ok(None);
        }
        // The decompile action's native path needs the engine distribution for its spec files
        // and host library; the resolved settings know it. The copy never reaches the engine:
        // a declined or failed static answer retries with the original request below.
        let mut wired = request.clone();
        if let Some(dir) = self.settings.get("hydra_dir").and_then(Value::as_str).filter(|text| !text.is_empty())
            && let Some(object) = wired.as_object_mut()
        {
            object.entry("engine_dir").or_insert(json!(dir));
        }
        let started = Instant::now();
        let Ok(mut reply) = hy_static::call("answer", &[json!(gpr), json!(text_of(selected, "program")), wired]) else {
            return Ok(None);
        };
        let seconds = started.elapsed().as_secs_f64();
        let Some(object) = reply.as_object_mut() else {
            return Ok(None);
        };
        object.entry("overlay_state").or_insert(json!(""));
        object.insert("engine".into(), json!({"program": null, "mode": "static", "script_s": rounded(seconds, 6)}));
        Ok(Some(reply))
    }

    fn ask(&self, selected: &Target, request: &Value, timeout_s: i64, context: &mut Context) -> std::result::Result<Value, Stop> {
        let master = selected.get("master_read").is_some_and(truthy);
        let expected = if master { None } else { expected_state(&self.settings, selected)? };
        if let Some(reply) = self.static_answer(selected, request, expected.as_deref())? {
            return Ok(reply);
        }
        for attempt in 0..2 {
            let reader = self.reader(selected);
            // the programs this read opens are closed last for the view cap while it runs
            let _holding = copies::holding();
            let program = match program_for(&self.settings, &reader, selected) {
                Ok(program) => program,
                Err(Error::Engine(failure)) if attempt == 0 && READER_GONE.contains(&failure.code.as_str()) => {
                    copies::forget(&reader);
                    continue;
                }
                Err(other) => return Err(other.into()),
            };
            let deadline = Some(DEADLINE_S.max(timeout_s as f64 + 10.0));
            let (mut response, raw) = match self.scripted(&reader, &program, request, timeout_s, deadline) {
                Ok(found) => found,
                Err(Stop::Error(Error::Engine(failure))) if attempt == 0 && READER_GONE.contains(&failure.code.as_str()) => {
                    if failure.code == "closed" {
                        copies::forget(&reader);
                    } else {
                        // One program is gone: only its rows go, the others are programs the connection still has open.
                        copies::drop_row(&reader, &program.key);
                    }
                    continue;
                }
                Err(other) => return Err(other),
            };
            let state = response.get("overlay_state").and_then(Value::as_str).unwrap_or_default().to_string();
            if let Some(wanted) = expected.as_deref().filter(|wanted| state != *wanted) {
                if attempt == 0 {
                    // The working copy does not hold the store's state (a daemon restart lost unsaved changes, or another process
                    // is mid-edit): replay from the store.
                    let stored = load_store(&self.settings, selected)?;
                    let pending = pending_of(&stored);
                    if crate::run::heavy(&stored) {
                        crate::run::rebuilding(&self.settings, selected)?;
                    }
                    context.replayed = pending.len();
                    self.host.copies().repair(&self.settings, selected, 300)?;
                    for holder in self.readers() {
                        copies::drop_rows_under(&holder, &view_folders(&self.settings, selected));
                    }
                    continue;
                }
                return Err(Error::Runtime(format!(
                    "working copy answers with overlay state {}, expected {}; refused rather than answer from the wrong overlay version",
                    hy_store::config::py_repr(&json!(state)),
                    hy_store::config::py_repr(&json!(wanted))
                ))
                .into());
            }
            if let Some(object) = response.as_object_mut() {
                object.insert("engine".into(), json!({"program": program.key, "mode": raw.get("mode"), "script_s": raw.get("seconds")}));
                if let Some(wanted) = &expected {
                    let overlays = if wanted.is_empty() { Value::Null } else { serde_json::from_str(wanted).unwrap_or(Value::Null) };
                    object.insert("overlays".into(), overlays);
                }
            }
            return Ok(response);
        }
        Err(Error::Runtime("program could not be reopened".into()).into())
    }

    /// STORE is the copy this call already loaded.
    fn status(
        &self,
        selected: &Target,
        options: &Map<String, Value>,
        limit: i64,
        context: &Context,
        store: Option<Map<String, Value>>,
    ) -> Result<Value> {
        let master = selected.get("master_read").is_some_and(truthy);
        let picked = |keys: &[&str]| -> Map<String, Value> {
            keys.iter().map(|key| ((*key).to_string(), selected.get(*key).cloned().unwrap_or(Value::Null))).collect()
        };
        let target = picked(&["name", "program", "sha256", "view"]);
        if options.get("show").and_then(Value::as_str) == Some("changes") {
            let since = options.get("since").cloned().unwrap_or(json!(0));
            let state = options.get("state").cloned().unwrap_or(json!("all"));
            if master {
                return Ok(
                    json!({"target": target, "view_revision": 0, "since": since, "state": state, "changes": [], "truncated": false, "archived_commits": 0,
                                 "note": "this agent has no view yet: it reads the sealed master, which has no unpublished records"}),
                );
            }
            let found = hy_views::store::changes(
                &self.settings,
                selected,
                since.as_i64().unwrap_or(0),
                state.as_str().unwrap_or("all"),
                usize::try_from(limit).unwrap_or(0),
            )?;
            let mut out = Map::new();
            out.insert("target".into(), Value::Object(target));
            out.extend(found.as_object().cloned().unwrap_or_default());
            return Ok(Value::Object(out));
        }
        let hello = self.engine().hello().map_err(engine_err)?;
        let info: Map<String, Value> = ["protocol", "hydraVersion", "ghidraVersion", "installId", "pid", "startedAt"]
            .iter()
            .map(|key| ((*key).to_string(), hello.get(*key).cloned().unwrap_or(Value::Null)))
            .collect();
        let who = &context.who;
        let session =
            json!({"boot_id": BOOT_ID.as_str(), "agent": who.agent, "agent_kind": who.kind.as_str(), "agent_name": records::agent_name()});
        let (client, harness) = identity();
        let identity = json!({"client": client, "harness": harness});
        if master {
            let mut shown = picked(&["name", "gpr", "program", "sha256"]);
            shown.insert("view".into(), json!("master"));
            return Ok(json!({"engine": info, "target": shown, "view_revision": 0,
                "overlays": {"revision": 0, "view_revision": 0, "edits": 0, "pending": 0, "committed": 0, "latest_editor": null, "reverted": 0,
                             "working_copy": null, "working_state": null, "in_sync": true, "last_sync": null, "recent": []},
                "identity": identity, "session": session,
                "note": "this agent has no view yet; it reads the sealed master and its first edit creates its view (expect_revision 0)"}));
        }
        let overlays = hy_views::store::summary(&self.settings, selected, store)?;
        Ok(
            json!({"engine": info, "target": picked(&["name", "gpr", "program", "sha256", "view"]), "view_revision": overlays.get("view_revision"),
                  "overlays": overlays, "identity": identity, "session": session}),
        )
    }

    /// Release this process's use of the target's programs; the shared daemon keeps serving others.
    fn stop(&self, selected: &Target) -> Result<Value> {
        let mut released: Vec<Value> = Vec::new();
        let mut failed: Vec<Value> = Vec::new();
        let master = norm(text_of(selected, "gpr"));
        let adopted =
            selected.get("adopted_gpr").and_then(Value::as_str).filter(|gpr| !gpr.is_empty()).map_or_else(|| master.clone(), norm);
        // Every generation of the lineage is released too (the head, the older ones the target resolved to, the shared bases).
        let mut roots: Vec<PathBuf> = vec![directory(&self.settings, selected), workcopy::bases_root(&self.settings, Some(selected))];
        if let Some(id) = selected.get("lineage").filter(|link| truthy(link)).and_then(|link| link.get("id")).and_then(Value::as_str) {
            roots.push(hy_views::layout::lineage_dir(&self.settings, id)?);
        }
        let roots: Vec<String> = roots.iter().map(|root| norm(&root.to_string_lossy())).collect();
        let shared = selected.get("view").and_then(Value::as_str).unwrap_or("shared") == "shared";
        let wanted = text_of(selected, "program").trim_start_matches('/').to_string();
        let mut done: HashSet<String> = HashSet::new();
        for holder in self.readers() {
            let mut rows: Vec<(String, Row)> = Vec::new();
            for (gpr, program, writable, row) in copies::entries_of(&holder) {
                let _ = writable;
                if program.trim_start_matches('/') != wanted {
                    continue;
                }
                let here = norm(&gpr);
                let inside = (shared && (here == master || here == adopted))
                    || roots.iter().any(|root| here == *root || here.starts_with(&format!("{root}{}", std::path::MAIN_SEPARATOR)));
                if inside {
                    rows.push((gpr, row));
                }
            }
            for (_, row) in rows {
                if !done.insert(row.key.clone()) {
                    copies::drop_row(&holder, &row.key);
                    continue;
                }
                match holder.ask("close_program", &[("program", json!(row.key))]) {
                    Ok(_) => {
                        copies::drop_row(&holder, &row.key);
                        released.push(json!(row.key));
                    }
                    Err(error) => {
                        done.remove(&row.key);
                        failed.push(json!({"program": row.key, "entry": "shared", "error": error.text}));
                    }
                }
            }
        }
        // The view's working copies: a reader's close only leaves them, and the edits a sync left there unsaved would stay in the
        // daemon as an orphan for ever. They are closed with discard (the records are in the store; the next use replays).
        let mut discarded: Vec<Value> = Vec::new();
        if view_exists(&self.settings, selected)? || !forks_on_disk(&self.settings, selected).is_empty() {
            match release(&self.settings, selected) {
                Ok(found) => discarded = found,
                Err(error @ (Error::Runtime(_) | Error::Engine(_))) => {
                    failed.push(json!({"view": selected.get("view").and_then(Value::as_str).unwrap_or("shared"), "error": cut(&error.to_string(), 300)}));
                }
                Err(other) => return Err(other),
            }
        }
        Ok(json!({"ok": failed.is_empty(), "released": released, "failed": failed, "discarded": discarded,
                  "note": "the shared engine keeps warm programs for keepWarm seconds"}))
    }
}

fn failure_text(failure: &ScriptError) -> String {
    match failure {
        ScriptError::Engine(error) => error.text.clone(),
        other => other.to_string(),
    }
}

fn claim(settings: &Settings, selected: &Target, who: &Who, lineage_id: &str, lease: f64, create: bool) -> Result<()> {
    let binding = lineage_binding(selected).unwrap_or(Value::Null);
    let shape = Selected { key: text_of(selected, "key"), name: text_of(selected, "name"), binding };
    records::claim(settings, &shape, who, lineage_id, lease, create)?;
    Ok(())
}

/// The engine's refusals that have a ready answer to a `next` call. The payload keeps everything the engine said.
fn structured(error: &hy_views::error::EngineFailure, call: &Value) -> String {
    let mut payload = serde_json::from_str::<Value>(&error.text).ok().and_then(|value| value.as_object().cloned()).unwrap_or_default();
    let reason = payload
        .get("reason")
        .filter(|reason| truthy(reason))
        .or_else(|| error.details.get("reason").filter(|reason| truthy(reason)))
        .map_or_else(String::new, |reason| records::py_str(Some(reason)));
    payload.insert("error".into(), json!(error.code));
    match error.code.as_str() {
        "busy" => {
            payload.insert("reason".into(), json!(if reason.is_empty() { "busy" } else { &reason }));
            let retry = error.details.get("retryAfterMs").filter(|value| truthy(value)).cloned().unwrap_or(json!(2000));
            payload.entry("retryAfterMs").or_insert(retry);
            let after = payload["retryAfterMs"].clone();
            payload.entry("next").or_insert(json!({"tool": "ghidra_query", "after_ms": after, "arguments": call}));
        }
        "sealed" => {
            payload.entry("next").or_insert(json!({"tool": "ghidra_query", "action": "status", "options": {"show": "lineage"}}));
        }
        "corrupt_newest" => {
            payload.entry("next").or_insert(json!({"tool": "backend", "action": "doctor"}));
        }
        _ => {}
    }
    py_dumps_text(&Value::Object(payload))
}

/// Close this process's open programs of the view's working copy, discarding what the daemon holds unsaved, and keep the folder.
/// Returns the project ids closed.
///
/// # Errors
/// An engine refusal that is not "gone"; a failed discard is `release_failed`.
pub fn release(settings: &Settings, target: &Target) -> Result<Vec<Value>> {
    let ending = hy_views::viewgov::session_ending();
    let lanes = session::reader_lanes(&Value::Object(settings.clone()));
    let mut holders = vec![Link::reader(settings)];
    holders.extend((1..lanes).map(|lane| Link::new(settings, "reader", &format!("shard-{lane}"), true)));
    if ending && !holders.iter().any(Link::connected) {
        return Ok(Vec::new()); // the process is ending without a connection: there is no daemon of ours to close anything in
    }
    let folders: Vec<String> = view_folders(settings, target).iter().map(|folder| norm(&folder.to_string_lossy())).collect();
    let mut closed: Vec<Value> = Vec::new();
    for holder in holders.iter().filter(|holder| holder.connected()) {
        let mine: Vec<Row> = copies::entries_of(holder)
            .into_iter()
            .filter(|(gpr, ..)| {
                let here = norm(gpr);
                folders.iter().any(|folder| here.starts_with(&format!("{folder}{}", std::path::MAIN_SEPARATOR)))
            })
            .map(|(.., row)| row)
            .collect();
        let mut projects: Vec<Value> = Vec::new();
        for row in &mine {
            if !projects.contains(&row.project) {
                projects.push(row.project.clone());
            }
        }
        projects.sort_by_key(|project| project.to_string());
        for project in projects {
            match holder.ask("close_project", &[("project", project.clone()), ("discard", json!(true))]) {
                Ok(_) => {
                    if !closed.contains(&project) {
                        closed.push(project);
                    }
                }
                Err(error) if GONE.contains(&error.code.as_str()) => {}
                Err(error) => return Err(engine_err(error)),
            }
        }
        for row in &mine {
            copies::drop_row(holder, &row.key);
        }
    }
    let projects = crate::copies::Copies::default().release(settings, target, !ending)?;
    for project in projects {
        if !closed.contains(&project) {
            closed.push(project);
        }
    }
    Ok(closed)
}

/// `name:<function>` that no address map holds: the function of that exact name in the saved analysis, read in the caller's view
/// so a name set by `type_edit` resolves.
fn analysed_name(runner: &Runner, target: &str, selector: &str, options: Option<&Value>) -> std::result::Result<Option<Value>, Stop> {
    let Some(name) = selector.strip_prefix("name:").filter(|name| !name.is_empty()) else {
        return Ok(None);
    };
    let scope: Map<String, Value> = options
        .and_then(Value::as_object)
        .map(|options| {
            ["as", "view", "scope"].iter().filter_map(|key| options.get(*key).map(|value| ((*key).to_string(), value.clone()))).collect()
        })
        .unwrap_or_default();
    let call = Call {
        target: target.to_string(),
        action: "functions".into(),
        address: String::new(),
        limit: 200,
        cursor: String::new(),
        contains: name.to_string(),
        timeout_s: 30,
        options: if scope.is_empty() { None } else { Some(Value::Object(scope)) },
    };
    let reply: Value = serde_json::from_str(&runner.query(&call)?).map_err(|error| Error::value(error.to_string()))?;
    let mut found: Vec<&str> = reply
        .get("functions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|row| row.get("name").and_then(Value::as_str) == Some(name))
        .filter_map(|row| row.get("address").and_then(Value::as_str))
        .collect();
    found.sort_unstable();
    found.dedup();
    let Some(first) = found.first() else {
        return Ok(None);
    };
    if found.len() > 1 {
        return Err(Error::value(format!("ambiguous function name {name}: {}; use one address", found.join(", "))).into());
    }
    let image = reply.get("image_base").and_then(Value::as_str).unwrap_or("0");
    let rva = hex_value(first)?.saturating_sub(hex_value(image)?);
    Ok(Some(json!({"selector": selector, "sha256": reply.get("sha256").cloned().unwrap_or(json!("")), "rva": format!("{rva:#x}"),
                   "evidence": [{"source": "function name in the saved analysis", "view": reply.get("view").cloned().unwrap_or(json!(""))}]})))
}

/// Whether REPLY may state a fact of the shared index. Opening the index hashes the target's executable, so a reply without any
/// is not handed to it.
fn states_facts(action: &str, reply: &Value) -> bool {
    reply.get("image_base").is_some_and(Value::is_string)
        && (matches!(action, "functions" | "xrefs" | "type" | "types") || reply.get("function").is_some_and(Value::is_object))
}

/// The `ghidra_query` tool. SETTINGS are the resolved settings.
///
/// # Errors
/// Any [`Stop`]; `export` is [`Stop::NotNative`], being a job of its own.
pub fn ghidra_query(settings: &Settings, call: &Call, cancelled: Option<Cancel>) -> std::result::Result<String, Stop> {
    // what changed in IDA to this build is applied before Hydra answers about it
    let from_ida = match call.action.as_str() {
        "export" | "address_map" | "stop" => None,
        _ => Runner::new(settings)
            .target(&call.target)
            .ok()
            .and_then(|target| crate::idasync::apply_ida_changes(settings, &target, call.options.as_ref(), cancelled.clone())),
    };
    let reply = answer(settings, call, cancelled)?;
    if call.action == "type_edit" && !crate::idasync::replaying() {
        record_for_ida(settings, call, &reply);
    }
    let Some(from_ida) = from_ida else { return Ok(reply) };
    match serde_json::from_str::<Value>(&reply) {
        Ok(Value::Object(mut object)) => {
            object.insert("ida_sync".into(), from_ida);
            Ok(py_dumps_text(&Value::Object(object)))
        }
        _ => Ok(reply),
    }
}

/// A comment or struct an agent made through Hydralysis goes to the shared change log, for IDA to replay when it next opens this
/// build. Best effort: the edit itself is already durable in Hydra's store.
fn record_for_ida(settings: &Settings, call: &Call, reply: &str) {
    let Ok(Value::Object(answer)) = serde_json::from_str::<Value>(reply) else { return };
    if answer.contains_key("conflict") || answer.contains_key("error") {
        return;
    }
    let options = call.options.as_ref().and_then(Value::as_object);
    let kind = options.and_then(|options| options.get("kind")).and_then(Value::as_str).unwrap_or_default();
    let runner = Runner::new(settings);
    let Ok(target) = runner.target(&call.target) else { return };
    let target_value = Value::Object(target);
    match kind {
        "comment" => {
            let text = options.and_then(|options| options.get("comment")).and_then(Value::as_str).unwrap_or_default();
            let _ = crate::facts::record_shared_comment(&target_value, &call.address, text);
        }
        "struct" => {
            let Some(path) = options.and_then(|options| options.get("path")).and_then(Value::as_str) else { return };
            let read = Call {
                target: call.target.clone(),
                action: "type".into(),
                address: String::new(),
                limit: 40,
                cursor: String::new(),
                contains: String::new(),
                timeout_s: call.timeout_s,
                options: Some({
                    let mut read = json!({"path": path});
                    for key in ["as", "view"] {
                        if let Some(value) = options.and_then(|options| options.get(key)) {
                            read[key] = value.clone();
                        }
                    }
                    read
                }),
            };
            if let Ok(Ok(described)) = runner.query(&read).map(|text| serde_json::from_str::<Value>(&text)) {
                let _ = crate::facts::record_shared_type(&target_value, &described);
            }
        }
        _ => {}
    }
}

fn answer(settings: &Settings, call: &Call, cancelled: Option<Cancel>) -> std::result::Result<String, Stop> {
    if call.action == "export" {
        return Err(Stop::NotNative("export is a job of its own"));
    }
    let runner = Runner::new(settings).cancelled_by(cancelled.clone());
    if call.action == "address_map" {
        let options = call.options.as_ref().and_then(Value::as_object);
        let path = options.filter(|options| options.len() == 1).and_then(|options| options.get("path")).and_then(Value::as_str);
        let Some(path) = path else {
            return Err(Error::value("address_map requires options.path to a cited JSON map").into());
        };
        let digest = text_of(&runner.target(&call.target)?, "sha256").to_string();
        return Ok(crate::address_maps::import_map(settings, &digest, path)?);
    }
    let mut call = call.clone();
    let mut resolution: Option<Value> = None;
    if call.address.starts_with("name:") || call.address.starts_with("hash:") {
        let digest = text_of(&runner.target(&call.target)?, "sha256").to_string();
        let found = match crate::address_maps::resolve(settings, &digest, &call.address) {
            Ok(found) => found,
            Err(failure @ Error::Core(hy_core::Error::Value(_))) => {
                match analysed_name(&runner, &call.target, &call.address, call.options.as_ref())? {
                    Some(found) => found,
                    None => return Err(failure.into()),
                }
            }
            Err(other) => return Err(other.into()),
        };
        call.address = format!("rva:{}", found.get("rva").and_then(Value::as_str).unwrap_or_default());
        resolution = Some(found);
    }
    let target = runner.target(&call.target)?;
    if call.action == "diff"
        && let Some((rvas, type_names)) = shared_diff_request(&call)?
    {
        let path = hy_store::config::facts_path("").map_err(|error| Error::value(error.to_string()))?;
        let report = crate::factdiff::diff_target(&path, &Value::Object(target), rvas, type_names)
            .map_err(|error| Error::value(error.to_string()))?;
        return Ok(py_dumps_text(&report));
    }
    if decompile_both_requested(&call) {
        // Populate the Hydra side first. This waits for the engine path instead of returning a decompile job placeholder.
        let mut hydra_call = call.clone();
        if let Some(options) = hydra_call.options.as_mut().and_then(Value::as_object_mut) {
            options.remove("engine");
        }
        let hydra_reply = Runner::new(settings).cancelled_by(cancelled).inline().query(&hydra_call)?;
        let _ = crate::facts::ingest_reply_text_for_target(&Value::Object(target.clone()), &call.action, &hydra_reply);
        let path = hy_store::config::facts_path("").map_err(|error| Error::value(error.to_string()))?;
        let Some((store, _image)) =
            crate::facts::typed_store_for_target(&path, &Value::Object(target)).map_err(|error| Error::value(error.to_string()))?
        else {
            return Err(Error::value("decompile engine=both requires a target whose executable is recorded").into());
        };
        let rva = fact_address_rva(&call.address, store.fingerprint().image_base)?;
        let both = hy_facts::decompile::decompile_both(&store, rva).map_err(|error| Error::value(error.to_string()))?;
        let value = serde_json::to_value(both).map_err(|error| Error::value(error.to_string()))?;
        return Ok(py_dumps_text(&value));
    }
    let reply = runner.query(&call)?;
    // The shared fact index is derived state: ingestion must never change the query reply when a target's executable is absent or
    // unreadable.
    if let Ok(value) = serde_json::from_str::<Value>(&reply)
        && states_facts(&call.action, &value)
        && let Ok(path) = hy_store::config::facts_path("")
    {
        let _ = crate::facts::ingest_reply_for_target(&path, &Value::Object(target), &call.action, &value);
    }
    if resolution.is_none() {
        return Ok(reply);
    }
    let mut decoded: Value = serde_json::from_str(&reply).map_err(|error| Error::value(error.to_string()))?;
    if let Some(object) = decoded.as_object_mut()
        && let Some(resolution) = resolution
    {
        object.insert("address_resolution".into(), resolution);
    }
    Ok(py_dumps_text(&decoded))
}

/// The view a target's layout is read from and its revision.
///
/// # Errors
/// What keeps them from being read: the caller says so in its reply.
pub fn view_revision(settings: &Settings, target: &str, view: &str) -> Result<(String, Value)> {
    let selected = with_view(&Runner::new(settings).target(target)?, view)?;
    let store = load_store(settings, &selected)?;
    Ok((text_of(&selected, "view").to_string(), store.get("revision").cloned().unwrap_or(Value::Null)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_a_number_with_an_optional_prefix() {
        for good in ["0x10", "10", "rva:0x10", "va:ABC", "rva:ff"] {
            assert!(is_address(good), "{good}");
        }
        for bad in ["", "rva:", "name:main", "0xZZ", "0x", "va:0xg"] {
            assert!(!is_address(bad), "{bad}");
        }
    }

    #[test]
    fn a_lane_is_chosen_by_the_same_checksum_as_zlib() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"hello"), 0x3610_a686);
    }

    #[test]
    fn a_call_keeps_only_truthy_options() {
        let call = Call {
            target: "t".into(),
            action: "functions".into(),
            address: String::new(),
            limit: 40,
            cursor: String::new(),
            contains: String::new(),
            timeout_s: 30,
            options: Some(json!({})),
        };
        assert!(call.arguments().get("options").is_none());
        assert_eq!(Call::from_arguments(&call.arguments()).unwrap().limit, 40);
    }

    fn query_call(action: &str, address: &str, options: Value) -> Call {
        Call {
            target: "target".into(),
            action: action.into(),
            address: address.into(),
            limit: 40,
            cursor: String::new(),
            contains: String::new(),
            timeout_s: 30,
            options: Some(options),
        }
    }

    #[test]
    fn a_shared_diff_request_reads_rvas_and_types_without_changing_legacy_diff() {
        let legacy = query_call("diff", "", json!({"bases": ["a", "b"]}));
        assert_eq!(shared_diff_request(&legacy).unwrap(), None);
        let shared = query_call("diff", "rva:0x1000,0x2000", json!({"rvas": ["0x3000", 16], "type_names": ["Ctx"], "types": ["Vtbl"]}));
        let (rvas, types) = shared_diff_request(&shared).unwrap().unwrap();
        assert_eq!(rvas, [0x3000, 0x10]);
        assert_eq!(types, ["Ctx", "Vtbl"]);
        let fallback = query_call("diff", "rva:0x1000,0x2000", json!({"mode": "shared"}));
        assert_eq!(shared_diff_request(&fallback).unwrap().unwrap().0, [0x1000, 0x2000]);
    }

    #[test]
    fn engine_both_is_detected_only_for_decompile() {
        assert!(decompile_both_requested(&query_call("decompile", "rva:0x1000", json!({"engine": "both"}))));
        assert!(!decompile_both_requested(&query_call("function", "rva:0x1000", json!({"engine": "both"}))));
        assert_eq!(parse_rva_value(&json!("rva:0x1000")).unwrap(), 0x1000);
        assert_eq!(parse_rva_value(&json!("1000")).unwrap(), 0x1000);
        assert_eq!(parse_rva_value(&json!(1000)).unwrap(), 1000);
        assert_eq!(fact_address_rva("va:0x140001000", 0x140000000).unwrap(), 0x1000);
        assert_eq!(fact_address_rva("0x140001000", 0x140000000).unwrap(), 0x1000);
        assert_eq!(fact_address_rva("rva:0x1000", 0x140000000).unwrap(), 0x1000);
    }

    #[test]
    fn a_reply_that_is_not_ingested_states_no_fact() {
        let dir = tempfile::tempdir().unwrap();
        let build =
            hy_facts::BuildFingerprint { sha256: "ab".repeat(32), pe_timestamp: 1, pe_size: 1, image_base: 0x1_4000_0000, bits: 64 };
        let mut store = hy_facts::FactStore::open(&dir.path().join("facts.db"), &build).unwrap();
        let function = json!({"address": "0x140001000", "name": "main", "body": ["[140001000, 140001038]"]});
        let rows = json!({
            "functions": [function], "references": [{"from": "0x140002000", "to": "0x140001000", "type": "DATA"}], "c": "int main;",
            "type": {"name": "T", "kind": "Structure"}, "types": [{"name": "T", "kind": "Structure"}],
            "vtables": [{"table_rva": "0x2000", "slot": 1}],
        });
        let mut stated = 0;
        for action in ACTIONS {
            for with_function in [json!(null), json!("main"), function.clone()] {
                for image_base in [json!(null), json!(5), json!("0x140000000")] {
                    let mut reply = rows.clone();
                    reply["function"] = with_function.clone();
                    reply["image_base"] = image_base;
                    let count = crate::facts::ingest_typed_reply(&mut store, action, &reply, None).unwrap();
                    assert!(count == 0 || states_facts(action, &reply), "{action} {reply}: {count} facts");
                    stated += usize::from(states_facts(action, &reply));
                }
            }
        }
        assert_eq!(stated, ACTIONS.len() + 2 * 4, "every action with a function row, and four without one");
    }

    #[test]
    fn a_structured_busy_names_the_retry() {
        let failure = hy_views::error::EngineFailure {
            code: "busy".into(),
            message: "m".into(),
            details: json!({"retryAfterMs": 7}),
            command: "script".into(),
            text: r#"{"engine_error": "busy", "message": "m"}"#.into(),
        };
        let text = structured(&failure, &json!({"target": "t"}));
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["error"], "busy");
        assert_eq!(value["reason"], "busy");
        assert_eq!(value["retryAfterMs"], 7);
        assert_eq!(value["next"]["after_ms"], 7);
    }
}
