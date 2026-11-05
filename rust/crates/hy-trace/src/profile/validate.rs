//! `_validate`: every check of a manifest, in the Python's order, because the order of `errors` is the reply.
//!
//! The Python reads the TOML tree with `isinstance` checks and `dict.get`; so does this, over `Value`, because the point of
//! the validator is to answer for values of the wrong type. Where the Python crashes on a value of the wrong type (a list
//! tested against a set of names raises `TypeError`, which escapes `load_text`) the check simply fails here, with the same
//! message the Python gives for any other wrong value: see `PORTING.md`.

use super::{hex_sha256, resolve};
use crate::hashes::Registry;
use crate::pyfmt::{IntParse, has_visible, parse_int_base0};
use crate::pyvalue::{as_int, dumps_sorted, head, repr, repr_opt, repr_str, str_of, str_opt, truthy};
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

pub const CORE_KINDS: [&str; 25] = [
    "core.session.start",
    "core.session.end",
    "core.process.start",
    "core.process.exit",
    "core.module.load",
    "core.module.unload",
    "core.thread.start",
    "core.thread.exit",
    "core.function.enter",
    "core.function.exit",
    "core.resource.open",
    "core.resource.close",
    "core.resource.read",
    "core.resource.write",
    "core.resource.missing",
    "core.object.create",
    "core.object.destroy",
    "core.state.read",
    "core.state.write",
    "core.sync.wait",
    "core.sync.signal",
    "core.error",
    "core.marker",
    "core.capture.source",
    "core.capture.gap",
];
const DOMAINS: [&str; 5] = ["app", "game", "service", "driver", "other"];
const FAULT_POLICIES: [&str; 3] = ["tolerant", "fatal", "freezes"];
const VALUE_TYPES: [&str; 12] = ["u8", "u16", "u32", "u64", "i32", "i64", "bool", "string", "key", "hex", "va", "bytes"];
const CODEC_BASES: [&str; 5] = ["fnv1", "fnv1a", "crc", "murmur3_32", "layout"];
const ROLE_RESOLVERS: [&str; 4] = ["thread_start_rva", "thread_name", "pool", "function"];
const BUILTIN_RESOLVERS: [&str; 6] = ["profile_module", "profile_object_offset", "path", "handle", "address", "payload_field"];
const STORE_KINDS: [&str; 3] = ["file", "registry", "directory"];
const GROUP_KEYS: [&str; 12] = [
    "kind",
    "resource.key",
    "function",
    "state.key",
    "process_id",
    "process_gen",
    "thread_id",
    "thread_role",
    "module",
    "frame",
    "phase",
    "source_id",
];
const ALIGN_KEYS: [&str; 6] = ["phase", "frame_offset", "operation", "role", "resource.key", "function"];
pub const MAX_HOOKS: usize = 512;
pub const MAX_KINDS: usize = 256;
pub const MAX_PROLOGUE: usize = 64;

/// A pattern of the Python, whose `$` also matches before one final newline (spelled out here as `\n?\z`).
struct Pattern(LazyLock<Regex>);

impl Pattern {
    fn matches(&self, text: &str) -> bool {
        self.0.is_match(text).unwrap_or(false)
    }
}

macro_rules! pattern {
    ($name:ident, $text:literal) => {
        static $name: Pattern = Pattern(LazyLock::new(|| Regex::new($text).expect("the pattern is a constant")));
    };
}

pattern!(ID, r"^[a-z][a-z0-9_-]{0,63}\n?\z");
pattern!(PROFILE_ID, r"^[a-z0-9][a-z0-9_.-]{0,63}/[0-9]{1,6}\n?\z");
pattern!(KIND, r"^(?!core\.)[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,63}(?:\.[a-z][a-z0-9_]{0,63}){0,3}\n?\z");
pattern!(SHA, r"^[0-9a-f]{64}\n?\z");
pattern!(MODULE, r"^[A-Za-z0-9_.+ -]{1,128}\n?\z");
pattern!(FIELD, r"^[a-z][a-z0-9_]{0,63}\n?\z");
pattern!(SYMBOL, r"^[A-Za-z_?][A-Za-z0-9_@?$.]{0,255}\n?\z");
pattern!(RESOLVER_FROM, r"^payload\.[a-z][a-z0-9_]*(\+payload\.[a-z][a-z0-9_]*)*\n?\z");
pattern!(CODEC_ID, r"^[a-z][a-z0-9_.-]{0,63}\n?\z");
pattern!(QUERY_ID, r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,4}\n?\z");

static EMPTY: LazyLock<Map<String, Value>> = LazyLock::new(Map::new);
static EMPTY_TABLE: LazyLock<Value> = LazyLock::new(|| Value::Object(Map::new()));

/// `errors`, with its `add`.
struct Errors<'a>(&'a mut Vec<String>);

impl Errors<'_> {
    fn add(&mut self, place: &str, message: impl AsRef<str>) {
        self.0.push(format!("{place}: {}", message.as_ref()));
    }

    /// `_table`: VALUE when it is a table, and the unknown and missing keys reported; an empty table when it is not.
    fn table<'v>(&mut self, value: Option<&'v Value>, place: &str, allowed: &[&str], required: &[&str]) -> &'v Map<String, Value> {
        let Some(table) = value.and_then(Value::as_object) else {
            self.add(place, "must be a table");
            return &EMPTY;
        };
        let mut unknown: Vec<&String> = table.keys().filter(|key| !allowed.contains(&key.as_str())).collect();
        unknown.sort();
        for key in unknown {
            self.add(place, format!("unknown key {}", repr_str(key)));
        }
        let mut missing: Vec<&&str> = required.iter().filter(|key| !table.contains_key(**key)).collect();
        missing.sort();
        for key in missing {
            self.add(place, format!("missing {}", repr_str(key)));
        }
        table
    }

    /// `_rows`: the array at KEY, cut to LIMIT. A key that is absent is an empty array.
    fn rows<'v>(&mut self, data: &'v Map<String, Value>, key: &str, limit: usize) -> &'v [Value] {
        match data.get(key) {
            None => &[],
            Some(Value::Array(rows)) => {
                if rows.len() > limit {
                    self.add(key, format!("at most {limit} entries"));
                    return &rows[..limit];
                }
                rows
            }
            Some(_) => {
                self.add(key, format!("must be an array of tables ([[{key}]])"));
                &[]
            }
        }
    }

    /// `_ident`: VALUE when it matches, else the empty name.
    fn ident(&mut self, value: Option<&Value>, place: &str, pattern: &Pattern) -> String {
        match value.and_then(Value::as_str) {
            Some(text) if pattern.matches(text) => text.to_owned(),
            _ => {
                self.add(place, format!("{} is not a valid name", repr_opt(value)));
                String::new()
            }
        }
    }

    /// `_prologues`: one or a few accepted prologues, hex bytes with `??` wildcards, at least one concrete byte.
    fn prologues(&mut self, value: Option<&Value>, place: &str) -> Vec<Value> {
        let single;
        let items: &[Value] = match value {
            Some(Value::Array(items)) => items,
            Some(other) => std::slice::from_ref(other),
            None => {
                single = [Value::Null];
                &single
            }
        };
        if !(1..=16).contains(&items.len()) {
            self.add(place, "give 1..16 accepted prologues");
            return Vec::new();
        }
        let mut out = Vec::new();
        for item in items {
            match parse_prologue(item) {
                Err(message) => self.add(place, message),
                Ok(parsed) if parsed.len() > MAX_PROLOGUE => self.add(place, format!("a prologue is at most {MAX_PROLOGUE} bytes")),
                Ok(parsed) => {
                    let bytes: Vec<String> =
                        parsed.iter().map(|byte| byte.map_or_else(|| "??".to_owned(), |b| format!("{b:02X}"))).collect();
                    out.push(Value::String(bytes.join(" ")));
                }
            }
        }
        out
    }

    /// `_hex_int`: a 32-bit RVA, as a number or `0x...` or `rva:0x...` text.
    fn hex_int(&mut self, value: Option<&Value>, place: &str) -> Option<i64> {
        let number = match value {
            Some(Value::Bool(_)) => None,
            Some(Value::Number(number)) if number.is_i64() || number.is_u64() => number.as_i128(),
            other => {
                let text = str_opt(other);
                match parse_int_base0(text.strip_prefix("rva:").unwrap_or(&text)) {
                    IntParse::Value(number) => Some(number),
                    IntParse::Invalid | IntParse::NotAscii => None,
                }
            }
        };
        match number.filter(|number| (0..1 << 32).contains(number)) {
            Some(number) => Some(number as i64),
            None => {
                self.add(place, "must be a 32-bit hexadecimal RVA such as 0x1a2b0");
                None
            }
        }
    }
}

/// `parse_expect` over a manifest value.
fn parse_prologue(item: &Value) -> Result<hy_query::prologue::Expect, String> {
    let Some(text) = item.as_str() else {
        return Err("expect prologue must be a hexadecimal string".to_owned());
    };
    hy_query::prologue::parse_expect(text).map_err(|error| error.to_string())
}

/// `value in (names)`.
fn one_of(value: Option<&Value>, names: &[&str]) -> bool {
    value.and_then(Value::as_str).is_some_and(|text| names.contains(&text))
}

/// `value in {names}`.
fn in_set(value: Option<&Value>, names: &HashSet<String>) -> bool {
    value.and_then(Value::as_str).is_some_and(|text| names.contains(text))
}

/// `isinstance(value, int) and not isinstance(value, bool) and low <= value <= high`.
fn int_in(value: &Value, low: i64, high: i64) -> Option<i64> {
    as_int(value).filter(|number| (low..=high).contains(number))
}

/// `str(row.get(key, ""))[:count]`.
fn text_field(row: &Map<String, Value>, key: &str, count: usize) -> Value {
    Value::String(head(&row.get(key).map_or_else(String::new, str_of), count))
}

fn cloned(value: Option<&Value>) -> Value {
    value.cloned().unwrap_or(Value::Null)
}

fn sorted(map: &Map<String, Value>) -> Value {
    let mut entries: Vec<(&String, &Value)> = map.iter().collect();
    entries.sort_by_key(|(key, _)| key.as_str());
    Value::Object(entries.into_iter().map(|(key, item)| (key.clone(), item.clone())).collect())
}

fn group_key_ok(key: &Value) -> bool {
    let Some(text) = key.as_str() else {
        return false;
    };
    GROUP_KEYS.contains(&text) || text.strip_prefix("payload.").is_some_and(|field| !field.is_empty() && FIELD.matches(field))
}

/// The keys `diff.group_by` and a query's `group_by` may use, in the message's words.
fn group_keys_message() -> String {
    format!("keys are {} or payload.<field>", GROUP_KEYS.join(", "))
}

/// Validate DATA, adding what is wrong to ERRORS and what it depends on to FILES. The answer means nothing if ERRORS is
/// not empty.
pub(super) fn validate(
    data: &Map<String, Value>,
    directory: Option<&Path>,
    files: &mut BTreeMap<String, String>,
    errors: &mut Vec<String>,
) -> Value {
    let mut errors = Errors(errors);
    const TOP: [&str; 14] = [
        "profile",
        "target",
        "host",
        "hooks",
        "event_kinds",
        "identity",
        "resolvers",
        "codecs",
        "roles",
        "phases",
        "diff",
        "stores",
        "queries",
        "bindings",
    ];
    let mut unknown: Vec<&String> = data.keys().filter(|key| !TOP.contains(&key.as_str())).collect();
    unknown.sort();
    for key in unknown {
        errors.add("manifest", format!("unknown section {}", repr_str(key)));
    }

    let meta = errors.table(data.get("profile"), "profile", &["id", "domain", "description"], &["id"]);
    let profile_id = meta.get("id").cloned().unwrap_or_else(|| json!(""));
    if !profile_id.as_str().is_some_and(|id| PROFILE_ID.matches(id)) {
        errors.add("profile.id", "must look like name/1 (lowercase, digits, . _ -, then /version)");
    }
    let domain = meta.get("domain").cloned().unwrap_or_else(|| json!("other"));
    if !one_of(Some(&domain), &DOMAINS) {
        errors.add("profile.domain", format!("must be one of {}", DOMAINS.join(", ")));
    }
    let description = text_field(meta, "description", 2000);

    let target = errors.table(data.get("target"), "target", &["bitness", "modules", "builds", "fixtures_only"], &["bitness", "modules"]);
    if !target.get("bitness").and_then(Value::as_f64).is_some_and(|bits| bits == 32.0 || bits == 64.0) {
        errors.add("target.bitness", "must be 32 or 64");
    }
    let modules: Vec<Value> = match target.get("modules") {
        Some(Value::Array(modules))
            if (1..=32).contains(&modules.len())
                && modules.iter().all(|module| module.as_str().is_some_and(|name| MODULE.matches(name))) =>
        {
            modules.clone()
        }
        _ => {
            errors.add("target.modules", "needs 1..32 module names");
            Vec::new()
        }
    };
    let first_module = modules.first().cloned().unwrap_or_else(|| json!(""));
    let mut fixtures_only = target.get("fixtures_only").cloned().unwrap_or(Value::Bool(false));
    if !fixtures_only.is_boolean() {
        errors.add("target.fixtures_only", "must be true or false");
        fixtures_only = Value::Bool(false);
    }
    let mut builds: Vec<Value> = Vec::new();
    for (index, row) in errors.rows(target, "builds", 256).iter().enumerate() {
        let place = format!("target.builds[{index}]");
        let row = errors.table(Some(row), &place, &["module", "image_sha256", "label"], &["image_sha256"]);
        let digest = row.get("image_sha256").cloned().unwrap_or_else(|| json!(""));
        if !digest.as_str().is_some_and(|text| SHA.matches(text)) {
            errors.add(&format!("{place}.image_sha256"), "must be 64 lowercase hex digits");
            continue;
        }
        let module = row.get("module").unwrap_or(&first_module).clone();
        if !modules.is_empty() && !modules.contains(&module) {
            errors.add(&format!("{place}.module"), format!("{} is not in target.modules", repr(&module)));
        }
        builds.push(json!({"module": module, "image_sha256": digest, "label": text_field(row, "label", 128)}));
    }
    if builds.is_empty() && fixtures_only != Value::Bool(true) {
        errors
            .add("target.builds", "a profile is build-bound: list at least one image_sha256 (only a fixtures_only profile may omit them)");
    }
    let distinct: HashSet<&str> = builds.iter().filter_map(|build| build["image_sha256"].as_str()).collect();
    if distinct.len() != builds.len() {
        errors.add("target.builds", "duplicate image_sha256");
    }

    let host = errors.table(
        Some(data.get("host").unwrap_or(&EMPTY_TABLE)),
        "host",
        &["os", "fault_policy", "record_handler_chain", "allow_debugger", "sampling", "rate_budget"],
        &[],
    );
    if host.get("os").is_some_and(|os| os != "windows-x64") {
        errors.add("host.os", "only windows-x64 is supported in this release");
    }
    let mut default_fault = host.get("fault_policy").cloned().unwrap_or_else(|| json!("tolerant"));
    if !one_of(Some(&default_fault), &FAULT_POLICIES) {
        errors.add("host.fault_policy", format!("must be one of {}", FAULT_POLICIES.join(", ")));
        default_fault = json!("tolerant");
    }
    let flag = |key: &str| host.get(key).is_none_or(truthy);
    let mut host_out = Map::new();
    host_out.insert("os".into(), json!("windows-x64"));
    host_out.insert("fault_policy".into(), default_fault.clone());
    host_out.insert("record_handler_chain".into(), json!(flag("record_handler_chain")));
    host_out.insert("allow_debugger".into(), json!(flag("allow_debugger")));
    if host.contains_key("sampling") || host.contains_key("rate_budget") {
        let mut mode = host.get("sampling").cloned().unwrap_or_else(|| json!("adaptive"));
        let mut budget = host.get("rate_budget").cloned().unwrap_or_else(|| json!(120_000));
        if !one_of(Some(&mode), &["adaptive", "exact"]) {
            errors.add("host.sampling", "must be adaptive or exact");
            mode = json!("adaptive");
        }
        if int_in(&budget, 1000, 50_000_000).is_none() {
            errors.add("host.rate_budget", "must be an integer of 1000..50000000 records per second");
            budget = json!(120_000);
        }
        host_out.insert("sampling".into(), json!({"mode": mode, "rate_budget": budget}));
    }

    // event kinds first: hooks refer to them
    let mut kinds: Vec<Value> = Vec::new();
    let mut kind_names: HashSet<String> = CORE_KINDS.iter().map(|kind| (*kind).to_owned()).collect();
    for (index, row) in errors.rows(data, "event_kinds", MAX_KINDS).iter().enumerate() {
        let place = format!("event_kinds[{index}]");
        let row = errors.table(Some(row), &place, &["name", "extends", "payload", "description"], &["name", "extends"]);
        let name = match row.get("name").map_or(Some(""), Value::as_str) {
            Some(name) if KIND.matches(name) => name,
            _ => {
                errors.add(&format!("{place}.name"), "must be <namespace>.<name> in lowercase and not in core.*");
                continue;
            }
        };
        if kind_names.contains(name) {
            errors.add(&format!("{place}.name"), format!("{name} is declared twice"));
        }
        if !one_of(row.get("extends"), &CORE_KINDS) {
            errors.add(&format!("{place}.extends"), "must be a core kind");
        }
        let mut payload = Map::new();
        let declared = row.get("payload").unwrap_or(&EMPTY_TABLE).as_object();
        if declared.is_none() {
            errors.add(&format!("{place}.payload"), "must be a table");
        }
        for (field, kind) in declared.unwrap_or(&EMPTY) {
            if !FIELD.matches(field) {
                errors.add(&format!("{place}.payload"), format!("field name {} is not valid", repr_str(field)));
                continue;
            }
            let base = kind.as_str().map(|text| text.strip_suffix('?').unwrap_or(text));
            if !base.is_some_and(|base| VALUE_TYPES.contains(&base)) {
                errors.add(
                    &format!("{place}.payload.{field}"),
                    format!("type must be one of {} (a trailing ? makes it optional)", VALUE_TYPES.join(", ")),
                );
                continue;
            }
            payload.insert(field.clone(), kind.clone());
        }
        kind_names.insert(name.to_owned());
        kinds.push(json!({"name": name, "extends": cloned(row.get("extends")), "payload": sorted(&payload),
                          "description": text_field(row, "description", 500)}));
    }

    let mut hooks: Vec<Value> = Vec::new();
    let mut hook_ids: HashSet<String> = HashSet::new();
    for (index, row) in errors.rows(data, "hooks", MAX_HOOKS).iter().enumerate() {
        let hook = validate_hook(&mut errors, index, row, &modules, &first_module, &builds, &default_fault, &kind_names, &mut hook_ids);
        hooks.push(hook);
    }

    let mut resolvers: Vec<Value> = Vec::new();
    let mut resolver_ids: HashSet<String> = BUILTIN_RESOLVERS.iter().map(|id| (*id).to_owned()).collect();
    for (index, row) in errors.rows(data, "resolvers", 128).iter().enumerate() {
        let place = format!("resolvers[{index}]");
        let row = errors.table(Some(row), &place, &["id", "kind", "from", "normalize"], &["id", "kind", "from"]);
        let rid = errors.ident(row.get("id"), &format!("{place}.id"), &ID);
        if !one_of(row.get("kind"), &["resource", "state", "object"]) {
            errors.add(&format!("{place}.kind"), "must be resource, state or object");
        }
        if !row.get("from").and_then(Value::as_str).is_some_and(|from| RESOLVER_FROM.matches(from)) {
            errors.add(&format!("{place}.from"), "must name payload fields, such as payload.path or payload.object+payload.offset");
        }
        let normalize = row.get("normalize").cloned().unwrap_or_else(|| json!("none"));
        if !one_of(Some(&normalize), &["none", "lower", "basename", "lower-basename"]) {
            errors.add(&format!("{place}.normalize"), "must be none, lower, basename or lower-basename");
        }
        if resolver_ids.contains(&rid) {
            errors.add(&format!("{place}.id"), format!("{rid} is declared twice or is a built-in"));
        }
        resolver_ids.insert(rid.clone());
        resolvers.push(json!({"id": rid, "kind": cloned(row.get("kind")), "from": cloned(row.get("from")), "normalize": normalize}));
    }
    let identity = errors.table(Some(data.get("identity").unwrap_or(&EMPTY_TABLE)), "identity", &["resource", "state", "object"], &[]);
    for (key, value) in identity {
        if !in_set(Some(value), &resolver_ids) {
            errors.add(&format!("identity.{key}"), format!("{} is not a built-in or declared resolver", repr(value)));
        }
    }

    let codecs = validate_codecs(&mut errors, data, &kind_names);

    let mut roles: Vec<Value> = Vec::new();
    for (index, row) in errors.rows(data, "roles", 64).iter().enumerate() {
        let place = format!("roles[{index}]");
        let row = errors.table(Some(row), &place, &["id", "resolve", "value"], &["id", "resolve", "value"]);
        let rid = errors.ident(row.get("id"), &format!("{place}.id"), &ID);
        let resolve_kind = row.get("resolve").and_then(Value::as_str);
        if !one_of(row.get("resolve"), &ROLE_RESOLVERS) {
            errors.add(&format!("{place}.resolve"), format!("must be one of {}", ROLE_RESOLVERS.join(", ")));
        } else if resolve_kind == Some("function") && !in_set(row.get("value"), &hook_ids) {
            errors.add(&format!("{place}.value"), "a function role names a hook id (the thread that ran it)");
        } else if resolve_kind == Some("thread_start_rva") {
            errors.hex_int(row.get("value"), &format!("{place}.value"));
        }
        roles.push(json!({"id": rid, "resolve": cloned(row.get("resolve")), "value": cloned(row.get("value"))}));
    }

    let mut phases: Vec<Value> = Vec::new();
    let mut phase_ids: HashSet<String> = HashSet::new();
    for (index, row) in errors.rows(data, "phases", 64).iter().enumerate() {
        let place = format!("phases[{index}]");
        let row = errors.table(Some(row), &place, &["id", "kind", "open", "close", "parent"], &["id", "kind", "open", "close"]);
        let pid = errors.ident(row.get("id"), &format!("{place}.id"), &ID);
        if !one_of(row.get("kind"), &["frame", "stage"]) {
            errors.add(&format!("{place}.kind"), "must be frame or stage");
        }
        for edge in ["open", "close"] {
            if !in_set(row.get(edge), &hook_ids) && !in_set(row.get(edge), &kind_names) {
                errors.add(&format!("{place}.{edge}"), format!("{} is not a hook id or a known event kind", repr_opt(row.get(edge))));
            }
        }
        if row.get("kind").is_some_and(|kind| kind == "stage") && !in_set(row.get("parent"), &phase_ids) {
            errors.add(&format!("{place}.parent"), "a stage names the frame phase it sits in (declare the frame first)");
        }
        phase_ids.insert(pid.clone());
        phases.push(json!({"id": pid, "kind": cloned(row.get("kind")), "open": cloned(row.get("open")),
                           "close": cloned(row.get("close")), "parent": cloned(row.get("parent"))}));
    }

    let diff = errors.table(Some(data.get("diff").unwrap_or(&EMPTY_TABLE)), "diff", &["group_by", "align"], &[]);
    let mut group_by = diff.get("group_by").cloned().unwrap_or_else(|| json!(["kind", "resource.key", "function"]));
    if !group_by.as_array().is_some_and(|keys| !keys.is_empty() && keys.iter().all(group_key_ok)) {
        errors.add("diff.group_by", group_keys_message());
        group_by = json!(["kind"]);
    }
    let mut align = diff.get("align").cloned().unwrap_or_else(|| json!([]));
    if !align.as_array().is_some_and(|keys| keys.iter().all(|key| one_of(Some(key), &ALIGN_KEYS))) {
        errors.add("diff.align", format!("keys are {}", ALIGN_KEYS.join(", ")));
        align = json!([]);
    }
    let aligned_by_phase = align.as_array().is_some_and(|keys| keys.iter().any(|key| key == "phase" || key == "frame_offset"));
    if aligned_by_phase && phases.is_empty() {
        errors.add("diff.align", "aligning by phase needs [[phases]] markers; a missing marker is `unknown`, not a match");
    }

    let mut stores: Vec<Value> = Vec::new();
    for (index, row) in errors.rows(data, "stores", 64).iter().enumerate() {
        let place = format!("stores[{index}]");
        let row = errors.table(Some(row), &place, &["id", "kind", "path", "note"], &["id", "kind", "path"]);
        if !one_of(row.get("kind"), &STORE_KINDS) {
            errors.add(&format!("{place}.kind"), format!("must be one of {}", STORE_KINDS.join(", ")));
        }
        let usable = row
            .get("path")
            .and_then(Value::as_str)
            .is_some_and(|path| has_visible(path) && path.chars().count() <= 1024 && !path.contains('\0'));
        if !usable {
            errors.add(&format!("{place}.path"), "needs a path or key");
        }
        let id = errors.ident(row.get("id"), &format!("{place}.id"), &ID);
        stores.push(
            json!({"id": id, "kind": cloned(row.get("kind")), "path": cloned(row.get("path")), "note": text_field(row, "note", 500)}),
        );
    }

    let queries = validate_queries(&mut errors, data, directory, files, &kind_names);
    let bindings = validate_bindings(&mut errors, data, &hook_ids);

    let mut out = Map::new();
    out.insert("profile".into(), json!({"id": profile_id, "domain": domain, "description": description}));
    out.insert(
        "target".into(),
        json!({"bitness": cloned(target.get("bitness")), "modules": modules, "builds": builds, "fixtures_only": fixtures_only}),
    );
    out.insert("host".into(), Value::Object(host_out));
    out.insert("hooks".into(), Value::Array(hooks));
    out.insert("event_kinds".into(), Value::Array(kinds));
    out.insert("identity".into(), sorted(identity));
    out.insert("resolvers".into(), Value::Array(resolvers));
    out.insert("codecs".into(), Value::Array(codecs));
    out.insert("roles".into(), Value::Array(roles));
    out.insert("phases".into(), Value::Array(phases));
    out.insert("diff".into(), json!({"group_by": group_by, "align": align}));
    out.insert("stores".into(), Value::Array(stores));
    out.insert("queries".into(), Value::Array(queries));
    out.insert("bindings".into(), Value::Array(bindings));
    Value::Object(out)
}

#[expect(clippy::too_many_arguments, reason = "the hook loop's context, one call site")]
fn validate_hook(
    errors: &mut Errors<'_>,
    index: usize,
    row: &Value,
    modules: &[Value],
    first_module: &Value,
    builds: &[Value],
    default_fault: &Value,
    kind_names: &HashSet<String>,
    hook_ids: &mut HashSet<String>,
) -> Value {
    let place = format!("hooks[{index}]");
    let at = |key: &str| format!("{place}.{key}");
    let row = errors.table(
        Some(row),
        &place,
        &[
            "id",
            "event",
            "module",
            "required",
            "symbol",
            "rva",
            "signature",
            "prologue",
            "prologue_offset",
            "fault",
            "capture",
            "note",
            "nargs",
            "with_leave",
            "buf",
            "stack",
            "const",
        ],
        &["id", "event", "prologue"],
    );
    let hook_id = errors.ident(row.get("id"), &at("id"), &ID);
    if hook_ids.contains(&hook_id) {
        errors.add(&at("id"), format!("{hook_id} is declared twice"));
    }
    hook_ids.insert(hook_id.clone());
    if !in_set(row.get("event"), kind_names) {
        errors.add(&at("event"), format!("{} is neither a core kind nor a kind this profile declares", repr_opt(row.get("event"))));
    }
    let module = row.get("module").unwrap_or(first_module).clone();
    if !module.as_str().is_some_and(|name| MODULE.matches(name)) {
        errors.add(&at("module"), "needs a module name");
    }
    let locators: Vec<&str> = ["symbol", "rva", "signature"].into_iter().filter(|key| row.contains_key(*key)).collect();
    if locators.len() != 1 {
        let found = if locators.is_empty() { "none".to_owned() } else { locators.join(", ") };
        errors.add(&place, format!("give exactly one of symbol, rva or signature (found {found})"));
    }
    let prologue = errors.prologues(row.get("prologue"), &at("prologue"));
    let fault = row.get("fault").unwrap_or(default_fault).clone();
    let note = text_field(row, "note", 500);

    let mut constants = json!({});
    let declared = row.get("const").unwrap_or(&EMPTY_TABLE);
    let acceptable = declared.as_object().filter(|table| {
        table.len() <= 8
            && table.iter().all(|(key, value)| {
                FIELD.matches(key)
                    && (value.is_boolean() || as_int(value).is_some() || value.as_str().is_some_and(|text| text.chars().count() <= 64))
            })
    });
    match acceptable {
        Some(table) => constants = sorted(table),
        None => errors.add(
            &at("const"),
            "is a table of at most 8 constants (names like capture fields; values true/false, an integer or a short string) added to every event of the hook",
        ),
    }
    let mut required = Value::Bool(true);
    match row.get("required") {
        None => {}
        Some(value) if value.is_boolean() => required = value.clone(),
        Some(_) => errors.add(&at("required"), "must be true or false"),
    }
    if !one_of(Some(&fault), &FAULT_POLICIES) {
        errors.add(&at("fault"), format!("must be one of {}", FAULT_POLICIES.join(", ")));
    }
    let mut located = Map::new();
    if let Some(symbol) = row.get("symbol") {
        if !symbol.as_str().is_some_and(|text| SYMBOL.matches(text)) {
            errors.add(&at("symbol"), "must be an exported symbol name");
        }
        located.insert("symbol".to_owned(), symbol.clone());
    }
    if let Some(rva) = row.get("rva") {
        located.insert("rva".to_owned(), json!(errors.hex_int(Some(rva), &at("rva"))));
        if builds.is_empty() {
            errors.add(&at("rva"), "a verified RVA is build-bound: the profile must list target.builds");
        }
    }
    if let Some(signature) = row.get("signature") {
        if let Err(message) = parse_prologue(signature) {
            errors.add(&at("signature"), message);
        }
        located.insert("signature".to_owned(), signature.clone());
    }
    let mut prologue_offset = 0;
    if let Some(value) = row.get("prologue_offset") {
        match int_in(value, 0, 4096) {
            Some(number) => prologue_offset = number,
            None => errors.add(&at("prologue_offset"), "must be 0..4096"),
        }
    }
    let mut nargs = 0;
    if let Some(value) = row.get("nargs") {
        match int_in(value, 0, 8) {
            Some(number) => nargs = number,
            None => errors.add(&at("nargs"), "must be 0..8"),
        }
    }
    let mut with_leave = false;
    if let Some(value) = row.get("with_leave") {
        match value.as_bool() {
            Some(flag) => with_leave = flag,
            None => errors.add(&at("with_leave"), "must be true or false (true also records the return value and the time spent)"),
        }
    }
    let mut stack = 1;
    if let Some(value) = row.get("stack") {
        match int_in(value, 1, 16) {
            Some(number) => stack = number,
            None => errors.add(&at("stack"), "call-stack depth is 1..16 (1: the return address only)"),
        }
    }
    let mut buf_out = Value::Null;
    let mut buf_arg = None;
    if let Some(value) = row.get("buf") {
        let buf = errors.table(Some(value), &at("buf"), &["arg", "len_arg", "wide", "cstr", "fixed", "max"], &["arg"]);
        let number = |key: &str, default: i64| buf.get(key).map_or(Some(default), as_int);
        let in_range = |key: &str, default: i64, low: i64, high: i64| number(key, default).is_some_and(|n| (low..=high).contains(&n));
        let flag = |key: &str| buf.get(key).is_none_or(Value::is_boolean);
        let good = in_range("arg", -1, 0, 7)
            && in_range("len_arg", 0, 0, 7)
            && in_range("max", 64, 0, 256)
            && in_range("fixed", 0, 0, 256)
            && flag("wide")
            && flag("cstr");
        if good {
            let arg = number("arg", -1).unwrap_or(-1);
            buf_arg = Some(arg);
            let on = |key: &str| buf.get(key).is_some_and(truthy);
            buf_out = json!({"arg": arg, "len_arg": cloned(buf.get("len_arg")), "wide": on("wide"), "cstr": on("cstr"),
                             "fixed": number("fixed", 0).unwrap_or(0), "max": number("max", 64).unwrap_or(64)});
        } else {
            errors.add(&at("buf"), "arg and len_arg are argument indexes 0..7, max and fixed are at most 256, wide is true or false");
        }
    }
    let mut capture: Vec<Value> = Vec::new();
    let mut fields: Vec<Value> = Vec::new();
    let mut highest_arg = buf_arg.map_or(0, |arg| arg + 1);
    let mut returns = false;
    let none = [Value::Null];
    let items: &[Value] = match row.get("capture") {
        None => &[],
        Some(Value::Array(items)) => items,
        Some(_) => &none,
    };
    for item in items {
        let text = str_of(item);
        let (name, rest) = text.split_once(':').unwrap_or((&text, ""));
        let (kind, source) = rest.split_once('@').unwrap_or((rest, ""));
        let kind = kind.trim_end_matches('?');
        let source_ok = matches!(source, "" | "ret" | "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7");
        if !FIELD.matches(name) || !VALUE_TYPES.contains(&kind) || !source_ok {
            errors.add(
                &at("capture"),
                format!("entries look like name:u64 or name:u64@2 (argument 2) or name:u32@ret (types: {})", VALUE_TYPES.join(", ")),
            );
            continue;
        }
        let position = capture.len();
        capture.push(Value::String(text.clone()));
        let source = if source.is_empty() { position.to_string() } else { source.to_owned() };
        match source.parse::<i64>() {
            Ok(argument) => highest_arg = highest_arg.max(argument + 1),
            Err(_) => returns = true,
        }
        fields.push(json!({"name": name, "type": kind, "source": source}));
    }
    if !row.contains_key("nargs") {
        nargs = highest_arg;
    }
    if returns {
        with_leave = true; // the return value only exists once the call is done
    }
    if let Some(name) = module.as_str()
        && !modules.is_empty()
        && !modules.iter().any(|known| known == name)
        && name != "*"
    {
        errors.add(&at("module"), format!("{} is not in target.modules", repr_str(name)));
    }
    let mut entry = Map::new();
    entry.insert("id".into(), Value::String(hook_id));
    entry.insert("event".into(), cloned(row.get("event")));
    entry.insert("module".into(), module);
    entry.insert("required".into(), required);
    entry.insert("prologue".into(), Value::Array(prologue));
    entry.insert("prologue_offset".into(), json!(prologue_offset));
    entry.insert("fault".into(), fault);
    entry.insert("capture".into(), Value::Array(capture));
    entry.insert("note".into(), note);
    entry.insert("nargs".into(), json!(nargs));
    entry.insert("with_leave".into(), json!(with_leave));
    entry.insert("buf".into(), buf_out);
    entry.insert("stack".into(), json!(stack));
    entry.insert("fields".into(), Value::Array(fields));
    entry.insert("const".into(), constants);
    entry.extend(located);
    Value::Object(entry)
}

fn validate_codecs(errors: &mut Errors<'_>, data: &Map<String, Value>, kind_names: &HashSet<String>) -> Vec<Value> {
    let mut codecs: Vec<Value> = Vec::new();
    let mut codec_ids: HashSet<String> = HashSet::new();
    let mut registry = Registry::new();
    for (index, row) in errors.rows(data, "codecs", 128).iter().enumerate() {
        let place = format!("codecs[{index}]");
        let row = errors.table(
            Some(row),
            &place,
            &[
                "id",
                "base",
                "bits",
                "params",
                "fold",
                "encoding",
                "applies_to",
                "vectors",
                "fields",
                "image_sha256",
                "schema_sha256",
                "struct",
            ],
            &["id", "base"],
        );
        let cid = errors.ident(row.get("id"), &format!("{place}.id"), &CODEC_ID);
        if codec_ids.contains(&cid) {
            errors.add(&format!("{place}.id"), format!("{cid} is declared twice"));
        }
        codec_ids.insert(cid.clone());
        if !one_of(row.get("base"), &CODEC_BASES) {
            errors.add(&format!("{place}.base"), format!("must be one of {}", CODEC_BASES.join(", ")));
            continue;
        }
        let base = cloned(row.get("base"));
        let applies = row.get("applies_to").cloned().unwrap_or_else(|| json!([]));
        let applies: Vec<Value> = match applies {
            Value::Array(items) => items,
            single => vec![single],
        };
        for target in &applies {
            let text = str_of(target);
            let known = text.split_once(".payload.").is_some_and(|(kind, field)| kind_names.contains(kind) && !field.is_empty());
            if !known {
                errors.add(
                    &format!("{place}.applies_to"),
                    format!("{} must look like <kind>.payload.<field> for a known kind", repr(target)),
                );
            }
        }
        let mut entry = Map::new();
        entry.insert("id".into(), Value::String(cid.clone()));
        entry.insert("base".into(), base.clone());
        entry.insert("applies_to".into(), Value::Array(applies));
        let fold = row.get("fold").cloned().unwrap_or_else(|| json!("none"));
        let encoding = row.get("encoding").cloned().unwrap_or_else(|| json!("utf-8"));
        if base == "layout" {
            let mut fields: Vec<Value> = Vec::new();
            let items = row.get("fields").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            for (field_index, item) in items.iter().enumerate() {
                let at = format!("{place}.fields[{field_index}]");
                let item = errors.table(Some(item), &at, &["name", "offset", "type", "size"], &["name", "offset", "type"]);
                if !one_of(item.get("type"), &VALUE_TYPES) {
                    errors.add(&format!("{at}.type"), format!("must be one of {}", VALUE_TYPES.join(", ")));
                }
                if !item.get("offset").and_then(as_int).is_some_and(|offset| offset >= 0) {
                    errors.add(&format!("{at}.offset"), "must be a non-negative integer");
                }
                fields.push(json!({"name": cloned(item.get("name")), "offset": cloned(item.get("offset")),
                                   "type": cloned(item.get("type")), "size": cloned(item.get("size"))}));
            }
            if fields.is_empty() {
                errors.add(&format!("{place}.fields"), "a layout codec lists its fields");
            }
            let digest = row.get("image_sha256").cloned().unwrap_or_else(|| json!(""));
            if truthy(&digest) && !digest.as_str().is_some_and(|text| SHA.matches(text)) {
                errors.add(&format!("{place}.image_sha256"), "must be 64 lowercase hex digits");
            }
            let schema = hex_sha256(dumps_sorted(&Value::Array(fields.clone())).as_bytes());
            let name = row.get("struct").map_or_else(String::new, str_of);
            entry.insert("fields".into(), Value::Array(fields));
            entry.insert("image_sha256".into(), digest);
            entry.insert("struct".into(), if name.is_empty() { Value::Null } else { Value::String(name) });
            entry.insert("schema_sha256".into(), Value::String(schema));
        } else {
            let codec = json!({"id": cid, "base": base, "bits": cloned(row.get("bits")), "params": cloned(row.get("params")),
                               "fold": fold, "encoding": encoding, "vectors": cloned(row.get("vectors"))});
            if let Err(error) = registry.add_codec(&codec) {
                errors.add(&place, error.message);
            }
            let or_empty = |key: &str, empty: Value| row.get(key).filter(|value| truthy(value)).cloned().unwrap_or(empty);
            entry.insert("bits".into(), cloned(row.get("bits")));
            entry.insert("params".into(), or_empty("params", json!({})));
            entry.insert("fold".into(), fold);
            entry.insert("encoding".into(), encoding);
            entry.insert("vectors".into(), or_empty("vectors", json!([])));
        }
        codecs.push(Value::Object(entry));
    }
    codecs
}

fn validate_queries(
    errors: &mut Errors<'_>,
    data: &Map<String, Value>,
    directory: Option<&Path>,
    files: &mut BTreeMap<String, String>,
    kind_names: &HashSet<String>,
) -> Vec<Value> {
    let mut queries: Vec<Value> = Vec::new();
    for (index, row) in errors.rows(data, "queries", 128).iter().enumerate() {
        let place = format!("queries[{index}]");
        let row =
            errors.table(Some(row), &place, &["id", "kinds", "group_by", "filter", "limit", "module", "sha256", "description"], &["id"]);
        let qid = errors.ident(row.get("id"), &format!("{place}.id"), &QUERY_ID);
        let mut entry = Map::new();
        entry.insert("id".into(), Value::String(qid));
        entry.insert("description".into(), text_field(row, "description", 500));
        if let Some(module) = row.get("module") {
            validate_module(errors, &place, row, module, directory, files, &mut entry);
        } else {
            let kinds = row.get("kinds").cloned().unwrap_or_else(|| json!([]));
            if !kinds.as_array().is_some_and(|names| !names.is_empty() && names.iter().all(|name| in_set(Some(name), kind_names))) {
                errors.add(&format!("{place}.kinds"), "lists known event kinds");
            }
            let group_by = row.get("group_by").cloned().unwrap_or_else(|| json!([]));
            if !group_by.as_array().is_some_and(|keys| !keys.is_empty() && keys.iter().all(group_key_ok)) {
                errors.add(&format!("{place}.group_by"), group_keys_message());
            }
            let filter = row.get("filter").cloned().unwrap_or_else(|| json!({}));
            let filter_ok = filter.as_object().is_some_and(|terms| {
                terms.len() <= 16 && terms.values().all(|value| value.is_string() || value.is_boolean() || as_int(value).is_some())
            });
            if !filter_ok {
                errors.add(&format!("{place}.filter"), "equality terms only, up to 16");
            }
            let limit = row.get("limit").cloned().unwrap_or_else(|| json!(50));
            if int_in(&limit, 1, 200).is_none() {
                errors.add(&format!("{place}.limit"), "must be 1..200");
            }
            entry.insert("kinds".into(), kinds);
            entry.insert("group_by".into(), group_by);
            entry.insert("filter".into(), filter);
            entry.insert("limit".into(), limit);
        }
        queries.push(Value::Object(entry));
    }
    let ids: HashSet<&str> = queries.iter().filter_map(|query| query["id"].as_str()).collect();
    if ids.len() != queries.len() {
        errors.add("queries", "duplicate id");
    }
    queries
}

/// The module half of a `[[queries]]` row: a sibling `.py` file, pinned by its SHA-256.
fn validate_module(
    errors: &mut Errors<'_>,
    place: &str,
    row: &Map<String, Value>,
    module: &Value,
    directory: Option<&Path>,
    files: &mut BTreeMap<String, String>,
    entry: &mut Map<String, Value>,
) {
    let module_at = format!("{place}.module");
    let sha_at = format!("{place}.sha256");
    let Some(directory) = directory else {
        errors.add(&module_at, "a Python query module needs a profile loaded from a file (it is a sibling file)");
        return;
    };
    let Some(module_path) = module.as_str().filter(|path| path.ends_with(".py")) else {
        errors.add(&module_at, "must be a relative .py path");
        return;
    };
    let digest = match row.get("sha256").map_or(Some(""), Value::as_str) {
        Some(digest) if SHA.matches(digest) => digest,
        _ => {
            errors.add(&sha_at, "a module is pinned by its SHA-256");
            return;
        }
    };
    let full = resolve(&directory.join(module_path));
    if !full.starts_with(resolve(directory)) {
        errors.add(&module_at, "must stay inside the profile folder");
        return;
    }
    let Ok(source) = (if full.is_file() { std::fs::read(&full) } else { Err(std::io::ErrorKind::NotFound.into()) }) else {
        errors.add(&module_at, format!("{module_path} does not exist"));
        return;
    };
    let actual = hex_sha256(&source);
    if actual != digest {
        errors.add(&sha_at, format!("the module hashes to {actual}, not the pinned {digest}"));
    }
    let name = module_path.replace('\\', "/");
    files.insert(name.clone(), actual);
    entry.insert("module".into(), Value::String(name));
    entry.insert("sha256".into(), Value::String(digest.to_owned()));
}

fn validate_bindings(errors: &mut Errors<'_>, data: &Map<String, Value>, hook_ids: &HashSet<String>) -> Vec<Value> {
    let mut bindings: Vec<Value> = Vec::new();
    for (index, row) in errors.rows(data, "bindings", 32).iter().enumerate() {
        let place = format!("bindings[{index}]");
        let row = errors.table(
            Some(row),
            &place,
            &[
                "id",
                "kind",
                "table_rva",
                "stride",
                "name_offset",
                "fn_offset",
                "count",
                "argc_offset",
                "argc_size",
                "name_arg",
                "fn_arg",
                "argc_arg",
                "register",
            ],
            &["id", "kind"],
        );
        let id = errors.ident(row.get("id"), &format!("{place}.id"), &ID);
        let kind = cloned(row.get("kind"));
        let mut entry = Map::new();
        entry.insert("id".into(), Value::String(id));
        entry.insert("kind".into(), kind.clone());
        let small = |errors: &mut Errors<'_>, key: &str, low: i64, high: i64, required: bool| -> Value {
            let Some(value) = row.get(key) else {
                if required {
                    errors.add(&format!("{place}.{key}"), format!("is required for kind {}", str_of(&kind)));
                }
                return Value::Null;
            };
            match int_in(value, low, high) {
                Some(number) => json!(number),
                None => {
                    errors.add(&format!("{place}.{key}"), format!("must be an integer {low}..{high}"));
                    Value::Null
                }
            }
        };
        if kind == "table" {
            let rva = if row.contains_key("table_rva") {
                errors.hex_int(row.get("table_rva"), &format!("{place}.table_rva"))
            } else {
                errors.add(&format!("{place}.table_rva"), "is required for kind table");
                None
            };
            entry.insert("table_rva".into(), json!(rva));
            entry.insert("stride".into(), small(errors, "stride", 4, 4096, true));
            entry.insert("name_offset".into(), small(errors, "name_offset", 0, 4096, true));
            entry.insert("fn_offset".into(), small(errors, "fn_offset", 0, 4096, true));
            entry.insert("count".into(), small(errors, "count", 1, 4096, false));
            entry.insert("argc_offset".into(), small(errors, "argc_offset", 0, 4096, false));
            let size = small(errors, "argc_size", 1, 8, false);
            entry.insert("argc_size".into(), if truthy(&size) { size } else { json!(4) });
        } else if kind == "call" {
            if !in_set(row.get("register"), hook_ids) {
                errors.add(&format!("{place}.register"), "names the hook id of the registration function");
            }
            entry.insert("register".into(), cloned(row.get("register")));
            entry.insert("name_arg".into(), small(errors, "name_arg", 0, 15, true));
            entry.insert("fn_arg".into(), small(errors, "fn_arg", 0, 15, true));
            entry.insert("argc_arg".into(), small(errors, "argc_arg", 0, 15, false));
        } else {
            errors.add(&format!("{place}.kind"), "must be table or call");
        }
        bindings.push(Value::Object(entry));
    }
    let ids: HashSet<&str> = bindings.iter().filter_map(|binding| binding["id"].as_str()).collect();
    if ids.len() != bindings.len() {
        errors.add("bindings", "duplicate id");
    }
    bindings
}
