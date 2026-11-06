//! Port of `hydralysis/analysis.py::validate_options` (the compact advanced-query options).
//!
//! All of it, the branches that read the file system (`diff checks`, batch `file`, `import_types`, `import_archive`) and
//! Python's `re` (`scan regex`, through [`crate::pyre`]) included: the exceptions are Python's, with its words.

use std::path::{Path, PathBuf};

use hy_store::pyos;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum Invalid {
    /// The exact `ValueError` message.
    Value(String),
    /// Another exception of the original: its class (`TypeError`, `OverflowError`, `FileNotFoundError`, `JSONDecodeError`, ...)
    /// and `str()`.
    Raise { class: &'static str, message: String },
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Invalid::Value(message) => write!(f, "ValueError: {message}"),
            Invalid::Raise { class, message } => write!(f, "{class}: {message}"),
        }
    }
}

type Res<T> = Result<T, Invalid>;

fn bad<T>(msg: impl Into<String>) -> Res<T> {
    Err(Invalid::Value(msg.into()))
}

fn raise<T>(class: &'static str, message: impl Into<String>) -> Res<T> {
    Err(Invalid::Raise { class, message: message.into() })
}

/// `OSError` text `pyos` words as `Class: message`, split back into the two.
fn os_error<T>(worded: &str) -> Res<T> {
    let (class, message) = worded.split_once(": ").unwrap_or(("OSError", worded));
    let class = match class {
        "FileNotFoundError" => "FileNotFoundError",
        "PermissionError" => "PermissionError",
        "FileExistsError" => "FileExistsError",
        "NotADirectoryError" => "NotADirectoryError",
        _ => "OSError",
    };
    raise(class, message)
}

/// `str(path)` as Python shows a path it was given.
fn shown(path: &Path) -> String {
    let text = path.to_string_lossy();
    hy_store::config::py_path_str(&text).unwrap_or_else(|| text.into_owned())
}

/// `str(Path(text).expanduser().resolve())`.
fn resolved_text(path: &Path) -> String {
    hy_store::config::resolved(path).to_string_lossy().into_owned()
}

/// `json.loads(data.decode("utf-8-sig"))`.
fn json_of(data: &[u8]) -> Res<Value> {
    let body = data.strip_prefix(b"\xef\xbb\xbf".as_slice()).unwrap_or(data);
    let Ok(text) = std::str::from_utf8(body) else {
        return raise("UnicodeDecodeError", hy_core::pyjson::utf8_error(body).unwrap_or_default());
    };
    serde_json::from_str(text).or_else(|error| {
        let message = hy_core::pyjson::decode_error(text).unwrap_or_else(|| error.to_string());
        raise("JSONDecodeError", message)
    })
}

/// `workcopy.with_view({"key": ...}, view)`'s check of the name.
fn view_name(view: &Value) -> Res<()> {
    let ok = match view {
        Value::String(name) => {
            let bytes = name.as_bytes();
            name.is_empty()
                || (bytes.len() <= 64
                    && bytes[0].is_ascii_alphanumeric()
                    && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')))
        }
        _ => false,
    };
    if ok { Ok(()) } else { bad("view must be a name of 1..64 letters, digits, dots, dashes or underscores") }
}

/// `int(text, 16)` of an address the caller checked, as `hex()` writes it: arbitrary width, as Python's `int` is.
fn hex_number(text: &str) -> String {
    let digits = text.strip_prefix("0x").unwrap_or(text).trim_start_matches('0').to_ascii_lowercase();
    if digits.is_empty() { "0".into() } else { digits }
}

/// Orders two [`hex_number`]s by value.
fn hex_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

const MAX_OVERLAYS: usize = 4096;
const MAX_BATCH_BYTES: usize = 256 * 1024;
const MAX_BATCH_EDITS: usize = 200;
const MAX_RESULT_MB: i128 = 1024;
const MAX_RESULT_KB: i128 = 1_048_576;
const TYPE_KINDS: [&str; 12] = [
    "struct",
    "signature",
    "variable",
    "apply",
    "rename",
    "label",
    "comment",
    "function_create",
    "function_body",
    "function_delete",
    "batch",
    "import_types",
];
const BATCH_PROVENANCE: [&str; 3] = ["input_file", "input_file_sha256", "input_file_bytes"];

fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn is_addr(s: &str) -> bool {
    // `(?:0x)?[0-9a-fA-F]+` fullmatch
    let hex = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit());
    hex(s) || s.strip_prefix("0x").is_some_and(hex)
}

fn text(v: Option<&Value>, name: &str, maximum: usize, required: bool) -> Res<String> {
    match v {
        Some(Value::String(s)) if s.chars().count() <= maximum && !s.contains('\0') => {
            if required && s.chars().all(py_space) {
                return bad(format!("{name} is required"));
            }
            Ok(s.clone())
        }
        _ => bad(format!("{name} must be text of at most {maximum} characters")),
    }
}

fn integer(v: Option<&Value>, name: &str, low: i128, high: i128) -> Res<i64> {
    if let Some(Value::Number(n)) = v {
        let value = n.as_i64().map(i128::from).or_else(|| n.as_u64().map(i128::from));
        if let Some(x) = value
            && low <= x
            && x <= high
        {
            return Ok(x as i64);
        }
    }
    bad(format!("{name} must be an integer in {low}..{high}"))
}

fn is_bool(v: &Value) -> bool {
    v.is_boolean()
}

fn sha_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn digest(v: Option<&Value>) -> Res<String> {
    match v {
        Some(Value::String(s)) if sha_ok(s) => Ok(s.to_lowercase()),
        _ => bad("overlay requires a full SHA-256"),
    }
}

/// `str(value)` of the JSON types an address option may arrive as (None when it cannot be an address).
fn str_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        other => format!("{other}"),
    }
}

fn keys_outside(obj: &Map<String, Value>, allowed: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = obj.keys().filter(|k| !allowed.contains(&k.as_str())).cloned().collect();
    v.sort();
    v
}

fn offset_ok(s: &str) -> bool {
    if let Some(h) = s.strip_prefix("0x") {
        return (1..=6).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit());
    }
    (1..=7).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// Python `json.dumps(value, ensure_ascii=False)` (default separators), for the 256 KiB batch bound.
pub(crate) fn py_dumps(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            out.push('"');
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '\u{8}' => out.push_str("\\b"),
                    '\u{c}' => out.push_str("\\f"),
                    c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                py_dumps(x, out);
            }
            out.push(']');
        }
        Value::Object(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                py_dumps(&Value::String(k.clone()), out);
                out.push_str(": ");
                py_dumps(x, out);
            }
            out.push('}');
        }
    }
}

/// `json.dumps(value, ensure_ascii=False)` as a new string.
pub fn py_dumps_string(v: &Value) -> String {
    let mut s = String::new();
    py_dumps(v, &mut s);
    s
}

fn allowed_for(action: &str, record: bool) -> Option<Vec<&'static str>> {
    let mut v: Vec<&'static str> = match action {
        "decompile" => vec!["max_characters", "max_result_mb", "max_result_kb", "offset"],
        "data" => vec!["table"],
        "scan" => vec!["end", "mnemonic", "operand", "regex"],
        "status" => vec!["show", "since", "state"],
        "types" | "variables" | "dossier" | "blocks" | "vtables" => vec![],
        "type" => vec!["path"],
        "pcode" => vec!["nodes"],
        "diff" => vec!["against", "against_view", "checks"],
        "vcalls" => vec!["offset", "receiver_from", "receiver_type", "receiver_global", "vtable"],
        "writes" => vec!["offset", "receiver_type"],
        "orphans" => vec!["referenced_only"],
        "trace" => vec!["seed", "direction", "depth", "nodes", "functions", "argument", "brief", "callers", "debug"],
        "type_edit" => {
            let mut b = vec![
                "kind",
                "source",
                "path",
                "size",
                "fields",
                "prototype",
                "variable",
                "type",
                "name",
                "comment",
                "expect",
                "ranges",
                "edits",
                "file",
                "expect_revision",
                "ids",
                "cascade",
                "corpus",
                "category",
                "archive",
                "paths",
            ];
            if record {
                b.extend(BATCH_PROVENANCE);
                b.extend(["corpus_sha256", "corpus_bytes", "corpus_input", "archive_sha256", "archive_bytes"]);
            }
            b
        }
        _ => return None,
    };
    v.shrink_to_fit();
    Some(v)
}

/// `validate_options(action, options, _record=record)`. `options` is None or an object (checked by the caller).
pub fn validate_options(action: &str, options: Option<&Map<String, Value>>, record: bool) -> Res<Value> {
    let empty = Map::new();
    let options = options.unwrap_or(&empty);
    let Some(allowed) = allowed_for(action, record) else {
        if !options.is_empty() {
            return bad(format!("options are not supported for {action}"));
        }
        return Ok(json!({}));
    };
    let unknown = keys_outside(options, &allowed);
    if !unknown.is_empty() {
        return bad(format!("unknown {action} options: {}", unknown.join(", ")));
    }
    let mut out = options.clone();
    match action {
        "decompile" => {
            let v = integer(Some(out.get("max_characters").unwrap_or(&json!(32000))), "max_characters", 1, 2_097_152)?;
            out.insert("max_characters".into(), json!(v));
            if out.contains_key("max_result_mb") {
                let v = integer(out.get("max_result_mb"), "max_result_mb", 1, MAX_RESULT_MB)?;
                out.insert("max_result_mb".into(), json!(v));
            }
            if out.contains_key("max_result_kb") {
                let v = integer(out.get("max_result_kb"), "max_result_kb", 1, MAX_RESULT_KB)?;
                out.insert("max_result_kb".into(), json!(v));
            }
            if out.contains_key("offset") {
                let v = integer(out.get("offset"), "offset", 0, (1 << 31) - 1)?;
                out.insert("offset".into(), json!(v));
            }
        }
        "data" => {
            if out.get("table").is_some_and(|t| !is_bool(t)) {
                return bad("data table must be a boolean");
            }
        }
        "scan" => {
            if out.contains_key("end") {
                let v = text(out.get("end"), "scan end", 128, true)?;
                if !is_addr(&v) {
                    return bad("scan end must be a numeric Ghidra VA");
                }
            }
            for name in ["mnemonic", "operand"] {
                if out.contains_key(name) {
                    let v = text(out.get(name), &format!("scan {name}"), 256, false)?;
                    out.insert(name.into(), json!(v));
                }
            }
            if out.contains_key("regex") {
                let v = text(out.get("regex"), "scan regex", 256, true)?;
                out.insert("regex".into(), json!(v));
                match crate::pyre::check(&v) {
                    Ok(()) => {}
                    Err(crate::pyre::ReError::Pattern(why)) => return bad(format!("scan regex does not compile: {why}")),
                    Err(crate::pyre::ReError::Overflow(why)) => return raise("OverflowError", why),
                }
            }
        }
        "orphans" => {
            if out.get("referenced_only").is_some_and(|t| !is_bool(t)) {
                return bad("orphans referenced_only must be a boolean");
            }
        }
        "vcalls" | "writes" => {
            let offset = text(Some(out.get("offset").unwrap_or(&json!(""))), "offset", 32, true)?;
            if !offset_ok(&offset) {
                return bad("vcalls offset is the slot's byte offset, such as 0xc0");
            }
            for name in ["receiver_from", "receiver_global", "vtable"] {
                if let Some(v) = out.get(name) {
                    let s = str_of(v);
                    let s = s.strip_prefix("rva:").unwrap_or(&s);
                    let s = s.strip_prefix("va:").unwrap_or(s);
                    if !is_addr(s) {
                        return bad(format!("{name} must be an address"));
                    }
                }
            }
            if out.contains_key("receiver_type") {
                let v = text(out.get("receiver_type"), "receiver_type", 256, true)?;
                out.insert("receiver_type".into(), json!(v));
            }
        }
        "diff" => {
            let against = text(Some(out.get("against").unwrap_or(&json!(""))), "against", 64, true)?;
            out.insert("against".into(), json!(against));
            if let Some(view) = out.get("against_view") {
                view_name(view)?;
            }
            if out.contains_key("checks") {
                let given = text(out.get("checks"), "checks", 32768, true)?;
                let checks = pyos::expand_user(&given);
                if !checks.is_absolute() || !checks.is_file() {
                    return bad("checks must be an absolute path to the source build's prologue table");
                }
                out.insert("checks".into(), json!(resolved_text(&checks)));
            }
        }
        "type" => {
            if out.contains_key("path") {
                let v = text(out.get("path"), "path", 512, true)?;
                out.insert("path".into(), json!(v));
            }
        }
        "pcode" | "trace" => {
            let v = integer(Some(out.get("nodes").unwrap_or(&json!(80))), "nodes", 1, 200)?;
            out.insert("nodes".into(), json!(v));
            if action == "trace" {
                let seed = text(Some(out.get("seed").unwrap_or(&json!(""))), "seed", 512, false)?;
                out.insert("seed".into(), json!(seed));
                let direction = out.get("direction").cloned().unwrap_or_else(|| json!("backward"));
                if direction != json!("backward") && direction != json!("forward") {
                    return bad("direction must be backward or forward");
                }
                out.insert("direction".into(), direction);
                for (name, default, lo, hi) in [("depth", 5, 1, 32), ("functions", 1, 1, 8), ("callers", 0, 0, 4)] {
                    let v = integer(Some(out.get(name).unwrap_or(&json!(default))), name, lo, hi)?;
                    out.insert(name.into(), json!(v));
                }
                if out.contains_key("argument") {
                    let v = integer(out.get("argument"), "argument", 0, 15)?;
                    out.insert("argument".into(), json!(v));
                }
                if out.get("brief").is_some_and(|t| !is_bool(t)) {
                    return bad("brief must be a boolean");
                }
            }
        }
        "status" => {
            if out.get("show").is_some_and(|s| s != &json!("changes")) {
                return bad("status show must be changes");
            }
            if (out.contains_key("since") || out.contains_key("state")) && out.get("show") != Some(&json!("changes")) {
                return bad("status since and state belong to show=changes");
            }
            if out.contains_key("since") {
                integer(out.get("since"), "since", 0, 1 << 31)?;
            }
            if let Some(s) = out.get("state")
                && !["pending", "committed", "all"].iter().any(|k| s == &json!(k))
            {
                return bad("status state must be pending, committed or all");
            }
        }
        "type_edit" => return type_edit(out, record),
        _ => {}
    }
    Ok(Value::Object(out))
}

fn type_edit(mut out: Map<String, Value>, record: bool) -> Res<Value> {
    let kind = out.get("kind").cloned();
    if out.contains_key("expect_revision") {
        integer(out.get("expect_revision"), "expect_revision", 0, 1 << 31)?;
    }
    if kind == Some(json!("revert")) {
        if !keys_outside(&out, &["kind", "ids", "expect_revision", "source", "cascade"]).is_empty() {
            return bad("revert takes ids (overlay or batch ids), optional expect_revision and cascade");
        }
        if out.get("cascade").is_some_and(|t| !is_bool(t)) {
            return bad("cascade must be a boolean");
        }
        let ok = match out.get("ids") {
            Some(Value::Array(ids)) => {
                (1..=MAX_OVERLAYS).contains(&ids.len())
                    && ids.iter().all(|i| {
                        i.as_str().is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                    })
            }
            _ => false,
        };
        if !ok {
            return bad(format!("revert ids must be 1..{MAX_OVERLAYS} overlay or batch ids"));
        }
        return Ok(Value::Object(out));
    }
    if let Some(unhashable) = kind.as_ref().and_then(|kind| match kind {
        Value::Array(_) => Some("list"),
        Value::Object(_) => Some("dict"),
        _ => None,
    }) {
        // `kind not in _TYPE_KINDS` with a value a set cannot hold
        return raise("TypeError", format!("cannot use '{unhashable}' as a set element (unhashable type: '{unhashable}')"));
    }
    let kind_s = match &kind {
        Some(Value::String(s)) if TYPE_KINDS.contains(&s.as_str()) || s == "import_archive" => s.clone(),
        _ => return bad("unknown type_edit kind"),
    };
    let kind_fields: Vec<&str> = match kind_s.as_str() {
        "struct" => vec!["path", "size", "fields"],
        "signature" => vec!["prototype"],
        "variable" => vec!["variable", "type", "name"],
        "apply" => vec!["type"],
        "rename" | "label" => vec!["name"],
        "comment" => vec!["comment"],
        "function_create" | "function_body" => vec!["expect", "ranges", "name"],
        "function_delete" => vec!["expect"],
        "batch" => {
            let mut b = vec!["edits", "file"];
            if record {
                b.extend(BATCH_PROVENANCE);
            }
            b
        }
        "import_types" if record => vec!["corpus", "category", "corpus_sha256", "corpus_bytes", "corpus_input"],
        "import_types" => vec!["corpus", "category"],
        "import_archive" if record => vec!["archive", "paths", "archive_sha256", "archive_bytes"],
        "import_archive" => vec!["archive", "paths"],
        _ => unreachable!("kind_s is one of TYPE_KINDS"),
    };
    let mut allowed: Vec<&str> = vec!["kind", "source", "expect_revision"];
    allowed.extend(&kind_fields);
    if !keys_outside(&out, &allowed).is_empty() {
        return bad(format!("options do not belong to type_edit kind {kind_s}"));
    }
    let source = text(Some(out.get("source").unwrap_or(&json!(""))), "source", 4096, true)?;
    out.insert("source".into(), json!(source));
    match kind_s.as_str() {
        "batch" => return batch(&out, record),
        "import_types" => return corpus(&out, record),
        "import_archive" => return archive(&out, record),
        _ => {}
    }
    let required: &[&str] = match kind_s.as_str() {
        "struct" => &["path"],
        "signature" => &["prototype"],
        "variable" => &["variable", "type"],
        "apply" => &["type"],
        "rename" | "label" => &["name"],
        "comment" => &["comment"],
        _ => &[],
    };
    for name in ["path", "prototype", "variable", "type", "name", "comment"] {
        if out.contains_key(name) || required.contains(&name) {
            let max = if name == "prototype" || name == "comment" { 8192 } else { 512 };
            let v = text(Some(out.get(name).unwrap_or(&json!(""))), name, max, required.contains(&name))?;
            out.insert(name.into(), json!(v));
        }
    }
    if kind_s == "struct" {
        let path = out["path"].as_str().unwrap_or("").to_string();
        if !path.starts_with('/') || path.ends_with('/') {
            return bad("struct path must be an absolute category/type path");
        }
        let size = integer(out.get("size"), "size", 1, 1024 * 1024)?;
        out.insert("size".into(), json!(size));
        let fields = match out.get("fields") {
            None => Vec::new(),
            Some(Value::Array(a)) if a.len() <= 64 => a.clone(),
            _ => return bad("fields must be an array of at most 64 components"),
        };
        let mut clean_fields = Vec::new();
        let mut names = std::collections::HashSet::new();
        for field in &fields {
            let Some(f) = field.as_object().filter(|f| keys_outside(f, &["offset", "type", "name", "length"]).is_empty()) else {
                return bad("each field accepts offset, type, name and optional length");
            };
            let offset = integer(f.get("offset"), "field offset", 0, i128::from(size) - 1)?;
            let mut clean = Map::new();
            clean.insert("offset".into(), json!(offset));
            clean.insert("type".into(), json!(text(Some(f.get("type").unwrap_or(&json!(""))), "field type", 512, true)?));
            let name = text(Some(f.get("name").unwrap_or(&json!(""))), "field name", 512, true)?;
            clean.insert("name".into(), json!(name));
            if f.contains_key("length") {
                let l = integer(f.get("length"), "field length", 1, i128::from(size) - i128::from(offset))?;
                clean.insert("length".into(), json!(l));
            }
            if !names.insert(name) {
                return bad("structure fields must have unique names");
            }
            clean_fields.push(Value::Object(clean));
        }
        out.insert("fields".into(), Value::Array(clean_fields));
    }
    if kind_s.starts_with("function_") {
        let expect = text(Some(out.get("expect").unwrap_or(&json!(""))), "expect", 192, true)?;
        let bytes: Vec<&str> = expect.split_whitespace().collect();
        if !(1..=64).contains(&bytes.len()) || bytes.iter().any(|b| !(b.len() == 2 && b.bytes().all(|c| c.is_ascii_hexdigit()))) {
            return bad("function edits require 1..64 exact expected bytes; wildcards are refused");
        }
        out.insert("expect".into(), json!(bytes.iter().map(|b| b.to_uppercase()).collect::<Vec<_>>().join(" ")));
        if kind_s != "function_delete" {
            let ranges = match out.get("ranges") {
                Some(Value::Array(r)) if (1..=64).contains(&r.len()) => r.clone(),
                _ => return bad("function ranges must contain 1..64 inclusive VA ranges"),
            };
            let mut clean = Vec::new();
            let mut occupied: Vec<(String, String)> = Vec::new();
            for item in &ranges {
                let Some(o) = item.as_object().filter(|o| o.len() == 2 && o.contains_key("start") && o.contains_key("end")) else {
                    return bad("each function range requires start and end VAs");
                };
                let mut parsed = [String::new(), String::new()];
                for (i, key) in ["start", "end"].iter().enumerate() {
                    let v = text(o.get(*key), &format!("range {key}"), 128, true)?;
                    if !is_addr(&v) {
                        return bad("range addresses must be numeric Ghidra VAs");
                    }
                    parsed[i] = hex_number(&v);
                }
                let [start, end] = parsed;
                use std::cmp::Ordering::{Greater, Less};
                let overlaps = occupied.iter().any(|(ps, pe)| hex_cmp(&start, pe) != Greater && hex_cmp(&end, ps) != Less);
                if hex_cmp(&end, &start) == Less || overlaps {
                    return bad("function ranges must be ordered and non-overlapping");
                }
                clean.push(json!({"start": format!("0x{start}"), "end": format!("0x{end}")}));
                occupied.push((start, end));
            }
            out.insert("ranges".into(), Value::Array(clean));
        }
    }
    Ok(Value::Object(out))
}

fn batch(value: &Map<String, Value>, recorded: bool) -> Res<Value> {
    if value.contains_key("edits") == value.contains_key("file") {
        return bad("batch requires exactly one of edits or file");
    }
    let source = value["source"].clone();
    let mut result = Map::new();
    result.insert("kind".into(), json!("batch"));
    result.insert("source".into(), source.clone());
    let edits = if value.contains_key("file") {
        if BATCH_PROVENANCE.iter().any(|key| value.contains_key(*key)) {
            return bad("input file provenance is computed, not supplied");
        }
        let given = text(value.get("file"), "batch file", 32768, true)?;
        let path = hy_store::config::resolved(&pyos::expand_user(&given));
        let shown_path = path.to_string_lossy().into_owned();
        let data = read_bounded(&path, MAX_BATCH_BYTES + 1).or_else(|failure| os_error(&pyos::open_error(&failure, &shown_path)))?;
        if data.len() > MAX_BATCH_BYTES {
            return bad("batch input exceeds 256 KiB");
        }
        let edits = json_of(&data)?;
        result.insert("input_file".into(), json!(shown_path));
        result.insert("input_file_sha256".into(), json!(hex_digest(&data)));
        result.insert("input_file_bytes".into(), json!(data.len()));
        edits
    } else {
        value["edits"].clone()
    };
    if !value.contains_key("file") && !recorded {
        let mut s = String::new();
        py_dumps(&edits, &mut s);
        if s.len() > MAX_BATCH_BYTES {
            return bad("batch input exceeds 256 KiB");
        }
    }
    let present: Vec<&str> = BATCH_PROVENANCE.iter().copied().filter(|k| value.contains_key(*k)).collect();
    if !value.contains_key("file") && !present.is_empty() {
        if !recorded || present.len() != BATCH_PROVENANCE.len() {
            return bad("batch provenance must be a complete normalized record");
        }
        result.insert("input_file".into(), json!(text(value.get("input_file"), "input_file", 32768, true)?));
        result.insert("input_file_sha256".into(), json!(digest(value.get("input_file_sha256"))?));
        result.insert(
            "input_file_bytes".into(),
            json!(integer(value.get("input_file_bytes"), "input_file_bytes", 1, MAX_BATCH_BYTES as i128)?),
        );
    }
    let list = match &edits {
        Value::Array(a) if (1..=MAX_BATCH_EDITS).contains(&a.len()) => a,
        _ => return bad("batch must contain 1..200 edits"),
    };
    let mut clean = Vec::new();
    for (index, item) in list.iter().enumerate() {
        let Some(o) = item.as_object().filter(|o| keys_outside(o, &["address", "options"]).is_empty() && o.contains_key("options")) else {
            return bad(format!("batch edit {index} requires address and options"));
        };
        let Some(child) = o["options"].as_object().filter(|c| c.get("kind") != Some(&json!("batch"))) else {
            return bad("nested batches are refused");
        };
        let mut merged = Map::new();
        merged.insert("source".into(), source.clone());
        for (k, v) in child {
            merged.insert(k.clone(), v.clone());
        }
        let child = validate_options("type_edit", Some(&merged), recorded)?;
        let address = text(Some(o.get("address").unwrap_or(&json!(""))), "batch address", 128, false)?;
        if !address.is_empty() && !is_addr(&address) {
            return bad("batch addresses must be numeric Ghidra VAs");
        }
        if child["kind"] != json!("struct") && address.is_empty() {
            return bad(format!("batch edit {index} requires a Ghidra VA"));
        }
        clean.push(json!({"address": address, "options": child}));
    }
    result.insert("edits".into(), Value::Array(clean));
    Ok(Value::Object(result))
}

/// The first LIMIT bytes of PATH (`open(path, "rb").read(limit)`).
fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut data = Vec::new();
    std::fs::File::open(path)?.take(limit as u64).read_to_end(&mut data)?;
    Ok(data)
}

fn hex_digest(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `analysis.MAX_CORPUS_BYTES`.
const MAX_CORPUS_BYTES: i128 = 1024 * 1024 * 1024;

/// `Path(text).expanduser()` from the option NAME, and how Python shows it.
fn given_path(value: &Map<String, Value>, name: &str) -> Res<PathBuf> {
    let given = text(Some(value.get(name).unwrap_or(&json!(""))), name, 32768, true)?;
    Ok(pyos::expand_user(&given))
}

/// `_corpus`: a type corpus is referenced by content hash; replay reads Hydralysis's own copy.
fn corpus(value: &Map<String, Value>, recorded: bool) -> Res<Value> {
    let mut result = Map::new();
    result.insert("kind".into(), json!("import_types"));
    result.insert("source".into(), value["source"].clone());
    if value.contains_key("category") {
        let category = text(value.get("category"), "category", 512, true)?;
        if !category.starts_with('/') || category.ends_with('/') || category.chars().count() < 2 {
            return bad("category must be an absolute data type category such as /reflection");
        }
        result.insert("category".into(), json!(category));
    }
    if recorded {
        if value.contains_key("corpus") {
            return bad("a recorded corpus import carries corpus_sha256, not a path");
        }
        result.insert("corpus_sha256".into(), json!(digest(Some(value.get("corpus_sha256").unwrap_or(&json!(""))))?));
        result.insert("corpus_bytes".into(), json!(integer(value.get("corpus_bytes"), "corpus_bytes", 1, MAX_CORPUS_BYTES)?));
        if value.contains_key("corpus_input") {
            result.insert("corpus_input".into(), json!(text(value.get("corpus_input"), "corpus_input", 32768, false)?));
        }
        return Ok(Value::Object(result));
    }
    if ["corpus_sha256", "corpus_bytes", "corpus_input"].iter().any(|key| value.contains_key(*key)) {
        return bad("corpus provenance is computed, not supplied");
    }
    let path = given_path(value, "corpus")?;
    if !path.is_absolute() || !path.is_file() {
        return bad("corpus must be an absolute path to a JSONL type corpus");
    }
    let size = std::fs::metadata(&path).or_else(|failure| os_error(&pyos::win_error(&failure, &shown(&path))))?.len();
    if i128::from(size) > MAX_CORPUS_BYTES {
        return bad("corpus exceeds 1 GiB");
    }
    result.insert("corpus".into(), json!(resolved_text(&path)));
    Ok(Value::Object(result))
}

/// `_archive`: archives are snapshotted by content identity and never reread on replay.
fn archive(value: &Map<String, Value>, recorded: bool) -> Res<Value> {
    let mut result = Map::new();
    result.insert("kind".into(), json!("import_archive"));
    result.insert("source".into(), value["source"].clone());
    if let Some(paths) = value.get("paths") {
        let Some(paths) = paths.as_array().filter(|paths| (1..=200).contains(&paths.len())) else {
            return bad("archive paths must be an array of 1..200 exact type paths");
        };
        let clean: Vec<String> = paths.iter().map(|path| text(Some(path), "archive type path", 512, true)).collect::<Res<_>>()?;
        let unique: std::collections::HashSet<&String> = clean.iter().collect();
        if clean.iter().any(|path| !path.starts_with('/') || path.ends_with('/')) || unique.len() != clean.len() {
            return bad("archive paths must be unique absolute type paths");
        }
        result.insert("paths".into(), json!(clean));
    }
    if recorded {
        if value.contains_key("archive") {
            return bad("a recorded archive import carries archive_sha256, not a path");
        }
        result.insert("archive_sha256".into(), json!(digest(Some(value.get("archive_sha256").unwrap_or(&json!(""))))?));
        result.insert("archive_bytes".into(), json!(integer(value.get("archive_bytes"), "archive_bytes", 1, MAX_CORPUS_BYTES)?));
        return Ok(Value::Object(result));
    }
    if ["archive_sha256", "archive_bytes"].iter().any(|key| value.contains_key(*key)) {
        return bad("archive provenance is computed, not supplied");
    }
    let path = given_path(value, "archive")?;
    let gdt = path.extension().is_some_and(|extension| extension.to_string_lossy().to_lowercase() == "gdt");
    if !path.is_absolute() || !gdt {
        return bad("archive must be an absolute path to a .gdt file");
    }
    let size = std::fs::metadata(&path).or_else(|failure| os_error(&pyos::win_error(&failure, &shown(&path))))?.len();
    if !(1..=MAX_CORPUS_BYTES).contains(&i128::from(size)) || !path.is_file() {
        return bad("archive must be a file containing 1 byte to 1 GiB");
    }
    result.insert("archive".into(), json!(resolved_text(&path)));
    Ok(Value::Object(result))
}
