//! The engine-shaped JSON for the questions the static plane answers exactly.
//!
//! The engine answers with the program envelope (`id`, `program`, `sha256`, `image_base`, `address_kind`), then the rows of the
//! action, then `ok`.

use std::path::Path;
use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::cache::{self, Cache};
use crate::error::{Error, Result};
use crate::index::FunctionData;
use crate::program::{ProgramInfo, StaticProgram, address_text};

/// The actions [`answer`] can answer. Everything else goes to the engine.
pub const ACTIONS: &[&str] = &["xrefs", "function", "functions", "types", "type", "data", "blocks", "orphans", "scan"];

/// The largest database file whose function rows the plane builds (once per program version, then cached).
pub const INDEX_FILE_MAX: u64 = 48 << 20;

fn text<'a>(request: &'a Value, key: &str) -> &'a str {
    request.get(key).and_then(Value::as_str).unwrap_or("")
}

fn option<'a>(request: &'a Value, key: &str) -> Option<&'a Value> {
    request.get("options").and_then(|options| options.get(key))
}

/// Where a paged walk starts: the cursor when there is one, else the address.
fn cursor_or_address(info: &ProgramInfo, request: &Value) -> Result<u64> {
    let cursor = text(request, "cursor");
    parse_address(info, if cursor.is_empty() { text(request, "address") } else { cursor })
}

/// An address of the default space: `rva:` adds the image base, `va:` and `0x` are dropped, the rest is a hexadecimal
/// offset. Anything Ghidra's `toAddr` would refuse is declined.
fn parse_address(info: &ProgramInfo, value: &str) -> Result<u64> {
    let value = value.trim();
    let hex = |digits: &str| -> Result<u64> {
        let digits = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")).unwrap_or(digits);
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::unsupported("address is not plain hexadecimal"));
        }
        u64::from_str_radix(digits, 16).map_err(|_| Error::unsupported("address too large"))
    };
    if let Some(rest) = value.strip_prefix("rva:") {
        return info.image_base.checked_add(hex(rest)?).ok_or_else(|| Error::unsupported("rva wraps the address space"));
    }
    hex(value.strip_prefix("va:").unwrap_or(value))
}

/// The checks every action shares, and the envelope the answer starts with.
fn head(info: &ProgramInfo, request: &Value) -> Result<(Map<String, Value>, usize)> {
    let action = text(request, "action");
    if !ACTIONS.contains(&action) {
        return Err(Error::unsupported(format!("action {action:?} needs the engine")));
    }
    let expected = text(request, "expected_sha256");
    if !expected.is_empty() && !expected.eq_ignore_ascii_case(&info.sha256) {
        return Err(Error::unsupported("the program hash differs from the target build (the engine refuses it with its own message)"));
    }
    let limit = request
        .get("limit")
        .and_then(Value::as_u64)
        .filter(|n| (1..=200).contains(n))
        .ok_or_else(|| Error::unsupported("limit outside 1..200"))? as usize;
    let mut out = Map::new();
    out.insert("id".into(), Value::String(text(request, "id").to_owned()));
    out.insert("program".into(), Value::String(info.name.clone()));
    out.insert("sha256".into(), Value::String(info.sha256.clone()));
    out.insert("image_base".into(), Value::String(format!("0x{}", address_text(info.image_base))));
    out.insert("address_kind".into(), Value::String("VA".into()));
    Ok((out, limit))
}

/// Answer `request` (the JSON of the engine's `query` command) for `program` when this plane can do it exactly.
///
/// This reads what it needs from `program`, which holds the tables it read whole; function rows are rebuilt on every call.
/// [`answer_in_project`] is the cached path.
///
/// # Errors
///
/// `Unsupported` for any action not in [`ACTIONS`], an expected hash that differs from the program's, a cursor the
/// engine would reject, or anything the program itself does not allow; `Failed` for unreadable files.
pub fn answer(program: &StaticProgram, request: &Value) -> Result<Value> {
    let (mut out, limit) = head(program.info(), request)?;
    let action = text(request, "action");
    if action == "data" {
        let address = cursor_or_address(program.info(), request)?;
        let table = option(request, "table").and_then(Value::as_bool).unwrap_or(false);
        let mut probe = Map::new();
        crate::data::data_answer(program, address, limit, table, &mut probe)?;
        if !table && probe.get("data") == Some(&Value::Null) {
            // The engine's own error text: the stored rows establish the same fact, so it is answered, not declined.
            out.insert(
                "error".into(),
                json!(
                    "java.lang.IllegalArgumentException: no defined data contains this address; table=true requests raw pointer candidates"
                ),
            );
            out.insert("error_kind".into(), json!("not_found"));
            out.insert("recoverable".into(), json!(true));
            out.insert("ok".into(), json!(false));
            return Ok(Value::Object(out));
        }
        if probe.get("data") == Some(&Value::Null) {
            probe.remove("data"); // the engine leaves null members out
        }
        out.extend(probe);
        out.insert("ok".into(), json!(true));
        return Ok(Value::Object(out));
    }
    if action == "orphans" {
        let cursor = text(request, "cursor");
        let from = if cursor.is_empty() { 0 } else { parse_address(program.info(), cursor)? };
        let referenced_only = option(request, "referenced_only").and_then(Value::as_bool).unwrap_or(false);
        crate::orphans::orphans_answer(program, limit, from, referenced_only, &mut out)?;
        out.insert("ok".into(), json!(true));
        return Ok(Value::Object(out));
    }
    if action == "scan" {
        let address = cursor_or_address(program.info(), request)?;
        let given = |key: &str| option(request, key).and_then(Value::as_str).unwrap_or("");
        let end = if given("end").is_empty() { None } else { Some(parse_address(program.info(), given("end"))?) };
        let filter = crate::scan::Filter::new(end, given("mnemonic"), given("operand"), given("regex"))?;
        crate::scan::scan_answer(program, address, limit, &filter, &mut out)?;
        out.insert("ok".into(), json!(true));
        return Ok(Value::Object(out));
    }
    if action == "blocks" {
        let address = parse_address(program.info(), text(request, "address"))?;
        index_allowed(program.located().stamp.len)?;
        let data = FunctionData::build(program)?;
        return blocks(program, &data, address, limit, out);
    }
    if action == "type" {
        let mut path = option(request, "path").and_then(Value::as_str).unwrap_or("").to_owned();
        if path.is_empty() {
            let address = parse_address(program.info(), text(request, "address"))?;
            let (datatype_id, start) = crate::data::defined_data_containing(program, address)?
                .ok_or_else(|| Error::unsupported("no defined data contains the address (the engine words that error)"))?;
            let types = program.facade().data_types().map_err(Error::from)?;
            path.clone_from(&types.get(datatype_id).ok_or_else(|| Error::unsupported("data row type missing"))?.path);
            out.insert("data_address".into(), Value::String(format!("0x{}", address_text(start))));
        }
        crate::types::type_detail(program.facade(), &path, limit, &mut out)?;
        out.insert("ok".into(), json!(true));
        return Ok(Value::Object(out));
    }
    if action == "types" {
        crate::types::types_list(program.facade(), text(request, "cursor"), text(request, "contains"), limit, &mut out)?;
        out.insert("ok".into(), json!(true));
        return Ok(Value::Object(out));
    }
    if action == "xrefs" {
        xrefs(program, request, limit, &mut out)?;
    } else {
        index_allowed(program.located().stamp.len)?;
        let data = FunctionData::build(program)?;
        function_actions(program.info(), &data, request, limit, &mut out)?;
    }
    out.insert("ok".into(), Value::Bool(true));
    Ok(Value::Object(out))
}

/// The blocks of the function that contains ADDRESS; the engine's answer carries the function row too.
fn blocks(program: &StaticProgram, data: &FunctionData, address: u64, limit: usize, mut out: Map<String, Value>) -> Result<Value> {
    let found =
        data.containing(address).ok_or_else(|| Error::unsupported("no function contains the address (the engine words that error)"))?;
    let row = found.row.as_ref().map_err(Clone::clone)?;
    crate::blocks::blocks_answer(program, address, limit, &mut out)?;
    out.insert("function".into(), row.to_value());
    out.insert("ok".into(), json!(true));
    Ok(Value::Object(out))
}

fn xrefs(program: &StaticProgram, request: &Value, limit: usize, out: &mut Map<String, Value>) -> Result<()> {
    let address = parse_address(program.info(), text(request, "address"))?;
    let cursor = text(request, "cursor");
    let skip = if cursor.is_empty() {
        0
    } else {
        let digits = cursor.strip_prefix("0x").unwrap_or(cursor);
        let n = u64::from_str_radix(digits, 16).map_err(|_| Error::unsupported("cursor is not hexadecimal"))?;
        if n > i64::MAX as u64 {
            return Err(Error::unsupported("cursor outside the supported row range"));
        }
        n as usize
    };
    let refs = program.xrefs_to(address)?;
    let page: Vec<&_> = refs.iter().skip(skip).take(limit).collect();
    let more = refs.len() > skip.saturating_add(page.len());
    let rows: Vec<Value> = page
        .iter()
        .map(|r| json!({"from": format!("0x{}", r.from_text()), "to": format!("0x{}", r.to_text()), "type": r.ref_type}))
        .collect();
    out.insert("references".into(), Value::Array(rows));
    out.insert("truncated".into(), Value::Bool(more));
    if more {
        out.insert("next_cursor".into(), Value::String(format!("0x{:x}", skip + page.len())));
    }
    Ok(())
}

/// Building the function rows reads the whole symbol and function tables once per program version; above this size
/// the first answer would take longer than the engine's, so the plane declines (rows already cached are served at
/// any size).
fn index_allowed(file_len: u64) -> Result<()> {
    if file_len > INDEX_FILE_MAX {
        return Err(Error::unsupported("program database too large to index here; the engine is faster"));
    }
    Ok(())
}

fn function_actions(info: &ProgramInfo, data: &FunctionData, request: &Value, limit: usize, out: &mut Map<String, Value>) -> Result<()> {
    if text(request, "action") == "function" { function(info, data, request, out) } else { functions(info, data, request, limit, out) }
}

/// `getFunctionContaining(address)`, or an error the engine words.
fn function(info: &ProgramInfo, data: &FunctionData, request: &Value, out: &mut Map<String, Value>) -> Result<()> {
    let address = parse_address(info, text(request, "address"))?;
    let found =
        data.containing(address).ok_or_else(|| Error::unsupported("no function contains the address (the engine words that error)"))?;
    let row = found.row.as_ref().map_err(Clone::clone)?;
    out.insert("function".into(), row.to_value());
    Ok(())
}

/// Entry order from the cursor, at most 2000 scanned and `limit` rows per page.
fn functions(info: &ProgramInfo, data: &FunctionData, request: &Value, limit: usize, out: &mut Map<String, Value>) -> Result<()> {
    let contains = text(request, "contains");
    if !contains.is_ascii() {
        return Err(Error::unsupported("non-ASCII filter (Java lower-cases with its own rules)"));
    }
    let cursor = text(request, "cursor");
    let from = if cursor.is_empty() { 0 } else { parse_address(info, cursor)? };
    let internal = data.rows();
    let start = internal.partition_point(|f| f.entry < from);
    let needle = contains.to_ascii_lowercase();
    let mut rows_out = Vec::new();
    let mut scanned = 0usize;
    let mut last = None;
    let mut at = start;
    while at < internal.len() && scanned < 2000 && rows_out.len() < limit {
        let f = &internal[at];
        last = Some(f.entry);
        scanned += 1;
        at += 1;
        let name = f.name.as_deref().ok_or_else(|| Error::unsupported("function without a computable name"))?;
        if !name.is_ascii() {
            return Err(Error::unsupported("non-ASCII function name"));
        }
        if name.to_ascii_lowercase().contains(&needle) {
            rows_out.push(f.row.as_ref().map_err(Clone::clone)?.to_value());
        }
    }
    let more = at < internal.len();
    out.insert("functions".into(), Value::Array(rows_out));
    out.insert("scanned".into(), json!(scanned));
    out.insert("truncated".into(), Value::Bool(more));
    if let (true, Some(last)) = (more, last) {
        out.insert("next_cursor".into(), Value::String(format!("0x{}", address_text(last + 1))));
    }
    Ok(())
}

/// Open `program` in `project` through the process-wide [`cache::global`] cache and [`answer`].
///
/// # Errors
///
/// As [`answer`]; `Failed` too when the files changed under the read.
pub fn answer_in_project(project: &Path, program: &str, request: &Value) -> Result<Value> {
    answer_in_project_with(cache::global(), project, program, request)
}

/// [`answer_in_project`] with a given cache.
///
/// # Errors
///
/// As [`answer_in_project`].
pub fn answer_in_project_with(cache: &Cache, project: &Path, program: &str, request: &Value) -> Result<Value> {
    // Refuse what no file can change before touching any.
    let action = text(request, "action");
    if !ACTIONS.contains(&action) {
        return Err(Error::unsupported(format!("action {action:?} needs the engine")));
    }
    // `answer` alone dispatches every other action; `function_actions` would answer a functions listing for it.
    if !matches!(action, "xrefs" | "function" | "functions") {
        // Rows the cache cannot hold are built for this call by `answer`.
        let held = if action == "blocks" { cache.functions(project, program, INDEX_FILE_MAX).ok() } else { None };
        let opened = cache.open(project, program)?;
        let answered = match held.filter(|(meta, _)| Arc::ptr_eq(meta, opened.meta())) {
            Some((meta, data)) => head(meta.info(), request).and_then(|(out, limit)| {
                let address = parse_address(meta.info(), text(request, "address"))?;
                blocks(&opened, &data, address, limit, out)
            }),
            None => answer(&opened, request),
        };
        cache.settle();
        let answered = answered?;
        if !opened.meta().unchanged() {
            return Err(Error::failed("the project files changed while they were read"));
        }
        return Ok(answered);
    }
    let (meta, mut out) = if action == "xrefs" {
        let opened = cache.open(project, program)?;
        let (mut out, limit) = head(opened.info(), request)?;
        xrefs(&opened, request, limit, &mut out)?;
        (Arc::clone(opened.meta()), out)
    } else {
        let (meta, data) = cache.functions(project, program, INDEX_FILE_MAX)?;
        let (mut out, limit) = head(meta.info(), request)?;
        function_actions(meta.info(), &data, request, limit, &mut out)?;
        (meta, out)
    };
    if !meta.unchanged() {
        return Err(Error::failed("the project files changed while they were read"));
    }
    out.insert("ok".into(), Value::Bool(true));
    Ok(Value::Object(out))
}
