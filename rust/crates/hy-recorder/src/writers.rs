//! `RuntimeRunner._layout`, `_snapshot_layouts` and `_writers`: what a runtime call asks the target's saved analysis.
//!
//! The analysis is the host's ([`Analysis`]): this crate does not know how a query is answered. A runner with none gives `NotNative`
//! for these calls, and only for these.

use crate::error::{Result, RunnerError};
use crate::pe::PROBE_SPAN;
use crate::py;
use crate::runner::Runner;
use hy_pe::Image;
use hy_store::config::{py_repr, py_str, py_truthy};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

/// A target's saved analysis, as a runtime call reads it.
pub trait Analysis: Send + Sync {
    /// `json.loads(QueryRunner(resolved(settings)).query(target, action, address, limit=limit, options=options))`.
    ///
    /// # Errors
    /// What the query raised. Kind `NotNative` ends the runtime call with nothing left behind.
    fn query(&self, target: &str, action: &str, address: &str, limit: i64, options: &Map<String, Value>) -> Result<Value>;

    /// `_layout_source`: the view and revision of a layout, or what kept them from being read. Never fails.
    fn layout_source(&self, target: &str, view: &str) -> Value;
}

fn store_operand() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| Regex::new(r"\[([A-Za-z][A-Za-z0-9]*)\s*\+\s*0x([0-9a-fA-F]+)\]").expect("the pattern is valid"))
}

fn hex_of(value: i64) -> String {
    if value < 0 { format!("-{:#x}", value.unsigned_abs()) } else { format!("{value:#x}") }
}

/// `int(str(value), 16)`.
fn int_16(value: &Value) -> Result<i64> {
    let shown = py_str(value);
    let digits = shown.trim();
    let digits = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")).unwrap_or(digits);
    i64::from_str_radix(digits, 16)
        .map_err(|_| RunnerError::value(format!("invalid literal for int() with base 16: {}", py_repr(&json!(shown)))))
}

fn prefix(text: &str, characters: usize) -> String {
    text.chars().take(characters).collect()
}

fn missing_key(key: &str) -> RunnerError {
    RunnerError::new("KeyError", format!("'{key}'"))
}

fn image_error(error: impl std::fmt::Display) -> RunnerError {
    RunnerError::value(error.to_string())
}

/// `image.read_rva(rva, _PROBE_SPAN).hex(" ").upper()`.
fn expected_bytes(image: &Image, rva: i64) -> Result<String> {
    let bytes = image.read_rva(rva, PROBE_SPAN as i64).map_err(image_error)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(" "))
}

/// Where a store's base register, or a call's argument, can be read.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    Register(String),
    Stack(i64),
    Fixed(i64),
}

impl Source {
    fn listed(&self) -> Value {
        match self {
            Source::Register(name) => json!(["reg", name]),
            Source::Stack(index) => json!(["stack", index]),
            Source::Fixed(address) => json!(["static", address]),
        }
    }

    fn capture(&self) -> Option<Value> {
        match self {
            Source::Register(name) => Some(json!({"reg": name, "as": "pointer", "label": name})),
            Source::Stack(index) => {
                Some(json!({"reg": "esp", "deref": [4 * index], "as": "hex", "size": 1, "label": format!("stack argument {index}")}))
            }
            Source::Fixed(_) => None,
        }
    }
}

/// `_FAMILY`.
fn family(register: &str) -> &'static [&'static str] {
    match register {
        "rcx" => &["RCX", "ECX"],
        "rdx" => &["RDX", "EDX"],
        "r8" => &["R8", "R8D"],
        "r9" => &["R9", "R9D"],
        _ => &[],
    }
}

/// `_PRESERVED`.
const PRESERVED_64: [&str; 8] = ["RBX", "RBP", "RSI", "RDI", "R12", "R13", "R14", "R15"];
const PRESERVED_32: [&str; 4] = ["EBX", "EBP", "ESI", "EDI"];

fn field<'row>(row: &'row Value, key: &str) -> Result<&'row str> {
    row.get(key).and_then(Value::as_str).ok_or_else(|| missing_key(key))
}

fn address_of(row: &Value) -> Result<i64> {
    int_16(row.get("address").ok_or_else(|| missing_key("address"))?)
}

/// The rows of LISTING before and after CALL, in order.
fn around(listing: &[Value], call: i64) -> Result<(Vec<&Value>, Vec<&Value>)> {
    let mut before = Vec::new();
    let mut after = Vec::new();
    for row in listing {
        let address = address_of(row)?;
        if address < call {
            before.push(row);
        } else if address > call {
            after.push(row);
        }
    }
    Ok((before, after))
}

/// The last twelve of ROWS, newest first (`reversed(before[-12:])`).
fn newest<'rows, 'row>(rows: &'rows [&'row Value]) -> impl Iterator<Item = &'row Value> + 'rows {
    rows[rows.len().saturating_sub(12)..].iter().rev().copied()
}

/// `_argument_at_return`: how the call's argument is still known once the call has returned, from the listing.
fn argument_at_return(listing: &[Value], call: i64, source: &Source, bits: u32) -> Result<Option<Source>> {
    let (before, after) = around(listing, call)?;
    match source {
        Source::Register(name) if bits == 64 => {
            let wanted = family(name);
            for row in newest(&before) {
                let operands = field(row, "operands")?;
                let (first, second) = operands.split_once(',').map_or((operands, None), |(first, rest)| (first, Some(rest)));
                let first = first.trim().to_uppercase();
                let second = second.map(str::trim);
                if !wanted.contains(&first.as_str()) {
                    continue;
                }
                let mnemonic = field(row, "mnemonic")?;
                if mnemonic == "LEA" {
                    return Ok(second.and_then(fixed_operand).map(Source::Fixed));
                }
                if let Some(copied) = second.filter(|text| mnemonic == "MOV" && PRESERVED_64.contains(&text.to_uppercase().as_str())) {
                    return Ok(Some(Source::Register(copied.to_lowercase())));
                }
                return Ok(None);
            }
            Ok(None)
        }
        Source::Stack(index) if bits == 32 => {
            let mut pushes = Vec::new();
            for row in newest(&before) {
                if field(row, "mnemonic")? == "PUSH" {
                    pushes.push(field(row, "operands")?.trim());
                }
            }
            let pushed = usize::try_from(*index).ok().and_then(|index| pushes.get(index)).copied();
            if let Some(text) = pushed.and_then(|text| text.strip_prefix("0x").map(|digits| (text, digits)))
                && !text.1.is_empty()
                && text.1.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Ok(Some(Source::Fixed(int_16(&json!(text.0))?)));
            }
            if let Some(next) = after.first()
                && field(next, "mnemonic")? == "ADD"
                && field(next, "operands")?.to_uppercase().starts_with("ESP")
            {
                return Ok(Some(Source::Stack(*index)));
            }
            Ok(pushed.filter(|text| PRESERVED_32.contains(&text.to_uppercase().as_str())).map(|text| Source::Register(text.to_lowercase())))
        }
        _ => Ok(None),
    }
}

/// The address in `[0x...]`, whole.
fn fixed_operand(text: &str) -> Option<i64> {
    let inner = text.strip_prefix('[')?.strip_suffix(']')?;
    let digits = inner.strip_prefix("0x")?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    i64::from_str_radix(digits, 16).ok()
}

/// `mov <base>, dword ptr [esp + n]`: n.
fn loaded_from_stack(text: &str, base: &str) -> Option<i64> {
    let rest = text.strip_prefix("mov ")?.strip_prefix(base)?.strip_prefix(", dword ptr [esp")?.strip_suffix(']')?;
    if rest.is_empty() {
        return Some(0);
    }
    let number = rest.strip_prefix(" + ")?;
    match number.strip_prefix("0x") {
        Some(digits) if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit()) => i64::from_str_radix(digits, 16).ok(),
        Some(_) => None,
        None if !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()) => number.parse().ok(),
        None => None,
    }
}

/// `_base_argument`: how a caller passes the store's base register, if the function has not changed it.
fn base_argument(image: &Image, entry_rva: i64, site_rva: i64, base: &str) -> Result<Option<Source>> {
    let decoder = hy_disasm::Decoder::new(image.bits).map_err(image_error)?;
    let code = image.read_rva(entry_rva, site_rva - entry_rva).map_err(image_error)?;
    let wide = image.bits == 64;
    let mut depth = 0_i64;
    let mut source = None;
    for (instruction, written) in decoder.decode_with_writes(code, entry_rva as u64).map_err(image_error)? {
        if instruction.address as i64 >= site_rva {
            break;
        }
        let writes = |name: &str| written.iter().any(|register| register == name);
        if writes(base) {
            if wide || source.is_some() {
                return Ok(None);
            }
            let text = format!("{} {}", instruction.mnemonic, instruction.op_str);
            let Some(at) = loaded_from_stack(&text, base) else {
                return Ok(None);
            };
            source = Some(Source::Stack((at + depth - 4).div_euclid(4)));
            continue;
        }
        if !wide {
            match instruction.mnemonic.as_str() {
                "push" => depth -= 4,
                "pop" => depth += 4,
                _ if writes("esp") => return Ok(source),
                _ => {}
            }
        }
    }
    if let Some(found) = source {
        return Ok(match found {
            Source::Stack(index) if index < 0 => None,
            other => Some(other),
        });
    }
    let argument = if wide { ["rcx", "rdx", "r8", "r9"].contains(&base) } else { base == "ecx" };
    Ok(argument.then(|| Source::Register(base.to_string())))
}

/// `QueryRunner.query(target, "xrefs", ...)` of each byte a probe at ADDRESS would overwrite: where a jump lands inside them.
fn landings(analysis: &dyn Analysis, target: &str, address: i64) -> Result<Vec<Value>> {
    let mut found = Vec::new();
    for inside in 1..PROBE_SPAN as i64 {
        let answer = analysis.query(target, "xrefs", &hex_of(address + inside), 5, &Map::new())?;
        for reference in answer.get("references").and_then(Value::as_array).into_iter().flatten() {
            found.push(reference.get("from").cloned().unwrap_or(Value::Null));
        }
    }
    Ok(found)
}

fn first_four(rows: &[Value]) -> String {
    py_repr(&Value::Array(rows.iter().take(4).cloned().collect()))
}

/// The session a `writers` call drives.
pub(crate) struct Driven<'call> {
    pub session: &'call str,
    pub token: &'call str,
    pub owner: &'call Map<String, Value>,
    pub digest: String,
}

/// `_layout`: a type from a target's saved analysis, as a read layout. Takes `type`, `target` and `view` out of ARGS.
pub(crate) fn layout(analysis: &dyn Analysis, args: &mut Map<String, Value>) -> Result<Map<String, Value>> {
    let name = args.remove("type").map_or_else(|| "None".to_string(), |given| py_str(&given));
    let target = args.remove("target").filter(py_truthy).map_or_else(String::new, |given| py_str(&given));
    let view = args.remove("view").unwrap_or_else(|| json!(""));
    if target.is_empty() {
        return Err(RunnerError::value("read with type needs options.target: the analysis target that defines the type"));
    }
    let selecting = py_truthy(&view);
    let options_for = |path: &str| {
        let mut options = Map::new();
        options.insert("path".into(), json!(path));
        if selecting {
            options.insert("view".into(), view.clone());
        }
        options
    };
    let answer = analysis.query(&target, "type", "", 200, &options_for(&name))?;
    let described = answer.get("type").ok_or_else(|| missing_key("type"))?;
    let mut rows = Vec::new();
    let mut enums: Map<String, Value> = Map::new();
    for field in described.get("fields").and_then(Value::as_array).into_iter().flatten() {
        let offset = field.get("offset").ok_or_else(|| missing_key("offset"))?;
        let name = match field.get("field").filter(|given| py_truthy(given)) {
            Some(given) => given.clone(),
            None => json!(format!("field_{:x}", py::int(offset)?)),
        };
        let length = field.get("length").cloned().unwrap_or(Value::Null);
        let shown = field.get("name").cloned().unwrap_or_else(|| json!(""));
        let mut row = Map::new();
        row.insert("name".into(), name);
        row.insert("offset".into(), offset.clone());
        row.insert("type".into(), shown.clone());
        row.insert("size".into(), length.clone());
        // An enum reads as its unsigned value plus the member name (a few per type; each is one query).
        let width = length.as_i64().filter(|width| [1, 2, 4, 8].contains(width));
        if let Some(width) = width.filter(|_| field.get("kind").and_then(Value::as_str) == Some("EnumDB") && enums.len() < 32) {
            let path = field.get("path").ok_or_else(|| missing_key("path"))?;
            let key = py_str(path);
            if !enums.contains_key(&key) {
                let found = analysis.query(&target, "type", "", 200, &options_for(&key))?;
                let mut names = Map::new();
                for item in found.pointer("/type/values").and_then(Value::as_array).into_iter().flatten() {
                    let value = py::int_base0(&json!(py_str(item.get("value").ok_or_else(|| missing_key("value"))?)))?;
                    names.insert(value.to_string(), item.get("name").cloned().ok_or_else(|| missing_key("name"))?);
                }
                enums.insert(key.clone(), Value::Object(names));
            }
            row.insert("enum".into(), shown);
            row.insert("type".into(), json!(format!("u{}", 8 * width)));
            row.insert("names".into(), enums[&key].clone());
        }
        rows.push(Value::Object(row));
    }
    if rows.is_empty() {
        return Err(RunnerError::value(format!("type {name} has no fields to read")));
    }
    let size = match args.get("size").filter(|given| py_truthy(given)).or_else(|| described.get("length").filter(|given| py_truthy(given)))
    {
        Some(given) => py::int(given)?,
        None => 0,
    };
    let mut out = Map::new();
    out.insert("layout".into(), Value::Array(rows));
    out.insert("size".into(), json!(size.clamp(1, 4096)));
    out.insert("type_name".into(), described.get("path").cloned().unwrap_or(Value::Null));
    out.insert("layout_source".into(), analysis.layout_source(&target, if selecting { view.as_str().unwrap_or_default() } else { "" }));
    Ok(out)
}

/// `_snapshot_layouts`: regions of a snapshot may name a type; each is resolved like a typed read.
pub(crate) fn snapshot_layouts(analysis: &dyn Analysis, args: &mut Map<String, Value>) -> Result<()> {
    let Some(Value::Array(regions)) = args.get("regions") else {
        return Ok(());
    };
    let mut rows = Vec::with_capacity(regions.len());
    for region in regions {
        let mut row = region.clone();
        if let Some(fields) = row.as_object_mut().filter(|fields| fields.contains_key("type")) {
            let mut resolved = layout(analysis, fields)?;
            for key in ["layout", "type_name", "layout_source"] {
                fields.insert(key.into(), resolved.remove(key).unwrap_or(Value::Null));
            }
            if !fields.contains_key("size") {
                fields.insert("size".into(), resolved.remove("size").unwrap_or(Value::Null));
            }
            fields.remove("view");
        }
        rows.push(row);
    }
    args.insert("regions".into(), Value::Array(rows));
    Ok(())
}

/// `_writers`: which static store sites write one live object's field during a window. Every probe it placed is unloaded, however it ends.
pub(crate) fn writers(runner: &Runner, analysis: &dyn Analysis, driven: &Driven<'_>, args: &Map<String, Value>) -> Result<Value> {
    let mut probes = Probes::default();
    let primary = collect(runner, analysis, driven, args, &mut probes);
    let mut failures = Vec::new();
    for (hook, _) in &probes.placed {
        let mut unload = Map::new();
        unload.insert("session".into(), json!(driven.session));
        unload.insert("owner".into(), json!(driven.token));
        unload.insert("hook_id".into(), json!(hook));
        if let Err(failure) = runner.call("unload", &unload) {
            failures.push((hook.clone(), failure));
        }
    }
    if failures.is_empty() {
        return primary;
    }
    let detail: Vec<String> = failures.iter().map(|(hook, failure)| format!("{hook}: {}: {}", failure.kind, failure.message)).collect();
    let mut message =
        format!("writer probe cleanup failed ({}); inspect the session and retry unloading the listed probes", detail.join("; "));
    let mut permission = failures.iter().any(|(_, failure)| failure.kind == "PermissionError");
    if let Err(first) = &primary {
        message = format!("{}: {}; {message}", first.kind, first.message);
        permission |= first.kind == "PermissionError";
    }
    Err(RunnerError::new(if permission { "PermissionError" } else { "RuntimeError" }, message))
}

/// The probes in place: hook id and the report row each one counts for.
#[derive(Default)]
struct Probes {
    placed: Vec<(String, usize)>,
}

impl Probes {
    fn row(&self, hook: &str) -> Option<usize> {
        self.placed.iter().find(|(placed, _)| placed == hook).map(|(_, row)| *row)
    }
}

fn observe(runner: &Runner, driven: &Driven<'_>, module: &str, rva: i64, image: &Image, capture: Option<Value>) -> Result<String> {
    let mut request = Map::new();
    request.insert("session".into(), json!(driven.session));
    request.insert("owner".into(), json!(driven.token));
    request.insert("module".into(), json!(module));
    request.insert("rva".into(), json!(hex_of(rva)));
    request.insert("sha256".into(), json!(driven.digest));
    request.insert("expect".into(), json!(expected_bytes(image, rva)?));
    request.insert("limit".into(), json!(200));
    request.insert("instruction".into(), json!(true));
    if let Some(capture) = capture {
        request.insert("capture".into(), json!([capture]));
    }
    let hook = runner.call("observe", &request)?;
    hook.get("hook_id").map(py_str).ok_or_else(|| missing_key("hook_id"))
}

fn object_of(entry: &mut Value) -> &mut Map<String, Value> {
    entry.as_object_mut().expect("a report row is an object")
}

/// `_collect_writers`.
fn collect(runner: &Runner, analysis: &dyn Analysis, driven: &Driven<'_>, args: &Map<String, Value>, probes: &mut Probes) -> Result<Value> {
    let rows = args.get("rows").and_then(Value::as_array).filter(|rows| (1..=32).contains(&rows.len()));
    let Some(rows) = rows else {
        return Err(RunnerError::value("writers needs rows: 1..32 store sites from ghidra_query action=writes"));
    };
    let target = args.get("target").filter(|given| py_truthy(given)).map_or_else(String::new, py_str);
    if target.is_empty() {
        return Err(RunnerError::value("writers needs target: the analysis target, to check each site before probing it"));
    }
    let number = |key: &str| py::int_base0(&json!(args.get(key).map_or_else(|| "None".to_string(), py_str)));
    let (Ok(offset), Ok(object)) = (number("offset"), number("object")) else {
        return Err(RunnerError::value("writers needs object (the live object's address) and offset (the field's)"));
    };
    let size = py::int_or(args, "size", 4)?;
    let window = py::float_or(args, "window_s", 5.0)?;
    if !(1..=64).contains(&size) || !(1.0..=60.0).contains(&window) {
        return Err(RunnerError::value("writers size is 1..64 and window_s 1..60"));
    }
    let exe = driven.owner.get("exe").and_then(Value::as_str).unwrap_or_default();
    let image = Image::open(exe).map_err(image_error)?;
    let base = i64::try_from(image.base).map_err(image_error)?;
    let module = Path::new(exe).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let mut report: Vec<Value> = Vec::new();
    for row in rows {
        let given = |key: &str| row.get(key).filter(|given| py_truthy(given));
        let site = match given("site") {
            Some(site) => int_16(site)?,
            None => base + int_16(row.get("rva").unwrap_or(&Value::Null))?,
        };
        let rva = site - base;
        let instruction = prefix(&row.get("instruction").map_or_else(String::new, py_str), 256);
        let mut entry = json!({"site": hex_of(site), "rva": hex_of(rva), "instruction": instruction});
        let operand = store_operand().captures(&instruction);
        let Some(operand) = operand.filter(|found| i64::from_str_radix(&found[2], 16).ok() == Some(offset)) else {
            object_of(&mut entry).insert("probed".into(), json!(false));
            object_of(&mut entry).insert("reason".into(), json!("no [register + offset] store operand at this offset"));
            report.push(entry);
            continue;
        };
        let register = operand[1].to_lowercase();
        let landing = landings(analysis, &target, site)?;
        if !landing.is_empty() {
            object_of(&mut entry).insert("probed".into(), json!(false));
            object_of(&mut entry)
                .insert("reason".into(), json!(format!("a jump lands inside the bytes a probe would overwrite: {}", first_four(&landing))));
            report.push(entry);
            continue;
        }
        let capture = json!({"reg": register, "as": "pointer", "label": register});
        let refused = match observe(runner, driven, &module, rva, &image, Some(capture)) {
            Ok(hook) => {
                probes.placed.push((hook, report.len()));
                let fields = object_of(&mut entry);
                fields.insert("probed".into(), json!(true));
                fields.insert("via".into(), json!("site"));
                fields.insert("base".into(), json!(register));
                fields.insert("calls".into(), json!(0));
                fields.insert("wrote".into(), json!(0));
                fields.insert("other_objects".into(), json!([]));
                report.push(entry);
                continue;
            }
            Err(failure) if failure.kind == "ValueError" => prefix(&failure.message, 300),
            Err(failure) => return Err(failure),
        };
        // Too little room for a probe (a short setter ends right after its store): when the base register is still one of the
        // function's arguments, probe its direct call sites and capture that argument before the call.
        let function = analysis.query(&target, "function", &hex_of(site), 1, &Map::new())?;
        let entry_va = function.pointer("/function/address").ok_or_else(|| missing_key("function"))?;
        let entry_va = int_16(entry_va)?;
        let source = base_argument(&image, entry_va - base, rva, &register)?;
        let mut calls = Vec::new();
        if source.is_some() {
            let callers = analysis.query(&target, "xrefs", &hex_of(entry_va), 32, &Map::new())?;
            for reference in callers.get("references").and_then(Value::as_array).into_iter().flatten() {
                if reference.get("type").map_or_else(String::new, py_str).contains("CALL") {
                    calls.push(int_16(reference.get("from").ok_or_else(|| missing_key("from"))?)?);
                }
            }
        }
        let Some(source) = source.filter(|_| !calls.is_empty()) else {
            let why = if calls.is_empty() && base_argument(&image, entry_va - base, rva, &register)?.is_some() {
                "; no direct call sites in the analysis"
            } else {
                "; its base register is not an argument at the store"
            };
            object_of(&mut entry).insert("probed".into(), json!(false));
            object_of(&mut entry).insert("reason".into(), json!(format!("{refused}{why}")));
            report.push(entry);
            continue;
        };
        let (kind, shown) = match &source {
            Source::Register(name) => ("reg", name.clone()),
            Source::Stack(index) => ("stack", index.to_string()),
            Source::Fixed(address) => ("static", address.to_string()),
        };
        let note = format!(
            "the store's own bytes cannot hold a probe ({}); the function receives the base as {kind} {shown}, so each call is counted where it returns, with the object it was given: a conditional store may not run on every call",
            prefix(&refused, 120)
        );
        {
            let fields = object_of(&mut entry);
            fields.insert("probed".into(), json!(false));
            fields.insert("via".into(), json!("call_site"));
            fields.insert("base".into(), json!(register));
            fields.insert("argument".into(), source.listed());
            fields.insert("calls".into(), json!(0));
            fields.insert("wrote".into(), json!(0));
            fields.insert("other_objects".into(), json!([]));
            fields.insert("call_sites".into(), json!([]));
            fields.insert("note".into(), json!(note));
        }
        for &call in calls.iter().take(8) {
            // Never probe the call itself (see the worker's call-in-span refusal): probe the instruction it returns to, where the
            // argument is still known.
            let mut scan = Map::new();
            scan.insert("end".into(), json!(hex_of(call + 0x10)));
            let answer = analysis.query(&target, "scan", &hex_of(call - 0x40), 64, &scan)?;
            let listing = answer.get("instructions").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            let known = argument_at_return(listing, call, &source, image.bits)?;
            let (_, after) = around(listing, call)?;
            let (Some(known), Some(next)) = (known, after.first()) else {
                continue;
            };
            let back = address_of(next)?;
            if !landings(analysis, &target, back)?.is_empty() {
                continue;
            }
            let hook = match observe(runner, driven, &module, back - base, &image, known.capture()) {
                Ok(hook) => hook,
                Err(failure) if failure.kind == "ValueError" => continue,
                Err(failure) => return Err(failure),
            };
            probes.placed.push((hook.clone(), report.len()));
            let fields = object_of(&mut entry);
            let returns = fields.entry("returns").or_insert_with(|| json!({}));
            returns.as_object_mut().expect("returns is an object").insert(hook, known.listed());
            let sites = fields.get_mut("call_sites").and_then(Value::as_array_mut).expect("call_sites is a list");
            sites.push(json!({"call": hex_of(call), "probed_at": hex_of(back), "argument": known.listed()}));
        }
        let fields = object_of(&mut entry);
        let probed = fields.get("call_sites").and_then(Value::as_array).is_some_and(|sites| !sites.is_empty());
        fields.insert("probed".into(), json!(probed));
        if !probed {
            fields.insert("reason".into(), json!(format!("{refused}; none of its call sites could hold a probe either")));
        }
        report.push(entry);
    }
    count(runner, driven, probes, &mut report, &Counting { base, offset, object, size, window, module: &module })?;
    let hits: Vec<Value> = report.iter().filter(|entry| entry.get("wrote").is_some_and(py_truthy)).cloned().collect();
    Ok(json!({"object": hex_of(object), "offset": hex_of(offset), "size": size, "window_s": window, "writers": hits, "sites": report,
              "coverage": "the given static sites only (ghidra_query action=writes and what it does not cover: computed offsets, block copies, stores outside analysed code); a site counts as a writer when a probed call's base register plus the displacement addressed the field during the window. Up to 200 calls are recorded per site."}))
}

struct Counting<'call> {
    base: i64,
    offset: i64,
    object: i64,
    size: i64,
    window: f64,
    module: &'call str,
}

fn status_of(runner: &Runner, session: &str, after: Option<&Value>, limit: i64) -> Result<Value> {
    let mut request = Map::new();
    request.insert("session".into(), json!(session));
    if let Some(after) = after {
        request.insert("after".into(), after.clone());
    }
    request.insert("limit".into(), json!(limit));
    runner.call("status", &request)
}

/// Waits out the window, then counts each probed call against the object.
fn count(runner: &Runner, driven: &Driven<'_>, probes: &Probes, report: &mut [Value], counting: &Counting<'_>) -> Result<()> {
    // Count only calls after the probes were in place: start at the session's latest event.
    let mut cursor = if probes.placed.is_empty() {
        json!(0)
    } else {
        let status = status_of(runner, driven.session, None, 1)?;
        json!(status.get("last_sequence").map_or(Ok(0), py::int)?)
    };
    // Where the module is loaded, for a fixed address the analysis gave as a VA.
    let mut modules = Map::new();
    modules.insert("session".into(), json!(driven.session));
    modules.insert("limit".into(), json!(200));
    let listed = runner.call("modules", &modules)?;
    let wanted = counting.module.to_lowercase();
    let loaded = listed
        .get("modules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|row| row.get("name").and_then(Value::as_str).unwrap_or_default().to_lowercase() == wanted);
    let module_base = match loaded {
        Some(row) => int_16(row.get("base").ok_or_else(|| missing_key("base"))?)?,
        None => counting.base,
    };
    if probes.placed.is_empty() {
        return Ok(());
    }
    std::thread::sleep(Duration::from_secs_f64(counting.window));
    let first = counting.object + counting.offset;
    loop {
        let status = status_of(runner, driven.session, Some(&cursor), 200)?;
        for event in status.get("events").and_then(Value::as_array).into_iter().flatten() {
            let script = event.get("script").map_or_else(String::new, py_str);
            let Some(row) = probes.row(&script) else {
                continue;
            };
            let payload = event.pointer("/message/payload").cloned().unwrap_or(Value::Null);
            if payload.get("event").and_then(Value::as_str) != Some("enter") {
                continue;
            }
            let entry = object_of(&mut report[row]);
            bump(entry, "calls");
            let decoded = payload.get("decoded").and_then(Value::as_array).and_then(|rows| rows.first()).cloned().unwrap_or(Value::Null);
            let known = entry.get("returns").and_then(|returns| returns.get(&script)).cloned();
            let kind = known.as_ref().and_then(|known| known.get(0)).and_then(Value::as_str).unwrap_or_default();
            let value = match kind {
                "static" => {
                    let address = known.as_ref().and_then(|known| known.get(1)).map_or(Ok(0), py::int)?;
                    Some(json!(hex_of(address - counting.base + module_base)))
                }
                "stack" => decoded.get("pointer").cloned(),
                _ => decoded.get("value").cloned(),
            };
            let Some(text) = value.as_ref().and_then(Value::as_str) else {
                continue;
            };
            let address = int_16(&json!(text))? + counting.offset;
            if (first..first + counting.size).contains(&address) {
                bump(entry, "wrote");
            } else {
                let shown = json!(hex_of(address - counting.offset));
                let others = entry.get_mut("other_objects").and_then(Value::as_array_mut).expect("other_objects is a list");
                if others.len() < 4 && !others.contains(&shown) {
                    others.push(shown);
                }
            }
        }
        if let Some(next) = status.get("next_after") {
            cursor = next.clone();
        }
        if !status.get("truncated").is_some_and(py_truthy) {
            return Ok(());
        }
    }
}

fn bump(entry: &mut Map<String, Value>, key: &str) {
    let now = entry.get(key).and_then(Value::as_i64).unwrap_or(0);
    entry.insert(key.into(), json!(now + 1));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(address: &str, mnemonic: &str, operands: &str) -> Value {
        json!({"address": address, "mnemonic": mnemonic, "operands": operands})
    }

    // test_runtime: _argument_at_return
    #[test]
    fn an_x64_argument_from_a_fixed_address_or_a_preserved_register_is_known() {
        let listing = [row("0x100", "LEA", "RCX, [0x140002000]"), row("0x110", "CALL", "0x140001000"), row("0x115", "MOV", "EAX, 1")];
        let found = argument_at_return(&listing, 0x110, &Source::Register("rcx".into()), 64).unwrap();
        assert_eq!(found, Some(Source::Fixed(0x1_4000_2000)));
        let listing = [row("0x100", "MOV", "RCX, RBX"), row("0x110", "CALL", "0x140001000")];
        let found = argument_at_return(&listing, 0x110, &Source::Register("rcx".into()), 64).unwrap();
        assert_eq!(found, Some(Source::Register("rbx".into())));
        let listing = [row("0x100", "MOV", "RCX, RAX"), row("0x110", "CALL", "0x140001000")];
        assert_eq!(argument_at_return(&listing, 0x110, &Source::Register("rcx".into()), 64).unwrap(), None);
    }

    #[test]
    fn an_x86_argument_is_known_from_a_push_or_a_caller_that_cleans_up() {
        let listing = [row("0x100", "PUSH", "0x402000"), row("0x105", "CALL", "0x401000"), row("0x10a", "ADD", "ESP, 4")];
        assert_eq!(argument_at_return(&listing, 0x105, &Source::Stack(0), 32).unwrap(), Some(Source::Fixed(0x40_2000)));
        let listing = [row("0x100", "PUSH", "EAX"), row("0x105", "CALL", "0x401000"), row("0x10a", "ADD", "ESP, 4")];
        assert_eq!(argument_at_return(&listing, 0x105, &Source::Stack(0), 32).unwrap(), Some(Source::Stack(0)));
        let listing = [row("0x100", "PUSH", "ESI"), row("0x105", "CALL", "0x401000"), row("0x10a", "RET", "")];
        assert_eq!(argument_at_return(&listing, 0x105, &Source::Stack(0), 32).unwrap(), Some(Source::Register("esi".into())));
    }

    #[test]
    fn a_stack_load_names_its_offset() {
        assert_eq!(loaded_from_stack("mov ecx, dword ptr [esp + 0x8]", "ecx"), Some(8));
        assert_eq!(loaded_from_stack("mov ecx, dword ptr [esp + 12]", "ecx"), Some(12));
        assert_eq!(loaded_from_stack("mov ecx, dword ptr [esp]", "ecx"), Some(0));
        assert_eq!(loaded_from_stack("mov ecx, dword ptr [ebp + 8]", "ecx"), None);
    }

    #[test]
    fn a_store_operand_is_a_register_and_an_offset() {
        let found = store_operand().captures("MOV dword ptr [RCX + 0x8],EAX").unwrap();
        assert_eq!((&found[1], &found[2]), ("RCX", "8"));
        assert!(store_operand().captures("MOV dword ptr [RCX],EAX").is_none());
    }
}
