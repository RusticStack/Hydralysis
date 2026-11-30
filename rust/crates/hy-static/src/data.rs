//! `data` rows: `RusticQuery.data` from the stored listing, symbols, references and memory.
//!
//! The answer is the defined data containing an address (with synthesized components — the
//! datatype's layout applied to memory, exactly as `DataDB` builds them), the labels at the
//! address and the references to and from it. When no defined data contains the address the
//! engine's error is a deterministic fact the plane answers with rather than declines.

use ghidra_progdb::{Address, DataType, DataTypeKind, DataTypes};
use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::program::{address_text, StaticProgram};

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// `DataType.getLength` rows: the stored size, dynamic types as -1 like Java.
fn length_of(t: &DataType) -> i32 {
    t.size.unwrap_or(-1)
}

fn uint_le(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for (i, b) in bytes.iter().enumerate().take(8) {
        v |= (*b as u64) << (8 * i);
    }
    v
}

/// `getDefaultValueRepresentation` for the scalar classes: unsigned values print hexadecimal
/// with the `h` suffix; the undefined widths zero-pad to their width while the named integer
/// classes print the minimal digits, uppercase. Pointers print lowercase without a suffix.
fn scalar_hex(value: u64, width_bytes: i32, padded: bool) -> String {
    if padded && width_bytes > 0 {
        format!("{:0width$X}h", value, width = (width_bytes as usize) * 2)
    } else {
        format!("{value:X}h")
    }
}

/// The value text of a defined scalar/pointer/string row, `Data.getDefaultValueRepresentation`.
/// Composites, arrays and enums render empty.
fn value_repr(
    program: &StaticProgram,
    types: &DataTypes,
    t: &DataType,
    offset: u64,
    length: i32,
) -> String {
    use DataTypeKind as K;
    if length <= 0 {
        return String::new();
    }
    let len = length as usize;
    match t.kind {
        K::Structure | K::Union | K::FunctionDefinition | K::Enum => return String::new(),
        K::Array => {
            // Arrays of char render as the quoted string when the content is printable.
            if let Some(base_id) = t.base {
                if let Some(bt) = types.get(base_id) {
                    if bt.name == "char" && t.elements.unwrap_or(0) > 0 {
                        return string_repr(program, offset, len, false);
                    }
                }
            }
            return String::new();
        }
        _ => {}
    }
    // Strings render their content quoted; char arrays render as quoted strings when printable.
    let class = t.class_name.as_deref().unwrap_or("");
    let base_name = t.name.split(['[', ' ']).next().unwrap_or(&t.name);
    if class.ends_with("StringDataType") || class.ends_with("UnicodeDataType") || t.name == "TerminatedCString" || t.name == "string" {
        return string_repr(program, offset, len, class.ends_with("UnicodeDataType"));
    }
    if t.name == "unicode" {
        return string_repr(program, offset, len, true);
    }
    let read_len = len.min(8).max(1);
    let Some(bytes) = program.read_bytes(offset, read_len).ok() else {
        return String::new();
    };
    if bytes.len() < read_len {
        return String::new();
    }
    let value = uint_le(&bytes);
    let _ = base_name;
    if t.kind == K::Pointer {
        let width = read_len * 2;
        let text = format!("{value:x}");
        return "0".repeat(width.saturating_sub(text.len())) + &text;
    }
    if t.name.starts_with("undefined") {
        return scalar_hex(value, length, true);
    }
    scalar_hex(value, length, false)
}

/// Read `len` bytes and render as a quoted string; unicode consumes two-byte units. Ghidra
/// escapes control characters and non-printables as \xx sequences.
fn string_repr(program: &StaticProgram, offset: u64, len: usize, unicode: bool) -> String {
    let read_len = if unicode { len.min(2048) } else { len.min(1024) };
    let Some(bytes) = program.read_bytes(offset, read_len.max(1)).ok() else {
        return String::new();
    };
    let mut content = String::new();
    if unicode {
        for pair in bytes.chunks_exact(2) {
            let c = u16::from_le_bytes([pair[0], pair[1]]);
            if c == 0 { break; }
            content.push_str(&escape_char(c as u32));
        }
        format!("u\"{content}\"")
    } else {
        for b in bytes.iter().copied() {
            if b == 0 { break; }
            content.push_str(&escape_char(b as u32));
        }
        format!("\"{content}\"")
    }
}

fn escape_char(c: u32) -> String {
    match c {
        32..=126 => char::from_u32(c).unwrap().to_string(),
        _ => format!("\\{c:02x}"),
    }
}

/// Characters allowed in ghidra label names: letters, digits, underscore, dot, dollar.
/// Whitespace becomes underscore; other invalid characters are dropped.
fn sanitize_label(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$') {
            out.push(c);
        } else if c.is_whitespace() {
            out.push('_');
        } else {
            out.push('_');
        }
    }
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    out.trim_matches('_').to_owned()
}

/// `RusticQuery.dataSummary` for a data row (top-level or synthesized component).
fn data_summary(
    program: &StaticProgram,
    types: &DataTypes,
    offset: u64,
    t: &DataType,
    field_name: &str,
    length_override: Option<i32>,
) -> Value {
    let length = length_override.unwrap_or_else(|| length_of(t));
    let value = if length <= 1024 {
        value_repr(program, types, t, offset, length)
    } else {
        "not materialized: defined value exceeds 1024 bytes".to_owned()
    };
    json!({
        "address": format!("0x{}", address_text(offset)),
        "type": clip(&t.path, 512),
        "length": length,
        "field": clip(field_name, 128),
        "value": clip(&value, 1024),
    })
}


/// Ghidra's on-demand default label for defined data with no stored symbol. The rules follow
/// the datatype classes' `getDefaultLabelPrefix`: composites use the type name verbatim,
/// integers the uppercased name, undefined DAT, strings their sanitized content, pointers the
/// resolved target. `None` where the class generates no label.
fn dynamic_label(
    program: &StaticProgram,
    types: &DataTypes,
    t: &DataType,
    offset: u64,
    length: i32,
) -> Option<String> {
    use DataTypeKind as K;
    let hexpart = format!("{offset:x}");
    let base_name = t.path.rsplit('/').next().unwrap_or(&t.name);
    // Type-specific class overrides seen in PE programs.
    if base_name == "PEx64_UnwindInfo" {
        return Some(format!("UNWIND_INFO_{hexpart}"));
    }
    match t.kind {
        K::Structure | K::Union | K::Enum | K::FunctionDefinition => Some(format!("{base_name}_{hexpart}")),
        K::Pointer => {
            let len = length.max(1) as usize;
            let bytes = program.read_bytes(offset, len.min(8)).ok()?;
            let target = uint_le(&bytes);
            // Resolve the target through symbols and functions; fall back to the hex value.
            let target_addr = program.space_address(target);
            let named = program
                .facade()
                .symbols_at(&target_addr)
                .iter()
                .find(|s| !s.name.is_empty())
                .map(|s| s.name.clone());
            let target_name = named.unwrap_or_else(|| format!("{target:x}"));
            Some(format!("PTR_{target_name}_{hexpart}"))
        }
        K::Array => Some(format!("{base_name}_{hexpart}")),
        _ => {
            let name = t.name.as_str();
            if name == "string" || name == "TerminatedCString" {
                let content = string_content(program, offset, length.max(1) as usize, false);
                let clean = sanitize_label(&content);
                if clean.is_empty() { None } else { Some(format!("s_{clean}_{hexpart}")) }
            } else if name == "unicode" {
                let content = string_content(program, offset, length.max(1) as usize, true);
                let clean = sanitize_label(&content);
                if clean.is_empty() { None } else { Some(format!("u_{clean}_{hexpart}")) }
            } else if name.starts_with("undefined") {
                Some(format!("DAT_{hexpart}"))
            } else if t.class_name.as_deref().map(|c| c.contains("Integer") || c.contains("Char")).unwrap_or(false)
                || matches!(name, "word" | "dword" | "qword" | "uint" | "int" | "long" | "ulong" | "short" | "ushort" | "byte" | "char" | "longlong" | "ulonglong")
            {
                Some(format!("{}_{hexpart}", name.to_uppercase()))
            } else {
                Some(format!("{base_name}_{hexpart}"))
            }
        }
    }
}

/// The raw string content at `offset` (without quotes), used for label generation.
fn string_content(program: &StaticProgram, offset: u64, len: usize, unicode: bool) -> String {
    let read_len = len.min(1024).max(1);
    let Ok(bytes) = program.read_bytes(offset, read_len) else {
        return String::new();
    };
    let mut content = String::new();
    if unicode {
        for pair in bytes.chunks_exact(2) {
            let c = u16::from_le_bytes([pair[0], pair[1]]);
            if c == 0 { break; }
            if (32..=126).contains(&(c as u32)) { content.push(c as u8 as char); }
        }
    } else {
        for b in bytes.iter().copied() {
            if b == 0 { break; }
            if (32..=126).contains(&b) { content.push(b as char); }
        }
    }
    content
}


/// The data row starting exactly at `address`, if any (rows are key-ordered).
fn containing_data_start(program: &StaticProgram, address: u64) -> Option<(i64, u64)> {
    let rows = program.db().data().ok()?;
    for row in &rows {
        let start = match &row.address {
            Address::Space { space, offset } if space == "ram" => *offset,
            _ => continue,
        };
        if start > address {
            break;
        }
        if start == address {
            return Some((row.datatype_id, start));
        }
    }
    None
}

/// `RusticQuery.data` for the request's address.
pub fn data_answer(
    program: &StaticProgram,
    address: u64,
    limit: usize,
    out: &mut serde_json::Map<String, Value>,
) -> Result<()> {
    out.insert("selected_address".into(), json!(format!("0x{}", address_text(address))));

    // Labels: the symbols at the address, `getName(true)` fully qualified, source, primary.
    let space_addr = program.space_address(address);
    let facade = program.facade();
    let symbols = facade.symbols_at(&space_addr);
    let mut labels = Vec::new();
    for sym in symbols.iter().take(64) {
        let name = facade.symbol_path(sym.id).unwrap_or_else(|| sym.name.clone());
        labels.push(json!({
            "name": clip(&name, 512),
            "source": sym.source.name(),
            "primary": sym.is_primary(),
        }));
    }
    // Ghidra adds the on-demand default label for defined data starting exactly here when no
    // stored symbol exists at the address.
    if labels.is_empty() {
        if let Some((datatype_id, start)) = containing_data_start(program, address) {
            let dtypes = facade.data_types().map_err(Error::from)?;
            if let Some(t) = dtypes.get(datatype_id) {
                if let Some(name) = dynamic_label(program, dtypes, t, start, t.size.unwrap_or(0)) {
                    labels.push(json!({"name": clip(&name, 512), "source": "DEFAULT", "primary": true}));
                }
            }
        }
    }
    out.insert("labels".into(), Value::Array(labels));
    out.insert("labels_truncated".into(), json!(symbols.len() > 64));

    // The defined data containing the address: rows are key-ordered by address; the containing
    // row starts at or before the address and ends after it.
    let rows = program.db().data().map_err(Error::from)?;
    let types = facade.data_types().map_err(Error::from)?;
    let mut containing = None;
    for row in &rows {
        let start = match &row.address {
            Address::Space { space, offset } if space == "ram" => *offset,
            _ => continue,
        };
        if start > address {
            break;
        }
        let length = types.get(row.datatype_id).and_then(|t| t.size).unwrap_or(0).max(0) as u64;
        if address == start || (length > 0 && address < start + length) {
            containing = Some((row.datatype_id, start));
            break;
        }
    }

    match containing {
        None => {
            // `IllegalArgumentException` in the engine; a deterministic fact of the stored rows.
            out.insert("data".into(), Value::Null);
        }
        Some((datatype_id, start)) => {
            let t = types.get(datatype_id).ok_or_else(|| Error::unsupported("data row type missing"))?;
            let mut summary = data_summary(program, types, start, t, "", None);
            let summary_obj = summary.as_object_mut().expect("object");
            summary_obj.insert("offset_into_data".into(), json!(address - start));
            let mut fields = Vec::new();
            let mut total_components = 0usize;
            match t.kind {
                DataTypeKind::Structure | DataTypeKind::Union => {
                    let comps = types.components(t.id);
                    total_components = comps.len();
                    for c in comps.iter().take(limit.min(64)) {
                        if let Some(ct) = types.get(c.datatype_id) {
                            let offset = if t.kind == DataTypeKind::Union { start } else { start + c.offset as u64 };
                            fields.push(data_summary(program, types, offset, ct, c.name.as_deref().unwrap_or(""), Some(c.length)));
                        }
                    }
                }
                DataTypeKind::Array => {
                    if let (Some(base_id), Some(n)) = (t.base, t.elements) {
                        if let Some(bt) = types.get(base_id) {
                            let stride = bt.size.unwrap_or(0).max(0) as u64;
                            total_components = n.max(0) as usize;
                            if stride > 0 {
                                for i in 0..(n.max(0) as usize).min(limit.min(64)) {
                                    fields.push(data_summary(program, types, start + stride * i as u64, bt, "", bt.size));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            summary_obj.insert("components".into(), Value::Array(fields));
            summary_obj.insert("components_truncated".into(), json!(total_components > limit.min(64)));
            out.insert("data".into(), summary);
        }
    }

    // References to and from the address.
    let incoming_all = program.xrefs_to(address)?;
    let mut incoming = Vec::new();
    for r in incoming_all.iter().take(limit) {
        incoming.push(json!({"from": format!("0x{}", r.from_text()), "type": r.ref_type}));
    }
    let outgoing_all = program.xrefs_from(address)?;
    let mut outgoing = Vec::new();
    for r in outgoing_all.iter().take(limit) {
        outgoing.push(json!({"to": format!("0x{}", r.to_text()), "type": r.ref_type}));
    }
    out.insert("references_to".into(), Value::Array(incoming));
    out.insert("references_from".into(), Value::Array(outgoing));
    out.insert("references_truncated".into(), json!(incoming_all.len() > limit || outgoing_all.len() > limit));
    out.insert(
        "provenance".into(),
        json!("saved Ghidra data, references and initialized memory; consecutive raw words are pointer candidates, not proof of vtable extent or runtime objects"),
    );
    Ok(())
}
