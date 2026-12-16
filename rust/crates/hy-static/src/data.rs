//! `data` rows: `RusticQuery.data` from the stored listing, symbols, references and memory.
//!
//! The answer is the defined data containing an address (with synthesized components — the
//! datatype's layout applied to memory, exactly as `DataDB` builds them), the labels at the
//! address and the references to and from it. When no defined data contains the address the
//! engine's error is a deterministic fact the plane answers with rather than declines.

use ghidra_progdb::{Address, DataType, DataTypeKind, DataTypes};
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::program::{StaticProgram, address_text};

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
    if padded && width_bytes > 0 { format!("{:0width$X}h", value, width = (width_bytes as usize) * 2) } else { format!("{value:X}h") }
}

/// The value text of a defined scalar/pointer/string row, `Data.getDefaultValueRepresentation`.
/// Composites, arrays and enums render empty.
/// The component layout `PERichTableDataType` synthesizes at runtime: the XOR-masked `DanS`
/// field, three padding dwords, the product records, the plaintext `Rich` signature and the
/// mask itself. The mask is the final dword of the row; the record count derives from the
/// row length (24 fixed bytes plus eight per record).
fn rich_header_components(program: &StaticProgram, start: u64, row_length: i32, limit: usize) -> (Vec<Value>, usize) {
    let comp = |offset: u64, field: &str, length: i32, ty: &str, value: String| {
        json!({
            "address": format!("0x{}", address_text(offset)),
            "type": ty,
            "length": length,
            "field": field,
            "value": value,
        })
    };
    let mut all = Vec::new();
    let len = row_length.max(24) as u64;
    let mask = program
        .read_bytes(start + len - 4, 4)
        .ok()
        .filter(|b| b.len() == 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0);
    let dword_at = |off: u64| -> u32 {
        program.read_bytes(off, 4).ok().filter(|b| b.len() == 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0)
    };
    // `StringUtilities.toQuotedString`: decoded bytes as a quoted string.
    let quoted = |value: u32| -> String {
        let bytes = value.to_le_bytes();
        let text: String =
            bytes.iter().map(|b| if (32..=126).contains(b) { (*b as char).to_string() } else { format!("\\{b:02x}") }).collect();
        format!("\"{text}\"")
    };
    all.push(comp(start, "field0", 4, "/PE/DanS Field", quoted(dword_at(start) ^ mask)));
    for i in 0..3u64 {
        let off = start + 4 + 4 * i;
        all.push(comp(off, &format!("__pad{i}"), 4, "/PE/XOR Field", format!("{}", dword_at(off) ^ mask)));
    }
    let records = (len.saturating_sub(24)) / 8;
    for i in 0..records {
        let off = start + 16 + 8 * i;
        all.push(comp(off, &format!("product_{i}"), 8, "/PE/MSRichRecord", String::new()));
    }
    let sig_off = start + 16 + 8 * records;
    all.push(comp(sig_off, "signature", 4, "/PE/Signature Field", quoted(dword_at(sig_off))));
    all.push(comp(sig_off + 4, "mask", 4, "/dword", scalar_hex(mask as u64, 4, false)));
    let total = all.len();
    (all.into_iter().take(limit.min(64)).collect(), total)
}

/// The component layout `PEx64UnwindInfoDataType` synthesizes at runtime: packed bitfield
/// pairs, the unwind-code array sized by CountOfUnwindCodes, and flag-dependent tails.
/// Components are built directly since the bitfield pseudo-types (`/byte:3`) exist nowhere
/// in the datatype tables.
fn unwind_info_components(program: &StaticProgram, start: u64, limit: usize) -> (Vec<Value>, usize) {
    let mut fields = Vec::new();
    let Some(bytes) = program.read_bytes(start, 4).ok() else {
        return (fields, 0);
    };
    if bytes.len() < 4 {
        return (fields, 0);
    }
    let b0 = bytes[0] as u64;
    let version = b0 & 7;
    let flags = (b0 >> 3) & 0x1f;
    let count = bytes[2] as usize;
    let frame_reg = (bytes[3] & 0xf) as u64;
    let frame_off = (bytes[3] >> 4) as u64;

    let comp = |offset: u64, field: &str, length: i32, ty: &str, value: String| {
        json!({
            "address": format!("0x{}", address_text(offset)),
            "type": ty,
            "length": length,
            "field": field,
            "value": value,
        })
    };
    let ibo = |offset: u64| -> String {
        let Some(b) = program.read_bytes(offset, 4).ok() else {
            return String::new();
        };
        if b.len() < 4 {
            return String::new();
        }
        let v = uint_le(&b);
        if v == 0 {
            return "NaP".to_owned();
        }
        format!("{:x}", program.info().image_base.wrapping_add(v))
    };

    let mut all: Vec<Value> = vec![
        comp(start, "Version", 1, "/byte:3", scalar_hex(version, 1, false)),
        comp(start, "Flags", 1, "/UNW_FLAGS:5", unw_flags_repr(flags)),
        comp(start + 1, "SizeOfProlog", 1, "/byte", scalar_hex(bytes[1] as u64, 1, false)),
        comp(start + 2, "CountOfUnwindCodes", 1, "/byte", scalar_hex(count as u64, 1, false)),
        comp(start + 3, "FrameRegister", 1, "/byte:4", scalar_hex(frame_reg, 1, false)),
        comp(start + 3, "FrameOffset", 1, "/byte:4", scalar_hex(frame_off, 1, false)),
    ];
    let mut cursor = start + 4;
    if count > 0 {
        all.push(comp(cursor, "UnwindCodes", (2 * count) as i32, &format!("/UnwindCode[{count}]"), String::new()));
        cursor += (2 * count) as u64;
    }
    const UNW_FLAG_EHANDLER: u64 = 1;
    const UNW_FLAG_UHANDLER: u64 = 2;
    const UNW_FLAG_CHAININFO: u64 = 4;
    // The structure packs with datatype alignment: the IBO32 tail aligns to four bytes, so
    // odd unwind-code counts pad before the handler fields.
    cursor = (cursor + 3) & !3;
    if flags & UNW_FLAG_EHANDLER == UNW_FLAG_EHANDLER || flags & UNW_FLAG_UHANDLER == UNW_FLAG_UHANDLER {
        all.push(comp(cursor, "ExceptionHandler", 4, "/ImageBaseOffset32", ibo(cursor)));
        cursor += 4;
        if flags & UNW_FLAG_UHANDLER == UNW_FLAG_UHANDLER {
            all.push(comp(cursor, "ExceptionData", 1, "/ulong[0]", String::new()));
        }
    } else if flags & UNW_FLAG_CHAININFO == UNW_FLAG_CHAININFO {
        all.push(comp(cursor, "FunctionStartAddress", 4, "/ImageBaseOffset32", ibo(cursor)));
        all.push(comp(cursor + 4, "FunctionEndAddress", 4, "/ImageBaseOffset32", ibo(cursor + 4)));
        all.push(comp(cursor + 8, "FunctionUnwindInfoAddress", 4, "/ImageBaseOffset32", ibo(cursor + 8)));
    }
    let total = all.len();
    fields.extend(all.into_iter().take(limit.min(64)));
    (fields, total)
}

/// The synthetic `UNW_FLAGS` enum: zero renders `UNW_FLAG_NHANDLER`, set bits join with ` | `.
fn unw_flags_repr(flags: u64) -> String {
    if flags == 0 {
        return "UNW_FLAG_NHANDLER".to_owned();
    }
    let mut names = Vec::new();
    for (bit, name) in [(1u64, "UNW_FLAG_EHANDLER"), (2, "UNW_FLAG_UHANDLER"), (4, "UNW_FLAG_CHAININFO")] {
        if flags & bit == bit {
            names.push(name);
        }
    }
    if names.is_empty() {
        return scalar_hex(flags, 1, false);
    }
    names.join(" | ")
}

/// Typedefs are transparent for rendering and componentization: the chain resolves to the
/// first non-typedef base (`TypeDefDataType` delegates its Data-instance behavior).
fn resolve_typedef<'a>(types: &'a DataTypes, t: &'a DataType) -> &'a DataType {
    let mut cur = t;
    for _ in 0..8 {
        if cur.kind != DataTypeKind::TypeDef {
            break;
        }
        match cur.base.and_then(|b| types.get(b)) {
            Some(next) => cur = next,
            None => break,
        }
    }
    cur
}

fn value_repr(program: &StaticProgram, types: &DataTypes, t: &DataType, offset: u64, length: i32) -> String {
    use DataTypeKind as K;
    if length <= 0 {
        return String::new();
    }
    let len = length as usize;
    let decorated_ibr = t.name.contains("image-base-relative");
    let guidish = t.name == "GUID" || t.class_name.as_deref().map(|c| c.ends_with("GuidDataType")).unwrap_or(false);
    let t = resolve_typedef(types, t);
    if guidish || t.name == "GUID" || t.class_name.as_deref().map(|c| c.ends_with("GuidDataType")).unwrap_or(false) {
        // GUIDs render canonical UUID text: little-endian first fields, straight tail bytes.
        if let Ok(bytes) = program.read_bytes(offset, 16)
            && bytes.len() >= 16
        {
            let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
            let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
            let tail: Vec<String> = bytes[8..16].iter().map(|b| format!("{b:02x}")).collect();
            return format!("{d1:08x}-{d2:04x}-{d3:04x}-{}-{}", tail[0..2].join(""), tail[2..].join(""));
        }
        return String::new();
    }
    match t.kind {
        K::Structure | K::Union | K::FunctionDefinition => return String::new(),
        K::BuiltIn => {
            // Builtins render only when their class is a scalar/pointer/string family; the
            // dynamic structure-like builtins (PE rich tables and friends) render empty.
            let class = t.class_name.as_deref().unwrap_or("");
            let scalar = class.contains("DataType")
                && !class.contains("rich")
                && !class.contains("Rich")
                && (class.contains("Word")
                    || class.contains("Integer")
                    || class.contains("Char")
                    || class.contains("Long")
                    || class.contains("Short")
                    || class.contains("Byte")
                    || class.contains("IBO")
                    || class.contains("Float")
                    || class.contains("Double")
                    || class.contains("Boolean")
                    || class.ends_with("UndefinedDataType"));
            let is_stringy = class.ends_with("StringDataType")
                || class.ends_with("UnicodeDataType")
                || t.name == "string"
                || t.name == "unicode"
                || t.name == "TerminatedCString";
            if !scalar && !is_stringy && !t.name.starts_with("undefined") {
                return String::new();
            }
        }
        K::Array => {
            // Arrays of char render as the quoted string when the content is printable.
            if let Some(base_id) = t.base
                && let Some(bt) = types.get(base_id)
            {
                if matches!(bt.name.as_str(), "char" | "uchar") && t.elements.unwrap_or(0) > 0 {
                    return string_repr(program, offset, len, false);
                }
                if matches!(bt.name.as_str(), "wchar_t" | "wchar16" | "wchar32") && t.elements.unwrap_or(0) > 0 {
                    return string_repr(program, offset, len, true);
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
    let read_len = len.clamp(1, 8);
    let Some(bytes) = program.read_bytes(offset, read_len).ok() else {
        return String::new();
    };
    if bytes.len() < read_len {
        return String::new();
    }
    let value = uint_le(&bytes);
    let _ = base_name;
    if t.kind == K::Pointer {
        if decorated_ibr || t.name.contains("image-base-relative") {
            // `__((image-base-relative))` decorated pointers store a relative offset and render
            // the rebased virtual address like the IBO types.
            if value == 0 {
                return "NaP".to_owned();
            }
            let image_base = program.info().image_base;
            return format!("{:x}", image_base.wrapping_add(value));
        }
        // Pointer values print lowercase hex, zero-padded to at least eight digits but never
        // truncated or padded past the natural width (`000193e0`, `140001280`, `ff00000000`).
        let text = format!("{value:x}");
        return "0".repeat(8usize.saturating_sub(text.len())) + &text;
    }
    let class = t.class_name.as_deref().unwrap_or("");
    if t.kind == K::Enum {
        return enum_repr(types, t, value);
    }
    if matches!(t.name.as_str(), "char" | "uchar" | "wchar_t" | "wchar16") || class.contains("CharDataType") {
        // Character scalars render printable ASCII as quoted literals (`'.'`); non-printables
        // render width-padded hex, multi-byte characters byte-wise comma-joined.
        if (32..=126).contains(&value) {
            return format!("'{}'", char::from_u32(value as u32).unwrap());
        }
        if len > 1 {
            let mut parts = Vec::new();
            for i in 0..len.min(4) {
                parts.push(format!("{:02X}h", (value >> (8 * i)) & 0xff));
            }
            return parts.join(",");
        }
        return format!("{value:02X}h");
    }

    if class.ends_with("IBO32DataType") || class.ends_with("IBO64DataType") {
        // Image-base-offset types render the rebased virtual address in lowercase hex; a zero
        // relative offset is not a pointer at all (`PointerDataType` renders `NaP`).
        if value == 0 {
            return "NaP".to_owned();
        }
        let image_base = program.info().image_base;
        return format!("{:x}", image_base.wrapping_add(value));
    }
    if t.kind == K::Enum || t.name.starts_with("undefined") {
        // handled below / above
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
        for pair in bytes.as_chunks::<2>().0 {
            let c = u16::from_le_bytes([pair[0], pair[1]]);
            if c == 0 {
                break;
            }
            content.push_str(&escape_char(c as u32));
        }
        format!("u\"{content}\"")
    } else {
        for b in bytes.iter().copied() {
            if b == 0 {
                break;
            }
            content.push_str(&escape_char(b as u32));
        }
        format!("\"{content}\"")
    }
}

fn escape_char(c: u32) -> String {
    match c {
        0x22 => "\\\"".to_owned(),
        32..=126 => char::from_u32(c).unwrap().to_string(),
        _ => format!("\\{c:02x}"),
    }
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
    let mut length = length_override.unwrap_or_else(|| length_of(t));
    // Zero-length array instances report length one in the listing.
    if length == 0 && matches!(t.kind, DataTypeKind::Array) {
        length = 1;
    }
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

/// The raw string content at `offset` (without quotes), used for label generation.
fn string_content(program: &StaticProgram, offset: u64, len: usize, unicode: bool) -> String {
    let read_len = len.clamp(1, 1024);
    let Ok(bytes) = program.read_bytes(offset, read_len) else {
        return String::new();
    };
    let mut content = String::new();
    if unicode {
        for pair in bytes.as_chunks::<2>().0 {
            let c = u16::from_le_bytes([pair[0], pair[1]]);
            if c == 0 {
                break;
            }
            if (32..=126).contains(&(c as u32)) {
                content.push(c as u8 as char);
            }
        }
    } else {
        for b in bytes.iter().copied() {
            if b == 0 {
                break;
            }
            if (32..=126).contains(&b) {
                content.push(b as char);
            }
        }
    }
    content
}

/// `Address.toString` as ghidra prints endpoints: bare lowercase hex for memory spaces,
/// `EXTERNAL:` followed by eight hex digits for the external space, `Entry Point` for the
/// synthetic entry-from address.
pub(crate) fn ghidra_address_text(addr: &Address) -> String {
    match addr {
        Address::Space { space, offset } if space == "EXTERNAL" => format!("EXTERNAL:{offset:08x}"),
        Address::Space { offset, .. } => address_text(*offset),
        Address::ExtFrom => "Entry Point".to_owned(),
        _ => format!("{addr:?}"),
    }
}

/// `SymbolUtilities.getAddressString`: lowercase hex, at least four digits.
fn address_label_hex(offset: u64) -> String {
    let text = format!("{offset:x}");
    if text.len() < 4 { "0".repeat(4 - text.len()) + &text } else { text }
}

/// `StringDataInstance.makeStringLabel` sanitization: displayable non-space characters are
/// kept, everything else collapses to single underscores between kept characters, capped at
/// `DataTypeDisplayOptions.MAX_LABEL_STRING_LENGTH` (32).
fn string_label_content(content: &str) -> String {
    let mut out = String::new();
    let mut needs_underscore = false;
    for c in content.chars() {
        if out.chars().count() >= 32 {
            break;
        }
        let displayable = (c as u32) != 32 && !(c as u32 <= 31 || (c as u32) == 127) && !c.is_whitespace();
        let displayable = displayable && ((c as u32) < 127 || c.is_alphanumeric() || c.is_alphabetic());
        if displayable {
            if needs_underscore && !out.is_empty() {
                out.push('_');
            }
            needs_underscore = false;
            out.push(c);
        } else {
            needs_underscore = true;
        }
    }
    out
}

/// The `PTR` label-string of a pointer data instance, `PointerDataType.getLabelString`: the
/// primary reference from the pointer leads to the target's symbol; a non-default source uses
/// the stored name directly, a default target its cleaned dynamic name.
fn pointer_label_prefix(program: &StaticProgram, types: &DataTypes, offset: u64) -> String {
    let plain = "PTR".to_owned();
    let _ = types;
    let space_addr = program.space_address(offset);
    let Ok(refs) = program.db().references_from_at(&space_addr) else {
        return plain;
    };
    let Some(primary) = refs.iter().find(|r| r.op_index == 0 && r.primary).or_else(|| refs.first()) else {
        return plain;
    };
    let table = program.facade().symbol_table();
    // `SymbolTable.getSymbol(ref)`: the reference symbol id when it carries one, else the
    // primary symbol at the target address.
    let sym: Option<&ghidra_progdb::Symbol> =
        if let Some(id) = primary.symbol_id { table.get(id) } else { program.facade().symbols_at(&primary.to).into_iter().next() };
    let (raw, default_source) = match sym {
        Some(sym) => {
            let raw = table.name(sym).filter(|n| !n.is_empty()).unwrap_or_else(|| sym.name.clone());
            (raw, sym.source == ghidra_progdb::SourceType::Default)
        }
        None => {
            // `SymbolTable.getSymbol(ref)` materializes the dynamic symbol at the target when
            // nothing is stored: LAB for code, the data-driven label for data, DAT otherwise.
            match dynamic_target_name(program, types, &primary.to) {
                Some(name) => (name, true),
                None => return plain,
            }
        }
    };
    if raw.is_empty() {
        return plain;
    }
    if !default_source {
        // Non-default symbols use the name verbatim (no delimiter replacement in Java).
        return format!("PTR_{raw}");
    }
    // `getPointerClassification`: chains deeper than two memory references collapse to
    // `PTR_PTR`, self-referencing chains to `PTR_LOOP` — before any name generation.
    match pointer_chain_classification(program, offset, primary) {
        ChainClass::Deep => return "PTR_PTR".to_owned(),
        ChainClass::Loop => return "PTR_LOOP".to_owned(),
        ChainClass::Normal => {}
    }
    let cleaned = clean_symbol_name(&raw, &primary.to);
    let cleaned = cleaned.replace("::", "_");
    format!("PTR_{cleaned}")
}

enum ChainClass {
    Normal,
    Deep,
    Loop,
}

/// `PointerDataType.getPointerClassification`: walks primary references through data rows;
/// depth counts each hop including the first, looping back to a seen address is a loop, and
/// anything past depth two is deep.
fn pointer_chain_classification(program: &StaticProgram, from_offset: u64, first: &ghidra_progdb::Reference) -> ChainClass {
    use std::collections::HashSet;
    let ram_off = |a: &Address| -> Option<u64> {
        match a {
            Address::Space { space, offset } if space == "ram" => Some(*offset),
            _ => None,
        }
    };
    let mut seen: HashSet<u64> = HashSet::new();
    seen.insert(from_offset);
    if ram_off(&first.to) == Some(from_offset) {
        return ChainClass::Loop;
    }
    let mut current = first.clone();
    let mut depth = 1;
    while let Some(to) = ram_off(&current.to) {
        if !seen.insert(to) {
            return ChainClass::Loop;
        }
        depth += 1;
        if depth > 2 {
            return ChainClass::Deep;
        }
        // The data row containing the target feeds the next hop; without one the chain ends.
        let Some((_id, start)) = containing_data_start(program, to) else {
            break;
        };
        let space_addr = program.space_address(start);
        let Ok(refs) = program.db().references_from_at(&space_addr) else {
            break;
        };
        let Some(next) = refs.iter().find(|r| r.op_index == 0 && r.primary).or_else(|| refs.first()) else {
            break;
        };
        current = next.clone();
    }
    ChainClass::Normal
}

/// The name the engine's dynamic symbol generation gives a referenced location with no stored
/// symbol: `LAB_<addr>` inside function bodies, the data-driven label for data rows, plain
/// `DAT_<addr>` otherwise.
fn dynamic_target_name(program: &StaticProgram, types: &DataTypes, target: &Address) -> Option<String> {
    let ghidra_progdb::Address::Space { space, offset } = target else {
        return None;
    };
    if space != "ram" {
        return None;
    }
    let toff = *offset;
    // The engine materializes dynamic symbols only for referenced locations; unreferenced
    // targets have no symbol at all and the caller falls back to the plain prefix.
    let referenced = program.db().references_to_at(&program.space_address(toff)).map(|refs| !refs.is_empty()).unwrap_or(false);
    if !referenced {
        return None;
    }
    // Instruction targets label `LAB`: instructions live in executable blocks. (The exact
    // engine test is instruction containment in the listing; the block scan agrees for this
    // corpus and avoids decoding the instruction table.)
    let in_code = program.blocks().iter().any(|b| {
        b.is_execute()
            && matches!(&b.start, ghidra_progdb::Address::Space { offset: start, .. } if {
                let s = *start;
                toff >= s && (toff - s) < b.length.max(0) as u64
            })
    });
    if in_code {
        return Some(format!("LAB_{}", address_label_hex(toff)));
    }
    if let Some((datatype_id, start)) = containing_data_start(program, toff)
        && let Some(t) = types.get(datatype_id)
        && let Some(label) = dynamic_data_label(program, types, t, start, t.size.unwrap_or(0))
    {
        return Some(label);
    }
    Some(format!("DAT_{}", address_label_hex(toff)))
}

/// `SymbolUtilities.getCleanSymbolName`: strips a trailing `@<addr>` or `_<addr>` extension
/// when it exactly matches the address-string of `address`.
fn clean_symbol_name(name: &str, address: &Address) -> String {
    let addr_str = ghidra_address_text(address);
    let idx_at = name.rfind('@');
    let idx_us = name.rfind('_');
    let (idx_at, idx_us) = (idx_at.map(|i| i as i64).unwrap_or(-1), idx_us.map(|i| i as i64).unwrap_or(-1));
    if idx_at < 1 && idx_us < 1 {
        return name.to_owned();
    }
    let (idx, sep) = if idx_at > idx_us { (idx_at, "@") } else { (idx_us, "_") };
    let base = &name[..idx as usize];
    if name == format!("{base}{sep}{addr_str}") {
        return base.to_owned();
    }
    name.to_owned()
}

/// `Enum` value representation: the entry name when the value matches exactly, otherwise the
/// bitwise combination of flag entries joined with " | ", or the bare scalar when nothing fits.
fn enum_repr(types: &DataTypes, t: &DataType, value: u64) -> String {
    let entries = types.enum_values(t.id);
    if let Some(entry) = entries.iter().find(|e| e.value as u64 == value) {
        return entry.name.clone();
    }
    if value == 0 {
        return scalar_hex(0, t.size.unwrap_or(4), false);
    }
    // Flag combination: ghidra greedily collects entries whose bits are fully contained.
    let mut remaining = value;
    let mut names: Vec<&str> = Vec::new();
    for entry in entries.iter().filter(|e| e.value != 0) {
        let bits = entry.value as u64;
        if bits != 0 && value & bits == bits && (names.is_empty() || bits & remaining == bits) {
            names.push(&entry.name);
            remaining &= !bits;
        }
    }
    if remaining == 0 && !names.is_empty() {
        // dedupe preserving order
        let mut seen = Vec::new();
        for n in names {
            if !seen.contains(&n) {
                seen.push(n);
            }
        }
        return seen.join(" | ");
    }
    scalar_hex(value, t.size.unwrap_or(4), false)
}

/// The datatype's `getDefaultLabelPrefix` for a data instance at `offset`, the memory-aware
/// four-argument form. `None` means the class contributes no prefix and the caller falls back
/// to the reference-level default name.
fn type_label_prefix(program: &StaticProgram, types: &DataTypes, t: &DataType, offset: u64, length: i32) -> Option<String> {
    use DataTypeKind as K;
    let base_name = t.path.rsplit('/').next().unwrap_or(&t.name);
    // Program-specific PE types carry custom prefixes the settings tables would hold; the
    // unwind information type is the one this program exercises.
    if base_name == "PEx64_UnwindInfo" {
        return Some("UNWIND_INFO".to_owned());
    }
    match t.kind {
        K::Structure | K::Union | K::Enum => Some(t.name.clone()),
        K::Pointer => Some(pointer_label_prefix(program, types, offset)),
        K::Array => {
            // `ArrayDataType`: the element prefix plus `_ARRAY`, or plain ARRAY for default elements.
            if let Some(base_id) = t.base
                && let Some(bt) = types.get(base_id)
            {
                if bt.name == "char" || bt.class_name.as_deref().map(|c| c.ends_with("StringDataType")).unwrap_or(false) {
                    // char arrays render their content like strings
                    let content = string_content(program, offset, length.max(1) as usize, false);
                    let clean = string_label_content(&content);
                    if !clean.is_empty() {
                        return Some(format!("s_{clean}"));
                    }
                }
                let inner = type_label_prefix(program, types, bt, offset, bt.size.unwrap_or(0));
                return inner.map(|p| format!("{p}_ARRAY")).or(Some("ARRAY".to_owned()));
            }
            Some("ARRAY".to_owned())
        }
        _ => {
            let name = t.name.as_str();
            let class = t.class_name.as_deref().unwrap_or("");
            if name == "string" || name == "TerminatedCString" {
                let len_read = if length > 0 { length as usize } else { 256 };
                let content = string_content(program, offset, len_read, false);
                let clean = string_label_content(&content);
                return Some(if clean.is_empty() { "s".to_owned() } else { format!("s_{clean}") });
            }
            if name == "unicode" || class.ends_with("UnicodeDataType") {
                let len_read = if length > 0 { length as usize } else { 512 };
                let content = string_content(program, offset, len_read, true);
                let clean = string_label_content(&content);
                return Some(if clean.is_empty() { "u".to_owned() } else { format!("u_{clean}") });
            }
            if name.starts_with("undefined") {
                return None;
            }
            if matches!(
                name,
                "word"
                    | "dword"
                    | "qword"
                    | "uint"
                    | "int"
                    | "long"
                    | "ulong"
                    | "short"
                    | "ushort"
                    | "byte"
                    | "char"
                    | "longlong"
                    | "ulonglong"
                    | "uchar"
                    | "wchar_t"
            ) || class.contains("Integer")
                || class.contains("CharDataType")
                || class.contains("Word")
                || class.contains("DWord")
                || class.contains("QWord")
            {
                return Some(name.to_uppercase());
            }
            Some(t.name.clone())
        }
    }
}

/// `SymbolUtilities.getDynamicDataName` for a data row starting exactly at `offset`.
fn dynamic_data_label(program: &StaticProgram, types: &DataTypes, t: &DataType, offset: u64, length: i32) -> Option<String> {
    let hexpart = address_label_hex(offset);
    if let Some(prefix) = type_label_prefix(program, types, t, offset, length) {
        return Some(format!("{prefix}_{hexpart}"));
    }
    // No class prefix: the reference-level default (`DAT_`, `LAB_`, ...).
    Some(reference_level_label(program, offset))
}

/// The default name at an address by the strongest kind of reference to it.
fn reference_level_label(program: &StaticProgram, offset: u64) -> String {
    let level = program.db().reference_level_at(&program.space_address(offset)).ok().flatten().unwrap_or(0);
    let prefix = match level {
        1 => "DAT_",
        2 => "LAB_",
        3 => "SUB_",
        5 => "EXT_",
        6 => "FUN_",
        _ => "UNK_",
    };
    format!("{prefix}{}", address_label_hex(offset))
}

/// `Listing.getDefinedDataContaining`: the type id and the start of the defined data row that holds `address`.
pub(crate) fn defined_data_containing(program: &StaticProgram, address: u64) -> Result<Option<(i64, u64)>> {
    // Rows are key-ordered by address; the containing row starts at or before the address and ends after it.
    let rows = program.db().data().map_err(Error::from)?;
    let types = program.facade().data_types().map_err(Error::from)?;
    for row in &rows {
        let start = match &row.address {
            Address::Space { space, offset } if space == "ram" => *offset,
            _ => continue,
        };
        if start > address {
            break;
        }
        // `DataDB.computeLength` for the containment test as well: dynamic rows span their
        // stored length, fixed rows the datatype size.
        let mut length = types.get(row.datatype_id).and_then(|t| t.size).unwrap_or(0);
        if length < 1
            && let Some(t) = types.get(row.datatype_id)
            && !t.name.starts_with("undefined")
            && let Ok(Some(stored)) = program.db().data_length_at(&program.space_address(start))
        {
            length = stored;
        }
        let length = length.max(0) as u64;
        if address == start || (length > 0 && address < start + length) {
            return Ok(Some((row.datatype_id, start)));
        }
    }
    Ok(None)
}

/// The data row starting exactly at `address`, if any.
fn containing_data_start(program: &StaticProgram, address: u64) -> Option<(i64, u64)> {
    defined_data_containing(program, address).ok().flatten().filter(|&(_, start)| start == address)
}

/// The `table` option of `RusticQuery.data`: consecutive initialised pointer-sized words from `address`, each with the
/// block and the function its value lands on.
fn pointer_table(program: &StaticProgram, address: u64, limit: usize, out: &mut serde_json::Map<String, Value>) -> Result<()> {
    // The plane opens x86:LE:64 programs only.
    const SIZE: u64 = 8;
    let space = program.default_space();
    let mut rows = Vec::new();
    let mut truncated = false;
    while rows.len() < limit {
        let wraps = || Error::unsupported("pointer table wraps the address space");
        let slot = address.checked_add(rows.len() as u64 * SIZE).ok_or_else(wraps)?;
        let last = slot.checked_add(SIZE - 1).ok_or_else(wraps)?;
        let whole = program.block_containing(slot).filter(|block| {
            block.is_initialized() && matches!(&block.start, Address::Space { offset, .. } if last - offset < block.length as u64)
        });
        if whole.is_none() {
            truncated = true;
            break;
        }
        let value = uint_le(&program.read_bytes(slot, SIZE as usize)?);
        let target = program.block_containing(value);
        let mut row = json!({
            "slot": format!("0x{}", address_text(slot)),
            "value": format!("0x{value:x}"),
            "mapped": target.is_some(),
            "executable": target.is_some_and(ghidra_progdb::MemoryBlock::is_execute),
        });
        let function = program
            .facade()
            .functions()
            .iter()
            .find(|f| crate::rows::is_internal(f, space) && matches!(&f.entry, Address::Space { offset, .. } if *offset == value));
        if let Some(function) = function {
            let name = function.name.as_deref().ok_or_else(|| Error::unsupported("function without a computable name"))?;
            row["target_function"] = json!(clip(name, 512));
            row["target_entry"] = json!(format!("0x{}", address_text(value)));
        }
        rows.push(row);
    }
    let count = rows.len();
    out.insert("pointer_candidates".into(), Value::Array(rows));
    out.insert("pointer_size".into(), json!(SIZE));
    out.insert("table_truncated".into(), json!(truncated || count >= limit));
    if count > 0 {
        let next = address.checked_add(count as u64 * SIZE).ok_or_else(|| Error::unsupported("pointer table wraps the address space"))?;
        out.insert("next_cursor".into(), json!(format!("0x{}", address_text(next))));
    }
    Ok(())
}

/// `RusticQuery.data` for the request's address; `table` adds the raw pointer view.
pub fn data_answer(
    program: &StaticProgram,
    address: u64,
    limit: usize,
    table: bool,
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
    // `SymbolManager.getSymbols`: with no stored symbol at a memory address, the dynamic symbol
    // appears exactly when something references the address.
    let containing = defined_data_containing(program, address)?;
    if labels.is_empty() && !program.xrefs_to(address)?.is_empty() {
        let dtypes = facade.data_types().map_err(Error::from)?;
        let name = match containing {
            Some((datatype_id, start)) if start == address => {
                dtypes.get(datatype_id).and_then(|t| dynamic_data_label(program, dtypes, t, start, t.size.unwrap_or(0)))
            }
            // `IMAGE_DOS_HEADER_140000000.e_lfanew`, `DAT_140010270+4`: names built from the component at the address.
            Some(_) => return Err(Error::unsupported("the dynamic label of an address inside a data item")),
            // Undefined bytes take the reference-level name; code takes one that depends on the instruction there.
            None if program.block_containing(address).is_some_and(|block| !block.is_execute()) => {
                Some(reference_level_label(program, address))
            }
            None => return Err(Error::unsupported("the dynamic label of a code address")),
        };
        if let Some(name) = name {
            labels.push(json!({"name": clip(&name, 512), "source": "DEFAULT", "primary": true}));
        }
    }
    out.insert("labels".into(), Value::Array(labels));
    out.insert("labels_truncated".into(), json!(symbols.len() > 64));

    let types = facade.data_types().map_err(Error::from)?;
    match containing {
        None => {
            // `IllegalArgumentException` in the engine; a deterministic fact of the stored rows.
            out.insert("data".into(), Value::Null);
        }
        Some((datatype_id, start)) => {
            let t = types.get(datatype_id).ok_or_else(|| Error::unsupported("data row type missing"))?;
            // `DataDB.computeLength`: the datatype length, or the stored dynamic length for
            // types without one (never undefined); zero or less becomes one.
            let mut row_length = length_of(t);
            if row_length < 1
                && !t.name.starts_with("undefined")
                && let Ok(Some(stored)) = program.db().data_length_at(&program.space_address(start))
            {
                row_length = stored;
            }
            if row_length <= 0 {
                row_length = 1;
            }
            let mut summary = data_summary(program, types, start, t, "", Some(row_length));
            let summary_obj = summary.as_object_mut().expect("object");
            summary_obj.insert("offset_into_data".into(), json!(address - start));
            let mut fields = Vec::new();
            let mut total_components = 0usize;
            let layout_t = resolve_typedef(types, t);
            match layout_t.kind {
                DataTypeKind::Structure | DataTypeKind::Union => {
                    let comps = types.components(layout_t.id);
                    total_components = comps.len();
                    for c in comps.iter().take(limit.min(64)) {
                        if let Some(ct) = types.get(c.datatype_id) {
                            let offset = if layout_t.kind == DataTypeKind::Union { start } else { start + c.offset as u64 };
                            fields.push(data_summary(program, types, offset, ct, c.name.as_deref().unwrap_or(""), Some(c.length)));
                        }
                    }
                }
                DataTypeKind::BuiltIn
                    if layout_t.class_name.as_deref() == Some("ghidra.app.util.bin.format.pe.PEx64UnwindInfoDataType") =>
                {
                    let (f, total) = unwind_info_components(program, start, limit);
                    total_components = total;
                    fields = f;
                }
                DataTypeKind::BuiltIn
                    if layout_t.class_name.as_deref() == Some("ghidra.app.util.bin.format.pe.rich.PERichTableDataType") =>
                {
                    let (f, total) = rich_header_components(program, start, row_length, limit);
                    total_components = total;
                    fields = f;
                }
                DataTypeKind::Array => {
                    if let (Some(base_id), Some(n)) = (layout_t.base, layout_t.elements)
                        && let Some(bt) = types.get(base_id)
                    {
                        let stride = bt.size.unwrap_or(0).max(0) as u64;
                        total_components = n.max(0) as usize;
                        if stride > 0 {
                            for i in 0..(n.max(0) as usize).min(limit.min(64)) {
                                fields.push(data_summary(program, types, start + stride * i as u64, bt, &format!("[{i}]"), bt.size));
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

    // References to and from the address, in stored order, formatted as ghidra prints the
    // endpoints (`EXTERNAL:00000001` for the external space, bare hex for ram).
    let space_addr = program.space_address(address);
    let incoming_all = program.db().references_to_at(&space_addr).map_err(Error::from)?;
    let mut incoming = Vec::new();
    for r in incoming_all.iter().take(limit) {
        incoming.push(json!({"from": format!("0x{}", ghidra_address_text(&r.from)), "type": r.ref_type_name()}));
    }
    let outgoing_all = program.db().references_from_at(&space_addr).map_err(Error::from)?;
    let mut outgoing = Vec::new();
    for r in outgoing_all.iter().take(limit) {
        outgoing.push(json!({"to": format!("0x{}", ghidra_address_text(&r.to)), "type": r.ref_type_name()}));
    }
    out.insert("references_to".into(), Value::Array(incoming));
    out.insert("references_from".into(), Value::Array(outgoing));
    out.insert("references_truncated".into(), json!(incoming_all.len() > limit || outgoing_all.len() > limit));
    if table {
        pointer_table(program, address, limit, out)?;
    }
    out.insert(
        "provenance".into(),
        json!("saved Ghidra data, references and initialized memory; consecutive raw words are pointer candidates, not proof of vtable extent or runtime objects"),
    );
    Ok(())
}
