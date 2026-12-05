//! Specification and snapshot builders for a decompile store: address spaces, the program
//! byte snapshot, translator/typespec/coretypes XML, decoder options, and sla extraction.

use ghidra_progdb::query::Program;
use ghidra_progdb::{AddressSpaces, SpaceDef};

pub fn x86_64_spaces() -> AddressSpaces {
    let def = |name: &str, id: i32, bits: u32| SpaceDef { name: name.to_owned(), id, bits };
    AddressSpaces::new(
        vec![
            def("EXTERNAL", 42, 32),
            def("const", 48, 64),
            def("stack", 53, 64),
            def("HASH", 126, 60),
            def("OTHER", 183, 64),
            def("unique", 291, 32),
            def("ram", 433, 64),
            def("register", 548, 32),
        ],
        "ram",
    )
}

/// The HYSNAP01 byte snapshot: magic, version, counts, generation, region table, space table,
/// then region bytes — little-endian, exactly as ProgramSnapshotFile.java documents v1.
pub fn write_snapshot(prog: &Program<ghidra_fmt_gbf::BufferFile>, generation: u64) -> Vec<u8> {
    let db = prog.db();
    let blocks = db.memory_blocks().expect("memory blocks");
    // Regions: initialized, byte-content blocks of the ram space, merged when adjacent.
    let mut regions: Vec<(u32, u64, Vec<u8>)> = Vec::new(); // (space index in table, offset, bytes)
    let mut space_names: Vec<String> = Vec::new();
    let ram_index = {
        space_names.push("ram".to_owned());
        0u32
    };
    let _ = ram_index;
    for block in &blocks {
        if !block.is_initialized() || block.is_mapped() {
            continue;
        }
        let ghidra_progdb::Address::Space { space, offset: start_off, .. } = &block.start else {
            continue;
        };
        if space.as_str() != "ram" {
            continue;
        }
        let start = *start_off as u64;
        let len = block.length as usize;
        if len == 0 {
            continue;
        }
        let bytes = prog.read_bytes(&block.start, len).unwrap_or_default();
        if bytes.len() != len {
            continue;
        }
        // merge with the previous region when adjacent
        if let Some((_, off, data)) = regions.last_mut() {
            if *off + data.len() as u64 == start {
                data.extend_from_slice(&bytes);
                continue;
            }
        }
        regions.push((0u32, start, bytes));
    }
    regions.sort_by_key(|(_, off, _)| *off);

    let mut out = Vec::new();
    out.extend_from_slice(b"HYSNAP01");
    out.extend_from_slice(&1u32.to_le_bytes()); // version
    out.extend_from_slice(&(space_names.len() as u32).to_le_bytes());
    out.extend_from_slice(&(regions.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.extend_from_slice(&generation.to_le_bytes());
    let table_size = regions.len() * 32; // region entries are 32 bytes (u32 space, u32 pad, u64 offset, u64 len, u64 dataoff)
    let names_size: usize = space_names.iter().map(|n| 4 + n.len()).sum();
    let data_base = 32 + table_size + names_size;
    let mut data_off = data_base as u64;
    for (space, off, data) in &regions {
        out.extend_from_slice(&space.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(&data_off.to_le_bytes());
        data_off += data.len() as u64;
    }
    for name in &space_names {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    for (_, _, data) in &regions {
        out.extend_from_slice(data);
    }
    println!(
        "snapshot: {} regions, {} bytes total, first region {:#x} len {:#x}",
        regions.len(),
        out.len(),
        regions.first().map(|(_, o, _)| *o).unwrap_or(0),
        regions.first().map(|(_, _, d)| d.len()).unwrap_or(0)
    );
    out
}

/// The translator spec XML for x86:LE:64:default — the address space configuration Java's
/// encodeTranslator emits, with the runtime unique ids of the stock language.
pub fn tspec_xml(uniqbase: u64) -> String {
    // (name, index, size-bytes, delay, physical, element tag)
    let spaces = [
        ("OTHER", 1, 8, 0, true, "space_other"),
        ("unique", 2, 4, 0, true, "space_unique"),
        ("ram", 3, 8, 1, true, "space"),
        ("register", 4, 4, 0, true, "space"),
    ];
    let mut xml = String::from("<sleigh bigendian=\"false\" uniqbase=\"");
    xml.push_str(&uniqbase.to_string());
    xml.push_str("\"><spaces defaultspace=\"ram\">");
    for (name, index, size, delay, physical, tag) in spaces {
        xml.push_str(&format!(
            "<{tag} name=\"{name}\" index=\"{index}\" size=\"{size}\" bigendian=\"false\" delay=\"{delay}\" physical=\"{physical}\"/>"
        ));
    }
    xml.push_str("</spaces></sleigh>");
    xml
}

/// A first-pass coretypes XML: the builtin type table. Iterated empirically — the decompiler
/// complains about anything it needs that is missing.
pub fn coretypes_xml() -> String {
    // Builtin ids are (BUILTIN_ID_HEADER | the stable built-in-manager id), not ordinals.
    // The low ids below are read directly from the analyzed fixture's builtin type table;
    // undefined itself owns the bare header and the internal code type has its documented id.
    let h = 0xC000000000000000u64;
    let code_id = 0xE000000000000001u64;
    let mut x = String::from("<coretypes>");
    // (name, metatype, size, low builtin id; 0 means the special raw id in the fourth tuple slot)
    let types: &[(&str, &str, i32, u64, bool, bool)] = &[
        // PcodeDataTypeManager does not encode DataType.DEFAULT ("undefined") as a coretype;
        // the decompiler already owns that reserved type. Undefined1..8 are the real builtins.
        ("undefined1", "unknown", 1, 189, false, false),
        ("undefined2", "unknown", 2, 190, false, false),
        // Odd-width builtins are absent from this program database, so these low ids are
        // harness-local but stable and noncolliding. Only consistency within the wire matters.
        ("undefined3", "unknown", 3, 191, false, false),
        ("undefined4", "unknown", 4, 192, false, false),
        ("undefined5", "unknown", 5, 193, false, false),
        ("undefined6", "unknown", 6, 194, false, false),
        ("undefined7", "unknown", 7, 195, false, false),
        ("undefined8", "unknown", 8, 196, false, false),
        ("void", "void", 0, 211, false, false),
        ("bool", "bool", 1, 121, false, false),
        ("char", "int", 1, 123, true, false),
        // x86-64 Windows data organization replaces the machine-sized aliases: sword->short,
        // sdword->int, sqword->longlong, dword->uint, qword->ulonglong. The aliases themselves
        // must not be encoded, or the type propagator selects non-oracle names.
        ("sbyte", "int", 1, 174, false, false),
        ("short", "int", 2, 173, false, false),
        ("int3", "int", 3, 149, false, false),
        ("int", "int", 4, 153, false, false),
        ("int5", "int", 5, 150, false, false),
        ("int6", "int", 6, 151, false, false),
        ("int7", "int", 7, 152, false, false),
        ("longlong", "int", 8, 158, false, false),
        ("int16", "int", 16, 148, false, false),
        ("byte", "uint", 1, 122, false, false),
        ("ushort", "uint", 2, 210, false, false),
        ("uint3", "uint", 3, 201, false, false),
        ("uint", "uint", 4, 205, false, false),
        ("uint5", "uint", 5, 202, false, false),
        ("uint6", "uint", 6, 203, false, false),
        ("uint7", "uint", 7, 204, false, false),
        ("ulonglong", "uint", 8, 208, false, false),
        ("uint16", "uint", 16, 200, false, false),
        ("uchar", "uint", 1, 199, false, false),
        ("ulong", "uint", 4, 207, false, false),
        ("long", "int", 4, 155, false, false),
        ("float", "float", 4, 138, false, false),
        ("wchar_t", "int", 2, 215, false, true),
    ];    for (name, meta, size, low, is_char, is_utf) in types {
        let id = if *low == 0 { h } else { h + low };
        x.push_str(&format!("<type name=\"{}\" metatype=\"{}\" size=\"{}\" id=\"{}\"", name, meta, size, id));
        if *is_char { x.push_str(" char=\"true\""); }
        if *is_utf { x.push_str(" utf=\"true\""); }
        x.push_str("/>");
    }
    x.push_str(&format!("<type name=\"code\" metatype=\"code\" size=\"1\" id=\"{}\"/>", code_id));
    x.push_str("</coretypes>");
    x
}

/// The production decompiler always sends two baseline options before feature-specific ones:
/// respect read-only memory as constants, and emit the C output language. The native default for
/// readonly propagation is false, so omitting this document materially changes analysis.
pub fn options_packed() -> Vec<u8> {
    use ghidra_packed::AttrValue;
    let mut enc = ghidra_packed::Encoder::new();
    enc.open_element(201); // optionslist
    enc.open_element(151); // readonly
    enc.open_element(202); // param1
    enc.attribute(1, &AttrValue::String("on".to_owned()));
    enc.close_element(202);
    enc.close_element(151);
    enc.open_element(207); // setlanguage
    enc.open_element(202); // param1
    enc.attribute(1, &AttrValue::String("c-language".to_owned()));
    enc.close_element(202);
    enc.close_element(207);
    enc.close_element(201);
    enc.finish()
}

/// The userop names of the language, in userop index order, decoded from the compiled .sla.
/// Like every Sleigh symbol, the name lives in the `userop_head` record and the payload lives in
/// the later `userop` record; the two are joined by the symbol id.
pub fn sla_userops(sla: &[u8]) -> Vec<String> {
    use ghidra_packed::{ids, AttrValue};
    let Some(packed) = sla_packed(sla) else { return Vec::new() };
    let mut dec = ghidra_packed::Decoder::new(&packed);
    let Ok(roots) = dec.document() else { return Vec::new() };
    fn num(v: &AttrValue) -> Option<u64> {
        match v {
            AttrValue::Unsigned(x) => Some(*x),
            AttrValue::Signed(x) if *x >= 0 => Some(*x as u64),
            _ => None,
        }
    }
    let mut heads: Vec<(String, u64)> = Vec::new(); // (name, symbol id)
    let mut bodies: Vec<(u64, u64)> = Vec::new(); // (symbol id, userop index)
    fn walk(el: &ghidra_packed::Element, heads: &mut Vec<(String, u64)>, bodies: &mut Vec<(u64, u64)>) {
        use ghidra_packed::{ids, AttrValue};
        fn num(v: &AttrValue) -> Option<u64> {
            match v {
                AttrValue::Unsigned(x) => Some(*x),
                AttrValue::Signed(x) if *x >= 0 => Some(*x as u64),
                _ => None,
            }
        }
        match ids::sla_element_name(el.id) {
            Some("userop_head") => {
                let mut name = None;
                let mut id = None;
                for (aid, val) in &el.attributes {
                    match ids::sla_attribute_name(*aid) {
                        Some("name") => if let AttrValue::String(s) = val { name = Some(s.clone()) },
                        Some("id") => id = num(val),
                        _ => {}
                    }
                }
                if let (Some(n), Some(i)) = (name, id) {
                    heads.push((n, i));
                }
            }
            Some("userop") => {
                let mut id = None;
                let mut index = None;
                for (aid, val) in &el.attributes {
                    match ids::sla_attribute_name(*aid) {
                        Some("id") => id = num(val),
                        Some("index") => index = num(val),
                        _ => {}
                    }
                }
                if let (Some(i), Some(x)) = (id, index) {
                    bodies.push((i, x));
                }
            }
            _ => {}
        }
        for child in &el.children {
            walk(child, heads, bodies);
        }
    }
    for root in &roots {
        walk(root, &mut heads, &mut bodies);
    }
    let mut indexed: Vec<(u64, String)> = Vec::new();
    for (name, id) in &heads {
        if let Some((_, index)) = bodies.iter().find(|(body_id, _)| body_id == id) {
            indexed.push((*index, name.clone()));
        }
    }
    indexed.sort_unstable();
    indexed.into_iter().map(|(_, name)| name).collect()
}

/// The register definitions of the language, as (name, space-index, offset, size), decoded from
/// the compiled .sla's varnode symbols in the register space. The space index is the sla's
/// positional space id (register = 4 for x86-64).
pub fn sla_registers(sla: &[u8]) -> Vec<(String, u64, u64, u64)> {
    let Some(packed) = sla_packed(sla) else { return Vec::new() };
    let mut dec = ghidra_packed::Decoder::new(&packed);
    let Ok(roots) = dec.document() else { return Vec::new() };
    use ghidra_packed::{ids, AttrValue};
    let mut heads: Vec<(String, u64)> = Vec::new(); // (name, id)
    let mut bodies: Vec<(u64, u64, u64, u64)> = Vec::new(); // (id, space, off, size)
    fn num(v: &AttrValue) -> Option<u64> {
        match v {
            AttrValue::Unsigned(x) => Some(*x),
            AttrValue::Signed(x) if *x >= 0 => Some(*x as u64),
            AttrValue::SpaceIndex(x) => Some(*x),
            _ => None,
        }
    }
    fn walk(el: &ghidra_packed::Element, heads: &mut Vec<(String, u64)>, bodies: &mut Vec<(u64, u64, u64, u64)>) {
        use ghidra_packed::ids;
        match ids::sla_element_name(el.id) {
            Some("varnode_sym_head") => {
                let mut name = None;
                let mut id = None;
                for (aid, val) in &el.attributes {
                    match ids::sla_attribute_name(*aid) {
                        Some("name") => {
                            if let AttrValue::String(s) = val {
                                name = Some(s.clone());
                            }
                        }
                        Some("id") => id = num(val),
                        _ => {}
                    }
                }
                if let (Some(n), Some(i)) = (name, id) {
                    heads.push((n, i));
                }
            }
            Some("varnode_sym") => {
                let mut id = None;
                let mut space = None;
                let mut off = None;
                let mut size = None;
                for (aid, val) in &el.attributes {
                    match ids::sla_attribute_name(*aid) {
                        Some("id") => id = num(val),
                        Some("space") => space = num(val),
                        Some("off") => off = num(val),
                        Some("size") => size = num(val),
                        _ => {}
                    }
                }
                if let (Some(i), Some(sp), Some(o), Some(sz)) = (id, space, off, size) {
                    bodies.push((i, sp, o, sz));
                }
            }
            _ => {}
        }
        for child in &el.children {
            walk(child, heads, bodies);
        }
    }
    for root in &roots {
        walk(root, &mut heads, &mut bodies);
    }
    let mut out = Vec::new();
    for (name, id) in &heads {
        if let Some((_, sp, off, sz)) = bodies.iter().find(|(i, ..)| i == id) {
            out.push((name.clone(), *sp, *off, *sz));
        }
    }
    out
}

/// The packed document bytes of a compiled .sla (inflate the zlib payload past the magic).
pub fn sla_packed(sla: &[u8]) -> Option<Vec<u8>> {
    if sla.len() < 5 || &sla[..3] != b"sla" {
        return None;
    }
    let mut z = flate2::read::ZlibDecoder::new(&sla[4..]);
    let mut packed = Vec::new();
    use std::io::Read;
    z.read_to_end(&mut packed).ok()?;
    Some(packed)
}
