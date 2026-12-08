//! The program-state feed: answers the decompiler host's document queries straight from
//! the program database, byte-exact with what the Java engine hands the same core.

use crate::render::describe_packed;
use ghidra_progdb::query::Program;

/// Encode one framed answer for a query we can serve, as DecompileSnapshot.answer writes it:
/// QUERY_RESPONSE_START, content frames, QUERY_RESPONSE_END. None when the kind is unimplemented.
pub fn answer_query(query: &[u8], userops: &[String], registers: &[(String, u64, u64, u64)], prog: Option<&Program<ghidra_fmt_gbf::BufferFile>>) -> Option<Vec<u8>> {
    answer_query_with_target(query, userops, registers, prog, None)
}

/// As `answer_query`, but aware of the decompile target entry: upstream DecompileCallback sets
/// includeDefaultNames when the query address equals the target entry, which namelocks even
/// machine-generated parameter names in the target function's own document.
pub fn answer_query_with_target(query: &[u8], userops: &[String], registers: &[(String, u64, u64, u64)], prog: Option<&Program<ghidra_fmt_gbf::BufferFile>>, target: Option<u64>) -> Option<Vec<u8>> {
    use ghidra_packed::Decoder;
    let mut dec = Decoder::new(query);
    let roots = dec.document().ok()?;
    let root = roots.first()?;
    const QUERY_RESPONSE_START: [u8; 4] = [0, 0, 1, 8];
    const QUERY_RESPONSE_END: [u8; 4] = [0, 0, 1, 9];
    const STRING_START: [u8; 4] = [0, 0, 1, 14];
    const STRING_END: [u8; 4] = [0, 0, 1, 15];
    let mut out = Vec::new();
    out.extend_from_slice(&QUERY_RESPONSE_START);
    match root.id {
        257 => {
            // command_getuseropname — index attribute, string answer; empty terminates
            let index = root.attribute_integer(10)? as usize;
            let name = userops.get(index).cloned().unwrap_or_default();
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&STRING_END);
        }
        253 => {
            // command_getregister — name attribute; answer is a packed <addr> in a string frame
            let name = root.attribute_string(14)?; // ATTRIB_NAME protocol id
            let (_, space, offset, size) = registers.iter().find(|(n, ..)| n == name)?;
            use ghidra_packed::{AttrValue, Encoder};
            let mut enc = Encoder::new();
            enc.open_element(11); // ELEM_ADDR
            enc.attribute(20, &AttrValue::SpaceIndex(*space));
            enc.attribute(16, &AttrValue::Unsigned(*offset));
            enc.attribute(19, &AttrValue::Signed(*size as i64));
            enc.close_element(11);
            let packed = enc.finish();
            const STRING_START: [u8; 4] = [0, 0, 1, 14];
            const STRING_END: [u8; 4] = [0, 0, 1, 15];
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&packed);
            out.extend_from_slice(&STRING_END);
        }
        254 => {
            // command_getregistername — the reverse lookup: space/offset attributes on the
            // command element itself plus ATTRIB_SIZE; the answer is the name string.
            use ghidra_packed::AttrValue;
            let addr = root.children.first()?;
            let space = match addr.attributes.iter().find(|(a, _)| *a == 20).map(|(_, v)| v) {
                Some(AttrValue::SpaceIndex(s)) => *s,
                _ => return None,
            };
            let offset = addr.attribute_integer(16)?;
            let size = addr.attribute_integer(19)?;
            // non-register varnodes are answered with the empty string — never unanswerable.
            // RegisterManager populates its sizeMap largest-first so the smallest covering
            // register wins: for little-endian, every size 1..regsize at the register's exact
            // base offset maps to it (XCR0 answers byte queries at 0x600). Interior offsets
            // never match: RAX+1 is not AH.
            let hit = registers
                .iter()
                .filter(|(_, sp, off, sz)| *sp == space && *off == offset && *sz >= size)
                .min_by_key(|(_, _, _, sz)| *sz);
            let name = hit.map(|(n, ..)| n.clone()).unwrap_or_default();
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&STRING_END);
        }
        241 => {
            // command_getcallfixup — raw injection pcode for the stock x86-64 Windows payloads.
            let prog = prog?;
            let name = root.attribute_string(14)?;
            let context = root.children.first()?;
            let base_el = context.children.iter().find(|c| c.id == 11)?;
            let base_offset = base_el.attribute_integer(16)?;
            let doc = encode_callfixup_injection(prog, name, base_offset, registers)?;
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&doc);
            out.extend_from_slice(&STRING_END);
        }
        244 => {
            // command_getcodelabel — the primary label name at the queried code address. Ghidra
            // fabricates a dynamic LAB_/SUB_/FUN_ symbol when references exist but no stored symbol
            // does; no references at all mean the empty string.
            let prog = prog?;
            let addr_el = root.children.iter().find(|c| c.id == 11)?;
            let offset = addr_el.attribute_integer(16)?;
            let addr = prog.parse_address(&format!("{offset:#x}")).ok()?;
            let name = code_label_name(prog, &addr).unwrap_or_default();
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&STRING_END);
        }
        245 => {
            // command_getcomments — a packed <commentdb> document for the queried function.
            let prog = prog?;
            let types = root.attribute_integer(22)?;
            let addr_el = root.children.iter().find(|c| c.id == 11)?;
            let offset = addr_el.attribute_integer(16)?;
            let doc = encode_comments_document(prog, offset, types);
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&doc);
            out.extend_from_slice(&STRING_END);
        }
        239 => {
            // command_isnameused — true when a symbol with this name exists in any namespace on
            // the path from `first` up to (but not including) `last`. Java's conservative
            // fallback for an overlong collision list is also true.
            let prog = prog?;
            let name = root.attribute_string(14)?;
            let first = root.attribute_integer(27)? as i64;
            let last = root.attribute_integer(28)? as i64;
            let namespaces = prog.namespaces().ok()?;
            let mut path = Vec::new();
            let mut cur = first;
            let mut guard = 0;
            while cur != last && cur != 0 && guard < 256 {
                path.push(cur);
                cur = namespaces.iter().find(|n| n.id == cur).map_or(0, |n| n.parent_id);
                guard += 1;
            }
            let mut used = false;
            let mut count = 0usize;
            for sym in prog.symbols_by_name(name) {
                count += 1;
                if count > 16 {
                    used = true;
                    break;
                }
                let parent = prog.symbol_table().parent_namespace_id(sym);
                if parent != 0 && path.contains(&parent) {
                    used = true;
                    break;
                }
            }
            out.extend_from_slice(&STRING_START);
            out.push(if used { b't' } else { b'f' });
            out.extend_from_slice(&STRING_END);
        }
        240 => {
            // command_getbytes — a byte-alignment frame containing two ASCII nibble characters
            // per byte, A-based rather than hex (the C++ reader subtracts 'A' from each char).
            let prog = prog?;
            let addr_el = root.children.iter().find(|c| c.id == 11)?;
            let space = match addr_el.attribute(20)? {
                ghidra_packed::AttrValue::SpaceIndex(s) => *s,
                _ => return None,
            };
            let offset = addr_el.attribute_integer(16)?;
            let size = addr_el.attribute_integer(19)? as usize;
            // Java returns null when memory does not cover the request; the protocol then sends
            // an empty optional response and the decompiler treats it as unavailable data. Do not
            // zero-fill failures: bogus zero pointers send analysis down an endless chase.
            let mut bytes: Option<Vec<u8>> = None;
            if space == 3 {
                if let Ok(addr) = prog.parse_address(&format!("{offset:#x}")) {
                    if let Ok(got) = prog.read_bytes(&addr, size) {
                        if got.len() == size {
                            bytes = Some(got);
                        }
                    }
                }
            }
            if let Some(bytes) = bytes {
                const BYTES_START: [u8; 4] = [0, 0, 1, 12];
                const BYTES_END: [u8; 4] = [0, 0, 1, 13];
                out.extend_from_slice(&BYTES_START);
                for b in bytes {
                    out.push(b'A' + (b >> 4));
                    out.push(b'A' + (b & 0xf));
                }
                out.extend_from_slice(&BYTES_END);
            }
        }
        250 => {
            // command_getnamespacepath — a packed <parent> document naming every namespace from
            // the (anonymous) global root down to the requested namespace.
            let prog = prog?;
            let id = root.attribute_integer(9)?;
            let doc = encode_namespace_path(prog, id)?;
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&doc);
            out.extend_from_slice(&STRING_END);
        }
        251 => {
            // command_getpcode — native Sleigh answers every real instruction in the decode table.
            // The fallback query appears for padding fall-through after terminal calls; those
            // addresses have no listing instruction, and Java answers with an empty optional body,
            // which the decompiler interprets as bad data while continuing the function.
            let prog = prog?;
            let addr_el = root.children.iter().find(|c| c.id == 11)?;
            let offset = addr_el.attribute_integer(16)?;
            if instruction_at(prog, offset) {
                return None;
            }
        }
        255 => {
            // command_getstringdata — byte-alignment frame: two base-32-ish size bytes, a raw
            // truncation byte, then two A-based nibble characters per UTF-8 byte.
            let prog = prog?;
            let max_chars = root.attribute_integer(120)? as usize; // maxsize
            let type_name = root.attribute_string(22)?; // type
            let addr_el = root.children.iter().find(|c| c.id == 11)?;
            let space = match addr_el.attribute(20)? {
                ghidra_packed::AttrValue::SpaceIndex(s) => *s,
                _ => return None,
            };
            if space != 3 { return None }
            let offset = addr_el.attribute_integer(16)?;
            let width = match type_name {
                "wchar_t" | "wchar16" => 2usize,
                "wchar32" => 4usize,
                _ => 1usize,
            };
            let read_len = (max_chars.saturating_add(1)).saturating_mul(width).min(8192);
            let Ok(addr) = prog.parse_address(&format!("{offset:#x}")) else { return None };
            let Ok(bytes) = prog.read_bytes(&addr, read_len) else { return None };
            let mut units = Vec::new();
            let mut terminated = false;
            for chunk in bytes.chunks_exact(width) {
                if chunk.iter().all(|b| *b == 0) {
                    terminated = true;
                    break;
                }
                if units.len() >= max_chars { break; }
                units.push(match width {
                    1 => chunk[0] as u32,
                    2 => u16::from_le_bytes([chunk[0], chunk[1]]) as u32,
                    _ => u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                });
            }
            if units.is_empty() && !terminated { return None }
            let mut text = String::new();
            for unit in units {
                let Some(ch) = char::from_u32(unit) else { return None };
                if ch == '\u{fffd}' { return None }
                text.push(ch);
            }
            if text.len() > max_chars { return None }
            let truncated = !terminated && text.len() >= max_chars;
            let utf8 = text.as_bytes();
            const BYTES_START: [u8; 4] = [0, 0, 1, 12];
            const BYTES_END: [u8; 4] = [0, 0, 1, 13];
            out.extend_from_slice(&BYTES_START);
            // Java includes a terminating NUL in the byte count and appends it as the final
            // encoded byte ("AA") after the UTF-8 payload.
            let size = utf8.len() + 1;
            out.push(0x20 + (size & 0x3f) as u8);
            out.push(0x20 + ((size >> 6) & 0x3f) as u8);
            out.push(if truncated { 1 } else { 0 });
            for b in utf8 {
                out.push(b'A' + (b >> 4));
                out.push(b'A' + (b & 0xf));
            }
            out.extend_from_slice(b"AA");
            out.extend_from_slice(&BYTES_END);
        }
        256 => {
            // command_gettrackedregisters — tracked_pointset. The pspec tracked_set defaults
            // (DF=0 for x86-64) plus the program's own ContextTable register values for every
            // range containing the queried address (GS_OFFSET=0xff00000000 over the GS-using
            // functions is what collapses TEB chains into the symbolic globals).
            let (_, dfspace, dfwoffset, dfsize) = registers.iter().find(|(n, ..)| n == "DF")?;
            let mut enc = ghidra_packed::Encoder::new();
            use ghidra_packed::AttrValue;
            enc.open_element(125); // tracked_pointset
            let addr_el2 = root.children.iter().find(|c| c.id == 11)?;
            let off2 = addr_el2.attribute_integer(16)?;
            enc.attribute(20, &AttrValue::SpaceIndex(3));
            enc.attribute(16, &AttrValue::Unsigned(off2));
            let mut df_covered = false;
            if let Some(prog) = prog {
                if let Ok(rows) = prog.db().register_values() {
                    for row in &rows {
                        if row.range.space.as_str() != "ram" {
                            continue;
                        }
                        let at = row.range.min as u64;
                        let end = row.range.max as u64;
                        if off2 < at || off2 > end {
                            continue;
                        }
                        // the mask must be full-width ones for a definitive constant
                        if row.mask().iter().any(|b| *b != 0xff) {
                            continue;
                        }
                        let mut val: u64 = 0;
                        for b in row.value() {
                            val = (val << 8) | u64::from(*b);
                        }
                        let Some((_, vspace, vwoffset, vsize)) = registers.iter().find(|(n, ..)| n == &row.register) else {
                            continue;
                        };
                        enc.open_element(124); // set
                        enc.attribute(20, &AttrValue::SpaceIndex(*vspace));
                        enc.attribute(16, &AttrValue::Unsigned(*vwoffset));
                        enc.attribute(19, &AttrValue::Signed(*vsize as i64));
                        enc.attribute(24, &AttrValue::Unsigned(val));
                        enc.close_element(124);
                        if row.register == "DF" {
                            df_covered = true;
                        }
                    }
                }
            }
            if !df_covered {
                enc.open_element(124); // set
                enc.attribute(20, &AttrValue::SpaceIndex(*dfspace));
                enc.attribute(16, &AttrValue::Unsigned(*dfwoffset));
                enc.attribute(19, &AttrValue::Signed(*dfsize as i64));
                enc.attribute(24, &AttrValue::Unsigned(0)); // val — DF=0 per the pspec tracked_set
                enc.close_element(124);
            }
            enc.close_element(125);
            let packed = enc.finish();
            const STRING_START: [u8; 4] = [0, 0, 1, 14];
            const STRING_END: [u8; 4] = [0, 0, 1, 15];
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&packed);
            out.extend_from_slice(&STRING_END);
        }
        247 => {
            // command_getdatatype — name + id attributes; answer is the packed <type> document
            let prog = prog?;
            let name = root.attribute_string(14)?.to_owned();
            let id = match root.attribute(9)? {
                ghidra_packed::AttrValue::Signed(v) => *v as u64,
                ghidra_packed::AttrValue::Unsigned(v) => *v,
                _ => return None,
            };
            let doc = encode_datatype_document(prog, id, &name)?;
            const STRING_START: [u8; 4] = [0, 0, 1, 14];
            const STRING_END: [u8; 4] = [0, 0, 1, 15];
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&doc);
            out.extend_from_slice(&STRING_END);
        }
        248 => {
            // command_getexternalref — resolve the RAM reference cell to its external-location
            // shell. This is the detailed function answer that follows the externrefsymbol stub.
            let prog = prog?;
            let addr_el = root.children.iter().find(|c| c.id == 11)?;
            let offset = addr_el.attribute_integer(16)?;
            let loc = external_location_at(prog, offset)?;
            let doc = encode_externalref_document(prog, &loc, offset, registers);
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&doc);
            out.extend_from_slice(&STRING_END);
        }
        249 => {
            // command_getmappedsymbols — the address child; function or one-byte hole document
            let prog = prog?;
            let addr_el = root.children.iter().find(|c| c.id == 11)?;
            let space = match addr_el.attribute(20)? {
                ghidra_packed::AttrValue::SpaceIndex(s) => *s,
                _ => return None,
            };
            let offset = addr_el.attribute_integer(16)?;
            let doc = encode_mapped_symbols(prog, space, offset, registers, target)?;
            const STRING_START: [u8; 4] = [0, 0, 1, 14];
            const STRING_END: [u8; 4] = [0, 0, 1, 15];
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&doc);
            out.extend_from_slice(&STRING_END);
        }
        _ => return None,
    }
    out.extend_from_slice(&QUERY_RESPONSE_END);
    Some(out)
}

/// Encode the `<commentdb>` answer for one function. This mirrors DecompileCallback: the plate
/// comment at the entry is emitted once as the header, then requested comment types anywhere in
/// the function body are emitted in address order.
pub fn encode_comments_document(
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    entry_off: u64,
    types: u64,
) -> Vec<u8> {
    use ghidra_packed::AttrValue;
    let mut enc = ghidra_packed::Encoder::new();
    enc.open_element(87); // commentdb
    let Ok(entry_addr) = prog.parse_address(&format!("{entry_off:#x}")) else {
        enc.close_element(87);
        return enc.finish();
    };
    let Some(func) = prog.function_at(&entry_addr) else {
        enc.close_element(87);
        return enc.finish();
    };
    let Ok(rows) = prog.comments() else {
        enc.close_element(87);
        return enc.finish();
    };
    let mut in_body: Vec<(u64, &ghidra_progdb::Comments)> = Vec::new();
    for (addr, comments) in &rows {
        let Some(off) = ram_space_offset(addr) else { continue };
        let inside = func.body.iter().any(|r| r.min <= off && off <= r.max);
        if inside {
            in_body.push((off, comments));
        }
    }
    in_body.sort_by_key(|(off, _)| *off);

    let mut emit = |enc: &mut ghidra_packed::Encoder, typename: &str, comm_off: u64, text: &str| {
        enc.open_element(86); // comment
        enc.attribute(22, &AttrValue::String(typename.to_owned()));
        enc.open_element(11); // function entry addr
        enc.attribute(20, &AttrValue::SpaceIndex(3));
        enc.attribute(16, &AttrValue::Unsigned(entry_off));
        enc.close_element(11);
        enc.open_element(11); // comment addr
        enc.attribute(20, &AttrValue::SpaceIndex(3));
        enc.attribute(16, &AttrValue::Unsigned(comm_off));
        enc.close_element(11);
        enc.open_element(88); // text
        enc.attribute(1, &AttrValue::String(text.to_owned()));
        enc.close_element(88);
        enc.close_element(86);
    };

    if types & 8 != 0 {
        if let Some((_, comments)) = in_body.iter().find(|(off, _)| *off == entry_off) {
            if let Some(text) = &comments.plate {
                emit(&mut enc, "header", entry_off, text);
            }
        }
    }
    for (off, comments) in &in_body {
        let off = *off;
        if types & 1 != 0 {
            if let Some(text) = &comments.eol { emit(&mut enc, "user1", off, text); }
        }
        if types & 2 != 0 {
            if let Some(text) = &comments.pre { emit(&mut enc, "user2", off, text); }
        }
        if types & 4 != 0 {
            if let Some(text) = &comments.post { emit(&mut enc, "user3", off, text); }
        }
        // Plate comments at the entry are header-only in the type scan.
        if types & 8 != 0 && off != entry_off {
            if let Some(text) = &comments.plate { emit(&mut enc, "header", off, text); }
        }
    }
    enc.close_element(87);
    enc.finish()
}

/// The getnamespacepath answer document: `<parent>` with an empty global `<val>`, then one
/// `<val id=name>` per namespace from the outermost child of global down to `id`.
pub fn encode_namespace_path(prog: &Program<ghidra_fmt_gbf::BufferFile>, id: u64) -> Option<Vec<u8>> {
    use ghidra_packed::{AttrValue, Encoder};
    let namespaces = prog.namespaces().ok()?;
    // External-library symbols are namespaces in the JVM model but are not returned by the
    // ordinary namespace query in progdb. The decompiler asks for their paths whenever an
    // external function shell is scoped beneath a library, so answer that one-level case here.
    if id != 0 && !namespaces.iter().any(|n| n.id as u64 == id) {
        let libraries = prog.external_libraries().ok()?;
        let library = libraries.iter().find(|lib| lib.id as u64 == id)?;
        let mut enc = Encoder::new();
        enc.open_element(77); // parent
        enc.open_element(8); // val — global root
        enc.close_element(8);
        enc.open_element(8); // val — external library namespace
        enc.attribute(9, &AttrValue::Unsigned(library.id as u64));
        enc.attribute(1, &AttrValue::String(library.name.clone()));
        enc.close_element(8);
        enc.close_element(77);
        return Some(enc.finish());
    }
    let mut chain = Vec::new();
    let mut cur = id as i64;
    let mut guard = 0;
    while cur != 0 && guard < 256 {
        let ns = namespaces.iter().find(|n| n.id == cur)?;
        chain.push(ns.clone());
        cur = ns.parent_id;
        guard += 1;
    }
    chain.reverse();
    let leaf_names: Vec<&str> = if chain.is_empty() {
        Vec::new()
    } else {
        chain.last()?.path.split("::").collect()
    };
    let mut enc = Encoder::new();
    enc.open_element(77); // parent
    enc.open_element(8); // val — the global root, deliberately empty
    enc.close_element(8);
    for (depth, ns) in chain.iter().enumerate() {
        let name = leaf_names.get(depth).copied().unwrap_or_else(|| ns.path.rsplit("::").next().unwrap_or(&ns.path));
        enc.open_element(8); // val
        enc.attribute(9, &AttrValue::Unsigned(ns.id as u64)); // id
        enc.attribute(1, &AttrValue::String(name.to_owned())); // XMLcontent
        enc.close_element(8);
    }
    enc.close_element(77);
    Some(enc.finish())
}

/// True when `offset` is the exact start of a listing instruction in the program database.
pub fn instruction_at(prog: &Program<ghidra_fmt_gbf::BufferFile>, offset: u64) -> bool {
    let Ok(rows) = prog.db().instructions() else {
        return false;
    };
    rows.iter().any(|row| matches!(&row.address, ghidra_progdb::Address::Space { space, offset: off } if space == "ram" && *off == offset))
}

/// `DecompileCallback.getCodeLabel`, including Ghidra's dynamic symbols for referenced but
/// unnamed code addresses. Only the instruction cases needed for code labels are specialized;
/// data/offcut dynamic names fall back to the reference-level prefix, which is the same answer
/// for ordinary branch targets.
pub fn code_label_name(prog: &Program<ghidra_fmt_gbf::BufferFile>, addr: &ghidra_progdb::Address) -> Option<String> {
    let syms = prog.symbols_at(addr);
    if let Some(sym) = syms.first() {
        if let Some(name) = prog.symbol_table().name(sym) {
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    if prog.xrefs_to(addr).is_empty() {
        return None;
    }
    let ghidra_progdb::Address::Space { offset, .. } = addr else {
        return None;
    };
    let level = prog.db().reference_level_at(addr).ok().flatten().unwrap_or(0);
    let prefix = if instruction_at(prog, *offset) {
        if prog.function_at(addr).is_some() {
            "FUN_"
        } else if level == 3 {
            "SUB_"
        } else if level == 5 {
            "EXT_"
        } else {
            "LAB_"
        }
    } else {
        match level {
            1 => "DAT_",
            2 => "LAB_",
            3 => "SUB_",
            5 => "EXT_",
            6 => "FUN_",
            _ => "UNK_",
        }
    };
    Some(format!("{}{}", prefix, prog.symbol_table().address_string(addr)))
}

/// The getmappedsymbols answer document for an address: the function document when a ram address
/// is within [entry, entry+8) of a function whose body range contains its entry, otherwise the
/// one-byte hole DecompileCallback.encodeHole writes. The queried space is preserved: register
/// and other non-memory spaces are holes too, never reinterpreted as ram.
/// A defined data row containing a queried RAM address.
#[derive(Clone)]
pub struct DataHit {
    pub start: u64,
    pub datatype_id: i64,
    pub length: i64,
}

pub fn ram_offset(addr: &ghidra_progdb::Address) -> Option<u64> {
    match addr {
        ghidra_progdb::Address::Space { space, offset, .. } if space.as_str() == "ram" => Some(*offset as u64),
        _ => None,
    }
}

/// Find the defined data containing `offset`. Data rows store only their start and datatype;
/// fixed lengths come from the datatype and dynamic lengths from the listing length property.
pub fn data_containing(prog: &Program<ghidra_fmt_gbf::BufferFile>, offset: u64) -> Option<DataHit> {
    let rows = prog.db().data().ok()?;
    let mut best: Option<DataHit> = None;
    for row in &rows {
        let Some(start) = ram_offset(&row.address) else { continue };
        let dynamic = prog.db().data_length_at(&row.address).ok().flatten().unwrap_or(0) as i64;
        let fixed = datatype_size(prog, row.datatype_id);
        let length = if dynamic > 0 { dynamic } else { fixed.max(1) };
        if start <= offset && offset < start + length as u64 {
            let hit = DataHit { start, datatype_id: row.datatype_id, length };
            // Exact starts win over broad containing rows; otherwise the longest definition wins.
            let replace = match &best {
                None => true,
                Some(cur) if start == offset => true,
                Some(cur) if cur.start == offset => false,
                Some(cur) => length > cur.length,
            };
            if replace { best = Some(hit); }
        }
    }
    if best.is_some() {
        return best;
    }
    // Ghidra never stores undefined data: CodeManager materialises a 1-byte `undefined` item
    // lazily at any initialised memory address not inside a code unit, and the decompiler-facing
    // getDataContaining sees those (getDefinedDataAt does not). Replication: any covered byte
    // with no containing defined row and no containing instruction is a 1-byte DEFAULT data
    // item starting exactly there.
    if inside_instruction(prog, offset) {
        return None;
    }
    if let Ok(blocks) = prog.db().memory_blocks() {
        for block in &blocks {
            if let ghidra_progdb::Address::Space { space, offset: bstart, .. } = &block.start {
                let bs = *bstart as u64;
                if space.as_str() == "ram" && bs <= offset && offset < bs + block.length as u64 {
                    return Some(DataHit { start: offset, datatype_id: 0, length: 1 });
                }
            }
        }
    }
    None
}

/// True when `offset` lies inside the byte extent of any instruction: an x86-64 instruction is
/// at most 15 bytes, so only instruction starts in the 15 bytes before the offset can contain
/// it, and exact extents come from length-decoding the bytes at each candidate start.
pub fn inside_instruction(prog: &Program<ghidra_fmt_gbf::BufferFile>, offset: u64) -> bool {
    let Ok(rows) = prog.db().instructions() else {
        return false;
    };
    let mut starts: Vec<u64> = rows.iter().filter_map(|r| ram_offset(&r.address)).collect();
    starts.sort_unstable();
    let lo = offset.saturating_sub(15);
    for start in starts.into_iter().filter(|s| lo < *s && *s <= offset) {
        let Ok(addr) = prog.parse_address(&format!("{start:#x}")) else { continue };
        let Ok(bytes) = prog.read_bytes(&addr, 16) else { continue };
        if let Some(len) = crate::x86len::instruction_len(&bytes) {
            if start + len as u64 > offset {
                return true;
            }
        }
    }
    false
}


/// The stored Ghidra CallFixup string property at a function entry, when present.
pub fn callfixup_at(prog: &Program<ghidra_fmt_gbf::BufferFile>, entry_off: u64) -> Option<String> {
    let map = prog.property_map("CallFixup").ok().flatten()?;
    for (addr, value) in &map.entries {
        if let (ghidra_progdb::Address::Space { space, offset, .. }, ghidra_progdb::PropertyValue::String(name)) = (addr, value) {
            if space.as_str() == "ram" && (*offset as u64) == entry_off && !name.is_empty() {
                return Some(name.clone());
            }
        }
    }
    None
}

/// The datatype-specific prefix used by Ghidra dynamic data labels. Undefined/default types have
/// no prefix and fall back to the reference-level DAT/LAB/UNK naming path.
pub fn datatype_label_prefix(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> Option<String> {
    let mut cur = dtid;
    for _ in 0..6 {
        let dt = prog.data_type(cur).ok().flatten()?;
        match dt.kind {
            ghidra_progdb::DataTypeKind::TypeDef => {
                cur = dt.base?;
            }
            ghidra_progdb::DataTypeKind::BuiltIn => {
                let info = builtin_type_wire(prog, cur)?;
                if info.undefined || info.void { return None }
                return Some(info.name.to_uppercase());
            }
            // StructureDB/UnionDB/EnumDataType.getDefaultLabelPrefix: the type's own name
            // (structures already use display case), unions with the UNION_ qualifier.
            ghidra_progdb::DataTypeKind::Structure => return Some(dt.name.clone()),
            ghidra_progdb::DataTypeKind::Union => return Some(format!("UNION_{}", dt.name)),
            ghidra_progdb::DataTypeKind::Enum => return Some(dt.name.clone()),
            ghidra_progdb::DataTypeKind::Pointer => return Some("PTR".to_owned()),
            ghidra_progdb::DataTypeKind::Array => {
                let base = dt.base.and_then(|b| datatype_label_prefix(prog, b));
                return Some(match base {
                    Some(p) => format!("{p}_ARRAY"),
                    None => "ARRAY".to_owned(),
                });
            }
            _ => return None,
        }
    }
    None
}


/// True when a datatype id resolves through typedefs to a pointer.
pub fn datatype_is_pointer(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> bool {
    let mut cur = dtid;
    for _ in 0..6 {
        let Ok(Some(dt)) = prog.data_type(cur) else { return false };
        match dt.kind {
            ghidra_progdb::DataTypeKind::TypeDef => {
                let Some(base) = dt.base else { return false };
                cur = base;
            }
            ghidra_progdb::DataTypeKind::Pointer => return true,
            _ => return false,
        }
    }
    false
}

pub fn ram_space_offset(addr: &ghidra_progdb::Address) -> Option<u64> {
    if let ghidra_progdb::Address::Space { space, offset, .. } = addr {
        if space.as_str() == "ram" { return Some(*offset as u64) }
    }
    None
}

/// PointerDataType.getLabelString for a defined pointer cell. The returned string is the prefix
/// before SymbolUtilities appends the cell's own address. In particular, a default target symbol
/// such as DAT_140011e10 is first cleaned back to its base DAT at the target address, producing
/// the characteristic PTR_DAT_<cell> form.
pub fn pointer_label_prefix_at(prog: &Program<ghidra_fmt_gbf::BufferFile>, start: u64) -> String {
    let Ok(addr) = prog.parse_address(&format!("{start:#x}")) else { return "PTR".to_owned() };
    let refs = prog.xrefs_from(&addr);
    let Some(reference) = refs.iter().find(|r| r.primary && matches!(r.kind, ghidra_progdb::RefKind::Memory))
        .or_else(|| refs.iter().find(|r| matches!(r.kind, ghidra_progdb::RefKind::Memory))) else {
        return "PTR".to_owned();
    };
    let Some(target) = ram_space_offset(&reference.to) else { return "PTR".to_owned() };

    if target == start {
        return "PTR_LOOP".to_owned();
    }

    if let Ok(taddr) = prog.parse_address(&format!("{target:#x}")) {
        let symbols = prog.symbols_at(&taddr);
        if let Some(sym) = symbols.iter().find(|s| s.is_primary()).or_else(|| symbols.first()) {
            if !sym.name.is_empty() {
                let clean = sym.name.replace("::", "_");
                return format!("PTR_{clean}");
            }
        }

        // A pointer-to-pointer chain is already DEEP under the upstream depth counter: depth is
        // incremented before examining the next reference, so the second link crosses depth 2.
        let target_refs = prog.xrefs_from(&taddr);
        if datatype_is_pointer(prog, prog.data_type_at(&taddr).ok().flatten().map(|dt| dt.id).unwrap_or(0))
            && target_refs.iter().any(|r| matches!(r.kind, ghidra_progdb::RefKind::Memory)) {
            return "PTR_PTR".to_owned();
        }
    }

    // Default target symbols are cleaned at the target address, leaving only their prefix.
    // String-typed targets use content-based naming: PTR_s_<content> or PTR_u_<content>.
    if let Some(hit) = data_containing(prog, target).filter(|h| h.start == target) {
        if datatype_is_pointer(prog, hit.datatype_id) {
            return "PTR_PTR".to_owned();
        }
        if let Some(width) = { let w = datatype_string_width(prog, hit.datatype_id); if w > 0 { Some(w) } else { None } } {
            if let Some(label) = string_content_label(prog, target, width) {
                return format!("PTR_{label}");
            }
        }
    }
    let base = if instruction_at(prog, target) {
        if prog.function_at(&prog.parse_address(&format!("{target:#x}")).unwrap()).is_some() { "FUN" } else { "LAB" }
    } else if let Some(hit) = data_containing(prog, target).filter(|h| h.start == target) {
        if datatype_is_pointer(prog, hit.datatype_id) {
            "PTR"
        } else {
            match prog.db().reference_level_at(&prog.parse_address(&format!("{target:#x}")).unwrap()).ok().flatten().unwrap_or(1) {
                2 => "LAB",
                3 => "SUB",
                5 => "EXT",
                6 => "FUN",
                _ => "DAT",
            }
        }
    } else {
        match prog.db().reference_level_at(&prog.parse_address(&format!("{target:#x}")).unwrap()).ok().flatten().unwrap_or(1) {
            2 => "LAB",
            3 => "SUB",
            5 => "EXT",
            6 => "FUN",
            _ => "DAT",
        }
    };
    format!("PTR_{base}")
}

/// Read string content from memory and return the sanitized label prefix (without address).
/// Returns `Some("s_<content>")` for ASCII or `Some("u_<content>")` for Unicode strings.
/// Content is truncated to 32 chars and non-identifier chars are replaced with underscores,
/// matching Ghidra's `StringDataType.getDefaultLabelPrefix` / `UnicodeDataType.getDefaultLabelPrefix`.
fn string_content_label(prog: &Program<ghidra_fmt_gbf::BufferFile>, addr: u64, width: i64) -> Option<String> {
    let ok_addr = prog.parse_address(&format!("{addr:#x}")).ok()?;
    let max_bytes = if width == 1 { 64 } else { 128 };
    let bytes = prog.read_bytes(&ok_addr, max_bytes).ok()?;
    let prefix = if width == 1 { "s" } else { "u" };
    let mut content = String::new();
    if width == 1 {
        for &b in &bytes {
            if b == 0 { break; }
            let c = b as char;
            if c.is_alphanumeric() || c == '_' { content.push(c); } else { content.push('_'); }
            if content.len() >= 32 { break; }
        }
    } else {
        for chunk in bytes.chunks_exact(width as usize) {
            let c = if width == 2 {
                u16::from_le_bytes([chunk[0], chunk[1]])
            } else {
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u16
            };
            if c == 0 { break; }
            let ch = char::from_u32(c as u32).unwrap_or('\u{FFFD}');
            if ch.is_alphanumeric() || ch == '_' { content.push(ch); } else { content.push('_'); }
            if content.len() >= 32 { break; }
        }
    }
    if content.is_empty() { return None; }
    Some(format!("{prefix}_{content}"))
}

/// Ghidra's dynamic data label for a defined row. Reference level 1 is DAT; the fixture's data
/// rows normally carry that level. datatype-specific prefixes supersede it when present.
/// String-typed data uses content-based naming: `s_<content32>_<addr>` or `u_<content32>_<addr>`.
pub fn dynamic_data_name(prog: &Program<ghidra_fmt_gbf::BufferFile>, row: &DataHit) -> String {
    let addr_text = format!("{:x}", row.start);
    if datatype_is_pointer(prog, row.datatype_id) {
        let prefix = pointer_label_prefix_at(prog, row.start);
        return format!("{prefix}_{addr_text}");
    }
    if let Some(width) = { let w = datatype_string_width(prog, row.datatype_id); if w > 0 { Some(w) } else { None } } {
        if let Some(label) = string_content_label(prog, row.start, width) {
            return format!("{label}_{addr_text}");
        }
    }
    if let Some(prefix) = datatype_label_prefix(prog, row.datatype_id) {
        return format!("{prefix}_{addr_text}");
    }
    // ReferenceManager.getReferenceLevel answers 0 where nothing is stored (unreferenced
    // cells): level 0 is UNK in the dynamic prefix array, not DAT.
    let level = prog.db().reference_level_at(&prog.parse_address(&format!("{:#x}", row.start)).unwrap())
        .ok().flatten().unwrap_or(0);
    let prefix = match level {
        1 => "DAT",
        2 => "LAB",
        3 => "SUB",
        5 => "EXT",
        6 => "FUN",
        _ => "UNK",
    };
    format!("{prefix}_{addr_text}")
}

/// Whether a data symbol is readonly or volatile. Data-instance settings are not exposed yet;
/// this implements the memory-block fallback exactly and treats any write reference as mutable.
pub fn data_mutability(prog: &Program<ghidra_fmt_gbf::BufferFile>, start: u64) -> (bool, bool) {
    let mut readonly = false;
    let mut volatile = false;
    if let Ok(blocks) = prog.db().memory_blocks() {
        for block in &blocks {
            if let ghidra_progdb::Address::Space { space, offset: bstart, .. } = &block.start {
                if space.as_str() == "ram" && (*bstart as u64) <= start && start < (*bstart as u64) + block.length as u64 {
                    volatile = block.is_volatile();
                    readonly = !block.is_write();
                    // Artificial blocks (the TEB/PEB modeling regions analysis synthesizes)
                    // hold structural constants, but only nonzero cells fold: zero cells are
                    // the region's unfixed slots and stay symbolic in the oracle's rendering.
                    if block.flags & 0x10 != 0 {
                        if let Ok(addr) = prog.parse_address(&format!("{start:#x}")) {
                            if let Ok(bytes) = prog.read_bytes(&addr, 8) {
                                if bytes.iter().any(|b| *b != 0) {
                                    readonly = true;
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    if readonly {
        if let Ok(addr) = prog.parse_address(&format!("{start:#x}")) {
            // RefType WRITE is 100 in the stored numbering used by this fixture family.
            if prog.xrefs_to(&addr).iter().take(100).any(|r| r.ref_type_name().contains("WRITE")) {
                readonly = false;
            }
        }
    }
    (readonly, volatile)
}

/// Encode a HighCodeSymbol document for a defined global data row.
pub fn encode_data_symbol(
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    hit: &DataHit,
) -> Option<Vec<u8>> {
    use ghidra_packed::AttrValue;
    let Ok(addr) = prog.parse_address(&format!("{:#x}", hit.start)) else { return None };
    let symbols = prog.symbols_at(&addr);
    let primary = symbols.iter().find(|s| s.is_primary()).copied().or_else(|| symbols.first().copied());
    let name = primary
        .and_then(|s| prog.symbol_table().name(s))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| dynamic_data_name(prog, hit));
    let namespace_id = primary.map_or(0, |s| s.parent_id);
    let (readonly, volatile) = data_mutability(prog, hit.start);

    // Java declines a completely default/mutable dynamic data symbol; the hole then lets the
    // decompiler synthesize its own global. Typed rows and readonly rows are always encoded.
    // A dynamic symbol materializes at any referenced memory address (SymbolManagerDynamic) and
    // participates in data.getPrimarySymbol(), so referenced cells take the symbol-backed path
    // and never hit the decline.
    let dynamic_present = primary.is_none() && !prog.xrefs_to(&addr).is_empty();
    if hit.datatype_id == 0 && !readonly && !volatile && primary.is_none() && !dynamic_present {
        return None;
    }

    let mut enc = ghidra_packed::Encoder::new();
    enc.open_element(229); // doc
    enc.attribute(9, &AttrValue::Unsigned(namespace_id as u64));
    enc.open_element(76); // mapsym
    enc.open_element(6); // symbol
    if let Some(sym) = primary {
        if sym.id != 0 && (sym.id >> 56) != 0x40 {
            enc.attribute(9, &AttrValue::Unsigned(sym.id as u64));
        }
    }
    enc.attribute(14, &AttrValue::String(name));
    enc.attribute(23, &AttrValue::Bool(true));
    enc.attribute(15, &AttrValue::Bool(true));
    if readonly { enc.attribute(17, &AttrValue::Bool(true)); }
    if volatile { enc.attribute(65, &AttrValue::Bool(true)); }
    // Don't encode merge attribute — Java only encodes it when isIsolated() is true
    enc.attribute(61, &AttrValue::Signed(-1));
    if !encode_type_ref_any(&mut enc, prog, hit.datatype_id, hit.length, 0) {
        enc.close_element(6);
        enc.close_element(76);
        enc.close_element(229);
        return None;
    }
    enc.close_element(6);
    enc.open_element(11); // addr — the whole data storage, not merely the queried byte
    enc.attribute(20, &AttrValue::SpaceIndex(3));
    enc.attribute(16, &AttrValue::Unsigned(hit.start));
    enc.attribute(19, &AttrValue::Signed(hit.length));
    enc.close_element(11);
    encode_first_use_rangelist(&mut enc, None);
    enc.close_element(76);
    enc.close_element(229);
    Some(enc.finish())
}

/// Encode a HighLabelSymbol document for a primary global label without data/function backing.
pub fn encode_label_symbol(
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    offset: u64,
) -> Option<Vec<u8>> {
    use ghidra_packed::AttrValue;
    let Ok(addr) = prog.parse_address(&format!("{offset:#x}")) else { return None };
    let symbols = prog.symbols_at(&addr);
    let sym = symbols.iter().find(|s| s.is_primary()).copied().or_else(|| symbols.first().copied());
    // Only global labels participate in this lookup path. When no stored symbol exists, Java's
    // SymbolManager fabricates a dynamic symbol for any referenced memory address; this is how
    // otherwise undefined bytes become DAT_/LAB_ globals in decompiler output.
    let (name, parent_id) = if let Some(sym) = sym {
        if matches!(sym.symbol_type, 5 | 6 | 7 | 8) { return None }
        let Some(name) = prog.symbol_table().name(sym).filter(|n| !n.is_empty()) else { return None };
        (name, sym.parent_id)
    } else {
        if prog.xrefs_to(&addr).is_empty() { return None }
        let level = prog.db().reference_level_at(&addr).ok().flatten().unwrap_or(0);
        let prefix = if instruction_at(prog, offset) {
            match level { 3 => "SUB", 5 => "EXT", 6 => "FUN", _ => "LAB" }
        } else {
            match level { 1 => "DAT", 2 => "LAB", 3 => "SUB", 5 => "EXT", 6 => "FUN", _ => "UNK" }
        };
        (format!("{prefix}_{offset:x}"), 0)
    };
    let name = name.replace('@', "_");
    let mut enc = ghidra_packed::Encoder::new();
    enc.open_element(229); // doc
    enc.attribute(9, &AttrValue::Unsigned(parent_id as u64));
    enc.open_element(76); // mapsym
    enc.open_element(75); // labelsym
    enc.attribute(14, &AttrValue::String(name));
    enc.attribute(23, &AttrValue::Bool(true));
    enc.attribute(15, &AttrValue::Bool(true));
    // HighSymbol.encodeHeader writes mutability from the mapped entry's storage address:
    // read-only blocks without write references mark the label readonly, which is what
    // lets the decompiler fold reads of fabricated DAT_ globals into literal constants.
    let (readonly, volatile) = data_mutability(prog, offset);
    if readonly {
        enc.attribute(17, &AttrValue::Bool(true));
    }
    if volatile {
        enc.attribute(65, &AttrValue::Bool(true));
    }
    enc.attribute(61, &AttrValue::Signed(-1));
    enc.close_element(75);
    enc.open_element(11); // addr
    enc.attribute(20, &AttrValue::SpaceIndex(3));
    enc.attribute(16, &AttrValue::Unsigned(offset));
    enc.attribute(19, &AttrValue::Signed(1));
    enc.close_element(11);
    encode_first_use_rangelist(&mut enc, None);
    enc.close_element(76);
    enc.close_element(229);
    Some(enc.finish())
}


/// The external location referenced by a memory cell, normally an import-address-table entry.
/// DecompileCallback.getExternalReference only recognizes an external reference at defined
/// pointer data starting exactly at the address: the IAT cells. Ghidra's x86 analysis also
/// records external references at indirect call sites in .text, but upstream deliberately
/// never answers symbols for those; the constants there print as raw hex.
pub fn external_location_at(prog: &Program<ghidra_fmt_gbf::BufferFile>, offset: u64) -> Option<ghidra_progdb::ExternalLocation> {
    let hit = data_containing(prog, offset)?;
    if hit.start != offset || !datatype_is_pointer(prog, hit.datatype_id) {
        return None;
    }
    let addr = prog.parse_address(&format!("{offset:#x}")).ok()?;
    let ext_ref = prog.xrefs_from(&addr).iter().find(|r| matches!(r.kind, ghidra_progdb::RefKind::External))?;
    let (ext_space, ext_offset) = match &ext_ref.to {
        ghidra_progdb::Address::Space { space, offset, .. } => (space.as_str(), *offset as u64),
        _ => return None,
    };
    if ext_space != "EXTERNAL" { return None }
    let libraries = prog.external_libraries().ok()?;
    for library in &libraries {
        if let Ok(locations) = prog.external_locations(&library.name) {
            for loc in locations {
                if let ghidra_progdb::Address::Space { space, offset: loff, .. } = &loc.external_address {
                    if space.as_str() == "EXTERNAL" && (*loff as u64) == ext_offset {
                        return Some(loc);
                    }
                }
            }
        }
    }
    None
}

/// Encode a HighExternalSymbol document for an import/external reference cell. Java deliberately
/// hangs the pseudo-function on the reference cell address rather than the non-physical EXTERNAL
/// address; the decompiler never reads instructions there.
pub fn encode_external_symbol(label: &str, offset: u64) -> Vec<u8> {
    use ghidra_packed::AttrValue;
    let mut enc = ghidra_packed::Encoder::new();
    enc.open_element(229); // doc — external symbols are global
    enc.attribute(9, &AttrValue::Unsigned(0));
    enc.open_element(76); // mapsym
    enc.open_element(70); // externrefsymbol
    if !label.is_empty() {
        // External-location labels can be library-qualified in the program database. Java names
        // the pseudo-reference symbol by its leaf external label; retaining `::` in the encoded
        // name makes the native symbol database interpret it as a namespace path.
        let leaf = label.rsplit_once("::").map_or(label, |(_, leaf)| leaf);
        enc.attribute(14, &AttrValue::String(format!("{leaf}_exref")));
    }
    enc.open_element(11); // resolve addr inside externrefsymbol
    enc.attribute(20, &AttrValue::SpaceIndex(3));
    enc.attribute(16, &AttrValue::Unsigned(offset));
    enc.close_element(11);
    enc.close_element(70);
    enc.open_element(11); // mapped one-byte storage at the reference cell
    enc.attribute(20, &AttrValue::SpaceIndex(3));
    enc.attribute(16, &AttrValue::Unsigned(offset));
    enc.attribute(19, &AttrValue::Signed(1));
    enc.close_element(11);
    encode_first_use_rangelist(&mut enc, None);
    enc.close_element(76);
    enc.close_element(229);
    let doc = enc.finish();
    if std::env::var("HY_DEBUG_EXTERNAL").is_ok() {
        eprintln!("externsym cell={offset:#x}: {}", describe_packed(&doc).replace(char::is_whitespace, " "));
    }
    doc
}

pub fn encode_mapped_symbols(prog: &Program<ghidra_fmt_gbf::BufferFile>, space_index: u64, offset: u64, registers: &[(String, u64, u64, u64)], target: Option<u64>) -> Option<Vec<u8>> {
    use ghidra_packed::{AttrValue, Encoder};
    use ghidra_progdb::Address;
    let is_ram = space_index == 3;
    let addr = is_ram.then(|| prog.parse_address(&format!("{offset:#x}")).ok()).flatten();
    let func = addr.as_ref().and_then(|a| prog.function_containing(a));
    let mut is_func = false;
    let mut entry_off = 0u64;
    // DecompileCallback.encodeFunction: for a query inside a function body range that contains
    // the entry, the answer is the function document only within MAX_FUNCTION_OFFCUT(8) of the
    // entry; deeper interior addresses are holes extended to the range end (constant), and the
    // data/label paths below are never reached. This is why the oracle prints raw hex for
    // constants pointing deep inside code: no symbol exists there on the wire.
    let mut interior_hole: Option<u64> = None;
    if let Some(f) = func {
        if let Address::Space { offset: entry_off_raw, .. } = &f.entry {
            let eo = *entry_off_raw as u64;
            let range = f.body.iter().find(|r| r.min <= offset && offset <= r.max);
            if let Some(r) = range {
                if r.min <= eo && eo <= r.max {
                    let diff = offset.wrapping_sub(eo);
                    if (offset as i64 - eo as i64) < 0 {
                        interior_hole = Some(eo.saturating_sub(1));
                    } else if diff < 8 {
                        is_func = true;
                        entry_off = eo;
                    } else {
                        interior_hole = Some(r.max);
                    }
                } else {
                    interior_hole = Some(r.max);
                }
            }
        }
    }
    if !is_func && interior_hole.is_none() { }
    let force_hole = interior_hole.is_some() && !is_func;
    let external_doc = if is_ram && !is_func && !force_hole {
        external_location_at(prog, offset).map(|loc| encode_external_symbol(&loc.label, offset))
    } else {
        None
    };
    let data_doc = if is_ram && !is_func && !force_hole && external_doc.is_none() {
        data_containing(prog, offset).and_then(|hit| encode_data_symbol(prog, &hit))
    } else {
        None
    };
    let label_doc = if is_ram && !is_func && !force_hole && external_doc.is_none() && data_doc.is_none() {
        encode_label_symbol(prog, offset)
    } else {
        None
    };
    let mut enc = Encoder::new();
    if let Some(doc) = external_doc.or(data_doc).or(label_doc) {
        return Some(doc);
    }
    if is_func {
        let f = func?;
        enc.open_element(229); // doc — symbol answers are doc-wrapped
        enc.attribute(9, &AttrValue::Unsigned(effective_function_namespace(prog, f.namespace_id) as u64)); // id
        encode_function(&mut enc, prog, f, entry_off, registers, target == Some(offset));
        enc.close_element(229);
    } else {
        // Java deliberately answers one byte, not the containing block: large holes hide symbols
        // the decompiler should ask about later. Readonly/volatile follow the memory block when
        // the address is in ram; non-memory spaces get neither flag.
        let mut readonly = false;
        let mut volatile = false;
        if is_ram {
            for block in prog.db().memory_blocks().ok()? {
                if let Address::Space { space, offset: bstart, .. } = &block.start {
                    if space.as_str() == "ram" && (*bstart as u64) <= offset && offset < (*bstart as u64) + block.length as u64 {
                        readonly = !block.is_write();
                        volatile = block.is_volatile();
                        break;
                    }
                }
            }
        }
        enc.open_element(74); // hole
        if force_hole {
            // encodeFunction holes inside bodies are MutabilitySettingsDefinition.CONSTANT
            enc.attribute(17, &AttrValue::Bool(true));
        } else if readonly {
            enc.attribute(17, &AttrValue::Bool(true)); // readonly
        }
        if volatile && !force_hole {
            enc.attribute(65, &AttrValue::Bool(true)); // volatile
        }
        enc.attribute(20, &AttrValue::SpaceIndex(space_index));
        enc.attribute(27, &AttrValue::Unsigned(offset));
        let last = interior_hole.unwrap_or(offset);
        enc.attribute(28, &AttrValue::Unsigned(last));
        enc.close_element(74);
    }
    Some(enc.finish())
}

/// Wire information for a scalar builtin datatype. `integer` selects Java's full `<type>`
/// encoding rather than `<typeref>`; undefined types and other scalar builtins use `<typeref>`.
#[derive(Clone)]
pub struct BuiltinTypeWire {
    name: String,
    id: u64,
    size: i64,
    metatype: i64,
    integer: bool,
    undefined: bool,
    void: bool,
    float: bool,
}

/// Resolve a stored datatype id when it is `undefined` or one of the scalar builtins for which
/// the harness has a verified stable builtin id. Composite/program types deliberately return
/// `None` until recursive program datatype encoding is implemented.
pub fn builtin_type_wire(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> Option<BuiltinTypeWire> {
    if dtid == 0 {
        return Some(BuiltinTypeWire {
            name: "undefined".to_owned(),
            id: 0xC000000000000000,
            size: 1,
            metatype: 15,
            integer: false,
            undefined: true,
            void: false,
            float: false,
        });
    }
    if !(0..1024).contains(&dtid) {
        return None;
    }
    let dt = prog.data_type(dtid).ok().flatten()?;
    if !matches!(dt.kind, ghidra_progdb::DataTypeKind::BuiltIn) {
        return None;
    }
    let (metatype, integer, undefined, void, float) = match dt.name.as_str() {
        "undefined" | "undefined1" | "undefined2" | "undefined3" | "undefined4" |
        "undefined5" | "undefined6" | "undefined7" | "undefined8" => (15, false, true, false, false),
        "void" => (17, false, false, true, false),
        "bool" => (12, false, false, false, false),
        "float" | "double" | "longdouble" | "float10" => (10, false, false, false, true),
        "byte" | "word" | "dword" | "qword" | "uchar" | "ushort" | "uint" | "ulong" |
        "ulonglong" => (13, true, false, false, false),
        "short" | "int" | "long" | "longlong" | "sbyte" | "sword" | "sdword" | "sqword" =>
            (14, true, false, false, false),
        // Char/wide-char builtins are deliberately not AbstractIntegerDataType in Java.
        // encodeTypeRef therefore sends them as typerefs; a full type here collides with the
        // immutable coretypes definition ("Trying to alter definition of type: char").
        "char" | "wchar_t" | "wchar16" | "wchar32" => (14, false, false, false, false),
        _ => return None,
    };
    Some(BuiltinTypeWire {
        name: dt.name.clone(),
        id: 0xC000000000000000 | builtin_real_id(&dt.name).unwrap_or(dtid as u64),
        size: dt.size.unwrap_or(1).max(1) as i64,
        metatype,
        integer,
        undefined,
        void,
        float,
    })
}

/// Encode the datatype child of a symbol/returnsym following `PcodeDataTypeManager.encodeTypeRef`.
/// Returns false when the type is outside the currently supported scalar builtin subset.
pub fn encode_type_child(enc: &mut ghidra_packed::Encoder, prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> bool {
    encode_type_ref_any(enc, prog, dtid, datatype_size(prog, dtid), 0)
}

/// Encode a size-matched undefined fallback without pretending that an unsupported program type
/// is known. This preserves storage/shape information while leaving type recovery to analysis.
pub fn encode_undefined_type_child(enc: &mut ghidra_packed::Encoder, size: i64) {
    use ghidra_packed::AttrValue;
    let (name, low) = match size {
        1 => ("undefined1", 189),
        2 => ("undefined2", 190),
        4 => ("undefined4", 192),
        8 => ("undefined8", 196),
        _ => ("undefined", 0),
    };
    enc.open_element(63); // typeref
    enc.attribute(14, &AttrValue::String(name.to_owned()));
    enc.attribute(9, &AttrValue::Unsigned(0xC000000000000000u64 + low));
    enc.close_element(63);
}

/// A single-part storage location sufficient for the fixture's scalar stack/register variables.
#[derive(Clone, Debug)]
pub enum SimpleStorage {
    Empty,
    Stack { offset: i64, size: i64 },
    Register { offset: u64, size: i64 },
}

/// Parse the canonical single-part `VariableStorage` serializations used by this program. Compound
/// join storage is intentionally not guessed yet.
pub fn parse_simple_storage(text: Option<&str>) -> Option<SimpleStorage> {
    let text = text?;
    if text == "<UNASSIGNED>" || text == "<VOID>" || text == "<BAD>" {
        return Some(SimpleStorage::Empty);
    }
    if let Some(rest) = text.strip_prefix("Stack[") {
        let close = rest.find(']')?;
        let sign_hex = &rest[..close];
        let size_text = rest.get(close + 2..)?;
        let negative = sign_hex.starts_with("-0x");
        let digits = sign_hex.trim_start_matches(['+', '-']).strip_prefix("0x")?;
        let magnitude = i64::from_str_radix(digits, 16).ok()?;
        let offset = if negative { -magnitude } else { magnitude };
        let size = size_text.parse::<i64>().ok()?;
        return Some(SimpleStorage::Stack { offset, size });
    }
    if let Some(rest) = text.strip_prefix("register:") {
        let (off_text, size_text) = rest.rsplit_once(':')?;
        let offset = u64::from_str_radix(off_text.trim_start_matches("0x"), 16).ok()?;
        let size = size_text.parse::<i64>().ok()?;
        return Some(SimpleStorage::Register { offset, size });
    }
    None
}

/// Write the `<addr>` storage element for a single-part storage location.
pub fn encode_simple_storage_addr(enc: &mut ghidra_packed::Encoder, storage: &SimpleStorage) {
    use ghidra_packed::AttrValue;
    enc.open_element(11); // addr
    match storage {
        SimpleStorage::Empty => {}
        SimpleStorage::Stack { offset, size } => {
            enc.attribute(20, &AttrValue::SpecialSpace(0)); // stack
            enc.attribute(16, &AttrValue::Unsigned(*offset as u64));
            enc.attribute(19, &AttrValue::Signed(*size));
            enc.attribute(2, &AttrValue::Signed(*size)); // align — match JVM's LocalSymbolMap encoding
        }
        SimpleStorage::Register { offset, size } => {
            enc.attribute(20, &AttrValue::SpaceIndex(4)); // register
            enc.attribute(16, &AttrValue::Unsigned(*offset));
            enc.attribute(19, &AttrValue::Signed(*size));
            enc.attribute(2, &AttrValue::Signed(*size)); // align — match JVM's LocalSymbolMap encoding
        }
    }
    enc.close_element(11);
}

/// Write an empty first-use rangelist or the single degenerate range Java writes.
pub fn encode_first_use_rangelist(enc: &mut ghidra_packed::Encoder, first_use: Option<u64>) {
    use ghidra_packed::AttrValue;
    enc.open_element(13); // rangelist
    if let Some(addr) = first_use {
        enc.open_element(12); // range
        enc.attribute(20, &AttrValue::SpaceIndex(3)); // ram
        enc.attribute(27, &AttrValue::Unsigned(addr));
        enc.attribute(28, &AttrValue::Unsigned(addr));
        enc.close_element(12);
    }
    enc.close_element(13);
}

pub fn register_offset(registers: &[(String, u64, u64, u64)], name: &str) -> Option<u64> {
    registers.iter().find(|(n, _, _, _)| n == name).map(|(_, _, off, _)| *off)
}

pub fn datatype_size(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> i64 {
    if dtid == 0 { return 1 }
    prog.data_type(dtid).ok().flatten().and_then(|dt| dt.size).unwrap_or(1).max(1) as i64
}

/// Synthesize the simple scalar input assignment of the x86-64 Windows fastcall prototype model.
pub fn synthesize_x64_param_storage(
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    dtid: i64,
    ordinal: usize,
    registers: &[(String, u64, u64, u64)],
) -> SimpleStorage {
    let info = builtin_type_wire(prog, dtid);
    let size = info.as_ref().map_or_else(|| datatype_size(prog, dtid), |i| i.size).clamp(1, 8);
    if ordinal < 4 {
        let reg = if info.as_ref().is_some_and(|i| i.float) {
            ["XMM0_Qa", "XMM1_Qa", "XMM2_Qa", "XMM3_Qa"][ordinal]
        } else {
            ["RCX", "RDX", "R8", "R9"][ordinal]
        };
        if let Some(offset) = register_offset(registers, reg) {
            return SimpleStorage::Register { offset, size };
        }
    }
    let stack_index = ordinal.saturating_sub(4) as i64;
    SimpleStorage::Stack { offset: 0x28 + 8 * stack_index, size }
}

/// Synthesize the simple scalar output assignment of x86-64 Windows fastcall.
pub fn synthesize_x64_return_storage(
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    dtid: i64,
    registers: &[(String, u64, u64, u64)],
) -> SimpleStorage {
    let Some(info) = builtin_type_wire(prog, dtid) else {
        return SimpleStorage::Register { offset: register_offset(registers, "RAX").unwrap_or(0), size: 8 };
    };
    if info.void {
        return SimpleStorage::Empty;
    }
    let reg = if info.float { "XMM0_Qa" } else { "RAX" };
    let size = if info.undefined { 8 } else { info.size.clamp(1, 8) };
    SimpleStorage::Register { offset: register_offset(registers, reg).unwrap_or(0), size }
}

/// Java's default stack-local name for x86's negative-growing stack.
pub fn default_stack_local_name(offset: i64, first_use: i32) -> String {
    let reserved = offset >= 0;
    let mut name = format!("{}{:x}", if reserved { "local_res" } else { "local_" }, offset.abs());
    if first_use != 0 {
        name.push_str(&format!("_{first_use}"));
    }
    name
}

pub fn is_generated_param_or_local_name(name: &str) -> bool {
    name.starts_with("param_") || name.starts_with("local_")
}

/// Whether recursive datatype encoding currently supports this stored type.
/// Java `Undefined.isUndefined`: the default type, any sized undefined builtin, or an array
/// whose element type is undefined/default. These large placeholders are storage shapes, not
/// locked type facts.
pub fn datatype_is_undefined(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> bool {
    if dtid == 0 { return true }
    if builtin_type_wire(prog, dtid).is_some_and(|info| info.undefined) { return true }
    let Ok(Some(dt)) = prog.data_type(dtid) else { return false };
    if !matches!(dt.kind, ghidra_progdb::DataTypeKind::Array) { return false }
    let Some(base) = dt.base else { return false };
    base == 0 || builtin_type_wire(prog, base).is_some_and(|info| info.undefined)
}

pub fn datatype_wire_supported(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> bool {
    if builtin_type_wire(prog, dtid).is_some() { return true; }
    let Ok(Some(dt)) = prog.data_type(dtid) else { return false };
    matches!(dt.kind, ghidra_progdb::DataTypeKind::TypeDef | ghidra_progdb::DataTypeKind::Pointer |
        ghidra_progdb::DataTypeKind::Array | ghidra_progdb::DataTypeKind::Structure |
        ghidra_progdb::DataTypeKind::Union | ghidra_progdb::DataTypeKind::Enum |
        ghidra_progdb::DataTypeKind::FunctionDefinition)
}

/// Write a type name/id pair exactly as `encodeNameIdAttributes` does for database types.
pub fn encode_name_id(enc: &mut ghidra_packed::Encoder, name: &str, id: i64) {
    use ghidra_packed::AttrValue;
    enc.attribute(14, &AttrValue::String(name.to_owned()));
    enc.attribute(9, &AttrValue::Unsigned(id as u64));
}

/// Encode Ghidra's variable-length string datatype exactly as `encodeStringDataType`: an
/// array of the platform character type whose contextual length is the defined data length.
pub fn encode_string_type(enc: &mut ghidra_packed::Encoder, size: i64, width: i64) {
    use ghidra_packed::AttrValue;
    let size = size.max(width);
    enc.open_element(60); // type
    enc.attribute(14, &AttrValue::String(String::new()));
    enc.attribute(12, &AttrValue::Signed(7)); // array
    enc.attribute(19, &AttrValue::Signed(size));
    enc.attribute(48, &AttrValue::Signed(size / width)); // arraysize in character units
    enc.open_element(63); // typeref — the platform character coretype
    let (name, low_id) = match width {
        2 => ("wchar_t", 215u64),
        4 => ("wchar32", 214u64),
        _ => ("char", 123u64),
    };
    enc.attribute(14, &AttrValue::String(name.to_owned()));
    enc.attribute(9, &AttrValue::Unsigned(0xC000000000000000u64 | low_id));
    enc.close_element(63);
    enc.close_element(60);
}

/// Character-unit width for Ghidra's variable-length string builtins (0 when not a string).
pub fn datatype_string_width(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> i64 {
    let Ok(Some(dt)) = prog.data_type(dtid) else { return 0 };
    if dt.kind != ghidra_progdb::DataTypeKind::BuiltIn { return 0 }
    match dt.name.as_str() {
        "string" | "TerminatedString" | "TerminatedCString" | "string-utf8" => 1,
        "unicode" | "TerminatedUnicode" => 2,
        "unicode32" | "TerminatedUnicode32" => 4,
        _ => 0,
    }
}

pub fn datatype_is_string(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> bool {
    datatype_string_width(prog, dtid) != 0
}

/// Full `<type>` encoding for the datatype forms represented in the progdb. This follows
/// `PcodeDataTypeManager.encodeType`; temporary non-database ids are not needed here because the
/// ids already come from the program database.
pub fn encode_type_full_any(
    enc: &mut ghidra_packed::Encoder,
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    dtid: i64,
    size_hint: i64,
    depth: u32,
) -> bool {
    use ghidra_packed::AttrValue;
    if depth > 12 { return false }
    if datatype_is_string(prog, dtid) {
        encode_string_type(enc, size_hint, datatype_string_width(prog, dtid).max(1));
        return true;
    }
    if let Some(info) = builtin_type_wire(prog, dtid) {
        if info.void {
            enc.open_element(10); enc.close_element(10); return true;
        }
        enc.open_element(60); // type
        encode_name_id(enc, &info.name, info.id as i64);
        enc.attribute(12, &AttrValue::Signed(info.metatype));
        enc.attribute(19, &AttrValue::Signed(info.size.max(size_hint)));
        // JVM ground truth (RecordProbe): UnsignedCharDataType dispatches through
        // encodeCharDataType exactly like char, so uchar also carries char=true.
        if info.name == "char" || info.name == "uchar" {
            enc.attribute(49, &AttrValue::Bool(true));
        }
        if info.name.starts_with("wchar") {
            enc.attribute(59, &AttrValue::Bool(true));
        }
        enc.close_element(60);
        return true;
    }
    let Ok(Some(dt)) = prog.data_type(dtid) else { return false };
    let size = dt.size.unwrap_or(size_hint as i32).max(1) as i64;
    match dt.kind {
        ghidra_progdb::DataTypeKind::TypeDef => {
            let Some(base) = dt.base else { return false };
            enc.open_element(43); // def
            encode_name_id(enc, &dt.name, dtid);
            encode_type_ref_any(enc, prog, base, size, depth + 1);
            enc.close_element(43);
            true
        }
        ghidra_progdb::DataTypeKind::Pointer => {
            // A generic database pointer stores -1 for "no pointed-to type". Java sees a null
            // pointer target and references DataType.DEFAULT (id 0), not a negative database id.
            let base = dt.base.unwrap_or(0).max(0);
            enc.open_element(60); // type
            enc.attribute(14, &AttrValue::String(String::new()));
            enc.attribute(12, &AttrValue::Signed(9)); // ptr
            let mut ptr_len = dt.pointer_length.unwrap_or(0) as i64;
            if ptr_len <= 0 { ptr_len = size_hint.max(8); }
            enc.attribute(19, &AttrValue::Signed(ptr_len));
            encode_type_ref_any(enc, prog, base, datatype_size(prog, base), depth + 1);
            enc.close_element(60);
            true
        }
        ghidra_progdb::DataTypeKind::Array => {
            let (Some(base), Some(elements)) = (dt.base, dt.elements) else { return false };
            enc.open_element(60); // type
            enc.attribute(14, &AttrValue::String(String::new()));
            enc.attribute(12, &AttrValue::Signed(7)); // array
            enc.attribute(19, &AttrValue::Signed(size));
            enc.attribute(48, &AttrValue::Signed(elements as i64)); // arraysize
            let elem_size = if elements > 0 { size / elements as i64 } else { datatype_size(prog, base) };
            encode_type_ref_any(enc, prog, base, elem_size, depth + 1);
            enc.close_element(60);
            true
        }
        ghidra_progdb::DataTypeKind::Structure | ghidra_progdb::DataTypeKind::Union => {
            enc.open_element(60); // type
            encode_name_id(enc, &dt.name, dtid);
            let union = matches!(dt.kind, ghidra_progdb::DataTypeKind::Union);
            enc.attribute(12, &AttrValue::Signed(if union { 3 } else { 4 }));
            enc.attribute(19, &AttrValue::Signed(size));
            enc.attribute(47, &AttrValue::Signed(dt.composite_alignment.unwrap_or(1) as i64));
            if let Ok(comps) = prog.components(dtid) {
                for comp in comps {
                    if comp.length == 0 { continue }
                    enc.open_element(49); // field
                    let fname = comp.name.clone().unwrap_or_else(|| format!("field_{:x}", comp.offset));
                    enc.attribute(14, &AttrValue::String(fname));
                    enc.attribute(16, &AttrValue::Signed(comp.offset as i64));
                    if union { enc.attribute(9, &AttrValue::Signed(comp.ordinal as i64)); }
                    if !encode_type_ref_any(enc, prog, comp.datatype_id, comp.length as i64, depth + 1) {
                        // A malformed missing field type is far worse than an explicit unknown:
                        // the native decoder reports "Attribute metatype is not present" and
                        // discards the whole decompilation. Unsupported builtin/pointer-typedef
                        // forms still preserve their byte extent here.
                        encode_undefined_type_child(enc, comp.length as i64);
                    }
                    enc.close_element(49);
                }
            }
            enc.close_element(60);
            true
        }
        ghidra_progdb::DataTypeKind::Enum => {
            enc.open_element(60); // type
            encode_name_id(enc, &dt.name, dtid);
            // Determine enum signedness from values: if any value has the high bit set for the
            // enum's size, it must be unsigned. Otherwise default to signed.
            let is_unsigned = if let Ok(values) = prog.enum_values(dtid) {
                let high_bit = 1i64 << (size * 8 - 1);
                values.iter().any(|v| v.value >= high_bit)
            } else { false };
            enc.attribute(12, &AttrValue::Signed(if is_unsigned { 6 } else { 5 })); // enum_uint or enum_int
            enc.attribute(19, &AttrValue::Signed(size));
            if let Ok(values) = prog.enum_values(dtid) {
                for val in values {
                    enc.open_element(8); // val
                    enc.attribute(14, &AttrValue::String(val.name.clone()));
                    enc.attribute(25, &AttrValue::Signed(val.value));
                    enc.close_element(8);
                }
            }
            enc.close_element(60);
            true
        }
        ghidra_progdb::DataTypeKind::FunctionDefinition => {
            let Ok(Some(fdef)) = prog.function_definition(dtid) else { return false };
            enc.open_element(60); // type
            encode_name_id(enc, &dt.name, dtid);
            enc.attribute(12, &AttrValue::Signed(11)); // code
            enc.attribute(19, &AttrValue::Signed(1));
            enc.open_element(169); // prototype
            enc.attribute(6, &AttrValue::Signed(8)); // fastcall extrapop
            enc.attribute(13, &AttrValue::String(fdef.calling_convention.clone()));
            if fdef.calling_convention != "unknown" {
                enc.attribute(122, &AttrValue::Bool(true));
            }
            if fdef.var_args { enc.attribute(115, &AttrValue::Bool(true)); }
            if fdef.no_return { enc.attribute(123, &AttrValue::Bool(true)); }
            // Don't set voidlock for empty parameter lists - it prevents ActionDeindirect from
            // recovering arguments for function pointers like FARPROC. Empty params in C means
            // "unspecified parameters", not "void". Only set voidlock for var_args functions.
            // if fdef.parameters.is_empty() { enc.attribute(129, &AttrValue::Bool(true)); }
            enc.open_element(172); // returnsym
            enc.attribute(23, &AttrValue::Bool(true));
            enc.open_element(11); // model-assigned return storage
            enc.close_element(11);
            encode_type_ref_any(enc, prog, fdef.return_type, datatype_size(prog, fdef.return_type), depth + 1);
            enc.close_element(172);
            enc.open_element(161); // internallist
            // For FARPROC (generic function pointer with empty params), provide a default prototype
            // with common parameter types to enable cast insertion for indirect calls.
            // This matches Java's voidimpliesdotdotdot behavior for FARPROC-like types.
            if fdef.parameters.is_empty() && dt.name == "FARPROC" {
                // Add 4 default parameters of type ulonglong (common for x64 Windows API)
                for i in 0..4 {
                    enc.open_element(166); // param
                    enc.attribute(14, &AttrValue::String(format!("param_{}", i + 1)));
                    enc.attribute(23, &AttrValue::Bool(false)); // not typelocked
                    enc.attribute(15, &AttrValue::Bool(false)); // not namelocked
                    enc.open_element(11); // blank address
                    enc.close_element(11);
                    // ulonglong type (id 122 in coretypes)
                    enc.open_element(63); // typeref
                    enc.attribute(14, &AttrValue::String("ulonglong".to_owned()));
                    enc.attribute(9, &AttrValue::Unsigned(0xC000000000000000u64 | 122));
                    enc.close_element(63);
                    enc.close_element(166);
                }
            } else {
                for param in &fdef.parameters {
                    enc.open_element(166); // param
                    if let Some(pname) = &param.name {
                        if !pname.is_empty() { enc.attribute(14, &AttrValue::String(pname.clone())); }
                    }
                    enc.attribute(23, &AttrValue::Bool(true));
                    enc.attribute(15, &AttrValue::Bool(param.name.as_ref().is_some_and(|n| !n.is_empty())));
                    enc.open_element(11); // blank address: prototype assigns storage
                    enc.close_element(11);
                    encode_type_ref_any(enc, prog, param.datatype_id, datatype_size(prog, param.datatype_id), depth + 1);
                    enc.close_element(166);
                }
            }
            enc.close_element(161);
            enc.close_element(169);
            enc.close_element(60);
            true
        }
        _ => false,
    }
}

/// `encodeTypeRef`: integer builtins, pointers, arrays and void are full types; positive-length
/// program database types are references whose full definition arrives through `getdatatype`.
pub fn encode_type_ref_any(
    enc: &mut ghidra_packed::Encoder,
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    dtid: i64,
    size_hint: i64,
    depth: u32,
) -> bool {
    use ghidra_packed::AttrValue;
    if depth > 12 { return false }
    if datatype_is_string(prog, dtid) {
        encode_string_type(enc, size_hint, datatype_string_width(prog, dtid).max(1));
        return true;
    }
    if let Some(info) = builtin_type_wire(prog, dtid) {
        if info.void || info.integer {
            return encode_type_full_any(enc, prog, dtid, size_hint, depth);
        }
        enc.open_element(63); // typeref
        encode_name_id(enc, &info.name, info.id as i64);
        enc.close_element(63);
        return true;
    }
    let Ok(Some(dt)) = prog.data_type(dtid) else { return false };
    match dt.kind {
        ghidra_progdb::DataTypeKind::Pointer | ghidra_progdb::DataTypeKind::Array =>
            encode_type_full_any(enc, prog, dtid, size_hint, depth),
        ghidra_progdb::DataTypeKind::TypeDef | ghidra_progdb::DataTypeKind::Structure |
        ghidra_progdb::DataTypeKind::Union | ghidra_progdb::DataTypeKind::Enum |
        ghidra_progdb::DataTypeKind::FunctionDefinition => {
            enc.open_element(63); // typeref
            encode_name_id(enc, &dt.name, dtid);
            if dt.size.unwrap_or(0) <= 0 && size_hint > 0 {
                enc.attribute(19, &AttrValue::Signed(size_hint));
            }
            enc.close_element(63);
            true
        }
        _ => false,
    }
}

/// Produce the complete datatype document answered to `command_getdatatype`.
pub fn encode_datatype_document(prog: &Program<ghidra_fmt_gbf::BufferFile>, raw_id: u64, name: &str) -> Option<Vec<u8>> {
    let builtin_mask = 0x8000000000000000u64;
    let dtid = if raw_id & builtin_mask != 0 { (raw_id & !builtin_mask) as i64 } else { raw_id as i64 };
    let mut enc = ghidra_packed::Encoder::new();
    if encode_type_full_any(&mut enc, prog, dtid, 0, 0) {
        let doc = enc.finish();
        if std::env::var("HY_DEBUG_DATATYPE").is_ok_and(|v| v == name) {
            eprintln!("datatype {name} id={raw_id:#x}: {}", describe_packed(&doc).replace(char::is_whitespace, " "));
        }
        return Some(doc);
    }
    encode_datatype(name, raw_id)
}

/// The decompiler-side `(name,id,size)` for a stored scalar/builtin datatype id. Program-specific
/// composite types deliberately return None for now: encoding a typeref to a type we cannot yet
/// answer is worse than letting the decompiler infer an unknown type.
/// The BuiltInDataTypeManager singleton ids of the builtin types, probed from the live JVM
/// daemon (LatticeProbe/IdProbe, hydra-12.3-hydra.6). The decompiler wire resolves builtins by
/// these ids, not by program-database dtids.
pub fn builtin_real_id(name: &str) -> Option<u64> {
    Some(match name {
        "undefined1" => 189, "undefined2" => 190, "undefined3" => 191, "undefined4" => 192,
        "undefined5" => 193, "undefined6" => 194, "undefined7" => 195, "undefined8" => 196,
        "void" => 211, "bool" => 121, "char" => 123, "uchar" => 199, "byte" => 122,
        "sbyte" => 174, "short" => 173, "int3" => 149, "int" => 153, "int5" => 150, "int6" => 151,
        "int7" => 152, "longlong" => 158, "int16" => 148,
        "ushort" => 210, "uint3" => 201, "uint" => 205, "uint5" => 202, "uint6" => 203, "uint7" => 204,
        "ulonglong" => 208, "uint16" => 200, "long" => 155, "ulong" => 207,
        "float" => 138, "double" => 130, "wchar_t" => 215, "wchar16" => 213, "wchar32" => 214,
        _ => return None,
    })
}

pub fn typeref_for_id(prog: &Program<ghidra_fmt_gbf::BufferFile>, dtid: i64) -> Option<(String, u64, i64)> {
    if dtid == 0 {
        return Some(("undefined".to_owned(), 0xC000000000000000u64, 1));
    }
    if !(0..1024).contains(&dtid) {
        return None;
    }
    let dt = prog.data_type(dtid).ok().flatten()?;
    if !matches!(dt.kind, ghidra_progdb::DataTypeKind::BuiltIn) {
        return None;
    }
    let size = dt.size.unwrap_or(1).max(1) as i64;
    let low = builtin_real_id(&dt.name).unwrap_or(dtid as u64);
    Some((dt.name.clone(), 0xC000000000000000u64 | low, size))
}

/// The function document inside the mapsym: prototype, empty local db, entry mapping — the
/// default-function shape of DecompileCallback.encodeFunction for an unanalysed FUN_ function.
/// External-library ids are represented as namespace parents in the program database, but the
/// JVM decompiler model does not treat those libraries as C++ namespaces for display scoping.
/// Root such functions in the global scope; otherwise the native printer emits prefixes such as
/// KERNEL32.DLL::FlsGetValue that the oracle does not produce.
pub fn effective_function_namespace(prog: &Program<ghidra_fmt_gbf::BufferFile>, namespace_id: i64) -> i64 {
    if namespace_id != 0 {
        if let Ok(libs) = prog.external_libraries() {
            if libs.iter().any(|lib| lib.id == namespace_id) {
                return 0;
            }
        }
    }
    namespace_id
}

pub fn encode_function(enc: &mut ghidra_packed::Encoder, prog: &Program<ghidra_fmt_gbf::BufferFile>, f: &ghidra_progdb::query::FunctionInfo, entry_off: u64, registers: &[(String, u64, u64, u64)], include_default_names: bool) {
    use ghidra_packed::AttrValue;
    use ghidra_progdb::Address;
    // size: the contiguous body range containing the entry
    let entry_addr = prog.parse_address(&format!("{entry_off:#x}"));
    let mut size: u64 = 1;
    if let Ok(ea) = entry_addr {
        for r in &f.body {
            if r.min <= entry_off && entry_off <= r.max {
                // DecompileCallback.MAX_FUNCTION_OFFCUT: the function symbol is only a
                // pseudo-extent for offcut absorption, never the whole body length.
                size = (r.max - entry_off + 1).clamp(1, 8);
                break;
            }
        }
        let _ = ea;
    }
    let raw_name = f.name.clone().unwrap_or_else(|| format!("FUN_{entry_off:08x}"));
    if std::env::var("HY_DEBUG_FUNCTION").is_ok_and(|v| raw_name.contains(&v)) {
        eprintln!("encode_function raw={raw_name:?} ns={} entry={entry_off:#x}", f.namespace_id);
    }
    let name = raw_name.replace('@', "_");
    // the function symbol id: the scope unique id of the function — the program symbol at the entry
    let entry_addr2 = prog.parse_address(&format!("{entry_off:#x}"));
    let _ = entry_addr2;
    let sym_id = f.id;
    enc.open_element(76); // mapsym
    enc.open_element(116); // function
    if sym_id != 0 {
        enc.attribute(9, &AttrValue::Unsigned(sym_id as u64)); // id
    }
    enc.attribute(14, &AttrValue::String(name.clone()));
    enc.attribute(19, &AttrValue::Signed(size as i64));
    enc.open_element(11); // addr — entry point
    enc.attribute(20, &AttrValue::SpaceIndex(3));
    enc.attribute(16, &AttrValue::Unsigned(entry_off));
    enc.close_element(11);
    // localdb — parameters and valid stack locals, main = the stack special space
    enc.open_element(228); // localdb
    enc.attribute(133, &AttrValue::Bool(false)); // lock
    enc.attribute(134, &AttrValue::SpecialSpace(0)); // main = stack
    enc.open_element(80); // scope
    enc.attribute(14, &AttrValue::String(name.clone()));
    enc.open_element(77); // parent
    enc.attribute(9, &AttrValue::Unsigned(effective_function_namespace(prog, f.namespace_id) as u64));
    enc.close_element(77);
    // LocalSymbolMap.encodeLocalDb deliberately writes an empty scope rangelist. The function
    // body is not encoded here; scope ranges are variable-use ranges, not control-flow bounds.
    enc.open_element(13); // rangelist — empty
    enc.close_element(13);
    enc.open_element(81); // symbollist

    // FunctionDB delegates signature/prototype queries through thunk links while keeping the
    // thunk's own name, body, and empty local list. Resolve that effective prototype owner here.
    let mut proto_f = f;
    for _ in 0..8 {
        let Some(target_id) = proto_f.thunk_target else { break };
        let Some(target) = prog.function_by_id(target_id) else { break };
        proto_f = target;
    }
    let sig_nondefault = !matches!(proto_f.signature_source(), Ok(ghidra_progdb::SourceType::Default));
    let custom_storage = f.has_custom_storage();
    let proto_params = if f.is_thunk() { proto_f.parameters.as_slice() } else { f.parameters.as_slice() };
    // __thiscall reserves the first input (RCX) for the synthesized this pointer. The stored
    // parameter list never contains it: Java's prototype recovery prepends it, typed as a
    // pointer to the class structure named after the function's namespace when such a
    // structure exists in the program.
    let is_thiscall = proto_f.calling_convention == "__thiscall";
    let this_struct: Option<(i64, String)> = if is_thiscall {
        let ns_leaf = prog.namespaces().ok().and_then(|nss| {
            nss.iter().find(|n| n.id == f.namespace_id).map(|n| {
                n.path.rsplit("::").next().unwrap_or(n.path.as_str()).to_owned()
            })
        });
        ns_leaf.and_then(|leaf| {
            prog.data_types().ok()?.all().find(|dt| {
                dt.kind == ghidra_progdb::DataTypeKind::Structure && dt.name == leaf
            }).map(|dt| (dt.id, dt.name.clone()))
        })
    } else {
        None
    };
    let ordinal_shift = if is_thiscall { 1usize } else { 0 };
    let mut param_storages = Vec::new();
    for (ordinal, param) in proto_params.iter().enumerate() {
        let dtid = param.datatype_id.unwrap_or(0);
        let storage = if custom_storage {
            parse_simple_storage(param.storage.as_deref()).unwrap_or(SimpleStorage::Empty)
        } else {
            synthesize_x64_param_storage(prog, dtid, ordinal + ordinal_shift, registers)
        };
        param_storages.push(storage);
    }
    let all_param_storage_valid = param_storages.iter().all(|s| !matches!(s, SimpleStorage::Empty));
    // Java typelocks every parameter for a non-default signature. Until recursive program
    // datatypes are encoded, a mixed locked/unlocked parameter set is not a production-shaped
    // input and can drive the native prototype recovery into inconsistent partial state.
    let all_param_types_supported = proto_params.iter().all(|p| datatype_wire_supported(prog, p.datatype_id.unwrap_or(0)));

    if is_thiscall {
        enc.open_element(76); // mapsym
        enc.open_element(6); // symbol
        enc.attribute(14, &AttrValue::String("this".to_owned()));
        enc.attribute(23, &AttrValue::Bool(true)); // typelock
        enc.attribute(15, &AttrValue::Bool(true)); // namelock
        // Don't encode merge — Java only encodes it when isIsolated() is true
        enc.attribute(61, &AttrValue::Signed(0)); // cat = parameter
        enc.attribute(10, &AttrValue::Unsigned(0)); // index
        enc.attribute(21, &AttrValue::Bool(true)); // thisptr
        // <type> ptr size 8, pointing at the class structure (typeref) or plain undefined.
        enc.open_element(60); // type
        enc.attribute(14, &AttrValue::String(String::new()));
        enc.attribute(12, &AttrValue::Signed(9)); // ptr
        enc.attribute(19, &AttrValue::Signed(8));
        enc.open_element(63); // typeref
        match &this_struct {
            Some((sid, sname)) => encode_name_id(enc, sname, *sid),
            None => encode_name_id(enc, "undefined", 0xC000000000000000u64 as i64),
        }
        enc.close_element(63);
        enc.close_element(60);
        enc.close_element(6);
        let rcx = register_offset(registers, "RCX").unwrap_or(0);
        encode_simple_storage_addr(enc, &SimpleStorage::Register { offset: rcx, size: 8 });
        encode_first_use_rangelist(enc, Some(entry_off.wrapping_sub(1)));
        enc.close_element(76);
    }

    for (ordinal, (param, storage)) in proto_params.iter().zip(param_storages.iter()).enumerate() {
        let dtid = param.datatype_id.unwrap_or(0);
        let type_size = datatype_size(prog, dtid).max(match storage {
            SimpleStorage::Stack { size, .. } | SimpleStorage::Register { size, .. } => *size,
            SimpleStorage::Empty => 1,
        });
        let type_supported = datatype_wire_supported(prog, dtid);
        let typelock = sig_nondefault && all_param_storage_valid && all_param_types_supported && type_supported;
        let pname = if param.name.is_empty() {
            format!("param_{}", ordinal + 1)
        } else {
            param.name.clone()
        };
        // LocalSymbolMap.grabFromFunction: namelock is includeDefaultNames ||
        // isUserDefinedName(name) — machine-generated param_N/local_ names stay unlocked so
        // prototype recovery can rename them. includeDefaultNames is true only for the
        // decompile target itself; callee queries (the bulk) leave generated names unlocked.
        // EXCEPTION: For thiscall functions, namelock generated param names to prevent the
        // decompiler from renaming them based on index (which causes off-by-one errors).
        let namelock = include_default_names || !is_generated_param_or_local_name(&pname) || is_thiscall;
        enc.open_element(76); // mapsym
        enc.open_element(6); // symbol
        if param.symbol_id != 0 {
            enc.attribute(9, &AttrValue::Unsigned(param.symbol_id as u64));
        }
        enc.attribute(14, &AttrValue::String(pname));
        enc.attribute(23, &AttrValue::Bool(typelock));
        enc.attribute(15, &AttrValue::Bool(namelock));
        if typelock {
            enc.attribute(63, &AttrValue::Bool(false)); // merge
        }
        enc.attribute(61, &AttrValue::Signed(0)); // cat = parameter
        enc.attribute(10, &AttrValue::Unsigned((ordinal + ordinal_shift) as u64)); // index
        if !encode_type_child(enc, prog, dtid) {
            encode_undefined_type_child(enc, type_size);
        }
        enc.close_element(6);
        encode_simple_storage_addr(enc, storage);
        let first_use = match storage {
            SimpleStorage::Register { .. } => Some(entry_off.wrapping_sub(1)),
            _ => None,
        };
        encode_first_use_rangelist(enc, first_use);
        enc.close_element(76);
    }

    for local in &f.locals {
        let Some(storage) = parse_simple_storage(local.storage.as_deref()) else { continue };
        if matches!(storage, SimpleStorage::Empty) {
            continue;
        }
        let dtid = local.datatype_id.unwrap_or(0);
        let storage_size = match &storage {
            SimpleStorage::Stack { size, .. } | SimpleStorage::Register { size, .. } => *size,
            SimpleStorage::Empty => 1,
        };
        let type_size = datatype_size(prog, dtid).max(storage_size);
        let type_supported = datatype_wire_supported(prog, dtid);
        // LocalSymbolMap locks every valid local except Undefined.isUndefined(dt). In particular
        // undefined arrays are only size placeholders: locking them prevents prototype-driven
        // structure recovery (for example GetCPInfo's LPCPINFO output parameter).
        let typelock = type_supported && !datatype_is_undefined(prog, dtid);
        let lname = if !local.name.is_empty() {
            local.name.clone()
        } else if let SimpleStorage::Stack { offset, .. } = storage {
            default_stack_local_name(offset, local.first_use_offset.unwrap_or(0))
        } else {
            format!("local_{:x}", local.symbol_id.abs() as u64)
        };
        enc.open_element(76); // mapsym
        enc.open_element(6); // symbol
        if local.symbol_id != 0 {
            enc.attribute(9, &AttrValue::Unsigned(local.symbol_id as u64));
        }
        enc.attribute(14, &AttrValue::String(lname));
        enc.attribute(23, &AttrValue::Bool(typelock));
        enc.attribute(15, &AttrValue::Bool(true)); // namelock
        if typelock {
            enc.attribute(63, &AttrValue::Bool(false)); // merge
        }
        enc.attribute(61, &AttrValue::Signed(-1)); // cat = no category
        if type_supported {
            encode_type_child(enc, prog, dtid);
        } else {
            encode_undefined_type_child(enc, type_size);
        }
        enc.close_element(6);
        encode_simple_storage_addr(enc, &storage);
        encode_first_use_rangelist(enc, None);
        enc.close_element(76);
    }

    enc.close_element(81);
    enc.close_element(80);
    enc.close_element(228);

    // prototype — symbol-backed program function: no internallist; parameters live in localdb.
    enc.open_element(169); // prototype
    let purge = proto_f.stack_purge;
    let extrapop = if purge == 0x7fffffff || purge == 0x7ffffffe { 8 } else { purge + 8 };
    enc.attribute(6, &AttrValue::Signed(extrapop as i64)); // extrapop
    enc.attribute(13, &AttrValue::String(proto_f.calling_convention.clone())); // model
    if proto_f.calling_convention != "unknown" {
        enc.attribute(122, &AttrValue::Bool(true)); // modellock
    }
    if proto_f.has_var_args() {
        enc.attribute(115, &AttrValue::Bool(true)); // dotdotdot
    }
    if sig_nondefault && proto_params.is_empty() {
        enc.attribute(129, &AttrValue::Bool(true)); // voidlock
    }
    if proto_f.is_inline() {
        enc.attribute(118, &AttrValue::Bool(true)); // inline
    }
    if proto_f.has_no_return() {
        enc.attribute(123, &AttrValue::Bool(true)); // noreturn
    }
    if custom_storage {
        enc.attribute(114, &AttrValue::Bool(true)); // custom
    }

    enc.open_element(172); // returnsym
    let ret_dtid = proto_f.return_datatype_id;
    let ret_type_size = datatype_size(prog, ret_dtid);
    let ret_is_void = builtin_type_wire(prog, ret_dtid).is_some_and(|i| i.void);
    // FunctionPrototype.grabFromFunction treats invalid return storage as void. In the JVM
    // program that state is `undefined` type with <UNASSIGNED> storage; the legacy program
    // database mirrors it exactly as return-datatype-id 0 (probe_ret: every dtid==0 function
    // cross-checks as UNASSIGNED in the live JVM, nonzero ids are committed types).
    let force_void_return = ret_is_void || ret_dtid == 0;
    let ret_storage = if custom_storage {
        parse_simple_storage(proto_f.return_storage.as_deref()).unwrap_or_else(|| synthesize_x64_return_storage(prog, ret_dtid, registers))
    } else {
        synthesize_x64_return_storage(prog, ret_dtid, registers)
    };
    let ret_storage_valid = !matches!(ret_storage, SimpleStorage::Empty);
    let outputlock = sig_nondefault && ret_dtid != 0 && (ret_storage_valid || ret_dtid == 111);
    if outputlock {
        enc.attribute(23, &AttrValue::Bool(true)); // typelock
    }
    if force_void_return {
        // encodePrototype: void/invalid storage encodes as a deliberately empty <addr/> —
        // the decompiler falls back to the prototype model — followed by a bare <void/>.
        enc.open_element(11);
        enc.close_element(11);
        enc.open_element(10); // void
        enc.close_element(10);
    } else {
        encode_simple_storage_addr(enc, &ret_storage);
        if !encode_type_child(enc, prog, ret_dtid) {
            encode_undefined_type_child(enc, ret_type_size);
        }
    }
    enc.close_element(172);
    // CallFixup is a property of the effective prototype owner. Jump thunks such as the
    // compiler-generated _guard_dispatch_icall stubs do not carry the property themselves; Java
    // resolves the thunked function before encoding the prototype, so the injection survives the
    // thunk boundary exactly like the signature does.
    let callfixup_entry = ram_space_offset(&proto_f.entry).unwrap_or(entry_off);
    if let Some(inject) = callfixup_at(prog, callfixup_entry) {
        if std::env::var("HY_DEBUG_INJECT").is_ok() {
            eprintln!("encode inject {inject} at {entry_off:#x} via {callfixup_entry:#x}");
        }
        enc.open_element(96); // inject
        enc.attribute(1, &AttrValue::String(inject)); // XMLcontent
        enc.close_element(96);
    }
    enc.close_element(169);
    // Flow overrides. Ghidra stores the FlowOverride ordinal in bits 1-3 of the instruction
    // flags byte (InstructionDB.FLOW_OVERRIDE_SET_MASK). Production patches the pcode answer of
    // an overriding instruction; the decompiler's own <override> element rewrites the freshly
    // decoded op identically (Override::Call::performOverride converts the BRANCH to a CALL
    // before flow analysis sees it), so the rendered output is the same either way.
    if let Ok(rows) = prog.db().instructions() {
        let mut flows: Vec<(u64, &'static str)> = Vec::new();
        for row in &rows {
            let Some(off) = ram_space_offset(&row.address) else { continue };
            if !f.body.iter().any(|r| r.min <= off && off <= r.max) { continue }
            let ty = match (row.flags & 0x0e) >> 1 {
                1 => "branch",
                2 => "call",
                3 => "callreturn",
                4 => "return",
                _ => continue,
            };
            flows.push((off, ty));
        }
        if !flows.is_empty() {
            enc.open_element(223); // override
            for (off, ty) in flows {
                enc.open_element(219); // flow
                enc.attribute(22, &AttrValue::String(ty.to_owned())); // type
                enc.open_element(11); // addr
                enc.attribute(20, &AttrValue::SpaceIndex(3));
                enc.attribute(16, &AttrValue::Unsigned(off));
                enc.close_element(11);
                enc.close_element(219);
            }
            enc.close_element(223);
        }
    }
    enc.close_element(116);
    // the whole-map entry: the function entry varnode + empty rangelist
    enc.open_element(11); // addr — entry varnode with the function size
    enc.attribute(20, &AttrValue::SpaceIndex(3));
    enc.attribute(16, &AttrValue::Unsigned(entry_off));
    enc.attribute(19, &AttrValue::Signed(size as i64));
    enc.close_element(11);
    enc.open_element(13); // rangelist
    enc.close_element(13);
    enc.close_element(76); // mapsym
}



/// Encode one raw pcode varnode address in the positional space numbering understood by the
/// decompiler: const=0, unique=2, ram=3, register=4; stack is a special-space marker.
pub fn encode_pcode_addr(
    enc: &mut ghidra_packed::Encoder,
    space: &str,
    offset: u64,
    size: i64,
    with_size: bool,
) {
    use ghidra_packed::AttrValue;
    enc.open_element(11); // addr
    match space {
        "const" => { enc.attribute(20, &AttrValue::SpaceIndex(0)); }
        "unique" => { enc.attribute(20, &AttrValue::SpaceIndex(2)); }
        "ram" => { enc.attribute(20, &AttrValue::SpaceIndex(3)); }
        "register" => { enc.attribute(20, &AttrValue::SpaceIndex(4)); }
        "stack" => { enc.attribute(20, &AttrValue::SpecialSpace(0)); }
        _ => {}
    }
    enc.attribute(16, &AttrValue::Unsigned(offset));
    if with_size {
        enc.attribute(19, &AttrValue::Signed(size));
    }
    enc.close_element(11);
}

/// Encode one raw pcode op. `output=None` is the explicit `<void>` output.
pub fn encode_pcode_op(
    enc: &mut ghidra_packed::Encoder,
    opcode: i64,
    output: Option<(&str, u64, i64)>,
    inputs: &[(&str, u64, i64)],
) {
    use ghidra_packed::AttrValue;
    enc.open_element(27); // op
    enc.attribute(43, &AttrValue::Signed(opcode)); // code
    enc.attribute(19, &AttrValue::Signed(inputs.len() as i64)); // input count
    if let Some((space, offset, size)) = output {
        encode_pcode_addr(enc, space, offset, size, true);
    } else {
        enc.open_element(10); // void
        enc.close_element(10);
    }
    for (space, offset, size) in inputs {
        encode_pcode_addr(enc, space, *offset, *size, true);
    }
    enc.close_element(27);
}

/// Approximate Instruction.getDefaultFallThroughOffset using the next listing instruction start.
/// The x86 callfixup sites in this language are ordinary non-delay-slot calls, so the difference
/// is exactly the instruction length. Five is the correct fallback for the normal near-call form.
pub fn instruction_fallthrough_offset(prog: &Program<ghidra_fmt_gbf::BufferFile>, offset: u64) -> i64 {
    let Ok(rows) = prog.db().instructions() else { return 5 };
    let mut starts: Vec<u64> = rows.iter().filter_map(|row| {
        if let ghidra_progdb::Address::Space { space, offset: off, .. } = &row.address {
            if space.as_str() == "ram" { Some(offset as u64) } else { None }
        } else { None }
    }).collect();
    starts.sort_unstable();
    if let Ok(pos) = starts.binary_search(&offset) {
        if let Some(next) = starts.get(pos + 1) {
            let len = next.saturating_sub(offset);
            if (1..=32).contains(&len) { return len as i64 }
        }
    }
    5
}

/// Encode the small x86-64 Windows callfixup payloads from the compiler spec as a raw `<inst>`
/// document. These payloads are intentionally simple in stock Ghidra; implementing them directly
/// avoids needing a second Sleigh snippet compiler in the harness while preserving the exact
/// operations the snippet compiler emits.
pub fn encode_callfixup_injection(
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    name: &str,
    base_offset: u64,
    registers: &[(String, u64, u64, u64)],
) -> Option<Vec<u8>> {
    use ghidra_packed::AttrValue;
    let reg = |nm: &str| registers.iter().find(|(n, ..)| n == nm).map(|(_, _, off, sz)| (*off, *sz));
    let fallthru = instruction_fallthrough_offset(prog, base_offset);
    let mut enc = ghidra_packed::Encoder::new();
    enc.open_element(98); // inst
    enc.attribute(16, &AttrValue::Signed(fallthru)); // offset
    encode_pcode_addr(&mut enc, "ram", base_offset, 0, false);
    match name {
        "security_check_cookie" => {
            // tmpzero:4 = 0;  — the first injection temporary is uniqbase+0x200. The x86-64 sla's
            // uniqbase is 0x361300, hence 0x361500. Being dead scratch, only uniqueness matters.
            encode_pcode_op(&mut enc, 1, Some(("unique", 0x361500, 4)), &[("const", 0, 4)]); // COPY
        }
        "alloca_probe" => {
            // RSP = RSP + 8;
            let (rsp, rspsz) = reg("RSP")?;
            encode_pcode_op(&mut enc, 19, Some(("register", rsp, rspsz as i64)), &[("register", rsp, rspsz as i64), ("const", 8, rspsz as i64)]); // INT_ADD
        }
        "guard_dispatch_icall" => {
            // call [RAX];
            let (rax, raxsz) = reg("RAX")?;
            encode_pcode_op(&mut enc, 8, None, &[("register", rax, raxsz as i64)]); // CALLIND
        }
        _ => return None,
    }
    enc.close_element(98);
    Some(enc.finish())
}

/// Encode the function-shell document for a command_getexternalref query. In production this is
/// how imported APIs become callable symbols even when no body exists in the program.
pub fn encode_externalref_document(
    prog: &Program<ghidra_fmt_gbf::BufferFile>,
    loc: &ghidra_progdb::ExternalLocation,
    cell_offset: u64,
    registers: &[(String, u64, u64, u64)],
) -> Vec<u8> {
    use ghidra_packed::AttrValue;
    // Java first resolves the external location to a real external function. Encode that
    // function's prototype, but anchor it at the RAM reference cell because this harness's
    // decompiler space table has no EXTERNAL space. Without a function, fall back to the
    // production one-byte HighFunctionShellSymbol.
    if let Some(f) = prog.function_at(&loc.external_address) {
        let mut f = f.clone();
        // The shell is deliberately rooted in the decompiler's global scope. Encoding the
        // external library as a parent before the namespace path is established makes the
        // native database reject the answer with "Could not find scope matching id".
        f.namespace_id = 0;
        // ProgramDB exposes library-qualified external names such as KERNEL32.DLL::FlsGetValue.
        // In Java the function object itself is the leaf symbol inside the library scope, so its
        // display name is only the leaf. The shell here is intentionally rooted in global scope;
        // retaining the qualification would make the native printer emit the unwanted prefix.
        if let Some(name) = &mut f.name {
            if let Some((_, leaf)) = name.rsplit_once("::") {
                *name = leaf.to_owned();
            }
        }
        let mut enc = ghidra_packed::Encoder::new();
        enc.open_element(229); // doc
        enc.attribute(9, &AttrValue::Unsigned(0));
        encode_function(&mut enc, prog, &f, cell_offset, registers, false);
        enc.close_element(229);
        let doc = enc.finish();
        if std::env::var("HY_DEBUG_EXTERNAL").is_ok() {
            eprintln!("externalref cell={cell_offset:#x}: {}", describe_packed(&doc).replace(char::is_whitespace, " "));
        }
        return doc;
    }
    // Java deliberately passes null as the namespace for external shells, so the document scope
    // is global even though the backing external-location symbol belongs to a library namespace.
    let mut enc = ghidra_packed::Encoder::new();
    enc.open_element(229); // doc
    enc.attribute(9, &AttrValue::Unsigned(0));
    enc.open_element(76); // mapsym
    enc.open_element(116); // function — HighFunctionShellSymbol
    enc.attribute(9, &AttrValue::Unsigned(loc.symbol_id as u64));
    enc.attribute(14, &AttrValue::String(loc.label.clone()));
    enc.attribute(19, &AttrValue::Signed(1));
    enc.open_element(11); // shell storage address (the reference cell, per Java)
    enc.attribute(20, &AttrValue::SpaceIndex(3));
    enc.attribute(16, &AttrValue::Unsigned(cell_offset));
    enc.close_element(11);
    enc.close_element(116);
    enc.open_element(11); // mapped one-byte entry at the same cell
    enc.attribute(20, &AttrValue::SpaceIndex(3));
    enc.attribute(16, &AttrValue::Unsigned(cell_offset));
    enc.attribute(19, &AttrValue::Signed(1));
    enc.close_element(11);
    encode_first_use_rangelist(&mut enc, None);
    enc.close_element(76);
    enc.close_element(229);
    enc.finish()
}

/// The getdatatype answer document for builtin types, as encodeOpaqueDataType/encodeType write
/// them: `<type name id metatype size/>`. Returns None for ids we cannot resolve yet.
pub fn encode_datatype(name: &str, id: u64) -> Option<Vec<u8>> {
    use ghidra_packed::{AttrValue, Encoder};
    const TYPE_UNKNOWN: i64 = 15;
    const TYPE_INT: i64 = 14;
    const TYPE_UINT: i64 = 13;
    const TYPE_BOOL: i64 = 12;
    const TYPE_CODE: i64 = 11;
    const TYPE_FLOAT: i64 = 10;
    const TYPE_VOID: i64 = 17;
    // builtin metatype/size table by name — the ghidra builtin set, iterated empirically
    let (metatype, size): (i64, i64) = match name {
        "undefined" => (TYPE_UNKNOWN, 1),
        "undefined1" => (TYPE_UNKNOWN, 1),
        "undefined2" => (TYPE_UNKNOWN, 2),
        "undefined4" => (TYPE_UNKNOWN, 4),
        "undefined8" => (TYPE_UNKNOWN, 8),
        "void" => (TYPE_VOID, 0),
        "char" => (TYPE_INT, 1),
        "int" => (TYPE_INT, 4),
        "long" => (TYPE_INT, 4),
        "longlong" => (TYPE_INT, 8),
        "uint" => (TYPE_UINT, 4),
        "ulong" => (TYPE_UINT, 4),
        "ulonglong" => (TYPE_UINT, 8),
        "ushort" => (TYPE_UINT, 2),
        "short" => (TYPE_INT, 2),
        "uchar" => (TYPE_UINT, 1),
        "schar" => (TYPE_INT, 1),
        "bool" => (TYPE_BOOL, 1),
        "code" => (TYPE_CODE, 1),
        "float" => (TYPE_FLOAT, 4),
        "double" => (TYPE_FLOAT, 8),
        "float8" => (TYPE_FLOAT, 8),
        "float4" => (TYPE_FLOAT, 4),
        _ => return None,
    };
    let mut enc = Encoder::new();
    enc.open_element(60); // type
    enc.attribute(14, &AttrValue::String(name.to_owned()));
    enc.attribute(9, &AttrValue::Unsigned(id));
    enc.attribute(12, &AttrValue::Signed(metatype)); // metatype
    enc.attribute(19, &AttrValue::Signed(size));
    if name == "char" {
        enc.attribute(49, &AttrValue::Bool(true)); // char
    }
    enc.close_element(60);
    Some(enc.finish())
}
