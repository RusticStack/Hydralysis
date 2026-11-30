//! The first end-to-end store assembly experiment: open the flow fixture's progdb, write the
//! HYSNAP01 byte snapshot, assemble the spec strings, create a store, and attempt one decompile.
//! Prints exactly what the host answers — the iteration driver of the decompile lane.

use std::path::Path;

use ghidra_progdb::query::Program;
use ghidra_progdb::{AddressSpaces, SpaceDef};

fn x86_64_spaces() -> AddressSpaces {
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
fn write_snapshot(prog: &Program<ghidra_fmt_gbf::BufferFile>, generation: u64) -> Vec<u8> {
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
    let table_size = regions.len() * 24;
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
fn tspec_xml(uniqbase: u64) -> String {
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
fn coretypes_xml() -> String {
    // (name, size, metatype, id, char, utf) — metatypes: void=1? unknown; iterated empirically.
    // ids are the ghidra builtin ids (BUILTIN_ID_HEADER | ordinal), iterated empirically.
    String::from("<coretypes></coretypes>")
}

fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let engine = Path::new(r"C:\dev-overflow\hydra\backends\hydra-12.3-hydra.6");
    let dll = engine.join(r"Ghidra\Features\Decompiler\os\win_x86_64\hydra_decomp_host.dll");
    let langdir = engine.join(r"Ghidra\Processors\x86\data\languages");

    println!("== opening progdb");
    let prog = Program::open_file_lazy(&gbf, x86_64_spaces()).expect("open progdb");
    let generation = 1u64; // modification number stand-in: generations only need uniqueness
    let snap = write_snapshot(&prog, generation);

    println!("== reading specs");
    let pspec = std::fs::read(langdir.join("x86-64.pspec")).expect("pspec");
    let cspec = std::fs::read(langdir.join("x86-64-win.cspec")).expect("cspec");
    let sla = std::fs::read(langdir.join("x86-64.sla")).expect("sla");
    println!("pspec {} cspec {} sla {}", pspec.len(), cspec.len(), sla.len());

    // uniqbase from the .sla root (x86-64: 3543808)
    let tspec = tspec_xml(3543808);
    let coretypes = coretypes_xml();
    println!("tspec: {}", &tspec[..200.min(tspec.len())]);

    println!("== loading host");
    let lib = hy_decomp::Library::load(&dll, 2).expect("load host");
    println!("threads {} cap {}", lib.threads, lib.queue_capacity());

    println!("== creating store");
    let options: Vec<u8> = Vec::new();
    let store = lib
        .store_new(&pspec, &cspec, tspec.as_bytes(), coretypes.as_bytes(), &options, &snap, &sla)
        .expect("store");
    println!("store created");

    // entry address of FUN_140001000: packed <addr space ram offset>
    use ghidra_packed::{AttrValue, Encoder};
    let mut enc = Encoder::new();
    enc.open_element(11); // ELEM_ADDR
    enc.attribute(20, &AttrValue::SpaceIndex(3)); // ATTRIB_SPACE, ram
    enc.attribute(16, &AttrValue::Unsigned(0x140001000)); // ATTRIB_OFFSET
    enc.close_element(11);
    let entry = enc.finish();
    println!("entry packed: {} bytes", entry.len());

    println!("== extracting userops and registers from the sla");
    let userops = sla_userops(&sla);
    println!("userops: {:?}", userops);
    let registers = sla_registers(&sla);
    println!("registers: {} decoded, sample {:?}", registers.len(), registers.iter().take(2).collect::<Vec<_>>());

    println!("== decompiling with the miss/refill loop");
    let mut round = 0;
    loop {
        round += 1;
        if round > 40 {
            println!("round cap — stopping");
            break;
        }
        let outcome = store.decompile(&entry).expect("decompile call");
        println!(
            "round {round}: rc={} answered={} result={} miss_records={}",
            outcome.rc,
            outcome.answered,
            outcome.result.as_ref().map(|r| r.len()).unwrap_or(0),
            outcome.misses.len()
        );
        if outcome.rc == 0 {
            println!("DECOMPILE OK");
            if let Some(result) = &outcome.result {
                println!("result decoded: {}", describe_packed(result));
            }
            break;
        }
        if outcome.rc != 1 {
            if let Some(result) = &outcome.result {
                println!("error text: {}", String::from_utf8_lossy(result));
            }
            break;
        }
        // pairs: query, answer-fed
        let mut additions: Vec<u8> = Vec::new();
        let mut answered_any = false;
        let mut unknown: Vec<(u32, Vec<u8>)> = Vec::new();
        for pair in outcome.misses.chunks(2) {
            let query = &pair[0];
            if query.is_empty() {
                continue;
            }
            match answer_query(query, &userops, &registers) {
                Some(resp) => {
                    additions.extend_from_slice(&0u32.to_le_bytes()); // global scope: empty
                    additions.extend_from_slice(&(query.len() as u32).to_le_bytes());
                    additions.extend_from_slice(query);
                    additions.extend_from_slice(&(resp.len() as u32).to_le_bytes());
                    additions.extend_from_slice(&resp);
                    answered_any = true;
                }
                None => {
                    let mut dec = ghidra_packed::Decoder::new(query);
                    let root = dec.document().ok().and_then(|d| d.first().map(|e| e.id)).unwrap_or(0);
                    if !unknown.iter().any(|(id, _)| *id == root) {
                        unknown.push((root, query.clone()));
                    }
                }
            }
        }
        if !unknown.is_empty() {
            println!("unanswerable query kinds this round:");
            for (id, q) in &unknown {
                println!("  root id {id}: {}", describe_packed(q));
            }
        }
        if !answered_any {
            println!("no progress possible — stopping");
            break;
        }
        store.put_bulk(&additions).expect("put_bulk");
        println!("added answers, rerunning");
    }

}

/// Decode a packed query payload into a readable tree using the protocol-scope registry.
/// Decode a packed query payload into a readable tree using the protocol-scope registry.
fn describe_packed(bytes: &[u8]) -> String {
    use ghidra_packed::Decoder;
    if bytes.is_empty() {
        return String::from("(empty — the neutral answer)");
    }
    let mut dec = Decoder::new(bytes);
    let mut out = String::new();
    match dec.document() {
        Ok(roots) => {
            for root in &roots {
                describe_element(root, 0, &mut out);
            }
            out
        }
        Err(e) => format!("(decode error: {e})"),
    }
}

fn describe_element(el: &ghidra_packed::Element, depth: usize, out: &mut String) {
    use ghidra_packed::{ids, AttrValue};
    let name = ids::element_name(el.id).map(|s| s.to_owned()).unwrap_or_else(|| format!("elem{}", el.id));
    out.push_str(&format!("{}{} <{}>", "
".repeat(0), "  ".repeat(depth), name));
    for (aid, val) in &el.attributes {
        let an = ids::attribute_name(*aid).map(|s| s.to_owned()).unwrap_or_else(|| format!("attr{aid}"));
        let v = match val {
            AttrValue::String(s) => format!("\\\"{s}\\\""),
            AttrValue::Signed(v) => v.to_string(),
            AttrValue::Unsigned(v) => v.to_string(),
            AttrValue::Bool(b) => b.to_string(),
            AttrValue::SpaceIndex(v) => format!("space#{v}"),
            AttrValue::SpecialSpace(v) => format!("special#{v}"),
        };
        out.push_str(&format!(" {an}={v}"));
    }
    for child in &el.children {
        describe_element(child, depth + 1, out);
    }
}

/// Encode one framed answer for a query we can serve, as DecompileSnapshot.answer writes it:
/// QUERY_RESPONSE_START, content frames, QUERY_RESPONSE_END. None when the kind is unimplemented.
fn answer_query(query: &[u8], userops: &[String], registers: &[(String, u64, u64, u64)]) -> Option<Vec<u8>> {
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
            let name = root.attribute_string(1)?;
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
        _ => return None,
    }
    out.extend_from_slice(&QUERY_RESPONSE_END);
    Some(out)
}

/// The userop names of the language, in index order, decoded from the compiled .sla.
fn sla_userops(sla: &[u8]) -> Vec<String> {
    use ghidra_packed::Decoder;
    // sla = 'sla' magic + version byte + zlib-packed document
    if sla.len() < 5 || &sla[..3] != b"sla" {
        return Vec::new();
    }
    let mut z = flate2::read::ZlibDecoder::new(&sla[4..]);
    let mut packed = Vec::new();
    use std::io::Read;
    if z.read_to_end(&mut packed).is_err() {
        return Vec::new();
    }
    let mut dec = Decoder::new(&packed);
    let Ok(roots) = dec.document() else { return Vec::new() };
    let mut names = Vec::new();
    fn walk(el: &ghidra_packed::Element, names: &mut Vec<String>) {
        // sla-scope userop elements carry the operation name; document order is index order
        if el.id == 25 {
            if let Some(name) = el.attribute_string(1) {
                names.push(name.to_owned());
            }
        }
        for child in &el.children {
            walk(child, names);
        }
    }
    for root in &roots {
        walk(root, &mut names);
    }
    names
}

/// The register definitions of the language, as (name, space-index, offset, size), decoded from
/// the compiled .sla's varnode symbols in the register space. The space index is the sla's
/// positional space id (register = 4 for x86-64).
fn sla_registers(sla: &[u8]) -> Vec<(String, u64, u64, u64)> {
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
fn sla_packed(sla: &[u8]) -> Option<Vec<u8>> {
    if sla.len() < 5 || &sla[..3] != b"sla" {
        return None;
    }
    let mut z = flate2::read::ZlibDecoder::new(&sla[4..]);
    let mut packed = Vec::new();
    use std::io::Read;
    z.read_to_end(&mut packed).ok()?;
    Some(packed)
}
