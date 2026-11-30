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
    // The builtin type table, mirroring what the Java exporter writes for x86-64-win:
    // <type name metatype size/> entries inside <coretypes>. ids are ghidra builtin
    // type ids (negative space); exactness of ids matters only for typeref answers.
    let mut x = String::from("<coretypes>");
    // (name, metatype, size)
    let types: &[(&str, &str, i32)] = &[
        ("void", "void", 0),
        ("bool", "bool", 1),
        ("byte", "uint", 1), ("word", "uint", 2), ("dword", "uint", 4), ("qword", "uint", 8),
        ("char", "int", 1),
        ("short", "int", 2), ("int", "int", 4), ("long", "int", 4), ("longlong", "int", 8),
        ("sbyte", "int", 1), ("sword", "int", 2), ("sdword", "int", 4), ("sqword", "int", 8),
        ("uchar", "uint", 1), ("ushort", "uint", 2), ("uint", "uint", 4), ("ulong", "uint", 4), ("ulonglong", "uint", 8),
        ("float", "float", 4), ("double", "float", 8), ("longdouble", "float", 10),
        ("undefined", "unknown", 1), ("undefined1", "unknown", 1), ("undefined2", "unknown", 2),
        ("undefined4", "unknown", 4), ("undefined8", "unknown", 8),
        ("code", "code", 1), ("wchar", "int", 2),
    ];
    for (i, (name, meta, size)) in types.iter().enumerate() {
        x.push_str(&format!("<type name=\"{}\" metatype=\"{}\" size=\"{}\" id=\"{}\"/>", name, meta, size, 0xC000000000000000u64 + i as u64));
    }
    x.push_str("</coretypes>");
    x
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
    let mut snap = write_snapshot(&prog, generation);
    // CORRUPTION EXPERIMENT: flip the entry instruction bytes 8b4104 -> ffffff.
    // If the decompile output changes, the snapshot bytes ARE being read.
    if std::env::var("HY_CORRUPT_ENTRY").is_ok() {
        let pat = [0x8bu8, 0x41, 0x04, 0x83, 0xf8, 0x64];
        if let Some(pos) = snap.windows(pat.len()).position(|w| w == pat) {
            snap[pos] = 0xff; snap[pos+1] = 0xff; snap[pos+2] = 0xff;
            println!("CORRUPTED entry bytes at file offset {pos}");
        } else {
            println!("WARN: entry pattern not found in snapshot");
        }
    }

    println!("== reading specs");
    let pspec = std::fs::read(langdir.join("x86-64.pspec")).expect("pspec");
    let cspec = std::fs::read(langdir.join("x86-64-win.cspec")).expect("cspec");
    let sla = std::fs::read(langdir.join("x86-64.sla")).expect("sla");
    println!("pspec {} cspec {} sla {}", pspec.len(), cspec.len(), sla.len());
    // the store takes the byte snapshot and the .sla as PATHS, not contents
    let snap_path = std::env::temp_dir().join("hy-decomp-first.hysnap");
    std::fs::write(&snap_path, &snap).expect("write snapshot file");
    let snap_path_str = snap_path.to_string_lossy().as_bytes().to_vec();
    let sla_path_str = langdir.join("x86-64.sla").to_string_lossy().as_bytes().to_vec();
    println!("snapshot file {} bytes at {}", snap.len(), snap_path.display());

    // uniqbase from the .sla root (x86-64: 3543808)
    let tspec = tspec_xml(3543808);
    let coretypes = coretypes_xml();
    println!("tspec: {}", &tspec[..200.min(tspec.len())]);

    println!("== loading host");
    let lib = hy_decomp::Library::load(&dll, 1).expect("load host");
    println!("threads {} cap {}", lib.threads, lib.queue_capacity());

    println!("== creating store");
    let options: Vec<u8> = Vec::new();
    let make_store = || {
        let s = lib.store_new(&pspec, &cspec, tspec.as_bytes(), coretypes.as_bytes(), &options, &snap_path_str, &sla_path_str)
            .expect("store");
        s.set_program(b"flow-fixture"); // stable key: generations share the snapshot-bearing Architecture
        s
    };
    let mut store = make_store();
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

    println!("== pre-seeding all register answers");
    {
        use ghidra_packed::{AttrValue, Encoder};
        let mut block: Vec<u8> = Vec::new();
        for (name, space, offset, size) in &registers {
            let mut q = Encoder::new();
            q.open_element(253); // command_getregister
            q.attribute(14, &AttrValue::String(name.clone()));
            q.close_element(253);
            let query = q.finish();
            let resp = answer_query(&query, &userops, &registers, None).expect("register answer");
            block.extend_from_slice(&0u32.to_le_bytes());
            block.extend_from_slice(&(query.len() as u32).to_le_bytes());
            block.extend_from_slice(&query);
            block.extend_from_slice(&(resp.len() as u32).to_le_bytes());
            block.extend_from_slice(&resp);
        }
        store.put_bulk(&block).expect("pre-seed registers");
        println!("pre-seeded {} register answers", registers.len());
    }

    {
        // one-time store-wide configuration on the initial store; recreated stores re-export below
    }
    println!("== exporting context and decode registrations");
    // context: one word, the packed default (longMode bit0=1, addrsize bits4-5=2, opsize bits6-7=1
    // — the pspec context_set values at their sla bit positions), zero ranges for the fixture.
    let mut context_blob: Vec<u8> = Vec::new();
    context_blob.extend_from_slice(&2u32.to_le_bytes()); // words (the x86-64 context register is 64 bits)
    context_blob.extend_from_slice(&0x89000000u32.to_le_bytes()); // x86-64 long mode: longMode=1 (bit31), addrsize=2 (bits4-5), opsize=1 (bits6-7), MSB-first context packing // default value, low word
    context_blob.extend_from_slice(&0u32.to_le_bytes()); // default value, high word
    context_blob.extend_from_slice(&0u32.to_le_bytes()); // range count
    // decode: the instruction start offsets per space (ram), from the progdb listing
    let mut decode_blob: Vec<u8> = Vec::new();
    {
        let rows = prog.db().instructions().expect("instructions");
        let mut offsets: Vec<u64> = Vec::new();
        for row in &rows {
            if let ghidra_progdb::Address::Space { space, offset, .. } = &row.address {
                if space.as_str() == "ram" {
                    offsets.push(*offset as u64);
                }
            }
        }
        offsets.sort_unstable();
        let name = b"ram";
        decode_blob.extend_from_slice(&(name.len() as u32).to_le_bytes());
        decode_blob.extend_from_slice(name);
        decode_blob.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
        for off in &offsets {
            decode_blob.extend_from_slice(&off.to_le_bytes());
        }
        println!("decode: {} instruction offsets in ram", offsets.len());
    }

    store.put_context(&context_blob).expect("put_context");
    store.put_decode(&decode_blob).expect("put_decode");
    // force one decompile round then read the native state
    println!("== decompiling with the miss/refill loop");
    let mut all_answers: Vec<u8> = Vec::new();
    {
        use ghidra_packed::{AttrValue, Encoder};
        for (name, ..) in &registers {
            let mut q = Encoder::new();
            q.open_element(253);
            q.attribute(14, &AttrValue::String(name.clone()));
            q.close_element(253);
            let query = q.finish();
            let resp = answer_query(&query, &userops, &registers, None).expect("register answer");
            all_answers.extend_from_slice(&0u32.to_le_bytes());
            all_answers.extend_from_slice(&(query.len() as u32).to_le_bytes());
            all_answers.extend_from_slice(&query);
            all_answers.extend_from_slice(&(resp.len() as u32).to_le_bytes());
            all_answers.extend_from_slice(&resp);
        }
    }
    let mut round = 0;
    let mut rebind_round = false;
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
        if outcome.rc == 0 && !rebind_round {
            println!("DECOMPILE OK (pre-rebind) — architecture survives; running the rebind round");
            rebind_round = true;
            store = make_store();
            store.put_bulk(&all_answers).expect("put_bulk");
            store.put_context(&context_blob).expect("put_context");
            store.put_decode(&decode_blob).expect("put_decode");
            continue;
        }
        if outcome.rc == 0 {
            println!("DECOMPILE OK");
            println!("native state: {:?}", store.native_state());
            println!("profile (decodes, finds): {:?}", store.profile_counts());
            if let Some(hits) = store.hits() {
                let nonzero: Vec<String> = hits.iter().enumerate().filter(|(_, c)| **c > 0).map(|(i, c)| format!("cmd{i}={c}")).collect();
                println!("hits: {}", nonzero.join(" "));
            }
            if let Some(result) = &outcome.result {
                println!("result raw: {:02x?}", &result[..result.len().min(96)]);
                println!("result as text: {}", String::from_utf8_lossy(&result[..result.len().min(400)]));
                // extract the packed document embedded in the string frame and dump the tree
                let mut i = 0usize;
                while i + 4 <= result.len() {
                    if result[i] == 0 && result[i+1] == 0 && result[i+2] == 1 && result[i+3] == 14 {
                        let start = i + 4;
                        let mut end = start;
                        while end + 4 <= result.len() {
                            if result[end] == 0 && result[end+1] == 0 && result[end+2] == 1 { break; }
                            end += 1;
                        }
                        let packed = &result[start..end];
                        if let Ok(roots) = ghidra_packed::Decoder::new(packed).document() {
                            fn dump(el: &ghidra_packed::Element, depth: usize, out: &mut String) {
                                use ghidra_packed::ids;
                                let name = ids::element_name(el.id).map(|s| s.to_owned()).unwrap_or(format!("el{}", el.id));
                                out.push_str(&"  ".repeat(depth));
                                out.push_str(&name);
                                for (a, v) in &el.attributes {
                                    let an = ids::attribute_name(*a).map(|s| s.to_owned()).unwrap_or(format!("at{}", a));
                                    out.push_str(&format!(" {}={:?}", an, v));
                                }
                                out.push('\n');
                                for c in &el.children { dump(c, depth+1, out); }
                            }
                            let mut tree = String::new();
                            for r in &roots { dump(r, 0, &mut tree); }
                            std::fs::write("decomp_result_tree.txt", &tree).ok();
                            println!("result tree written ({} lines)", tree.lines().count());
                            let mut ctext = String::new();
                            for r in &roots { render_c(r, &mut ctext); }
                                ctext.push('\n');
                            std::fs::write("decomp_result_c.txt", &ctext).ok();
                            println!("== rendered C:");
                            println!("{}", ctext);
                        } else {
                            println!("packed decode failed");
                        }
                        break;
                    }
                    i += 1;
                }
            }
            break;
        }
        if let Some(reason) = store.native_state().1 {
            println!("native decode disabled: {reason}");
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
            {
                let mut dec0 = ghidra_packed::Decoder::new(query);
                let rid = dec0.document().ok().and_then(|d| d.first().map(|e| e.id)).unwrap_or(0);
                println!("  miss query root id {rid}");
            }
            match answer_query(query, &userops, &registers, Some(&prog)) {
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
        all_answers.extend_from_slice(&additions);
        store = make_store();
        store.put_bulk(&all_answers).expect("put_bulk");
        store.put_context(&context_blob).expect("put_context");
        store.put_decode(&decode_blob).expect("put_decode");
        println!("added answers, rerunning on a fresh store ({} answer bytes)", all_answers.len());
    }

}


/// Render the clang markup token stream into C text the way production does:
/// tokens with XMLcontent contribute their text; `break` elements emit a newline
/// followed by `indent` spaces.
fn render_c(el: &ghidra_packed::Element, out: &mut String) {
    use ghidra_packed::AttrValue;
    let name = ghidra_packed::ids::element_name(el.id).unwrap_or("");
    if name == "break" {
        out.push('\n');
        for (a, v) in &el.attributes {
            if ghidra_packed::ids::attribute_name(*a) == Some("indent") {
                if let AttrValue::Signed(n) = v {
                    for _ in 0..*n { out.push(' '); }
                }
            }
        }
    }
    for (a, v) in &el.attributes {
        if ghidra_packed::ids::attribute_name(*a) == Some("XMLcontent") {
            if let AttrValue::String(s) = v {
                out.push_str(s);
            }
        }
    }
    for c in &el.children {
        render_c(c, out);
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
fn answer_query(query: &[u8], userops: &[String], registers: &[(String, u64, u64, u64)], prog: Option<&Program<ghidra_fmt_gbf::BufferFile>>) -> Option<Vec<u8>> {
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
        245 => {
            // command_getcomments — the fixture carries no comments: the empty optional response
            // (response start/end only, exactly what writeOptional emits for an empty encoder)
        }
        256 => {
            // command_gettrackedregisters — tracked_pointset with the pspec tracked_set values
            // (DF=0 for x86-64), the register varnode pulled from the sla register table
            let (_, dfspace, dfwoffset, dfsize) = registers.iter().find(|(n, ..)| n == "DF")?;
            let mut enc = ghidra_packed::Encoder::new();
            use ghidra_packed::AttrValue;
            enc.open_element(125); // tracked_pointset
            let addr_el2 = root.children.iter().find(|c| c.id == 11)?;
            let off2 = addr_el2.attribute_integer(16)?;
            enc.attribute(20, &AttrValue::SpaceIndex(3));
            enc.attribute(16, &AttrValue::Unsigned(off2));
            enc.open_element(124); // set
            enc.attribute(20, &AttrValue::SpaceIndex(*dfspace));
            enc.attribute(16, &AttrValue::Unsigned(*dfwoffset));
            enc.attribute(19, &AttrValue::Signed(*dfsize as i64));
            enc.attribute(24, &AttrValue::Unsigned(0)); // val — DF=0 per the pspec tracked_set
            enc.close_element(124);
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
            let name = root.attribute_string(14)?.to_owned();
            let id = match root.attribute(9)? {
                ghidra_packed::AttrValue::Signed(v) => *v as u64,
                ghidra_packed::AttrValue::Unsigned(v) => *v,
                _ => return None,
            };
            let doc = encode_datatype(&name, id)?;
            const STRING_START: [u8; 4] = [0, 0, 1, 14];
            const STRING_END: [u8; 4] = [0, 0, 1, 15];
            out.extend_from_slice(&STRING_START);
            out.extend_from_slice(&doc);
            out.extend_from_slice(&STRING_END);
        }
        249 => {
            // command_getmappedsymbols — the address child; function or hole document
            let prog = prog?;
            let addr_el = root.children.iter().find(|c| c.id == 11)?;
            let offset = addr_el.attribute_integer(16)?;
            let doc = encode_mapped_symbols(prog, offset)?;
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

/// The getmappedsymbols answer document for the ram address `offset`: the function document when
/// the address is within [entry, entry+8) of a function whose body range contains its entry,
/// otherwise a hole spanning the rest of the containing memory block.
fn encode_mapped_symbols(prog: &Program<ghidra_fmt_gbf::BufferFile>, offset: u64) -> Option<Vec<u8>> {
    use ghidra_packed::{AttrValue, Encoder};
    use ghidra_progdb::Address;
    let addr = prog.parse_address(&format!("{offset:#x}")).ok()?;
    let func = prog.function_containing(&addr);
    let mut is_func = false;
    let mut entry_off = 0u64;
    if let Some(f) = func {
        if let Address::Space { offset: entry_off_raw, .. } = &f.entry {
            let eo = *entry_off_raw as u64;
            let diff = offset.wrapping_sub(eo);
            let range_ok = f.body.iter().any(|r| r.min <= eo && eo <= r.max);
            if range_ok && diff < 8 {
                is_func = true;
                entry_off = eo;
            }
        }
    }
    let mut enc = Encoder::new();
    if is_func {
        let f = func?;
        enc.open_element(229); // doc — symbol answers are doc-wrapped
        enc.attribute(9, &AttrValue::Unsigned(f.namespace_id as u64)); // id
        encode_function(&mut enc, prog, f, entry_off);
        enc.close_element(229);
    } else {
        // hole: from addr to the end of its memory block (best-effort region)
        let mut last = offset;
        for block in prog.db().memory_blocks().ok()? {
            if let Address::Space { space, offset: bstart, .. } = &block.start {
                if space.as_str() == "ram" && (*bstart as u64) <= offset && offset < (*bstart as u64) + block.length as u64 {
                    last = (*bstart as u64) + block.length as u64 - 1;
                    break;
                }
            }
        }
        enc.open_element(74); // hole
        enc.attribute(20, &AttrValue::SpaceIndex(3)); // ram
        enc.attribute(27, &AttrValue::Unsigned(offset));
        enc.attribute(28, &AttrValue::Unsigned(last));
        enc.close_element(74);
    }
    Some(enc.finish())
}

/// The function document inside the mapsym: prototype, empty local db, entry mapping — the
/// default-function shape of DecompileCallback.encodeFunction for an unanalysed FUN_ function.
fn encode_function(enc: &mut ghidra_packed::Encoder, prog: &Program<ghidra_fmt_gbf::BufferFile>, f: &ghidra_progdb::query::FunctionInfo, entry_off: u64) {
    use ghidra_packed::AttrValue;
    use ghidra_progdb::Address;
    // size: the contiguous body range containing the entry
    let entry_addr = prog.parse_address(&format!("{entry_off:#x}"));
    let mut size: u64 = 1;
    if let Ok(ea) = entry_addr {
        for r in &f.body {
            if r.min <= entry_off && entry_off <= r.max {
                size = r.max - entry_off + 1;
                break;
            }
        }
        let _ = ea;
    }
    if entry_off == 0x140001000 {
        println!("DBG size encode: size={} body={:?}", size, f.body.iter().map(|r| format!("{:#x}-{:#x} min-type max-type", r.min, r.max)).collect::<Vec<_>>());
    }
    let name = f.name.clone().unwrap_or_else(|| format!("FUN_{entry_off:08x}"));
    // the function symbol id: the scope unique id of the function — the program symbol at the entry
    let entry_addr2 = prog.parse_address(&format!("{entry_off:#x}"));
    let sym_id = entry_addr2.ok().and_then(|ea| {
        prog.symbols_at(&ea).into_iter().find(|s| s.parent_id == f.namespace_id || s.name == name).map(|s| s.id)
    }).unwrap_or(0);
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
    // localdb — empty, main = the stack special space
    enc.open_element(228); // localdb
    enc.attribute(133, &AttrValue::Bool(false)); // lock
    enc.attribute(134, &AttrValue::SpecialSpace(0)); // main = stack
    enc.open_element(80); // scope
    enc.attribute(14, &AttrValue::String(name.clone()));
    enc.open_element(77); // parent
    enc.attribute(9, &AttrValue::Unsigned(0));
    enc.close_element(77);
    enc.open_element(13); // rangelist — the function body extents, in ram
    for r in &f.body {
        enc.open_element(12); // range
        enc.attribute(20, &AttrValue::SpaceIndex(3)); // ram
        enc.attribute(27, &AttrValue::Unsigned(r.min as u64)); // first
        enc.attribute(28, &AttrValue::Unsigned(r.max as u64)); // last (inclusive)
        enc.close_element(12);
    }
    enc.close_element(13);
    enc.open_element(81); // symbollist
    enc.close_element(81);
    enc.close_element(80);
    enc.close_element(228);
    // prototype — __fastcall extrapop 8, undefined return
    enc.open_element(169); // prototype
    enc.attribute(6, &AttrValue::Signed(8)); // extrapop
    enc.attribute(13, &AttrValue::String("__fastcall".to_owned())); // model
    enc.open_element(172); // returnsym
    enc.open_element(11); // addr — RAX: register space 4, offset 0, size 8 (fastcall return)
    enc.attribute(20, &AttrValue::SpaceIndex(4));
    enc.attribute(16, &AttrValue::Unsigned(0));
    enc.attribute(19, &AttrValue::Signed(8));
    enc.close_element(11);
    enc.open_element(63); // typeref undefined
    enc.attribute(14, &AttrValue::String("undefined".to_owned()));
    enc.attribute(9, &AttrValue::Unsigned(0xC000000000000000));
    enc.close_element(63);
    enc.close_element(172);
    enc.close_element(169);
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

/// The getdatatype answer document for builtin types, as encodeOpaqueDataType/encodeType write
/// them: `<type name id metatype size/>`. Returns None for ids we cannot resolve yet.
fn encode_datatype(name: &str, id: u64) -> Option<Vec<u8>> {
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
        enc.attribute(105, &AttrValue::Bool(true)); // char — id uncertain, iterated empirically
    }
    enc.close_element(60);
    Some(enc.finish())
}
