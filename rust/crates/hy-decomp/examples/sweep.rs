//! The decompile oracle sweep: decompiles every fixture function through the native host and
//! diffs the rendering against the engine oracle. All program-state encoding lives in the
//! `hy-decomp` library; this harness is only orchestration and comparison.

use std::path::Path;

use ghidra_progdb::query::Program;
use hy_decomp::feed::answer_query;
use hy_decomp::render::{describe_packed, render_c};
use hy_decomp::specs::{coretypes_xml, options_packed, sla_registers, sla_userops, tspec_xml, write_snapshot, x86_64_spaces};

fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let engine = Path::new(r"C:\dev-overflow\hydra\backends\hydra-12.3-hydra.6");
    let dll = engine.join(r"Ghidra\Features\Decompiler\os\win_x86_64\hydra_decomp_host.dll");
    let langdir = engine.join(r"Ghidra\Processors\x86\data\languages");

    println!("== opening progdb");
    let prog = Program::open_file_lazy(&gbf, x86_64_spaces()).expect("open progdb");
    let generation = 1u64;
    let snap = write_snapshot(&prog, generation);

    let pspec = std::fs::read(langdir.join("x86-64.pspec")).expect("pspec");
    let cspec = std::fs::read(langdir.join("x86-64-win.cspec")).expect("cspec");
    let sla = std::fs::read(langdir.join("x86-64.sla")).expect("sla");
    let snap_path = std::env::temp_dir().join(format!("hy-decomp-sweep-{}.hysnap", std::process::id()));
    std::fs::write(&snap_path, &snap).expect("write snapshot file");
    let snap_path_str = snap_path.to_string_lossy().as_bytes().to_vec();
    let sla_path_str = langdir.join("x86-64.sla").to_string_lossy().as_bytes().to_vec();

    let tspec = tspec_xml(3543808);
    let coretypes = coretypes_xml();

    println!("== loading host");
    let lib = hy_decomp::Library::load(&dll, 1).expect("load host");

    let options: Vec<u8> = options_packed();
    let make_store = || {
        let s = lib.store_new(&pspec, &cspec, tspec.as_bytes(), coretypes.as_bytes(), &options, &snap_path_str, &sla_path_str)
            .expect("store");
        s.set_program(b"flow-fixture");
        s
    };

    println!("== extracting userops and registers from the sla");
    let userops = sla_userops(&sla);
    let registers = sla_registers(&sla);
    println!("userops {} registers {}", userops.len(), registers.len());

    // context + decode blobs (function-independent)
    let mut context_blob: Vec<u8> = Vec::new();
    context_blob.extend_from_slice(&2u32.to_le_bytes());
    context_blob.extend_from_slice(&0x89000000u32.to_le_bytes());
    context_blob.extend_from_slice(&0u32.to_le_bytes());
    context_blob.extend_from_slice(&0u32.to_le_bytes());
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
    }

    // global seed answers: the userop enumeration plus all registers (function-independent)
    let mut all_answers: Vec<u8> = Vec::new();
    {
        use ghidra_packed::{AttrValue, Encoder};
        for index in 0..=userops.len() {
            let mut q = Encoder::new();
            q.open_element(257);
            q.attribute(10, &AttrValue::Signed(index as i64));
            q.close_element(257);
            let query = q.finish();
            let resp = answer_query(&query, &userops, &registers, None).expect("userop answer");
            all_answers.extend_from_slice(&0u32.to_le_bytes());
            all_answers.extend_from_slice(&(query.len() as u32).to_le_bytes());
            all_answers.extend_from_slice(&query);
            all_answers.extend_from_slice(&(resp.len() as u32).to_le_bytes());
            all_answers.extend_from_slice(&resp);
        }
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
        // Production generations are pre-seeded rather than purely demand-driven. In particular,
        // every function entry symbol must already be present: tail-call conversion and prototype
        // recovery query callees without necessarily exposing a miss in the incremental harness.
        for f in prog.functions() {
            let ghidra_progdb::Address::Space { space, offset } = &f.entry else { continue };
            if space != "ram" { continue; }
            let mut q = Encoder::new();
            q.open_element(249); // command_getmappedsymbols
            q.open_element(11); // addr
            q.attribute(20, &AttrValue::SpaceIndex(3)); // ram
            q.attribute(16, &AttrValue::Unsigned(*offset as u64));
            q.close_element(11);
            q.close_element(249);
            let query = q.finish();
            let resp = answer_query(&query, &userops, &registers, Some(&prog)).expect("function mapsym answer");
            if std::env::var("HY_DEBUG_MAPSYM").is_ok_and(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok() == Some(*offset as u64)) {
                eprintln!("mapsym {:#x}: {}", offset, describe_packed(&resp).replace(char::is_whitespace, " "));
            }
            all_answers.extend_from_slice(&0u32.to_le_bytes());
            all_answers.extend_from_slice(&(query.len() as u32).to_le_bytes());
            all_answers.extend_from_slice(&query);
            all_answers.extend_from_slice(&(resp.len() as u32).to_le_bytes());
            all_answers.extend_from_slice(&resp);
        }
    }
    println!("seeded {} register answer bytes", all_answers.len());

    // the oracle: hex-address keys -> entries with a `c` field
    let oracle_text = std::fs::read_to_string(root.join(r"rust\crates\hy-static\tests\fixtures\engine\decompile.json")).expect("oracle");
    let oracle: serde_json::Value = serde_json::from_str(&oracle_text).expect("parse oracle");
    let obj = oracle.as_object().expect("oracle object");
    let mut entries: Vec<(u64, String)> = Vec::new();
    for (k, v) in obj {
        if let Some(c) = v.get("c").and_then(|c| c.as_str()) {
            if let Ok(off) = u64::from_str_radix(k.trim_start_matches("0x"), 16) {
                entries.push((off, c.to_owned()));
            }
        }
    }
    entries.sort_unstable();
    println!("== sweep over {} oracle functions", entries.len());

    let limit: usize = std::env::var("HY_SWEEP_LIMIT").ok().and_then(|s| s.parse().ok()).unwrap_or(entries.len());
    let only: Option<u64> = std::env::var("HY_SWEEP_ONLY").ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    let selected: Vec<(u64, &String)> = entries.iter()
        .filter(|(off, _)| only.is_none_or(|want| *off == want))
        .take(limit)
        .map(|(off, c)| (*off, c))
        .collect();
    let total = selected.len();
    let debug = std::env::var("HY_SWEEP_DEBUG").is_ok();
    let mut results: Vec<String> = Vec::new();
    let mut exact = 0usize;
    let mut close = 0usize;
    let mut failed = 0usize;
    let mut stuck = 0usize;

    let mut store = make_store();
    store.put_bulk(&all_answers).expect("seed bulk");
    store.put_context(&context_blob).expect("put_context");
    store.put_decode(&decode_blob).expect("put_decode");

    for (idx, (entry_off, oracle_c)) in selected.into_iter().enumerate() {
        use ghidra_packed::{AttrValue, Encoder};
        let mut enc = Encoder::new();
        enc.open_element(11);
        enc.attribute(20, &AttrValue::SpaceIndex(3));
        enc.attribute(16, &AttrValue::Unsigned(entry_off));
        enc.close_element(11);
        let entry = enc.finish();

        let mut rendered: Option<String> = None;
        let mut status = "stuck";
        for _round in 0..30 {
            let outcome = store.decompile(&entry).expect("decompile call");
            if debug {
                println!("{entry_off:#x} round {_round}: rc={} answered={} result={} misses={}", outcome.rc, outcome.answered, outcome.result.as_ref().map(|r| r.len()).unwrap_or(0), outcome.misses.len());
            }
            if outcome.rc == 0 {
                if debug {
                    if let Some(result) = &outcome.result { println!("  rc0 hex: {}", result.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")); }
                }
                if let Some(result) = &outcome.result {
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
                                if std::env::var("HY_DUMP_TREE").is_ok() {
                                    for r in &roots {
                                        for c in &r.children {
                                            println!("TREE child={} attrs={:?} kids={:?}", ghidra_packed::ids::element_name(c.id).unwrap_or("?"), c.attributes.iter().map(|(a,_)| ghidra_packed::ids::attribute_name(*a).unwrap_or("?").to_owned()).collect::<Vec<_>>(), c.children.iter().map(|g| ghidra_packed::ids::element_name(g.id).unwrap_or("?").to_owned()).collect::<Vec<_>>());
                                        }
                                    }
                                }
                                let mut ctext = String::new();
                                for r in &roots { render_c(r, &mut ctext); }
                                ctext.push('\n');
                                rendered = Some(ctext);
                            }
                            break;
                        }
                        i += 1;
                    }
                }
                status = "ok";
                break;
            }
            if outcome.rc != 1 {
                status = "error";
                let msg = outcome.result.as_ref().map(|r| String::from_utf8_lossy(r).into_owned()).unwrap_or_default();
                println!("ERROR detail {entry_off:#x}: rc={} answered={} msg={}", outcome.rc, outcome.answered, msg.trim());
                break;
            }
            let mut additions: Vec<u8> = Vec::new();
            let mut answered_any = false;
            for pair in outcome.misses.chunks(2) {
                let query = &pair[0];
                if query.is_empty() { continue; }
                if debug {
                    let mut dec0 = ghidra_packed::Decoder::new(query);
                    let rid = dec0.document().ok().and_then(|d| d.first().map(|e| e.id)).unwrap_or(0);
                    println!("  miss root={rid}: {}", describe_packed(query).replace(char::is_whitespace, " "));
                }
                if let Some(resp) = answer_query(query, &userops, &registers, Some(&prog)) {
                    additions.extend_from_slice(&0u32.to_le_bytes());
                    additions.extend_from_slice(&(query.len() as u32).to_le_bytes());
                    additions.extend_from_slice(query);
                    additions.extend_from_slice(&(resp.len() as u32).to_le_bytes());
                    additions.extend_from_slice(&resp);
                    answered_any = true;
                }
            }
            if !answered_any {
                for pair in outcome.misses.chunks(2) {
                    let query = &pair[0];
                    if query.is_empty() { continue; }
                    if answer_query(query, &userops, &registers, Some(&prog)).is_none() {
                        let mut dec0 = ghidra_packed::Decoder::new(query);
                        let rid = dec0.document().ok().and_then(|d| d.first().map(|e| e.id)).unwrap_or(0);
                        results.push(format!("UNANSWERABLE root={rid} at {entry_off:#x}: {}", describe_packed(query).replace(char::is_whitespace, " ")));
                        break;
                    }
                }
                break;
            }
            all_answers.extend_from_slice(&additions);
            store = make_store();
            store.put_bulk(&all_answers).expect("put_bulk");
            store.put_context(&context_blob).expect("put_context");
            store.put_decode(&decode_blob).expect("put_decode");
        }

        match (&rendered, status) {
            (Some(c), "ok") => {
                let norm = |s: &str| s.replace("\r\n", "\n");
                std::fs::create_dir_all("sweep_out").ok();
                std::fs::write(format!("sweep_out/{entry_off:x}.mine.c"), c).ok();
                std::fs::write(format!("sweep_out/{entry_off:x}.oracle.c"), oracle_c).ok();
                if norm(c) == norm(oracle_c) {
                    exact += 1;
                } else {
                    let squish = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
                    if squish(&norm(c)) == squish(&norm(oracle_c)) {
                        close += 1;
                        results.push(format!("CLOSE {entry_off:#x}"));
                    } else {
                        failed += 1;
                        results.push(format!("DIFF  {entry_off:#x}"));
                    }
                }
            }
            _ => {
                stuck += 1;
                results.push(format!("{} {entry_off:#x}", status.to_uppercase()));
            }
        }
        if (idx + 1) % 50 == 0 {
            println!("progress {}/{}: exact={exact} close={close} diff={failed} stuck={stuck}", idx + 1, total);
        }
    }
    println!("== sweep done: exact={exact} close={close} diff={failed} stuck={stuck} of {total}");
    for r in &results {
        println!("  {r}");
    }
}
