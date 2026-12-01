use ghidra_progdb::Address;
use ghidra_progdb::query::Program;
use ghidra_progdb::{AddressSpaces, SpaceDef};

fn spaces() -> AddressSpaces {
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

fn offset(addr: &Address) -> Option<u64> {
    match addr {
        Address::Space { space, offset } if space == "ram" => Some(*offset),
        _ => None,
    }
}

fn main() {
    let root = std::path::Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = Program::open_file_lazy(&gbf, spaces()).expect("open");
    if std::env::var("HY_PROBE_PROPS").is_ok() {
        for map in prog.property_maps().unwrap_or(&[]) {
            println!("property map: {} kind={:?} entries={}", map.name, map.kind, map.entries.len());
            for (addr, val) in map.entries.iter().take(16) { println!("  {:?} = {:?}", addr, val); }
        }
    }
    if std::env::var("HY_PROBE_TYPES").is_ok() {
        for dt in prog.data_types().expect("types").all() {
            let filt = std::env::var("HY_PROBE_TYPE_FILTER").unwrap_or_default();
            if dt.id < 1024 || filt == "*" || (!filt.is_empty() && dt.name.contains(&filt)) {
                println!("type id={} kind={:?} name={} class={:?} size={:?} base={:?} elems={:?} ptrlen={:?}", dt.id, dt.kind, dt.name, dt.class_name, dt.size, dt.base, dt.elements, dt.pointer_length);
            }
        }
        return;
    }
    if std::env::var("HY_PROBE_STORAGE").is_ok() {
        let mut forms = std::collections::BTreeMap::<String, usize>::new();
        for f in prog.functions() {
            for v in f.locals.iter().chain(f.parameters.iter()) {
                let s = v.storage.as_deref().unwrap_or("<none>");
                let key = if s.starts_with("Stack[") {
                    "Stack[...]".to_owned()
                } else if s.starts_with("register:") {
                    format!("register:{}", s.split(':').nth(1).unwrap_or("?"))
                } else {
                    s.to_owned()
                };
                *forms.entry(key).or_insert(0) += 1;
            }
        }
        for (k, n) in forms {
            println!("{n:6} {k}");
        }
        return;
    }
    if let Ok(spec) = std::env::var("HY_PROBE_BYTES") {
        let mut parts = spec.split(',');
        let off = u64::from_str_radix(parts.next().unwrap().trim_start_matches("0x"), 16).expect("hex");
        let len: usize = parts.next().unwrap_or("16").parse().unwrap();
        let addr = prog.parse_address(&format!("{off:#x}")).expect("addr");
        let bytes = prog.read_bytes(&addr, len).expect("bytes");
        println!("bytes {off:#x}: {}", bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "));
    }
    let rows = prog.db().instructions().expect("instructions");
    println!("total {}", rows.len());
    for row in rows.iter().take(4) {
        println!("  {:?}", row.address);
    }



    if let Ok(hex) = std::env::var("HY_PROBE_FUNCTION") {
        let want = u64::from_str_radix(hex.trim_start_matches("0x"), 16).expect("hex");
        for f in prog.functions() {
            let Some(eoff) = offset(&f.entry) else { continue };
            if eoff == want {
                println!("function {:?} name={:?} ns={} sigsrc={:?} custom={} flags={:#x} thunk={:?} params={} locals={} body={:?}", f.entry, f.name, f.namespace_id, f.signature_source(), f.has_custom_storage(), f.flags, f.thunk_target, f.parameters.len(), f.locals.len(), f.body);
                for (i,p) in f.parameters.iter().enumerate() {
                    println!("  param{} name={:?} dt={:?} storage={:?} symid={}", i, p.name, p.datatype_id, p.storage, p.symbol_id);
                }
                for v in f.locals.iter().take(8) {
                    println!("  local name={:?} dt={:?} storage={:?} symid={}", v.name, v.datatype_id, v.storage, v.symbol_id);
                }
            }
        }
        return;
    }

    if std::env::var("HY_PROBE_EXTERNALS").is_ok() {
        println!("== externals");
        if let Ok(libs) = prog.external_libraries() {
            for lib in &libs {
                if let Ok(locs) = prog.external_locations(&lib.name) {
                    for loc in locs.iter().take(80) {
                        let sym = prog.symbol_table().get(loc.symbol_id);
                        println!("{} symdt={:?} prog={:?} funcprog={} funcext={}",
                            loc.label,
                            sym.and_then(|s| s.datatype_id),
                            loc.program_address,
                            loc.program_address.as_ref().and_then(|a| prog.function_at(a)).is_some(),
                            prog.function_at(&loc.external_address).is_some());
                    }
                }
            }
        }
        return;
    }

    let targets: Vec<u64> = std::env::args()
        .skip(1)
        .filter_map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .collect();
    let targets = if targets.is_empty() {
        vec![0x140001000, 0x1400014ee, 0x140001a0a, 0x140001e8b, 0x140002164, 0x1400021b9]
    } else {
        targets
    };

    for target in targets {
        println!("target {target:#x}");
        let exact = rows.iter().filter(|r| offset(&r.address) == Some(target)).count();
        println!("  exact instruction rows: {exact}");
        let pos = rows.partition_point(|r| offset(&r.address).unwrap_or(0) < target);
        for row in rows.iter().skip(pos.saturating_sub(4)).take(9) {
            if let Some(off) = offset(&row.address) {
                let mark = if off == target { "=>" } else { "  " };
                println!("  {mark} {off:#x} proto={} flags={:#x}", row.proto_id, row.flags);
            }
        }
        let addr = prog.parse_address(&format!("{target:#x}")).expect("address");
        match prog.read_bytes(&addr, 16) {
            Ok(bytes) => println!("  bytes: {}", bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")),
            Err(e) => println!("  bytes error: {e}"),
        }
        println!("  ref level: {:?}", prog.db().reference_level_at(&addr));
        println!("  xrefs to: {}", prog.xrefs_to(&addr).len());
        for r in prog.xrefs_to(&addr).iter().take(6) {
            println!("    from {:?} type={}({}) op={} primary={} kind={:?}", r.from, r.ref_type, r.ref_type_name(), r.op_index, r.primary, r.kind);
        }
        println!("  function at: {:?} containing: {:?}", prog.function_at(&addr).map(|f| f.name.as_deref().unwrap_or("?")), prog.function_containing(&addr).map(|f| f.name.as_deref().unwrap_or("?")));
        for (label, fun) in [("at", prog.function_at(&addr)), ("containing", prog.function_containing(&addr))] {
            if let Some(f) = fun {
                println!("    {label}: id={} entry={} body={} ret_dt={} conv={} purge={} params={} locals={}",
                    f.id, f.entry,
                    f.body.iter().map(|r| format!("{r}")).collect::<Vec<_>>().join(","),
                    f.return_datatype_id, f.calling_convention, f.stack_purge, f.parameters.len(), f.locals.len());
                for p in &f.parameters {
                    println!("      param ord={:?} name={} dt={:?} storage={:?}", p.ordinal, p.name, p.datatype_id, p.storage);
                }
                for v in f.locals.iter().take(8) {
                    println!("      local name={} dt={:?} storage={:?}", v.name, v.datatype_id, v.storage);
                }
            }
        }
        if let Ok(Some(dt)) = prog.data_type_at(&addr) {
            println!("  data type: id={} kind={} name={} path={} size={:?} base={:?} elements={:?} ptrlen={:?}", dt.id, dt.kind.name(), dt.name, dt.path, dt.size, dt.base, dt.elements, dt.pointer_length);
        }
        if let Ok(len) = prog.db().data_length_at(&addr) {
            println!("  data dynamic length: {:?}", len);
        }
        if std::env::var("HY_PROBE_BLOCK").is_ok() {
            if let Ok(blocks) = prog.db().memory_blocks() {
                for b in blocks.iter() {
                    let ghidra_progdb::Address::Space { space, offset: st, .. } = &b.start else { continue };
                    if space == "ram" && *st <= target && target < *st + b.length as u64 {
                        println!("  block {} start={st:#x} len={:#x} read={} write={} exec={} vol={:?}", b.name, b.length, b.is_read(), b.is_write(), b.is_execute(), b.is_volatile());
                    }
                }
            }
        }
        if std::env::var("HY_PROBE_DATA_ROWS").is_ok() {
            if let Ok(rows) = prog.db().data() {
                for row in rows.iter() {
                    let Some(st) = offset(&row.address) else { continue };
                    if st >= target.saturating_sub(32) && st <= target + 64 {
                        let dl = prog.db().data_length_at(&row.address).ok().flatten();
                        println!("    data row start={st:#x} dt={} dyn={:?}", row.datatype_id, dl);
                    }
                }
            }
        }
        let xfrom = prog.xrefs_from(&addr);
        println!("  xrefs from: {}", xfrom.len());
        for r in xfrom.iter().take(8) {
            println!("    to {:?} type={}({}) op={} kind={:?}", r.to, r.ref_type, r.ref_type_name(), r.op_index, r.kind);
        }
        if let Some(r) = xfrom.iter().find(|r| matches!(r.kind, ghidra_progdb::RefKind::External)) {
            if let ghidra_progdb::Address::Space { offset: extoff, .. } = r.to {
                for lib in prog.external_libraries().unwrap_or_default() {
                    println!("  external library id={} name={}", lib.id, lib.name);
                    for loc in prog.external_locations(&lib.name).unwrap_or_default() {
                        if let ghidra_progdb::Address::Space { offset: loff, .. } = loc.external_address {
                            if loff == extoff {
                                let parent = prog.symbol_table().get(loc.symbol_id).map(|sym| prog.symbol_table().parent_namespace_id(sym));
                                println!("  external loc sym={} label={} lib={} parent={:?} func={} nspath={}", loc.symbol_id, loc.label, loc.library, parent, loc.is_function, loc.namespace_path);
                            }
                        }
                    }
                }
            }
        }
        let syms = prog.symbols_at(&addr);
        println!("  symbols: {}", syms.len());
        for sym in syms {
            println!(
                "    id={} type={} stored={:?} name={:?} primary_col={} primary={} source={} parent={}",
                sym.id,
                sym.symbol_type,
                sym.name,
                prog.symbol_table().name(sym),
                sym.primary_column,
                sym.is_primary(),
                sym.source.name(),
                sym.parent_id
            );
        }
    }
}
