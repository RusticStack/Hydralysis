//! Probe: what memory regions and high-ram symbols does the progdb hold?
use std::path::Path;

fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("open");
    println!("== memory blocks");
    for b in prog.db().memory_blocks().expect("blocks") {
        println!("  {:?} initialized={} mapped={} len={:#x}", b.start, b.is_initialized(), b.is_mapped(), b.length);
    }
    println!("== symbols at high ram");
    let mut n = 0;
    for s in prog.db().symbols().expect("symbols") {
        if let ghidra_progdb::Address::Space { space, offset } = &s.address {
            if space.as_str() == "ram" && (*offset as u64) >= 0xff00000000u64 && n < 15 {
                println!("  {} @ {}:{:#x}", s.name, space, offset);
                n += 1;
            }
        }
    }
    println!("  ({n} shown)");


    println!("== all block flags");
    for b in prog.db().memory_blocks().expect("blocks") {
        if let ghidra_progdb::Address::Space { offset, .. } = &b.start {
            println!("  {:#x} flags={:#x} write={} artificial={}", *offset as u64, b.flags, b.is_write(), b.flags & 0x10 != 0);
        }
    }
    println!("== TEB block flags");
    for b in prog.db().memory_blocks().expect("blocks") {
        if let ghidra_progdb::Address::Space { space, offset } = &b.start {
            if space.as_str() == "ram" && (*offset as u64) >= 0xff00000000u64 {
                println!("  write={} volatile={} execute={} read={} flags={:#x}", b.is_write(), b.is_volatile(), b.is_execute(), b.is_read(), b.flags);
            }
        }
    }

    println!("== register values");
    match prog.db().register_values() {
        Ok(rows) => {
            println!("  total ranges: {}", rows.len());
            for r in rows.iter().take(12) {
                println!("  {} {:?} mask={:02x?} value={:02x?}", r.register, r.range, r.mask(), r.value());
            }
        }
        Err(e) => println!("  err: {e}"),
    }


    println!("== tables");
    for name in prog.db().table_names() {
        println!("  {name}");
    }
    println!("== snapshot regions");
    let snap = hy_decomp::specs::write_snapshot(&prog, 1);
    // parse the region table: header 32 bytes — magic(8) ver(4) nspaces(4) nregions(4) reserved(4) gen(8)
    let nregions = u32::from_le_bytes([snap[16], snap[17], snap[18], snap[19]]) as usize;
    println!("  nregions={nregions}");
    for i in 0..nregions {
        let base = 32 + i * 32;
        let off = u64::from_le_bytes(snap[base + 8..base + 16].try_into().unwrap());
        let len = u64::from_le_bytes(snap[base + 16..base + 24].try_into().unwrap());
        println!("  region {i}: off={off:#x} len={len:#x}");
    }
    // read bytes at the Self global
    let addr = prog.parse_address("0xff00000030").expect("parse");
    let bytes = prog.read_bytes(&addr, 8).unwrap_or_default();
    println!("  bytes at Self: {:02x?}", bytes);
}
