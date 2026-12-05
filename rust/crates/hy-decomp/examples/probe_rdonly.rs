//! Probe: why doesn't the readonly cell 0x140010330 fold in 0x1400015a0?
use std::path::Path;

fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("open");

    let target = 0x140010330u64;
    let addr = prog.parse_address(&format!("{target:#x}")).expect("addr");

    println!("== bytes at {target:#x}");
    match prog.read_bytes(&addr, 8) {
        Ok(b) => println!("  {:02x?} -> qword {:#x}", b, u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8]))),
        Err(e) => println!("  read err: {e:?}"),
    }

    println!("== xrefs to {target:#x}");
    for r in prog.xrefs_to(&addr).iter() {
        println!("  {:?} type={}", r.from, r.ref_type_name());
    }

    println!("== data at {target:#x}");
    match hy_decomp::feed::data_containing(&prog, target) {
        Some(_) => println!("  defined data hit present"),
        None => println!("  no defined data"),
    }

    println!("== symbols at {target:#x}");
    for s in prog.symbols_at(&addr) {
        println!("  {}", s.name);
    }

    println!("== data_mutability = {:?}", hy_decomp::feed::data_mutability(&prog, target));
}
