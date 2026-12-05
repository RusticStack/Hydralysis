use std::path::Path;
fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    for off in [0x1400064f2u64, 0x1400064f8, 0x1400092ca, 0x14001a778, 0x140010010] {
        let addr = prog.parse_address(&format!("{off:#x}")).unwrap();
        let xrefs = prog.xrefs_to(&addr);
        println!("{off:#x}: {} xrefs-to", xrefs.len());
        for x in xrefs.iter().take(6) {
            println!("  from={:?} type={:?}", x.from, x.kind);
        }
        println!("  codelabel={:?}", hy_decomp::feed::code_label_name(&prog, &addr));
        println!("  reflevel={:?}", prog.db().reference_level_at(&addr).ok().flatten());
    }
}
