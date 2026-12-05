use std::path::Path;
fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    for off in [0x140005a25u64, 0x140005a1b, 0x1400092ca, 0x14001a778, 0x140011220, 0x14000d573] {
        let addr = prog.parse_address(&format!("{off:#x}")).unwrap();
        println!("{off:#x}: stored_level={:?}", prog.db().reference_level_at(&addr).ok().flatten());
    }
}
