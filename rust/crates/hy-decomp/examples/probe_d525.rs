use std::path::Path;
fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    for off in [0x140005a25u64, 0x140005a1b] {
        let hit = hy_decomp::feed::data_containing(&prog, off);
        println!("{off:#x}: data_containing={:?}", hit.map(|h| (format!("{:#x}", h.start), h.datatype_id, h.length)));
    }
}
