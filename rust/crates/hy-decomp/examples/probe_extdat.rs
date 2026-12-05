use std::path::Path;
fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    for off in [0x1400064f2u64, 0x140010010u64] {
        let addr = prog.parse_address(&format!("{off:#x}")).unwrap();
        println!("== {off:#x}");
        // xrefs from
        for x in prog.xrefs_from(&addr).iter() {
            println!("  xreffrom kind={:?} to={:?}", x.kind, x.to);
        }
        // data at
        let hit = hy_decomp::feed::data_containing(&prog, off);
        println!("  data_containing: {:?}", hit.map(|h| (h.start, h.datatype_id, h.length)));
        println!("  external_location_at: {:?}", hy_decomp::feed::external_location_at(&prog, off).map(|l| l.label));
    }
}
