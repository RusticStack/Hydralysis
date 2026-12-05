use std::path::Path;
fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    let rows = prog.db().data().expect("rows");
    println!("total data rows: {}", rows.len());
    let lo = 0x140005a00u64; let hi = 0x140005a60u64;
    let mut near: Vec<u64> = rows.iter().filter_map(|r| hy_decomp::feed::ram_offset(&r.address)).filter(|o| *o >= lo && *o < hi).collect();
    near.sort();
    println!("rows in {:#x}..{:#x}: {}", lo, hi, near.len());
    for o in near.iter().take(20) {
        println!("  {o:#x}");
    }
    let exact = rows.iter().filter_map(|r| hy_decomp::feed::ram_offset(&r.address)).filter(|o| *o == 0x140005a25).count();
    println!("rows exactly at 0x140005a25: {}", exact);
}
