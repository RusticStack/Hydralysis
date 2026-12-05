//! Probe: the BYTE typedef chain in progdb
use std::path::Path;
fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("open");
    let dts = prog.data_types().expect("dts");
    for dt in dts.all() {
        if dt.name == "BYTE" || dt.name == "uchar" || dt.name == "char" || dt.name == "byte" {
            println!("{}: id={} kind={:?} base={:?} class={:?}", dt.name, dt.id, dt.kind, dt.base, dt.class_name);
        }
    }
}
