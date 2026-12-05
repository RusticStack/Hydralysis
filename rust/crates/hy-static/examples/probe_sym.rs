//! Probe: does the progdb hold ProcessEnvironmentBlock / StackLimit symbols?
use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-12.1.4-analysed");
    let gbf = root.join(r"legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let bytes = std::fs::read(&gbf).expect("gbf");
    let prog = ghidra_progdb::open(&bytes).expect("open");
    let mut found = 0;
    for row in prog.symbols() {
        let row = row.expect("row");
        if row.name.contains("ProcessEnvironmentBlock") || row.name.contains("StackLimit") || row.name.contains("ThreadEnvironmentBlock") {
            println!("{} @ {:?} namespace={}", row.name, row.address, row.namespace);
            found += 1;
        }
    }
    println!("found {found}");
}
