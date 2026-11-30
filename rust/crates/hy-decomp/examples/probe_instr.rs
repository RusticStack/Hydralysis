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

fn main() {
    let root = std::path::Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = Program::open_file_lazy(&gbf, spaces()).expect("open");
    let rows = prog.db().instructions().expect("instructions");
    println!("total {}", rows.len());
    for row in rows.iter().take(4) {
        println!("  {:?}", row.address);
    }
    let mut hits = 0;
    for r in &rows {
        if let Address::Space { offset, .. } = &r.address {
            if (*offset as u64) == 0x140001000 { println!("EXACT full-VA hit at 0x140001000"); hits += 1; }
            if (*offset as u64) == 0x1000 { println!("image-relative hit at 0x1000"); hits += 1; }
        }
    }
    println!("hits {hits}");
}
