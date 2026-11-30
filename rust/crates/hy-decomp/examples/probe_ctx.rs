use ghidra_progdb::query::Program;
use ghidra_progdb::{AddressSpaces, SpaceDef};

fn spaces() -> AddressSpaces {
    let def = |name: &str, id: i32, bits: u32| SpaceDef { name: name.to_owned(), id, bits };
    AddressSpaces::new(
        vec![
            def("EXTERNAL", 42, 32), def("const", 48, 64), def("stack", 53, 64), def("HASH", 126, 60),
            def("OTHER", 183, 64), def("unique", 291, 32), def("ram", 433, 64), def("register", 548, 32),
        ],
        "ram",
    )
}

fn main() {
    let root = std::path::Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = Program::open_file_lazy(&gbf, spaces()).expect("open");
    let vals = prog.db().register_values().expect("register values");
    println!("register value ranges: {}", vals.len());
    let mut by_reg: std::collections::BTreeMap<String, usize> = Default::default();
    for v in &vals {
        *by_reg.entry(v.register.clone()).or_insert(0) += 1;
    }
    for (name, count) in &by_reg {
        println!("  {name}: {count} ranges");
    }
    for v in vals.iter().filter(|v| v.register.contains("context") || v.register.contains("ctx")).take(4) {
        println!("  {} [{}] mask+value bytes: {:02x?}", v.register, v.range.min, v.bytes);
    }
}
