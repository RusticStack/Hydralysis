use std::path::Path;
fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    println!("instructions: {}", prog.db().instructions().map(|r| r.len()).unwrap_or(0));
    println!("data rows: {}", prog.db().data().map(|r| r.len()).unwrap_or(0));
    // distribution of data rows by region
    let rows = prog.db().data().unwrap();
    let mut in_text = 0; let mut in_rdata = 0; let mut in_data = 0; let mut other = 0;
    for r in rows.iter() {
        if let Some(o) = hy_decomp::feed::ram_offset(&r.address) {
            if o < 0x140010000 { in_text += 1 }
            else if o < 0x140012000 { in_rdata += 1 }
            else if o < 0x140020000 { in_data += 1 }
            else { other += 1 }
        }
    }
    println!("data rows: text(<10000)={in_text} rdata={in_rdata} data={in_data} other={other}");
}
