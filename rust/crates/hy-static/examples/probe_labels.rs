use ghidra_progdb::Address;
fn main() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let p = hy_static::StaticProgram::open(&dir.join("legacy-12.1.4-analysed"), "/flow_fixture.exe").unwrap();
    let syms = p.db().symbols().unwrap();
    let mut low_empty = 0; let mut low_named = 0; let mut weird = 0;
    for s in syms.iter() {
        if let Address::Space { space, offset } = &s.address {
            if space == "ram" {
                if *offset < 0x140000200 {
                    if s.name.is_empty() { low_empty += 1; if low_empty <= 3 { println!("  low empty id={} off={:#x} type={} src={}", s.id, offset, s.symbol_type, s.source.name()); } }
                    else { low_named += 1; }
                }
                if *offset >= 0x10000000000 { weird += 1; if weird <= 3 { println!("  weird id={} off={:#x} name={:?} type={}", s.id, offset, s.name, s.symbol_type); } }
            }
        }
    }
    println!("low(<140000200): empty={} named={} | weird-big={}", low_empty, low_named, weird);
    // how do facade symbols look up — via default_offset?
    let a = p.space_address(0x140000000);
    println!("space_address(0x140000000) = {:?}", a);
}
