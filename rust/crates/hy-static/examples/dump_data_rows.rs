use ghidra_progdb::Address;

fn main() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let p = hy_static::StaticProgram::open(&dir.join("legacy-12.1.4-analysed"), "/flow_fixture.exe").unwrap();
    let rows = p.facade().db().data().unwrap();
    let mut spaces = std::collections::BTreeMap::new();
    for r in &rows {
        if let Address::Space { space, .. } = &r.address {
            *spaces.entry(space.clone()).or_insert(0usize) += 1;
        }
    }
    println!("total {} spaces {:?}", rows.len(), spaces);
    for r in rows {
        if let Address::Space { space, offset } = r.address {
            if space == "ram" {
                println!("{offset:x}");
            }
        }
    }
}
