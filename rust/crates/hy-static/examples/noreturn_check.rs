//! Print the NoReturn flags of functions (diagnostic).
use std::path::Path;
use hy_static::StaticProgram;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let p = StaticProgram::open(&root.join("legacy-12.1.4-analysed"), "/flow_fixture.exe").unwrap();
    let mut count = 0;
    for f in p.facade().functions() {
        if f.has_no_return() {
            count += 1;
            if count <= 12 {
                println!("noreturn: {:?}", f.entry);
            }
        }
    }
    println!("total noreturn: {count}");
}
