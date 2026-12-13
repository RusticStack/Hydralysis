//! Print the NoReturn flags of functions (diagnostic).
use hy_static::StaticProgram;
use std::path::Path;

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
