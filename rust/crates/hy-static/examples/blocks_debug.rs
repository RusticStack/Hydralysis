//! Print the blocks answer for one function address as JSON (diagnostic for oracle diffs).
use std::path::Path;
use hy_static::{answer, StaticProgram};
use serde_json::json;

fn main() {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "0x140001000".into());
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let p = StaticProgram::open(&root.join("legacy-12.1.4-analysed"), "/flow_fixture.exe").unwrap();
    let req = json!({"id":"t","action":"blocks","address":addr,"limit":40,"cursor":"","contains":"","timeout_s":30,"options":{},"expected_sha256":""});
    match answer(&p, &req) {
        Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
        Err(e) => println!("ERROR: {e}"),
    }
}
