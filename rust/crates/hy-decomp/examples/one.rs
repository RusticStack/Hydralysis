//! Decompile one function: `one 0x140009390` — prints the native rendering.
use std::path::Path;

fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let engine = Path::new(r"C:\dev-overflow\hydra\backends\hydra-12.3-hydra.6");
    let dll = engine.join(r"Ghidra\Features\Decompiler\os\win_x86_64\hydra_decomp_host.dll");
    let addr = u64::from_str_radix(std::env::args().nth(1).unwrap().trim_start_matches("0x"), 16).unwrap();
    let lib = hy_decomp::Library::load(&dll, 1).expect("load");
    let mut session = hy_decomp::session::Session::open(&lib, &engine, &gbf, b"flow-fixture", 1).expect("session");
    match session.decompile(addr) {
        Ok(c) => print!("{c}"),
        Err(e) => println!("ERROR: {e}"),
    }
}
