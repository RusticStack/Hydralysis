//! Probe: register-space entries near offset 0x600 (XCR0?)
use std::path::Path;
fn main() {
    let engine = Path::new(r"C:\dev-overflow\hydra\backends\hydra-12.3-hydra.6");
    let langdir = engine.join(r"Ghidra\Processors\x86\data\languages");
    let sla = std::fs::read(langdir.join("x86-64.sla")).expect("sla");
    let regs = hy_decomp::specs::sla_registers(&sla);
    println!("total regs: {}", regs.len());
    for (name, sp, off, size) in &regs {
        if *sp == 4 && *off >= 0x5f0 && *off <= 0x700 {
            println!("  {name} space={sp} off={off:#x} size={size}");
        }
    }
    for (name, sp, off, size) in &regs {
        if name.to_uppercase().contains("XCR") {
            println!("  FOUND {name} space={sp} off={off:#x} size={size}");
        }
    }
}
