use std::path::Path;

fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    // key functions with known JVM state + a sample of others
    let interesting = [0x1400071c8u64, 0x140003c60, 0x140009b90, 0x1400098fc, 0x140005c58, 0x1400050e0, 0x1400099a4];
    for entry in interesting {
        let addr = prog.parse_address(&format!("{entry:#x}")).unwrap();
        if let Some(f) = prog.function_at(&addr) {
            println!(
                "{entry:#x} ret_dtid={} ret_storage={:?} sigsrc={:?} pcount={}",
                f.return_datatype_id,
                f.return_storage,
                f.signature_source(),
                f.parameters.len()
            );
        }
    }
    // distribution: how many functions have dtid 0 vs nonzero, storage none vs some
    let mut dt0_sn = 0; let mut dt0_ss = 0; let mut dtn_sn = 0; let mut dtn_ss = 0;
    for f in prog.functions() {
        let dt0 = f.return_datatype_id == 0;
        let sn = f.return_storage.is_none();
        match (dt0, sn) {
            (true, true) => dt0_sn += 1,
            (true, false) => dt0_ss += 1,
            (false, true) => dtn_sn += 1,
            (false, false) => dtn_ss += 1,
        }
    }
    println!("dist: dtid0+storageNone={dt0_sn} dtid0+storageSome={dt0_ss} dtidNonzero+storageNone={dtn_sn} dtidNonzero+storageSome={dtn_ss}");
}
