use std::path::Path;

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap()).collect()
}

fn hexs(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn main() {
    let jvm_struct = decode_hex("60bcce718a5f5f616372745f707464c9498180808080808080becc2184d32181e0af2181a0bc");
    let jvm_default = decode_hex("60bcce7189756e646566696e6564c94a81c08080808080808080cc218fd32181a0bc");

    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    let dts = prog.data_types().expect("dts");
    for dt in dts.all() {
        if dt.name.contains("acrt_ptd") {
            let mut enc = ghidra_packed::Encoder::new();
            if hy_decomp::feed::encode_type_full_any(&mut enc, &prog, dt.id, dt.size.unwrap_or(1) as i64, 0) {
                let mine = enc.finish();
                println!("struct dtid={} mine len={} jvm len={} equal={}", dt.id, mine.len(), jvm_struct.len(), mine == jvm_struct);
                println!("mine: {}", hexs(&mine));
                println!("jvm : {}", hexs(&jvm_struct));
            }
        }
    }
    // DEFAULT: dtid 0
    let mut enc = ghidra_packed::Encoder::new();
    if hy_decomp::feed::encode_type_full_any(&mut enc, &prog, 0, 1, 0) {
        let mine = enc.finish();
        println!("default mine len={} jvm len={} equal={}", mine.len(), jvm_default.len(), mine == jvm_default);
        println!("mine: {}", hexs(&mine));
        println!("jvm : {}", hexs(&jvm_default));
    } else {
        println!("default: encode returned false");
    }
}
