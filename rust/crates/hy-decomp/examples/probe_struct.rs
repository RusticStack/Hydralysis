//! Probe: __acrt_ptd struct fields and the DEFAULT datatype ground truth

use std::path::Path;



fn main() {
    probe2();

    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");

    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");

    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("open");



    let dts = prog.data_types().expect("dts");

    for dt in dts.all() {

        if dt.name.contains("__acrt_ptd") {

            println!("struct {} id={} kind={:?} size={:?}", dt.name, dt.id, dt.kind, dt.size);

            if let Ok(comps) = prog.components(dt.id) {

                for c in comps.iter().take(8) {

                    println!("  field off={} len={} dtid={} name={:?}", c.offset, c.length, c.datatype_id, c.name);

                    if let Ok(Some(ft)) = prog.data_type(c.datatype_id) {

                        println!("    -> dtid {} name={} kind={:?} size={:?} class={:?}", c.datatype_id, ft.name, ft.kind, ft.size, ft.class_name);

                    }

                }

            }

        }

    }

    for probe in [0i64, 1, 2] {

        match prog.data_type(probe) {

            Ok(Some(dt)) => println!("dtid {probe}: name={} kind={:?} size={:?}", dt.name, dt.kind, dt.size),

            Ok(None) => println!("dtid {probe}: none"),

            Err(e) => println!("dtid {probe}: err {e}"),

        }

    }

}


fn probe2() {
    let root = std::path::Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("open");
    for a in [0x140011220u64, 0x14001a0d0] {
        match hy_decomp::feed::data_containing(&prog, a) {
            Some(hit) => {
                println!("HIT {a:#x}: datatype_id={} length={}", hit.datatype_id, hit.length);
                if let Ok(Some(dt)) = prog.data_type(hit.datatype_id) {
                    println!("  -> name={} kind={:?} size={:?}", dt.name, dt.kind, dt.size);
                }
            }
            None => println!("HIT {a:#x}: no defined data"),
        }
    }
}
