use ghidra_packed::{decode_sla_file, ids, Decoder};
fn main() {
    let bytes = std::fs::read(r"E:\Projects\Hydra\wt\cspec\Ghidra\Processors\x86\data\languages\x86-64.sla").unwrap();
    let (_v, doc) = decode_sla_file(&bytes).unwrap();
    let mut dec = Decoder::new(&doc);
    let root = dec.element().unwrap();
    println!("root id={} name={:?}", root.id, ids::sla_element_name(root.id));
    for (aid, val) in root.attributes.iter().take(6) {
        println!("  attr id={} name={:?} val={:?}", aid, ids::sla_attribute_name(*aid), val);
    }
    for child in root.children.iter().take(10) {
        println!("  child id={} name={:?} nchildren={}", child.id, ids::sla_element_name(child.id), child.children.len());
    }
    println!("total root children: {}", root.children.len());
}
