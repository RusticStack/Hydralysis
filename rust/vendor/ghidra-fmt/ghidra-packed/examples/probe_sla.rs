use ghidra_packed::{AttrValue, Decoder, decode_sla_file, ids};
fn main() {
    let bytes = std::fs::read(
        r"E:\Projects\Hydra\wt\cspec\Ghidra\Processors\x86\data\languages\x86-64.sla",
    )
    .unwrap();
    let (_v, doc) = decode_sla_file(&bytes).unwrap();
    let mut dec = Decoder::new(&doc);
    let root = dec.element().unwrap();
    for child in &root.children {
        let name = ids::sla_element_name(child.id).unwrap_or("?");
        if name == "spaces" {
            for sp in &child.children {
                let mut parts = vec![format!(
                    "{} id={}",
                    ids::sla_element_name(sp.id).unwrap_or("?"),
                    sp.id
                )];
                for (aid, val) in &sp.attributes {
                    let an = ids::sla_attribute_name(*aid).unwrap_or("?");
                    parts.push(format!(
                        "{an}={}",
                        match val {
                            AttrValue::String(s) => s.clone(),
                            AttrValue::Signed(v) => v.to_string(),
                            AttrValue::Unsigned(v) => v.to_string(),
                            AttrValue::Bool(b) => b.to_string(),
                            other => format!("{other:?}"),
                        }
                    ));
                }
                println!("{}", parts.join(" "));
            }
        }
    }
}
