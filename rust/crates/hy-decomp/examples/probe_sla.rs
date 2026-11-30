fn main() {
    let sla = std::fs::read("C:/dev-overflow/hydra/backends/hydra-12.3-hydra.6/Ghidra/Processors/x86/data/languages/x86-64.sla").unwrap();
    let mut z = flate2::read::ZlibDecoder::new(&sla[4..]);
    let mut packed = Vec::new();
    use std::io::Read;
    z.read_to_end(&mut packed).unwrap();
    let mut dec = ghidra_packed::Decoder::new(&packed);
    let roots = dec.document().unwrap();
    use ghidra_packed::{ids, AttrValue};
    fn num(v: &AttrValue) -> Option<u64> {
        match v {
            AttrValue::Unsigned(x) => Some(*x),
            AttrValue::Signed(x) if *x >= 0 => Some(*x as u64),
            AttrValue::SpaceIndex(x) => Some(*x),
            _ => None,
        }
    }
    let mut heads: Vec<(String, u64)> = Vec::new();
    let mut bodies: Vec<(u64, u64, u64, i64)> = Vec::new(); // id, space, off, size
    fn walk(el: &ghidra_packed::Element, heads: &mut Vec<(String, u64)>, bodies: &mut Vec<(u64, u64, u64, i64)>) {
        use ghidra_packed::ids;
        match ids::sla_element_name(el.id) {
            Some("varnode_sym_head") => {
                let mut name = None;
                let mut id = None;
                for (aid, val) in &el.attributes {
                    match ids::sla_attribute_name(*aid) {
                        Some("name") => if let AttrValue::String(s) = val { name = Some(s.clone()) },
                        Some("id") => id = num(val),
                        _ => {}
                    }
                }
                if let (Some(n), Some(i)) = (name, id) { heads.push((n, i)); }
            }
            Some("varnode_sym") => {
                let mut id = None; let mut space = None; let mut off = None; let mut size = None;
                for (aid, val) in &el.attributes {
                    match ids::sla_attribute_name(*aid) {
                        Some("id") => id = num(val),
                        Some("space") => space = num(val),
                        Some("off") => off = num(val),
                        Some("size") => size = match val { AttrValue::Signed(x) => Some(*x), AttrValue::Unsigned(x) => Some(*x as i64), _ => None },
                        _ => {}
                    }
                }
                if let (Some(i), Some(sp), Some(o), Some(sz)) = (id, space, off, size) { bodies.push((i, sp, o, sz)); }
            }
            _ => {}
        }
        for child in &el.children { walk(child, heads, bodies); }
    }
    for root in &roots { walk(root, &mut heads, &mut bodies); }
    println!("heads {} bodies {}", heads.len(), bodies.len());
    let maxbody = bodies.iter().map(|(i, ..)| *i).max().unwrap_or(0);
    let maxhead = heads.iter().map(|(_, i)| *i).max().unwrap_or(0);
    println!("max body id {} max head id {}", maxbody, maxhead);
    let sz64: Vec<_> = bodies.iter().filter(|(.., s)| *s == 64).take(4).collect();
    println!("size-64 bodies: {} sample {:?}", bodies.iter().filter(|(.., s)| *s == 64).count(), sz64);
    let sz32 = bodies.iter().filter(|(.., s)| *s == 32).count();
    let sz16 = bodies.iter().filter(|(.., s)| *s == 16).count();
    println!("size-32 bodies {} size-16 bodies {}", sz32, sz16);
    // which named heads lack a body?
    let missing: Vec<_> = heads.iter().filter(|(_, i)| !bodies.iter().any(|(b, ..)| b == i)).map(|(n, i)| (n.clone(), *i)).collect();
    println!("heads without bodies: {} — first {:?}", missing.len(), missing.iter().take(8).collect::<Vec<_>>());
    // does ZMM0 have a same-name sibling pattern — check ymm0/xmm0 join results
    for probe in ["XMM0", "YMM0", "ZMM0", "RAX", "RSP"] {
        if let Some((n, i)) = heads.iter().find(|(n, _)| n == probe) {
            let body = bodies.iter().find(|(b, ..)| b == i);
            println!("{}: head id {} body {:?}", n, i, body);
        } else {
            println!("{}: no head", probe);
        }
    }
}
