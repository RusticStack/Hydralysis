// quick probe: find ZMM0 in the sla decode and print enclosing structure
fn main() {
    let sla = std::fs::read(r"C:\dev-overflow\hydra\backends\hydra-12.3-hydra.6\Ghidra\Processors\x86\data\languages\x86-64.sla").unwrap();
    let mut z = flate2::read::ZlibDecoder::new(&sla[4..]);
    let mut packed = Vec::new();
    use std::io::Read;
    z.read_to_end(&mut packed).unwrap();
    let mut dec = ghidra_packed::Decoder::new(&packed);
    let roots = dec.document().unwrap();
    fn walk(el: &ghidra_packed::Element, depth: u32, path: &mut Vec<String>) {
        use ghidra_packed::{ids, AttrValue};
        let name = ids::sla_element_name(el.id).unwrap_or("?").to_owned();
        path.push(name.clone());
        for (aid, val) in &el.attributes {
            if let AttrValue::String(s) = val {
                if s == "ZMM0" {
                    println!("found ZMM0 in <{}> attr {} depth {} path {:?}", name, ids::sla_attribute_name(*aid).unwrap_or("?"), depth, path);
                    println!("  attrs: {:?}", el.attributes.iter().map(|(a, v)| (ids::sla_attribute_name(*a).unwrap_or("?").to_owned(), format!("{:?}", v))).collect::<Vec<_>>());
                    for child in &el.children {
                        println!("  child <{}> attrs {:?}", ids::sla_element_name(child.id).unwrap_or("?"),
                            child.attributes.iter().map(|(a, v)| (ids::sla_attribute_name(*a).unwrap_or("?").to_owned(), format!("{:?}", v))).collect::<Vec<_>>());
                    }
                }
            }
        }
        for child in &el.children {
            walk(child, depth + 1, path);
        }
        path.pop();
    }
    for root in &roots {
        walk(root, 0, &mut Vec::new());
    }
    // count element kinds and dump the first full varnode_sym / register-ish structures
    fn walk2(el: &ghidra_packed::Element, counts: &mut std::collections::HashMap<String, u32>, dumped: &mut u32) {
        use ghidra_packed::ids;
        let name = ids::sla_element_name(el.id).unwrap_or("?").to_owned();
        *counts.entry(name.clone()).or_insert(0) += 1;
        if (name == "varnode_sym" || name == "varnode") && *dumped < 4 {
            *dumped += 1;
            println!("{} attrs {:?}", name, el.attributes.iter().map(|(a, v)| (ids::sla_attribute_name(*a).unwrap_or("?").to_owned(), format!("{:?}", v))).collect::<Vec<_>>());
            for child in &el.children {
                println!("  child <{}> attrs {:?}", ids::sla_element_name(child.id).unwrap_or("?"),
                    child.attributes.iter().map(|(a, v)| (ids::sla_attribute_name(*a).unwrap_or("?").to_owned(), format!("{:?}", v))).collect::<Vec<_>>());
            }
        }
        for child in &el.children {
            walk2(child, counts, dumped);
        }
    }
    let mut counts = std::collections::HashMap::new();
    let mut dumped = 0u32;
    for root in &roots {
        walk2(root, &mut counts, &mut dumped);
    }
    let mut kinds: Vec<_> = counts.into_iter().collect();
    kinds.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    println!("kinds: {:?}", kinds.iter().take(18).collect::<Vec<_>>());
    // ZMM0 (head id 1378): find its body and any id>1300 bodies
    fn walk3(el: &ghidra_packed::Element) {
        use ghidra_packed::ids;
        if ids::sla_element_name(el.id) == Some("varnode_sym") {
            let mut id = None;
            for (aid, val) in &el.attributes {
                if ids::sla_attribute_name(*aid) == Some("id") {
                    id = match val { ghidra_packed::AttrValue::Unsigned(x) => Some(*x), _ => None };
                }
            }
            if let Some(i) = id {
                if i == 1378 || (1320..1360).contains(&i) {
                    println!("varnode_sym id {} attrs {:?}", i, el.attributes.iter().map(|(a, v)| (ids::sla_attribute_name(*a).unwrap_or("?").to_owned(), format!("{:?}", v))).collect::<Vec<_>>());
                }
            }
        }
        for child in &el.children {
            walk3(child);
        }
    }
    for root in &roots {
        walk3(root);
    }
    println!("probe done");
}
