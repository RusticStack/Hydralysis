fn main() {
    let sla = std::fs::read("C:/dev-overflow/hydra/backends/hydra-12.3-hydra.6/Ghidra/Processors/x86/data/languages/x86-64.sla").unwrap();
    let mut z = flate2::read::ZlibDecoder::new(&sla[4..]);
    let mut packed = Vec::new();
    use std::io::Read;
    z.read_to_end(&mut packed).unwrap();
    let mut dec = ghidra_packed::Decoder::new(&packed);
    let roots = dec.document().unwrap();
    use ghidra_packed::ids;
    fn attrs(el: &ghidra_packed::Element) -> Vec<(String, String)> {
        el.attributes.iter().map(|(a, v)| (ids::sla_attribute_name(*a).unwrap_or("?").to_owned(), format!("{:?}", v))).collect()
    }
    for root in &roots {
        for child in &root.children {
            if ids::sla_element_name(child.id) == Some("spaces") {
                println!("spaces attrs {:?}", attrs(child));
                for sp in &child.children {
                    println!("  {} {:?}", ids::sla_element_name(sp.id).unwrap_or("?"), attrs(sp));
                }
            }
        }
    }
    println!("done");
}
