//! Rendering of the decompiler response document into C text, plus packed-document
//! structure dumps used by the diagnostic environment variables.

/// Render the clang markup token stream into C text the way production does:
/// tokens with XMLcontent contribute their text; `break` elements emit a newline
/// followed by `indent` spaces.
pub fn render_c(el: &ghidra_packed::Element, out: &mut String) {
    use ghidra_packed::AttrValue;
    let name = ghidra_packed::ids::element_name(el.id).unwrap_or("");
    // The result document echoes the input function metadata beside the clang markup. Metadata
    // functions carry name/size plus localdb/prototype children; clang functions carry syntax and
    // block tokens. Never render metadata, especially its injection XMLcontent.
    if name == "function"
        && el.attributes.iter().any(|(a, _)| ghidra_packed::ids::attribute_name(*a) == Some("name"))
        && el.children.iter().any(|c| ghidra_packed::ids::element_name(c.id) == Some("localdb"))
    {
        return;
    }
    if name == "break" {
        out.push('\n');
        for (a, v) in &el.attributes {
            if ghidra_packed::ids::attribute_name(*a) == Some("indent") {
                if let AttrValue::Signed(n) = v {
                    for _ in 0..*n { out.push(' '); }
                }
            }
        }
    }
    for (a, v) in &el.attributes {
        if ghidra_packed::ids::attribute_name(*a) == Some("XMLcontent") {
            if let AttrValue::String(s) = v {
                out.push_str(s);
            }
        }
    }
    for c in &el.children {
        render_c(c, out);
    }
}

/// Decode a packed query payload into a readable tree using the protocol-scope registry.
/// Decode a packed query payload into a readable tree using the protocol-scope registry.
pub fn describe_packed(bytes: &[u8]) -> String {
    use ghidra_packed::Decoder;
    if bytes.is_empty() {
        return String::from("(empty — the neutral answer)");
    }
    let mut dec = Decoder::new(bytes);
    let mut out = String::new();
    match dec.document() {
        Ok(roots) => {
            for root in &roots {
                describe_element(root, 0, &mut out);
            }
            out
        }
        Err(e) => format!("(decode error: {e})"),
    }
}

pub fn describe_element(el: &ghidra_packed::Element, depth: usize, out: &mut String) {
    use ghidra_packed::{ids, AttrValue};
    let name = ids::element_name(el.id).map(|s| s.to_owned()).unwrap_or_else(|| format!("elem{}", el.id));
    out.push_str(&format!("{}{} <{}>", "
".repeat(0), "  ".repeat(depth), name));
    for (aid, val) in &el.attributes {
        let an = ids::attribute_name(*aid).map(|s| s.to_owned()).unwrap_or_else(|| format!("attr{aid}"));
        let v = match val {
            AttrValue::String(s) => format!("\\\"{s}\\\""),
            AttrValue::Signed(v) => v.to_string(),
            AttrValue::Unsigned(v) => v.to_string(),
            AttrValue::Bool(b) => b.to_string(),
            AttrValue::SpaceIndex(v) => format!("space#{v}"),
            AttrValue::SpecialSpace(v) => format!("special#{v}"),
        };
        out.push_str(&format!(" {an}={v}"));
    }
    for child in &el.children {
        describe_element(child, depth + 1, out);
    }
}
