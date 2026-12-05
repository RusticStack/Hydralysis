//! Decode a captured decompile.exe duplex stream into numbered decoded documents.
//! Usage: probe_stream <base> <in|out> <dumpdir>
//! Writes one file per framed document: NNNN.txt with the decoded packed content,
//! plus an index of control markers.

use std::fmt::Write as _;

fn read_be32(b: &[u8], pos: usize) -> Option<u32> {
    if pos + 4 > b.len() { return None }
    Some(u32::from_be_bytes([b[pos], b[pos+1], b[pos+2], b[pos+3]]))
}

enum Item {
    Control(u32),
    Str(Vec<u8>),
}

fn extract(data: &[u8]) -> Vec<Item> {
    let mut items = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let tag = read_be32(data, pos).unwrap();
        pos += 4;
        if tag == 0x10e {
            // string data until 0x10f
            let mut end = pos;
            let mut found = None;
            while end + 4 <= data.len() {
                if read_be32(data, end) == Some(0x10f) { found = Some(end); break }
                end += 1;
            }
            match found {
                Some(e) => {
                    items.push(Item::Str(data[pos..e].to_vec()));
                    pos = e + 4;
                }
                None => break,
            }
        } else {
            items.push(Item::Control(tag));
        }
    }
    items
}

fn dump_packed(doc: &[u8]) -> String {
    fn dump(el: &ghidra_packed::Element, depth: usize, out: &mut String) {
        for _ in 0..depth { out.push_str("  "); }
        out.push_str(&format!("el{}", el.id));
        for (an, v) in &el.attributes {
            out.push_str(&format!(" {an}={v:?}"));
        }
        out.push('\n');
        for c in &el.children {
            dump(c, depth + 1, out);
        }
    }
    let mut out = String::new();
    if let Ok(roots) = ghidra_packed::Decoder::new(doc).document() {
        for r in &roots { dump(r, 0, &mut out); }
    } else {
        out = format!("(undecodable len={})", doc.len());
    }
    out
}

fn main() {
    let base = std::env::args().nth(1).unwrap_or_else(|| r"D:\tmp\shimcap\cap-1796507793516-18964".to_string());
    let which = std::env::args().nth(2).unwrap_or_else(|| "in".to_string());
    let dir = std::env::args().nth(3).unwrap_or_else(|| format!(r"D:\tmp\shimcap\docs-{which}"));
    std::fs::create_dir_all(&dir).ok();
    let data = std::fs::read(format!("{base}-{which}.bin")).expect("stream file");
    let items = extract(&data);
    let mut index = String::new();
    let mut docnum = 0usize;
    for (i, item) in items.iter().enumerate() {
        match item {
            Item::Control(tag) => {
                let _ = writeln!(index, "[{i}] ctrl {tag:#x}");
            }
            Item::Str(content) => {
                let text = if content.starts_with(b"<") || content.starts_with(b"register") || content.starts_with(b"decompile") {
                    String::from_utf8_lossy(content).into_owned()
                } else {
                    dump_packed(content).into_owned()
                };
                let path = format!(r"{dir}\{docnum:04}.txt");
                std::fs::write(&path, &text).ok();
                let first = text.lines().next().unwrap_or("(empty)").chars().take(110).collect::<String>();
                let _ = writeln!(index, "[{i}] doc{docnum} len={} {first}", content.len());
                docnum += 1;
            }
        }
    }
    std::fs::write(format!(r"{dir}\index.txt"), &index).ok();
    println!("{which}: {} items, {} docs -> {dir}", items.len(), docnum);
}
