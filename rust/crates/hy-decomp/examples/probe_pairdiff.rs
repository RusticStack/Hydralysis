//! Pair JVM-captured (query, answer) documents against my captured (query, answer) documents
//! by query content and report the first content divergence in answers.

use std::collections::HashMap;
use std::fmt::Write as _;

fn read_be32(b: &[u8], pos: usize) -> Option<u32> {
    if pos + 4 > b.len() { return None }
    Some(u32::from_be_bytes([b[pos], b[pos+1], b[pos+2], b[pos+3]]))
}

enum Item { Control(u32), Str(Vec<u8>) }

fn extract(data: &[u8]) -> Vec<Item> {
    let mut items = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let tag = read_be32(data, pos).unwrap();
        pos += 4;
        if tag == 0x10e {
            let mut end = pos;
            let mut found = None;
            while end + 4 <= data.len() {
                if read_be32(data, end) == Some(0x10f) { found = Some(end); break }
                end += 1;
            }
            match found {
                Some(e) => { items.push(Item::Str(data[pos..e].to_vec())); pos = e + 4; }
                None => break,
            }
        } else {
            items.push(Item::Control(tag));
        }
    }
    items
}

fn main() {
    let base = std::env::args().nth(1).unwrap_or_else(|| r"D:\tmp\shimcap\cap-1796507793516-18964".to_string());
    let indata = std::fs::read(format!("{base}-in.bin")).expect("in.bin");
    let outdata = std::fs::read(format!("{base}-out.bin")).expect("out.bin");
    let initems = extract(&indata);
    let outitems = extract(&outdata);

    // JVM pairing: out-queries in stream order; in-answers in stream order. The decompile-time
    // region starts after the warmup; responses in the in-stream are 0x108-wrapped.
    // Warmup boundary: the first in-doc after the decompileAt command (0x102 ... "decompileAt").
    let mut decomp_at_idx = None;
    for (i, it) in initems.iter().enumerate() {
        if let Item::Str(c) = it {
            if c == b"decompileAt" { decomp_at_idx = Some(i); }
        }
    }
    let dat = decomp_at_idx.expect("decompileAt marker");
    println!("decompileAt at in-item {dat}");

    // in-answers after decompileAt: Str items inside 0x108/0x109 pairs
    let mut jvm_answers: Vec<Vec<u8>> = Vec::new();
    let mut in_response = false;
    for it in initems.iter().skip(dat) {
        match it {
            Item::Control(0x108) => in_response = true,
            Item::Control(0x109) => in_response = false,
            Item::Str(c) => {
                if in_response { jvm_answers.push(c.clone()); }
            }
            _ => {}
        }
    }
    println!("jvm post-decompileAt answers: {}", jvm_answers.len());

    // out-queries: count items; the decompile-time queries are the trailing ones after warmup.
    // warmup query count = in-warmup answers count. Warmup answers = responses before decompileAt.
    let mut pre_answers = 0usize;
    {
        let mut in_response = false;
        for it in initems.iter().take(dat) {
            match it {
                Item::Control(0x108) => in_response = true,
                Item::Control(0x109) => in_response = false,
                Item::Str(_) => {
                    if in_response { pre_answers += 1; }
                }
                _ => {}
            }
        }
    }
    println!("jvm warmup answers: {pre_answers}");
    // queries in out-stream in order = all Str docs; skip warmup count
    let all_queries: Vec<Vec<u8>> = outitems.iter().filter_map(|it| match it {
        Item::Str(c) => Some(c.clone()),
        _ => None,
    }).collect();
    println!("jvm total out queries: {}", all_queries.len());
    // Content-based alignment: the first post-decompileAt answer is the big function document,
    // elicited by the first root-249 query mentioning the function entry. Scan forward from the
    // warmup estimate for the first root-249 query and align there.
    let mut qstart = pre_answers.min(all_queries.len());
    for i in (pre_answers.saturating_sub(30))..all_queries.len() {
        let q = &all_queries[i];
        let is249 = ghidra_packed::Decoder::new(q.as_slice()).document().ok()
            .and_then(|r| r.first().map(|e| e.id)) == Some(249);
        if is249 { qstart = i; break }
    }
    println!("aligned query start at index {qstart} (warmup estimate {pre_answers})");
    let decomp_queries = &all_queries[qstart..];
    println!("jvm decompile-time queries: {}", decomp_queries.len());

    // pair query->answer in order
    let mut jvm_pairs: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
    for (q, a) in decomp_queries.iter().zip(jvm_answers.iter()) {
        jvm_pairs.insert(q.clone(), a.clone());
    }

    println!("pairing complete: {} unique jvm query keys", jvm_pairs.len());

    // Answer every JVM query through MY feed and byte-compare answers.
    let root = std::path::Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    let userops: Vec<String> = Vec::new();
    let registers: Vec<(String, u64, u64, u64)> = Vec::new();
    let mut mismatch = 0usize;
    let mut unanswerable = 0usize;
    let mut matched = 0usize;
    const SS: [u8; 4] = [0, 0, 1, 14];
    const SE: [u8; 4] = [0, 0, 1, 15];
    for (q, jvm_a) in decomp_queries.iter().zip(jvm_answers.iter()) {
        let mine = hy_decomp::feed::answer_query(q, &userops, &registers, Some(&prog));
        let stripped = match &mine {
            Some(m) => {
                let mut m2 = m.clone();
                // strip any leading framing words (0x108 query_response_start then 0x10e string_start)
                loop {
                    if m2.len() >= 8 && m2[0..4] == [0,0,1,8] && m2[4..8] == [0,0,1,14] { m2 = m2[8..].to_vec(); }
                    else if m2.len() >= 4 && m2[0..4] == [0,0,1,14] { m2 = m2[4..].to_vec(); }
                    else { break }
                }
                loop {
                    if m2.len() >= 8 && m2[m2.len()-8..] == [0,0,1,15,0,0,1,9] { m2.truncate(m2.len()-8); }
                    else if m2.len() >= 4 && m2[m2.len()-4..] == [0,0,1,15] { m2.truncate(m2.len()-4); }
                    else if m2.len() >= 4 && m2[m2.len()-4..] == [0,0,1,9] { m2.truncate(m2.len()-4); }
                    else { break }
                }
                Some(m2)
            }
            None => None,
        };
        let qroot = ghidra_packed::Decoder::new(q.as_slice()).document().ok()
            .and_then(|r| r.first().map(|e| e.id)).unwrap_or(0);
        match stripped {
            None => {
                unanswerable += 1;
                println!("q(root={qroot} len={}): MINE UNANSWERABLE, jvm answer len={}", q.len(), jvm_a.len());
            }
            Some(m) => {
                let mut j = jvm_a.clone();
                if j.starts_with(&SS) { j = j[4..].to_vec(); }
                if j.len() >= 4 && j[j.len()-4..] == SE { j.truncate(j.len()-4); }
                if m == j {
                    matched += 1;
                } else {
                    if mismatch == 0 {
                        fn dump(el: &ghidra_packed::Element, depth: usize, out: &mut String) {
                            for _ in 0..depth { out.push_str("  "); }
                            out.push_str(&format!("el{}", el.id));
                            XX
                                out.push_str(&format!(" {an}={v:?}"));
                            }
                            out.push_str("
");
                            for c in &el.children { dump(c, depth + 1, out); }
                        }
                        for (tag, doc) in [("mine", &m), ("jvm", &j)] {
                            let mut t = String::new();
                            if let Ok(roots) = ghidra_packed::Decoder::new(doc.as_slice()).document() {
                                for r in &roots { dump(r, 0, &mut t); }
                            }
                            std::fs::write(format!(r"D:	mp\shimcapirstdiff-{tag}.txt"), &t).ok();
                        }
                    }
                    mismatch += 1;
                    println!("q(root={qroot} len={}): MISMATCH mine len={} jvm len={}", q.len(), m.len(), j.len());
                    println!("  mine: {}", m.iter().map(|b| format!("{b:02x}")).collect::<String>());
                    println!("  jvm : {}", j.iter().map(|b| format!("{b:02x}")).collect::<String>());
                }
            }
        }
    }
    println!("== matched={matched} mismatch={mismatch} unanswerable={unanswerable} of {}", decomp_queries.len());
}
