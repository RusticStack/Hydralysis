//! Byte-exact pairwise diff of JVM-captured (query,answer) pairs against live answers.
//! Writes mismatch artifacts as raw .bin files for offline analysis.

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

fn root_id(doc: &[u8]) -> Option<u32> {
    if doc.is_empty() { return None }
    let b0 = doc[0];
    if (b0 & 0xc0) != 0x40 { return None }
    let mut idv = (b0 & 0x1f) as u32;
    if b0 & 0x20 != 0 {
        if doc.len() < 2 { return None }
        idv = (idv << 7) | ((doc[1] & 0x7f) as u32);
    }
    Some(idv)
}

fn strip_frame(mut b: Vec<u8>) -> Vec<u8> {
    loop {
        if b.len() >= 8 && b[0..4] == [0,0,1,8] && b[4..8] == [0,0,1,14] { b = b[8..].to_vec(); }
        else if b.len() >= 4 && b[0..4] == [0,0,1,14] { b = b[4..].to_vec(); }
        else { break }
    }
    loop {
        if b.len() >= 8 && b[b.len()-8..] == [0,0,1,15,0,0,1,9] { b.truncate(b.len()-8); }
        else if b.len() >= 4 && b[b.len()-4..] == [0,0,1,15] { b.truncate(b.len()-4); }
        else if b.len() >= 4 && b[b.len()-4..] == [0,0,1,9] { b.truncate(b.len()-4); }
        else { break }
    }
    b
}

fn main() {
    let base = std::env::args().nth(1).unwrap_or_else(|| r"D:	mp\shimcap\cap-1796507793516-18964".to_string());
    let indata = std::fs::read(format!("{}-in.bin", base)).expect("in.bin");
    let outdata = std::fs::read(format!("{}-out.bin", base)).expect("out.bin");
    let initems = extract(&indata);
    let outitems = extract(&outdata);

    let dat = initems.iter().position(|it| matches!(it, Item::Str(c) if c == b"decompileAt")).expect("decompileAt");

    let mut jvm_answers: Vec<Vec<u8>> = Vec::new();
    let mut in_response = false;
    for it in initems.iter().skip(dat) {
        match it {
            Item::Control(0x108) => in_response = true,
            Item::Control(0x109) => in_response = false,
            Item::Str(c) => { if in_response { jvm_answers.push(c.clone()); } }
            _ => {}
        }
    }
    let mut pre_answers = 0usize;
    {
        let mut in_response = false;
        for it in initems.iter().take(dat) {
            match it {
                Item::Control(0x108) => in_response = true,
                Item::Control(0x109) => in_response = false,
                Item::Str(_) => { if in_response { pre_answers += 1; } }
                _ => {}
            }
        }
    }
    let all_queries: Vec<Vec<u8>> = outitems.iter().filter_map(|it| match it {
        Item::Str(c) => Some(c.clone()), _ => None,
    }).collect();
    let mut qstart = all_queries.len();
    for i in (pre_answers.saturating_sub(40))..all_queries.len() {
        if root_id(&all_queries[i]) == Some(249) { qstart = i; break }
    }
    let decomp_queries = &all_queries[qstart..];
    println!("pairs: {} queries, {} answers", decomp_queries.len(), jvm_answers.len());

    let root = std::path::Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let prog = ghidra_progdb::query::Program::open_file_lazy(&gbf, hy_decomp::specs::x86_64_spaces()).expect("prog");
    let langdir = std::path::Path::new("C:/dev-overflow/hydra/backends/hydra-12.3-hydra.6/Ghidra/Processors/x86/data/languages");
    let sla = std::fs::read(langdir.join("x86-64.sla")).expect("sla");
    let userops = hy_decomp::specs::sla_userops(&sla);
    let registers = hy_decomp::specs::sla_registers(&sla);
    println!("production inputs: {} userops, {} registers", userops.len(), registers.len());

    let outdir = std::path::Path::new(r"D:\tmp\shimcap\wire");
    std::fs::create_dir_all(outdir).ok();
    let mut matched = 0usize;
    let mut mismatch = 0usize;
    let mut unanswerable = 0usize;
    for (idx, (q, jvm_a)) in decomp_queries.iter().zip(jvm_answers.iter()).enumerate() {
        let rid = root_id(q).unwrap_or(0);
        let mine = hy_decomp::feed::answer_query(q, &userops, &registers, Some(&prog));
        match mine {
            None => { unanswerable += 1; }
            Some(m) => {
                let m = strip_frame(m);
                let j = strip_frame(jvm_a.clone());
                if m == j { matched += 1; } else {
                    mismatch += 1;
                    std::fs::write(outdir.join(format!("mm{idx}-r{rid}-q.bin")), q).ok();
                    std::fs::write(outdir.join(format!("mm{idx}-r{rid}-mine.bin")), &m).ok();
                    std::fs::write(outdir.join(format!("mm{idx}-r{rid}-jvm.bin")), &j).ok();
                    println!("mm{idx} root={rid} mine={} jvm={}", m.len(), j.len());
                }
            }
        }
    }
    println!("== matched={matched} mismatch={mismatch} unanswerable={unanswerable}");
}
