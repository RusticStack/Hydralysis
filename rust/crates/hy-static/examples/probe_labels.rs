use serde_json::json;
use std::collections::HashMap;
use std::fmt::Write as _;

fn main() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let p = hy_static::StaticProgram::open(&dir.join("legacy-12.1.4-analysed"), "/flow_fixture.exe").unwrap();
    let truth: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("engine/data.json")).unwrap()).unwrap();
    let mut species: HashMap<String, (usize, String)> = HashMap::new();
    let mut equal = 0usize;
    let mut declined = 0usize;
    let mut report = String::new();
    for (addr, want) in truth.as_object().unwrap() {
        let req = json!({"action": "data", "address": addr, "limit": 40, "id": "x"});
        let have = match hy_static::answer(&p, &req) {
            Ok(v) => v,
            Err(_) => {
                declined += 1;
                continue;
            }
        };
        // compare per-key like the test does
        let mut row_diffs = Vec::new();
        for key in ["labels", "data", "references_from", "references_to", "selected_address", "provenance", "error"] {
            let w = want.get(key);
            let h = have.get(key);
            if w != h {
                row_diffs.push(key);
            }
        }
        if row_diffs.is_empty() {
            equal += 1;
            continue;
        }
        let ty = want.get("data").and_then(|d| d.get("type")).and_then(|t| t.as_str()).unwrap_or("?").to_owned();
        for key in &row_diffs {
            let sp = format!("{key} @ {ty}");
            let e = species.entry(sp).or_insert((0, addr.clone()));
            e.0 += 1;
        }
        if report.len() < 4000 {
            let key = row_diffs[0];
            let _ = writeln!(
                report,
                "== {addr} key {key} type {ty}\n  want {}\n  have {}",
                serde_json::to_string(&want.get(key)).unwrap_or_default().chars().take(300).collect::<String>(),
                serde_json::to_string(&have.get(key)).unwrap_or_default().chars().take(300).collect::<String>()
            );
        }
    }
    let mut rows: Vec<_> = species.into_iter().collect();
    rows.sort_by_key(|(_, (n, _))| std::cmp::Reverse(*n));
    println!("equal={equal} declined={declined}");
    for (sp, (n, eg)) in rows.iter().take(20) {
        println!("{n:5} {sp}  eg {eg}");
    }
    std::fs::write(dir.join("data-report.txt"), report).unwrap();
}
