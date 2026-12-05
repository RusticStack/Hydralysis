//! Validate the integrated decompile action against the engine oracle envelope, field by field.
use std::path::Path;
use hy_static::{answer, StaticProgram};
use serde_json::json;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let p = StaticProgram::open(&root.join("legacy-12.1.4-analysed"), "/flow_fixture.exe").unwrap();
    let oracle: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("engine/decompile.json")).unwrap()).unwrap();

    let only: Option<String> = std::env::var("HY_CHECK_ONLY").ok();
    let mut entries: Vec<_> = oracle.as_object().unwrap().iter().collect();
    entries.sort_by_key(|(k, _)| k.to_string());
    let mut exact = 0usize;
    let mut diff = 0usize;
    let mut declined = 0usize;
    let mut total = 0usize;
    for (key, entry) in entries {
        if let Some(want) = &only {
            if key.trim_start_matches("0x") != want.trim_start_matches("0x") { continue; }
        }
        total += 1;
        let req = json!({"id":"t","action":"decompile","address":key,"limit":40,"cursor":"","contains":"","timeout_s":30,"options":{},"expected_sha256":""});
        match answer(&p, &req) {
            Ok(got) => {
                let mut bad = Vec::new();
                for field in ["c", "function", "truncated", "max_characters", "total_characters"] {
                    if got.get(field) != entry.get(field) {
                        bad.push(field);
                    }
                }
                if bad.is_empty() {
                    exact += 1;
                } else {
                    diff += 1;
                    if diff <= 5 {
                        println!("DIFF {key} fields {bad:?}");
                        for field in bad {
                            let mine = got.get(field).map(|v| v.to_string()).unwrap_or_default();
                            let want = entry.get(field).map(|v| v.to_string()).unwrap_or_default();
                            println!("  mine len={} want len={}", mine.len(), want.len());
                            if field == "c" {
                                let m = mine.chars().zip(want.chars()).enumerate().find(|(_, (a, b))| a != b);
                                if let Some((i, (a, b))) = m { println!("  first c divergence at char {i}: mine {a:?} want {b:?}"); }
                            }
                        }
                    }
                }
            }
            Err(e) => {
                declined += 1;
                if declined <= 4 { println!("DECLINED {key}: {e}"); }
            }
        }
        if total % 100 == 0 { println!("progress {total}: exact={exact} diff={diff} declined={declined}"); }
    }
    println!("decompile check: exact={exact} diff={diff} declined={declined} of {total}");
}
