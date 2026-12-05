//! Validate scan-lane rendering against every instruction row in the scan oracle.
use std::collections::BTreeMap;
use std::path::Path;
use hy_static::{answer, StaticProgram};
use serde_json::json;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let p = StaticProgram::open(&root.join("legacy-12.1.4-analysed"), "/flow_fixture.exe").unwrap();
    let oracle: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("engine/scan.json")).unwrap()).unwrap();

    // Gather every oracle row keyed by address.
    let mut rows: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    for (_, entry) in oracle.as_object().unwrap() {
        for row in entry["instructions"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            rows.insert(
                row["address"].as_str().unwrap().to_string(),
                (
                    row["mnemonic"].as_str().unwrap().to_string(),
                    row["operands"].as_str().unwrap().to_string(),
                    row["instruction"].as_str().unwrap().to_string(),
                ),
            );
        }
    }
    println!("oracle rows: {}", rows.len());

    // Render each row through the scan lane one address at a time, comparing the first row only.
    let mut good = 0usize;
    let mut bad: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut missing = 0usize;
    for (addr, (mn, op, ins)) in rows.iter() {
        let req = json!({"id":"t","action":"scan","address":addr,"limit":1,"cursor":"","contains":"","timeout_s":30,"options":{},"expected_sha256":""});
        match answer(&p, &req) {
            Ok(v) => {
                let arr = v["instructions"].as_array().cloned().unwrap_or_default();
                if let Some(first) = arr.first() {
                    let mins = first["instruction"].as_str().unwrap_or("");
                    let mop = first["operands"].as_str().unwrap_or("");
                    let mmn = first["mnemonic"].as_str().unwrap_or("");
                    if mmn == *mn && mop == *op && mins == *ins {
                        good += 1;
                    } else {
                        let key = format!("{mn}");
                        bad.entry(key).or_default().push((format!("oracle: {ins} |{op}|"), format!("mine  : {mins} |{mop}|")));
                    }
                } else {
                    missing += 1;
                }
            }
            Err(_) => missing += 1,
        }
    }
    println!("good={good} bad={} missing={missing}", bad.values().map(|v| v.len()).sum::<usize>());
    let mut keys: Vec<_> = bad.iter().collect();
    keys.sort_by_key(|(_, v)| usize::MAX - v.len());
    for (k, v) in keys.iter().take(4) {
        println!("  {k} x{}", v.len());
        for pair in v.iter().take(3) {
            println!("    {}", pair.0);
            println!("    {}", pair.1);
        }
    }
}
