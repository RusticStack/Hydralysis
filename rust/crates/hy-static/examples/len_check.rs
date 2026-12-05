//! Validate the length decoder against every instruction byte-string in the scan oracle.
use std::collections::BTreeMap;

fn main() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/engine/scan.json");
    let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut total = 0usize;
    let mut good = 0usize;
    let mut unknown = 0usize;
    let mut bad: BTreeMap<String, Vec<(String, usize, usize)>> = BTreeMap::new();
    for (_, entry) in data.as_object().unwrap() {
        for row in entry["instructions"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            let Some(hex) = row["bytes"].as_str() else { continue };
            let bytes: Vec<u8> = hex.split_whitespace().filter_map(|h| u8::from_str_radix(h, 16).ok()).collect();
            if bytes.is_empty() {
                continue;
            }
            total += 1;
            match hy_static::x86len_pub(&bytes) {
                Some(len) if len == bytes.len() => good += 1,
                Some(len) => {
                    let key = format!("{:02x} {}", bytes[0], row["mnemonic"].as_str().unwrap_or("?"));
                    bad.entry(key).or_default().push((hex.to_string(), len, bytes.len()));
                }
                None => unknown += 1,
            }
        }
    }
    println!("total={total} good={good} bad={} unknown={unknown}", bad.values().map(|v| v.len()).sum::<usize>());
    let mut keys: Vec<_> = bad.iter().collect();
    keys.sort_by_key(|(_, v)| usize::MAX - v.len());
    for (k, v) in keys.iter().take(12) {
        println!("  {} x{} e.g. {} (got {}, want {})", k, v.len(), v[0].0, v[0].1, v[0].2);
    }
}
