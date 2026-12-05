//! Probe: decompile through the cached production path (answer_in_project), byte-compared to oracle.
use serde_json::{json, Value};
use std::path::Path;

fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let project = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed");
    let oracle_text = std::fs::read_to_string(root.join(r"rust\crates\hy-static\tests\fixtures\engine\decompile.json")).unwrap();
    let oracle: Value = serde_json::from_str(&oracle_text).unwrap();
    let engine = r"C:\dev-overflow\hydra\backends\hydra-12.3-hydra.6";
    let mut exact = 0; let mut diff = 0; let mut failed = 0;
    let keys: Vec<&String> = oracle.as_object().unwrap().keys().collect();
    for key in &keys {
        let entry = &oracle[*key];
        let req = json!({
            "id": "p", "action": "decompile", "address": key, "limit": 100,
            "engine_dir": engine, "options": {"max_characters": 32000}
        });
        match hy_static::answer_in_project(&project, "/flow_fixture.exe", &req) {
            Ok(v) => {
                let c = v.get("c").and_then(Value::as_str).unwrap_or("");
                let want = entry.get("c").and_then(Value::as_str).unwrap_or("");
                if c == want { exact += 1 } else { diff += 1 }
            }
            Err(e) => { if failed == 0 { println!("first error: {e}"); } failed += 1 }
        }
    }
    println!("production-path decompile: exact={exact} diff={diff} failed={failed} of {}", keys.len());
}
