//! The decompile oracle sweep: decompiles every fixture function through the native host and
//! diffs the rendering against the engine oracle. All program-state encoding, store lifecycle
//! and the miss/refill loop live in the `hy-decomp` library's `Session`; this harness is only
//! oracle comparison and reporting.

use std::path::Path;

fn main() {
    let root = Path::new(r"C:\Users\KellHect\.forge\scratch\Hydra-dbd20c60\h8-int");
    let gbf = root.join(r"rust\crates\hy-static\tests\fixtures\legacy-12.1.4-analysed\legacy.rep\idata\00\~00000000.db\db.1.gbf");
    let engine = Path::new(r"C:\dev-overflow\hydra\backends\hydra-12.3-hydra.6");
    let dll = engine.join(r"Ghidra\Features\Decompiler\os\win_x86_64\hydra_decomp_host.dll");

    println!("== opening session");
    let lib = hy_decomp::Library::load(&dll, 1).expect("load host");
    let mut session = hy_decomp::session::Session::open(&lib, &engine, &gbf, b"flow-fixture", 1).expect("session");

    // the oracle: hex-address keys -> entries with a `c` field
    let oracle_text = std::fs::read_to_string(root.join(r"rust\crates\hy-static\tests\fixtures\engine\decompile.json")).expect("oracle");
    let oracle: serde_json::Value = serde_json::from_str(&oracle_text).expect("parse oracle");
    let obj = oracle.as_object().expect("oracle object");
    let mut entries: Vec<(u64, String)> = Vec::new();
    for (k, v) in obj {
        if let Some(c) = v.get("c").and_then(|c| c.as_str()) {
            if let Ok(off) = u64::from_str_radix(k.trim_start_matches("0x"), 16) {
                entries.push((off, c.to_owned()));
            }
        }
    }
    entries.sort_unstable();
    println!("== sweep over {} oracle functions", entries.len());

    let limit: usize = std::env::var("HY_SWEEP_LIMIT").ok().and_then(|s| s.parse().ok()).unwrap_or(entries.len());
    let only: Option<u64> = std::env::var("HY_SWEEP_ONLY").ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    let selected: Vec<(u64, &String)> = entries.iter()
        .filter(|(off, _)| only.is_none_or(|want| *off == want))
        .take(limit)
        .map(|(off, c)| (*off, c))
        .collect();
    let total = selected.len();
    let mut results: Vec<String> = Vec::new();
    let mut exact = 0usize;
    let mut close = 0usize;
    let mut failed = 0usize;
    let mut stuck = 0usize;

    for (idx, (entry_off, oracle_c)) in selected.into_iter().enumerate() {
        match session.decompile(entry_off) {
            Ok(c) => {
                let norm = |s: &str| s.replace("\r\n", "\n");
                std::fs::create_dir_all("sweep_out").ok();
                std::fs::write(format!("sweep_out/{entry_off:x}.mine.c"), &c).ok();
                std::fs::write(format!("sweep_out/{entry_off:x}.oracle.c"), oracle_c).ok();
                if norm(&c) == norm(oracle_c) {
                    exact += 1;
                } else {
                    let squish = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
                    if squish(&norm(&c)) == squish(&norm(oracle_c)) {
                        close += 1;
                        results.push(format!("CLOSE {entry_off:#x}"));
                    } else {
                        failed += 1;
                        results.push(format!("DIFF  {entry_off:#x}"));
                    }
                }
            }
            Err(e) => {
                stuck += 1;
                results.push(format!("STUCK {entry_off:#x} {e}"));
            }
        }
        if (idx + 1) % 50 == 0 {
            println!("progress {}/{}: exact={exact} close={close} diff={failed} stuck={stuck}", idx + 1, total);
        }
    }
    println!("== sweep done: exact={exact} close={close} diff={failed} stuck={stuck} of {total}");
    for r in &results {
        println!("  {r}");
    }
}
