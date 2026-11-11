//! Time of `crossbuild::match_builds` on two fingerprint files (`RusticQuery.java`'s JSON lines), apart from reading them, for the
//! cross-build benchmark (`_logs/h8/opt3`).
//!
//!     crossbuild_time <source.jsonl> <destination.jsonl> [repeat]
//!
//! Prints the read time, each match's time and a digest of the pairs (so two builds can be compared).

use std::time::Instant;

use hy_query::crossbuild::{Row, Rows, match_builds};
use serde_json::Value;

fn read(path: &str) -> Rows {
    let text = std::fs::read_to_string(path).expect("a fingerprint file");
    let mut rows = Rows::new();
    for line in text.lines() {
        let record: Value = serde_json::from_str(line).expect("a JSON line");
        let rva = record["rva"].as_str().expect("an rva").to_string();
        rows.insert(rva, Row::from_json(&record).expect("a fingerprint row"));
    }
    rows
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let repeat: usize = args.get(3).map_or(5, |text| text.parse().expect("a count"));
    let started = Instant::now();
    let (source, destination) = (read(&args[1]), read(&args[2]));
    println!("read_ms {:.1}", started.elapsed().as_secs_f64() * 1000.0);
    for _ in 0..repeat {
        let started = Instant::now();
        let pairs = match_builds(&source, &destination);
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        let digest = pairs.iter().fold(0u64, |hash, (rva, (other, method))| {
            [rva.as_bytes(), other.as_bytes(), method.as_bytes()]
                .iter()
                .flat_map(|part| part.iter())
                .fold(hash, |hash, byte| hash.wrapping_mul(1_099_511_628_211).wrapping_add(u64::from(*byte)))
        });
        println!("match_ms {elapsed:.1} pairs {} digest {digest:016x}", pairs.len());
    }
}
