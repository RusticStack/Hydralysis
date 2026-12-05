//! The Rust port of `benchmarks/bench_ghidra_query.py`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

/// Port of `one_side` (`benchmarks/bench_ghidra_query.py:120`).
pub fn one_side(world: serde_json::Value, mode: String, first: String, warm: i64) -> Result<serde_json::Value, String> {
    let _ = (&world, &mode, &first, &warm);
    unimplemented!("port `one_side` from benchmarks/bench_ghidra_query.py")
}
