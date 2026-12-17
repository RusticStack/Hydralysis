//! The golden decompile-diff harness behind `cargo xtask golden`: normaliser, capture directories, diff and gate, timing tables,
//! tree proofs. The C text comes from `tools/golden/GoldenExport.java`; nothing here runs a decompiler.

pub mod capture;
pub mod classify;
pub mod diff;
pub mod difflib;
pub mod export;
pub mod normalise;
pub mod trees;
