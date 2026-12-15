//! `tools/golden.py` in rust: the golden decompile-diff harness's pure machinery — normaliser,
//! capture directories, diff and gate, timing tables, stratified sampling, tree proofs. The
//! capture drivers (which run a decompiler) stay in Python's replacement's tooling; what the
//! tests pin is here.

pub mod capture;
pub mod classify;
pub mod diff;
pub mod difflib;
pub mod normalise;
pub mod pyrandom;
pub mod trees;
