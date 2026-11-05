//! Orchestration of Hydralysis in Rust: what `hydralysis-mcp` needs so that `ghidra_query`, `prepare`, `job` and `backend` start
//! no Python. Each module names the Python module it follows; `PORTING.md` holds the mapping and the differences.
//!
//! The launcher is Windows only, and so is this crate's engine path: everywhere else the host keeps the Python worker.

#![cfg(windows)]
#![allow(clippy::result_large_err, reason = "the error type is the vendored client's and its sibling types of hy-query")]

pub mod connection;
