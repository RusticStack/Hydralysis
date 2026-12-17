//! What `prepare`, `job` and `backend` do: engine installs, targets, durable jobs, the doctor.
//!
//! The launcher is Windows only, and so is this crate.

#![cfg(windows)]
#![allow(clippy::result_large_err, reason = "the error type is the vendored client's and its sibling types of hy-query")]

pub mod backends;
pub mod connection;
pub mod doctor;
pub mod fail;
pub mod http;
pub mod jobs;
pub mod preparation;
pub mod targets;
pub mod tools;
pub mod worker;
