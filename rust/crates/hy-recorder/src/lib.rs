//! The runtime worker and its client: sessions, probes, trace captures and snapshots of an x64 or a 32-bit (WOW64) target.
#![cfg(windows)]

pub mod agent;
pub mod capture;
pub mod decode;
pub mod error;
mod hooks;
pub mod ipc;
pub mod mailbox;
pub mod memory;
pub mod pe;
pub mod plan;
pub mod py;
pub mod recorder;
pub mod runner;
pub mod snapshot;
pub mod source;
pub mod target;
pub mod unpack;
pub mod worker;
pub mod writers;

pub use error::RunnerError;
pub use runner::Runner;
pub use worker::worker_main;
