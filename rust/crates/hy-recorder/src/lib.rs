//! The trace path of the runtime worker without Python: `hydralysis.runtime_worker`, `runtime_trace`, `trace_capture`,
//! `runtime_capture`, the recorder half of `rust_frida` and the client half of `runtime`, for an x64 target. See `PORTING.md`.
#![cfg(windows)]

pub mod agent;
pub mod capture;
pub mod error;
pub mod ipc;
pub mod mailbox;
pub mod pe;
pub mod plan;
pub mod py;
pub mod recorder;
pub mod runner;
pub mod source;
pub mod target;
pub mod worker;

pub use error::RunnerError;
pub use pe::is_32bit_image;
pub use runner::Runner;
pub use worker::worker_main;
