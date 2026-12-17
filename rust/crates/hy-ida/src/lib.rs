//! Cross-platform IDA Pro 9.5 backend crate: configuration, wire protocol, transport seams,
//! per-database worker lifecycle, SHA-256 analysis cache, script sandbox, and tool handlers.

pub mod cache;
pub mod config;
pub mod error;
pub mod facts;
pub mod idat;
pub mod lifecycle;
pub mod protocol;
pub mod sandbox;
pub mod sync;
pub mod tools;
pub mod transport;
