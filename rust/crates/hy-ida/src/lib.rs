//! The IDA Pro backend: one worker per database, and what the tools ask it.

pub mod cache;
pub mod config;
pub mod error;
pub mod facts;
pub mod idat;
pub mod lifecycle;
pub mod protocol;
pub mod reference;
pub mod sandbox;
pub mod sync;
pub mod tools;
pub mod transport;
