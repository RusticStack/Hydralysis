//! Hydralysis shared core: durable files and logs, locks, and the JSON and number forms the recorded answers have.

pub mod appendlog;
pub mod error;
pub mod fault;
pub mod fsio;
pub mod iotrace;
pub mod json;
pub mod lock;
pub mod process;
pub mod pyint;
pub mod pyjson;
pub mod sealed;
pub mod stat;
pub mod systext;
pub mod watch;

pub use error::{Error, Result};
pub use serde_json::{Map, Value};
