//! Hydralysis shared core (Rust port of `hydralysis.durable`, `hydralysis.locks`, `hydralysis.localio`).
//!
//! * [`json`]: canonical / Python-compatible JSON encoding (byte identical to `json.dumps`).
//! * [`fsio`]: atomic replace with write-through, bounded shared reads, fsync rules.
//! * [`sealed`]: sealed JSON records with a `.bak` previous version.
//! * [`appendlog`]: CRC-framed JSON-line logs with torn-tail repair.
//! * [`lock`]: cross-process queued file locks.
//! * [`pyint`]: Python's `int(text)`: the literals it reads (Unicode digits and whitespace too).
//! * [`pyjson`]: Python's wording of a JSON/UTF-8 decode refusal.
//! * [`fault`]: the crash-injection test hook.
//! * [`stat`]: a file's size, write time and kind without opening it.
//! * [`watch`]: whether a set of folders changed since a moment.
//! * [`process`]: ending the process (and, in a PGO training build, writing its profile first).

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
pub mod watch;

pub use error::{Error, Result};
pub use serde_json::{Map, Value};
