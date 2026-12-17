//! Hydralysis semantic-trace tool logic: the `trace` tool's actions, its reports, the segment writer and the stall
//! watchdog.
//!
//! Functions take and return plain values (`serde_json::Value`). They accept the shapes the producers emit and answer
//! [`Error::Unsupported`] for anything else instead of guessing.

pub mod action;
pub mod bindings;
pub mod canon;
#[cfg(windows)]
pub mod capture;
pub mod etw;
pub mod footprint;
pub mod hashes;
pub mod jsonl;
pub mod pairing;
pub mod profile;
pub mod pyfmt;
pub mod pyload;
pub mod pyvalue;
pub mod reports;
mod scan;
pub mod schema;
pub mod segment;
pub mod shape;
pub mod stall;
pub mod unwind;
pub mod wire;
pub mod writer;

/// Why a call did not produce an answer.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Error {
    /// A hash refusal: a stable `code` and its message.
    #[error("{message}")]
    Hash { code: &'static str, message: String },
    /// The text cannot be encoded as the algorithm's encoding.
    #[error("'{encoding}' codec can't encode a character of {text:?} at position {position}")]
    Encode { encoding: &'static str, text: String, position: usize },
    /// The input has a shape these functions do not model.
    #[error("unsupported input: {0}")]
    Unsupported(String),
}

impl Error {
    pub fn hash(code: &'static str, message: impl Into<String>) -> Self {
        Self::Hash { code, message: message.into() }
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported(message.into())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
