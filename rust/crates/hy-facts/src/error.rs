//! The error type of the fact store.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, FactError>;

#[derive(Debug, Error)]
pub enum FactError {
    #[error("{0}")]
    Value(String),

    #[error("SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl FactError {
    pub fn value(text: impl Into<String>) -> FactError {
        FactError::Value(text.into())
    }
}
