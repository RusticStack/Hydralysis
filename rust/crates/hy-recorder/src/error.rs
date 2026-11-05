//! The error every layer of the recorder answers: the Python exception class by name, and its message.

use std::fmt;

/// A refused or failed call. `kind` is the name of the Python exception class the same refusal raises (`ValueError`,
/// `RuntimeError`, `PermissionError`, `TimeoutError`, `TypeError`, ...), or `NotNative` for a target only the Python worker
/// serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerError {
    pub kind: String,
    pub message: String,
}

impl RunnerError {
    pub fn new(kind: &str, message: impl Into<String>) -> Self {
        Self { kind: kind.to_owned(), message: message.into() }
    }

    pub fn value(message: impl Into<String>) -> Self {
        Self::new("ValueError", message)
    }

    pub fn runtime(message: impl Into<String>) -> Self {
        Self::new("RuntimeError", message)
    }

    pub fn permission(message: impl Into<String>) -> Self {
        Self::new("PermissionError", message)
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new("TimeoutError", message)
    }

    pub fn os(error: &std::io::Error) -> Self {
        Self::new("OSError", error.to_string())
    }

    /// The `error_type` of an IPC error reply: only these two classes survive the wire; `TraceRefused`, `StoreCorrupt` and the
    /// other subclasses of `ValueError` arrive as `ValueError`.
    pub(crate) fn wire_type(&self) -> Option<&'static str> {
        match self.kind.as_str() {
            "PermissionError" => Some("PermissionError"),
            "ValueError" | "TraceRefused" | "StoreCorrupt" => Some("ValueError"),
            _ => None,
        }
    }
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for RunnerError {}

impl From<hy_core::error::Error> for RunnerError {
    fn from(error: hy_core::error::Error) -> Self {
        use hy_core::error::Error;
        let kind = match &error {
            Error::Io(_) => "OSError",
            Error::Value(_) | Error::Json(_) => "ValueError",
            Error::StoreCorrupt { .. } => "StoreCorrupt",
            Error::LockBusy { .. } => "LockBusy",
            _ => "RuntimeError",
        };
        Self::new(kind, error.to_string())
    }
}

/// What the recorder's functions return.
pub type Result<T> = std::result::Result<T, RunnerError>;
