//! How an orchestration call ends when it has no reply: the exception Python raises, or "Python answers this one".

use hy_engine::failure::Failure;
use hy_query::session::EngineError;
use hy_views::jobowner::{PermissionDenied, Refused};
use hy_views::locks::LockBusy;

/// A call that produced no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// The exception the original raises: its class name and `str(exception)`.
    Raise { class: String, message: String },
    /// What only Python words exactly (an operating system's message, an input not modelled): the worker answers.
    Delegate(String),
}

impl Fail {
    /// A raised exception of CLASS.
    pub fn raise(class: &str, message: impl Into<String>) -> Self {
        Self::Raise { class: class.to_owned(), message: message.into() }
    }

    /// `ValueError(message)`.
    pub fn value(message: impl Into<String>) -> Self {
        Self::raise("ValueError", message)
    }

    /// `RuntimeError(message)`.
    pub fn runtime(message: impl Into<String>) -> Self {
        Self::raise("RuntimeError", message)
    }

    /// `InterruptedError(message)`: the job's cancellation.
    pub fn interrupted(message: impl Into<String>) -> Self {
        Self::raise("InterruptedError", message)
    }

    /// The Python worker must answer.
    pub fn delegate(why: impl Into<String>) -> Self {
        Self::Delegate(why.into())
    }

    /// Whether this is the job's cancellation.
    #[must_use]
    pub fn is_interrupted(&self) -> bool {
        matches!(self, Self::Raise { class, .. } if class == "InterruptedError")
    }

    /// `(class, str(exception))` for a job record, where nobody can delegate any more.
    #[must_use]
    pub fn parts(&self) -> (&str, &str) {
        match self {
            Self::Raise { class, message } => (class, message),
            Self::Delegate(why) => ("OSError", why),
        }
    }
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (class, message) = self.parts();
        write!(f, "{class}: {message}")
    }
}

impl std::error::Error for Fail {}

impl From<Failure> for Fail {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Raise(raise) => Self::raise(raise.kind.name(), raise.message),
            Failure::Fallback(why) => Self::Delegate(why),
        }
    }
}

impl From<hy_core::Error> for Fail {
    fn from(error: hy_core::Error) -> Self {
        use hy_core::Error as E;
        match &error {
            E::Value(message) => Self::value(message.clone()),
            E::StoreCorrupt { .. } => Self::raise("StoreCorrupt", error.to_string()),
            E::LineageCorrupt { .. } => Self::raise("LineageCorrupt", error.to_string()),
            E::LockBusy { .. } => Self::raise("LockBusy", error.to_string()),
            _ => Self::Delegate(error.to_string()),
        }
    }
}

impl From<std::io::Error> for Fail {
    fn from(error: std::io::Error) -> Self {
        Self::Delegate(error.to_string())
    }
}

impl From<LockBusy> for Fail {
    fn from(busy: LockBusy) -> Self {
        Self::raise("LockBusy", busy.to_string())
    }
}

impl From<PermissionDenied> for Fail {
    fn from(denied: PermissionDenied) -> Self {
        Self::raise("PermissionError", denied.0)
    }
}

impl From<Refused> for Fail {
    fn from(refused: Refused) -> Self {
        Self::raise(refused.class(), refused.message())
    }
}

impl From<EngineError> for Fail {
    /// `EngineError`'s `str()`; a failed connect is the class its `details.kind` names.
    fn from(error: EngineError) -> Self {
        if error.code == crate::connection::CONNECT_FAILED {
            return match error.details.get("kind").and_then(serde_json::Value::as_str) {
                Some(kind) => Self::raise(kind, error.text),
                None => Self::raise("OSError", error.text),
            };
        }
        Self::raise("EngineError", error.text)
    }
}

impl From<hy_store::lineage::Error> for Fail {
    fn from(error: hy_store::lineage::Error) -> Self {
        use hy_store::lineage::Error as E;
        match error {
            E::Lineage(found) => Self::raise("LineageError", found.to_string()),
            E::Backup(found) => Self::raise("BackupError", found.to_string()),
            E::Engine { message, .. } => Self::raise("EngineError", message),
            E::Core(core) => core.into(),
        }
    }
}

/// Python's `round(value, 2)`: the shortest text of the correctly rounded decimal.
#[must_use]
pub fn round2(value: f64) -> f64 {
    format!("{value:.2}").parse().unwrap_or(value)
}
