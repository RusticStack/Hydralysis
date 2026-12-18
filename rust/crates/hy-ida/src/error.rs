use serde_json::{Map, Value};
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum IdaError {
    #[error("IDA backend configuration error: {0}")]
    Config(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error(
        "IDA database {idb} is busy: another IDA has it open (waited {waited_s:.2}s). If that is an IDA window, run ida action=install \
         once and open the database there again: Hydralysis then works through that window"
    )]
    DatabaseBusy { idb: PathBuf, waited_s: f64 },
    #[error("IDA database {idb} reports SHA-256 {actual_sha256}, expected {expected_sha256}; refused")]
    WrongBuild { idb: PathBuf, expected_sha256: String, actual_sha256: String },
    #[error("IDA worker protocol error: {0}")]
    WorkerProtocol(String),
    #[error("IDA worker error ({code}): {message}")]
    WorkerFailed { code: String, message: String, details: Map<String, Value> },
    #[error("IDA worker died: {0}")]
    WorkerDead(String),
    #[error("IDA operation cancelled: {0}")]
    Cancelled(String),
    #[error("IDA script sandbox refused execution: {0}")]
    SandboxRefused(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error(transparent)]
    Core(#[from] hy_core::Error),
    #[error("shared fact store error: {0}")]
    Facts(String),
    #[error(transparent)]
    Evidence(#[from] hy_store::evidence::EvidenceError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, IdaError>;
