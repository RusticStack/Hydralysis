//! Transport seam (`IdaTransport` / `IdaWorkerHandle`) and external command stdio adapter.

use crate::config::IdaConfig;
use crate::error::{IdaError, Result};
use crate::protocol::{WorkerRequest, decode_response, encode_request};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

/// One live IDA worker handle (real external process or deterministic in-process fake).
pub trait IdaWorkerHandle: Send + Sync {
    /// Send one RPC request and return its `result` payload.
    fn call(&self, req: &WorkerRequest, cancel: Option<&dyn Fn() -> bool>) -> Result<Value>;
    /// Whether the underlying worker is still alive.
    fn is_alive(&self) -> bool;
    /// Optional OS process identifier of the worker.
    fn pid(&self) -> Option<u32> {
        None
    }
    /// Terminate the worker process/handle.
    fn terminate(&self) -> Result<()>;
}

/// Factory seam for spawning IDA workers for a given database path.
pub trait IdaTransport: Send + Sync {
    fn spawn(&self, config: &IdaConfig, idb_path: &Path) -> Result<Arc<dyn IdaWorkerHandle>>;
}

/// Concrete transport that spawns an external worker command configured in `IdaConfig::worker_command`
/// and speaks newline-delimited JSON RPC over stdin/stdout.
///
/// No Python shim is bundled in the repository; host environments with IDA Pro 9.5 provide the
/// external worker command boundary.
#[derive(Debug, Default, Clone)]
pub struct ExternalCommandTransport;

struct ProcessState {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    dead: bool,
}

struct ExternalWorkerHandle {
    pid: u32,
    state: Mutex<ProcessState>,
}

impl IdaTransport for ExternalCommandTransport {
    fn spawn(&self, config: &IdaConfig, idb_path: &Path) -> Result<Arc<dyn IdaWorkerHandle>> {
        let Some((program, args)) = config.worker_command.split_first() else {
            return Err(IdaError::Config(
                "no external IDA worker_command configured; live IDA Pro 9.5 worker bootstrap requires host IDA access".into(),
            ));
        };
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env("HYDRALYSIS_IDA_DIR", &config.ida_dir)
            .env("HYDRALYSIS_IDA_IDB", idb_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(idat) = &config.idat_path {
            cmd.env("HYDRALYSIS_IDAT_PATH", idat);
        }
        let mut child =
            cmd.spawn().map_err(|err| IdaError::WorkerDead(format!("failed to spawn external IDA worker `{program}`: {err}")))?;
        let pid = child.id();
        let stdin = child.stdin.take().ok_or_else(|| IdaError::WorkerDead("external IDA worker stdin unavailable".into()))?;
        let stdout = child.stdout.take().ok_or_else(|| IdaError::WorkerDead("external IDA worker stdout unavailable".into()))?;
        Ok(Arc::new(ExternalWorkerHandle {
            pid,
            state: Mutex::new(ProcessState { child, stdin, stdout: BufReader::new(stdout), dead: false }),
        }))
    }
}

impl IdaWorkerHandle for ExternalWorkerHandle {
    fn call(&self, req: &WorkerRequest, cancel: Option<&dyn Fn() -> bool>) -> Result<Value> {
        if cancel.is_some_and(|c| c()) {
            return Err(IdaError::Cancelled(format!("request {} cancelled before send", req.method)));
        }
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.dead {
            return Err(IdaError::WorkerDead("worker already terminated".into()));
        }
        let encoded = encode_request(req)?;
        if let Err(err) = guard.stdin.write_all(encoded.as_bytes()).and_then(|()| guard.stdin.flush()) {
            guard.dead = true;
            return Err(IdaError::WorkerDead(format!("failed writing to worker stdin: {err}")));
        }

        let mut line = String::new();
        let read = guard.stdout.read_line(&mut line).map_err(|err| {
            guard.dead = true;
            IdaError::WorkerDead(format!("failed reading from worker stdout: {err}"))
        })?;
        if read == 0 {
            guard.dead = true;
            return Err(IdaError::WorkerDead("worker closed stdout unexpectedly".into()));
        }
        if cancel.is_some_and(|c| c()) {
            return Err(IdaError::Cancelled(format!("request {} cancelled", req.method)));
        }
        let response = decode_response(&line)?;
        if response.id != req.id {
            return Err(IdaError::WorkerProtocol(format!("response id mismatch: expected {}, got {}", req.id, response.id)));
        }
        if response.ok {
            Ok(response.result.unwrap_or(Value::Null))
        } else {
            let err = response.error.unwrap_or(crate::protocol::WorkerError {
                code: "unknown".into(),
                message: "worker returned ok:false without error details".into(),
                details: Default::default(),
            });
            Err(IdaError::WorkerFailed { code: err.code, message: err.message, details: err.details })
        }
    }

    fn is_alive(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.dead {
            return false;
        }
        match guard.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) | Err(_) => {
                guard.dead = true;
                false
            }
        }
    }

    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn terminate(&self) -> Result<()> {
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.dead = true;
        let _ = guard.child.kill();
        let _ = guard.child.wait();
        Ok(())
    }
}

impl Drop for ExternalWorkerHandle {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}
