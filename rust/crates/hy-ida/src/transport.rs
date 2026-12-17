//! How an IDA worker is reached, and the adapter for a worker command of the user's own.

use crate::config::IdaConfig;
use crate::error::{IdaError, Result};
use crate::protocol::{WorkerRequest, decode_response, encode_request};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a waiting call looks at its cancellation.
const POLL: Duration = Duration::from_millis(50);

pub trait IdaWorkerHandle: Send + Sync {
    /// The `result` of one request.
    fn call(&self, req: &WorkerRequest, cancel: Option<&dyn Fn() -> bool>) -> Result<Value>;
    fn is_alive(&self) -> bool;
    fn pid(&self) -> Option<u32> {
        None
    }
    fn terminate(&self) -> Result<()>;
}

pub trait IdaTransport: Send + Sync {
    fn spawn(&self, config: &IdaConfig, idb_path: &Path) -> Result<Arc<dyn IdaWorkerHandle>>;
}

/// The worker command of `IdaConfig::worker_command`, spoken to in newline-delimited JSON over stdin and stdout. Used only when
/// one is configured: [`crate::idat::IdatTransport`] runs the worker this crate brings inside `idat` itself.
#[derive(Debug, Default, Clone)]
pub struct ExternalCommandTransport;

struct ProcessState {
    child: Child,
    stdin: ChildStdin,
    /// The lines the worker prints, read by a thread of their own so a call can stop waiting. Closed when its output ends.
    lines: Receiver<std::io::Result<String>>,
    dead: bool,
}

impl ProcessState {
    /// A worker that owes a reply cannot be asked again: the late reply would answer the next request.
    fn stop(&mut self) {
        self.dead = true;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct ExternalWorkerHandle {
    pid: u32,
    state: Mutex<ProcessState>,
}

impl IdaTransport for ExternalCommandTransport {
    fn spawn(&self, config: &IdaConfig, idb_path: &Path) -> Result<Arc<dyn IdaWorkerHandle>> {
        let Some((program, args)) = config.worker_command.split_first() else {
            return Err(IdaError::Config("no worker_command is configured".into()));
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
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let failed = line.is_err();
                if sender.send(line).is_err() || failed {
                    return;
                }
            }
        });
        Ok(Arc::new(ExternalWorkerHandle { pid, state: Mutex::new(ProcessState { child, stdin, lines, dead: false }) }))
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

        let limit = Duration::from_millis(req.timeout_ms);
        let end = Instant::now() + limit;
        let line = loop {
            match guard.lines.recv_timeout(POLL.min(end.saturating_duration_since(Instant::now()))) {
                Ok(Ok(line)) => break line,
                Ok(Err(err)) => {
                    guard.dead = true;
                    return Err(IdaError::WorkerDead(format!("failed reading from worker stdout: {err}")));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    guard.dead = true;
                    return Err(IdaError::WorkerDead("worker closed stdout unexpectedly".into()));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if cancel.is_some_and(|c| c()) {
                guard.stop();
                return Err(IdaError::Cancelled(format!("request {} cancelled; the worker was stopped", req.method)));
            }
            if Instant::now() >= end {
                guard.stop();
                return Err(IdaError::WorkerFailed {
                    code: "timeout".into(),
                    message: format!(
                        "the IDA worker did not answer {} within {} s and was stopped; changes since the last save are lost",
                        req.method,
                        limit.as_secs()
                    ),
                    details: Default::default(),
                });
            }
        };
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
        guard.stop();
        Ok(())
    }
}

impl Drop for ExternalWorkerHandle {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}
