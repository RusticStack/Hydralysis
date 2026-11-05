//! The worker process (`runtime_worker.main`): read `start.json`, attach, publish `ready.json`, serve requests until a detach or
//! the idle time.

use crate::agent::Agent;
use crate::error::{Result, RunnerError};
use crate::ipc;
use crate::mailbox;
use crate::py;
use crate::target;
use serde_json::{Map, Value, json};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// A blocked native attach or spawn must not bypass the startup budget.
const STARTUP_BUDGET: Duration = Duration::from_secs(25);
/// The longest request budget (60 s) plus the IPC margin.
const DRAIN: Duration = Duration::from_secs(65);

/// `RequestGate`: serves each accepted connection on its own thread, so the accept loop never waits for a request. `status` runs
/// at once, beside a running request; every other action keeps one-at-a-time order. Past LIMIT connections at once a connection
/// is served on the accept thread, which is the old serial behaviour, never a refusal.
pub struct RequestGate {
    secret: String,
    serial: Mutex<()>,
    guard: Mutex<GateState>,
    finished: Condvar,
    started: Instant,
    touched_ms: AtomicI64,
}

#[derive(Default)]
struct GateState {
    active: usize,
    threads: usize,
}

const LIMIT: usize = 8;

type Handler = dyn Fn(&str, &Map<String, Value>, u64) -> Result<Value> + Send + Sync;

struct Finished<'a>(&'a RequestGate, bool);

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        let mut state = self.0.guard.lock().unwrap_or_else(|p| p.into_inner());
        state.active -= 1;
        if self.1 {
            state.threads -= 1;
        }
        self.0.finished.notify_all();
    }
}

impl RequestGate {
    pub fn new(secret: String) -> Self {
        Self {
            secret,
            serial: Mutex::new(()),
            guard: Mutex::new(GateState::default()),
            finished: Condvar::new(),
            started: Instant::now(),
            touched_ms: AtomicI64::new(0),
        }
    }

    fn touch(&self) {
        self.touched_ms.store(self.started.elapsed().as_millis() as i64, Ordering::SeqCst);
    }

    /// No connection is being served and none was answered for IDLE_S. A request that outlasts the idle time keeps the worker
    /// alive; the clock restarts when it is answered.
    pub fn idle(&self, idle_s: i64) -> bool {
        let state = self.guard.lock().unwrap_or_else(|p| p.into_inner());
        let quiet = self.started.elapsed().as_millis() as i64 - self.touched_ms.load(Ordering::SeqCst);
        state.active == 0 && quiet >= idle_s.saturating_mul(1000)
    }

    fn serve(&self, mut connection: TcpStream, handler: &Handler) {
        let admitted = ipc::serve(&mut connection, &self.secret, Duration::from_secs(3), |action, args, budget| {
            if action == "status" {
                return handler(action, &args, budget);
            }
            let _turn = self.serial.lock().unwrap_or_else(|p| p.into_inner());
            handler(action, &args, budget)
        });
        if admitted {
            self.touch();
        }
    }

    /// Counted from the accept until the connection is served, so the loop's idle check never sees 0 in between.
    pub fn submit(self: &Arc<Self>, connection: TcpStream, handler: &Arc<Handler>) {
        let threaded = {
            let mut state = self.guard.lock().unwrap_or_else(|p| p.into_inner());
            state.active += 1;
            let threaded = state.threads < LIMIT;
            if threaded {
                state.threads += 1;
            }
            threaded
        };
        if !threaded {
            let _finished = Finished(self, false);
            self.serve(connection, handler.as_ref());
            return;
        }
        let (gate, work) = (Arc::clone(self), Arc::clone(handler));
        let spawned = std::thread::Builder::new().name("runtime-ipc".into()).spawn(move || {
            let _finished = Finished(&gate, true);
            gate.serve(connection, work.as_ref());
        });
        if let Err(error) = spawned {
            let mut state = self.guard.lock().unwrap_or_else(|p| p.into_inner());
            state.active -= 1;
            state.threads -= 1;
            println!("runtime connection thread did not start: {error}");
        }
    }

    /// Wait for the served connections, for at most `limit`.
    pub fn drain(&self, limit: Duration) {
        let state = self.guard.lock().unwrap_or_else(|p| p.into_inner());
        let _ = self.finished.wait_timeout_while(state, limit, |state| state.active > 0);
    }
}

/// Run `body`, and `on_late` from a helper thread if it has not finished within `budget`.
fn guarded<T>(budget: Duration, on_late: impl FnOnce() + Send + 'static, body: impl FnOnce() -> T) -> T {
    let (done, wait) = mpsc::channel::<()>();
    let spawned = std::thread::Builder::new().name("runtime-deadline".into()).spawn(move || {
        if matches!(wait.recv_timeout(budget), Err(RecvTimeoutError::Timeout)) {
            on_late();
        }
    });
    if let Err(error) = spawned {
        println!("deadline guard did not start: {error}");
    }
    let result = body();
    let _ = done.send(());
    result
}

fn ready_record(
    agent: &Arc<Agent>,
    directory: &Path,
    initial: &Map<String, Value>,
    worker: &Map<String, Value>,
) -> Result<(TcpListener, String)> {
    let cleanup_agent = Arc::clone(agent);
    let observation = guarded(
        STARTUP_BUDGET,
        move || {
            if let Err(error) = cleanup_agent.cleanup() {
                println!("startup cleanup failed: {error}");
            }
        },
        || agent.startup(initial),
    )?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| RunnerError::os(&e))?;
    listener.set_nonblocking(true).map_err(|e| RunnerError::os(&e))?;
    let port = listener.local_addr().map_err(|e| RunnerError::os(&e))?.port();
    let secret = py::token_hex(32)?;
    let mut ready = Map::new();
    ready.insert("ok".into(), json!(true));
    ready.extend(observation.as_object().cloned().unwrap_or_default());
    // Worker and target are different processes: the target's pid never replaces the worker identity.
    ready.extend(worker.clone());
    ready.insert("ipc".into(), json!({"port": port, "token": secret}));
    // This worker answers `status` beside a running request; a worker without the field serves one connection at a time.
    ready.insert("concurrent_status".into(), json!(true));
    mailbox::write(&directory.join("ready.json"), &Value::Object(ready))?;
    Ok((listener, secret))
}

fn run(directory: &Path) -> Result<i32> {
    let directory = target::resolve(directory);
    let initial = mailbox::read(&directory.join("start.json"))?;
    let agent = Arc::new(Agent::new(&directory));
    let pid = std::process::id();
    let mut worker = Map::new();
    worker.insert("pid".into(), json!(pid));
    worker.insert("started_ms".into(), json!(target::created_ms(pid)?));
    let (listener, secret) = match ready_record(&agent, &directory, &initial, &worker) {
        Ok(ready) => ready,
        Err(error) => {
            let cleanup_error = agent.cleanup().err().map_or(Value::Null, |e| json!(e.message));
            let mut record = worker;
            record.insert("ok".into(), json!(false));
            record.insert("error".into(), json!(error.message));
            record.insert("cleanup_error".into(), cleanup_error);
            mailbox::write(&directory.join("ready.json"), &Value::Object(record))?;
            return Ok(1);
        }
    };
    let gate = Arc::new(RequestGate::new(secret));
    let handler: Arc<Handler> = {
        let agent = Arc::clone(&agent);
        Arc::new(move |action: &str, args: &Map<String, Value>, budget: u64| {
            let late = Arc::clone(&agent);
            guarded(
                Duration::from_secs(budget),
                move || {
                    if let Err(error) = late.cleanup() {
                        println!("deadline cleanup failed: {error}");
                    }
                },
                || agent.handle(action, args),
            )
        })
    };
    let idle_s = initial.get("idle_s").map_or(Ok(600), py::int)?;
    // A session whose debug register cannot be proved clear stays, whatever the idle time: letting go could kill the target.
    while !agent.closed() && (agent.tainted() || !gate.idle(idle_s)) {
        match listener.accept() {
            Ok((connection, _)) => {
                if connection.set_nonblocking(false).is_ok() {
                    gate.submit(connection, &handler);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
            Err(error) => println!("runtime accept failed: {error}"),
        }
    }
    drop(listener);
    gate.drain(DRAIN);
    let mut exit_code = 0;
    if !agent.closed() {
        agent.set_ended(format!("idle: no request for {idle_s} s (runtime_idle_s)"));
        if let Err(error) = agent.cleanup() {
            println!("runtime exit cleanup failed: {error}");
            exit_code = 2;
        }
    }
    Ok(exit_code)
}

/// The worker process of one session folder: same mailbox files and IPC wire as `hydralysis.runtime_worker`. The exit code: 0 at a
/// clean end, 1 when the target could not be reached (`ready.json` says why), 2 when the exit cleanup failed.
pub fn worker_main(directory: &Path) -> i32 {
    match run(directory) {
        Ok(code) => code,
        Err(error) => {
            println!("runtime worker failed: {error}");
            1
        }
    }
}
