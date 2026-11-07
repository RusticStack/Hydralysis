//! The threads that run tool calls, kept between calls.
//!
//! Each accepted call used to start a thread of its own. Starting a thread is not free on Windows (every loaded DLL is told
//! about it, and security software often watches it): on a busy machine it measured 1.6 ms at the median and several ms at
//! p95, once per call. A thread that has finished a call now waits for the next one instead of ending.
//!
//! The pool grows on demand, so concurrency is exactly what it was (one thread per running call; the lanes still decide how
//! many run). At most [`MAX_IDLE`] threads are kept waiting, and a waiting thread ends after [`IDLE_FOR`] without work, so an
//! idle host goes back to its main thread alone. A waiting thread is blocked on its channel: it uses no CPU.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How many finished threads wait for work at most; one more call than this at once starts a thread.
const MAX_IDLE: usize = 16;
/// How long a waiting thread waits before it ends.
const IDLE_FOR: Duration = Duration::from_secs(60);

type Job = Box<dyn FnOnce() + Send + 'static>;

/// A waiting thread: its number (to find it again) and where its next job goes.
struct Idle {
    id: u64,
    jobs: Sender<Job>,
}

#[derive(Default)]
struct Waiting {
    idle: Vec<Idle>,
    next_id: u64,
}

/// Threads for tool calls; see the module documentation.
#[derive(Default, Clone)]
pub struct Pool {
    waiting: Arc<Mutex<Waiting>>,
}

impl Pool {
    fn waiting(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run JOB on a waiting thread, or on a new one named NAME when none waits.
    ///
    /// # Errors
    /// The thread could not be started; JOB has not run and is dropped.
    pub fn run(&self, name: &str, job: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
        let mut job: Job = Box::new(job);
        loop {
            let Some(idle) = self.waiting().idle.pop() else {
                break;
            };
            // A thread that ended after its wait gave up its place first, so a send only fails in a race with that end.
            match idle.jobs.send(job) {
                Ok(()) => return Ok(()),
                Err(mpsc::SendError(returned)) => job = returned,
            }
        }
        let (jobs, receiver) = mpsc::channel::<Job>();
        jobs.send(job).expect("the receiver is held here");
        let pool = self.clone();
        std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || pool.work(&jobs, &receiver))
            .map(drop)
    }

    /// A thread's life: run what it is given, then wait for more, until it has waited [`IDLE_FOR`] or the pool is full.
    fn work(&self, jobs: &Sender<Job>, receiver: &Receiver<Job>) {
        let mut next = receiver.try_recv().ok();
        while let Some(job) = next.take() {
            job();
            let id = {
                let mut waiting = self.waiting();
                if waiting.idle.len() >= MAX_IDLE {
                    return;
                }
                waiting.next_id += 1;
                let id = waiting.next_id;
                waiting.idle.push(Idle {
                    id,
                    jobs: jobs.clone(),
                });
                id
            };
            next = match receiver.recv_timeout(IDLE_FOR) {
                Ok(job) => Some(job),
                Err(RecvTimeoutError::Disconnected) => None,
                Err(RecvTimeoutError::Timeout) => {
                    let mut waiting = self.waiting();
                    match waiting.idle.iter().position(|idle| idle.id == id) {
                        Some(at) => {
                            waiting.idle.remove(at);
                            None
                        }
                        // Taken for a job between the timeout and the lock: that job is on its way.
                        None => {
                            drop(waiting);
                            receiver.recv().ok()
                        }
                    }
                }
            };
        }
    }

    /// Threads waiting for work now.
    #[cfg(test)]
    fn idle(&self) -> usize {
        self.waiting().idle.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    fn settle(pool: &Pool, wanted: usize) {
        for _ in 0..500 {
            if pool.idle() == wanted {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("{} idle threads, expected {wanted}", pool.idle());
    }

    #[test]
    fn a_finished_thread_runs_the_next_call() {
        let pool = Pool::default();
        let (sent, seen) = mpsc::channel();
        let first = sent.clone();
        pool.run("t", move || {
            first.send(std::thread::current().id()).unwrap()
        })
        .unwrap();
        let one = seen.recv().unwrap();
        settle(&pool, 1);
        pool.run("t", move || sent.send(std::thread::current().id()).unwrap())
            .unwrap();
        assert_eq!(seen.recv().unwrap(), one);
    }

    #[test]
    fn calls_at_once_each_get_a_thread() {
        let pool = Pool::default();
        let calls = 6;
        let together = Arc::new(Barrier::new(calls + 1));
        let ran = Arc::new(AtomicUsize::new(0));
        for _ in 0..calls {
            let together = Arc::clone(&together);
            let ran = Arc::clone(&ran);
            pool.run("t", move || {
                together.wait(); // every call must be running at once to pass this
                ran.fetch_add(1, Ordering::SeqCst);
            })
            .unwrap();
        }
        together.wait();
        settle(&pool, calls);
        assert_eq!(ran.load(Ordering::SeqCst), calls);
    }

    #[test]
    fn no_more_than_max_idle_threads_wait() {
        let pool = Pool::default();
        let calls = MAX_IDLE + 4;
        let together = Arc::new(Barrier::new(calls + 1));
        for _ in 0..calls {
            let together = Arc::clone(&together);
            pool.run("t", move || {
                together.wait();
            })
            .unwrap();
        }
        together.wait();
        settle(&pool, MAX_IDLE);
    }
}
