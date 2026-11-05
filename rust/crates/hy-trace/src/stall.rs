//! The frame-stall watchdog, ported from `hydralysis.trace_watchdog`: watch a progress counter (frames of the declared main
//! loop) and capture every thread's stack when it stops.
//!
//! The loop is armed when the counter has advanced at least once after `after_s` (a loop that never started is not a stall).
//! When it has not advanced for `stall_s`, the capture runs once and `on_stall` gets the result; it re-arms only after the
//! counter advances again, so one stall is one capture. The watchdog runs in this process, never in the target.

use crate::pyvalue::dumps_indent1;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The counter, or `None` when it cannot be read; an `Err` is reported in `errors`, never fatal.
pub type Progress = Box<dyn FnMut() -> Result<Option<u64>, String> + Send>;
/// The receiver of a stall; an `Err` is reported in `errors`.
pub type OnStall = Box<dyn FnMut(&Value) -> Result<(), String> + Send>;
/// The stack capture of a process, as the JSON `capture_stacks` returns; an `Err` becomes a `failed` capture.
pub type CaptureFn = Box<dyn FnMut(u32) -> Result<Value, String> + Send>;
/// The clock, in seconds.
pub type Clock = Box<dyn FnMut() -> f64 + Send>;

/// How long `stop` waits for the watchdog's thread.
const JOIN_WAIT: Duration = Duration::from_secs(2);
/// How many errors are kept.
const MAX_ERRORS: usize = 5;

/// The watchdog's settings beyond what it watches.
pub struct WatchdogOptions {
    /// Advances before this many seconds do not arm the watchdog.
    pub after_s: f64,
    pub poll_s: f64,
    /// The capture; `None` for `capture_stacks` with its usual limits (on Windows).
    pub capture: Option<CaptureFn>,
    /// The clock; `None` for a monotonic one.
    pub clock: Option<Clock>,
    pub max_captures: u32,
}

impl Default for WatchdogOptions {
    fn default() -> Self {
        Self { after_s: 0.0, poll_s: 0.05, capture: None, clock: None, max_captures: 4 }
    }
}

/// `stall_s` was not positive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("stall_s must be positive")]
pub struct BadStallTime;

/// What the watchdog's thread reports.
struct Shared {
    state: String,
    captures: u32,
    errors: Vec<String>,
    last: Option<Value>,
}

/// What the watchdog's thread owns.
struct Job {
    pid: u32,
    progress: Progress,
    stall_s: f64,
    on_stall: OnStall,
    after_s: f64,
    poll_s: f64,
    capture: CaptureFn,
    clock: Clock,
    max_captures: u32,
}

/// See the module docs.
pub struct FrameStallWatchdog {
    shared: Arc<Mutex<Shared>>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    job: Option<Job>,
    thread: Option<(JoinHandle<()>, mpsc::Receiver<()>)>,
}

/// `capture_stacks(pid)` with its usual limits, as the JSON the Python returns.
#[cfg(windows)]
fn default_capture() -> CaptureFn {
    Box::new(|pid| capture_stacks_value(pid, 24, 4096))
}

#[cfg(not(windows))]
fn default_capture() -> CaptureFn {
    Box::new(|_| Err("OSError: stack capture is Windows only".to_owned()))
}

/// `capture_stacks`, with the keys and their order as the Python dict. The `Err` is what the Python raises for truncated
/// unwind data (`IndexError`), as the watchdog reports it.
///
/// # Errors
/// See above.
#[cfg(windows)]
pub fn capture_stacks_value(pid: u32, depth: usize, scan_bytes: usize) -> Result<Value, String> {
    use crate::capture::{self, Capture, ThreadCapture};
    const NOTE: &str = "no write into the target; threads were suspended only while registers were read; frames by the unwind tables";
    let captured =
        capture::capture_stacks(pid, depth, scan_bytes).map_err(|_| "IndexError: unwind codes run past the unwind info".to_owned())?;
    Ok(match captured {
        Capture::Refused { reason } => json!({"state": "refused", "reason": reason, "threads": []}),
        Capture::Captured { pid, threads, modules } => {
            let threads: Vec<Value> = threads
                .iter()
                .map(|thread| match thread {
                    ThreadCapture::Unreadable { tid, reason } => json!({"tid": tid, "state": "unreadable", "reason": reason}),
                    ThreadCapture::Read { tid, captured, frames, suspended_before } => {
                        let frames: Vec<Value> =
                            frames.iter().map(|frame| json!({"pc": frame.pc, "at": frame.at, "how": frame.how})).collect();
                        let state = if *captured { "captured" } else { "unreadable" };
                        json!({"tid": tid, "state": state, "frames": frames, "suspended_before": suspended_before})
                    }
                })
                .collect();
            json!({"state": "captured", "pid": pid, "threads": threads, "modules": modules, "note": NOTE})
        }
    })
}

/// `round(value, 3)`.
fn round3(value: f64) -> f64 {
    format!("{value:.3}").parse().unwrap_or(value)
}

impl FrameStallWatchdog {
    /// A watchdog of PID, not started.
    ///
    /// # Errors
    /// [`BadStallTime`] when STALL_S is not positive.
    pub fn new(pid: u32, progress: Progress, stall_s: f64, on_stall: OnStall, options: WatchdogOptions) -> Result<Self, BadStallTime> {
        if stall_s <= 0.0 {
            return Err(BadStallTime);
        }
        let clock = options.clock.unwrap_or_else(|| {
            let start = Instant::now();
            Box::new(move || start.elapsed().as_secs_f64())
        });
        let job = Job {
            pid,
            progress,
            stall_s,
            on_stall,
            after_s: options.after_s,
            poll_s: options.poll_s,
            capture: options.capture.unwrap_or_else(default_capture),
            clock,
            max_captures: options.max_captures,
        };
        Ok(Self {
            shared: Arc::new(Mutex::new(Shared { state: "idle".to_owned(), captures: 0, errors: Vec::new(), last: None })),
            stop: Arc::new((Mutex::new(false), Condvar::new())),
            job: Some(job),
            thread: None,
        })
    }

    /// Start watching, on a thread of its own. Starting twice does nothing more.
    #[must_use]
    pub fn start(mut self) -> Self {
        if let Some(job) = self.job.take() {
            self.shared.lock().expect("lock poisoned").state = "armed-waiting".to_owned();
            let (shared, stop) = (Arc::clone(&self.shared), Arc::clone(&self.stop));
            let (done, finished) = mpsc::channel();
            let handle = std::thread::Builder::new().name("frame-stall-watchdog".to_owned()).spawn(move || {
                run(job, &shared, &stop);
                let _ = done.send(());
            });
            match handle {
                Ok(handle) => self.thread = Some((handle, finished)),
                Err(error) => self.shared.lock().expect("lock poisoned").errors.push(format!("OSError: {error}")),
            }
        }
        self
    }

    /// Stop watching. The thread gets two seconds (a capture in hand may take longer, and then finishes on its own).
    pub fn stop(&mut self) {
        let (flag, wake) = &*self.stop;
        *flag.lock().expect("lock poisoned") = true;
        wake.notify_all();
        if let Some((handle, finished)) = self.thread.take()
            && finished.recv_timeout(JOIN_WAIT).is_ok()
        {
            let _ = handle.join();
        }
        self.shared.lock().expect("lock poisoned").state = "stopped".to_owned();
    }

    /// `idle`, `armed-waiting`, `watching`, `captured` or `stopped`.
    pub fn state(&self) -> String {
        self.shared.lock().expect("lock poisoned").state.clone()
    }

    /// How many captures ran.
    pub fn captures(&self) -> u32 {
        self.shared.lock().expect("lock poisoned").captures
    }

    /// The last errors of the progress source and the receiver.
    pub fn errors(&self) -> Vec<String> {
        self.shared.lock().expect("lock poisoned").errors.clone()
    }

    /// The last stall.
    pub fn last(&self) -> Option<Value> {
        self.shared.lock().expect("lock poisoned").last.clone()
    }
}

impl Drop for FrameStallWatchdog {
    fn drop(&mut self) {
        let (flag, wake) = &*self.stop;
        if let Ok(mut stopped) = flag.lock() {
            *stopped = true;
        }
        wake.notify_all();
    }
}

/// `Event.wait(seconds)`: whether the stop was asked for.
fn wait_stop(stop: &(Mutex<bool>, Condvar), seconds: f64) -> bool {
    let (flag, wake) = stop;
    let guard = flag.lock().expect("lock poisoned");
    let timeout = Duration::try_from_secs_f64(seconds.max(0.0)).unwrap_or(Duration::ZERO);
    let (guard, _) = wake.wait_timeout_while(guard, timeout, |stopped| !*stopped).expect("lock poisoned");
    *guard
}

fn run(mut job: Job, shared: &Mutex<Shared>, stop: &(Mutex<bool>, Condvar)) {
    let started = (job.clock)();
    let mut last_change = (job.clock)();
    let mut last_value: Option<u64> = None;
    let (mut advanced, mut fired) = (false, false);
    while !wait_stop(stop, job.poll_s) {
        let now = (job.clock)();
        let value = match (job.progress)() {
            Ok(Some(value)) => value,
            Ok(None) => continue,
            Err(error) => {
                // a progress source that fails is reported, never fatal
                let mut shared = shared.lock().expect("lock poisoned");
                shared.errors.push(error);
                let extra = shared.errors.len().saturating_sub(MAX_ERRORS);
                shared.errors.drain(..extra);
                continue;
            }
        };
        if last_value != Some(value) {
            if last_value.is_some() && now - started >= job.after_s {
                advanced = true;
            }
            last_value = Some(value);
            last_change = now;
            fired = false;
            if advanced {
                shared.lock().expect("lock poisoned").state = "watching".to_owned();
            }
            continue;
        }
        let captures = shared.lock().expect("lock poisoned").captures;
        if advanced && !fired && now - last_change >= job.stall_s && captures < job.max_captures {
            fired = true;
            let index = {
                let mut shared = shared.lock().expect("lock poisoned");
                shared.state = "captured".to_owned();
                shared.captures += 1;
                shared.captures
            };
            let stacks = (job.capture)(job.pid).unwrap_or_else(|reason| json!({"state": "failed", "reason": reason, "threads": []}));
            let result = json!({"stalled_for_s": round3(now - last_change), "stall_s": job.stall_s, "progress": value,
                                "capture_index": index, "stacks": stacks});
            shared.lock().expect("lock poisoned").last = Some(result.clone());
            if let Err(error) = (job.on_stall)(&result) {
                shared.lock().expect("lock poisoned").errors.push(format!("on_stall: {error}"));
            }
        }
    }
}

/// Persist one stall capture as JSON next to the trace segment (atomic), as `stall-<capture_index>.json`.
///
/// # Errors
/// The folder or the file cannot be written.
pub fn write_stall(directory: &Path, result: &Value) -> std::io::Result<PathBuf> {
    let path = directory.join(format!("stall-{}.json", result["capture_index"].as_i64().unwrap_or(0)));
    std::fs::create_dir_all(directory)?;
    hy_core::fsio::atomic_write(&path, dumps_indent1(result).as_bytes()).map_err(std::io::Error::other)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn collecting() -> (OnStall, Arc<Mutex<Vec<Value>>>) {
        let got = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        let on_stall: OnStall = Box::new(move |stall| {
            sink.lock().unwrap().push(stall.clone());
            Ok(())
        });
        (on_stall, got)
    }

    fn fake_capture() -> CaptureFn {
        Box::new(|pid| Ok(json!({"state": "captured", "pid": pid, "threads": []})))
    }

    fn options() -> WatchdogOptions {
        WatchdogOptions { poll_s: 0.01, capture: Some(fake_capture()), ..WatchdogOptions::default() }
    }

    fn wait_until(mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Advances to 20 and stays there, as the deadlock fixture's frame counter does.
    fn stopping_at_twenty() -> Progress {
        let mut value = 0;
        Box::new(move || {
            value = (value + 1).min(20);
            Ok(Some(value))
        })
    }

    // test_trace_stall.StallWatchdog.test_a_deadlocked_main_loop_is_captured_with_the_blocked_frames (a counter that stops; the
    // real frames are the Python test's, with the MSVC fixture)
    #[test]
    fn test_a_deadlocked_main_loop_is_captured_with_the_blocked_frames() {
        let (on_stall, got) = collecting();
        let mut dog = FrameStallWatchdog::new(77, stopping_at_twenty(), 0.1, on_stall, options()).unwrap().start();
        wait_until(|| !got.lock().unwrap().is_empty());
        std::thread::sleep(Duration::from_millis(250));
        dog.stop();
        assert_eq!(dog.errors(), Vec::<String>::new());
        let got = got.lock().unwrap();
        assert_eq!(got.len(), 1, "one stall is one capture");
        let stall = &got[0];
        assert!(stall["stalled_for_s"].as_f64().unwrap() >= 0.1, "{stall}");
        assert_eq!(stall["progress"], 20);
        assert_eq!(stall["stall_s"], 0.1);
        assert_eq!(stall["capture_index"], 1);
        assert_eq!(stall["stacks"]["pid"], 77);
        assert_eq!(
            stall.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["stalled_for_s", "stall_s", "progress", "capture_index", "stacks"]
        );
        assert_eq!(dog.last().as_ref(), Some(stall));
        assert_eq!(dog.captures(), 1);
        assert_eq!(dog.state(), "stopped");
    }

    // test_trace_stall.StallWatchdog.test_a_loop_that_keeps_advancing_is_never_captured
    #[test]
    fn test_a_loop_that_keeps_advancing_is_never_captured() {
        let (on_stall, got) = collecting();
        let mut tick = 0;
        let progress: Progress = Box::new(move || {
            tick += 1;
            Ok(Some(tick))
        });
        let mut dog = FrameStallWatchdog::new(1, progress, 0.1, on_stall, options()).unwrap().start();
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(dog.state(), "watching");
        dog.stop();
        assert!(got.lock().unwrap().is_empty());
    }

    // test_trace_stall.StallWatchdog.test_a_loop_that_never_started_is_not_a_stall
    #[test]
    fn test_a_loop_that_never_started_is_not_a_stall() {
        let (on_stall, got) = collecting();
        let mut dog = FrameStallWatchdog::new(0, Box::new(|| Ok(Some(0))), 0.05, on_stall, options()).unwrap().start();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(dog.state(), "armed-waiting");
        dog.stop();
        assert!(got.lock().unwrap().is_empty());
    }

    #[test]
    fn a_bad_stall_time_is_refused() {
        let build = |stall_s| FrameStallWatchdog::new(0, Box::new(|| Ok(None)), stall_s, Box::new(|_| Ok(())), WatchdogOptions::default());
        assert_eq!(build(0.0).err().unwrap().to_string(), "stall_s must be positive");
        assert!(build(-1.0).is_err());
    }

    /// The injected clock of the Python class: the time a test decides, in the order the loop reads it.
    #[test]
    fn the_clock_decides_arming_stalls_and_rearming() {
        let now = Arc::new(AtomicU64::new(0));
        let reads = Arc::clone(&now);
        let clock: Clock = Box::new(move || reads.load(Ordering::SeqCst) as f64 / 1000.0);
        let counter = Arc::new(AtomicU64::new(1));
        let read = Arc::clone(&counter);
        let polled = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&polled);
        let progress: Progress = Box::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(Some(read.load(Ordering::SeqCst)))
        });
        let (on_stall, got) = collecting();
        let options = WatchdogOptions { poll_s: 0.001, capture: Some(fake_capture()), clock: Some(clock), after_s: 1.0, max_captures: 2 };
        let mut dog = FrameStallWatchdog::new(9, progress, 5.0, on_stall, options).unwrap().start();
        let settle = || {
            let at = polled.load(Ordering::SeqCst);
            wait_until(|| polled.load(Ordering::SeqCst) >= at + 3);
        };
        settle();
        counter.store(2, Ordering::SeqCst); // an advance before after_s does not arm
        settle();
        now.store(100_000, Ordering::SeqCst);
        settle();
        assert!(got.lock().unwrap().is_empty(), "not armed yet");
        counter.store(3, Ordering::SeqCst); // armed
        settle();
        now.store(104_000, Ordering::SeqCst);
        settle();
        assert!(got.lock().unwrap().is_empty(), "not stalled long enough");
        now.store(105_123, Ordering::SeqCst);
        wait_until(|| got.lock().unwrap().len() == 1);
        assert_eq!(got.lock().unwrap()[0]["stalled_for_s"], 5.123);
        now.store(200_000, Ordering::SeqCst);
        settle();
        assert_eq!(got.lock().unwrap().len(), 1, "one stall, one capture");
        counter.store(4, Ordering::SeqCst); // re-armed by the advance
        settle();
        now.store(300_000, Ordering::SeqCst);
        wait_until(|| got.lock().unwrap().len() == 2);
        assert_eq!(got.lock().unwrap()[1]["capture_index"], 2);
        counter.store(5, Ordering::SeqCst);
        settle();
        now.store(400_000, Ordering::SeqCst);
        settle();
        dog.stop();
        assert_eq!(got.lock().unwrap().len(), 2, "max_captures");
    }

    #[test]
    fn failures_of_the_source_the_capture_and_the_receiver_are_reported_not_fatal() {
        let mut calls = 0u64;
        let progress: Progress = Box::new(move || {
            calls += 1;
            match calls {
                1..=7 => Err(format!("RuntimeError: {calls}")),
                8 => Ok(None),
                9 => Ok(Some(1)),
                _ => Ok(Some(2)),
            }
        });
        let stalls = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&stalls);
        let on_stall: OnStall = Box::new(move |stall| {
            sink.lock().unwrap().push(stall.clone());
            Err("ValueError: nope".to_owned())
        });
        let capture: CaptureFn = Box::new(|_| Err("OSError: gone".to_owned()));
        let options = WatchdogOptions { poll_s: 0.005, capture: Some(capture), ..WatchdogOptions::default() };
        let mut dog = FrameStallWatchdog::new(1, progress, 0.02, on_stall, options).unwrap().start();
        wait_until(|| !stalls.lock().unwrap().is_empty());
        dog.stop();
        let errors = dog.errors();
        assert_eq!(errors[..5], ["RuntimeError: 3", "RuntimeError: 4", "RuntimeError: 5", "RuntimeError: 6", "RuntimeError: 7"]);
        assert_eq!(errors[5], "on_stall: ValueError: nope");
        assert_eq!(stalls.lock().unwrap()[0]["stacks"], json!({"state": "failed", "reason": "OSError: gone", "threads": []}));
    }

    #[test]
    fn a_stall_is_written_with_sorted_keys_and_indent_one() {
        let folder = std::env::temp_dir().join(format!("hy-stall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let result =
            json!({"stalled_for_s": 1.5, "stall_s": 1.0, "progress": 3, "capture_index": 2, "stacks": {"threads": [], "state": "\u{e9}"}});
        let path = write_stall(&folder.join("deep"), &result).unwrap();
        assert_eq!(path.file_name().unwrap(), "stall-2.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!(
            text,
            "{\n \"capture_index\": 2,\n \"progress\": 3,\n \"stacks\": {\n  \"state\": \"\\u00e9\",\n  \"threads\": []\n },\n \"stall_s\": 1.0,\n \"stalled_for_s\": 1.5\n}"
        );
    }

    /// test_trace_extras.Watchdog.test_unopenable_process_is_refused_not_guessed
    #[cfg(windows)]
    #[test]
    fn test_unopenable_process_is_refused_not_guessed() {
        let answer = capture_stacks_value(0x7FFF_FFF0, 24, 4096).unwrap();
        assert_eq!(answer["state"], "refused");
        assert_eq!(answer["threads"], json!([]));
        assert_eq!(answer.as_object().unwrap().keys().collect::<Vec<_>>(), ["state", "reason", "threads"]);
    }

    /// test_trace_extras.Watchdog.test_captures_every_thread_without_stopping_the_target, and the default capture of the
    /// watchdog against a live process (`test_trace_stall.test_veh_freeze_is_captured_from_outside_without_a_fault` has the
    /// fixture and the MSVC build).
    #[cfg(windows)]
    #[test]
    fn test_captures_every_thread_without_stopping_the_target() {
        let mut target =
            std::process::Command::new("ping").args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let pid = target.id();
        let (on_stall, got) = collecting();
        let options = WatchdogOptions { poll_s: 0.01, ..WatchdogOptions::default() };
        let mut dog = FrameStallWatchdog::new(pid, stopping_at_twenty(), 0.05, on_stall, options).unwrap().start();
        wait_until(|| !got.lock().unwrap().is_empty());
        dog.stop();
        let again = capture_stacks_value(pid, 24, 4096).unwrap(); // threads were resumed: a second capture works and the process lives
        let still_running = target.try_wait().unwrap().is_none();
        let _ = target.kill();
        let _ = target.wait();
        let got = got.lock().unwrap();
        let stacks = &got[0]["stacks"];
        assert_eq!(stacks["state"], "captured", "{stacks}");
        assert_eq!(stacks["pid"], pid);
        assert_eq!(stacks.as_object().unwrap().keys().collect::<Vec<_>>(), ["state", "pid", "threads", "modules", "note"]);
        let threads = stacks["threads"].as_array().unwrap();
        assert!(threads.iter().any(|thread| thread["state"] == "captured"), "{stacks}");
        let frame = threads.iter().find_map(|thread| thread["frames"].as_array()?.first()).unwrap();
        assert_eq!(frame.as_object().unwrap().keys().collect::<Vec<_>>(), ["pc", "at", "how"]);
        assert_eq!(again["state"], "captured");
        assert!(still_running);
    }
}
