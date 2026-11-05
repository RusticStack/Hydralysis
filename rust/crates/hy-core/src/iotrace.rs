//! The test-mode IO trace: what a process flushed, renamed, read, waited for and asked the engine, with the time each took.
//!
//! Inert unless `HYDRALYSIS_TEST_MODE=1` and `HYDRALYSIS_IO_TRACE=<folder>` are set; the check is made once per process. Each process
//! writes `<folder>/<pid>.tsv`, one line per event: wall-clock start in microseconds, duration in microseconds, kind, name. The fault
//! points of a publish are events too (kind `point`), which gives the stages of a build without any code of their own.
//!
//! `benchmarks/publish_trace.py` reads these files.

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn sink() -> Option<&'static Mutex<File>> {
    static SINK: OnceLock<Option<Mutex<File>>> = OnceLock::new();
    SINK.get_or_init(|| {
        if std::env::var("HYDRALYSIS_TEST_MODE").as_deref() != Ok("1") {
            return None;
        }
        let folder = std::env::var_os("HYDRALYSIS_IO_TRACE")?;
        let path = Path::new(&folder).join(format!("{}.tsv", std::process::id()));
        File::options().create(true).append(true).open(path).ok().map(Mutex::new)
    })
    .as_ref()
}

fn write(sink: &Mutex<File>, duration_us: u128, kind: &str, name: &str) {
    let ended = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_micros());
    let line = format!("{}\t{duration_us}\t{kind}\t{name}\n", ended.saturating_sub(duration_us));
    if let Ok(mut file) = sink.lock() {
        let _ = file.write_all(line.as_bytes());
    }
}

/// True when this process traces. A caller with a name that costs something to build asks first.
#[must_use]
pub fn active() -> bool {
    sink().is_some()
}

/// Run WORK and record how long it took.
pub fn timed<T>(kind: &str, name: impl AsRef<str>, work: impl FnOnce() -> T) -> T {
    let Some(sink) = sink() else {
        return work();
    };
    let started = Instant::now();
    let result = work();
    write(sink, started.elapsed().as_micros(), kind, name.as_ref());
    result
}

/// [`timed`] for a path.
pub fn timed_path<T>(kind: &str, path: &Path, work: impl FnOnce() -> T) -> T {
    if !active() {
        return work();
    }
    timed(kind, path.to_string_lossy(), work)
}

/// Record an instant.
pub fn mark(kind: &str, name: &str) {
    if let Some(sink) = sink() {
        write(sink, 0, kind, name);
    }
}
