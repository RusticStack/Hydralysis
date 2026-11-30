//! A stop of the shared daemon is final for the background work that began before it.
//!
//! `backend action=stop` records the moment of the stop in `<state>/<instance>.stopped` before it asks the daemon to shut
//! down. A background worker (a publish, overlay, decompile or preparation job) marks itself with [`mark_background`] when it
//! starts. When such a worker finds no daemon and would start one, [`refused_start`] says no if the daemon was stopped at or
//! after the worker began: without this, a worker still settling its job after the stop started a fresh, detached daemon
//! that outlived everything for `hydra_idle_s`. Interactive processes (the CLI, the MCP host) never mark themselves, so a
//! command after a stop starts the daemon as before, and a worker started after a stop may start it too.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// When this process marked itself a background worker, in Unix milliseconds.
static BACKGROUND_SINCE_MS: OnceLock<i64> = OnceLock::new();

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
}

/// `<state>/<instance>.stopped`: the record of the last stop. No `.json` suffix, so the doctor's scan of endpoint records
/// (`*.json` with a sibling `.lock`) never sees it.
#[must_use]
pub fn marker(state: &Path, instance: &str) -> PathBuf {
    state.join(format!("{instance}.stopped"))
}

/// Record a stop of INSTANCE now; returns its moment in Unix milliseconds.
///
/// # Errors
/// The file system's.
pub fn record(state: &Path, instance: &str) -> io::Result<i64> {
    fs::create_dir_all(state)?;
    let at = now_ms();
    let path = marker(state, instance);
    write_atomically(&path, json!({"at_ms": at, "pid": std::process::id()}).to_string().as_bytes())?;
    Ok(at)
}

/// The moment of the last recorded stop of INSTANCE, or `None` when there is none (or it cannot be read).
#[must_use]
pub fn stopped_at_ms(state: &Path, instance: &str) -> Option<i64> {
    let text = fs::read_to_string(marker(state, instance)).ok()?;
    serde_json::from_str::<Value>(&text).ok()?.get("at_ms")?.as_i64()
}

/// Mark this process a background worker from now on. Only the first call counts.
pub fn mark_background() {
    let _ = BACKGROUND_SINCE_MS.set(now_ms());
}

/// When this process marked itself a background worker, if it did.
#[must_use]
pub fn background_since_ms() -> Option<i64> {
    BACKGROUND_SINCE_MS.get().copied()
}

/// The decision of [`refused_start`] for a worker that began at `since_ms` and a stop at `stopped_at_ms`: the refusal's
/// words, or `None` when the worker may start the daemon.
#[must_use]
pub fn refusal(stopped_at_ms: i64, since_ms: i64) -> Option<String> {
    (stopped_at_ms >= since_ms).then(|| {
        "the shared daemon was stopped (backend action=stop) after this background job began; a background job does not \
         start it again"
            .to_owned()
    })
}

/// Why this process must not start INSTANCE's daemon, or `None` when it may.
#[must_use]
pub fn refused_start(state: &Path, instance: &str) -> Option<String> {
    refusal(stopped_at_ms(state, instance)?, background_since_ms()?)
}

/// [`hy_core::fsio::atomic_write`] as an `io::Error`: a unique temporary per writer, so writers in several processes (or threads)
/// never truncate each other's temporary or rename it away from under each other.
fn write_atomically(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    hy_core::fsio::atomic_write(path, data).map_err(|error| match error {
        hy_core::Error::Io(error) => error,
        other => std::io::Error::other(other.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_at_or_after_the_worker_began_refuses() {
        assert!(refusal(1_000, 1_000).is_some());
        assert!(refusal(1_001, 1_000).is_some());
        assert!(refusal(999, 1_000).is_none(), "a worker started after the stop may start the daemon");
    }

    #[test]
    fn record_reads_back_and_stays_out_of_the_endpoint_scan() {
        let state = tempfile::tempdir().expect("a temporary folder");
        assert_eq!(stopped_at_ms(state.path(), "rusticre"), None);
        let at = record(state.path(), "rusticre").expect("the stop is recorded");
        assert_eq!(stopped_at_ms(state.path(), "rusticre"), Some(at));
        let names: Vec<String> =
            fs::read_dir(state.path()).expect("listed").flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["rusticre.stopped".to_owned()], "no temporary file is left and no .json is written");
    }

    #[test]
    fn a_process_that_is_not_a_worker_is_never_refused() {
        // Unit tests never call `mark_background`: the process is interactive.
        let state = tempfile::tempdir().expect("a temporary folder");
        record(state.path(), "rusticre").expect("the stop is recorded");
        assert_eq!(refused_start(state.path(), "rusticre"), None);
    }
}
