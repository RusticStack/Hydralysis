//! The capture writer: agent batch bytes in, chained TRACE-1 lines on disk.
//!
//! One [`Pump::batch`] call decodes, redacts, canonically encodes and chains the records ([`SegmentEncoder`]), makes any
//! payload artifact durable, appends the lines to the segment and keeps the sidecar `agent.seg.head` current. The fsync
//! policy is batched and off the caller: once `sync_every` bytes are unsynced a background thread flushes them, so a slow
//! disk never delays the agent's acknowledgement; [`Pump::close`] flushes synchronously, so a finalized segment is
//! durable.

use crate::scan::Members;
use crate::wire::{SegmentEncoder, canon_bytes, genesis_hash, hex};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const KEEP_ERRORS: usize = 5;
const MAX_PENDING_BYTES: usize = 8 << 20;
pub const SEGMENT: &str = "agent.seg";
pub const SYNC_EVERY_BYTES: u64 = 1 << 20;
pub const MAX_SEGMENT_BYTES: u64 = 1 << 30;
/// No reader follows the sidecar live (the final one, at close, is always written), so it is written seldom: every
/// write is a file replaced on disk.
pub const NOTIFY_EVERY: Duration = Duration::from_millis(250);
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn os_error(error: &std::io::Error) -> String {
    format!("OSError: {error}")
}

#[derive(Default)]
struct SyncState {
    requested: bool,
    running: bool,
    quit: bool,
    syncs: u64,
    errors: Vec<String>,
}

/// The background fsync of the segment. Requests coalesce: one flush covers every byte written before it started.
struct Syncer {
    state: Mutex<SyncState>,
    wake: Condvar,
    idle: Condvar,
}

impl Syncer {
    fn run(&self, file: &File) {
        let mut state = lock(&self.state);
        loop {
            while !state.requested && !state.quit {
                state = self.wake.wait(state).unwrap_or_else(|p| p.into_inner());
            }
            if state.quit && !state.requested {
                return;
            }
            state.requested = false;
            state.running = true;
            drop(state);
            let result = file.sync_all();
            state = lock(&self.state);
            state.running = false;
            match result {
                Ok(()) => state.syncs += 1,
                Err(e) => {
                    state.errors.push(format!("fsync: {e}"));
                    let keep = state.errors.len().saturating_sub(KEEP_ERRORS);
                    state.errors.drain(..keep);
                }
            }
            self.idle.notify_all();
        }
    }

    fn request(&self) {
        lock(&self.state).requested = true;
        self.wake.notify_one();
    }

    fn wait_idle(&self) {
        let mut state = lock(&self.state);
        while state.requested || state.running {
            state = self.idle.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    fn quit(&self) {
        lock(&self.state).quit = true;
        self.wake.notify_one();
    }
}

/// The writer counters of the health report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub lines: u64,
    pub bytes: u64,
    pub write_failed: u64,
    pub refused_after_full: u64,
    pub artifacts: u64,
    pub artifact_failed: u64,
}

/// What one batch came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok { records: usize, batch_seq: u32 },
    Budget,
    Decode(String),
    Artifact,
}

struct Sink {
    dir: PathBuf,
    path: PathBuf,
    head_path: PathBuf,
    file: Option<Arc<File>>,
    syncer: Arc<Syncer>,
    thread: Option<JoinHandle<()>>,
    pending: Vec<u8>,
    counters: Counters,
    errors: Vec<String>,
    unsynced: u64,
    max_bytes: u64,
    sync_every: u64,
    full: bool,
    finalized: bool,
    last_notify: Option<Instant>,
    notified: bool,
    notify_every: Duration,
    fail_writes: u32,
}

impl Sink {
    fn error(&mut self, message: String) {
        self.errors.push(message);
        let keep = self.errors.len().saturating_sub(KEEP_ERRORS);
        self.errors.drain(..keep);
    }

    fn open(&mut self) -> std::io::Result<Arc<File>> {
        if let Some(file) = &self.file {
            return Ok(Arc::clone(file));
        }
        let file = Arc::new(OpenOptions::new().append(true).create(true).open(&self.path)?);
        let worker = Arc::clone(&file);
        let syncer = Arc::clone(&self.syncer);
        self.thread = std::thread::Builder::new().name("trace-fsync".into()).spawn(move || syncer.run(&worker)).ok();
        self.file = Some(Arc::clone(&file));
        Ok(file)
    }

    /// Write the pending lines; a failed write keeps them (and the chain stays in step with what the file will hold).
    fn flush_pending(&mut self) -> bool {
        while !self.pending.is_empty() {
            let result = if self.fail_writes > 0 {
                self.fail_writes -= 1;
                Err(std::io::Error::other("injected write failure"))
            } else {
                self.open().and_then(|file| (&*file).write(&self.pending))
            };
            match result {
                Ok(0) => {
                    self.counters.write_failed += 1;
                    return false;
                }
                Ok(written) => {
                    self.counters.bytes += written as u64;
                    self.unsynced += written as u64;
                    self.pending.drain(..written);
                }
                Err(e) => {
                    self.counters.write_failed += 1;
                    self.error(os_error(&e));
                    return false;
                }
            }
        }
        if self.unsynced >= self.sync_every {
            self.unsynced = 0;
            self.syncer.request();
        }
        true
    }

    /// Flush and make everything written so far durable, before returning.
    fn sync(&mut self) {
        self.flush_pending();
        self.syncer.wait_idle();
        if let Some(file) = self.file.clone() {
            match file.sync_all() {
                Ok(()) => {
                    self.unsynced = 0;
                    lock(&self.syncer.state).syncs += 1;
                }
                Err(e) => self.error(format!("fsync: {e}")),
            }
        }
        self.pull_sync_errors();
    }

    fn pull_sync_errors(&mut self) {
        let taken: Vec<String> = std::mem::take(&mut lock(&self.syncer.state).errors);
        for message in taken {
            self.error(message);
        }
    }

    fn size(&self) -> u64 {
        self.counters.bytes + self.pending.len() as u64
    }

    fn append(&mut self, lines: &[u8], head: (u64, &str)) {
        if lines.is_empty() {
            return;
        }
        self.pending.extend_from_slice(lines);
        self.counters.lines += memchr::memchr_iter(b'\n', lines).count() as u64;
        self.flush_pending();
        self.notify(false, head);
    }

    /// The sidecar `agent.seg.head` (record count, chain head, bytes), replaced atomically at most every `notify_every`.
    /// True when it was written.
    fn notify(&mut self, force: bool, head: (u64, &str)) -> bool {
        let now = Instant::now();
        if !force && self.last_notify.is_some_and(|t| now.duration_since(t) < self.notify_every) {
            return false;
        }
        self.last_notify = Some(now);
        self.notified = true;
        let body = format!(
            "{{\"bytes\": {}, \"finalized\": {}, \"full\": {}, \"head\": \"{}\", \"records\": {}}}",
            self.counters.bytes, self.finalized, self.full, head.1, head.0
        );
        if let Err(e) = replace_file(&self.head_path, body.as_bytes(), false) {
            self.error(format!("notify: {e}"));
        }
        true
    }

    /// `Some(reason)` once the segment is at its size limit (empty when it was already full). Checked before each batch
    /// is encoded (a chained line cannot be un-made), so a segment may pass it by at most one batch.
    fn over_limit(&mut self) -> Option<&'static str> {
        if self.full {
            return Some("");
        }
        if self.size() < self.max_bytes && self.pending.len() <= MAX_PENDING_BYTES {
            return None;
        }
        self.full = true;
        Some(if self.size() >= self.max_bytes { "segment size limit" } else { "writer cannot keep up" })
    }

    /// A payload artifact, fsynced before the lines that name it are appended.
    fn artifact(&mut self, digest: &str, blob: &[u8]) -> bool {
        let target = self.dir.join("artifacts").join(digest);
        if target.exists() {
            return true;
        }
        match replace_file(&target, blob, true) {
            Ok(()) => {
                self.counters.artifacts += 1;
                true
            }
            Err(e) => {
                self.error(format!("artifact: {e}"));
                false
            }
        }
    }
}

/// Write BLOB beside TARGET and rename it over TARGET, so a reader sees the old file or the new one. A rename that
/// loses to a reader holding the file open is retried briefly.
pub fn replace_file(target: &Path, blob: &[u8], sync: bool) -> std::io::Result<()> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let name = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let temporary = target.with_file_name(format!("{name}.{}.{}.tmp", std::process::id(), TMP_COUNTER.fetch_add(1, Ordering::Relaxed)));
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(blob)?;
        if sync {
            file.sync_all()?;
        }
        drop(file);
        let mut delay = Duration::from_millis(2);
        let mut attempt = 0;
        loop {
            match std::fs::rename(&temporary, target) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 7 => {
                    attempt += 1;
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(Duration::from_millis(100));
                }
                Err(e) => return Err(e),
            }
        }
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// The chained segment writer of one capture.
pub struct Pump {
    enc: SegmentEncoder,
    sink: Sink,
}

impl Pump {
    /// A pump writing `<directory>/agent.seg` and its sidecar. Nothing is opened until the first line is appended.
    pub fn new(directory: &Path, enc: SegmentEncoder, max_bytes: u64, sync_every: u64, notify_every: Duration) -> std::io::Result<Self> {
        std::fs::create_dir_all(directory)?;
        Ok(Self {
            enc,
            sink: Sink {
                dir: directory.to_path_buf(),
                path: directory.join(SEGMENT),
                head_path: directory.join(format!("{SEGMENT}.head")),
                file: None,
                syncer: Arc::new(Syncer { state: Mutex::new(SyncState::default()), wake: Condvar::new(), idle: Condvar::new() }),
                thread: None,
                pending: Vec::new(),
                counters: Counters::default(),
                errors: Vec::new(),
                unsynced: 0,
                max_bytes,
                sync_every,
                full: false,
                finalized: false,
                last_notify: None,
                notified: false,
                notify_every,
                fail_writes: 0,
            },
        })
    }

    /// Decode, encode, chain and append one agent batch (`now_ns` stamps the size-limit gap, on the caller's clock).
    pub fn batch(&mut self, data: &[u8], now_ns: u64) -> Outcome {
        let Self { enc, sink } = self;
        let outcome = (|| {
            if let Some(reason) = sink.over_limit() {
                sink.counters.refused_after_full += 1;
                if !reason.is_empty() {
                    // The first refusal records the gap; later ones only count.
                    let payload = json!({"reason": "budget", "detail": reason,
                        "limit_bytes": sink.max_bytes, "out_of_band": false});
                    if let Ok(line) = enc.control_event("core.capture.gap", now_ns, None, payload, 0) {
                        sink.append(&line, (enc.chain.n, &enc.chain.head));
                    }
                }
                return Outcome::Budget;
            }
            let mut artifacts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
            let (lines, batch_seq, records) = match enc.encode(data, &mut artifacts) {
                Ok(done) => done,
                Err(message) => return Outcome::Decode(message),
            };
            for (digest, blob) in &artifacts {
                if !sink.artifact(digest, blob) {
                    // The reference must not commit without its bytes: refuse the whole batch's lines.
                    sink.counters.artifact_failed += 1;
                    return Outcome::Artifact;
                }
            }
            sink.append(&lines, (enc.chain.n, &enc.chain.head));
            Outcome::Ok { records, batch_seq }
        })();
        sink.pull_sync_errors();
        outcome
    }

    /// One control event (source, lifetime, gap) on the chain, appended.
    pub fn event(&mut self, kind: &str, t_ns: u64, payload: Value, tid: Option<u32>, skip: u64) -> Result<(), String> {
        let line = self.enc.control_event(kind, t_ns, tid, payload, skip)?;
        let Self { enc, sink } = self;
        sink.append(&line, (enc.chain.n, &enc.chain.head));
        Ok(())
    }

    /// The loss only the out-of-band counters know, appended. Rows are `(ring, attempted, dropped)`.
    pub fn finalize_rings(&mut self, rows: Vec<(u16, u64, u64)>, t_ns: u64, no_ring: u64) -> Result<(), String> {
        let lines = self.enc.finalize_rows(rows, t_ns, no_ring)?;
        let Self { enc, sink } = self;
        sink.append(&lines, (enc.chain.n, &enc.chain.head));
        Ok(())
    }

    /// The end: flush, fsync, write the final sidecar, close the file.
    pub fn close(&mut self) {
        let Self { enc, sink } = self;
        sink.finalized = true;
        sink.sync();
        sink.notify(true, (enc.chain.n, &enc.chain.head));
        sink.syncer.quit();
        if let Some(thread) = sink.thread.take() {
            let _ = thread.join();
        }
        sink.file = None;
        sink.pull_sync_errors();
    }

    /// Test hook: the next N writes fail with an OS error (the lines stay pending and are retried in order).
    pub fn inject_write_failures(&mut self, count: u32) {
        self.sink.fail_writes = count;
    }

    pub fn counters(&self) -> &Counters {
        &self.sink.counters
    }

    /// fsyncs made so far.
    pub fn syncs(&self) -> u64 {
        lock(&self.sink.syncer.state).syncs
    }

    pub fn pending_bytes(&self) -> usize {
        self.sink.pending.len()
    }

    pub fn full(&self) -> bool {
        self.sink.full
    }

    /// The writer's errors since the last call (the last few), for the caller's health report.
    pub fn take_errors(&mut self) -> Vec<String> {
        self.sink.pull_sync_errors();
        std::mem::take(&mut self.sink.errors)
    }

    pub fn encoder(&self) -> &SegmentEncoder {
        &self.enc
    }

    pub fn path(&self) -> &Path {
        &self.sink.path
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.sink.syncer.quit();
    }
}

/// The CRC frame check, without the JSON decode.
fn frame_ok(line: &[u8]) -> bool {
    if line.len() < 10 || line[8] != b' ' || !line[..8].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) {
        return false;
    }
    let want = line[..8].iter().fold(0u32, |sum, b| (sum << 4) | u32::from(if b.is_ascii_digit() { b - b'0' } else { b - b'a' + 10 }));
    crc32fast::hash(&line[9..]) == want
}

/// Walk a raw segment: CRC, numbering, chain. The outcomes stay distinct: missing, empty, clean, torn tail, corrupt,
/// chain break. A file that cannot be read answers `unreadable` with the error.
pub fn verify_segment(path: &Path, segment_id: &str) -> Value {
    let unreadable = |e: &std::io::Error| json!({"outcome": "unreadable", "records": 0, "error": e.to_string()});
    // a segment goes up to MAX_SEGMENT_BYTES: it is read a line at a time
    let mut reader = match File::open(path) {
        Ok(file) => BufReader::with_capacity(1 << 20, file),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return json!({"outcome": "missing", "records": 0}),
        Err(e) => return unreadable(&e),
    };
    let mut members = Members::new(["n", "prev", "hash"]);
    let mut previous = genesis_hash(segment_id);
    let (mut line, mut cursor, mut records) = (Vec::new(), 0usize, 0u64);
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) if cursor == 0 => return json!({"outcome": "empty", "records": 0}),
            Ok(0) => return json!({"outcome": "clean", "records": records, "head": previous}),
            Ok(_) => {}
            Err(e) => return unreadable(&e),
        }
        let Some(framed) = line.strip_suffix(b"\n") else {
            return json!({"outcome": "torn-tail", "records": records, "offset": cursor});
        };
        if !frame_ok(framed) || !members.read(&framed[9..]) {
            let outcome = match reader.fill_buf() {
                Ok([]) => "torn-tail",
                Ok(_) => "corrupt",
                Err(e) => return unreadable(&e),
            };
            return json!({"outcome": outcome, "records": records, "offset": cursor});
        }
        let [n, prev, claimed] = [0, 1, 2].map(|slot| members.take(slot).unwrap_or(Value::Null));
        let body = &framed[9..];
        let hash_ok = claimed.as_str().is_some_and(|claim| body_hash_matches(body, claim) || record_hash(body).as_deref() == Some(claim));
        if n.as_u64() != Some(records) || prev.as_str() != Some(previous.as_str()) || !hash_ok {
            return json!({"outcome": "chain-break", "records": records, "offset": cursor, "n": n});
        }
        previous = if let Value::String(claim) = claimed { claim } else { String::new() };
        cursor += line.len();
        records += 1;
    }
}

/// Whether CLAIMED is the SHA-256 of BODY without its `hash` member, found by cutting the member out of the bytes instead
/// of canonicalising the parsed record again. It answers false, never "wrong", for any other body (not canonical, the
/// digest also appearing elsewhere): the caller then asks [`record_hash`], so what is accepted does not change.
fn body_hash_matches(body: &[u8], claimed: &str) -> bool {
    if claimed.len() != 64 {
        return false;
    }
    let member = format!("\"hash\":\"{claimed}\"");
    let mut found = memchr::memmem::find_iter(body, member.as_bytes());
    let (Some(at), None) = (found.next(), found.next()) else {
        return false;
    };
    let end = at + member.len();
    let mut digest = Sha256::new();
    if at > 0 && body[at - 1] == b',' {
        digest.update(&body[..at - 1]);
        digest.update(&body[end..]);
    } else if at > 0 && body[at - 1] == b'{' && body.get(end) == Some(&b',') {
        digest.update(&body[..at]);
        digest.update(&body[end + 1..]);
    } else {
        return false;
    }
    hex(&digest.finalize()) == claimed
}

/// The hash of BODY's canonical form without its `hash`; `None` when it has no canonical form.
fn record_hash(body: &[u8]) -> Option<String> {
    let mut rest: Map<String, Value> = serde_json::from_slice(body).ok()?;
    rest.remove("hash");
    let canonical = canon_bytes(&Value::Object(rest)).ok()?;
    Some(hex(&Sha256::digest(&canonical)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{F_BUF, F_RET, F_WIDE, MAGIC, Site};
    use std::collections::HashMap;

    fn hash_of(record: &Map<String, Value>) -> String {
        record_hash(&serde_json::to_vec(record).expect("a record serialises")).expect("a canonical record")
    }

    fn framed(mut record: Map<String, Value>) -> Vec<u8> {
        let hash = hash_of(&record);
        record.insert("hash".into(), json!(hash));
        canon_bytes(&Value::Object(record)).expect("a canonical record")
    }

    #[test]
    fn the_cut_finds_the_same_hash_as_canonicalising_again_and_never_a_wrong_one() {
        let record: Map<String, Value> = json!({"a": 1, "z": "caf\u{e9}", "n": 0, "prev": "p"}).as_object().unwrap().clone();
        let body = framed(record.clone());
        let hash = hash_of(&record);
        assert!(body_hash_matches(&body, &hash));
        assert!(!body_hash_matches(&body, &"0".repeat(64)));
        let first: Map<String, Value> = json!({"a": 1}).as_object().unwrap().clone();
        let leading = format!("{{\"hash\":\"{}\",\"a\":1}}", hash_of(&first));
        assert!(body_hash_matches(leading.as_bytes(), &hash_of(&first)));
        let twice = format!("{{\"a\":\"\\\"hash\\\":\\\"{hash}\\\"\",\"hash\":\"{hash}\"}}");
        assert!(!body_hash_matches(twice.as_bytes(), &"1".repeat(63)));
    }

    /// [`verify_segment`] over the whole file, with the whole record of every line.
    fn plain(data: &[u8], segment_id: &str) -> Value {
        if data.is_empty() {
            return json!({"outcome": "empty", "records": 0});
        }
        let mut previous = genesis_hash(segment_id);
        let (mut cursor, mut records) = (0usize, 0u64);
        while cursor < data.len() {
            let Some(found) = data[cursor..].iter().position(|byte| *byte == b'\n') else {
                return json!({"outcome": "torn-tail", "records": records, "offset": cursor});
            };
            let line = &data[cursor..cursor + found];
            let Some(Value::Object(object)) = frame_ok(line).then(|| serde_json::from_slice(&line[9..]).ok()).flatten() else {
                let outcome = if cursor + found + 1 < data.len() { "corrupt" } else { "torn-tail" };
                return json!({"outcome": outcome, "records": records, "offset": cursor});
            };
            let mut rest = object.clone();
            rest.remove("hash");
            let hash = canon_bytes(&Value::Object(rest)).ok().map(|bytes| hex(&Sha256::digest(&bytes)));
            let claimed = object.get("hash").and_then(Value::as_str);
            let hash_ok = claimed.is_some_and(|claim| body_hash_matches(&line[9..], claim) || hash.as_deref() == Some(claim));
            let n = object.get("n").cloned().unwrap_or(Value::Null);
            if n.as_u64() != Some(records) || object.get("prev").and_then(Value::as_str) != Some(previous.as_str()) || !hash_ok {
                return json!({"outcome": "chain-break", "records": records, "offset": cursor, "n": n});
            }
            previous = claimed.unwrap_or_default().to_owned();
            cursor += found + 1;
            records += 1;
        }
        json!({"outcome": "clean", "records": records, "head": previous})
    }

    #[test]
    fn a_segment_cut_or_changed_anywhere_is_judged_as_by_its_whole_records() {
        let dir = workdir("anywhere");
        let mut p = pump(&dir, MAX_SEGMENT_BYTES);
        for n in 0..3 {
            p.batch(&batch(n, n), 1);
        }
        p.close();
        let good = std::fs::read(p.path()).unwrap();
        let mut outcomes = std::collections::BTreeSet::new();
        let mut same = |data: &[u8]| {
            let path = dir.join("other.seg");
            std::fs::write(&path, data).unwrap();
            let expected = plain(data, "s/agent/1");
            assert_eq!(verify_segment(&path, "s/agent/1"), expected);
            outcomes.insert(expected["outcome"].as_str().unwrap().to_owned());
        };
        let ends: Vec<usize> = memchr::memchr_iter(b'\n', &good).collect();
        let cuts = (0..good.len()).step_by(41).chain(ends.iter().flat_map(|end| [end - 1, *end, end + 1]));
        for at in cuts {
            same(&good[..at]);
            let mut changed = good.clone();
            if let Some(byte) = changed.get_mut(at) {
                *byte ^= 1;
            }
            same(&changed);
            changed.truncate(at);
            changed.extend_from_slice(b"\n");
            same(&changed);
            changed.extend_from_slice(&good[..ends[0] + 1]);
            same(&changed);
        }
        assert_eq!(outcomes.into_iter().collect::<Vec<_>>(), ["chain-break", "clean", "corrupt", "empty", "torn-tail"]);
    }

    #[test]
    fn a_line_is_judged_as_by_its_whole_record() {
        let dir = workdir("judged");
        let path = dir.join("agent.seg");
        let start = genesis_hash("s");
        let record = |extra: Value| {
            let mut record: Map<String, Value> =
                json!({"n": 0, "prev": start, "payload": {"a": [1, {"b": "caf\u{e9}"}]}}).as_object().unwrap().clone();
            record.extend(extra.as_object().unwrap().clone());
            record
        };
        let good = String::from_utf8(framed(record(json!({})))).unwrap();
        let hash = serde_json::from_str::<Value>(&good).unwrap()["hash"].as_str().unwrap().to_owned();
        // spaced, reordered and doubled members keep the canonical form and so the hash
        let mut bodies = vec![
            good.clone(),
            good.replace(':', ": "),
            format!("{{\"hash\":\"{hash}\",{}", &good.replace(&format!("\"hash\":\"{hash}\","), "")[1..]),
            good.replacen('{', "{\"n\":7,", 1),
            good.replacen('{', &format!("{{\"hash\":\"{}\",", "0".repeat(64)), 1),
            good.replace(&hash, &"0".repeat(64)),
            good.replace(&format!("\"{hash}\""), "null"),
            good.replace("[1,", "[1.5,"),
            good.replace("[1,", "[1e999,"),
            good.replace("\"b\"", "\"c\""),
            good.replace("\\u00e9", "\\ud800"),
            good[..good.len() - 1].to_owned(),
            "[]".to_owned(),
            "{}".to_owned(),
        ];
        for extra in [json!({"n": 1}), json!({"n": "0"}), json!({"prev": "x"}), json!({"prev": null}), json!({"more": "\"hash\""})] {
            bodies.push(String::from_utf8(framed(record(extra.clone())).clone()).unwrap_or_default());
        }
        let (mut clean, mut broken, mut torn) = (0, 0, 0);
        for body in bodies {
            let line = format!("{:08x} {body}", crc32fast::hash(body.as_bytes()));
            std::fs::write(&path, format!("{line}\n")).unwrap();
            let expected = plain(format!("{line}\n").as_bytes(), "s");
            assert_eq!(verify_segment(&path, "s"), expected, "{body}");
            match expected["outcome"].as_str() {
                Some("clean") => clean += 1,
                Some("torn-tail") => torn += 1,
                _ => broken += 1,
            }
        }
        assert!(clean >= 4 && broken >= 6 && torn >= 4, "{clean} clean, {broken} broken, {torn} torn");
    }

    fn sites() -> HashMap<u16, Arc<Site>> {
        let open = Site {
            name: "CreateFileW".into(),
            kind: "open".into(),
            module: Some("KernelBase.dll".into()),
            va: 0x7FF8_0000_1000,
            payload_mode: false,
            preview: 0,
            buf_arg: -1,
            event: None,
            hook: None,
            fields: Vec::new(),
            consts: Vec::new(),
        };
        HashMap::from([(1u16, Arc::new(open))])
    }

    fn pump(dir: &Path, max_bytes: u64) -> Pump {
        let enc = SegmentEncoder::new("s/agent/1", "agent", 1, 99, sites(), &[7u8; 32], 10_000_000, false, 4096).unwrap();
        Pump::new(dir, enc, max_bytes, SYNC_EVERY_BYTES, Duration::ZERO).unwrap()
    }

    /// An agent batch with one CreateFileW record.
    fn batch(seq: u32, ring_seq: u32) -> Vec<u8> {
        let buf: Vec<u8> = "C:\\x".encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect();
        let padded = buf.len().div_ceil(8) * 8;
        let size = 64 + 8 + padded;
        let mut r = Vec::new();
        r.extend_from_slice(&(size as u16).to_le_bytes());
        r.push(1);
        r.push(F_RET | F_WIDE | F_BUF);
        r.extend_from_slice(&1u16.to_le_bytes());
        r.extend_from_slice(&0u16.to_le_bytes());
        r.extend_from_slice(&10u64.to_le_bytes());
        r.extend_from_slice(&50u32.to_le_bytes());
        r.extend_from_slice(&ring_seq.to_le_bytes());
        r.extend_from_slice(&0x99u64.to_le_bytes());
        r.extend_from_slice(&19u64.to_le_bytes());
        r.extend_from_slice(&7u64.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&1u16.to_le_bytes());
        r.extend_from_slice(&(buf.len() as u16).to_le_bytes());
        r.extend_from_slice(&0x4000u64.to_le_bytes());
        r.extend_from_slice(&0u64.to_le_bytes());
        r.extend_from_slice(&buf);
        r.resize(size, 0);
        let mut b = Vec::new();
        b.extend_from_slice(&MAGIC.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&64u16.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&seq.to_le_bytes());
        b.extend_from_slice(&100u64.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&(r.len() as u32).to_le_bytes());
        for v in [u64::from(ring_seq) + 1, 0, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&r);
        b
    }

    fn workdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join("hy-trace-writer").join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn batches_become_a_clean_chain() {
        let dir = workdir("clean");
        let mut p = pump(&dir, MAX_SEGMENT_BYTES);
        assert!(matches!(p.batch(&batch(0, 0), 1), Outcome::Ok { records: 1, batch_seq: 0 }));
        p.close();
        let v = verify_segment(p.path(), "s/agent/1");
        assert_eq!(v["outcome"], "clean");
        assert_eq!(v["head"], p.encoder().chain.head.as_str());
        let side: Value = serde_json::from_slice(&std::fs::read(dir.join("agent.seg.head")).unwrap()).unwrap();
        assert_eq!(side["finalized"], true);
        assert_eq!(side["records"], p.encoder().chain.n);
    }

    #[test]
    fn a_failed_write_keeps_the_lines_and_retries_them_in_order() {
        let dir = workdir("retry");
        let mut p = pump(&dir, MAX_SEGMENT_BYTES);
        p.inject_write_failures(1);
        p.batch(&batch(0, 0), 1);
        assert!(p.pending_bytes() > 0);
        assert_eq!(p.counters().write_failed, 1);
        p.batch(&batch(1, 1), 2);
        p.close();
        assert_eq!(verify_segment(p.path(), "s/agent/1")["outcome"], "clean");
        assert_eq!(p.take_errors().len(), 1);
    }

    #[test]
    fn a_batch_that_does_not_decode_is_never_written() {
        let dir = workdir("junk");
        let mut p = pump(&dir, MAX_SEGMENT_BYTES);
        assert!(matches!(p.batch(&[b'j'; 160], 1), Outcome::Decode(_)));
        assert_eq!(p.encoder().chain.n, 0);
        assert!(matches!(p.batch(&batch(0, 0), 1), Outcome::Ok { .. }));
    }

    #[test]
    fn the_size_limit_stops_recording_with_one_gap() {
        let dir = workdir("limit");
        let mut p = pump(&dir, 500);
        let mut budget = 0;
        for i in 0..6 {
            if p.batch(&batch(i, i), 1) == Outcome::Budget {
                budget += 1;
            }
        }
        assert!(budget > 1 && p.full());
        p.close();
        let text = std::fs::read_to_string(p.path()).unwrap();
        assert_eq!(text.matches("segment size limit").count(), 1);
        assert_eq!(verify_segment(p.path(), "s/agent/1")["outcome"], "clean");
    }

    #[test]
    fn the_segment_outcomes_stay_distinct() {
        let dir = workdir("outcomes");
        let path = dir.join("agent.seg");
        assert_eq!(verify_segment(&path, "s/agent/1")["outcome"], "missing");
        std::fs::write(&path, b"").unwrap();
        assert_eq!(verify_segment(&path, "s/agent/1")["outcome"], "empty");
        std::fs::remove_file(&path).unwrap();
        let mut p = pump(&dir, MAX_SEGMENT_BYTES);
        p.batch(&batch(0, 0), 1);
        p.batch(&batch(1, 1), 2);
        p.batch(&batch(2, 2), 3);
        p.close();
        let good = std::fs::read(&path).unwrap();
        std::fs::write(&path, &good[..good.len() - 5]).unwrap();
        assert_eq!(verify_segment(&path, "s/agent/1")["outcome"], "torn-tail");
        let lines: Vec<&[u8]> = good.split(|b| *b == b'\n').collect();
        let mut flipped = lines.clone();
        let mut bad = lines[1].to_vec();
        let at = bad.len() - 3;
        bad[at] ^= 1;
        flipped[1] = &bad;
        std::fs::write(&path, flipped.join(&b'\n')).unwrap();
        assert_eq!(verify_segment(&path, "s/agent/1")["outcome"], "corrupt");
        let mut removed = lines.clone();
        removed.remove(1);
        std::fs::write(&path, removed.join(&b'\n')).unwrap();
        assert_eq!(verify_segment(&path, "s/agent/1")["outcome"], "chain-break");
    }
}
