//! The writer side of an in-process trace capture (`trace_capture.TraceSource`): batches in, a chained raw segment out, with
//! the health counters. Three hops keep separate counters, so a loss can be placed: the producer (the agent's rings), the
//! transport (batches sent against batches arrived) and the writer (lines, bytes, failed writes, refusals at the size limit).
//! Claims are reported one by one and never imply each other.

use crate::error::{Result, RunnerError};
use crate::py;
use hy_trace::wire::{SegmentEncoder, Site, tick_ns};
use hy_trace::writer::{MAX_SEGMENT_BYTES, NOTIFY_EVERY, Outcome, Pump, SEGMENT, SYNC_EVERY_BYTES, verify_segment};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

pub const FAULT_POLICIES: [&str; 3] = ["tolerant", "fatal", "freezes"];

/// `QueryPerformanceCounter`.
pub fn qpc_now() -> u64 {
    let mut value = 0i64;
    // SAFETY: the out-pointer is a live i64.
    unsafe { QueryPerformanceCounter(&mut value) };
    value as u64
}

/// `QueryPerformanceFrequency`.
pub fn qpc_frequency() -> u64 {
    let mut value = 0i64;
    // SAFETY: the out-pointer is a live i64.
    unsafe { QueryPerformanceFrequency(&mut value) };
    value as u64
}

/// `time.perf_counter_ns()` on Windows: control events share the agent's clock.
fn now_ns() -> u64 {
    tick_ns(qpc_now(), qpc_frequency().max(1))
}

/// `check_probe_policy`: why a probe cannot be armed under the host's fault policy, or None. An unknown policy is refused:
/// nothing is assumed tolerant.
pub fn check_probe_policy(policy: &str, probe: &Map<String, Value>) -> Option<String> {
    if !FAULT_POLICIES.contains(&policy) {
        return Some(format!("fault policy {} is not one of {}", hy_store::config::py_repr(&json!(policy)), FAULT_POLICIES.join(", ")));
    }
    if policy == "tolerant" {
        return None;
    }
    let mode = probe.get("read_mode").cloned().unwrap_or_else(|| json!("kernel"));
    if mode != "kernel" {
        return Some(format!(
            "read_mode {} is not non-faulting; a {policy} host cannot take a caught fault",
            hy_store::config::py_repr(&mode)
        ));
    }
    if py::truthy(probe, "pause") {
        return Some(format!("a pausing probe stops the thread inside the host's fault machinery; refused under {policy}"));
    }
    if py::truthy(probe, "deref_chain") {
        return Some(format!("a pointer-chain read is not a single validated range; refused under {policy}"));
    }
    None
}

/// What a capture is opened with.
pub struct SourceOptions {
    pub session: String,
    pub producer_gen: u32,
    pub process_id: u32,
    pub sites: HashMap<u16, Arc<Site>>,
    pub qpc_freq: u64,
    pub key: Option<Vec<u8>>,
    pub scope: Option<String>,
    pub fault_policy: String,
    pub payload_authorized: bool,
    pub max_payload: usize,
    pub max_bytes: u64,
}

impl SourceOptions {
    pub fn new(session: &str, producer_gen: u32, process_id: u32, sites: HashMap<u16, Arc<Site>>, qpc_freq: u64) -> Self {
        Self {
            session: session.to_owned(),
            producer_gen,
            process_id,
            sites,
            qpc_freq,
            key: None,
            scope: None,
            fault_policy: "fatal".to_owned(),
            payload_authorized: false,
            max_payload: 4096,
            max_bytes: MAX_SEGMENT_BYTES,
        }
    }
}

struct Inner {
    pump: Pump,
    finalized: bool,
    lifetimes_done: bool,
    modules_seen: HashSet<(String, String)>,
    transport: Map<String, Value>,
    producer: Map<String, Value>,
    skipped_reported: HashMap<i64, i64>,
    errors: Vec<String>,
    context: Map<String, Value>,
}

impl Inner {
    fn emit(&mut self, kind: &str, t_ns: u64, payload: Value) -> Result<()> {
        let result = self.pump.event(kind, t_ns, payload, None, 0).map_err(RunnerError::value);
        self.after_pump();
        result
    }

    /// Take over the pump's errors.
    fn after_pump(&mut self) {
        let fresh = self.pump.take_errors();
        if !fresh.is_empty() {
            self.errors.extend(fresh);
            self.keep_last_errors();
        }
    }

    fn keep_last_errors(&mut self) {
        let extra = self.errors.len().saturating_sub(5);
        self.errors.drain(..extra);
    }

    fn writer(&self) -> Map<String, Value> {
        let c = self.pump.counters();
        let mut out = Map::new();
        out.insert("lines".into(), json!(c.lines));
        out.insert("bytes".into(), json!(c.bytes));
        out.insert("write_failed".into(), json!(c.write_failed));
        out.insert("retried_bytes".into(), json!(0));
        out.insert("refused_after_full".into(), json!(c.refused_after_full));
        out.insert("artifacts".into(), json!(c.artifacts));
        out.insert("artifact_failed".into(), json!(c.artifact_failed));
        out.insert("syncs".into(), json!(self.pump.syncs()));
        out
    }

    fn stat(&self, key: &str) -> u64 {
        self.pump.encoder().stats.get(key).copied().unwrap_or(0)
    }

    fn count(&self, key: &str) -> i64 {
        self.transport.get(key).and_then(Value::as_i64).unwrap_or(0)
    }

    fn sampling_gaps(&mut self, sampling: Option<&Value>) -> Result<()> {
        let Some(sampling) = sampling.filter(|s| hy_store::config::py_truthy(s)) else {
            return Ok(());
        };
        if self.finalized {
            return Ok(());
        }
        for row in sampling.get("sites").and_then(Value::as_array).into_iter().flatten() {
            let skipped = row.get("skipped").and_then(Value::as_i64).unwrap_or(0);
            let site = row.get("site").and_then(Value::as_i64).unwrap_or(0);
            let new = skipped - self.skipped_reported.get(&site).copied().unwrap_or(0);
            if new <= 0 {
                continue;
            }
            self.skipped_reported.insert(site, skipped);
            let payload = json!({"reason": "budget", "dropped": new, "sampled": true, "probe": row.get("probe"), "site": site,
                "policy": sampling.get("policy"), "stride": row.get("stride"), "rate_per_s": row.get("rate_per_s"),
                "kept": row.get("kept"), "hits": row.get("hits"), "out_of_band": true,
                "detail": "skipped by the declared sampling policy; kept records carry confidence sampled"});
            self.emit("core.capture.gap", now_ns(), payload)?;
        }
        Ok(())
    }

    fn health(&self, finalized: bool) -> Value {
        let producer = Value::Object(self.producer.clone());
        let producer_final = py::truthy(&self.producer, "final");
        let sent = self.transport.get("agent_batches_sent").and_then(Value::as_i64);
        let batches = self.count("batches");
        let lost = sent.map_or(Value::Null, |expected| json!((expected - batches).max(0)));
        let faults = self.producer.get("faults").and_then(Value::as_i64).unwrap_or(0);
        let claims = json!({
            "attached": !self.context.is_empty(),
            "observing": batches > 0 || self.stat("events") > 1,
            "finalized": finalized,
            // A read of unreadable memory is a non-faulting copy and counted (`reads_refused`); no exception is taken, so it
            // is not a fault. A fault is a writer error here or a handler run reported by the producer.
            "fault_free": self.errors.is_empty() && faults == 0,
        });
        let state = if producer_final {
            "final"
        } else if finalized {
            "ended-without-final-counters"
        } else {
            "running"
        };
        let read_failed = self.producer.get("read_failed").and_then(Value::as_u64).unwrap_or(0);
        let mut transport = self.transport.clone();
        transport.insert("batches_missing".into(), lost);
        transport.insert("gaps_reported".into(), json!(self.stat("transport_gaps")));
        let mut writer = self.writer();
        writer.insert("pending_bytes".into(), json!(self.pump.pending_bytes()));
        let encoder: Map<String, Value> = self.pump.encoder().stats.iter().map(|(k, v)| ((*k).to_owned(), json!(v))).collect();
        json!({"segment": SEGMENT, "records": self.pump.encoder().chain.n, "head": self.pump.encoder().chain.head, "full": self.pump.full(),
            "producer": producer, "producer_state": state, "reads_refused": read_failed + self.stat("read_failures"),
            "transport": transport, "writer": writer, "encoder": encoder, "errors": self.errors, "claims": claims,
            "coverage": {"observer": "agent", "state": if finalized { "closed" } else { "active" },
                "note": "a zero loss counter is coverage only while the observer was active"}})
    }
}

/// One capture's segment (`<session>/trace/agent.seg`), the only file it writes.
pub struct TraceSource {
    pub session: String,
    pub directory: PathBuf,
    pub path: PathBuf,
    pub scope: String,
    pub key_id: String,
    pub segment_id: String,
    pub fault_policy: String,
    producer_gen: u32,
    process_id: u32,
    payload_authorized: bool,
    qpc_freq: u64,
    names: HashMap<u16, String>,
    finalized: AtomicBool,
    inner: Mutex<Inner>,
}

impl TraceSource {
    /// Open a capture under `<directory>/trace`. A key not given is the session's `scope.key`, made on first use.
    pub fn new(directory: &Path, options: SourceOptions) -> Result<Self> {
        let trace_dir = directory.join("trace");
        std::fs::create_dir_all(&trace_dir).map_err(|e| RunnerError::os(&e))?;
        let key = match options.key {
            Some(key) => key,
            None => load_key(&trace_dir)?,
        };
        let key_id = key_id_of(&key);
        let segment_id = format!("{}/agent/{}", options.session, options.producer_gen);
        let names = options.sites.iter().map(|(id, site)| (*id, site.name.clone())).collect();
        let encoder = SegmentEncoder::new(
            &segment_id,
            "agent",
            options.producer_gen,
            options.process_id,
            options.sites,
            &key,
            options.qpc_freq,
            options.payload_authorized,
            options.max_payload,
        )
        .map_err(RunnerError::value)?;
        let pump = Pump::new(&trace_dir, encoder, options.max_bytes, SYNC_EVERY_BYTES, NOTIFY_EVERY).map_err(|e| RunnerError::os(&e))?;
        let mut transport = Map::new();
        transport.insert("batches".into(), json!(0));
        transport.insert("bytes".into(), json!(0));
        transport.insert("decode_failed".into(), json!(0));
        transport.insert("agent_batches_sent".into(), Value::Null);
        transport.insert("counter_messages".into(), json!(0));
        let producer = json!({"attempted": 0, "dropped": 0, "read_failed": 0, "no_ring": 0, "rings": []});
        Ok(Self {
            scope: options.scope.unwrap_or_else(|| format!("session:{}", options.session)),
            session: options.session,
            path: trace_dir.join(SEGMENT),
            directory: trace_dir,
            key_id,
            segment_id,
            fault_policy: options.fault_policy,
            producer_gen: options.producer_gen,
            process_id: options.process_id,
            payload_authorized: options.payload_authorized,
            qpc_freq: options.qpc_freq,
            names,
            finalized: AtomicBool::new(false),
            inner: Mutex::new(Inner {
                pump,
                finalized: false,
                lifetimes_done: false,
                modules_seen: HashSet::new(),
                transport,
                producer: producer.as_object().cloned().unwrap_or_default(),
                skipped_reported: HashMap::new(),
                errors: Vec::new(),
                context: Map::new(),
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn finalized(&self) -> bool {
        self.finalized.load(Ordering::SeqCst)
    }

    /// The agent attached: the host's fault context and the installed probes as a `core.capture.source`.
    pub fn on_ready(&self, message: &Value) -> Result<()> {
        let mut inner = self.lock();
        let get = |key: &str| message.get(key).cloned().unwrap_or(Value::Null);
        inner.context = ["context", "installed", "rings", "ring_bytes", "batch_ms", "arch", "bp_us", "window"]
            .iter()
            .map(|k| ((*k).to_owned(), get(k)))
            .collect();
        let frequency = get("qpc_freq").as_str().and_then(|t| t.parse::<u64>().ok()).unwrap_or(0);
        let payload = json!({"source_type": "inprocess-frida", "state": "activated", "producer_gen": self.producer_gen,
            "fault_policy": self.fault_policy, "fault_context": get("context"), "probes": get("installed"), "rings": get("rings"),
            "ring_bytes": get("ring_bytes"), "batch_ms": get("batch_ms"), "backpressure_us": get("bp_us"), "ack_window": get("window"),
            "sampling": get("sampling"), "clock": {"domain": "qpc-10mhz", "unit": "qpc-tick", "frequency_hz": frequency},
            "scope": {"name": self.scope, "key_id": self.key_id}, "payload_mode": self.payload_authorized, "capabilities_refused": []});
        inner.emit("core.capture.source", now_ns(), payload)
    }

    /// The process and its mapped modules as `core.process.start` / `core.module.load`. Only modules not already recorded are
    /// written; LATE marks modules seen after the start.
    pub fn record_lifetimes(&self, image: &str, image_sha256: &str, modules: &[Value], late: bool) -> Result<usize> {
        let mut inner = self.lock();
        if inner.finalized {
            return Ok(0);
        }
        let now = now_ns();
        if !late && !inner.lifetimes_done {
            let payload = json!({"pid": self.process_id, "image": image, "image_sha256": image_sha256, "observed": "attach"});
            inner.emit("core.process.start", now, payload)?;
            inner.lifetimes_done = true;
        }
        let mut written = 0;
        for item in modules {
            let text = |key: &str| item.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
            if !inner.modules_seen.insert((text("name"), text("base"))) {
                continue;
            }
            let base = item.get("base").map_or(Ok(0), py::int_base0)?;
            let payload = json!({"name": item.get("name"), "path": item.get("path"), "base": base, "size": item.get("size"),
                "build": item.get("file_sha256"), "observed": if late { "late" } else { "attach" }});
            inner.emit("core.module.load", now, payload)?;
            written += 1;
        }
        Ok(written)
    }

    /// A module loaded or unloaded while recording: a lifetime fact with the base it had.
    pub fn on_module(&self, message: &Value) -> Result<()> {
        let mut inner = self.lock();
        if inner.finalized {
            return Ok(());
        }
        let ticks = message.get("t").and_then(Value::as_str).and_then(|t| t.parse::<u64>().ok());
        let base = message.get("base").and_then(Value::as_str).and_then(hy_runtime::decode::parse_int_base0);
        let (Some(ticks), Some(base)) = (ticks, base) else {
            inner.errors.push(format!("module message: {}", hy_store::config::py_repr(message)));
            return Ok(());
        };
        let t_ns = tick_ns(ticks, if self.qpc_freq == 0 { 10_000_000 } else { self.qpc_freq });
        let load = message.get("op").and_then(Value::as_str) == Some("load");
        let mut payload = json!({"name": message.get("name"), "path": message.get("path"), "base": base as u64,
            "size": message.get("size").and_then(Value::as_u64).unwrap_or(0), "observed": "live"});
        if load {
            if let Some(object) = payload.as_object_mut() {
                object.insert("build".into(), Value::Null);
            }
            let text = |key: &str| message.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
            inner.modules_seen.insert((text("name"), text("base")));
        }
        inner.emit(if load { "core.module.load" } else { "core.module.unload" }, t_ns, payload)
    }

    /// A capability that was asked for and not given (an optional hook, ETW without elevation): recorded as a source event.
    pub fn refuse(&self, what: &str, reason: &str, limitation: Option<&str>) -> Result<()> {
        let mut inner = self.lock();
        let mut payload = json!({"source_type": what, "state": "refused", "reason": reason});
        if let (Some(limitation), Some(object)) = (limitation.filter(|l| !l.is_empty()), payload.as_object_mut()) {
            object.insert("limitation".into(), json!(limitation));
        }
        inner.emit("core.capture.source", now_ns(), payload)
    }

    /// Append one agent batch. A batch that does not decode is counted and never written; the stream goes on.
    pub fn on_batch(&self, data: &[u8]) {
        let mut inner = self.lock();
        if inner.finalized {
            return;
        }
        let batches = inner.count("batches") + 1;
        let bytes = inner.count("bytes") + data.len() as i64;
        inner.transport.insert("batches".into(), json!(batches));
        inner.transport.insert("bytes".into(), json!(bytes));
        let outcome = inner.pump.batch(data, now_ns());
        inner.after_pump();
        if let Outcome::Decode(reason) = outcome {
            let failed = inner.count("decode_failed") + 1;
            inner.transport.insert("decode_failed".into(), json!(failed));
            inner.errors.push(format!("batch: {reason}"));
            inner.keep_last_errors();
        }
    }

    /// The agent's cumulative counters.
    pub fn on_counters(&self, message: &Value) -> Result<()> {
        let mut inner = self.lock();
        let messages = inner.count("counter_messages") + 1;
        inner.transport.insert("counter_messages".into(), json!(messages));
        let get = |key: &str| message.get(key).cloned();
        inner.transport.insert("agent_batches_sent".into(), get("batches_sent").unwrap_or(Value::Null));
        let or = |key: &str, default: Value| get(key).unwrap_or(default);
        let producer = json!({"attempted": or("attempted", json!(0)), "dropped": or("dropped", json!(0)),
            "read_failed": or("read_failed", json!(0)), "no_ring": or("no_ring", json!(0)), "rings": or("rings", json!([])),
            "entered": get("entered"), "left": get("left"), "busy": get("busy"),
            "final": message.get("final").is_some_and(hy_store::config::py_truthy),
            // backpressure, out of band: how often and how long a hook waited for the drain, how often the agent held back for
            // an unacknowledged window, and how many rings a later thread reused
            "stalls": or("stalls", json!(0)), "stall_ticks": or("stall_ticks", json!(0)), "window_waits": or("window_waits", json!(0)),
            "ring_reuses": or("ring_reuses", json!(0)), "bp_us": get("bp_us"), "qpc_freq": get("qpc_freq"), "sampling": get("sampling")});
        inner.producer = producer.as_object().cloned().unwrap_or_default();
        inner.sampling_gaps(message.get("sampling"))
    }

    /// Whether the final counters arrived and every batch they say was sent has been taken.
    pub fn all_arrived(&self) -> bool {
        let inner = self.lock();
        let sent = inner.transport.get("agent_batches_sent").and_then(Value::as_i64);
        py::truthy(&inner.producer, "final") && sent.is_some_and(|sent| inner.count("batches") >= sent)
    }

    /// Note a problem of the capture's caller (lifetimes) in the health report.
    pub fn note_error(&self, message: String) {
        self.lock().errors.push(message);
    }

    /// Close the segment: the loss only the out-of-band counters know, the deactivation, then a sync. Idempotent.
    pub fn finalize(&self, detach: Option<&Value>, reason: &str) -> Result<Value> {
        let mut inner = self.lock();
        if inner.finalized {
            return Ok(inner.health(true));
        }
        let t_ns = now_ns();
        let int = |row: &Value, key: &str| row.get(key).and_then(Value::as_u64).unwrap_or(0);
        let rows: Vec<(u16, u64, u64)> = inner
            .producer
            .get("rings")
            .and_then(Value::as_array)
            .map(|rows| rows.iter().map(|r| (int(r, "ring") as u16, int(r, "attempted"), int(r, "dropped"))).collect())
            .unwrap_or_default();
        let no_ring = inner.producer.get("no_ring").and_then(Value::as_u64).unwrap_or(0);
        inner.pump.finalize_rings(rows, t_ns, no_ring).map_err(RunnerError::value)?;
        inner.after_pump();
        let quiescent = detach.map(|d| d.get("quiescent").is_some_and(hy_store::config::py_truthy));
        let writer = inner.writer();
        let payload = json!({"source_type": "inprocess-frida", "state": if quiescent == Some(false) { "detach-failed" } else { "deactivated" },
            "reason": reason, "producer": inner.producer, "transport": inner.transport, "writer": writer, "detach": detach});
        inner.emit("core.capture.source", t_ns, payload)?;
        inner.finalized = true;
        self.finalized.store(true, Ordering::SeqCst);
        inner.pump.close(); // flush, fsync, final sidecar, close
        inner.after_pump();
        Ok(inner.health(true))
    }

    pub fn verify(&self) -> Value {
        verify_segment(&self.path, &self.segment_id)
    }

    /// Records seen so far at the probe called NAME (the progress counter of a frame-stall watchdog).
    pub fn hits(&self, name: &str) -> u64 {
        let inner = self.lock();
        let counts = &inner.pump.encoder().hits;
        self.names.iter().filter(|(_, n)| n.as_str() == name).map(|(site, _)| counts.get(site).copied().unwrap_or(0)).sum()
    }

    pub fn health(&self) -> Value {
        let inner = self.lock();
        inner.health(inner.finalized)
    }
}

fn key_id_of(key: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"hydra.trace.key-id\0");
    digest.update(key);
    hy_trace::wire::hex(&digest.finalize())[..16].to_owned()
}

/// `_load_key`: the correlation ids are only comparable under the same key.
fn load_key(directory: &Path) -> Result<Vec<u8>> {
    let path = directory.join("scope.key");
    match std::fs::read(&path) {
        Ok(data) if data.len() == 32 => return Ok(data),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(RunnerError::os(&e)),
    }
    let key = py::random(32)?;
    hy_core::fsio::atomic_write(&path, &key)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hy_trace::writer::verify_segment;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join("hy-recorder-source").join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn site(name: &str) -> Arc<Site> {
        Arc::new(Site {
            name: name.into(),
            kind: "call".into(),
            module: Some("x.dll".into()),
            va: 0x1000,
            payload_mode: false,
            preview: 0,
            buf_arg: -1,
            event: None,
            hook: None,
            fields: Vec::new(),
            consts: Vec::new(),
        })
    }

    fn source(directory: &Path) -> TraceSource {
        let sites = HashMap::from([(1u16, site("f")), (2u16, site("g"))]);
        TraceSource::new(directory, SourceOptions::new("s1", 1, 42, sites, 10_000_000)).unwrap()
    }

    fn ready() -> Value {
        json!({"event": "trace_ready", "context": {"engine": "hydralysis-rt"}, "installed": [], "rings": 32, "ring_bytes": 1048576,
            "batch_ms": 10, "arch": "x64", "bp_us": 2000, "window": 16, "qpc_freq": "10000000", "sampling": {"policy": "adaptive"}})
    }

    fn events(path: &Path) -> Vec<Value> {
        std::fs::read_to_string(path).unwrap().lines().map(|l| serde_json::from_str(&l[9..]).unwrap()).collect()
    }

    // TraceSourceTests in tests/test_trace_capture.py

    #[test]
    fn segment_id_key_and_files_are_those_of_the_python_source() {
        let d = dir("names");
        let s = source(&d);
        assert_eq!(s.segment_id, "s1/agent/1");
        assert_eq!(s.path, d.join("trace").join("agent.seg"));
        let key = std::fs::read(d.join("trace").join("scope.key")).unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(s.key_id, key_id_of(&key));
        assert_eq!(s.scope, "session:s1");
        // A second capture of the session keeps the key.
        assert_eq!(source(&d).key_id, s.key_id);
    }

    #[test]
    fn a_ready_capture_is_a_source_event_and_a_clean_chain() {
        let d = dir("ready");
        let s = source(&d);
        s.on_ready(&ready()).unwrap();
        s.finalize(None, "stopped").unwrap();
        assert_eq!(s.verify()["outcome"], "clean");
        let rows = events(&s.path);
        assert_eq!(rows[0]["kind"], "core.capture.source");
        assert_eq!(rows[0]["payload"]["state"], "activated");
        assert_eq!(rows[0]["payload"]["clock"]["frequency_hz"], 10_000_000);
        assert_eq!(rows.last().unwrap()["payload"]["state"], "deactivated");
        assert!(d.join("trace").join("agent.seg.head").is_file());
    }

    #[test]
    fn health_has_the_keys_the_compact_reply_reads() {
        let d = dir("health");
        let s = source(&d);
        s.on_ready(&ready()).unwrap();
        let running = s.health();
        assert_eq!(running["producer_state"], "running");
        assert_eq!(running["claims"]["attached"], true);
        assert_eq!(running["claims"]["observing"], false);
        assert_eq!(running["transport"]["batches_missing"], Value::Null);
        for key in
            ["records", "head", "full", "producer", "transport", "writer", "encoder", "errors", "claims", "coverage", "reads_refused"]
        {
            assert!(running.get(key).is_some(), "{key}");
        }
        let health = s.finalize(Some(&json!({"quiescent": true})), "stopped").unwrap();
        assert_eq!(health["claims"]["finalized"], true);
        assert_eq!(health["producer_state"], "ended-without-final-counters");
        assert_eq!(health["coverage"]["state"], "closed");
    }

    #[test]
    fn a_failed_detach_says_so_in_the_segment() {
        let d = dir("detachfail");
        let s = source(&d);
        s.finalize(Some(&json!({"quiescent": false})), "stopped").unwrap();
        assert_eq!(events(&s.path).last().unwrap()["payload"]["state"], "detach-failed");
    }

    #[test]
    fn counters_are_kept_per_hop_and_batches_missing_is_their_difference() {
        let d = dir("hops");
        let s = source(&d);
        s.on_batch(b"junk that is not a batch");
        s.on_counters(&json!({"batches_sent": 3, "attempted": 5, "dropped": 1, "read_failed": 2, "final": true, "rings": []})).unwrap();
        let health = s.health();
        assert_eq!(health["transport"]["batches"], 1);
        assert_eq!(health["transport"]["decode_failed"], 1);
        assert_eq!(health["transport"]["batches_missing"], 2);
        assert_eq!(health["producer"]["dropped"], 1);
        assert_eq!(health["reads_refused"], 2);
        assert_eq!(health["producer_state"], "final");
        assert_eq!(health["claims"]["fault_free"], false);
        assert!(!s.all_arrived());
    }

    #[test]
    fn sampled_hits_become_one_exact_gap_per_report() {
        let d = dir("gaps");
        let s = source(&d);
        let report = |skipped: u64| {
            json!({"batches_sent": 0, "sampling": {"policy": "adaptive", "sites": [{"site": 1, "probe": "f", "skipped": skipped, "stride": 2,
                "rate_per_s": 10, "kept": 5, "hits": 10}]}})
        };
        s.on_counters(&report(5)).unwrap();
        s.on_counters(&report(5)).unwrap();
        s.on_counters(&report(8)).unwrap();
        s.finalize(None, "stopped").unwrap();
        let gaps: Vec<Value> = events(&s.path).into_iter().filter(|e| e["kind"] == "core.capture.gap").collect();
        assert_eq!(gaps.len(), 2);
        assert_eq!(gaps[0]["payload"]["dropped"], 5);
        assert_eq!(gaps[1]["payload"]["dropped"], 3);
        assert_eq!(gaps[1]["payload"]["sampled"], true);
    }

    #[test]
    fn lifetimes_record_each_module_once_and_late_ones_say_so() {
        let d = dir("life");
        let s = source(&d);
        let modules = [json!({"name": "a.dll", "path": "C:\\a.dll", "base": "0x1000", "size": 16})];
        assert_eq!(s.record_lifetimes("C:\\t.exe", "ab", &modules, false).unwrap(), 1);
        assert_eq!(s.record_lifetimes("C:\\t.exe", "ab", &modules, true).unwrap(), 0);
        let more = [modules[0].clone(), json!({"name": "b.dll", "path": "C:\\b.dll", "base": "0x2000", "size": 16})];
        assert_eq!(s.record_lifetimes("C:\\t.exe", "ab", &more, true).unwrap(), 1);
        s.finalize(None, "stopped").unwrap();
        let rows = events(&s.path);
        assert_eq!(rows[0]["kind"], "core.process.start");
        assert_eq!(rows[0]["payload"]["observed"], "attach");
        assert_eq!(rows[1]["payload"]["base"], 0x1000);
        assert_eq!(rows[2]["payload"]["observed"], "late");
    }

    #[test]
    fn a_live_module_event_uses_the_agents_clock_and_a_bad_one_is_an_error() {
        let d = dir("live");
        let s = source(&d);
        s.on_module(&json!({"op": "load", "t": "20000000", "name": "c.dll", "path": "C:\\c.dll", "base": "0x3000", "size": 8})).unwrap();
        s.on_module(&json!({"op": "unload", "t": "bad"})).unwrap();
        s.on_module(&json!({"op": "unload", "t": "30000000", "name": "c.dll", "path": "C:\\c.dll", "base": "0x3000", "size": 8})).unwrap();
        assert_eq!(s.health()["errors"].as_array().unwrap().len(), 1);
        s.finalize(None, "stopped").unwrap();
        let rows = events(&s.path);
        assert_eq!(rows[0]["kind"], "core.module.load");
        assert_eq!(rows[0]["payload"]["observed"], "live");
        assert_eq!(rows[1]["kind"], "core.module.unload");
        assert_eq!(rows[1]["t_mono_ns"], rows[0]["t_mono_ns"].as_u64().unwrap() + 1_000_000_000);
    }

    #[test]
    fn a_refused_capability_is_a_source_event() {
        let d = dir("refuse");
        let s = source(&d);
        s.refuse("probe:x", "no such export", Some("optional-hook-refused")).unwrap();
        s.finalize(None, "stopped").unwrap();
        let rows = events(&s.path);
        assert_eq!(rows[0]["payload"]["state"], "refused");
        assert_eq!(rows[0]["payload"]["limitation"], "optional-hook-refused");
        assert_eq!(verify_segment(&s.path, &s.segment_id)["outcome"], "clean");
    }

    #[test]
    fn finalize_twice_is_one_finalize_and_batches_after_it_are_dropped() {
        let d = dir("twice");
        let s = source(&d);
        let first = s.finalize(None, "stopped").unwrap();
        let second = s.finalize(None, "again").unwrap();
        assert_eq!(first["records"], second["records"]);
        s.on_batch(b"late");
        assert_eq!(s.health()["transport"]["batches"], 0);
    }

    // check_probe_policy tests of tests/test_trace_capture.py

    #[test]
    fn fatal_hosts_refuse_faulting_reads_and_pauses() {
        let probe = |value: Value| value.as_object().cloned().unwrap();
        assert_eq!(check_probe_policy("tolerant", &probe(json!({"read_mode": "direct", "pause": true}))), None);
        assert_eq!(check_probe_policy("fatal", &probe(json!({}))), None);
        assert_eq!(
            check_probe_policy("fatal", &probe(json!({"read_mode": "direct"}))).unwrap(),
            "read_mode 'direct' is not non-faulting; a fatal host cannot take a caught fault"
        );
        assert_eq!(
            check_probe_policy("freezes", &probe(json!({"pause": true}))).unwrap(),
            "a pausing probe stops the thread inside the host's fault machinery; refused under freezes"
        );
        assert_eq!(
            check_probe_policy("fatal", &probe(json!({"deref_chain": [1]}))).unwrap(),
            "a pointer-chain read is not a single validated range; refused under fatal"
        );
        assert!(check_probe_policy("loose", &probe(json!({}))).unwrap().contains("is not one of tolerant, fatal, freezes"));
    }
}
