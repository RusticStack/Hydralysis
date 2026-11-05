//! The recorder threads of a capture (`rust_frida.TraceScript`): arm the declared probes in the injected agent, pump the rings
//! into wire batches and hand them to the source with the same messages the Python recorder sends.

use crate::error::{Result, RunnerError};
use crate::plan::Probe;
use crate::py::hex;
use crate::source::{TraceSource, qpc_now};
use crate::target::Control;
use hy_runtime::proto;
use hy_runtime::sampling::{Mode, Policy, Sampler};
use hy_runtime::session::SiteSpec;
use hy_runtime::wire::{self, HeaderCounters};
use hy_store::events::EventLog;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The sites the trace recorder owns; the observe/break probes start here.
const OBSERVE_BASE: usize = 48;

/// What a start asks of the recorder.
pub struct RecorderParams {
    pub probes: Vec<Probe>,
    pub rings: i64,
    pub ring_bytes: i64,
    pub batch_ms: i64,
    pub counter_ms: i64,
    pub batch_bytes: i64,
    pub bp_us: i64,
    pub window: i64,
    pub producer_gen: u32,
    /// `normalize_sampling`'s result.
    pub sampling: Value,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// A stop flag a thread can wait on.
#[derive(Default)]
struct Stop {
    set: Mutex<bool>,
    wake: Condvar,
}

impl Stop {
    fn set(&self) {
        *lock(&self.set) = true;
        self.wake.notify_all();
    }

    fn is_set(&self) -> bool {
        *lock(&self.set)
    }

    /// True when the flag is set, at once or within `timeout`.
    fn wait(&self, timeout: Duration) -> bool {
        let guard = lock(&self.set);
        let (guard, _) = self.wake.wait_timeout_while(guard, timeout, |set| !*set).unwrap_or_else(|p| p.into_inner());
        *guard
    }
}

/// Batches drained, not yet delivered: bounded by the acknowledgement window.
#[derive(Default)]
struct Outbox {
    state: Mutex<OutboxState>,
    wake: Condvar,
}

#[derive(Default)]
struct OutboxState {
    items: VecDeque<Option<(u32, Vec<u8>)>>,
    unfinished: usize,
}

impl Outbox {
    fn put(&self, item: Option<(u32, Vec<u8>)>) {
        let mut state = lock(&self.state);
        state.items.push_back(item);
        state.unfinished += 1;
        self.wake.notify_all();
    }

    fn get(&self) -> Option<(u32, Vec<u8>)> {
        let mut state = lock(&self.state);
        loop {
            if let Some(item) = state.items.pop_front() {
                return item;
            }
            state = self.wake.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    fn task_done(&self) {
        lock(&self.state).unfinished -= 1;
        self.wake.notify_all();
    }

    /// Wait until every item put was delivered.
    fn join(&self) {
        let mut state = lock(&self.state);
        while state.unfinished > 0 {
            state = self.wake.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }
}

#[derive(Default)]
struct Flow {
    acked: i64,
    sent: i64,
    window_waits: u64,
}

/// A module the recorder has seen.
#[derive(Clone)]
struct KnownModule {
    name: String,
    path: String,
    size: u64,
}

struct Shared {
    control: Control,
    params: RecorderParams,
    source: Arc<TraceSource>,
    log: Arc<EventLog>,
    script_id: String,
    flow: Mutex<Flow>,
    seq: AtomicU32,
    stop: Stop,
    outbox: Outbox,
    released: AtomicBool,
    returned: AtomicU64,
    sampler: Mutex<Sampler>,
    sites: BTreeMap<u32, usize>,
    known: Mutex<HashMap<u64, KnownModule>>,
    freq: u64,
}

impl Shared {
    fn count(&self, payload: Value) -> Value {
        let message = json!({"type": "send", "payload": payload});
        self.log.count_message(&self.script_id, &message, false);
        message
    }

    /// `_drain_once`.
    fn drain_once(&self, ignore_window: bool) -> usize {
        {
            let mut flow = lock(&self.flow);
            if !ignore_window && flow.sent - flow.acked >= self.params.window {
                flow.window_waits += 1;
                return 0;
            }
        }
        let first = self.seq.load(Ordering::SeqCst);
        let (hits, counters, clock) = {
            let mut session = self.control.lock();
            let hits = session.drain();
            let c = session.counters();
            (
                hits,
                HeaderCounters { attempted: c.attempted, dropped: c.dropped, read_failed: c.read_failed, no_ring: c.no_ring },
                session.clock,
            )
        };
        let mut trace = Vec::with_capacity(hits.len());
        for hit in hits {
            if usize::from(hit.site) < OBSERVE_BASE {
                if hit.flags & proto::RF_RETURNED != 0 {
                    self.returned.fetch_add(1, Ordering::Relaxed);
                }
                trace.push(hit);
            }
        }
        let batches =
            wire::batches(&trace, &clock, counters, self.params.producer_gen, first, self.params.batch_bytes.max(0) as usize, qpc_now);
        let moved = batches.len();
        for batch in batches {
            let seq = self.seq.fetch_add(1, Ordering::SeqCst);
            lock(&self.flow).sent += 1;
            self.outbox.put(Some((seq, batch)));
        }
        moved
    }

    /// `_deliver`: batches go to the encoder off the thread that drains the rings: a slow writer delays acknowledgements, which
    /// hold the drain back, never the sampling policy or the hooks.
    fn deliver(&self) {
        loop {
            let Some((seq, data)) = self.outbox.get() else {
                self.outbox.task_done();
                return;
            };
            self.source.on_batch(&data);
            // Acknowledged in every case: the agent holds at most `window` batches in flight.
            {
                let mut flow = lock(&self.flow);
                flow.acked = flow.acked.max(i64::from(seq));
            }
            self.count(json!({"event": "trace_batch", "batch_seq": seq}));
            self.outbox.task_done();
        }
    }

    /// `_entered_left`: calls the recorder took into a stub that wants their return, and those that came back (or were abandoned
    /// by an unwound frame).
    fn entered_left(&self, counters: &hy_runtime::session::Counters) -> (u64, u64) {
        let entered = self
            .sites
            .iter()
            .filter(|(id, _)| self.probe(**id).with_leave)
            .map(|(_, idx)| counters.sites.get(*idx).map_or(0, |s| s.hits))
            .sum();
        (entered, self.returned.load(Ordering::Relaxed) + counters.unreturned)
    }

    fn probe(&self, id: u32) -> &Probe {
        &self.params.probes[self.sites[&id]]
    }

    /// `_counters`: the cumulative counters as a `trace_counters` message.
    fn counters(&self, last: bool) -> Result<()> {
        let sampling = &self.params.sampling;
        let exact: HashSet<&str> =
            sampling.get("exact").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        let sampler = lock(&self.sampler);
        let (c, rows, rings_used, clock) = {
            let mut session = self.control.lock();
            (session.counters(), session.ring_rows(), session.ring_count(), session.clock)
        };
        let (mut hits, mut skipped) = (0, 0);
        let mut sites = Vec::new();
        for id in self.sites.keys() {
            let idx = (*id - 1) as usize;
            let Some(row) = c.sites.get(idx) else {
                continue;
            };
            let probe = self.probe(*id);
            let skip = sampler.reported_skipped(idx, row.hits, row.kept);
            hits += row.hits;
            skipped += skip;
            sites.push(
                json!({"site": id, "probe": probe.name, "hits": row.hits, "kept": row.kept, "skipped": skip, "stride": sampler.stride(idx),
                "rate_per_s": sampler.rate(idx).round_ties_even() as i64, "exact": exact.contains(probe.name.as_str())}),
            );
        }
        let (changes, effective) = (sampler.changes, sampler.effective);
        drop(sampler);
        let (entered, left) = self.entered_left(&c);
        let (window_waits, sent) = {
            let flow = lock(&self.flow);
            (flow.window_waits, flow.sent)
        };
        let rings: Vec<Value> = rows.iter().map(|(ring, attempted, dropped, failed)| json!({"ring": ring, "attempted": attempted, "dropped": dropped, "read_failed": failed})).collect();
        let payload = json!({"event": "trace_counters", "final": last, "t": qpc_now().to_string(), "attempted": c.attempted,
            "dropped": c.dropped, "read_failed": c.read_failed, "no_ring": c.no_ring, "entered": entered, "left": left,
            "busy": 0, "rings_used": rings_used, "stalls": c.stalls, "stall_ticks": clock.span_to_qpc(c.stall_ticks), "ring_reuses": 0,
            "qpc_freq": self.freq.to_string(), "window_waits": window_waits, "bp_us": self.params.bp_us,
            "batches_sent": sent, "batches_next": self.seq.load(Ordering::SeqCst), "rings": rings,
            "sampling": {"policy": sampling.get("mode"), "rate_budget_per_s": sampling.get("rate_budget"),
                "effective_budget_per_s": effective.round_ties_even() as i64, "stride_changes": changes, "hits": hits, "skipped": skipped, "sites": sites}});
        let result = self.source.on_counters(&payload);
        self.count(payload);
        result
    }

    /// `_pump`.
    fn pump(&self) {
        let counter_every = Duration::from_secs_f64((self.params.counter_ms as f64 / 1000.0).max(0.01));
        let batch_every = Duration::from_secs_f64((self.params.batch_ms as f64 / 1000.0).max(0.001));
        let mut last_counter = Instant::now();
        while !self.stop.is_set() {
            let moved = self.drain_once(false);
            let now = Instant::now();
            if now.duration_since(last_counter) >= counter_every {
                // The target is going away, or the writer refused the event; release() reports what is left.
                if self.counters(false).is_err() && self.control.exited() {
                    break;
                }
                last_counter = now;
            }
            if moved == 0 {
                self.stop.wait(batch_every);
            }
        }
    }

    /// `_sampler`.
    fn sampling(&self) {
        let interval_ms = self.params.sampling.get("interval_ms").and_then(Value::as_u64).unwrap_or(25);
        let interval = Duration::from_millis(interval_ms).max(Duration::from_millis(5));
        while !self.stop.wait(interval) {
            // The lock order is sampler, then session, everywhere.
            let mut sampler = lock(&self.sampler);
            self.control.lock().sampling_tick(&mut sampler);
        }
    }

    /// The hub's side channel: `trace_module`, a module the loader mapped (5) or unmapped (6). The agent sends the base, the size
    /// and the first 24 characters of the base name; the path is the one the module list gives for that base.
    fn hub(&self) {
        while !self.stop.wait(Duration::from_millis(4)) {
            let (events, clock) = {
                let mut session = self.control.lock();
                (session.events(), session.clock)
            };
            for event in events {
                self.on_event(event.kind, &event.data, clock.to_qpc(event.tsc));
            }
        }
    }

    fn on_event(&self, kind: u16, data: &[u64; 5], qpc: u64) {
        if !(kind == 5 || kind == 6) || self.released.load(Ordering::SeqCst) {
            return;
        }
        let (base, size) = (data[0], data[1]);
        let raw: Vec<u8> = data[2..5].iter().flat_map(|word| word.to_le_bytes()).collect();
        let name: String = raw.iter().take_while(|b| **b != 0).map(|b| if b.is_ascii() { char::from(*b) } else { '\u{fffd}' }).collect();
        let row = if kind == 5 {
            let listed = self.control.lock().modules().ok();
            let path = listed.into_iter().flatten().find(|m| m.base == base).map_or_else(|| name.clone(), |m| m.path);
            let row = KnownModule { name, path, size };
            lock(&self.known).insert(base, row.clone());
            row
        } else {
            lock(&self.known).remove(&base).unwrap_or(KnownModule { path: name.clone(), name, size })
        };
        let payload = json!({"event": "trace_module", "op": if kind == 5 { "load" } else { "unload" },
            "t": (if qpc == 0 { qpc_now() } else { qpc }).to_string(), "name": row.name, "path": row.path, "base": hex(base), "size": row.size});
        // A bad message is noted by the source; the recording goes on.
        let _ = self.source.on_module(&payload);
        self.count(payload);
    }
}

fn site_spec(probe: &Probe) -> SiteSpec {
    let basename = probe.module.rsplit(['\\', '/']).next().unwrap_or(&probe.module);
    let mut spec = SiteSpec::new(probe.rva, probe.expect.clone());
    spec.module = basename.to_owned();
    spec.module_base = probe.base;
    spec.nargs = probe.nargs;
    spec.stride = 1;
    spec.stack_depth = probe.stack;
    let mut flags = 0;
    if probe.with_leave {
        flags |= proto::F_RETURN;
    }
    if spec.stack_depth > 1 {
        flags |= proto::F_STACK;
    }
    if let Some(buf) = &probe.buf {
        spec.buf_ptr_arg = buf.ptr_arg;
        spec.buf_len_arg = buf.len_arg.unwrap_or(-1);
        spec.buf_fixed = buf.fixed;
        spec.buf_max = if buf.max == 0 { 64 } else { buf.max };
        if buf.wide {
            flags |= proto::F_BUF_WIDE;
        }
        if buf.cstr {
            flags |= proto::F_BUF_CSTR;
        }
    }
    spec.flags = flags;
    spec
}

fn sampler_of(sampling: &Value, probes: &[Probe]) -> Sampler {
    let stride = sampling.get("stride").and_then(Value::as_u64).unwrap_or(1) as u32;
    let mode = match sampling.get("mode").and_then(Value::as_str) {
        Some("exact") => Mode::Exact,
        Some("fixed") => Mode::Fixed(stride.max(1)),
        _ => Mode::Adaptive,
    };
    let names: HashMap<&str, usize> = probes.iter().map(|p| (p.name.as_str(), p.id as usize - 1)).collect();
    let exact_sites = sampling
        .get("exact")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|n| names.get(n).copied())
        .collect();
    let policy = Policy {
        mode,
        rate_budget: sampling.get("rate_budget").and_then(Value::as_f64).unwrap_or(120_000.0),
        interval: Duration::from_millis(sampling.get("interval_ms").and_then(Value::as_u64).unwrap_or(25).max(1)),
        exact_sites,
    };
    Sampler::new(policy, OBSERVE_BASE)
}

fn join_within(handle: JoinHandle<()>, limit: Duration) {
    let deadline = Instant::now() + limit;
    while !handle.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    if handle.is_finished() {
        let _ = handle.join();
    }
}

/// A running recorder.
pub struct Recorder {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    deliver: Mutex<Option<JoinHandle<()>>>,
}

impl Recorder {
    /// Arm the probes, start the threads and answer the `trace_ready` payload. A refused probe rolls every armed one back.
    pub fn load(
        control: Control,
        params: RecorderParams,
        source: Arc<TraceSource>,
        log: Arc<EventLog>,
        script_id: &str,
    ) -> Result<(Self, Value)> {
        let mut installed = Vec::new();
        for probe in &params.probes {
            let started = Instant::now();
            let spec = site_spec(probe);
            let idx = probe.id as usize - 1;
            let armed = control.lock().arm_site(idx, &spec).map_err(|e| RunnerError::new("OSError", e.to_string()));
            let refusal = match armed {
                Ok(Ok(())) => None,
                Ok(Err(code)) => Some(RunnerError::runtime(format!("PROBE REFUSED by the agent: {} (error {code})", probe.name))),
                Err(error) => Some(error),
            };
            if let Some(error) = refusal {
                let _ = control.lock().detach_sites();
                return Err(error);
            }
            installed.push(json!({"id": probe.id, "name": probe.name, "address": hex(probe.base + probe.rva),
                "install_ms": started.elapsed().as_millis() as u64, "hook": "inline-stub", "inline_refused": null}));
        }
        let sampling = params.sampling.clone();
        let sampler = sampler_of(&sampling, &params.probes);
        let (freq, known) = {
            let session = control.lock();
            let known: HashMap<u64, KnownModule> = session
                .modules()
                .map_err(|e| RunnerError::new("OSError", e.to_string()))?
                .into_iter()
                .map(|m| (m.base, KnownModule { name: m.name, path: m.path, size: u64::from(m.size) }))
                .collect();
            (session.clock.freq, known)
        };
        let context = json!({"debugger_present": false, "veh": [], "veh_error": null, "uef": null, "uef_error": null,
            "frida_handler_index": null, "is_debugger_present_api": false, "engine": "hydralysis-rt"});
        let ready = json!({"event": "trace_ready", "context": context, "qpc_freq": freq.to_string(), "producer_gen": params.producer_gen,
            "pid": control.pid, "arch": "x64", "rings": params.rings, "ring_bytes": params.ring_bytes, "batch_ms": params.batch_ms,
            "bp_us": params.bp_us, "window": params.window, "installed": installed, "qpc": qpc_now().to_string(),
            "sampling": {"policy": sampling.get("mode"), "rate_budget_per_s": sampling.get("rate_budget"), "stride": sampling.get("stride"),
                "exact": sampling.get("exact"), "interval_ms": sampling.get("interval_ms")}});
        let sites = params.probes.iter().enumerate().map(|(index, probe)| (probe.id, index)).collect();
        let shared = Arc::new(Shared {
            control,
            params,
            source,
            log,
            script_id: script_id.to_owned(),
            flow: Mutex::new(Flow::default()),
            seq: AtomicU32::new(1),
            stop: Stop::default(),
            outbox: Outbox::default(),
            released: AtomicBool::new(false),
            returned: AtomicU64::new(0),
            sampler: Mutex::new(sampler),
            sites,
            known: Mutex::new(known),
            freq,
        });
        let spawn = |name: &str, body: fn(&Shared)| {
            let owned = Arc::clone(&shared);
            std::thread::Builder::new().name(name.to_owned()).spawn(move || body(&owned)).map_err(|e| RunnerError::os(&e))
        };
        let deliver = spawn("trace-deliver", Shared::deliver)?;
        let threads = vec![spawn("trace-pump", Shared::pump)?, spawn("trace-sampler", Shared::sampling)?, spawn("trace-hub", Shared::hub)?];
        Ok((Self { threads: Mutex::new(threads), deliver: Mutex::new(Some(deliver)), shared }, ready))
    }

    /// `rpc_release`: retire every probe (the agent proves no thread is inside a stub), drain what is left, stop the pump.
    pub fn release(&self, timeout_ms: i64) -> Value {
        let shared = &self.shared;
        let started = Instant::now();
        let mut result = serde_json::Map::new();
        result.insert("quiescent".into(), json!(false));
        result.insert("waited_ms".into(), json!(0));
        result.insert("busy".into(), json!(0));
        result.insert("entered".into(), Value::Null);
        result.insert("left".into(), Value::Null);
        result.insert("inline_sites".into(), json!(shared.sites.len()));
        result.insert("inline_not_restored".into(), json!(0));
        let deadline = started + Duration::from_secs_f64((timeout_ms as f64 / 1000.0).max(0.2));
        let mut quiescent = false;
        loop {
            if shared.control.exited() {
                // Nothing runs the stubs any more, and the rings live in the host's mapping: what the target wrote is still there.
                quiescent = true;
                result.insert("exited".into(), json!(true));
                break;
            }
            let retired = shared.control.lock().detach_sites();
            match retired {
                Ok(()) => {
                    quiescent = true;
                    break;
                }
                Err(error) => {
                    result.insert("error".into(), json!(error.to_string()));
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        result.insert("quiescent".into(), json!(quiescent));
        shared.stop.set();
        for thread in lock(&self.threads).drain(..) {
            join_within(thread, Duration::from_secs(2));
        }
        if quiescent {
            while shared.drain_once(true) != 0 {}
            shared.outbox.join(); // every batch is delivered before the final counters say how many there were
            shared.released.store(true, Ordering::SeqCst);
            if let Err(error) = shared.counters(true) {
                shared.source.note_error(format!("final counters: {}", error.message));
            }
            let (entered, left) = shared.entered_left(&shared.control.lock().counters());
            result.insert("entered".into(), json!(entered));
            result.insert("left".into(), json!(left));
            result.insert("note".into(), json!("detached and quiescent; the script may be unloaded"));
        } else {
            result.insert("note".into(), json!("probes could not be retired; the recorder is retained in pass-through"));
        }
        result.insert("waited_ms".into(), json!(started.elapsed().as_millis() as u64));
        Value::Object(result)
    }

    /// `unload`: the threads end; the deliverer takes what is queued first.
    pub fn unload(&self) {
        self.shared.stop.set();
        if let Some(deliver) = lock(&self.deliver).take() {
            self.shared.outbox.put(None);
            join_within(deliver, Duration::from_secs(2));
        }
        for thread in lock(&self.threads).drain(..) {
            join_within(thread, Duration::from_secs(2));
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.unload();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::BufSpec;

    fn probe() -> Probe {
        Probe {
            id: 3,
            name: "CreateFileW".into(),
            kind: "open".into(),
            module: "C:\\Windows\\System32\\KernelBase.dll".into(),
            module_name: "KernelBase.dll".into(),
            base: 0x7000,
            rva: 0x10,
            expect: vec![0x48; 8],
            nargs: 7,
            with_leave: true,
            buf: Some(BufSpec { ptr_arg: 0, len_arg: None, fixed: 0, max: 256, wide: true, cstr: false }),
            va: 0x7010,
            module_sha256: String::new(),
            payload: false,
            stack: 4,
            event: None,
            hook: None,
            fields: Vec::new(),
            consts: Vec::new(),
            preview: 0,
        }
    }

    #[test]
    fn a_site_spec_says_what_the_agent_arms() {
        let spec = site_spec(&probe());
        assert_eq!(spec.module, "KernelBase.dll");
        assert_eq!((spec.module_base, spec.rva, spec.nargs, spec.stride, spec.stack_depth), (0x7000, 0x10, 7, 1, 4));
        assert_eq!((spec.buf_ptr_arg, spec.buf_len_arg, spec.buf_max), (0, -1, 256));
        assert_eq!(spec.flags, proto::F_RETURN | proto::F_STACK | proto::F_BUF_WIDE);
    }

    #[test]
    fn the_sampler_takes_the_declared_policy() {
        let sampling = json!({"mode": "fixed", "rate_budget": 2000, "stride": 4, "exact": ["CreateFileW", "other"], "interval_ms": 25});
        let sampler = sampler_of(&sampling, &[probe()]);
        assert_eq!(sampler.stride(2), 1);
        assert_eq!(sampler.effective, 2000.0);
    }

    #[test]
    fn the_outbox_join_waits_for_delivery() {
        let outbox = Arc::new(Outbox::default());
        outbox.put(Some((1, vec![1])));
        let worker = Arc::clone(&outbox);
        let thread = std::thread::spawn(move || {
            assert_eq!(worker.get(), Some((1, vec![1])));
            std::thread::sleep(Duration::from_millis(20));
            worker.task_done();
        });
        outbox.join();
        assert!(thread.is_finished() || thread.join().is_ok());
    }
}
