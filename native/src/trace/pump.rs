//! The capture writer's Python face: the writer half of `hydralysis.trace_capture.TraceSource` (the lock, the transport
//! counters and the Frida callbacks stay in Python). The logic lives in `hy_trace::writer`; every blocking call here runs with
//! the GIL released.

use super::{encoder_core, ring_rows};
use hy_trace::writer::{Outcome, Pump};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

fn os_error(error: &std::io::Error) -> String {
    format!("OSError: {error}")
}

/// The chained segment writer of one capture (the twin of the writer half of `trace_capture.TraceSource`).
#[pyclass]
pub struct TracePump {
    pump: Pump,
}

#[pymethods]
impl TracePump {
    #[new]
    #[pyo3(signature = (directory, segment_id, source_id, producer_gen, process_id, sites, key, qpc_freq, payload_authorized=false, max_payload=4096, max_bytes=1073741824, sync_every=1048576, notify_every_s=0.02))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        directory: &str,
        segment_id: &str,
        source_id: &str,
        producer_gen: u32,
        process_id: u32,
        sites: &Bound<'_, PyDict>,
        key: &[u8],
        qpc_freq: u64,
        payload_authorized: bool,
        max_payload: usize,
        max_bytes: u64,
        sync_every: u64,
        notify_every_s: f64,
    ) -> PyResult<Self> {
        let enc = encoder_core(
            segment_id,
            source_id,
            producer_gen,
            process_id,
            sites,
            key,
            qpc_freq,
            payload_authorized,
            max_payload,
        )?;
        let pump = Pump::new(
            Path::new(directory),
            enc,
            max_bytes,
            sync_every,
            Duration::from_secs_f64(notify_every_s.max(0.0)),
        )
        .map_err(|e| super::err(os_error(&e)))?;
        Ok(Self { pump })
    }

    /// Decode, encode, chain and append one agent batch with the GIL released (NOW_NS stamps the size-limit gap, on the
    /// caller's clock). Returns
    /// `(status, reason, records, batch_seq)`, status one of ok, budget, decode, artifact.
    fn batch(
        &mut self,
        py: Python<'_>,
        data: &[u8],
        now_ns: u64,
    ) -> (&'static str, String, usize, u32) {
        let pump = &mut self.pump;
        match py.detach(|| pump.batch(data, now_ns)) {
            Outcome::Ok { records, batch_seq } => ("ok", String::new(), records, batch_seq),
            Outcome::Budget => ("budget", "budget".into(), 0, 0),
            Outcome::Decode(message) => ("decode", message, 0, 0),
            Outcome::Artifact => (
                "artifact",
                "artifact could not be made durable".into(),
                0,
                0,
            ),
        }
    }

    /// One control event (source, lifetime, gap) on the chain, appended.
    #[pyo3(signature = (kind, t_ns, payload, tid=None, skip=0))]
    fn event(
        &mut self,
        kind: &str,
        t_ns: u64,
        payload: &Bound<'_, PyAny>,
        tid: Option<u32>,
        skip: u64,
    ) -> PyResult<()> {
        let value: Value = super::py_to_value(payload)?;
        self.pump
            .event(kind, t_ns, value, tid, skip)
            .map_err(super::err)
    }

    /// The loss only the out-of-band counters know, appended.
    #[pyo3(signature = (rings, t_ns, no_ring=0))]
    fn finalize_rings(
        &mut self,
        rings: &Bound<'_, PyList>,
        t_ns: u64,
        no_ring: u64,
    ) -> PyResult<()> {
        let rows = ring_rows(rings)?;
        self.pump
            .finalize_rings(rows, t_ns, no_ring)
            .map_err(super::err)
    }

    /// Write what is pending and make it durable.
    fn sync(&mut self, py: Python<'_>) {
        let pump = &mut self.pump;
        py.detach(|| pump.sync());
    }

    /// The end: flush, fsync, write the final sidecar, close the file.
    fn close(&mut self, py: Python<'_>) {
        let pump = &mut self.pump;
        py.detach(|| pump.close());
    }

    /// Write the sidecar now (or only when the notify interval has passed). True when it was written.
    #[pyo3(signature = (force=false))]
    fn notify(&mut self, force: bool) -> bool {
        self.pump.notify(force)
    }

    /// True once after the sidecar was replaced (the caller then runs its ingester callback).
    fn take_notified(&mut self) -> bool {
        self.pump.take_notified()
    }

    /// Test hook: the next N writes fail with an OS error (the lines stay pending and are retried in order).
    fn inject_write_failures(&mut self, count: u32) {
        self.pump.inject_write_failures(count);
    }

    #[getter]
    fn writer<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let c = self.pump.counters();
        let d = PyDict::new(py);
        d.set_item("lines", c.lines)?;
        d.set_item("bytes", c.bytes)?;
        d.set_item("write_failed", c.write_failed)?;
        d.set_item("retried_bytes", 0)?;
        d.set_item("refused_after_full", c.refused_after_full)?;
        d.set_item("artifacts", c.artifacts)?;
        d.set_item("artifact_failed", c.artifact_failed)?;
        d.set_item("syncs", self.pump.syncs())?;
        Ok(d)
    }

    #[getter]
    fn pending_bytes(&self) -> usize {
        self.pump.pending_bytes()
    }

    #[getter]
    fn full(&self) -> bool {
        self.pump.full()
    }

    /// The writer's errors since the last call (the last few), for the caller's health report.
    fn take_errors(&mut self) -> Vec<String> {
        self.pump.take_errors()
    }

    #[getter]
    fn head(&self) -> String {
        self.pump.encoder().chain.head.clone()
    }

    #[getter]
    fn count(&self) -> u64 {
        self.pump.encoder().chain.n
    }

    #[getter]
    fn source_seq(&self) -> u64 {
        self.pump.encoder().source_seq
    }

    #[getter]
    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in &self.pump.encoder().stats {
            d.set_item(k, v)?;
        }
        Ok(d)
    }

    fn site_hits<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in &self.pump.encoder().hits {
            d.set_item(*k, *v)?;
        }
        Ok(d)
    }

    /// Encode a control event without appending it (the encoder's own method, for callers that frame their own lines).
    #[pyo3(signature = (kind, t_ns, payload, tid=None, skip=0))]
    fn encode_event<'py>(
        &mut self,
        py: Python<'py>,
        kind: &str,
        t_ns: u64,
        payload: &Bound<'py, PyAny>,
        tid: Option<u32>,
        skip: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let value: Value = super::py_to_value(payload)?;
        let line = self
            .pump
            .encoder_mut()
            .control_event(kind, t_ns, tid, value, skip)
            .map_err(super::err)?;
        Ok(PyBytes::new(py, &line))
    }
}
