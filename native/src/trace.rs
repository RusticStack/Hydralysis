//! The Python wrapper of the semantic trace's hot path: canonical JSON, keyed ids, the agent batch decoder and encoder. The
//! logic lives in `hy_trace::wire` (and the writer in `hy_trace::writer`); the pure-Python twin is `hydralysis.trace_wire`;
//! tests/test_trace_wire.py feeds both the same input and requires identical bytes.

use hy_trace::wire::{self, Site};
pub(crate) use hy_trace::wire::{canon_bytes, hex};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::Arc;

fn err(message: impl Into<String>) -> PyErr {
    PyValueError::new_err(message.into())
}

fn py_to_value(obj: &Bound<'_, PyAny>) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    if let Ok(b) = obj.cast::<pyo3::types::PyBool>() {
        return Ok(Value::Bool(b.is_true()));
    }
    if obj.cast::<pyo3::types::PyInt>().is_ok() {
        if let Ok(v) = obj.extract::<u64>() {
            return Ok(Value::from(v));
        }
        return obj
            .extract::<i64>()
            .map(Value::from)
            .map_err(|_| err("integer out of range"));
    }
    if obj.cast::<pyo3::types::PyFloat>().is_ok() {
        return Err(err("not canonical: floating point number"));
    }
    if let Ok(s) = obj.extract::<String>() {
        return Ok(Value::String(s));
    }
    if let Ok(list) = obj.cast::<PyList>() {
        return list
            .iter()
            .map(|item| py_to_value(&item))
            .collect::<PyResult<Vec<_>>>()
            .map(Value::Array);
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        return tuple
            .iter()
            .map(|item| py_to_value(&item))
            .collect::<PyResult<Vec<_>>>()
            .map(Value::Array);
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = Map::new();
        for (key, value) in dict.iter() {
            map.insert(key.str()?.to_string(), py_to_value(&value)?);
        }
        return Ok(Value::Object(map));
    }
    Err(err(format!("not canonical: {}", obj.get_type().name()?)))
}

/// The canonical bytes of a JSON value (the twin of `trace_wire.canon`).
#[pyfunction]
fn canon<'py>(py: Python<'py>, value: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    let v = py_to_value(value)?;
    Ok(PyBytes::new(py, &canon_bytes(&v).map_err(err)?))
}

/// HMAC-SHA256 of DATA under KEY, truncated to 128 bits, hex (the twin of `trace_wire.keyed_id`).
#[pyfunction]
fn keyed_id(key: &[u8], data: &[u8]) -> String {
    wire::keyed(key, data)
}

/// Decode a batch into `(header dict, [record dict])` (the twin of `trace_wire.decode_batch`).
#[pyfunction]
fn decode_batch<'py>(
    py: Python<'py>,
    data: &[u8],
) -> PyResult<(Bound<'py, PyDict>, Bound<'py, PyList>)> {
    let (h, records) = wire::decode(data).map_err(err)?;
    let header = PyDict::new(py);
    header.set_item("producer_gen", h.producer_gen)?;
    header.set_item("batch_seq", h.batch_seq)?;
    header.set_item("qpc", h.qpc)?;
    header.set_item("count", h.count)?;
    header.set_item("attempted", h.attempted)?;
    header.set_item("dropped", h.dropped)?;
    header.set_item("read_failed", h.read_failed)?;
    header.set_item("no_ring", h.no_ring)?;
    let list = PyList::empty(py);
    for r in records {
        let d = PyDict::new(py);
        d.set_item("kind", 1)?;
        d.set_item("stack", r.stack)?;
        d.set_item("flags", r.flags)?;
        d.set_item("site", r.site)?;
        d.set_item("ring", r.ring)?;
        d.set_item("qpc", r.qpc)?;
        d.set_item("tid", r.tid)?;
        d.set_item("ring_seq", r.ring_seq)?;
        d.set_item("ret_addr", r.ret_addr)?;
        d.set_item("qpc_end", r.qpc_end)?;
        d.set_item("retval", r.retval)?;
        d.set_item("last_error", r.last_error)?;
        d.set_item("args", r.args)?;
        d.set_item("buf", PyBytes::new(py, &r.buf))?;
        d.set_item("buf_addr", r.buf_addr)?;
        list.append(d)?;
    }
    Ok((header, list))
}

/// Turns agent batches into chained TRACE-1 events (the twin of `trace_wire.SegmentEncoder`).
#[pyclass]
struct SegmentEncoder {
    core: wire::SegmentEncoder,
}

fn dict_str<'py>(d: &Bound<'py, PyDict>, key: &str) -> PyResult<Option<String>> {
    match d.get_item(key)? {
        Some(v) if !v.is_none() => Ok(Some(v.extract()?)),
        _ => Ok(None),
    }
}

/// The site table of a Python `sites` dict and the core encoder over it (shared with `TracePump`).
#[allow(clippy::too_many_arguments)]
fn encoder_core(
    segment_id: &str,
    source_id: &str,
    producer_gen: u32,
    process_id: u32,
    sites: &Bound<'_, PyDict>,
    key: &[u8],
    qpc_freq: u64,
    payload_authorized: bool,
    max_payload: usize,
) -> PyResult<wire::SegmentEncoder> {
    if qpc_freq == 0 {
        return Err(err("qpc_freq must be positive"));
    }
    let mut table = HashMap::new();
    for (k, v) in sites.iter() {
        let d = v.cast::<PyDict>().map_err(|_| err("a site is a dict"))?;
        let id: u16 = k.extract()?;
        table.insert(
            id,
            Arc::new(Site {
                name: dict_str(d, "name")?.unwrap_or_default(),
                kind: dict_str(d, "kind")?.unwrap_or_else(|| "call".into()),
                module: dict_str(d, "module")?,
                va: match d.get_item("va")? {
                    Some(x) if !x.is_none() => x.extract()?,
                    _ => 0,
                },
                payload_mode: dict_str(d, "buf")?.as_deref() == Some("payload"),
                preview: match d.get_item("preview")? {
                    Some(x) if !x.is_none() => x.extract::<usize>()?,
                    _ => 0,
                },
                buf_arg: match d.get_item("buf_arg")? {
                    Some(x) if !x.is_none() => x.extract::<i64>()?,
                    _ => -1,
                },
                event: dict_str(d, "event")?,
                hook: dict_str(d, "hook")?,
                fields: match d.get_item("fields")? {
                    Some(x) if !x.is_none() => {
                        let mut v = Vec::new();
                        for item in x.try_iter()? {
                            let f = item?;
                            let f = f.cast::<PyDict>().map_err(|_| err("a field is a dict"))?;
                            v.push((
                                dict_str(f, "name")?.unwrap_or_default(),
                                dict_str(f, "type")?.unwrap_or_default(),
                                dict_str(f, "source")?.unwrap_or_default(),
                            ));
                        }
                        v
                    }
                    _ => Vec::new(),
                },
                consts: match d.get_item("const")? {
                    Some(x) if !x.is_none() => {
                        let table = x.cast::<PyDict>().map_err(|_| err("const is a dict"))?;
                        let mut v = Vec::new();
                        for (k, val) in table.iter() {
                            let name: String = k.extract()?;
                            let value = if let Ok(b) = val.extract::<bool>() {
                                Value::from(b)
                            } else if let Ok(n) = val.extract::<i64>() {
                                Value::from(n)
                            } else {
                                Value::from(val.extract::<String>()?)
                            };
                            v.push((name, value));
                        }
                        v.sort_by(|a, b| a.0.cmp(&b.0));
                        v
                    }
                    _ => Vec::new(),
                },
            }),
        );
    }
    wire::SegmentEncoder::new(
        segment_id,
        source_id,
        producer_gen,
        process_id,
        table,
        key,
        qpc_freq,
        payload_authorized,
        max_payload,
    )
    .map_err(err)
}

#[pymethods]
impl SegmentEncoder {
    #[new]
    #[pyo3(signature = (segment_id, source_id, producer_gen, process_id, sites, key, qpc_freq, payload_authorized=false, max_payload=4096))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        segment_id: &str,
        source_id: &str,
        producer_gen: u32,
        process_id: u32,
        sites: &Bound<'_, PyDict>,
        key: &[u8],
        qpc_freq: u64,
        payload_authorized: bool,
        max_payload: usize,
    ) -> PyResult<Self> {
        Ok(Self {
            core: encoder_core(
                segment_id,
                source_id,
                producer_gen,
                process_id,
                sites,
                key,
                qpc_freq,
                payload_authorized,
                max_payload,
            )?,
        })
    }

    #[getter]
    fn head(&self) -> String {
        self.core.chain.head.clone()
    }

    fn site_hits<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in &self.core.hits {
            d.set_item(*k, *v)?;
        }
        Ok(d)
    }

    #[getter]
    fn count(&self) -> u64 {
        self.core.chain.n
    }

    #[getter]
    fn source_seq(&self) -> u64 {
        self.core.source_seq
    }

    #[getter]
    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in &self.core.stats {
            d.set_item(k, v)?;
        }
        Ok(d)
    }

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
        let value = py_to_value(payload)?;
        let line = self
            .core
            .control_event(kind, t_ns, tid, value, skip)
            .map_err(err)?;
        Ok(PyBytes::new(py, &line))
    }

    fn encode_batch<'py>(
        &mut self,
        py: Python<'py>,
        data: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>, Bound<'py, PyDict>)> {
        let mut artifacts = std::collections::BTreeMap::new();
        let (lines, batch_seq, records) = self.core.encode(data, &mut artifacts).map_err(err)?;
        let art = PyDict::new(py);
        for (k, v) in artifacts {
            art.set_item(k, PyBytes::new(py, &v))?;
        }
        let info = PyDict::new(py);
        info.set_item("records", records)?;
        info.set_item("batch_seq", batch_seq)?;
        Ok((PyBytes::new(py, &lines), art, info))
    }

    #[pyo3(signature = (rings, t_ns, no_ring=0))]
    fn finalize<'py>(
        &mut self,
        py: Python<'py>,
        rings: &Bound<'py, PyList>,
        t_ns: u64,
        no_ring: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let rows = ring_rows(rings)?;
        let out = self.core.finalize_rows(rows, t_ns, no_ring).map_err(err)?;
        Ok(PyBytes::new(py, &out))
    }
}

/// The `(ring, attempted, dropped)` rows of a finalize call.
fn ring_rows(rings: &Bound<'_, PyList>) -> PyResult<Vec<(u16, u64, u64)>> {
    let mut rows: Vec<(u16, u64, u64)> = Vec::new();
    for row in rings.iter() {
        let d = row
            .cast::<PyDict>()
            .map_err(|_| err("a ring row is a dict"))?;
        let get = |k: &str| -> PyResult<u64> {
            Ok(d.get_item(k)?
                .map(|v| v.extract::<u64>())
                .transpose()?
                .unwrap_or(0))
        };
        rows.push((
            get("ring")?.try_into().map_err(|_| err("ring id"))?,
            get("attempted")?,
            get("dropped")?,
        ));
    }
    Ok(rows)
}

mod bindings;
mod hashes;
mod importer;
mod keys;
mod pairing;
mod port;
pub(crate) use port::to_value;
mod pump;
mod reports;
mod segment;
mod shape_py;
mod watchdog;

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<pump::TracePump>()?;
    module.add_function(wrap_pyfunction!(keys::annotate_events, module)?)?;
    module.add_function(wrap_pyfunction!(segment::scan_chain, module)?)?;
    module.add_function(wrap_pyfunction!(segment::verify_segment_file, module)?)?;
    module.add_function(wrap_pyfunction!(canon, module)?)?;
    module.add_function(wrap_pyfunction!(keyed_id, module)?)?;
    module.add_function(wrap_pyfunction!(decode_batch, module)?)?;
    module.add_class::<SegmentEncoder>()?;
    module.add(
        "TraceFallback",
        module.py().get_type::<port::TraceFallback>(),
    )?;
    module.add(
        "TraceHashError",
        module.py().get_type::<port::TraceHashError>(),
    )?;
    hashes::register(module)?;
    reports::register(module)?;
    pairing::register(module)?;
    bindings::register(module)?;
    watchdog::register(module)?;
    importer::register(module)?;
    Ok(())
}
