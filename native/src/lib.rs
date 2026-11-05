//! `hydralysis._native`: the one Python extension of Hydralysis. Every function has a Python twin that gives the same results
//! (`HYDRALYSIS_IMPL=python` runs those); tests/test_native.py compares the two for `frame_lines`. The trace helpers are in
//! `trace.rs` (twin: `hydralysis.trace_wire`). Two crates keep their own namespace as submodules: `rs` (hy-py, the storage
//! layer) and `rt` (hy-rt-py, the runtime session and decode).

use pyo3::prelude::*;

mod engine;
#[cfg(windows)]
mod launcher;
mod hyapi;
mod pe;
mod session;
mod static_plane;
mod trace;
mod views;
use pyo3::types::PyBytes;

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_value(byte: u8) -> Option<u32> {
    HEX.iter().position(|&h| h == byte).map(|p| p as u32)
}

/// The CRC frame check of `durable._parse` without the JSON decode: `crc-hex8 SP body`, lowercase hex, CRC-32 (IEEE)
/// of the body equal to the header.
fn frame_ok(line: &[u8]) -> bool {
    if line.len() < 10 || line[8] != b' ' {
        return false;
    }
    let mut want: u32 = 0;
    for &byte in &line[..8] {
        match hex_value(byte) {
            Some(v) => want = (want << 4) | v,
            None => return false,
        }
    }
    crc32fast::hash(&line[9..]) == want
}

/// Every complete (LF-terminated) line of DATA from byte START: `(start, end, crc_ok)` with END the offset of its LF.
/// The caller decodes the JSON of the lines whose frame is valid.
#[pyfunction]
fn frame_lines(data: &Bound<'_, PyBytes>, start: usize) -> Vec<(usize, usize, bool)> {
    let bytes = data.as_bytes();
    let mut out = Vec::new();
    let mut cursor = start.min(bytes.len());
    while let Some(found) = memchr::memchr(b'\n', &bytes[cursor..]) {
        let end = cursor + found;
        out.push((cursor, end, frame_ok(&bytes[cursor..end])));
        cursor = end + 1;
    }
    out
}

/// Create the submodule NAME of the extension and fill it with REGISTER.
fn submodule(
    module: &Bound<'_, PyModule>,
    name: &str,
    register: fn(&Bound<'_, PyModule>) -> PyResult<()>,
) -> PyResult<()> {
    let child = PyModule::new(module.py(), name)?;
    register(&child)?;
    module.add_submodule(&child)
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(frame_lines, module)?)?;
    trace::register(module)?;
    engine::register(module)?;
    #[cfg(windows)]
    launcher::register(module)?;
    hyapi::register(module)?;
    pe::register(module)?;
    session::register(module)?;
    views::register(module)?;
    static_plane::register(module)?;
    submodule(module, "rs", hy_py::register)?;
    submodule(module, "rt", hy_rt_py::register)?;
    module.add("ABI", "abi3-py313")?;
    // What `hydralysis._mode` compares with the package version before it uses this file.
    module.add("STAMP", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
