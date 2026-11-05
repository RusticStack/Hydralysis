//! `trace.shape` over the Python objects themselves: `hydralysis.trace._shape_py`, step for step, with nothing copied out of
//! Python. The answer shares its values with the reply, as the Python's does; only the dicts and lists it changes are new.
//! The size of the reply is summed by walking it, where the Python writes it out as JSON text each time it asks.
//!
//! A value `json.dumps` would write in a way this does not model (an integer beyond 64 bits, a tuple, a subclass, NaN, a
//! key that is not text, a lone surrogate, nesting past [`MAX_DEPTH`]) is a `TraceFallback`. The reply is never changed, so the
//! Python then answers from the same input.

use super::port::{fallback, or_fallback};
use hy_trace::pyfmt::{float_repr, json_string_len};
use hy_trace::shape::{
    is_event_id, ID_KEYS, ID_LISTS, LIST_KEYS, MAX_CITATIONS, MAX_REPLY_BYTES, NESTED,
};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString};
use std::collections::HashSet;

/// Deeper replies go to the Python, whose encoder has its own recursion limit to answer with.
const MAX_DEPTH: usize = 200;

/// `len(json.dumps(value, ensure_ascii=True, separators=(",", ":")))`.
fn size(value: &Bound<'_, PyAny>, depth: usize) -> PyResult<usize> {
    if depth > MAX_DEPTH {
        return Err(fallback("a reply nested too deeply"));
    }
    if let Ok(text) = value.cast_exact::<PyString>() {
        return Ok(json_string_len(or_fallback(text.to_str())?));
    }
    if value.is_exact_instance_of::<PyInt>() {
        if let Ok(n) = value.extract::<i64>() {
            return Ok(digits(n.unsigned_abs()) + usize::from(n < 0));
        }
        return Err(fallback("an integer beyond 64 bits"));
    }
    if let Ok(dict) = value.cast_exact::<PyDict>() {
        let mut total = 2 + dict.len().saturating_sub(1);
        for (key, item) in dict.iter() {
            let key = key
                .cast_exact::<PyString>()
                .map_err(|_| fallback("a key that is not text"))?;
            total += json_string_len(or_fallback(key.to_str())?) + 1 + size(&item, depth + 1)?;
        }
        return Ok(total);
    }
    if let Ok(list) = value.cast_exact::<PyList>() {
        return list_size(list, depth);
    }
    if value.is_none() {
        return Ok(4);
    }
    if let Ok(flag) = value.cast_exact::<PyBool>() {
        return Ok(if flag.is_true() { 4 } else { 5 });
    }
    if value.is_exact_instance_of::<PyFloat>() {
        let number: f64 = value.extract()?;
        if !number.is_finite() {
            return Err(fallback("a float that is not finite"));
        }
        return Ok(float_repr(number).len());
    }
    Err(fallback("not plain JSON"))
}

fn list_size(list: &Bound<'_, PyList>, depth: usize) -> PyResult<usize> {
    let mut total = 2 + list.len().saturating_sub(1);
    for item in list.iter() {
        total += size(&item, depth + 1)?;
    }
    Ok(total)
}

fn digits(magnitude: u64) -> usize {
    magnitude.checked_ilog10().map_or(1, |log| log as usize + 1)
}

/// `_collect_ids`.
fn collect<'py>(
    value: &Bound<'py, PyAny>,
    found: &mut Vec<Bound<'py, PyString>>,
    depth: usize,
) -> PyResult<()> {
    if depth > 5 || found.len() >= MAX_CITATIONS * 4 {
        return Ok(());
    }
    if let Ok(dict) = value.cast_exact::<PyDict>() {
        for (key, item) in dict.iter() {
            let key = key
                .cast_exact::<PyString>()
                .map_err(|_| fallback("a key that is not text"))?;
            let name = or_fallback(key.to_str())?;
            if ID_KEYS.contains(&name) && item.is_instance_of::<PyString>() {
                found.push(exact_text(item)?);
            } else if ID_LISTS.contains(&name) && item.is_instance_of::<PyList>() {
                for entry in exact_list(&item)?.iter() {
                    if entry.is_instance_of::<PyString>() {
                        found.push(exact_text(entry)?);
                    } else if entry.is_instance_of::<PyDict>() {
                        collect(&entry, found, depth + 1)?;
                    }
                }
            } else {
                collect(&item, found, depth + 1)?;
            }
        }
    } else if let Ok(list) = value.cast_exact::<PyList>() {
        for item in list.iter() {
            collect(&item, found, depth + 1)?;
        }
    } else if value.is_instance_of::<PyDict>() || value.is_instance_of::<PyList>() {
        return Err(fallback("a subclass of dict or list"));
    }
    Ok(())
}

fn exact_text(value: Bound<'_, PyAny>) -> PyResult<Bound<'_, PyString>> {
    value
        .cast_into_exact::<PyString>()
        .map_err(|_| fallback("a subclass of str"))
}

fn exact_list<'a, 'py>(value: &'a Bound<'py, PyAny>) -> PyResult<&'a Bound<'py, PyList>> {
    value
        .cast_exact::<PyList>()
        .map_err(|_| fallback("a subclass of list"))
}

/// `value` when it is a dict; a dict subclass is the Python's.
fn as_dict<'py>(value: Option<Bound<'py, PyAny>>) -> PyResult<Option<Bound<'py, PyDict>>> {
    match value {
        Some(value) if value.is_instance_of::<PyDict>() => value
            .cast_into_exact::<PyDict>()
            .map(Some)
            .map_err(|_| fallback("a subclass of dict")),
        _ => Ok(None),
    }
}

/// `value` when it is a list; a list subclass is the Python's.
fn as_list<'py>(value: Option<Bound<'py, PyAny>>) -> PyResult<Option<Bound<'py, PyList>>> {
    match value {
        Some(value) if value.is_instance_of::<PyList>() => value
            .cast_into_exact::<PyList>()
            .map(Some)
            .map_err(|_| fallback("a subclass of list")),
        _ => Ok(None),
    }
}

/// The holders of lists in OUT: the reply, then each nested member that is a dict, with the prefix of their labels.
fn holders<'py>(out: &Bound<'py, PyDict>) -> PyResult<Vec<(Bound<'py, PyDict>, &'static str)>> {
    let mut found = vec![(out.clone(), "")];
    for key in NESTED {
        if let Some(inner) = as_dict(out.get_item(key)?)? {
            found.push((inner, key));
        }
    }
    Ok(found)
}

fn label(nested: &str, key: &str) -> String {
    if nested.is_empty() {
        key.to_owned()
    } else {
        format!("{nested}.{key}")
    }
}

/// The list a reply over its size gives up half of next.
struct Largest<'py> {
    bytes: usize,
    name: String,
    holder: Bound<'py, PyDict>,
    key: &'static str,
    list: Bound<'py, PyList>,
}

/// `shape(reply, session=, command=, limit=, requested_revision=)`.
pub fn shape<'py>(
    py: Python<'py>,
    reply: &Bound<'py, PyAny>,
    session: Option<&str>,
    command: &str,
    limit: usize,
    requested_revision: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyDict>> {
    let none = py.None().into_bound(py);
    let out = match as_dict(Some(reply.clone()))? {
        Some(dict) => dict.copy()?,
        None => {
            let wrapped = PyDict::new(py);
            wrapped.set_item("result", reply)?;
            wrapped
        }
    };
    let truncated = PyDict::new(py);
    for key in NESTED {
        if let Some(inner) = as_dict(out.get_item(key)?)? {
            out.set_item(key, inner.copy()?)?;
        }
    }
    for (holder, nested) in holders(&out)? {
        for key in LIST_KEYS {
            let Some(list) = as_list(holder.get_item(key)?)?.filter(|list| list.len() > limit)
            else {
                continue;
            };
            truncated.set_item(label(nested, key), list.len() - limit)?;
            holder.set_item(key, list.get_slice(0, limit))?;
        }
    }
    let coverage = as_dict(out.get_item("coverage")?)?;
    let gaps = match coverage.as_ref().filter(|map| !map.is_empty()) {
        Some(map) => match map.get_item("gaps")? {
            Some(gaps) => Some(gaps),
            None => out.get_item("gaps")?,
        },
        None => out.get_item("gaps")?,
    };
    let gaps = as_list(gaps)?;
    let mut reported = coverage.is_some() || gaps.is_some();
    let nested_gaps = match as_dict(out.get_item("diff")?)? {
        Some(diff) if diff.contains("gaps_a")? => Some(diff),
        _ => None,
    };
    if nested_gaps.is_some() {
        reported = true;
    }
    let mut gaps = gaps.unwrap_or_else(|| PyList::empty(py));
    if gaps.len() > limit {
        truncated.set_item("gaps", gaps.len() - limit)?;
        gaps = gaps.get_slice(0, limit);
    }
    let revision = match out.get_item("revision")? {
        Some(value) => value,
        None => requested_revision.cloned().unwrap_or_else(|| none.clone()),
    };
    let fresh = PyDict::new(py);
    fresh.set_item("revision", &revision)?;
    fresh.set_item("gaps", gaps)?;
    fresh.set_item("reported", reported)?;
    if let Some(diff) = &nested_gaps {
        for key in ["gaps_a", "gaps_b", "revision_a", "revision_b"] {
            fresh.set_item(key, diff.get_item(key)?.unwrap_or_else(|| none.clone()))?;
        }
    }
    out.set_item("coverage", &fresh)?;
    for key in ["coverage_revision", "gaps"] {
        if out.contains(key)? {
            out.del_item(key)?;
        }
    }
    if !reported {
        fresh.set_item(
            "note",
            "the engine reported no coverage for this answer; absence of events is not evidence of absence",
        )?;
    }
    if let Some(map) = coverage.as_ref().filter(|map| !map.is_empty()) {
        for (key, value) in map.iter() {
            if !key.eq("revision")? && !key.eq("gaps")? {
                fresh.set_item(key, value)?;
            }
        }
    }
    let mut ids = Vec::new();
    collect(out.as_any(), &mut ids, 0)?;
    let mut seen: HashSet<&str> = HashSet::with_capacity(ids.len());
    let mut unique: Vec<&Bound<'py, PyString>> = Vec::with_capacity(ids.len());
    for id in &ids {
        let text = or_fallback(id.to_str())?;
        if is_event_id(text) && seen.insert(text) {
            unique.push(id);
        }
    }
    if let Some(session) = session {
        let citations = PyList::empty(py);
        for id in unique.iter().take(MAX_CITATIONS) {
            let citation = PyDict::new(py);
            citation.set_item("session", session)?;
            citation.set_item("event_id", *id)?;
            citation.set_item("revision", &revision)?;
            citations.append(citation)?;
        }
        out.set_item("citations", citations)?;
    }
    if unique.len() > MAX_CITATIONS {
        truncated.set_item("citations", unique.len() - MAX_CITATIONS)?;
    }
    out.set_item("revision", &revision)?;
    let mut total = size(out.as_any(), 0)?;
    while total > MAX_REPLY_BYTES {
        let mut best: Option<Largest<'py>> = None;
        for (holder, nested) in holders(&out)? {
            for key in LIST_KEYS {
                let Some(list) = as_list(holder.get_item(key)?)? else {
                    continue;
                };
                if list.len() <= 1 {
                    continue;
                }
                let bytes = list_size(&list, 1)?;
                let name = label(nested, key);
                if best
                    .as_ref()
                    .is_none_or(|current| (bytes, &name) > (current.bytes, &current.name))
                {
                    best = Some(Largest {
                        bytes,
                        name,
                        holder: holder.clone(),
                        key,
                        list,
                    });
                }
            }
        }
        let Some(Largest {
            name,
            holder,
            key,
            list,
            ..
        }) = best
        else {
            break;
        };
        let keep = (list.len() / 2).max(1);
        let before = match truncated.get_item(&name)? {
            Some(count) => count.extract::<usize>()?,
            None => 0,
        };
        truncated.set_item(&name, before + list.len() - keep)?;
        holder.set_item(key, list.get_slice(0, keep))?;
        total = size(out.as_any(), 0)?;
    }
    let out = if total > MAX_REPLY_BYTES {
        let cut = PyDict::new(py);
        cut.set_item("error", "reply_too_large")?;
        cut.set_item(
            "message",
            format!(
                "the engine's answer to {command} does not fit {MAX_REPLY_BYTES} bytes even cut to its heads; narrow the filter"
            ),
        )?;
        cut.set_item("revision", &revision)?;
        truncated.set_item("reply", 1)?;
        cut
    } else {
        out
    };
    let complete = truncated.is_empty();
    let bounds = PyDict::new(py);
    bounds.set_item("limit", limit)?;
    bounds.set_item("max_reply_bytes", MAX_REPLY_BYTES)?;
    bounds.set_item("truncated", truncated)?;
    bounds.set_item("complete", complete)?;
    out.set_item("bounds", bounds)?;
    Ok(out)
}
