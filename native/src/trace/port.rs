//! Shared pieces of the bindings of `hy-trace`: the two exceptions the Python wrappers understand and the conversion
//! between Python objects and `serde_json::Value`.
//!
//! * `TraceFallback` means "this input has a shape the port does not model": the wrapper runs the Python implementation,
//!   which stays the specification and raises or answers as it always did.
//! * `TraceHashError(code, message)` is the Python `HashError`.
//!
//! The conversion is strict on purpose. Python's loose typing (a float that equals an int, a tuple for a list, a dict key
//! that is not text, an integer beyond 64 bits) is not modelled, so anything outside the plain JSON shapes is a
//! `TraceFallback` and never a silently different answer.

use hy_trace::reports::{Key, Out};
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use serde_json::{Map, Number, Value};
use std::borrow::Cow;
use std::collections::HashMap;

pyo3::create_exception!(hydralysis._native, TraceFallback, PyException);
pyo3::create_exception!(hydralysis._native, TraceHashError, PyException);

pub fn fallback(message: impl Into<String>) -> PyErr {
    TraceFallback::new_err(message.into())
}

/// A `hy_trace::Error` as the Python exception that stands for it.
pub fn map_error(error: hy_trace::Error) -> PyErr {
    match error {
        hy_trace::Error::Hash { code, message } => TraceHashError::new_err((code, message)),
        hy_trace::Error::Unsupported(message) => fallback(message),
        hy_trace::Error::Encode {
            encoding,
            text,
            position,
        } => Python::attach(|py| {
            let args = (
                encoding,
                text,
                position,
                position + 1,
                "character not representable",
            );
            match py
                .get_type::<pyo3::exceptions::PyUnicodeEncodeError>()
                .call1(args)
            {
                Ok(value) => PyErr::from_value(value),
                Err(error) => error,
            }
        }),
    }
}

/// Any extraction failure (a lone surrogate, an integer beyond 64 bits, a wrong type) is a fallback, not an answer.
pub fn or_fallback<T>(result: PyResult<T>) -> PyResult<T> {
    result.map_err(|error| fallback(format!("not modelled: {error}")))
}

/// A Python object as a JSON value; anything that is not plain JSON is a `TraceFallback`. A tuple becomes an array.
pub fn to_value(obj: &Bound<'_, PyAny>) -> PyResult<Value> {
    convert(obj, true)
}

/// As [`to_value`], but a tuple is a `TraceFallback` too: for answers that hand the input's own values back, where a list
/// in place of a tuple would be a visible change.
pub fn to_value_exact(obj: &Bound<'_, PyAny>) -> PyResult<Value> {
    convert(obj, false)
}

fn convert(obj: &Bound<'_, PyAny>, tuples: bool) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    if let Ok(flag) = obj.cast::<PyBool>() {
        return Ok(Value::Bool(flag.is_true()));
    }
    if obj.is_instance_of::<PyInt>() {
        if let Ok(v) = obj.extract::<i64>() {
            return Ok(Value::from(v));
        }
        if let Ok(v) = obj.extract::<u64>() {
            return Ok(Value::from(v));
        }
        return Err(fallback("integer beyond 64 bits"));
    }
    if obj.is_instance_of::<PyFloat>() {
        let v: f64 = obj.extract()?;
        return Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| fallback("non-finite float"));
    }
    if let Ok(text) = obj.cast::<PyString>() {
        return Ok(Value::String(or_fallback(
            text.to_str().map(str::to_owned),
        )?));
    }
    if let Ok(list) = obj.cast::<PyList>() {
        return list
            .iter()
            .map(|item| convert(&item, tuples))
            .collect::<PyResult<Vec<_>>>()
            .map(Value::Array);
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        if !tuples {
            return Err(fallback("a tuple"));
        }
        // A tuple is kept as an array; the reports only ever compare it with another such value.
        return tuple
            .iter()
            .map(|item| convert(&item, tuples))
            .collect::<PyResult<Vec<_>>>()
            .map(Value::Array);
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = Map::with_capacity(dict.len());
        for (key, value) in dict.iter() {
            let key = key
                .cast::<PyString>()
                .map_err(|_| fallback("a key that is not text"))?;
            map.insert(
                or_fallback(key.to_str().map(str::to_owned))?,
                convert(&value, tuples)?,
            );
        }
        return Ok(Value::Object(map));
    }
    Err(fallback(format!(
        "not plain JSON: {}",
        obj.get_type().name()?
    )))
}

/// A JSON value as Python objects (dicts keep their order).
pub fn from_value<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    build(py, value, &mut Shared::default())
}

/// [`from_value`] that frees the tree as it goes, so that a large answer is not held twice at its peak.
pub fn into_python<'py>(py: Python<'py>, value: Value) -> PyResult<Bound<'py, PyAny>> {
    build_owned(py, value, &mut SharedOwned::default())
}

/// How many distinct text values one conversion shares: a report repeats a few (sites, phases, verdicts) many times, and its
/// unique ones (event ids) must not grow a table as large as the answer.
const SHARED_VALUES: usize = 4096;

/// The text objects of one conversion. Python's dicts of one shape share their key objects and a report repeats its values;
/// giving each its own object would cost the memory, and the time, of one string per entry.
#[derive(Default)]
struct Shared<'v, 'py> {
    keys: HashMap<&'v str, Bound<'py, PyString>>,
    values: HashMap<&'v str, Bound<'py, PyString>>,
}

/// [`Shared`] for a conversion that consumes its tree: the tables take the strings they keep.
#[derive(Default)]
struct SharedOwned<'py> {
    keys: HashMap<String, Bound<'py, PyString>>,
    values: HashMap<String, Bound<'py, PyString>>,
}

/// A report tree as Python objects, freed as it goes.
pub fn out_into_python<'py>(py: Python<'py>, tree: Out<'_>) -> PyResult<Bound<'py, PyAny>> {
    build_out(py, tree, &mut Shared::default(), &mut HashMap::new())
}

/// A list of report trees as a Python list.
pub fn out_list_into_python<'py>(
    py: Python<'py>,
    trees: Vec<Out<'_>>,
) -> PyResult<Bound<'py, PyAny>> {
    build_out(
        py,
        Out::List(trees),
        &mut Shared::default(),
        &mut HashMap::new(),
    )
}

fn shared_text<'v, 'py>(
    py: Python<'py>,
    text: &'v str,
    shared: &mut Shared<'v, 'py>,
) -> Bound<'py, PyAny> {
    match shared.values.get(text) {
        Some(known) => known.clone().into_any(),
        None => {
            let made = PyString::new(py, text);
            if shared.values.len() < SHARED_VALUES {
                shared.values.insert(text, made.clone());
            }
            made.into_any()
        }
    }
}

fn build_out<'e, 'py>(
    py: Python<'py>,
    tree: Out<'e>,
    shared: &mut Shared<'e, 'py>,
    keys: &mut HashMap<&'static str, Bound<'py, PyString>>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(match tree {
        Out::Null => py.None().into_bound(py),
        Out::Bool(flag) => PyBool::new(py, flag).to_owned().into_any(),
        Out::Int(n) => n.into_pyobject(py)?.into_any(),
        Out::Text(Cow::Borrowed(text)) => shared_text(py, text, shared),
        Out::Text(Cow::Owned(text)) => PyString::new(py, &text).into_any(),
        Out::Value(Value::String(text)) => shared_text(py, text, shared),
        Out::Value(value) => build(py, value, shared)?,
        Out::Key(Key::Str(text)) => shared_text(py, text, shared),
        Out::Key(key) => from_value(py, &key.to_value())?,
        Out::Json(value) => into_python(py, *value)?,
        Out::List(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(build_out(py, item, shared, keys)?)?;
            }
            list.into_any()
        }
        Out::Object(fields) => {
            let dict = PyDict::new(py);
            for (key, item) in fields {
                let item = build_out(py, item, shared, keys)?;
                let key = keys.entry(key).or_insert_with(|| PyString::new(py, key));
                dict.set_item(&*key, item)?;
            }
            dict.into_any()
        }
    })
}

fn number<'py>(py: Python<'py>, number: &Number) -> PyResult<Bound<'py, PyAny>> {
    Ok(if let Some(v) = number.as_i64() {
        v.into_pyobject(py)?.into_any()
    } else if let Some(v) = number.as_u64() {
        v.into_pyobject(py)?.into_any()
    } else {
        number
            .as_f64()
            .unwrap_or(f64::NAN)
            .into_pyobject(py)?
            .into_any()
    })
}

fn build_owned<'py>(
    py: Python<'py>,
    value: Value,
    shared: &mut SharedOwned<'py>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(flag) => PyBool::new(py, flag).to_owned().into_any(),
        Value::Number(value) => number(py, &value)?,
        Value::String(text) => match shared.values.get(text.as_str()) {
            Some(known) => known.clone().into_any(),
            None => {
                let made = PyString::new(py, &text);
                if shared.values.len() < SHARED_VALUES {
                    shared.values.insert(text, made.clone());
                }
                made.into_any()
            }
        },
        Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(build_owned(py, item, shared)?)?;
            }
            list.into_any()
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (key, item) in map {
                let item = build_owned(py, item, shared)?;
                match shared.keys.get(key.as_str()) {
                    Some(known) => dict.set_item(known, item)?,
                    None => {
                        let made = PyString::new(py, &key);
                        dict.set_item(&made, item)?;
                        shared.keys.insert(key, made);
                    }
                }
            }
            dict.into_any()
        }
    })
}

fn build<'v, 'py>(
    py: Python<'py>,
    value: &'v Value,
    shared: &mut Shared<'v, 'py>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(flag) => PyBool::new(py, *flag).to_owned().into_any(),
        Value::Number(value) => number(py, value)?,
        Value::String(text) => match shared.values.get(text.as_str()) {
            Some(known) => known.clone().into_any(),
            None => {
                let made = PyString::new(py, text);
                if shared.values.len() < SHARED_VALUES {
                    shared.values.insert(text, made.clone());
                }
                made.into_any()
            }
        },
        Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(build(py, item, shared)?)?;
            }
            list.into_any()
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (key, item) in map {
                let item = build(py, item, shared)?;
                match shared.keys.get(key.as_str()) {
                    Some(known) => dict.set_item(known, item)?,
                    None => {
                        let made = PyString::new(py, key);
                        dict.set_item(&made, item)?;
                        shared.keys.insert(key, made);
                    }
                }
            }
            dict.into_any()
        }
    })
}
