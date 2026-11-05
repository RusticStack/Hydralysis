/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
//! JSON as the launcher sees it: objects keep their order, and values print as `json.dumps` and
//! `repr` print them.
//!
//! `serde_json::Value` cannot carry this: its `Map` is sorted, or insertion-ordered when another
//! crate in the build turns on `preserve_order`. The launcher's output depends on the order: the
//! `engine` object's flags come out in the order of `config.json`, and `config`, `status` and
//! `ensure` print objects as they were read.

use std::fmt::{self, Write as _};

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::json::{python_float, write_string};

/// One JSON value with ordered objects.
#[derive(Debug, Clone, PartialEq, Default)]
#[non_exhaustive]
pub enum PyValue {
    /// `null`, Python's `None`.
    #[default]
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer.
    Int(i128),
    /// A float.
    Float(f64),
    /// A string.
    Str(String),
    /// An array.
    List(Vec<PyValue>),
    /// An object.
    Dict(Dict),
}

/// An object in insertion order. Replacing a key keeps its position, as a Python `dict` does.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Dict(Vec<(String, PyValue)>);

impl Dict {
    /// An empty object.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The value of `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&PyValue> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Sets `key`, in place when it exists and last otherwise.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<PyValue>) {
        let key = key.into();
        let value = value.into();
        match self.0.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => self.0.push((key, value)),
        }
    }

    /// Removes `key`.
    pub fn remove(&mut self, key: &str) -> Option<PyValue> {
        let at = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.remove(at).1)
    }

    /// The entries, in order.
    pub fn iter(&self) -> std::slice::Iter<'_, (String, PyValue)> {
        self.0.iter()
    }

    /// Whether it has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The keys, in order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }
}

impl<'a> IntoIterator for &'a Dict {
    type Item = &'a (String, PyValue);
    type IntoIter = std::slice::Iter<'a, (String, PyValue)>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl From<bool> for PyValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}
impl From<i64> for PyValue {
    fn from(v: i64) -> Self {
        Self::Int(i128::from(v))
    }
}
impl From<u64> for PyValue {
    fn from(v: u64) -> Self {
        Self::Int(i128::from(v))
    }
}
impl From<i32> for PyValue {
    fn from(v: i32) -> Self {
        Self::Int(i128::from(v))
    }
}
impl From<usize> for PyValue {
    fn from(v: usize) -> Self {
        Self::Int(i128::try_from(v).unwrap_or(i128::MAX))
    }
}
impl From<f64> for PyValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}
impl From<&str> for PyValue {
    fn from(v: &str) -> Self {
        Self::Str(v.to_owned())
    }
}
impl From<String> for PyValue {
    fn from(v: String) -> Self {
        Self::Str(v)
    }
}
impl From<Dict> for PyValue {
    fn from(v: Dict) -> Self {
        Self::Dict(v)
    }
}
impl From<Vec<PyValue>> for PyValue {
    fn from(v: Vec<PyValue>) -> Self {
        Self::List(v)
    }
}
impl<T: Into<PyValue>> From<Option<T>> for PyValue {
    fn from(v: Option<T>) -> Self {
        v.map_or(Self::Null, Into::into)
    }
}

impl<'de> Deserialize<'de> for PyValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(PyVisitor)
    }
}

struct PyVisitor;

impl<'de> Visitor<'de> for PyVisitor {
    type Value = PyValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<PyValue, E> {
        Ok(PyValue::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<PyValue, E> {
        Ok(PyValue::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<PyValue, E> {
        Ok(PyValue::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> Result<PyValue, E> {
        Ok(PyValue::Float(v))
    }
    fn visit_str<E>(self, v: &str) -> Result<PyValue, E> {
        Ok(PyValue::from(v))
    }
    fn visit_string<E>(self, v: String) -> Result<PyValue, E> {
        Ok(PyValue::Str(v))
    }
    fn visit_unit<E>(self) -> Result<PyValue, E> {
        Ok(PyValue::Null)
    }
    fn visit_none<E>(self) -> Result<PyValue, E> {
        Ok(PyValue::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<PyValue, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element()? {
            out.push(v);
        }
        Ok(PyValue::List(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<PyValue, A::Error> {
        let mut out = Dict::new();
        while let Some((k, v)) = map.next_entry::<String, PyValue>()? {
            out.insert(k, v);
        }
        Ok(PyValue::Dict(out))
    }
}

/// Parses JSON text; `json.loads` with ordered objects.
///
/// # Errors
/// When the text is not one JSON value.
pub fn loads(text: &str) -> Result<PyValue, serde_json::Error> {
    serde_json::from_str(text)
}

impl PyValue {
    /// `json.dumps(self)`, or `json.dumps(self, indent=n)`.
    #[must_use]
    pub fn dumps(&self, indent: Option<usize>) -> String {
        let mut out = String::new();
        self.write_json(&mut out, indent, 0);
        out
    }

    fn write_json(&self, out: &mut String, indent: Option<usize>, depth: usize) {
        let newline = |out: &mut String, depth: usize| {
            if let Some(n) = indent {
                out.push('\n');
                out.extend(std::iter::repeat_n(' ', n * depth));
            }
        };
        let separator = if indent.is_some() { "," } else { ", " };
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(v) => out.push_str(&v.to_string()),
            Self::Float(v) => out.push_str(&python_float(*v)),
            Self::Str(s) => write_string(out, s),
            Self::List(items) if items.is_empty() => out.push_str("[]"),
            Self::List(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(separator);
                    }
                    newline(out, depth + 1);
                    item.write_json(out, indent, depth + 1);
                }
                newline(out, depth);
                out.push(']');
            }
            Self::Dict(d) if d.is_empty() => out.push_str("{}"),
            Self::Dict(d) => {
                out.push('{');
                for (i, (k, v)) in d.iter().enumerate() {
                    if i > 0 {
                        out.push_str(separator);
                    }
                    newline(out, depth + 1);
                    write_string(out, k);
                    out.push_str(": ");
                    v.write_json(out, indent, depth + 1);
                }
                newline(out, depth);
                out.push('}');
            }
        }
    }

    /// Python's `repr(self)`.
    #[must_use]
    pub fn repr(&self) -> String {
        match self {
            Self::Null => "None".to_owned(),
            Self::Bool(true) => "True".to_owned(),
            Self::Bool(false) => "False".to_owned(),
            Self::Int(v) => v.to_string(),
            Self::Float(v) => float_repr(*v),
            Self::Str(s) => repr_str(s),
            Self::List(items) => {
                let parts: Vec<String> = items.iter().map(Self::repr).collect();
                format!("[{}]", parts.join(", "))
            }
            Self::Dict(d) => {
                let parts: Vec<String> = d
                    .iter()
                    .map(|(k, v)| format!("{}: {}", repr_str(k), v.repr()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }

    /// Python's `str(self)`: a string as it is, anything else as its `repr`.
    #[must_use]
    pub fn py_str(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            other => other.repr(),
        }
    }

    /// Python's `bool(self)`.
    #[must_use]
    pub fn truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(v) => *v,
            Self::Int(v) => *v != 0,
            Self::Float(v) => *v != 0.0,
            Self::Str(s) => !s.is_empty(),
            Self::List(l) => !l.is_empty(),
            Self::Dict(d) => !d.is_empty(),
        }
    }

    /// Python's `int(self)`.
    ///
    /// # Errors
    /// The text of the `ValueError` or `TypeError` Python raises.
    pub fn py_int(&self) -> Result<i64, String> {
        match self {
            Self::Bool(v) => Ok(i64::from(*v)),
            Self::Int(v) => i64::try_from(*v).map_err(|_| format!("{v} is too large")),
            Self::Float(v) if v.is_finite() => format!("{:.0}", v.trunc())
                .parse()
                .map_err(|_| format!("{v} is too large")),
            Self::Str(s) => s
                .trim()
                .parse()
                .map_err(|_| format!("invalid literal for int() with base 10: {}", repr_str(s))),
            other => Err(format!(
                "int() argument must be a string or a number, not {}",
                other.repr()
            )),
        }
    }

    /// The text when this is a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The object when this is one.
    #[must_use]
    pub fn as_dict(&self) -> Option<&Dict> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    /// As a `serde_json::Value`, for the session API (the order may be lost there).
    #[must_use]
    pub fn to_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(v) => Value::Bool(*v),
            Self::Int(v) => i64::try_from(*v).map_or_else(
                |_| u64::try_from(*v).map_or(Value::Null, Value::from),
                Value::from,
            ),
            Self::Float(v) => serde_json::Number::from_f64(*v).map_or(Value::Null, Value::Number),
            Self::Str(s) => Value::String(s.clone()),
            Self::List(l) => Value::Array(l.iter().map(Self::to_value).collect()),
            Self::Dict(d) => Value::Object(
                d.iter()
                    .map(|(k, v)| (k.clone(), v.to_value()))
                    .collect::<serde_json::Map<_, _>>(),
            ),
        }
    }

    /// From a `serde_json::Value`, in that value's map order.
    #[must_use]
    pub fn from_value(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(v) => Self::Bool(*v),
            Value::Number(n) => n
                .as_i64()
                .map(Self::from)
                .or_else(|| n.as_u64().map(Self::from))
                .unwrap_or_else(|| Self::Float(n.as_f64().unwrap_or(f64::NAN))),
            Value::String(s) => Self::Str(s.clone()),
            Value::Array(l) => Self::List(l.iter().map(Self::from_value).collect()),
            Value::Object(m) => {
                let mut d = Dict::new();
                for (k, v) in m {
                    d.insert(k.clone(), Self::from_value(v));
                }
                Self::Dict(d)
            }
        }
    }
}

/// Python's `repr` of a float (`inf`, `nan` where JSON would say `Infinity`, `NaN`).
fn float_repr(v: f64) -> String {
    if v.is_nan() {
        "nan".to_owned()
    } else if v.is_infinite() {
        if v > 0.0 { "inf" } else { "-inf" }.to_owned()
    } else {
        python_float(v)
    }
}

/// Python's `repr` of a string.
#[must_use]
pub fn repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if u32::from(c) < 0x20 || u32::from(c) == 0x7f => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_keep_their_order_and_a_replaced_key_its_place() {
        let v = loads(r#"{"z": 1, "a": {"y": [1, 2.5, null], "b": true}, "z": 2}"#).unwrap();
        assert_eq!(
            v.dumps(None),
            r#"{"z": 2, "a": {"y": [1, 2.5, null], "b": true}}"#
        );
    }

    #[test]
    fn indent_is_python_indent() {
        let v = loads(r#"{"a": [1, {"b": []}], "c": {}}"#).unwrap();
        assert_eq!(
            v.dumps(Some(1)),
            "{\n \"a\": [\n  1,\n  {\n   \"b\": []\n  }\n ],\n \"c\": {}\n}"
        );
    }

    #[test]
    fn repr_is_python_repr() {
        let v = loads(r#"{"a": null, "b": true, "c": "it's", "d": 1.0, "e": ["x\ny"]}"#).unwrap();
        assert_eq!(
            v.repr(),
            r#"{'a': None, 'b': True, 'c': "it's", 'd': 1.0, 'e': ['x\ny']}"#
        );
    }

    #[test]
    fn int_and_truth_follow_python() {
        assert_eq!(PyValue::from("7").py_int(), Ok(7));
        assert_eq!(PyValue::Float(3.9).py_int(), Ok(3));
        assert_eq!(PyValue::Bool(true).py_int(), Ok(1));
        assert!(PyValue::from("x").py_int().is_err());
        assert!(PyValue::Null.py_int().is_err());
        assert!(!PyValue::from("").truthy());
        assert!(!PyValue::List(vec![]).truthy());
        assert!(PyValue::from("0").truthy());
    }
}
