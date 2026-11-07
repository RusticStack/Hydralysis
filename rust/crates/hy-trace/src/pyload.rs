//! A line of an import file as Python's `json.loads` reads it, so the importer can word a damaged line as Python does.
//!
//! `serde_json` cannot hold what Python reads from some lines: `NaN` and `Infinity`, an integer past 64 bits, a string with
//! an unpaired surrogate escape. [`load`] keeps each as Python has it ([`Py`]), and [`canonical`] and the schema's
//! [`crate::schema::Schema::errors`] then judge the line as `trace_canon.canonical_bytes` and `trace_schema.errors` do. A
//! line that passes both holds nothing `serde_json` cannot hold, and [`Py::into_value`] gives it as a [`Value`].

use serde_json::{Map, Number, Value};
use std::cmp::Ordering;

/// Python reads at most this many digits into an `int` (`sys.get_int_max_str_digits()`).
const MAX_INT_DIGITS: usize = 4300;

/// Python's `RecursionError` depth for `json.loads` (as [`hy_core::pyjson::decode_error`] counts it).
const MAX_DEPTH: usize = 900;

/// A Python string: its text, and, when it holds an unpaired surrogate, its code points (the text then shows U+FFFD for
/// each surrogate).
#[derive(Debug, Clone)]
pub struct PyStr {
    pub text: String,
    surrogates: Option<Vec<u32>>,
}

impl PyStr {
    fn points(&self) -> Vec<u32> {
        self.surrogates.clone().unwrap_or_else(|| self.text.chars().map(u32::from).collect())
    }

    /// Whether the string holds an unpaired surrogate.
    #[must_use]
    pub fn has_surrogate(&self) -> bool {
        self.surrogates.is_some()
    }

    /// `len(text)`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.surrogates.as_ref().map_or_else(|| self.text.chars().count(), Vec::len)
    }

    /// `len(text) == 0`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

impl PartialEq for PyStr {
    fn eq(&self, other: &Self) -> bool {
        match (&self.surrogates, &other.surrogates) {
            (None, None) => self.text == other.text,
            _ => self.points() == other.points(),
        }
    }
}

impl Eq for PyStr {}

impl PartialOrd for PyStr {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PyStr {
    /// Python's order of `str`: by code point (UTF-8 bytes sort the same way).
    fn cmp(&self, other: &Self) -> Ordering {
        match (&self.surrogates, &other.surrogates) {
            (None, None) => self.text.cmp(&other.text),
            _ => self.points().cmp(&other.points()),
        }
    }
}

/// A value of `json.loads`.
#[derive(Debug, Clone)]
pub enum Py {
    Null,
    Bool(bool),
    /// An integer that fits 128 bits.
    Int(i128),
    /// An integer past 128 bits: whether it is negative.
    Big(bool),
    Float(f64),
    Str(PyStr),
    List(Vec<Py>),
    /// The members in the order Python's dict keeps (a repeated key keeps its first place and its last value).
    Dict(Vec<(PyStr, Py)>),
}

/// `json.loads(text)` of a TEXT Python reads (`decode_error(text)` is `None`): the value, or the `ValueError` text of an
/// integer longer than Python reads. `None` for a document nested deeper than Python goes (it raises `RecursionError`).
#[must_use]
pub fn load(text: &str) -> Option<Result<Py, String>> {
    let chars: Vec<char> = text.chars().collect();
    let mut reader = Reader { chars: &chars, at: 0, too_long: None };
    reader.space();
    let value = reader.value(0)?;
    Some(reader.too_long.map_or(Ok(value), Err))
}

struct Reader<'a> {
    chars: &'a [char],
    at: usize,
    too_long: Option<String>,
}

impl Reader<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.at += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Option<Py> {
        if depth > MAX_DEPTH {
            return None;
        }
        let value = match self.peek()? {
            '{' => {
                self.at += 1;
                self.space();
                let mut members: Vec<(PyStr, Py)> = Vec::new();
                if self.peek() == Some('}') {
                    self.at += 1;
                } else {
                    loop {
                        self.space();
                        self.at += 1; // the quote
                        let key = self.string();
                        self.space();
                        self.at += 1; // the colon
                        self.space();
                        let value = self.value(depth + 1)?;
                        match members.iter_mut().find(|(known, _)| *known == key) {
                            Some(member) => member.1 = value,
                            None => members.push((key, value)),
                        }
                        self.space();
                        let separator = self.peek()?;
                        self.at += 1;
                        if separator == '}' {
                            break;
                        }
                    }
                }
                Py::Dict(members)
            }
            '[' => {
                self.at += 1;
                self.space();
                let mut items = Vec::new();
                if self.peek() == Some(']') {
                    self.at += 1;
                } else {
                    loop {
                        self.space();
                        items.push(self.value(depth + 1)?);
                        self.space();
                        let separator = self.peek()?;
                        self.at += 1;
                        if separator == ']' {
                            break;
                        }
                    }
                }
                Py::List(items)
            }
            '"' => {
                self.at += 1;
                Py::Str(self.string())
            }
            _ => self.word()?,
        };
        Some(value)
    }

    fn word(&mut self) -> Option<Py> {
        for (word, value) in [
            ("null", Py::Null),
            ("true", Py::Bool(true)),
            ("false", Py::Bool(false)),
            ("NaN", Py::Float(f64::NAN)),
            ("Infinity", Py::Float(f64::INFINITY)),
            ("-Infinity", Py::Float(f64::NEG_INFINITY)),
        ] {
            let length = word.chars().count();
            if self.chars.get(self.at..self.at + length).is_some_and(|found| found.iter().copied().eq(word.chars())) {
                self.at += length;
                return Some(value);
            }
        }
        let start = self.at;
        let mut float = false;
        while let Some(c) = self.peek() {
            match c {
                '0'..='9' | '-' | '+' => {}
                '.' | 'e' | 'E' => float = true,
                _ => break,
            }
            self.at += 1;
        }
        let token: String = self.chars[start..self.at].iter().collect();
        if float {
            return token.parse::<f64>().ok().map(Py::Float);
        }
        let digits = token.trim_start_matches('-').len();
        if digits > MAX_INT_DIGITS && self.too_long.is_none() {
            self.too_long = Some(format!(
                "Exceeds the limit ({MAX_INT_DIGITS} digits) for integer string conversion: value has {digits} digits; use sys.set_int_max_str_digits() to increase the limit"
            ));
        }
        Some(token.parse::<i128>().map_or(Py::Big(token.starts_with('-')), Py::Int))
    }

    /// The rest of a string after its opening quote, escapes read as `py_scanstring` reads them.
    fn string(&mut self) -> PyStr {
        let mut points: Vec<u32> = Vec::new();
        let mut lone = false;
        while let Some(c) = self.peek() {
            self.at += 1;
            match c {
                '"' => break,
                '\\' => {
                    let escaped = self.peek().unwrap_or('"');
                    self.at += 1;
                    let point = match escaped {
                        'b' => 8,
                        'f' => 12,
                        'n' => 10,
                        'r' => 13,
                        't' => 9,
                        'u' => {
                            let first = self.hex();
                            if (0xD800..0xDC00).contains(&first) && self.peek() == Some('\\') && self.chars.get(self.at + 1) == Some(&'u') {
                                let saved = self.at;
                                self.at += 2;
                                let second = self.hex();
                                if (0xDC00..0xE000).contains(&second) {
                                    0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                                } else {
                                    self.at = saved;
                                    first
                                }
                            } else {
                                first
                            }
                        }
                        other => u32::from(other),
                    };
                    lone |= (0xD800..0xE000).contains(&point);
                    points.push(point);
                }
                other => points.push(u32::from(other)),
            }
        }
        let text = points.iter().map(|&point| char::from_u32(point).unwrap_or('\u{FFFD}')).collect();
        PyStr { text, surrogates: lone.then_some(points) }
    }

    fn hex(&mut self) -> u32 {
        let digits: String = self.chars.get(self.at..self.at + 4).map(|found| found.iter().collect()).unwrap_or_default();
        self.at += 4;
        u32::from_str_radix(&digits, 16).unwrap_or(0)
    }
}

/// `trace_canon.canonical_bytes(value)` refuses VALUE: the `NotCanonical` text, else `None`.
#[must_use]
pub fn canonical(value: &Py) -> Option<&'static str> {
    const LOW: i128 = -(1 << 63);
    const HIGH: i128 = (1 << 64) - 1;
    match value {
        Py::Null | Py::Bool(_) => None,
        Py::Int(n) if (LOW..=HIGH).contains(n) => None,
        Py::Int(_) | Py::Big(_) => Some("integer out of the 64-bit range"),
        Py::Float(_) => Some("floating point number"),
        Py::Str(text) => text.has_surrogate().then_some("unpaired surrogate"),
        Py::List(items) => items.iter().find_map(canonical),
        Py::Dict(members) => {
            let mut sorted: Vec<&(PyStr, Py)> = members.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            sorted.into_iter().find_map(|(key, value)| if key.has_surrogate() { Some("unpaired surrogate") } else { canonical(value) })
        }
    }
}

impl Py {
    /// The value as `serde_json` holds it; only for a value [`canonical`] accepts (anything else becomes `null`).
    #[must_use]
    pub fn into_value(self) -> Value {
        match self {
            Py::Bool(flag) => Value::Bool(flag),
            Py::Int(n) => {
                i64::try_from(n).map(Number::from).or_else(|_| u64::try_from(n).map(Number::from)).map_or(Value::Null, Value::Number)
            }
            Py::Str(text) => Value::String(text.text),
            Py::List(items) => Value::Array(items.into_iter().map(Py::into_value).collect()),
            Py::Dict(members) => {
                Value::Object(members.into_iter().map(|(key, value)| (key.text, value.into_value())).collect::<Map<_, _>>())
            }
            Py::Null | Py::Big(_) | Py::Float(_) => Value::Null,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded(text: &str) -> Py {
        load(text).expect("not too deep").expect("not too long")
    }

    #[test]
    fn what_serde_cannot_hold_is_kept() {
        assert!(matches!(loaded("NaN"), Py::Float(v) if v.is_nan()));
        assert!(matches!(loaded("-Infinity"), Py::Float(v) if v == f64::NEG_INFINITY));
        assert!(matches!(loaded("18446744073709551616"), Py::Int(n) if n == 1 << 64));
        assert!(matches!(loaded(&"9".repeat(60)), Py::Big(false)));
        assert!(matches!(loaded("1E2"), Py::Float(v) if v == 100.0));
        let Py::Str(text) = loaded(r#""𐀀\ud83d""#) else { panic!("a string") };
        assert_eq!(text.len(), 2);
        assert_eq!(text.text, "\u{10000}\u{FFFD}");
        assert!(text.has_surrogate());
        assert!(load(&format!("[{}]", "1".repeat(4301))).expect("not too deep").is_err());
    }

    #[test]
    fn a_repeated_key_keeps_its_place_and_its_last_value() {
        let value = loaded(r#"{"b": 1, "a": 2, "b": 3}"#).into_value();
        assert_eq!(serde_json::to_string(&value).unwrap(), r#"{"b":3,"a":2}"#);
    }

    #[test]
    fn canonical_refuses_as_python_in_key_order() {
        assert_eq!(canonical(&loaded(r#"{"b": 1.5, "a": 18446744073709551616}"#)), Some("integer out of the 64-bit range"));
        assert_eq!(canonical(&loaded(r#"{"b": "\udc00", "a": 1}"#)), Some("unpaired surrogate"));
        assert_eq!(canonical(&loaded(r#"{"a": 18446744073709551615, "b": -9223372036854775808}"#)), None);
        assert_eq!(canonical(&loaded("[NaN]")), Some("floating point number"));
    }
}
