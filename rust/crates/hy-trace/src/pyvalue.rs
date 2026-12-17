//! Python's view of a JSON value, for messages and checks that must word and decide as the recorded ones do: `repr`,
//! `str`, truth, equality and the text of an `OSError`.

use crate::pyfmt::float_repr;
use hy_core::json::{self, Layout, Options};
use serde_json::{Number, Value};
use std::fmt::Write;
use std::path::Path;

/// `json.dumps(v, sort_keys=True, separators=(",", ":"))`.
pub fn dumps_canonical(value: &Value) -> String {
    dumps(value, Layout::Compact)
}

/// `json.dumps(v, sort_keys=True)`.
pub fn dumps_sorted(value: &Value) -> String {
    dumps(value, Layout::Spaced)
}

/// `json.dumps(v, sort_keys=True, indent=1)`.
pub fn dumps_indent1(value: &Value) -> String {
    dumps(value, Layout::Pretty(1))
}

fn dumps(value: &Value, layout: Layout) -> String {
    let bytes = json::dumps(value, Options { layout, sort_keys: true, ensure_ascii: true });
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Whether Python's `str.isprintable` holds for C, for the categories that occur in names and messages. (Unassigned code
/// points are not modelled: they print as themselves here, escaped in Python.)
fn is_printable(c: char) -> bool {
    !matches!(c,
        '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{a0}' | '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}'
        | '\u{1680}' | '\u{180e}' | '\u{2000}'..='\u{200f}' | '\u{2028}'..='\u{202f}' | '\u{205f}'..='\u{206f}'
        | '\u{3000}' | '\u{e000}'..='\u{f8ff}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e0fff}' | '\u{f0000}'..='\u{10ffff}')
}

/// `repr(str)`.
pub fn repr_str(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if is_printable(c) => out.push(c),
            c => push_escape(&mut out, c),
        }
    }
    out.push(quote);
    out
}

/// The `\xNN`, `\uNNNN` or `\UNNNNNNNN` form of C, as `repr` writes it.
pub fn push_escape(out: &mut String, c: char) {
    let code = u32::from(c);
    // Writing into a String cannot fail.
    let _ = match code {
        0..=0xff => write!(out, "\\x{code:02x}"),
        0x100..=0xffff => write!(out, "\\u{code:04x}"),
        _ => write!(out, "\\U{code:08x}"),
    };
}

fn number_text(number: &Number) -> String {
    match number.as_f64() {
        Some(float) if !number.is_i64() && !number.is_u64() => float_repr(float),
        _ => number.to_string(),
    }
}

/// `repr(value)`. A JSON null is `None`.
pub fn repr(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(number) => number_text(number),
        Value::String(text) => repr_str(text),
        Value::Array(items) => format!("[{}]", items.iter().map(repr).collect::<Vec<_>>().join(", ")),
        Value::Object(map) => {
            let entries: Vec<String> = map.iter().map(|(key, item)| format!("{}: {}", repr_str(key), repr(item))).collect();
            format!("{{{}}}", entries.join(", "))
        }
    }
}

/// `repr` of a `dict.get` answer: absent is `None`.
pub fn repr_opt(value: Option<&Value>) -> String {
    value.map_or_else(|| "None".to_owned(), repr)
}

/// `str(value)`: a string is itself, anything else its `repr`.
pub fn str_of(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => repr(other),
    }
}

/// `str` of a `dict.get` answer: absent is `None`.
pub fn str_opt(value: Option<&Value>) -> String {
    value.map_or_else(|| "None".to_owned(), str_of)
}

/// `bool(value)`.
pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|float| float != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// `bool` of a `dict.get` answer: absent is false.
pub fn truthy_opt(value: Option<&Value>) -> bool {
    value.is_some_and(truthy)
}

/// The number Python compares VALUE as: an int, a float, or a bool as 0 and 1.
fn as_number(value: &Value) -> Option<f64> {
    match value {
        Value::Bool(flag) => Some(f64::from(u8::from(*flag))),
        Value::Number(number) => number.as_f64(),
        _ => None,
    }
}

/// `a == b`: `1 == 1.0 == True`; dict order does not count.
pub fn py_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) if x.as_i128().is_some() && y.as_i128().is_some() => x.as_i128() == y.as_i128(),
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q)),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(key, item)| y.get(key).is_some_and(|other| py_eq(item, other)))
        }
        _ => match (as_number(a), as_number(b)) {
            (Some(x), Some(y)) => x == y,
            _ => a == b,
        },
    }
}

/// `type(value).__name__`.
pub fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(number) => {
            if number.is_i64() || number.is_u64() {
                "int"
            } else {
                "float"
            }
        }
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// An integer in the sense of `isinstance(value, int) and not isinstance(value, bool)`.
pub fn as_int(value: &Value) -> Option<i64> {
    value.as_number().and_then(Number::as_i64)
}

/// `str(OSError)` for PATH: the errno forms Python uses for the two usual cases, the system's text for the rest.
pub fn os_error_text(error: &std::io::Error, path: &Path) -> String {
    let shown = repr_str(&path.display().to_string());
    match error.kind() {
        std::io::ErrorKind::NotFound => format!("[Errno 2] No such file or directory: {shown}"),
        std::io::ErrorKind::PermissionDenied => format!("[Errno 13] Permission denied: {shown}"),
        _ => format!("{error}: {shown}"),
    }
}

/// `text[:count]`, in characters.
pub fn head(text: &str, count: usize) -> String {
    text.chars().take(count).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn repr_matches_python() {
        for (value, text) in [
            (json!(null), "None"),
            (json!(true), "True"),
            (json!(5), "5"),
            (json!(1.5), "1.5"),
            (json!(32.0), "32.0"),
            (json!("a"), "'a'"),
            (json!("it's"), "\"it's\""),
            (json!("it's \"x\""), "'it\\'s \"x\"'"),
            (
                json!("a\nb\\\t\u{1}\u{e9}\u{a0}\u{ad}\u{20ac}\u{2028}\u{1f600}"),
                "'a\\nb\\\\\\t\\x01\u{e9}\\xa0\\xad\u{20ac}\\u2028\u{1f600}'",
            ),
            (json!(["a", 1, {"k": false}]), "['a', 1, {'k': False}]"),
            (json!({}), "{}"),
        ] {
            assert_eq!(repr(&value), text, "{value}");
        }
        assert_eq!(str_of(&json!("a")), "a");
        assert_eq!(str_of(&json!(["a"])), "['a']");
        assert_eq!(repr_opt(None), "None");
    }

    #[test]
    fn truth_and_equality_match_python() {
        for falsy in [json!(null), json!(false), json!(0), json!(0.0), json!(""), json!([]), json!({})] {
            assert!(!truthy(&falsy), "{falsy}");
        }
        for true_value in [json!(true), json!(1), json!(0.5), json!("0"), json!([0]), json!({"a": 0})] {
            assert!(truthy(&true_value), "{true_value}");
        }
        assert!(py_eq(&json!(1), &json!(1.0)));
        assert!(py_eq(&json!(1), &json!(true)));
        assert!(!py_eq(&json!(2), &json!(true)));
        assert!(py_eq(&json!({"a": 1, "b": [1.0]}), &json!({"b": [1], "a": true})));
        assert!(!py_eq(&json!("1"), &json!(1)));
        assert!(!py_eq(&json!(u64::MAX), &json!(u64::MAX - 1)));
    }

    #[test]
    fn dumps_are_the_python_layouts() {
        let value = json!({"b": [1, 1.5, "\u{e9}"], "a": {}});
        assert_eq!(dumps_canonical(&value), r#"{"a":{},"b":[1,1.5,"\u00e9"]}"#);
        assert_eq!(dumps_sorted(&value), r#"{"a": {}, "b": [1, 1.5, "\u00e9"]}"#);
        assert_eq!(dumps_indent1(&value), "{\n \"a\": {},\n \"b\": [\n  1,\n  1.5,\n  \"\\u00e9\"\n ]\n}");
    }
}
