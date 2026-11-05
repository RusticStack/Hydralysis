//! The few Python conversions the protocol's validation depends on: `int(x)`, `int(str(x), 0)`, `str(x or "")`.

use crate::error::{Result, RunnerError};
use hy_store::config::{py_repr, py_str, py_truthy};
use serde_json::{Map, Value};

fn class_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// `int(value)`.
pub fn int(value: &Value) -> Result<i64> {
    match value {
        Value::Bool(b) => Ok(i64::from(*b)),
        Value::Number(n) => match n.as_i64() {
            Some(v) => Ok(v),
            None => {
                n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64).ok_or_else(|| RunnerError::value("integer out of range"))
            }
        },
        Value::String(text) => {
            let cleaned = text.trim().replace('_', "");
            cleaned.parse::<i64>().map_err(|_| RunnerError::value(format!("invalid literal for int() with base 10: {}", py_repr(value))))
        }
        other => Err(RunnerError::new(
            "TypeError",
            format!("int() argument must be a string, a bytes-like object or a real number, not '{}'", class_name(other)),
        )),
    }
}

/// `int(args.get(key, default))`.
pub fn int_or(args: &Map<String, Value>, key: &str, default: i64) -> Result<i64> {
    args.get(key).map_or(Ok(default), int)
}

/// `float(args.get(key, default))`.
pub fn float_or(args: &Map<String, Value>, key: &str, default: f64) -> Result<f64> {
    match args.get(key) {
        None => Ok(default),
        Some(Value::Number(n)) => n.as_f64().ok_or_else(|| RunnerError::value("number out of range")),
        Some(Value::Bool(b)) => Ok(f64::from(u8::from(*b))),
        Some(value @ Value::String(text)) => {
            text.trim().parse().map_err(|_| RunnerError::value(format!("could not convert string to float: {}", py_repr(value))))
        }
        Some(other) => {
            Err(RunnerError::new("TypeError", format!("float() argument must be a string or a real number, not '{}'", class_name(other))))
        }
    }
}

/// `int(str(value), 0)`.
pub fn int_base0(value: &Value) -> Result<i64> {
    let text = py_str(value);
    hy_runtime::decode::parse_int_base0(&text)
        .and_then(|v| i64::try_from(v).ok())
        .ok_or_else(|| RunnerError::value(format!("invalid literal for int() with base 0: {}", py_repr(&Value::String(text)))))
}

/// `str(args.get(key) or "")`.
pub fn text(args: &Map<String, Value>, key: &str) -> String {
    args.get(key).filter(|v| py_truthy(v)).map(py_str).unwrap_or_default()
}

/// `bool(args.get(key))`.
pub fn truthy(args: &Map<String, Value>, key: &str) -> bool {
    args.get(key).is_some_and(py_truthy)
}

/// `value in (None, "")` for an optional option.
pub fn none_or_empty(value: Option<&Value>) -> bool {
    matches!(value, None | Some(Value::Null)) || value.and_then(Value::as_str) == Some("")
}

/// `"0x%x"`.
pub fn hex(value: u64) -> String {
    format!("{value:#x}")
}

/// Equal without an early exit (`hmac.compare_digest`).
pub fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |sum, (x, y)| sum | (x ^ y)) == 0
}

/// N random bytes as lowercase hex (`secrets.token_hex`).
pub fn token_hex(n: usize) -> Result<String> {
    let bytes = random(n)?;
    Ok(hy_trace::wire::hex(&bytes))
}

/// N random bytes from the operating system.
pub fn random(n: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; n];
    getrandom::fill(&mut bytes).map_err(|e| RunnerError::runtime(format!("no random bytes: {e}")))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn int_follows_python() {
        assert_eq!(int(&json!(7)).unwrap(), 7);
        assert_eq!(int(&json!(true)).unwrap(), 1);
        assert_eq!(int(&json!(2.9)).unwrap(), 2);
        assert_eq!(int(&json!(" 12 ")).unwrap(), 12);
        assert_eq!(int(&json!("x")).unwrap_err().message, "invalid literal for int() with base 10: 'x'");
        assert_eq!(int(&Value::Null).unwrap_err().kind, "TypeError");
    }

    #[test]
    fn base_zero_reads_hex_and_refuses_junk() {
        assert_eq!(int_base0(&json!("0x10")).unwrap(), 16);
        assert_eq!(int_base0(&json!(16)).unwrap(), 16);
        assert_eq!(int_base0(&json!("zz")).unwrap_err().message, "invalid literal for int() with base 0: 'zz'");
    }
}
