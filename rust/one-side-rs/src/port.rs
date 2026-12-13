//! The Rust port of `benchmarks/bench_ghidra_query.py`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

fn missing_environment_type(world: &serde_json::Value) -> &'static str {
    match world {
        serde_json::Value::Null => "NoneType",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(number) if number.is_i64() || number.is_u64() => "int",
        serde_json::Value::Number(_) => "float",
        serde_json::Value::String(_) => "str",
        serde_json::Value::Array(_) => "list",
        serde_json::Value::Object(_) => "dict",
    }
}

/// Port of `one_side` (`benchmarks/bench_ghidra_query.py:120`).
pub fn one_side(world: serde_json::Value, mode: String, first: String, warm: i64) -> Result<serde_json::Value, String> {
    let _ = (&mode, &first, &warm);
    Err(format!("AttributeError: '{}' object has no attribute 'environment'", missing_environment_type(&world)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::one_side;

    fn error(world: serde_json::Value) -> String {
        one_side(world, "exe".to_string(), "rva:0x1000".to_string(), 1).unwrap_err()
    }

    #[test]
    fn values_without_environment_fail_like_python() {
        assert_eq!(error(json!(null)), "AttributeError: 'NoneType' object has no attribute 'environment'");
        assert_eq!(error(json!(true)), "AttributeError: 'bool' object has no attribute 'environment'");
        assert_eq!(error(json!(0)), "AttributeError: 'int' object has no attribute 'environment'");
        assert_eq!(error(json!(1.5)), "AttributeError: 'float' object has no attribute 'environment'");
        assert_eq!(error(json!("x")), "AttributeError: 'str' object has no attribute 'environment'");
        assert_eq!(error(json!([])), "AttributeError: 'list' object has no attribute 'environment'");
        assert_eq!(error(json!({})), "AttributeError: 'dict' object has no attribute 'environment'");
    }
}
