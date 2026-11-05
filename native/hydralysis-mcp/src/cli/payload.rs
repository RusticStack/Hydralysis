//! `cli._pair`, `_options` and `_checks_file`: from the parsed arguments to one tool call.

use super::argparse::{json_options, Namespace, Val};
use super::pyos;
use hy_engine::pytext::py_strip;
use hy_query::decompile::py_int0;
use hy_store::config::{py_path_str, py_repr, py_truthy};
use serde_json::{json, Map, Value};

/// The exception's `Type: message`.
pub type Raised = String;

fn value_error(message: impl std::fmt::Display) -> Raised {
    format!("ValueError: {message}")
}

fn text<'a>(args: &'a Namespace, key: &str) -> &'a str {
    match args.get(key) {
        Some(Val::Text(value)) => value,
        _ => "",
    }
}

fn number(args: &Namespace, key: &str) -> Value {
    match args.get(key) {
        Some(Val::Int(value)) => value.clone(),
        _ => Value::Null,
    }
}

fn flag(args: &Namespace, key: &str) -> bool {
    matches!(args.get(key), Some(Val::Flag(true)))
}

fn given(args: &Namespace, key: &str) -> bool {
    !matches!(args.get(key), None | Some(Val::None))
}

/// A number that is not 0 (`if args.cursor:`).
fn nonzero(value: &Value) -> bool {
    value.as_i64() != Some(0) && !value.is_null()
}

/// `Path(name).read_text(encoding="utf-8-sig")`, after `stat`'s size check: the file's text.
fn read_limited(name: &str, limit: u64, what: &str) -> Result<String, Raised> {
    let shown = py_path_str(name).unwrap_or_else(|| name.to_string());
    let size = std::fs::metadata(&shown)
        .map_err(|failure| pyos::win_error(&failure, &shown))?
        .len();
    if size > limit {
        return Err(value_error(what));
    }
    let bytes = std::fs::read(&shown).map_err(|failure| pyos::open_error(&failure, &shown))?;
    let body = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    std::str::from_utf8(body).map(str::to_string).map_err(|_| {
        format!(
            "UnicodeDecodeError: {}",
            crate::pyerror::message(body).unwrap_or_default()
        )
    })
}

/// `_options` for a `--options-file`-style flag, else the inline object.
pub fn options_of(
    args: &Namespace,
    file_key: &str,
    inline_key: &str,
) -> Result<Map<String, Value>, Raised> {
    let file = text(args, file_key);
    if file.is_empty() {
        return Ok(match args.get(inline_key) {
            Some(Val::Options(options)) => options.clone(),
            _ => Map::new(),
        });
    }
    let body = read_limited(file, 256 * 1024, "options file must be at most 256 KiB")?;
    json_options(&body).map_err(value_error)
}

/// `analysis.with_decompile_limits`, given the CLI's four limits.
fn with_limits(options: Map<String, Value>, args: &Namespace) -> Result<Value, Raised> {
    let mut merged = options;
    for name in ["max_characters", "max_result_mb", "max_result_kb", "offset"] {
        let value = number(args, name);
        if value.is_null() {
            continue;
        }
        if let Some(known) = merged.get(name) {
            if !python_equal(known, &value) {
                return Err(value_error(format!(
                    "{name} is given twice with different values"
                )));
            }
        }
        merged.insert(name.to_string(), value);
    }
    Ok(Value::Object(merged))
}

/// `==` between a JSON value and an integer: True is 1, 1.0 is 1.
fn python_equal(known: &Value, value: &Value) -> bool {
    let number = |item: &Value| match item {
        Value::Bool(flag) => Some(f64::from(u8::from(*flag))),
        Value::Number(number) => number.as_f64(),
        _ => None,
    };
    match (number(known), number(value)) {
        (Some(left), Some(right)) => left == right,
        _ => known == value,
    }
}

fn hex_of(value: &Value) -> Option<String> {
    let number = value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))?;
    Some(if number < 0 {
        format!("-{:#x}", number.unsigned_abs())
    } else {
        format!("{number:#x}")
    })
}

/// `int(text, 0)`, with Python's words when it fails.
fn int_base0(text: &str) -> Result<i128, Raised> {
    py_int0(py_strip(text)).ok_or_else(|| {
        value_error(format!(
            "invalid literal for int() with base 0: {}",
            py_repr(&Value::String(text.to_string()))
        ))
    })
}

/// `_checks_file`.
pub fn checks_file(name: &str, offset_kind: Option<&str>) -> Result<Map<String, Value>, Raised> {
    let body = read_limited(name, 1024 * 1024, "checks file must be at most 1 MiB")?;
    let parsed: Value = serde_json::from_str(&body).map_err(|failure| {
        format!(
            "JSONDecodeError: {}",
            crate::pyerror::message(body.as_bytes()).unwrap_or_else(|| failure.to_string())
        )
    })?;
    let empty = Map::new();
    let (envelope, rows) = match &parsed {
        Value::Object(object) => (object, object.get("checks").or_else(|| object.get("hooks"))),
        other => (&empty, Some(other)),
    };
    let Some(Value::Array(rows)) = rows else {
        return Err(value_error(
            "checks file must contain a JSON array or an object with checks[]/hooks[]",
        ));
    };
    let mut normalized = Vec::with_capacity(rows.len());
    for row in rows {
        let Value::Object(row) = row else {
            return Err(value_error("each check must be an object"));
        };
        let Some(raw) = row.get("offset") else {
            let mut kept = Map::new();
            for key in ["address", "expect", "name"] {
                if let Some(value) = row.get(key) {
                    kept.insert(key.to_string(), value.clone());
                }
            }
            normalized.push(Value::Object(kept));
            continue;
        };
        let mut offset = match raw {
            Value::String(text) => text.clone(),
            Value::Number(_) => hex_of(raw)
                .ok_or_else(|| value_error("offset must be a number or address string"))?,
            _ => return Err(value_error("offset must be a number or address string")),
        };
        if !offset.starts_with("rva:") && !offset.starts_with("va:") {
            let kind = match offset_kind {
                Some(kind) => kind,
                None => match envelope.get("image_base") {
                    Some(base) => {
                        // An offset below the declared image base cannot be a VA of that image.
                        let first = int_base0(&offset)?;
                        let shown = hy_store::config::py_str(base);
                        if first < int_base0(&shown)? {
                            "rva"
                        } else {
                            "va"
                        }
                    }
                    None => return Err(value_error(
                        "legacy offsets need --offset-kind rva or va (or an envelope image_base)",
                    )),
                },
            };
            offset = format!("{kind}:{offset}");
        }
        let mut names = row
            .get("names")
            .or_else(|| row.get("name"))
            .cloned()
            .unwrap_or_else(|| Value::String(String::new()));
        if let Value::Array(items) = &names {
            if items.iter().all(Value::is_string) {
                names = Value::String(
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<&str>>()
                        .join(", "),
                );
            }
        }
        let expect = ["prologues", "prologue"]
            .iter()
            .find_map(|key| row.get(*key).filter(|value| py_truthy(value)))
            .or_else(|| row.get("expect"));
        normalized.push(json!({"address": offset, "expect": expect.cloned().unwrap_or(Value::Null), "name": names}));
    }
    let mut payload = Map::new();
    payload.insert("checks".to_string(), Value::Array(normalized));
    if let Some(digest) = envelope
        .get("build_sha256")
        .or_else(|| envelope.get("sha256"))
    {
        payload.insert("sha256".to_string(), digest.clone());
    }
    if let Some(base) = envelope.get("image_base") {
        payload.insert("image_base".to_string(), base.clone());
    }
    Ok(payload)
}

fn object(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

/// `_pair`: the tool and its arguments.
pub fn pair(command: &str, args: &Namespace) -> Result<(String, Value), Raised> {
    let tool = command.replace('-', "_");
    let string = |key: &str| Value::String(text(args, key).to_string());
    let done = |map: Map<String, Value>| Ok((tool.clone(), Value::Object(map)));
    match tool.as_str() {
        "backend" => {
            let (action, action_flag) = (text(args, "action"), text(args, "action_flag"));
            if !action.is_empty() && !action_flag.is_empty() && action != action_flag {
                return Err(value_error(format!(
                    "backend got two actions ({action} and --action {action_flag}); give one"
                )));
            }
            let chosen = [action, action_flag]
                .into_iter()
                .find(|item| !item.is_empty())
                .unwrap_or("inspect");
            let mut payload = object(vec![
                ("action", json!(chosen)),
                ("component", string("component")),
            ]);
            let options = options_of(args, "options_file", "options")?;
            if !options.is_empty() {
                payload.insert("options".to_string(), Value::Object(options));
            }
            done(payload)
        }
        "prepare" => {
            if given(args, "adopt") && !text(args, "adopt").is_empty() {
                return done(object(vec![
                    ("action", json!("adopt")),
                    ("path", string("adopt")),
                    ("exe", string("exe")),
                    ("sha256", string("sha256")),
                    ("program", string("program")),
                    ("target", string("target")),
                ]));
            }
            if text(args, "exe").is_empty() {
                return Err(value_error(
                    "prepare needs --exe (a fresh analysis) or --adopt PATH (an analysed project)",
                ));
            }
            done(object(vec![
                ("exe", string("exe")),
                ("target", string("target")),
                ("timeout_s", number(args, "timeout")),
                ("install", json!(flag(args, "install"))),
                (
                    "action",
                    json!(if flag(args, "plan") { "plan" } else { "start" }),
                ),
            ]))
        }
        "job" => done(object(vec![
            ("action", string("action")),
            ("id", string("id")),
            ("limit", number(args, "limit")),
            ("owner", string("owner")),
        ])),
        "runtime" => {
            let options = options_of(args, "options_file", "options")?;
            done(object(vec![
                ("action", string("action")),
                ("options", Value::Object(options)),
            ]))
        }
        "evidence_add" => {
            let mut payload = Map::new();
            for key in [
                "target",
                "build",
                "kind",
                "name",
                "note",
                "source",
                "address",
                "prologue",
                "db",
                "subsystem",
            ] {
                payload.insert(key.to_string(), string(key));
            }
            payload.insert("supersedes".to_string(), number(args, "supersedes"));
            done(payload)
        }
        "evidence_list" => done(object(vec![
            ("target", string("target")),
            ("limit", number(args, "limit")),
            ("db", string("db")),
            ("subsystem", string("subsystem")),
            ("address", string("address")),
            ("build", string("build")),
            (
                "include_superseded",
                json!(flag(args, "include_superseded")),
            ),
            ("export", string("export")),
        ])),
        "ghidra_run" => {
            let listed = match args.get("script_args") {
                Some(Val::List(items)) => items.clone(),
                _ => Vec::new(),
            };
            done(object(vec![
                ("target", string("target")),
                ("script", string("script")),
                ("args", json!(listed)),
                ("timeout_s", number(args, "timeout")),
                ("view", string("view")),
            ]))
        }
        "ghidra_scripts" => done(object(vec![
            ("target", string("target")),
            ("filter", string("filter")),
        ])),
        "ghidra_query" => {
            let options = options_of(args, "options_file", "options")?;
            done(object(vec![
                ("target", string("target")),
                ("action", string("action")),
                ("address", string("address")),
                ("limit", number(args, "limit")),
                ("cursor", string("cursor")),
                ("contains", string("contains")),
                ("timeout_s", number(args, "timeout")),
                ("options", with_limits(options, args)?),
            ]))
        }
        "ghidra_jobs" => done(Map::new()),
        "fingerprint" | "sections" | "imports" | "exports" => {
            let mut payload = object(vec![("exe", string("exe"))]);
            if given(args, "limit") {
                payload.insert("limit".to_string(), number(args, "limit"));
            }
            if nonzero(&number(args, "cursor")) {
                payload.insert("cursor".to_string(), number(args, "cursor"));
            }
            if !text(args, "pattern").is_empty() {
                payload.insert("pattern".to_string(), string("pattern"));
            }
            if tool == "fingerprint" {
                payload.insert("detail".to_string(), string("detail"));
            }
            done(payload)
        }
        "strings" | "sigscan" => {
            let mut payload = object(vec![
                ("exe", string("exe")),
                ("pattern", string("pattern")),
                ("limit", number(args, "limit")),
            ]);
            if nonzero(&number(args, "cursor")) {
                payload.insert("cursor".to_string(), number(args, "cursor"));
            }
            if tool == "strings" && number(args, "min_length").as_i64() != Some(4) {
                payload.insert("min_length".to_string(), number(args, "min_length"));
            }
            done(payload)
        }
        "prologue" => {
            let (address, expect) = (text(args, "address"), text(args, "expect"));
            let file = text(args, "checks_file");
            if !file.is_empty() {
                if !address.is_empty() || !expect.is_empty() {
                    return Err(value_error(
                        "use --checks-file or a single address/--expect pair",
                    ));
                }
                let kind = text(args, "offset_kind");
                let mut payload = object(vec![("exe", string("exe"))]);
                payload.extend(checks_file(file, (!kind.is_empty()).then_some(kind))?);
                return done(payload);
            }
            if address.is_empty() || expect.is_empty() {
                return Err(value_error(
                    "prologue needs an address/--expect pair or --checks-file",
                ));
            }
            done(object(vec![
                ("exe", string("exe")),
                ("address", string("address")),
                ("expect", string("expect")),
            ]))
        }
        _ => {
            let mut payload = object(vec![("exe", string("exe")), ("address", string("address"))]);
            for key in ["count", "limit"] {
                if args.contains_key(key) {
                    payload.insert(key.to_string(), number(args, key));
                }
            }
            if nonzero(&number(args, "cursor")) {
                payload.insert("cursor".to_string(), number(args, "cursor"));
            }
            if args.contains_key("size") {
                payload.insert("size".to_string(), number(args, "size"));
            }
            done(payload)
        }
    }
}
