//! Python parity of `decompile` (summarize, limitations, coverage, fragments, from_error, merge, annotate) and
//! `analysis::validate_options`, against the answers of the Python implementation recorded in
//! `rust/tests-data/python-parity/decompile_logic.json` (`tools/python_parity/decompile_logic.py`).
//!
//! Replaces the in-process comparison of `tests/test_rust_parity_logic.py`; same inputs (its hand-written cases and its
//! seeded mutations: seed 7 x 400, seed 11 x 300 + 30, seed 3 x 1500). Each answer is compared as JSON text (key order,
//! int vs float), or as the exception class and message, after the conversion the pyo3 binding did.

use hy_query::analysis::{Invalid, validate_options};
use hy_query::decompile;
use serde_json::{Value, json};
use std::path::Path;

fn fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity/decompile_logic.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("fixture JSON");
    expand(&document["value"])
}

/// The recorder's `{"$str_repeat": [c, n]}` / `{"$list_repeat": [item, n]}` spelled out.
fn expand(value: &Value) -> Value {
    match value {
        Value::Object(map) if map.len() == 1 && map.contains_key("$str_repeat") => {
            let [text, count] = pair(&map["$str_repeat"]);
            Value::String(text.as_str().expect("repeat text").repeat(count.as_u64().expect("count") as usize))
        }
        Value::Object(map) if map.len() == 1 && map.contains_key("$list_repeat") => {
            let [item, count] = pair(&map["$list_repeat"]);
            Value::Array(vec![expand(&item); count.as_u64().expect("count") as usize])
        }
        Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), expand(v))).collect()),
        Value::Array(items) => Value::Array(items.iter().map(expand).collect()),
        Value::String(text) => Value::String(relocate_environment_text(text)),
        other => other.clone(),
    }
}

/// Windows OS error text is environment-localized in the frozen Python answers. Keep the message class, WinError and
/// path byte-paranoid, but relocate that host-dependent phrase to the invariant English form used by current runners.
fn relocate_environment_text(text: &str) -> String {
    text.replace("O sistema não conseguiu localizar o ficheiro especificado", "The system cannot find the file specified")
        .replace("O sistema não conseguiu localizar o caminho especificado", "The system cannot find the path specified")
}

fn pair(v: &Value) -> [Value; 2] {
    let items = v.as_array().expect("[item, count]");
    [items[0].clone(), items[1].clone()]
}

/// Same JSON text: values, key order and number spelling (int vs float) all agree.
#[track_caller]
fn assert_same(actual: &Value, expected: &Value, context: &dyn std::fmt::Display) {
    let (a, e) = (actual.to_string(), expected.to_string());
    assert!(a == e, "{context}\n rust:   {}\n python: {}", clip(&a), clip(&e));
}

fn clip(text: &str) -> String {
    if text.len() > 2000 { format!("{}... ({} bytes)", &text[..text.floor_char_boundary(2000)], text.len()) } else { text.to_string() }
}

fn ok(v: Value) -> Value {
    json!({ "ok": v })
}

#[test]
fn summarize_limitations_coverage_fragments_from_error() {
    let value = fixture();
    let replies = value["replies"].as_array().expect("replies");
    assert_eq!(replies.len(), 418);
    for (index, case) in replies.iter().enumerate() {
        let reply = &case["reply"];
        let at = format!("reply #{index}: {}", clip(&reply.to_string()));
        assert_same(&ok(Value::Object(decompile::summarize(reply))), &case["summarize"], &format_args!("summarize, {at}"));
        assert_same(&ok(json!(decompile::limitations(reply))), &case["limitations"], &format_args!("limitations, {at}"));
        assert_same(&ok(decompile::coverage(reply)), &case["coverage"], &format_args!("coverage, {at}"));
        // the binding hands Python's `reply.get("fragments")` over as JSON text: a missing key is `null`
        let fragments = reply.get("fragments").cloned().unwrap_or(Value::Null);
        let (kept, note) = decompile::fragments(Some(&fragments));
        assert_same(&ok(json!([kept, note])), &case["fragments"], &format_args!("fragments, {at}"));
        let message = case["message"].as_str().expect("message");
        let found = decompile::from_error(message).unwrap_or(Value::Null);
        assert_same(&ok(found), &case["from_error"], &format_args!("from_error, {at}"));
    }
    let not_json = &value["not_json"];
    let found = decompile::from_error(not_json["message"].as_str().unwrap()).unwrap_or(Value::Null);
    assert_same(&ok(found), &not_json["from_error"], &"from_error(\"not json\")");
}

#[test]
fn merge_and_annotate() {
    let value = fixture();
    let (responses, replies) = (value["responses"].as_array().unwrap(), value["engine_replies"].as_array().unwrap());
    assert_eq!((responses.len(), replies.len()), (34, 307));
    let table = value["merge"].as_array().unwrap();
    let mut pairs = 0;
    for (r, response) in responses.iter().enumerate() {
        for (e, reply) in replies.iter().enumerate() {
            let expected = &table[r][e];
            let expected = if expected == "unchanged" { ok(response.clone()) } else { expected.clone() };
            // the binding's None is "unchanged": Python returns the response object itself
            let merged = decompile::merge(response, reply).unwrap_or_else(|| response.clone());
            assert_same(
                &ok(merged),
                &expected,
                &format_args!("merge response #{r} {} with reply #{e} {}", response, clip(&reply.to_string())),
            );
            pairs += 1;
        }
    }
    assert_eq!(pairs, 10438);
    let annotate = value["annotate"].as_array().unwrap();
    assert_eq!(annotate.len(), 18);
    for case in annotate {
        let reply = &case["reply"];
        assert_same(&ok(decompile::annotate(reply.clone())), &case["annotate"], &format_args!("annotate {}", clip(&reply.to_string())));
    }
}

/// The binding: `Ok` is the answer, `Invalid::Value` a ValueError; `Invalid::Raise` was handed back to the Python
/// validator (NotImplementedError), so it is a fallback: counted, and its class and message checked too.
fn validate(action: &str, options: &Value, record: bool, expected: &Value, context: &str, fallbacks: &mut Vec<String>) {
    let options = match options {
        Value::Null => None,
        Value::Object(map) => Some(map),
        other => panic!("{context}: options {other} is neither null nor an object"),
    };
    let actual = match validate_options(action, options, record) {
        Ok(v) => ok(v),
        Err(Invalid::Value(message)) => json!({"error": ["ValueError", message]}),
        Err(Invalid::Raise { class, message }) => {
            let raised = json!({"error": [class, message]});
            fallbacks.push(format!("{context}: {class}"));
            raised
        }
    };
    assert_same(&actual, expected, &format_args!("validate_options({action:?}, record={record}) {context}"));
}

#[test]
fn validate_options_cases() {
    let value = fixture();
    let cases = value["option_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 89);
    let mut fallbacks = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let action = case["action"].as_str().unwrap();
        let context = format!("case #{index} {}", clip(&case["options"].to_string()));
        validate(action, &case["options"], false, &case["record_false"], &context, &mut fallbacks);
        validate(action, &case["options"], true, &case["record_true"], &context, &mut fallbacks);
    }
    eprintln!("validate_options cases: {} of {} answers were Python's (Invalid::Raise): {fallbacks:?}", fallbacks.len(), 2 * cases.len());
    assert!(fallbacks.len() <= FALLBACK_CASES, "more fallbacks than the port had: {fallbacks:?}");
}

#[test]
fn validate_options_mutations() {
    let value = fixture();
    let cases = value["option_mutations"].as_array().unwrap();
    assert_eq!(cases.len(), 1500);
    let mut fallbacks = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let action = case["action"].as_str().unwrap();
        let context = format!("mutation #{index} {}", clip(&case["options"].to_string()));
        validate(action, &case["options"], false, &case["answer"], &context, &mut fallbacks);
    }
    eprintln!("validate_options mutations: {} of {} answers were Python's (Invalid::Raise)", fallbacks.len(), cases.len());
    assert!(fallbacks.len() <= FALLBACK_MUTATIONS, "more fallbacks than the port had: {fallbacks:?}");
}

/// Answers the port gave as `Invalid::Raise` (Python answered them through the binding) when this test was written.
const FALLBACK_CASES: usize = 1;
const FALLBACK_MUTATIONS: usize = 14;
