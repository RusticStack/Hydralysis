//! The exe's own decode and snapshot path (`hy_recorder::decode`, `hy_recorder::snapshot`) against Python's recorded answers
//! (`rust/tests-data/python-parity/runtime_decode.json` and `runtime_snapshot.json`, recorded by
//! `tools/record_python_parity.py`).
//!
//! The pyo3 bindings of `tests/test_rust_parity_runtime.py` could decline an input (`Unmodelled`) and let Python answer. The
//! exe has no Python: it decodes and compares with `hy-recorder`, called as the worker calls it (hooks.rs, agent.rs,
//! runner.rs). Each case is run that way and must equal Python's `json.dumps` text, or Python's exception type and text.
//! Known port gaps are listed by case and asserted to stay exactly those; a strict `#[ignore]`d twin shows each gap.

use hy_core::json::{self, Layout, Options};
use hy_recorder::decode::{decode_event, layout_values, normalize};
use hy_recorder::error::RunnerError;
use hy_recorder::snapshot;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

const DUMPS: Options = Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true };

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../tests-data/python-parity/{name}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(document["fixture"], name);
    document["value"].clone()
}

/// A tagged fixture value as the exe receives it over JSON: a tuple is a list, an integer beyond 64 bits is what serde_json
/// reads from its digits (a float). Bytes are not JSON: they are the `data` argument, see [`bytes`].
fn as_json(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(as_json).collect()),
        Value::Object(map) if map.len() == 1 && map.contains_key("$tuple") => as_json(&map["$tuple"]),
        Value::Object(map) if map.len() == 1 && map.contains_key("$bigint") => {
            serde_json::from_str(map["$bigint"].as_str().expect("digits")).expect("a number")
        }
        Value::Object(map) => {
            assert!(!(map.len() == 1 && map.keys().all(|k| k.starts_with('$'))), "not JSON: {value}");
            Value::Object(map.iter().map(|(k, v)| (k.clone(), as_json(v))).collect())
        }
        other => other.clone(),
    }
}

fn bytes(value: &Value) -> Vec<u8> {
    let text = value["$hex"].as_str().expect("bytes");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn ok(value: &Value) -> Value {
    json!({"ok": String::from_utf8(json::dumps(value, DUMPS)).expect("UTF-8")})
}

fn outcome(result: Result<Value, RunnerError>) -> Value {
    match result {
        Ok(value) => ok(&value),
        Err(error) => json!({"error": [error.kind, error.message]}),
    }
}

/// `hooks.rs` `add_probe`: `decode::normalize(args.get("capture"))`.
fn exe_normalize(args: &[Value]) -> Value {
    outcome(normalize(Some(&as_json(&args[0]))).map(Value::Array))
}

/// `hooks.rs` `message`: a hit's `captures` (a list from the agent; anything else decodes no rows) against the probe's
/// normalised specs.
fn exe_decode_event(args: &[Value]) -> Value {
    let specs = as_json(&args[0]);
    let specs = specs.as_array().map_or(&[][..], Vec::as_slice);
    let captures = as_json(&args[1]);
    ok(&Value::Array(decode_event(specs, captures.as_array().map_or(&[][..], Vec::as_slice))))
}

/// `agent.rs` `read`: `layout` (null for none; otherwise a list of at most 512 fields) over the bytes read.
fn exe_layout(args: &[Value]) -> Value {
    let Some(fields) = as_json(&args[0]).as_array().cloned() else {
        return json!({"error": ["ValueError", "layout is a list of at most 512 {name, offset, type, size?} fields"]});
    };
    outcome(layout_values(&fields, &bytes(&args[1])).map(Value::Array))
}

/// Python's answer as the product kept it: the worker logs a hit through `runtime_events._finite`, which writes a
/// non-finite float as its `repr` (`NaN` -> "nan", `Infinity` -> "inf"). The exe's `decode_event` writes that form itself.
fn finite(python: &Value) -> Value {
    match python.get("ok").and_then(Value::as_str) {
        Some(text) => json!({"ok": text.replace("-Infinity", "\"-inf\"").replace("Infinity", "\"inf\"").replace("NaN", "\"nan\"")}),
        None => python.clone(),
    }
}

/// The cases of a section where the exe differs from Python's (product) answer: `(index, Python, exe)`.
fn differences(cases: &[Value], python: impl Fn(&Value) -> Value, run: impl Fn(&Value) -> Value) -> Vec<(usize, Value, Value)> {
    cases
        .iter()
        .enumerate()
        .filter_map(|(index, case)| {
            let (want, got) = (python(case), run(case));
            (got != want).then_some((index, want, got))
        })
        .collect()
}

fn python_as_is(case: &Value) -> Value {
    case["python"].clone()
}

fn python_finite(case: &Value) -> Value {
    finite(&case["python"])
}

fn section<'a>(value: &'a Value, name: &str, count: usize) -> &'a [Value] {
    let cases = value[name].as_array().unwrap_or_else(|| panic!("no section {name}"));
    assert_eq!(cases.len(), count, "{name}");
    cases
}

fn args_of(case: &Value) -> &[Value] {
    case["args"].as_array().expect("arguments")
}

/// Exactly the listed cases differ (the known port gaps); an empty list asserts no difference at all.
fn expect(name: &str, found: &[(usize, Value, Value)], gaps: &[usize]) {
    let indexes: Vec<usize> = found.iter().map(|(index, _, _)| *index).collect();
    assert_eq!(indexes, gaps, "{name}: the exe differs from Python in other cases than the known gaps: {found:#?}");
}

// ---- decode ------------------------------------------------------------------------------------------------------------

/// Port gaps of `normalize`: an integer beyond 64 bits in a capture spec (the exe reads the JSON number as a float, so a
/// message quotes `1.1805916207174113e+21` where Python quotes `1180591620717411303424`), and case 915, `fields` a truthy
/// non-list (`{"1": 2}`): Python iterates it and refuses "struct fields need name, offset and a scalar type", the exe
/// treats it as no fields and refuses "struct needs fields". Both refuse; the text differs.
const NORMALIZE_GAPS: [usize; 12] = [336, 459, 600, 915, 981, 1313, 1326, 1351, 1833, 2621, 2868, 2878];

#[test]
fn normalize_matches_python_but_bigint_and_non_list_field_messages() {
    let value = fixture("runtime_decode");
    let run = |case: &Value| exe_normalize(args_of(case));
    expect("normalize_random", &differences(section(&value, "normalize_random", 3000), python_as_is, run), &NORMALIZE_GAPS);
    expect("normalize_edge", &differences(section(&value, "normalize_edge", 33), python_as_is, run), &[]);
}

#[test]
#[ignore = "port gap: normalize words two refusals differently (an integer beyond 64 bits; struct fields that are not a list)"]
fn normalize_refuses_with_python_words() {
    let value = fixture("runtime_decode");
    let run = |case: &Value| exe_normalize(args_of(case));
    expect("normalize_random", &differences(section(&value, "normalize_random", 3000), python_as_is, run), &[]);
}

/// Whether a hit's `captures` has a shape the exe's agent can send: a list of rows, each `null` (not captured), an object with
/// a truthy `error`, or an object whose `hex` is absent or text with an even number of hex digits. Other shapes (odd or
/// non-hex text, a non-text `hex`, a row that is a list, a number or text, a `captures` that is not a list) are not produced
/// by the agent, which writes `bytes.hex()`-style text, so the exe never decodes them.
fn agent_shaped(captures: &Value) -> bool {
    captures.as_array().is_some_and(|rows| {
        rows.iter().all(|row| match row {
            Value::Null => true,
            Value::Object(map) => {
                map.get("error").is_some_and(|e| !matches!(e, Value::Null | Value::Bool(false)) && e != "" && e != 0)
                    || match map.get("hex") {
                        None => true,
                        Some(Value::String(h)) => h.len() % 2 == 0 && h.bytes().all(|b| b.is_ascii_hexdigit()),
                        Some(_) => false,
                    }
            }
            _ => false,
        })
    })
}

/// `decode_event` on the agent's shapes equals Python's answer as the worker logged it (`_finite`); returns how many cases
/// are of a shape the agent never sends.
fn decode_event_section(value: &Value, name: &str, count: usize) -> usize {
    let cases: Vec<Value> = section(value, name, count).iter().filter(|case| agent_shaped(&as_json(&args_of(case)[1]))).cloned().collect();
    expect(name, &differences(&cases, python_finite, |case| exe_decode_event(args_of(case))), &[]);
    let unreachable = count - cases.len();
    println!("{name}: {} agent-shaped cases equal, {unreachable} not of the agent's shape", cases.len());
    unreachable
}

#[test]
fn decode_event_matches_python_on_the_agents_shapes() {
    let value = fixture("runtime_decode");
    let random = decode_event_section(&value, "decode_event_random", 4000);
    let edge = decode_event_section(&value, "decode_event_edge", 29);
    assert!(random < 400 && edge < 29, "most cases are of the agent's shape: {random}, {edge}");
}

/// Port gap: case 1141, a struct field at a negative offset (`normalize` accepts `{"name": "a", "offset": -4, "type": "u32"}`
/// with size 8, in Python and in the exe). Python's `struct.unpack_from` reads it from the end of the buffer
/// (`{"a": 134678021}` for bytes 01..08); the exe leaves the field out (`{}`).
#[test]
fn decode_through_decode_event_matches_python_but_negative_struct_offsets() {
    let value = fixture("runtime_decode");
    let cases = value["decode_as_event"].as_array().expect("decode_as_event");
    assert_eq!(cases.len(), 1149);
    let run = |case: &Value| {
        let source = &value[case["source"].as_str().unwrap()][case["index"].as_u64().unwrap() as usize];
        exe_decode_event(&[json!([source["args"][0].clone()]), case["captured"].clone()])
    };
    expect("decode_as_event", &differences(cases, python_finite, run), &[1141]);
}

#[test]
#[ignore = "port gap: a struct field at a negative offset is left out by the exe; Python reads it from the end of the buffer"]
fn decode_reads_negative_struct_offsets_like_python() {
    let value = fixture("runtime_decode");
    let case = &value["decode_as_event"][1141];
    let source = &value[case["source"].as_str().unwrap()][case["index"].as_u64().unwrap() as usize];
    assert_eq!(exe_decode_event(&[json!([source["args"][0].clone()]), case["captured"].clone()]), finite(&case["python"]));
}

/// Port gaps of `layout_values` (the `read` action's `layout`):
/// * a non-finite float field (layout_random 298 and 1034, nonfinite 0..7): Python answers the float, and its worker then
///   fails the reply (`runtime_ipc.send` uses `allow_nan=False`); the exe answers its repr text ("nan", "inf").
/// * layout_edge 10, a field that is not an object (`[1]`): Python raises `AttributeError: 'int' object has no attribute
///   'get'`, the exe `KeyError: 'offset'`.
///
/// layout_edge 11 and 12 (`"x"`, `None`) never reach the function in either product: the `read` action refuses a layout
/// that is not a list with "layout is a list of at most 512 ..." (runtime_actions.py and agent.rs alike) and skips `None`.
#[test]
fn layout_values_match_python_but_nonfinite_floats_and_non_object_fields() {
    let value = fixture("runtime_decode");
    let run = |case: &Value| exe_layout(args_of(case));
    expect("layout_random", &differences(section(&value, "layout_random", 1500), python_as_is, run), &[298, 1034]);
    expect("layout_edge", &differences(section(&value, "layout_edge", 14), python_as_is, run), &[10, 11, 12]);
    expect("float_repr", &differences(section(&value, "float_repr", 3000), python_as_is, run), &[]);
    let cases: Vec<Value> = section(&value, "nonfinite", 21).iter().filter(|case| case["function"] == "layout_values").cloned().collect();
    expect("nonfinite layout_values", &differences(&cases, python_as_is, run), &[0, 1, 2, 3, 4, 5, 6, 7]);
}

#[test]
#[ignore = "port gap: layout_values answers a non-finite float as text (Python's read then fails); a non-object field raises KeyError, not AttributeError"]
fn layout_values_match_python_exactly() {
    let value = fixture("runtime_decode");
    let run = |case: &Value| exe_layout(args_of(case));
    expect("layout_random", &differences(section(&value, "layout_random", 1500), python_as_is, run), &[]);
    expect("layout_edge", &differences(&section(&value, "layout_edge", 14)[..11], python_as_is, run), &[]);
}

// ---- snapshots ---------------------------------------------------------------------------------------------------------

#[test]
fn snapshot_ids_match_python() {
    let value = fixture("runtime_snapshot");
    let run = |case: &Value| outcome(snapshot::snapshot_id(&as_json(&case["record"])).map(Value::String));
    expect("snapshot_id_random", &differences(section(&value, "snapshot_id_random", 600), python_as_is, run), &[]);
    expect("snapshot_id_edge", &differences(section(&value, "snapshot_id_edge", 5), python_as_is, run), &[]);
}

/// The exe hashes a stored snapshot with the default volatile paths only (`list_snapshots`, `snapshot`): the cases with no
/// mask.
#[test]
fn stable_hashes_match_python() {
    let value = fixture("runtime_snapshot");
    let cases: Vec<Value> =
        section(&value, "stable_random", 500).iter().filter(|case| case["mask"].as_array().is_some_and(Vec::is_empty)).cloned().collect();
    assert!(cases.len() > 50, "{}", cases.len());
    let run = |case: &Value| outcome(snapshot::stable_sha256(&as_json(&case["record"])).map(Value::String));
    expect("stable_random (no mask)", &differences(&cases, python_as_is, run), &[]);
}

/// A scratch session root, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `runner.rs`: `compare_snapshots(root, session, args)` over the two records stored as the worker stores them.
fn exe_compare(value: &Value, case: &Value, root: &Path) -> Value {
    let source = &value[case["source"].as_str().unwrap()][case["index"].as_u64().unwrap() as usize];
    let session = "0".repeat(32);
    let directory = root.join(&session);
    let args: Map<String, Value> = as_json(&case["args"]).as_object().expect("args").clone();
    for (key, record) in [("a", as_json(&source["a"])), ("b", as_json(&source["b"]))] {
        let id = snapshot::finite_id(&record).expect("a storable record");
        assert_eq!(args[key], json!(id), "the exe names snapshot {key} as Python did");
        // Stored in order, as Python did: two records that differ only in their `snapshot` field share an id and a file,
        // and the second one stored is what both names load.
        snapshot::store(&directory, &id, &record).expect("store");
    }
    outcome(snapshot::compare_snapshots(root, &session, &args))
}

fn compare_differences(tag: &str) -> Vec<(usize, Value, Value)> {
    let value = fixture("runtime_snapshot");
    let cases = value["compare_tool"].as_array().expect("compare_tool");
    assert_eq!(cases.len(), 612);
    let scratch = Scratch(std::env::temp_dir().join(format!("hy-recorder-parity-{tag}-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&scratch.0);
    differences(cases, python_as_is, |case| exe_compare(&value, case, &scratch.0))
}

/// Port gap: case 607 (compare_edge 7), `limit: -1`. Python's `compare` slices the differences with `[:-1]` and shows all
/// but the last; the exe clamps the limit to 0 and shows none.
#[test]
fn compare_matches_python_but_a_negative_limit() {
    expect("compare_tool", &compare_differences("gaps"), &[607]);
}

#[test]
#[ignore = "port gap: compare with a negative limit shows no differences in the exe; Python shows all but the last"]
fn compare_with_a_negative_limit_matches_python() {
    expect("compare_tool", &compare_differences("strict"), &[]);
}
