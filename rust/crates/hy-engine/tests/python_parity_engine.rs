//! The in-process parity of `tests/test_rust_parity_engine.py`, against Python's recorded answers.
//!
//! The Python test ran each original of `hydra.py`, `api.py` and the leaf modules and its Rust twin (through
//! `hydralysis._native.engine_call_rs` and friends, `native/src/hyapi.rs`) on the same inputs and compared the value, or the
//! exception's type and message. The fixtures (`rust/tests-data/python-parity/engine_{hydra,api,leaf}.json`, written by
//! `tools/record_python_parity.py` from `tools/python_parity/engine_*.py`) hold those inputs and Python's answers; this file
//! runs the Rust half exactly as the binding did: the same argument JSON text through `pytext::parse_json`, the same
//! dispatch ([`dispatch`] is the binding's, which goes with the extension), the answer through `pytext::dumps` and back.
//!
//! An input Rust declines (`Failure::Fallback`: the binding answered `None`) is counted, not compared; as in the Python
//! test, every group asserts that at least 60% of its inputs were answered. Files a case needs are rebuilt from the fixture
//! under this test's temporary folder; the root placeholders of the recorder (`{root}`, `{root2}`, `{rootp}`) are put back.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use hy_engine::api;
use hy_engine::failure::{Failure, Res};
use hy_engine::hydra::{self, ErrorParts, Pins};
use hy_engine::pytext::{self, Dumps};
use hy_engine::{address_map, integrity, red4ext, small};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

// ---- fixtures ---------------------------------------------------------------------------------------------------

fn load(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests-data/python-parity").join(format!("{name}.json"));
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut document: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(document["fixture"], name);
    assert_eq!(document["replaces"], "tests/test_rust_parity_engine.py");
    document["value"].take()
}

fn hydra_fixture() -> &'static Value {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| load("engine_hydra"))
}

fn api_fixture() -> &'static Value {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| load("engine_api"))
}

fn leaf_fixture() -> &'static Value {
    static FIXTURE: OnceLock<Value> = OnceLock::new();
    FIXTURE.get_or_init(|| load("engine_leaf"))
}

fn list(value: &Value) -> &Vec<Value> {
    value.as_array().unwrap_or_else(|| panic!("not a list: {value}"))
}

fn string(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("not a string: {value}"))
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex")).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `{"$hex": ...}` of the fixture.
fn bytes_of(value: &Value) -> Vec<u8> {
    unhex(string(&value["$hex"]))
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

// ---- temporary roots and file trees -------------------------------------------------------------------------------

/// A fresh folder for one case, with Windows separators throughout (the recorder's paths are `str(Path)`).
struct Root {
    path: PathBuf,
    text: String,
}

impl Root {
    fn new(group: &str, index: usize) -> Root {
        let base = env!("CARGO_TARGET_TMPDIR").replace('/', "\\");
        let path = PathBuf::from(format!("{base}\\python-parity-engine\\{group}-{index}"));
        if path.exists() {
            fs::remove_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let text = path.to_str().expect("a UTF-8 temporary path").to_string();
        Root { path, text }
    }

    /// Writes the recorder's `[[relative path, {"$hex"} | null], ...]` under this root.
    fn build(&self, tree: Option<&Value>) {
        let Some(tree) = tree else { return };
        for entry in list(tree) {
            let target = string(&entry[0]).split('/').fold(self.path.clone(), |path, part| path.join(part));
            if entry[1].is_null() {
                fs::create_dir_all(&target).unwrap_or_else(|e| panic!("{}: {e}", target.display()));
            } else {
                fs::create_dir_all(target.parent().expect("a parent")).expect("parent folder");
                fs::write(&target, bytes_of(&entry[1])).unwrap_or_else(|e| panic!("{}: {e}", target.display()));
            }
        }
    }

    /// The argument JSON text with the root put back (JSON-escaped, as `json.dumps` wrote the recorder's path).
    fn args(&self, text: &str) -> String {
        let escaped = self.text.replace('\\', "\\\\");
        text.replace("{root2}", &escaped.replace('\\', "\\\\"))
            .replace("{root}", &escaped)
            .replace("{rootp}", &self.text.replace('\\', "/"))
    }

    /// Python's answer with the root put back.
    fn value(&self, value: &Value) -> Value {
        match value {
            Value::String(text) => Value::String(
                text.replace("{root2}", &self.text.replace('\\', "\\\\"))
                    .replace("{root}", &self.text)
                    .replace("{rootp}", &self.text.replace('\\', "/")),
            ),
            Value::Array(items) => Value::Array(items.iter().map(|item| self.value(item)).collect()),
            Value::Object(map) => Value::Object(map.iter().map(|(key, item)| (key.clone(), self.value(item))).collect()),
            other => other.clone(),
        }
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---- the binding's dispatch (native/src/hyapi.rs, `engine_call_rs`) ----------------------------------------------------

fn arguments(text: &str) -> Res<Vec<Value>> {
    match pytext::parse_json(text)? {
        Value::Array(items) => Ok(items),
        _ => Err(Failure::fallback("arguments are not a list")),
    }
}

fn text(args: &[Value], at: usize) -> Res<&str> {
    args.get(at).and_then(Value::as_str).ok_or_else(|| Failure::fallback("expected a text argument"))
}

fn flag(args: &[Value], at: usize) -> Res<bool> {
    args.get(at).and_then(Value::as_bool).ok_or_else(|| Failure::fallback("expected a boolean argument"))
}

fn number(args: &[Value], at: usize) -> Res<i64> {
    args.get(at).and_then(Value::as_i64).ok_or_else(|| Failure::fallback("expected an integer argument"))
}

fn object(args: &[Value], at: usize) -> Res<&Map<String, Value>> {
    args.get(at).and_then(Value::as_object).ok_or_else(|| Failure::fallback("expected an object argument"))
}

fn pins(args: &[Value], at: usize) -> Res<Pins> {
    Ok(Pins {
        release: text(args, at)?.to_string(),
        protocol: number(args, at + 1)?,
        protocol_min: number(args, at + 2)?,
        client_version: text(args, at + 3)?.to_string(),
    })
}

fn dispatch(name: &str, args: &[Value]) -> Res<Value> {
    let null = Value::Null;
    match name {
        "engine_error_text" => {
            let parts = ErrorParts {
                code: text(args, 0)?,
                message: text(args, 1)?,
                details: object(args, 2)?,
                command: text(args, 3)?,
                retry_after_ms: args.get(4),
                next: args.get(5),
                queue: args.get(6),
            };
            Ok(Value::String(hydra::engine_error_text(&parts)?))
        }
        "script_action" => Ok(hydra::script_action(text(args, 0)?)?.map_or(Value::Null, Value::String)),
        "engine_release" => Ok(hydra::engine_release(Path::new(text(args, 0)?)).map_or(Value::Null, Value::String)),
        "inspect_engine" => hydra::inspect_engine(Path::new(text(args, 0)?), flag(args, 1)?, &pins(args, 2)?),
        "client_stamps" => {
            let stamps = hydra::check_client_file(Path::new(text(args, 0)?), text(args, 1)?, flag(args, 2)?, &pins(args, 3)?)?;
            let one = |value: Option<String>| value.map_or(Value::Null, Value::String);
            let mut out = Map::new();
            out.insert("PROTOCOL".into(), one(stamps.protocol));
            out.insert("CLIENT_VERSION".into(), one(stamps.client_version));
            out.insert("HYDRA_RELEASE".into(), one(stamps.hydra_release));
            Ok(Value::Object(out))
        }
        "daemon_config" => hydra::daemon_config(object(args, 0)?, Path::new(text(args, 1)?)),
        "wedge_signal" => {
            let health = args.first().filter(|v| !v.is_null());
            Ok(hydra::wedge_signal(health, number(args, 1)?)?.map_or(Value::Null, |s| Value::String(s.into())))
        }
        "not_available" => {
            Ok(Value::String(api::not_available(text(args, 0)?, text(args, 1)?, object(args, 2)?, number(args, 3)?, text(args, 4)?)))
        }
        "validate_call" => {
            api::validate_call(args.first().unwrap_or(&null), args.get(1).unwrap_or(&null), &api::catalog().tool_names)?;
            Ok(Value::Null)
        }
        "job_listing" => {
            let records = args.first().and_then(Value::as_array).ok_or_else(|| Failure::fallback("records are not a list"))?;
            let limit = usize::try_from(number(args, 1)?).map_err(|_| Failure::fallback("negative limit"))?;
            Ok(Value::String(api::job_listing(records, limit)?))
        }
        "prologue_sha256" => Ok(Value::String(api::prologue_sha256(args.first().unwrap_or(&null))?)),
        "prologue_image_base" => Ok(Value::String(api::prologue_image_base(args.first().unwrap_or(&null))?.to_string())),
        "export_path_ok" => Ok(Value::Bool(api::export_path_ok(text(args, 0)?)?)),
        "owner_check" => {
            small::owner_check(args.first().unwrap_or(&null), text(args, 1)?, text(args, 2)?)?;
            Ok(Value::Null)
        }
        "integrity_scan" => integrity::scan(Path::new(text(args, 0)?)),
        "forbidden_drives" => {
            let setting = args.first().filter(|v| !v.is_null());
            Ok(Value::from(small::forbidden_drives(setting, text(args, 1)?)?))
        }
        "dot_component" => Ok(Value::Bool(small::has_dot_component(text(args, 0)?))),
        "parse_address" => {
            let base = u64::try_from(number(args, 1)?).map_err(|_| Failure::fallback("negative image base"))?;
            Ok(match api::parse_address(text(args, 0)?, base)? {
                api::Address::Mapped => json!({"mapped": true}),
                api::Address::Parsed { rva, bare } => json!({"rva": rva, "bare": bare.map(|v| v.to_string())}),
            })
        }
        "list_of" => Ok(Value::Array(api::list_of(args.first().unwrap_or(&null))?)),
        "options_bag" => Ok(Value::Object(api::options_bag(object(args, 0)?)?)),
        "script_options" => Ok(Value::Bool(api::script_options_dispatch(args.first().unwrap_or(&null))?)),
        "backups_op" => Ok(Value::String(api::backups_op(object(args, 0)?)?)),
        "job_kind" => Ok(Value::String(api::job_kind(text(args, 0)?).name().into())),
        "script_job_id_ok" => Ok(Value::Bool(api::script_job_id_ok(text(args, 0)?))),
        other => Err(Failure::fallback(format!("unknown native function {other}"))),
    }
}

// ---- outcomes -----------------------------------------------------------------------------------------------------

/// What the test's `rust(...)` / `python(...)` gave: `("ok", value)`, `("err", type, message)` or `("fallback",)`.
#[derive(Debug, PartialEq)]
enum Got {
    Ok(Value),
    Err(String, String),
    Fallback,
}

fn got<T>(result: Res<T>, ok: impl FnOnce(T) -> Value) -> Got {
    match result {
        Ok(value) => Got::Ok(ok(value)),
        Err(Failure::Fallback(_)) => Got::Fallback,
        Err(Failure::Raise(raise)) => Got::Err(raise.kind.name().to_string(), raise.message),
    }
}

/// `engine_call_rs(name, args_json)` and `json.loads` of its answer.
fn rust(name: &str, args: &str) -> Got {
    got(arguments(args).and_then(|list| dispatch(name, &list)), |value| {
        serde_json::from_str(&pytext::dumps(&value, Dumps::CompactAscii)).expect("the binding's answer is JSON")
    })
}

/// The recorder's `{"ok": v}` / `{"error": [type, message]}`.
fn python(outcome: &Value) -> Got {
    if let Some(value) = outcome.get("ok") {
        return Got::Ok(value.clone());
    }
    let error = list(&outcome["error"]);
    Got::Err(string(&error[0]).to_string(), string(&error[1]).to_string())
}

/// The base class `Parity`: counts what Rust answered and declined, compares the answered ones.
#[derive(Default)]
struct Parity {
    answered: usize,
    declined: usize,
}

impl Parity {
    fn same(&mut self, want: &Got, got: &Got, label: &str) {
        if *got == Got::Fallback {
            self.declined += 1;
            return;
        }
        self.answered += 1;
        assert_eq!(got, want, "{label}");
    }

    /// `tearDown`: Rust must have answered at least 60% of the inputs; returns the fallback count.
    fn finish(&self, group: &str) -> usize {
        let total = self.answered + self.declined;
        assert!(self.answered * 10 >= total * 6, "{group}: Rust declined too many inputs: {} of {total}", self.declined);
        eprintln!("{group}: {} answered, {} fell back", self.answered, self.declined);
        self.declined
    }
}

/// A group of `{"args", "python", "tree"?, "label"?}` cases through one binding name.
fn run_calls(group: &str, name: &str, cases: &Value, files: bool) -> Parity {
    let mut parity = Parity::default();
    for (index, case) in list(cases).iter().enumerate() {
        let label = format!("{group} {index}: {}", case.get("label").and_then(Value::as_str).unwrap_or(""));
        if files {
            let root = Root::new(group, index);
            root.build(case.get("tree"));
            parity.same(&python(&root.value(&case["python"])), &rust(name, &root.args(string(&case["args"]))), &label);
        } else {
            parity.same(&python(&case["python"]), &rust(name, string(&case["args"])), &label);
        }
    }
    parity
}

fn keys(value: &Value) -> Vec<&String> {
    value.as_object().map(|map| map.keys().collect()).unwrap_or_default()
}

// ---- EngineErrorParity --------------------------------------------------------------------------------------------

#[test]
fn engine_error_text_of_random_answers() {
    let fixture = &hydra_fixture()["error_text"];
    assert_eq!(list(&fixture["cases"]).len(), 1500);
    run_calls("error_text", "engine_error_text", &fixture["cases"], false).finish("error_text");
}

#[test]
fn engine_error_text_of_a_real_engine_error() {
    let case = &hydra_fixture()["error_text"]["engine_error"];
    let answer = rust("engine_error_text", string(&case["args"]));
    assert_eq!(answer, python(&case["python"]));
    let Got::Ok(Value::String(text)) = answer else { panic!("{answer:?}") };
    let parsed: Value = serde_json::from_str(&text).expect("the error text is JSON");
    assert_eq!(parsed["heldMs"], case["held_ms"]);
    assert_eq!(case["held_ms"], 7);
}

// ---- RetryParity --------------------------------------------------------------------------------------------------

#[test]
fn script_actions_in_bodies_and_files() {
    let cases = &hydra_fixture()["script_action"];
    assert_eq!(list(cases).len(), 34);
    run_calls("script_action", "script_action", cases, true).finish("script_action");
}

#[test]
fn the_command_lists() {
    for case in list(&hydra_fixture()["command_lists"]) {
        let command = string(&case["command"]);
        assert_eq!(Value::Bool(hydra::idempotent_command(command)), case["python"], "{command}");
        assert_eq!(case["python"], case["test"], "{command}");
    }
}

#[test]
fn wedge_signal_of_random_replies() {
    let cases = &hydra_fixture()["wedge_signal"];
    assert_eq!(list(cases).len(), (18 + 300) * 3);
    run_calls("wedge_signal", "wedge_signal", cases, false).finish("wedge_signal");
}

// ---- EngineInstallParity ------------------------------------------------------------------------------------------

#[test]
fn inspection_of_many_installs() {
    let cases = &hydra_fixture()["inspect_engine"];
    assert_eq!(list(cases).len(), 25);
    run_calls("inspect_engine", "inspect_engine", cases, true).finish("inspect_engine");
}

#[test]
fn release_of_odd_jars() {
    let cases = &hydra_fixture()["engine_release"];
    assert_eq!(list(cases).len(), 14);
    run_calls("engine_release", "engine_release", cases, true).finish("engine_release");
}

#[test]
fn client_stamps() {
    let cases = &hydra_fixture()["client_stamps"];
    assert_eq!(list(cases).len(), 801);
    run_calls("client_stamps", "client_stamps", cases, true).finish("client_stamps");
}

/// What Python wrote, without its own `hydra/scripts` folder: Hydralysis has no scripts of its own (DECISIONS.md).
fn without_own_scripts(mut want: Got) -> Got {
    if let Got::Ok(config) = &mut want {
        let folders = config["scriptPath"].as_array_mut().expect("scriptPath");
        assert_eq!(folders.len(), 2);
        let own = folders.remove(0);
        assert!(string(&own).ends_with("scripts") && !string(&own).ends_with("user-scripts"), "{own}");
    }
    want
}

#[test]
fn daemon_config_of_random_settings() {
    let cases = list(&hydra_fixture()["daemon_config"]);
    assert_eq!(cases.len(), 500);
    let mut parity = Parity::default();
    for (index, case) in cases.iter().enumerate() {
        let root = Root::new("daemon_config", index);
        let want = without_own_scripts(python(&root.value(&case["python"])));
        let answer = rust("daemon_config", &root.args(string(&case["args"])));
        parity.same(&want, &answer, &format!("case {index}"));
        if let (Got::Ok(want), Got::Ok(answer)) = (&want, &answer) {
            assert_eq!(keys(answer), keys(want), "case {index}: key order");
        }
    }
    parity.finish("daemon_config");
}

// ---- CatalogParity ------------------------------------------------------------------------------------------------

#[test]
fn catalog_hash_table_instructions_and_not_available() {
    let fixture = &api_fixture()["catalog"];
    assert_eq!(api::default_catalog_hash(), string(&fixture["hash"]));
    let table: Value = serde_json::from_str(api::tool_table_json()).expect("the tool table is JSON");
    assert_eq!(table, fixture["table"]);
    assert_eq!(keys(&table[0]["inputSchema"]["properties"]), keys(&fixture["table"][0]["inputSchema"]["properties"]), "property order");
    assert_eq!(api::instructions(string(&fixture["version"])), string(&fixture["instructions"]));
    assert_eq!(api::catalog_hash(&fixture["table"]), string(&fixture["hash"]));
    let cases = &fixture["not_available"];
    assert_eq!(list(cases).len(), 12);
    run_calls("not_available", "not_available", cases, false).finish("not_available");
}

#[test]
fn every_tool_table_the_python_hash_accepts_hashes_the_same() {
    let fixture = &api_fixture()["catalog"];
    let cases = list(&fixture["altered_tables"]);
    assert_eq!(cases.len(), 20);
    for case in cases {
        let mut altered = fixture["table"].clone();
        let index = usize::try_from(case["index"].as_u64().expect("an index")).expect("an index");
        altered[index]["description"] = case["description"].clone();
        let hashed = api::catalog_hash(&altered);
        assert_eq!(hashed, string(&case["python"]), "{case}");
        assert_ne!(hashed, string(&fixture["hash"]), "{case}");
    }
}

// ---- CallParity ---------------------------------------------------------------------------------------------------

#[test]
fn the_checks_before_a_tool_runs() {
    let fixture = &api_fixture()["check_call"];
    let cases = list(&fixture["cases"]);
    assert_eq!(cases.len(), 1500);
    let mut parity = Parity::default();
    for (index, case) in cases.iter().enumerate() {
        let mut answer = rust("validate_call", string(&case["args"]));
        if let Got::Ok(_) = answer {
            // the test: a passed check answers `args or {}`
            answer = Got::Ok(case["rust_ok_means"].clone());
        }
        parity.same(&python(&case["python"]), &answer, &format!("case {index}: {}", string(&case["args"])));
    }
    parity.finish("check_call");
    let unknown = &fixture["unknown_name"];
    assert_eq!(python(&unknown["python"]), Got::Err("ValueError".into(), "unknown tool 5".into()));
    assert_eq!(rust("validate_call", string(&unknown["args"])), Got::Fallback);
}

#[test]
fn hex_bytes() {
    let cases = list(&api_fixture()["hex_bytes"]);
    assert_eq!(cases.len(), 9);
    for case in cases {
        let data = bytes_of(&case["data"]);
        assert_eq!(api::hex_bytes_upper_spaced(&data), string(&case["python"]), "{} bytes", data.len());
    }
}

#[test]
fn job_listing() {
    let cases = &api_fixture()["job_listing"];
    assert_eq!(list(cases).len(), 302);
    run_calls("job_listing", "job_listing", cases, false).finish("job_listing");
}

#[test]
fn prologue_arguments_and_the_export_path() {
    let fixture = &api_fixture()["prologue"];
    let mut parity = run_calls("prologue_sha256", "prologue_sha256", &fixture["sha256"], false);
    for case in list(&fixture["image_base"]) {
        let answer = match rust("prologue_image_base", string(&case["args"])) {
            // the test: `int(...)` of the integer text
            Got::Ok(Value::String(digits)) => {
                let value: i128 = digits.parse().unwrap_or_else(|e| panic!("{digits}: {e}"));
                Got::Ok(i64::try_from(value).map(Value::from).unwrap_or_else(|_| Value::from(u64::try_from(value).expect("fits 64 bits"))))
            }
            other => other,
        };
        parity.same(&python(&case["python"]), &answer, string(&case["args"]));
    }
    for case in list(&fixture["md_path"]) {
        parity.same(&python(&case["python"]), &rust("export_path_ok", string(&case["args"])), string(&case["args"]));
    }
    assert_eq!(parity.answered + parity.declined, 11 + 19 + 28);
    parity.finish("prologue");
}

#[test]
fn the_small_helpers() {
    let fixture = &api_fixture()["small_helpers"];
    for case in list(&fixture["script_job_id_ok"]) {
        // the test indexed the answer, so a fallback was a failure too
        let args = string(&case["args"]);
        assert_eq!(rust("script_job_id_ok", args), Got::Ok(case["test"].clone()), "{args}");
    }
    let mut parity = run_calls("list_of", "list_of", &fixture["list_of"], false);
    let options = run_calls("options_bag", "options_bag", &fixture["options_bag"], false);
    parity.answered += options.answered;
    parity.declined += options.declined;
    for case in list(&fixture["script_options"]) {
        parity.same(&python(&case["expected"]), &rust("script_options", string(&case["args"])), string(&case["args"]));
    }
    for case in list(&fixture["backups_op"]) {
        assert_eq!(rust("backups_op", string(&case["args"])), python(&case["test"]), "{}", string(&case["args"]));
    }
    parity.finish("small_helpers");
}

// ---- AddressParity ------------------------------------------------------------------------------------------------

#[test]
fn parse_address() {
    let cases = list(&api_fixture()["parse_address"]);
    assert_eq!(cases.len(), 23);
    let mut parity = Parity::default();
    for case in cases {
        let args = string(&case["args"]);
        let answer = rust("parse_address", args);
        if answer == Got::Fallback {
            parity.declined += 1;
            continue;
        }
        if case["python"] == "mapped" {
            assert_eq!(answer, Got::Ok(json!({"mapped": true})), "{args}");
        } else {
            let want = python(&case["python"]);
            match &want {
                Got::Ok(rva) => {
                    let Got::Ok(found) = &answer else { panic!("{args}: {answer:?}") };
                    assert_eq!(&found["rva"], rva, "{args}");
                    match case["bare"].as_i64() {
                        Some(bare) => {
                            let text = found["bare"].as_str().unwrap_or_else(|| panic!("{args}: {found}"));
                            assert_eq!(text.parse::<i128>().expect("an integer"), i128::from(bare), "{args}");
                        }
                        None => assert!(found["bare"].is_null(), "{args}: {found}"),
                    }
                }
                _ => assert_eq!(answer, want, "{args}"),
            }
        }
        parity.answered += 1;
    }
    parity.finish("parse_address");
}

// ---- LeafParity ---------------------------------------------------------------------------------------------------

fn normalised(raw: &[u8], digest: &str, file: &str) -> Got {
    got(address_map::normalise_text(raw, digest, file), |done| {
        let record: Value = serde_json::from_str(&done.record_json).expect("the record is JSON");
        json!([done.map_sha256, done.entries, record])
    })
}

#[test]
fn address_map_normalisation() {
    let fixture = &leaf_fixture()["address_map"];
    let (digest, file) = (string(&fixture["digest"]), string(&fixture["file"]));
    let cases = list(&fixture["cases"]);
    assert_eq!(cases.len(), 1500);
    let mut parity = Parity::default();
    let mut valid = 0;
    for (index, case) in cases.iter().enumerate() {
        let raw = match case.get("text") {
            Some(text) => string(text).as_bytes().to_vec(),
            None => bytes_of(&case["raw"]),
        };
        let want = python(&case["python"]);
        let answer = normalised(&raw, digest, file);
        if let Got::Ok(want) = &want {
            valid += 1;
            if let Got::Ok(answer) = &answer {
                assert_eq!(keys(&answer[2]), keys(&want[2]), "case {index}: record key order");
            }
        }
        parity.same(&want, &answer, &format!("case {index}: {}", String::from_utf8_lossy(&raw[..raw.len().min(300)])));
    }
    assert!(valid > 30, "the generator must produce some valid maps");
    parity.finish("address_map");
}

const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn a_record_past_32_mib_is_refused_the_same_way() {
    let fixture = &leaf_fixture()["bulk_maps"]["emoji"];
    assert_eq!(fixture["max_rows"], address_map::MAX_ROWS);
    assert_eq!(fixture["max_bytes"], address_map::MAX_BYTES);
    // json.dumps({"sha256": DIGEST, "source": "bulk", "entries": rows}, ensure_ascii=False)
    let name = "\u{1F600}".repeat(20);
    let rows: Vec<String> = (0..address_map::MAX_ROWS)
        .map(|i| format!("{{\"name\": \"{name}\", \"hash\": \"0x{i:x}\", \"rva\": \"0x10\", \"source\": \"s\"}}"))
        .collect();
    let raw = format!("{{\"sha256\": \"{DIGEST}\", \"source\": \"bulk\", \"entries\": [{}]}}", rows.join(", ")).into_bytes();
    assert_eq!(raw.len(), usize::try_from(fixture["raw_len"].as_u64().expect("a length")).expect("a length"));
    assert_eq!(sha256_hex(&raw), string(&fixture["raw_sha256"]), "the rebuilt input is the test's");
    assert!(raw.len() < address_map::MAX_BYTES);
    let want = python(&fixture["python"]);
    assert_eq!(want, Got::Err("ValueError".into(), "normalized address map exceeds 32 MiB".into()));
    assert_eq!(normalised(&raw, DIGEST, string(&fixture["file"])), want);
}

#[test]
fn a_large_map_normalises_to_the_same_record() {
    let fixture = &leaf_fixture()["bulk_maps"]["big"];
    // json.dumps({"sha256": DIGEST, "source": "bulk", "entries": rows})
    let rows: Vec<String> = (0..20000u64)
        .map(|i| {
            format!("{{\"name\": \"n{i}\", \"hash\": \"0x{:x}\", \"rva\": \"rva:0x{:x}\", \"source\": \"s{}\"}}", i * 7, i % 65535, i % 9)
        })
        .collect();
    let raw = format!("{{\"sha256\": \"{DIGEST}\", \"source\": \"bulk\", \"entries\": [{}]}}", rows.join(", ")).into_bytes();
    assert_eq!(sha256_hex(&raw), string(&fixture["raw_sha256"]), "the rebuilt input is the test's");
    let done = address_map::normalise_text(&raw, DIGEST, string(&fixture["file"])).expect("Rust answers the large map");
    assert_eq!(done.map_sha256, string(&fixture["map_sha256"]));
    assert_eq!(Value::from(done.entries), fixture["entries"]);
    let record: Value = serde_json::from_str(&done.record_json).expect("the record is JSON");
    assert_eq!(Value::from(keys(&record).into_iter().cloned().collect::<Vec<_>>()), fixture["record_keys"]);
    assert_eq!(record["record_sha256"], fixture["record_sha256"]);
    assert_eq!(Value::from(list(&record["entries"])[..3].to_vec()), fixture["first_entries"]);
    // the whole record: `json.dumps(make(), ensure_ascii=False)` of Python's, hashed
    assert_eq!(sha256_hex(pytext::dumps(&record, Dumps::Spaced).as_bytes()), string(&fixture["record_dumps_sha256"]));
}

/// `engine_red4ext_rs`: the wanted values as decimal text, parsed to `u128` (a value past that falls back).
fn red4ext_lookup(hashes: bool, path: &Path, wanted: &Value, chunk: usize) -> Got {
    let mut set = HashSet::new();
    for item in list(wanted) {
        match string(item).parse::<u128>() {
            Ok(value) => {
                set.insert(value);
            }
            Err(_) => return Got::Fallback,
        }
    }
    let result = if hashes { red4ext::lookup_hashes(path, &set, chunk) } else { red4ext::lookup_rvas(path, &set, chunk) };
    got(result, Value::from)
}

#[test]
fn red4ext_lookups() {
    let tables = list(&leaf_fixture()["red4ext"]);
    assert_eq!(tables.len(), 60);
    let mut parity = Parity::default();
    for (index, table) in tables.iter().enumerate() {
        let root = Root::new("red4ext", index);
        let path = root.path.join(string(&table["file"]));
        fs::write(&path, bytes_of(&table["body"])).expect("table file");
        for check in list(&table["checks"]) {
            let chunk = usize::try_from(check["chunk"].as_u64().expect("a chunk")).expect("a chunk");
            let label = format!("table {index} chunk {chunk}");
            parity.same(&python(&root.value(&check["hashes"])), &red4ext_lookup(true, &path, &check["wanted"], chunk), &label);
            parity.same(&python(&root.value(&check["rva_hits"])), &red4ext_lookup(false, &path, &check["rvas"], chunk), &label);
        }
    }
    assert_eq!(parity.answered + parity.declined, 60 * 6 * 2);
    parity.finish("red4ext");
}

#[test]
fn integrity_scan() {
    let cases = &leaf_fixture()["integrity"];
    assert_eq!(list(cases).len(), 40);
    run_calls("integrity", "integrity_scan", cases, true).finish("integrity");
}

#[test]
fn job_owner_check() {
    let cases = list(&leaf_fixture()["owner_check"]);
    assert_eq!(cases.len(), 90);
    let mut parity = Parity::default();
    for case in cases {
        let mut answer = rust("owner_check", string(&case["args"]));
        if let Got::Ok(_) = answer {
            answer = Got::Ok(Value::Null);
        }
        parity.same(&python(&case["python"]), &answer, string(&case["args"]));
    }
    parity.finish("owner_check");
}

#[test]
fn forbidden_drives_and_dot_components() {
    let fixture = &leaf_fixture()["paths"];
    assert_eq!(list(&fixture["forbidden_drives"]).len(), 14 * 3);
    run_calls("forbidden_drives", "forbidden_drives", &fixture["forbidden_drives"], false).finish("forbidden_drives");
    for case in list(&fixture["dot_component"]) {
        let args = string(&case["args"]);
        assert_eq!(rust("dot_component", args), Got::Ok(case["test"].clone()), "{args}");
    }
}

#[test]
fn bounded_shared_reads() {
    let fixture = &leaf_fixture()["bounded_read"];
    assert_eq!(fixture["default_max_bytes"], small::DEFAULT_MAX_BYTES);
    let root = Root::new("bounded_read", 0);
    let target = root.path.join(string(&fixture["file"]));
    let mut parity = Parity::default();
    for case in list(&fixture["cases"]) {
        let size = usize::try_from(case["size"].as_u64().expect("a size")).expect("a size");
        fs::write(&target, vec![b'x'; size]).expect("metadata file");
        let answer = got(small::read_bytes(&target, case["budget"].as_u64().expect("a budget")), |data| json!({"$hex": hex(&data)}));
        parity.same(&python(&root.value(&case["python"])), &answer, string(&case["label"]));
    }
    assert_eq!(parity.answered + parity.declined, 30);
    parity.finish("bounded_read");
    assert!(matches!(small::read_bytes(&root.path.join("missing"), 10), Err(Failure::Fallback(_))));
}

// ---- the fallback census (run with --ignored --nocapture) -------------------------------------------------------

fn why(result: Res<Value>) -> Option<String> {
    match result {
        Err(Failure::Fallback(why)) => Some(why),
        _ => None,
    }
}

#[test]
#[ignore = "diagnostic: prints why Rust fell back, per group"]
fn fallback_census() {
    let groups: [(&str, &Value, &str, bool); 8] = [
        ("error_text", &hydra_fixture()["error_text"]["cases"], "engine_error_text", false),
        ("script_action", &hydra_fixture()["script_action"], "script_action", true),
        ("wedge_signal", &hydra_fixture()["wedge_signal"], "wedge_signal", false),
        ("client_stamps", &hydra_fixture()["client_stamps"], "client_stamps", true),
        ("daemon_config", &hydra_fixture()["daemon_config"], "daemon_config", true),
        ("check_call", &api_fixture()["check_call"]["cases"], "validate_call", false),
        ("job_listing", &api_fixture()["job_listing"], "job_listing", false),
        ("owner_check", &leaf_fixture()["owner_check"], "owner_check", false),
    ];
    let mut extra: Vec<(&str, &Value, &str, bool)> = vec![
        ("prologue_sha256", &api_fixture()["prologue"]["sha256"], "prologue_sha256", false),
        ("prologue_image_base", &api_fixture()["prologue"]["image_base"], "prologue_image_base", false),
        ("md_path", &api_fixture()["prologue"]["md_path"], "export_path_ok", false),
        ("list_of", &api_fixture()["small_helpers"]["list_of"], "list_of", false),
        ("options_bag", &api_fixture()["small_helpers"]["options_bag"], "options_bag", false),
        ("script_options", &api_fixture()["small_helpers"]["script_options"], "script_options", false),
        ("parse_address", &api_fixture()["parse_address"], "parse_address", false),
    ];
    extra.extend(groups);
    for (group, cases, name, files) in extra {
        let mut seen: Vec<(String, usize, String, String)> = Vec::new();
        for (index, case) in list(cases).iter().enumerate() {
            let root = files.then(|| Root::new(&format!("census-{group}"), index));
            let args = match &root {
                Some(root) => {
                    root.build(case.get("tree"));
                    root.args(string(&case["args"]))
                }
                None => string(&case["args"]).to_string(),
            };
            if let Some(reason) = why(arguments(&args).and_then(|list| dispatch(name, &list))) {
                let python = case.get("python").map(|p| p.to_string()).unwrap_or_default();
                match seen.iter_mut().find(|(r, ..)| *r == reason) {
                    Some(entry) => entry.1 += 1,
                    None => seen.push((reason, 1, string(&case["args"]).chars().take(300).collect(), python.chars().take(300).collect())),
                }
            }
        }
        for (reason, count, example, python) in seen {
            println!("CENSUS {group} | {count} | {reason} | {example} | {python}");
        }
    }
    let fixture = &leaf_fixture()["address_map"];
    let mut seen: Vec<(String, usize, String, String)> = Vec::new();
    for case in list(&fixture["cases"]) {
        let raw = match case.get("text") {
            Some(text) => string(text).as_bytes().to_vec(),
            None => bytes_of(&case["raw"]),
        };
        if let Err(Failure::Fallback(reason)) = address_map::normalise_text(&raw, string(&fixture["digest"]), string(&fixture["file"])) {
            match seen.iter_mut().find(|(r, ..)| *r == reason) {
                Some(entry) => entry.1 += 1,
                None => seen.push((
                    reason,
                    1,
                    String::from_utf8_lossy(&raw).chars().take(300).collect(),
                    case["python"].to_string().chars().take(300).collect(),
                )),
            }
        }
    }
    for (reason, count, example, python) in seen {
        println!("CENSUS address_map | {count} | {reason} | {example} | {python}");
    }
}

// ---- the fallback inputs on the exe's path ------------------------------------------------------------------------
//
// With Python gone there is no fallback: the exe (rust/crates/hydralysis-mcp and the crates it calls) answers every input itself.
// The tests below feed exactly the inputs the binding declined to the functions the exe calls, the way the exe calls them
// (JSON parsed by plain `serde_json`, as `wire.rs` and `hy_store::config::read_settings` do, so an integer past 64 bits
// arrives as a float), and compare with Python's recorded answer. The exe must give Python's answer; the only differences
// allowed are the decisions in rust/tests-data/python-parity/DECISIONS.md, each named where it is allowed.

/// The cases of a group the binding declined, with their root rebuilt; `f` gets (case, argument JSON text with the root).
fn declined(group: &str, name: &str, cases: &Value, files: bool, mut f: impl FnMut(&Value, &str, Option<&Root>)) -> usize {
    let mut count = 0;
    for (index, case) in list(cases).iter().enumerate() {
        let root = files.then(|| Root::new(&format!("exe-{group}"), index));
        let args = match &root {
            Some(root) => {
                root.build(case.get("tree"));
                root.args(string(&case["args"]))
            }
            None => string(&case["args"]).to_string(),
        };
        if rust(name, &args) == Got::Fallback {
            count += 1;
            f(case, &args, root.as_ref());
        }
    }
    count
}

/// `Link::idempotent` (hy-host link.rs): `script_action(first).ok().flatten()`, a declined body counts as no action.
fn exe_script_action(args: &str) -> Value {
    let list = arguments_as_exe(args);
    hydra::script_action(string(&list[0])).ok().flatten().map_or(Value::Null, Value::String)
}

/// The arguments as plain `serde_json` reads them (an integer past 64 bits becomes a float, as in the exe).
fn arguments_as_exe(args: &str) -> Vec<Value> {
    match serde_json::from_str(args).expect("arguments") {
        Value::Array(items) => items,
        other => panic!("not a list: {other}"),
    }
}

#[test]
fn exe_script_action_of_every_body() {
    // NaN, 1e999 and integers past 64 bits included (Python reads the action beside them; once a port gap)
    let cases = list(&hydra_fixture()["script_action"]);
    for (index, case) in cases.iter().enumerate() {
        let root = Root::new("exe-script_action", index);
        root.build(case.get("tree"));
        let args = root.args(string(&case["args"]));
        assert_eq!(exe_script_action(&args), root.value(&case["python"])["ok"], "{args}");
    }
    assert_eq!(cases.len(), 34);
}

/// `hy_orch::connection::write_daemon_config` / `hy_host::link::write_daemon_config`: the settings as the exe reads them.
fn exe_daemon_config(args: &str) -> Got {
    let list = arguments_as_exe(args);
    got(hydra::daemon_config(list[0].as_object().expect("settings"), Path::new(string(&list[1]))), |value| value)
}

/// Whether ARGS (JSON text) holds an integer past 64 bits: `serde_json` reads it as a float, Python as the integer.
fn has_big_integer(args: &str) -> bool {
    pytext::has_big_integer(args.as_bytes())
}

#[test]
fn exe_daemon_config_of_unusual_settings() {
    // Every case on the exe's path. The one difference is a decision (DECISIONS.md, daemon_config): an integer past 64
    // bits is refused up front, where Python wrote it for the engine, whose launcher then refused to start.
    let (mut same, mut decided) = (0, 0);
    for (index, case) in list(&hydra_fixture()["daemon_config"]).iter().enumerate() {
        let root = Root::new("exe-daemon_config", index);
        root.build(case.get("tree"));
        let args = root.args(string(&case["args"]));
        let (exe, want) = (exe_daemon_config(&args), without_own_scripts(python(&root.value(&case["python"]))));
        if exe == want {
            same += 1;
            continue;
        }
        let Got::Err(class, message) = &exe else { panic!("{args}: {exe:?} != {want:?}") };
        assert!(has_big_integer(&args), "{args}: {exe:?} != {want:?}");
        assert_eq!(class, "ValueError", "{args}");
        assert!(message.contains("must be an integer the engine can read (64 bits at most)"), "{args}: {message}");
        decided += 1;
    }
    assert_eq!((same + decided, decided > 0), (500, true), "{same} same, {decided} decided");
}

/// `argument_check` (rust/crates/hydralysis-mcp tools.rs): the call as `wire.rs` parsed it, the tool's own name as the catalog.
fn exe_check_call(args: &str) -> Got {
    // server.rs refuses a name outside the catalog (`ValueError: unknown tool ...`) before `argument_check` runs
    let list = arguments_as_exe(args);
    got(api::validate_call(&list[0], &list[1], &api::catalog().tool_names), |()| Value::Null)
}

/// Every recorded call is checked by the exe as Python checks it, but for an integer past 64 bits in the arguments: the exe
/// reads its MCP arguments with serde_json, which holds such a number as a float, so where both refuse the words may differ
/// (DECISIONS.md, "integers past 64 bits in MCP arguments").
#[test]
fn exe_check_call_of_every_call() {
    let (mut same, mut decided) = (0, 0);
    for case in list(&api_fixture()["check_call"]["cases"]) {
        let args = string(&case["args"]);
        let answer = match exe_check_call(args) {
            Got::Ok(_) => Got::Ok(case["rust_ok_means"].clone()),
            other => other,
        };
        let want = python(&case["python"]);
        if answer == want {
            same += 1;
            continue;
        }
        assert!(has_big_integer(args), "{args}: {answer:?} != {want:?}");
        assert!(matches!((&answer, &want), (Got::Err(..), Got::Err(..))), "{args}: both refuse: {answer:?} != {want:?}");
        decided += 1;
    }
    assert_eq!(same + decided, 1500, "{same} same, {decided} decided");
    println!("check_call: {same} same, {decided} integers past 64 bits refused in other words");
}

#[test]
fn exe_client_stamps_of_non_ascii_protocols() {
    // once a port gap: the binding declined a non-ASCII PROTOCOL stamp; none is declined now, all are compared above
    let count = declined("client_stamps", "client_stamps", &hydra_fixture()["client_stamps"], true, |case, args, root| {
        assert_eq!(rust("client_stamps", args), python(&root.expect("a root").value(&case["python"])), "{args}");
    });
    assert_eq!(count, 0);
}

/// `hy_host::link::engine_error` / `hy_orch::connection::build_error` and the trace tool: `engine_error_text` of the parts
/// as the exe parsed the reply.
#[test]
fn exe_engine_error_text_of_non_string_output() {
    for case in list(&hydra_fixture()["error_text"]["cases"]) {
        let args = string(&case["args"]);
        if has_big_integer(args) {
            continue; // not a reply the engine (Java, 64-bit numbers) can send
        }
        let list = arguments_as_exe(args);
        let parts = ErrorParts {
            code: string(&list[0]),
            message: string(&list[1]),
            details: list[2].as_object().expect("details"),
            command: string(&list[3]),
            retry_after_ms: list.get(4),
            next: list.get(5),
            queue: list.get(6),
        };
        let answer = got(hydra::engine_error_text(&parts), Value::String);
        assert_eq!(answer, python(&case["python"]), "{args}");
    }
}

/// `hy_host::address_maps::failed`: a declined map is refused as "address map must be UTF-8 JSON".
fn exe_import_map(raw: &[u8], digest: &str, file: &str) -> Got {
    match normalised(raw, digest, file) {
        Got::Fallback => Got::Err("ValueError".into(), "address map must be UTF-8 JSON".into()),
        other => other,
    }
}

#[test]
fn exe_import_map_of_every_map() {
    // UTF-16/32, NaN, numbers past 64 bits, a sha256 that is not text: once port gaps, Python's answer now. The one decision
    // (DECISIONS.md, address_map): a lone surrogate Python keeps in the record makes its record hash raise
    // UnicodeEncodeError; the exe refuses the map as not UTF-8 JSON.
    let fixture = &leaf_fixture()["address_map"];
    let (digest, file) = (string(&fixture["digest"]), string(&fixture["file"]));
    let (mut same, mut decided) = (0, 0);
    for case in list(&fixture["cases"]) {
        let raw = match case.get("text") {
            Some(text) => string(text).as_bytes().to_vec(),
            None => bytes_of(&case["raw"]),
        };
        let (exe, want) = (exe_import_map(&raw, digest, file), python(&case["python"]));
        if exe == want {
            same += 1;
        } else {
            assert!(
                matches!(&want, Got::Err(class, _) if class == "UnicodeEncodeError"),
                "{}: {exe:?} != {want:?}",
                String::from_utf8_lossy(&raw)
            );
            assert_eq!(exe, Got::Err("ValueError".into(), "address map must be UTF-8 JSON".into()));
            decided += 1;
        }
    }
    assert_eq!(same + decided, 1500, "{decided} decided");
}

#[test]
fn exe_prologue_address_and_export_path_inputs() {
    let fixture = &api_fixture()["prologue"];
    for (group, name) in [("image_base", "prologue_image_base"), ("md_path", "export_path_ok")] {
        declined(group, name, &fixture[group], false, |case, args, _| {
            let answer = match rust(name, args) {
                Got::Ok(Value::String(digits)) => Got::Ok(Value::from(digits.parse::<i64>().expect("an integer"))),
                other => other,
            };
            assert_eq!(answer, python(&case["python"]), "{args}");
        });
    }
    for case in list(&api_fixture()["parse_address"]) {
        let args = string(&case["args"]);
        if rust("parse_address", args) == Got::Fallback {
            assert_eq!(rust("parse_address", args), python(&case["python"]), "{args}");
        }
    }
}
