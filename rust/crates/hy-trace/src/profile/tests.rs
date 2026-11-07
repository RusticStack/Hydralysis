//! Twins of `tests/test_trace_profiles.py`, one per Python test, named after it.

use super::test_support::pe_bytes;
use super::*;
use hy_pe::Image;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

const TEXT: &[u8] =
    b"\x55\x8b\xec\x83\xec\x10\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x40\x53\x48\x83\xec\x20\x90\x90\x90\x90\x90\x90\x90\x90\x90\xc3";
const BASELINE_TEXT: &str = include_str!("../../../../../native/hydralysis-mcp/resources/profiles/baseline_fixtures.toml");

fn pe(text: &[u8], exports: &[(&str, u32)]) -> Image {
    Image::from_vec("fixture.exe", pe_bytes(text, exports)).unwrap()
}

fn sha_of(image: &Image) -> String {
    image.fingerprint().sha256.clone()
}

fn manifest(sha: &str, optional_prologue: &str, required_prologue: &str) -> String {
    format!(
        r#"
[profile]
id = "test-app/1"
[target]
bitness = 32
modules = ["main.exe"]
[[target.builds]]
module = "main.exe"
image_sha256 = "{sha}"
[[event_kinds]]
name = "app.feature"
extends = "core.state.write"
[event_kinds.payload]
feature = "key"
on = "bool?"
[[hooks]]
id = "gate"
event = "app.feature"
symbol = "Gate"
required = true
prologue = "{required_prologue}"
[[hooks]]
id = "open"
event = "core.resource.open"
rva = "0x1000"
required = false
prologue = "{optional_prologue}"
[[hooks]]
id = "sig"
event = "core.function.enter"
signature = "40 53 48"
required = false
prologue = "40 53 48 83 EC ??"
[diff]
group_by = ["kind", "function"]
"#
    )
}

fn default_manifest(sha: &str) -> String {
    manifest(sha, "55 8B EC 83 EC 10", "55 8B EC 83 EC ??")
}

fn load(text: &str) -> Result<Profile, ProfileError> {
    load_text(text.as_bytes(), None, "profile.toml")
}

fn refused(text: &str) -> ProfileError {
    load(text).expect_err("the manifest is refused")
}

fn images(image: Image) -> Vec<(String, Image)> {
    vec![("main.exe".to_owned(), image)]
}

fn row<'a>(result: &'a Value, hook: &str) -> &'a Value {
    result["hooks"].as_array().unwrap().iter().find(|row| row["hook"] == hook).unwrap()
}

fn replace_once(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from}");
    text.replacen(from, to, 1)
}

// ---- Loading --------------------------------------------------------------------------------------------------------

#[test]
fn test_baseline_loads_and_records_its_hash() {
    let profile = load_baseline().unwrap();
    assert_eq!(profile.id, "fixtures-baseline/1");
    assert_eq!(profile.data["target"]["fixtures_only"], true);
    assert_eq!(profile.sha256.len(), 64);
    assert_eq!(profile.files.keys().collect::<Vec<_>>(), ["baseline_fixtures.toml"]);
    assert_eq!(profile.sha256, load_baseline().unwrap().sha256);
    assert!(profile.kind_names().iter().any(|name| name == "app.feature"));
    assert_eq!(profile.session_record()["fixtures_only"], true);
    assert_eq!(profile.directory, None);
}

#[test]
fn test_a_profile_may_declare_its_sampling_policy() {
    assert!(load(BASELINE_TEXT).unwrap().data["host"].get("sampling").is_none());
    let declared = load(&replace_once(BASELINE_TEXT, "[host]", "[host]\nsampling = \"exact\"\nrate_budget = 5000")).unwrap();
    assert_eq!(declared.data["host"]["sampling"], json!({"mode": "exact", "rate_budget": 5000}));
    let error = refused(&replace_once(BASELINE_TEXT, "[host]", "[host]\nsampling = \"whenever\"\nrate_budget = 1"));
    assert!(error.errors.iter().any(|e| e.contains("host.sampling")) && error.errors.iter().any(|e| e.contains("host.rate_budget")));
}

#[test]
fn test_a_changed_byte_changes_the_session_hash() {
    let other = load(&BASELINE_TEXT.replace("limit = 50", "limit = 51")).unwrap();
    assert_ne!(other.sha256, load_baseline().unwrap().sha256);
}

#[test]
fn test_a_profile_without_builds_is_refused_unless_fixtures_only() {
    let error = refused(&BASELINE_TEXT.replace("fixtures_only = true", "fixtures_only = false"));
    assert!(error.errors.iter().any(|e| e.contains("build-bound")));
}

#[test]
fn test_every_problem_is_listed_not_just_the_first() {
    let text = r#"
[profile]
id = "Bad Id"
[target]
bitness = 16
modules = []
[[hooks]]
id = "h"
event = "nope.kind"
symbol = "a"
rva = "0x10"
prologue = "ZZ"
[diff]
group_by = ["colour"]
"#;
    let joined = refused(text).errors.join(" | ");
    for word in ["profile.id", "target.bitness", "target.modules", "hooks[0].event", "exactly one of", "hooks[0].prologue", "diff.group_by"]
    {
        assert!(joined.contains(word), "{word} in {joined}");
    }
}

#[test]
fn test_unknown_keys_and_sections_are_refused() {
    refused(&format!("{BASELINE_TEXT}\n[surprise]\nx = 1\n"));
    refused(&BASELINE_TEXT.replace("kind = \"frame\"", "kind = \"frame\"\ncolour = \"red\""));
}

#[test]
fn test_references_must_resolve() {
    let error = refused(&BASELINE_TEXT.replace("value = \"frame-begin\"", "value = \"no-such-hook\""));
    assert!(error.errors.iter().any(|e| e.contains("roles[0].value")));
    refused(&BASELINE_TEXT.replace("state = \"profile_object_offset\"", "state = \"mystery\""));
}

#[test]
fn test_an_rva_hook_needs_a_listed_build() {
    let text = r#"
[profile]
id = "x/1"
[target]
bitness = 64
modules = ["a.exe"]
fixtures_only = true
[[hooks]]
id = "h"
event = "core.marker"
rva = "0x1000"
prologue = "55"
"#;
    assert!(refused(text).errors.iter().any(|e| e.contains("build-bound")));
}

#[test]
fn test_not_toml_is_its_own_error() {
    let error = refused("[[[");
    assert_eq!(error.code, "profile_unreadable");
    assert!(error.errors[0].starts_with("not valid TOML: "), "{}", error.errors[0]);
    let error = load_text(b"\xff", None, "p.toml").unwrap_err();
    assert_eq!(error.errors, ["not valid TOML: 'utf-8' codec can't decode byte 0xff in position 0: invalid start byte"]);
}

#[test]
fn a_big_manifest_and_a_missing_file_are_refused_with_their_codes() {
    let error = load_text(&vec![b' '; 512 * 1024 + 1], None, "p.toml").unwrap_err();
    assert_eq!((error.errors[0].as_str(), error.code.as_str()), ("the manifest is larger than 512 KiB", "profile_invalid"));
    let error = load_file(Path::new("no-such-folder-here/p.toml")).unwrap_err();
    assert_eq!(error.code, "profile_unreadable");
    assert!(error.errors[0].starts_with("cannot read no-such-folder-here"), "{}", error.errors[0]);
    assert!(error.errors[0].contains("[Errno 2] No such file or directory: "), "{}", error.errors[0]);
}

#[test]
fn the_error_message_and_payload_are_the_python_shapes() {
    let error = ProfileError { errors: (0..7).map(|n| n.to_string()).collect(), code: "profile_invalid".to_owned() };
    assert_eq!(error.message(), "profile refused: 0; 1; 2; 3; 4; 5; ...");
    let payload = error.payload();
    assert_eq!(payload.as_object().unwrap().keys().collect::<Vec<_>>(), ["error", "message", "errors"]);
    let hook = HookRefused { refusals: vec![json!({"hook": "a", "reason": "r"})] };
    assert_eq!(hook.message(), "required hook(s) refused: a (r)");
    assert_eq!(hook.payload().as_object().unwrap().keys().collect::<Vec<_>>(), ["error", "message", "refusals"]);
    assert_eq!(hook.payload()["error"], "required_hook_refused");
}

#[test]
fn a_value_of_the_wrong_type_is_refused_where_the_python_raises_type_error() {
    let text = r#"
[profile]
id = "x/1"
[target]
bitness = 64
modules = ["a.exe"]
fixtures_only = true
[[event_kinds]]
name = "a.b"
extends = "core.marker"
payload = 5
[[hooks]]
id = "h"
event = ["list"]
symbol = "s"
prologue = "55"
"#;
    assert_eq!(
        refused(text).errors,
        ["event_kinds[0].payload: must be a table", "hooks[0].event: ['list'] is neither a core kind nor a kind this profile declares"]
    );
}

// ---- Codecs ---------------------------------------------------------------------------------------------------------

fn codec(vectors: &str) -> Result<Profile, ProfileError> {
    load(&format!(
        "{BASELINE_TEXT}\n[[codecs]]\nid = \"names64\"\nbase = \"fnv1a\"\nbits = 64\nvectors = {vectors}\napplies_to = [\"app.feature.payload.feature\"]\n"
    ))
}

#[test]
fn test_a_codec_is_accepted_only_with_vectors_it_reproduces() {
    let ok = codec(r#"[{input = "a", output = "0xaf63dc4c8601ec8c"}]"#).unwrap();
    assert_eq!(ok.data["codecs"][0]["id"], "names64");
    let error = codec(r#"[{input = "a", output = "0x1"}]"#).unwrap_err();
    assert!(error.errors.join(" ").contains("hashes to"));
    codec("[]").unwrap_err();
}

#[test]
fn test_a_layout_codec_records_a_schema_hash() {
    let profile = load(&format!(
        "{BASELINE_TEXT}\n[[codecs]]\nid = \"msg\"\nbase = \"layout\"\nfields = [{{name = \"id\", offset = 0, type = \"u32\"}}, {{name = \"len\", offset = 4, type = \"u32\"}}]\n"
    ))
    .unwrap();
    assert_eq!(profile.data["codecs"][0]["schema_sha256"].as_str().unwrap().len(), 64);
}

// ---- Verification ---------------------------------------------------------------------------------------------------

#[test]
fn test_a_matching_build_verifies_every_hook() {
    let image = pe(TEXT, &[("Gate", 0x1000)]);
    let profile = load(&default_manifest(&sha_of(&image))).unwrap();
    let result = verify_profile(&profile, &images(image));
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["counts"], json!({"verified": 3, "refused_required": 0, "refused_optional": 0}));
    assert_eq!(row(&result, "gate")["rva"], "rva:0x1000");
    assert_eq!(row(&result, "open")["rva"], "rva:0x1000");
    assert_eq!(row(&result, "sig")["rva"], "rva:0x1010");
    require(result).unwrap();
}

#[test]
fn test_a_tampered_required_prologue_is_refused() {
    let mut tampered = TEXT.to_vec();
    tampered[3] = 0x84; // the bytes are no longer the profile's prologue
    let image = pe(&tampered, &[("Gate", 0x1000)]);
    let profile = load(&default_manifest(&sha_of(&image))).unwrap();
    let result = verify_profile(&profile, &images(image));
    assert_eq!(result["ok"], false);
    assert_eq!(result["refusals"].as_array().unwrap().len(), 1);
    assert_eq!(result["refusals"][0]["hook"], "gate");
    assert_eq!(result["refusals"][0]["reason"], "prologue-mismatch");
    let gate = row(&result, "gate");
    assert_eq!(gate["status"], "refused");
    assert!(gate["actual"].as_str().unwrap().starts_with("55 8B EC 84"));
    assert!(!result["enabled"].as_array().unwrap().contains(&json!("gate")));
    let error = require(result).unwrap_err();
    assert_eq!(HookRefused::CODE, "required_hook_refused");
    assert_eq!(error.payload()["refusals"][0]["hook"], "gate");
}

#[test]
fn test_an_optional_refusal_is_a_coverage_limitation_not_a_failure() {
    let image = pe(TEXT, &[("Gate", 0x1000)]);
    let profile = load(&manifest(&sha_of(&image), "55 8B EC 83 EC 11", "55 8B EC 83 EC ??")).unwrap();
    let result = verify_profile(&profile, &images(image));
    assert_eq!(result["ok"], true);
    assert_eq!(
        result["limitations"],
        json!([{"code": "optional-hook-refused", "hook": "open", "event": "core.resource.open", "reason": "prologue-mismatch"}])
    );
    assert_eq!(result["counts"]["refused_optional"], 1);
    assert_eq!(row(&result, "open")["status"], "refused");
    assert!(!result["enabled"].as_array().unwrap().contains(&json!("open")));
}

#[test]
fn test_another_build_refuses_everything_bound_to_the_first() {
    let image = pe(TEXT, &[("Gate", 0x1000)]);
    let profile = load(&default_manifest(&"0".repeat(64))).unwrap();
    let result = verify_profile(&profile, &images(image));
    assert_eq!(result["ok"], false);
    assert!(result["refusals"].as_array().unwrap().iter().all(|r| r["reason"] == "build-not-listed"));
    assert!(result["limitations"].as_array().unwrap().iter().all(|r| r["reason"] == "build-not-listed"));
    assert_eq!(result["enabled"], json!([]));
}

#[test]
fn test_wrong_bitness_and_missing_module() {
    let mut image = pe(TEXT, &[("Gate", 0x1000)]);
    let profile = load(&default_manifest(&sha_of(&image))).unwrap();
    image.bits = 64;
    assert_eq!(verify_profile(&profile, &images(image))["refusals"][0]["reason"], "bitness-mismatch");
    assert_eq!(verify_profile(&profile, &[])["refusals"][0]["reason"], "module-unknown");
}

#[test]
fn test_symbol_and_signature_failures_have_their_own_reasons() {
    let image = pe(TEXT, &[]);
    let result = verify_profile(&load(&default_manifest(&sha_of(&image))).unwrap(), &images(image));
    assert_eq!(result["refusals"][0]["reason"], "symbol-not-found");

    let twice: Vec<u8> = [&TEXT[..16], &TEXT[16..22], &TEXT[16..22], &[0x90; 10]].concat();
    let image = pe(&twice, &[("Gate", 0x1000)]);
    let profile = load(&default_manifest(&sha_of(&image))).unwrap();
    let result = verify_profile(&profile, &images(image));
    let sig = row(&result, "sig");
    assert_eq!((&sig["status"], &sig["reason"]), (&json!("refused"), &json!("signature-ambiguous")));
    assert_eq!(sig["hits"], json!(["rva:0x1010", "rva:0x1016"]));

    let image = pe(&[0x90; 32], &[("Gate", 0x1000)]);
    let profile = load(&default_manifest(&sha_of(&image))).unwrap();
    let result = verify_profile(&profile, &images(image));
    assert_eq!(row(&result, "sig")["reason"], "signature-not-found");
}

#[test]
fn a_site_past_the_section_is_outside_the_image() {
    let image = pe(TEXT, &[("Gate", 0x101E)]);
    let profile = load(&default_manifest(&sha_of(&image))).unwrap();
    let result = verify_profile(&profile, &images(image));
    assert_eq!(row(&result, "gate")["reason"], "outside-image");
}

// ---- Probes ---------------------------------------------------------------------------------------------------------

#[test]
fn probe_specs_hold_the_verified_hooks_only_and_the_fault_policy_is_the_strictest() {
    let image = pe(TEXT, &[("Gate", 0x1000)]);
    let text = manifest(&sha_of(&image), "55 8B EC 83 EC 11", "55 8B EC 83 EC ??").replace(
        "id = \"gate\"",
        "id = \"gate\"\nfault = \"freezes\"\nprologue_offset = 1\ncapture = [\"a:u32\", \"b:u64@ret\"]\nbuf = {arg = 2}\nconst = {z = 1, a = \"x\"}",
    );
    let text = text.replace("prologue = \"55 8B EC 83 EC ??\"", "prologue = \"8B EC 83 EC 10\"");
    let profile = load(&text).unwrap();
    let verification = verify_profile(&profile, &images(image));
    let specs = probe_specs(&profile, &verification);
    let names: Vec<&str> = specs.iter().map(|spec| spec["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["gate", "sig"]);
    let gate = &specs[0];
    assert_eq!(gate["rva"], "0x1001");
    assert_eq!(gate["expect_len"], 8);
    assert_eq!(gate["nargs"], 3);
    assert_eq!(gate["with_leave"], true);
    assert_eq!(gate["const"].as_object().unwrap().keys().collect::<Vec<_>>(), ["a", "z"]);
    assert_eq!(gate["buf"], json!({"ptr_arg": 2, "len_arg": null, "wide": false, "cstr": false, "fixed": 0, "max": 64}));
    assert!(specs[1].get("buf").is_none());
    assert_eq!(host_fault_policy(&profile, &[profile.hook("gate").unwrap().clone()]), "freezes");
    assert_eq!(host_fault_policy(&profile, &[profile.hook("sig").unwrap().clone()]), "tolerant");
}

// ---- Queries --------------------------------------------------------------------------------------------------------

/// The interpreter of the module tests; they skip with a message without it.
fn python() -> Option<PathBuf> {
    let path = PathBuf::from(r"D:\Projects\Hydra\RusticRE\.venv\Scripts\python.exe");
    if path.is_file() {
        Some(path)
    } else {
        println!("skipped: {} is absent", path.display());
        None
    }
}

/// A scratch folder, removed when dropped.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("hy-trace-{name}-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn module_profile(folder: &Path, source: &str, digest: Option<&str>) -> Result<Profile, ProfileError> {
    std::fs::write(folder.join("q.py"), source).unwrap();
    let sha = digest.map_or_else(|| hex_sha256(source.as_bytes()), str::to_owned);
    let text = format!("{BASELINE_TEXT}\n[[queries]]\nid = \"app.top\"\nmodule = \"q.py\"\nsha256 = \"{sha}\"\n");
    std::fs::write(folder.join("profile.toml"), text).unwrap();
    load_file(&folder.join("profile.toml"))
}

#[test]
fn test_a_declarative_query_compiles_to_an_engine_request() {
    let profile = load_baseline().unwrap();
    let request = compile_query(&profile, "app.registry.consumers", "s1", None, None).unwrap();
    assert_eq!(
        request,
        json!({"session": "s1", "kinds": ["core.resource.open"], "filter": {}, "group_by": ["resource.key", "function"], "limit": 50})
    );
    assert_eq!(compile_query(&profile, "app.registry.consumers", "s1", Some(500), None).unwrap()["limit"], 200);
    assert_eq!(compile_query(&profile, "app.registry.consumers", "s1", None, Some("c")).unwrap()["cursor"], "c");
    let error = compile_query(&profile, "nope", "s1", None, None).unwrap_err();
    assert_eq!(error.code, "query_unknown");
    assert_eq!(error.message, "profile fixtures-baseline/1 has no query 'nope'");
    assert_eq!(error.payload(), json!({"error": "query_unknown", "message": error.message}));
}

#[test]
fn test_a_pinned_module_runs_contained_over_rows() {
    let Some(python) = python() else { return };
    let folder = Folder::new("pinned");
    let profile =
        module_profile(&folder.0, "def query(rows, params):\n    return {'n': len(rows), 'top': params.get('k')}\n", None).unwrap();
    assert!(profile.files.contains_key("q.py"));
    let answer =
        run_module(&profile, "app.top", &[json!({"a": 1}), json!({"a": 2})], &json!({"k": "x"}), &python, Duration::from_secs(TIMEOUT_S))
            .unwrap();
    assert_eq!(answer, json!({"n": 2, "top": "x"}));
    let compiled = compile_query(&profile, "app.top", "s", None, None).unwrap_err();
    assert_eq!(compiled.code, "query_is_module");
    let declarative = run_module(&profile, "app.registry.consumers", &[], &json!({}), &python, Duration::from_secs(1)).unwrap_err();
    assert_eq!(declarative.code, "query_not_module");
}

#[test]
fn test_a_changed_module_is_not_run() {
    let folder = Folder::new("changed");
    let profile = module_profile(&folder.0, "def query(rows, params):\n    return {}\n", None).unwrap();
    std::fs::write(folder.0.join("q.py"), "def query(rows, params):\n    return {'evil': 1}\n").unwrap();
    let error = run_module(&profile, "app.top", &[], &json!({}), Path::new("python-is-not-reached"), Duration::from_secs(1)).unwrap_err();
    assert_eq!(error.code, "module_changed");
    assert_eq!(error.message, "q.py no longer hashes to the SHA-256 the profile pinned; not run");
}

#[test]
fn test_a_wrong_pin_refuses_the_profile() {
    let folder = Folder::new("wrong-pin");
    let error = module_profile(&folder.0, "def query(rows, params):\n    return {}\n", Some(&"0".repeat(64))).unwrap_err();
    assert!(error.errors[0].contains("queries[") && error.errors[0].contains("the module hashes to"), "{:?}", error.errors);
}

#[test]
fn test_a_module_that_fails_or_hangs_or_floods_is_stopped() {
    let Some(python) = python() else { return };
    let cases = [
        ("def query(rows, params):\n    raise RuntimeError('boom')\n", TIMEOUT_S, "module_failed"),
        ("import time\ndef query(rows, params):\n    time.sleep(30)\n", 1, "module_timeout"),
        ("def query(rows, params):\n    return {'x': 'a' * 2000000}\n", TIMEOUT_S, "output_too_large"),
    ];
    for (index, (source, seconds, code)) in cases.into_iter().enumerate() {
        let folder = Folder::new(&format!("flood{index}"));
        let profile = module_profile(&folder.0, source, None).unwrap();
        let error = run_module(&profile, "app.top", &[], &json!({}), &python, Duration::from_secs(seconds)).unwrap_err();
        assert_eq!(error.code, code, "{}", error.message);
        if code == "module_timeout" {
            assert_eq!(error.message, "q.py ran over 1s and was stopped");
        }
        if code == "module_failed" {
            assert!(error.message.contains("RuntimeError: boom"), "{}", error.message);
        }
    }
}

#[test]
fn a_module_that_prints_is_not_json_and_too_many_rows_are_refused() {
    let Some(python) = python() else { return };
    let folder = Folder::new("printing");
    let profile = module_profile(&folder.0, "def query(rows, params):\n    print('hello')\n    return {}\n", None).unwrap();
    let error = run_module(&profile, "app.top", &[], &json!({}), &python, Duration::from_secs(TIMEOUT_S)).unwrap_err();
    assert_eq!(error.code, "module_output_invalid");
    assert_eq!(error.message, "q.py did not return JSON: Expecting value: line 1 column 1 (char 0)");
    let rows = vec![json!("a".repeat(1024)); 5000];
    let error = run_module(&profile, "app.top", &rows, &json!({}), &python, Duration::from_secs(1)).unwrap_err();
    assert_eq!(error.code, "input_too_large");
}

#[test]
fn test_a_module_cannot_escape_the_profile_folder() {
    let folder = Folder::new("escape");
    let text = format!("{BASELINE_TEXT}\n[[queries]]\nid = \"app.out\"\nmodule = \"../q.py\"\nsha256 = \"{}\"\n", "0".repeat(64));
    std::fs::write(folder.0.join("profile.toml"), text).unwrap();
    let error = load_file(&folder.0.join("profile.toml")).unwrap_err();
    assert!(error.errors.iter().any(|e| e.ends_with(".module: must stay inside the profile folder")), "{:?}", error.errors);
}

#[test]
fn test_a_manifest_text_cannot_carry_modules() {
    let text = format!("{BASELINE_TEXT}\n[[queries]]\nid = \"a.b\"\nmodule = \"q.py\"\nsha256 = \"{}\"\n", "0".repeat(64));
    let error = refused(&text);
    assert!(
        error
            .errors
            .iter()
            .any(|e| e.ends_with(".module: a Python query module needs a profile loaded from a file (it is a sibling file)"))
    );
}

// ---- BaselineAgainstTheRealFixtures, with stand-ins ---------------------------------------------------------------------
//
// The Python class builds the fixtures with MSVC. These twins stand a synthetic image and a linker map in for
// `frameloop.exe`, so they exercise the same path (baseline, map beside the image, required and optional hooks).

/// A synthetic `frameloop.exe` plus its `.map`, every frameloop hook of the baseline at its own site with its first prologue.
fn frameloop(folder: &Path, profile: &Profile, map: bool, tamper: Option<&str>) -> Vec<(String, Image, PathBuf)> {
    let hooks: Vec<&Value> = profile.data["hooks"].as_array().unwrap().iter().filter(|hook| hook["module"] == "frameloop.exe").collect();
    let mut text = vec![0x90u8; 0x20];
    let mut lines = vec!["  Address         Publics by Value              Rva+Base               Lib:Object".to_owned(), String::new()];
    let stride = 0x20 / hooks.len().max(1);
    for (index, hook) in hooks.iter().enumerate() {
        let symbol = hook["symbol"].as_str().unwrap();
        let site = index * stride;
        let pattern = hy_query::prologue::parse_expect(hook["prologue"][0].as_str().unwrap()).unwrap();
        for (offset, byte) in pattern.iter().enumerate().take(stride) {
            text[site + offset] = byte.unwrap_or(0xCC);
        }
        if tamper == Some(symbol) {
            text[site] = 0x90;
        }
        lines.push(format!(" 0001:{:08x}       {symbol}       {:016x} f   frameloop.obj", site, 0x40_0000 + 0x1000 + site));
    }
    // stride-limited prologues only compare up to the next hook: the stand-in checks the map path, not long prologues
    let path = folder.join("frameloop.exe");
    std::fs::write(&path, pe_bytes(&text, &[])).unwrap();
    if map {
        std::fs::write(path.with_extension("map"), lines.join("\r\n")).unwrap();
    }
    vec![("frameloop.exe".to_owned(), Image::open(&path).unwrap(), path)]
}

/// The baseline with one bitness and short prologues, so that the frameloop hooks fit the stand-in's small `.text`.
fn stand_in_profile() -> Profile {
    let mut text = BASELINE_TEXT.replace("bitness = 64", "bitness = 32");
    let lines: Vec<String> =
        text.lines().map(|line| if line.starts_with("prologue = ") { "prologue = \"55\"".to_owned() } else { line.to_owned() }).collect();
    text = lines.join("\n");
    load(&text).unwrap()
}

#[test]
fn test_every_hook_names_a_real_function_and_verifies() {
    let folder = Folder::new("fx-every");
    let profile = stand_in_profile();
    let images = frameloop(&folder.0, &profile, true, None);
    let result = verify_profile_at(&profile, &images);
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(result["limitations"], json!([]));
    let frameloop_hooks = profile.data["hooks"].as_array().unwrap().iter().filter(|hook| hook["module"] == "frameloop.exe").count();
    assert_eq!(result["counts"]["verified"], frameloop_hooks);
}

#[test]
fn test_a_run_supplies_only_its_images_and_the_other_sections_are_not_applicable() {
    let folder = Folder::new("fx-apply");
    let profile = stand_in_profile();
    let images = frameloop(&folder.0, &profile, true, None);
    let result = verify_profile_at(&profile, &images);
    assert_eq!(result["ok"], true);
    assert_eq!(row(&result, "frame-begin")["status"], "verified");
    assert_eq!(row(&result, "file-write")["status"], "not-applicable");
    assert_eq!(row(&result, "file-write")["reason"], "module-not-supplied");
    assert_eq!(result["limitations"], json!([]));
}

#[test]
fn test_a_tampered_prologue_of_a_required_hook_is_refused() {
    let folder = Folder::new("fx-tamper");
    let profile = stand_in_profile();
    let images = frameloop(&folder.0, &profile, true, Some("fx_frame_begin"));
    let result = verify_profile_at(&profile, &images);
    assert_eq!(result["ok"], false);
    assert_eq!(result["refusals"].as_array().unwrap().len(), 1);
    assert_eq!(result["refusals"][0]["hook"], "frame-begin");
    assert_eq!(result["refusals"][0]["reason"], "prologue-mismatch");
    require(result).unwrap_err();
}

#[test]
fn test_a_tampered_optional_hook_is_a_coverage_limitation_not_a_failure() {
    let folder = Folder::new("fx-optional");
    let profile = stand_in_profile();
    let images = frameloop(&folder.0, &profile, true, Some("fx_job_callback"));
    let result = verify_profile_at(&profile, &images);
    assert_eq!(result["ok"], true);
    let limitation = &result["limitations"][0];
    assert_eq!(
        (&limitation["code"], &limitation["hook"], &limitation["reason"]),
        (&json!("optional-hook-refused"), &json!("job-callback"), &json!("prologue-mismatch"))
    );
    assert!(!result["enabled"].as_array().unwrap().contains(&json!("job-callback")));
}

#[test]
fn test_without_the_map_a_fixtures_hook_has_no_site() {
    let folder = Folder::new("fx-nomap");
    let profile = stand_in_profile();
    let images = frameloop(&folder.0, &profile, false, None);
    let result = verify_profile_at(&profile, &images);
    assert!(result["refusals"].as_array().unwrap().iter().all(|r| r["reason"] == "symbol-not-found"));
    assert!(!result["refusals"].as_array().unwrap().is_empty());
}

#[test]
fn test_a_non_fixtures_profile_never_reads_a_map() {
    let folder = Folder::new("fx-real");
    let base = stand_in_profile();
    let images = frameloop(&folder.0, &base, true, None);
    let mut text = BASELINE_TEXT.replace("bitness = 64", "bitness = 32").replace("fixtures_only = true", "fixtures_only = false");
    let builds = format!("[[target.builds]]\nmodule = \"frameloop.exe\"\nimage_sha256 = \"{}\"\n\n[[hooks]]", sha_of(&images[0].1));
    text = text.replacen("[[hooks]]", &builds, 1);
    let lines: Vec<String> =
        text.lines().map(|line| if line.starts_with("prologue = ") { "prologue = \"55\"".to_owned() } else { line.to_owned() }).collect();
    let profile = load(&lines.join("\n")).unwrap();
    let result = verify_profile_at(&profile, &images);
    assert_eq!(row(&result, "frame-begin")["reason"], "symbol-not-found");
}
