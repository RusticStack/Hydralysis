//! The Rust twins against the Python they were ported from: the same inputs through both, the JSON text compared, key order
//! included. Skips with a message when the interpreter is absent.

#[path = "../src/profile/test_support.rs"]
#[allow(dead_code)]
mod support;

use hy_core::json::{Layout, Options, dumps};
use hy_pe::Image;
use hy_trace::{footprint, profile, stall};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const PYTHON: &str = r"D:\Projects\Hydra\RusticRE\.venv\Scripts\python.exe";
const BASELINE: &str = include_str!("../../../../native/hydralysis-mcp/resources/profiles/baseline_fixtures.toml");
const TEXT: &[u8] =
    b"\x55\x8b\xec\x83\xec\x10\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x40\x53\x48\x83\xec\x20\x90\x90\x90\x90\x90\x90\x90\x90\x90\xc3";

/// The other half of the comparison: reads a job and prints `{case name: JSON text}`.
const DRIVER: &str = r#"
import hashlib, json, os, sys
from pathlib import Path
from hydralysis import profiles, trace_footprint as fp, trace_watchdog as wd
from hydralysis.pe import Image

def text(value):
    return json.dumps(value)

def loaded(profile):
    return {"data": profile.data, "files": profile.files, "sha256": profile.sha256, "id": profile.id,
            "session_record": profile.session_record(), "kinds": profile.kind_names(), "builds": profile.builds()}

def load_case(case):
    try:
        directory = Path(case["directory"]) if case.get("directory") else None
        return {"ok": loaded(profiles.load_text(case["text"], directory=directory))}
    except profiles.ProfileError as exc:
        return {"refused": exc.payload()}
    except Exception as exc:
        return {"raises": type(exc).__name__}

def verify_case(case):
    profile = profiles.load_text(case["text"])
    images = {name: Image(Path(path)) for name, path in case["images"].items()}
    result = profiles.verify_profile(profile, images)
    enabled = [profile.hook(hook) for hook in result["enabled"]]
    try:
        required = profiles.require(result) is result
    except profiles.HookRefused as exc:
        required = exc.payload()
    return {"result": result, "specs": profiles.probe_specs(profile, result), "policy": profiles.host_fault_policy(profile, enabled),
            "required": required}

def query_case(case):
    profile = profiles.load_file(Path(case["file"])) if case.get("file") else profiles.load_baseline()
    try:
        if case["how"] == "compile":
            return {"ok": profiles.compile_query(profile, case["id"], session="s1", limit=case.get("limit"), cursor=case.get("cursor"))}
        return {"ok": profiles.run_module(profile, case["id"], case["rows"], case["params"], timeout_s=case.get("timeout", 20))}
    except profiles.QueryModuleError as exc:
        return {"refused": exc.payload()}

job = json.loads(Path(sys.argv[1]).read_text("utf-8"))
out = {"baseline": text(loaded(profiles.load_baseline()))}
for case in job["manifests"]:
    out["manifest " + case["name"]] = text(load_case(case))
for case in job["verify"]:
    out["verify " + case["name"]] = text(verify_case(case))
for case in job["queries"]:
    out["query " + case["name"]] = text(query_case(case))
if job.get("snapshot"):
    out["snapshot"] = json.dumps(fp.snapshot([Path(job["snapshot"])]), sort_keys=True)
for case in job["footprint"]:
    a, b = case["before"], case["after"]
    out["footprint " + case["name"]] = text({"diff": fp.diff(a, b), "classify": fp.classify(fp.diff(a, b), fp.diff(b, a)),
                                             "round_trip": fp.round_trip(a, b), "values": fp.values_round_trip(case["saved"], case["reloaded"]),
                                             "report": fp.footprint_report(a, b, a, b, writes=case["writes"], saved=case["saved"], reloaded=case["reloaded"])})
if job.get("stall"):
    out["stall"] = Path(wd.write_stall(job["stall"]["dir"], job["stall"]["result"])).read_text("utf-8")
registry = job.get("registry")
if registry:
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry) as handle:
        winreg.SetValueEx(handle, "sz", 0, winreg.REG_SZ, "a'b\u00e9\n\u20ac")
        winreg.SetValueEx(handle, "both", 0, winreg.REG_SZ, "a'b\"c")
        winreg.SetValueEx(handle, "emptysz", 0, winreg.REG_SZ, "")
        winreg.SetValueEx(handle, "expand", 0, winreg.REG_EXPAND_SZ, "%x%\\y")
        winreg.SetValueEx(handle, "dword", 0, winreg.REG_DWORD, 7)
        winreg.SetValueEx(handle, "qword", 0, winreg.REG_QWORD, 1 << 40)
        winreg.SetValueEx(handle, "multi", 0, winreg.REG_MULTI_SZ, ["a", "b'c"])
        winreg.SetValueEx(handle, "emptymulti", 0, winreg.REG_MULTI_SZ, [])
        winreg.SetValueEx(handle, "bin", 0, winreg.REG_BINARY, b"\x00\xff")
        winreg.SetValueEx(handle, "emptybin", 0, winreg.REG_BINARY, b"")
        winreg.SetValueEx(handle, "none", 0, winreg.REG_NONE, None)
        winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, "default")
    winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry + "\\Child").Close()
    out["registry"] = json.dumps(fp.snapshot([], registry=["HKCU\\" + registry]), sort_keys=True)
print(json.dumps(out))
"#;

const REGISTRY_CLEANUP: &str = r#"
import sys, winreg
key = sys.argv[1]
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key + "\\Child")
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
try:
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key.rpartition("\\")[0])
except OSError:
    pass  # another run of this test still has its key there
"#;

fn python_at(python: &Path, script: &str, args: &[&Path]) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../src").canonicalize().unwrap();
    let root = root.to_string_lossy().trim_start_matches(r"\\?\").to_owned();
    let mut command = Command::new(python);
    command.arg("-c").arg(script).args(args).env("PYTHONPATH", root).env("PYTHONIOENCODING", "utf-8").env("HYDRALYSIS_IMPL", "python");
    let output = command.output().unwrap();
    assert!(output.status.success(), "python failed: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

/// `json.dumps(value)`.
fn spaced(value: &Value) -> String {
    String::from_utf8(dumps(value, Options { layout: Layout::Spaced, sort_keys: false, ensure_ascii: true })).unwrap()
}

/// `json.dumps(value, sort_keys=True)`.
fn sorted(value: &Value) -> String {
    String::from_utf8(dumps(value, Options { layout: Layout::Spaced, sort_keys: true, ensure_ascii: true })).unwrap()
}

fn loaded(profile: &profile::Profile) -> Value {
    json!({"data": profile.data, "files": profile.files, "sha256": profile.sha256, "id": profile.id,
           "session_record": profile.session_record(), "kinds": profile.kind_names(), "builds": profile.builds()})
}

fn load_case(text: &str, directory: Option<&Path>) -> Value {
    match profile::load_text(text.as_bytes(), directory, "profile.toml") {
        Ok(profile) => json!({"ok": loaded(&profile)}),
        Err(error) => json!({"refused": error.payload()}),
    }
}

/// A minimal valid profile, for the bad manifests to differ from.
const MINI: &str = r#"
[profile]
id = "mini/1"
[target]
bitness = 64
modules = ["a.exe"]
fixtures_only = true
"#;

const HOOK: &str = "[[hooks]]\nid = \"h\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\n";

/// The manifests: every one of them through both loaders. Valid ones compare the normalised data and the hash, refused ones
/// the `errors` list in order.
fn manifests() -> Vec<(&'static str, String)> {
    let mini = |extra: &str| format!("{MINI}{extra}");
    let hook = |extra: &str| format!("{MINI}{HOOK}{extra}");
    let baseline = |from: &str, to: &str| {
        assert!(BASELINE.contains(from), "{from}");
        BASELINE.replacen(from, to, 1)
    };
    let cases: Vec<(&'static str, String)> = vec![
        ("mini", MINI.to_owned()),
        ("baseline text", BASELINE.to_owned()),
        ("sampling declared", baseline("[host]", "[host]\nsampling = \"exact\"\nrate_budget = 5000")),
        ("sampling refused", baseline("[host]", "[host]\nsampling = \"whenever\"\nrate_budget = 1")),
        ("sampling bool budget", baseline("[host]", "[host]\nrate_budget = true")),
        ("host flags", baseline("record_handler_chain = true", "record_handler_chain = 0\nallow_debugger = \"\"")),
        ("host bad", baseline("os = \"windows-x64\"", "os = \"linux\"\nextra = 1")),
        ("host fault", baseline("fault_policy = \"tolerant\"", "fault_policy = \"explode\"")),
        ("limit changed", BASELINE.replace("limit = 50", "limit = 51")),
        ("no builds", BASELINE.replace("fixtures_only = true", "fixtures_only = false")),
        (
            "every problem",
            "[profile]\nid = \"Bad Id\"\n[target]\nbitness = 16\nmodules = []\n[[hooks]]\nid = \"h\"\nevent = \"nope.kind\"\nsymbol = \"a\"\nrva = \"0x10\"\nprologue = \"ZZ\"\n[diff]\ngroup_by = [\"colour\"]\n".to_owned(),
        ),
        ("unknown section", format!("{BASELINE}\n[surprise]\nx = 1\n")),
        ("unknown key", BASELINE.replacen("kind = \"frame\"", "kind = \"frame\"\ncolour = \"red\"", 1)),
        ("role unresolved", BASELINE.replace("value = \"frame-begin\"", "value = \"no-such-hook\"")),
        ("identity unresolved", BASELINE.replace("state = \"profile_object_offset\"", "state = \"mystery\"")),
        ("rva needs build", format!("{MINI}[[hooks]]\nid = \"h\"\nevent = \"core.marker\"\nrva = \"0x1000\"\nprologue = \"55\"\n")),
        ("empty", String::new()),
        ("profile not a table", "profile = 5\n".to_owned()),
        ("target bad types", "[profile]\nid = 7\ndomain = 5\ndescription = [1, \"a\", true, 1.5]\n[target]\nbitness = true\nmodules = \"x\"\nfixtures_only = 1\n".to_owned()),
        ("float bitness", MINI.replace("bitness = 64", "bitness = 64.0")),
        ("module names", MINI.replace("[\"a.exe\"]", "[\"a/b\", 5]")),
        (
            "builds",
            format!(
                "{}[[target.builds]]
image_sha256 = \"{sha}\"
[[target.builds]]
image_sha256 = \"{sha}\"
module = \"z.exe\"
label = 5
[[target.builds]]
image_sha256 = \"short\"
",
                MINI.replace("fixtures_only = true", ""),
                sha = "a".repeat(64)
            ),
        ),
        ("builds not rows", MINI.replace("fixtures_only = true", "builds = 5")),
        (
            "kinds",
            mini("[[event_kinds]]\nname = \"core.x\"\nextends = \"core.marker\"\n[[event_kinds]]\nname = \"a.b\"\nextends = \"nope\"\ndescription = 5\n[event_kinds.payload]\nZ = \"u8\"\nok = \"u8?\"\nbad = \"float\"\nb = 5\n[[event_kinds]]\nname = \"a.b\"\nextends = \"core.marker\"\npayload = \"text\"\n"),
        ),
        ("kind rows", mini("event_kinds = 5\n")),
        ("kind row not a table", mini("event_kinds = [1, 2]\n")),
        ("hooks duplicate", hook("[[hooks]]\nid = \"h\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\n")),
        ("hook no locator", format!("{MINI}[[hooks]]\nid = \"h\"\nevent = \"core.marker\"\nprologue = \"55\"\n")),
        ("hook all locators", format!("{MINI}[[target.builds]]\nimage_sha256 = \"{}\"\n[[hooks]]\nid = \"h\"\nevent = \"core.marker\"\nsymbol = \"?bad name\"\nrva = \"zz\"\nsignature = \"QQ\"\nprologue = \"55\"\n", "a".repeat(64))),
        ("hook module", format!("{MINI}[[hooks]]\nid = \"h\"\nevent = \"core.marker\"\nmodule = \"z.exe\"\nsymbol = \"s\"\nprologue = \"55\"\n[[hooks]]\nid = \"i\"\nevent = \"core.marker\"\nmodule = 5\nsymbol = \"s\"\nprologue = \"55\"\n[[hooks]]\nid = \"j\"\nevent = \"core.marker\"\nmodule = \"*\"\nsymbol = \"s\"\nprologue = \"55\"\n")),
        ("hook id bad", format!("{MINI}[[hooks]]\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\n[[hooks]]\nid = \"Bad\"\nsymbol = \"s\"\nprologue = 5\n")),
        ("prologues", format!("{MINI}[[hooks]]\nid = \"a\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = []\n[[hooks]]\nid = \"b\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = [\"?? ??\", \"\", \"5\", \"0x55 8B,EC\", \"558B??\", 7, \"{}\"]\n", "55 ".repeat(65))),
        ("prologue list ok", format!("{MINI}[[hooks]]\nid = \"a\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = [\"55\\\\x8b\", \"0x55 ? EC\"]\n")),
        (
            "hook numbers",
            format!("{MINI}[[hooks]]\nid = \"a\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nrequired = 1\nfault = \"x\"\nprologue_offset = 5000\nnargs = true\nwith_leave = 1\nstack = 0\nnote = 5\nconst = {{Bad = 1}}\n"),
        ),
        (
            "hook all set",
            format!("{MINI}[[hooks]]\nid = \"a\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nrequired = false\nfault = \"fatal\"\nprologue_offset = 16\nnargs = 3\nwith_leave = true\nstack = 4\nnote = \"n\"\nconst = {{z = 1, a = \"x\", m = true}}\nbuf = {{arg = 1, len_arg = 2, wide = true, cstr = false, fixed = 8, max = 16}}\ncapture = [\"p:u64\", \"q:string?@ret\", \"r:i32@7\"]\n"),
        ),
        ("capture defaults", format!("{MINI}[[hooks]]\nid = \"a\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nbuf = {{arg = 5}}\ncapture = [\"p:u8\", \"q:u8\"]\n")),
        ("capture bad", format!("{MINI}[[hooks]]\nid = \"a\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\ncapture = [\"P:u8\", \"q:float\", \"r:u8@9\", 5]\n[[hooks]]\nid = \"b\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\ncapture = 5\n")),
        ("buf bad", format!("{MINI}[[hooks]]\nid = \"a\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nbuf = 5\n[[hooks]]\nid = \"b\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nbuf = {{arg = 8}}\n[[hooks]]\nid = \"c\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nbuf = {{arg = 1, wide = 1, zzz = 1}}\n[[hooks]]\nid = \"d\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nbuf = {{arg = true}}\n")),
        ("const big", format!("{MINI}[[hooks]]\nid = \"a\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nconst = {{a = 1.5}}\n[[hooks]]\nid = \"b\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nconst = 5\n[[hooks]]\nid = \"c\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nconst = {{a = \"{}\"}}\n", "x".repeat(65))),
        ("resolvers", mini("[[resolvers]]\nid = \"path\"\nkind = \"x\"\nfrom = \"nope\"\nnormalize = \"up\"\n[[resolvers]]\nid = \"r\"\nkind = \"state\"\nfrom = \"payload.a+payload.b\"\nnormalize = \"lower\"\n[identity]\nresource = \"r\"\nobject = \"z\"\nstate = 5\nzzz = 1\n")),
        ("identity not a table", mini("identity = 5\n")),
        (
            "codec ok",
            mini("[[codecs]]\nid = \"n.a-b_1\"\nbase = \"fnv1a\"\nbits = 64\nfold = \"lower\"\nparams = {basis = \"0xcbf29ce484222325\"}\nvectors = [{input = \"A\", output = \"0xaf63dc4c8601ec8c\"}]\n"),
        ),
        (
            "codec errors",
            mini("[[codecs]]\nid = \"Bad\"\nbase = \"fnv1a\"\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c0\"\nbase = \"md5\"\n[[codecs]]\nid = \"fnv1a32\"\nbase = \"fnv1a\"\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c1\"\nbase = \"fnv1a\"\n[[codecs]]\nid = \"c2\"\nbase = \"fnv1a\"\nbits = 16\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c3\"\nbase = \"fnv1a\"\nvectors = [{input = \"a\", output = \"0x1\"}]\n[[codecs]]\nid = \"c4\"\nbase = \"fnv1a\"\nvectors = [{input = \"a\"}]\n[[codecs]]\nid = \"c5\"\nbase = \"fnv1a\"\nfold = \"title\"\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c5\"\nbase = \"crc\"\nbits = 4\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c6\"\nbase = \"fnv1\"\nbits = \"x\"\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c7\"\nbase = \"fnv1\"\nbits = [1]\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c8\"\nbase = \"fnv1\"\nparams = 5\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c9\"\nbase = \"fnv1\"\nparams = \"ab\"\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c10\"\nbase = \"fnv1\"\nparams = {basis = \"zz\"}\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c11\"\nbase = \"fnv1\"\nparams = {seed = true}\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c12\"\nbase = \"fnv1\"\nparams = {prime = -1}\nvectors = [{input = \"a\", output = 1}]\n[[codecs]]\nid = \"c13\"\nbase = \"fnv1a\"\nencoding = \"ascii\"\nvectors = [{input = \"\\u00e9\", output = 1}]\n[[codecs]]\nid = \"c14\"\nbase = \"fnv1a\"\nencoding = \"latin-1\"\nvectors = [{input = \"a\\u20ac\\u20ac\", output = 1}]\n[[codecs]]\nid = \"c15\"\nbase = \"fnv1a\"\nvectors = [1]\n[[codecs]]\nid = \"c16\"\nbase = \"fnv1a\"\napplies_to = [\"nope\", \"a.b.payload.c\", 5]\nvectors = [{input = \"a\", output = \"zz\"}]\n[[codecs]]\nid = \"c17\"\nbase = \"fnv1a\"\napplies_to = \"x\"\nvectors = [{input = 5, output = 1}]\n"),
        ),
        ("codec ok variants", mini("[[codecs]]\nid = \"m\"\nbase = \"murmur3_32\"\nparams = {seed = \"0x5\"}\nvectors = [{input = \"\", output = \"0x10\"}]\n[[codecs]]\nid = \"crc\"\nbase = \"crc\"\nparams = {width = 32, refin = true, refout = 1}\nvectors = [{input = \"123456789\", output = \"0xCBF43926\"}]\napplies_to = \"core.marker.payload.x\"\n")),
        ("layout ok", mini("[[codecs]]\nid = \"msg\"\nbase = \"layout\"\nstruct = \"Msg\"\nfields = [{name = \"id\", offset = 0, type = \"u32\"}, {name = \"\\u00e9\", offset = 4, type = \"u8\", size = 2}]\n")),
        ("layout bad", mini("[[codecs]]\nid = \"msg\"\nbase = \"layout\"\nimage_sha256 = \"x\"\nfields = [{name = \"id\", offset = -1, type = \"float\"}, {offset = true, zzz = 1}, 5]\n[[codecs]]\nid = \"e\"\nbase = \"layout\"\n[[codecs]]\nid = \"f\"\nbase = \"layout\"\nfields = 5\nimage_sha256 = 0\n")),
        ("roles", hook("[[roles]]\nid = \"a\"\nresolve = \"nope\"\nvalue = 1\n[[roles]]\nid = \"b\"\nresolve = \"function\"\nvalue = \"z\"\n[[roles]]\nid = \"c\"\nresolve = \"function\"\nvalue = \"h\"\n[[roles]]\nid = \"d\"\nresolve = \"thread_start_rva\"\nvalue = \"rva:0x10\"\n[[roles]]\nid = \"e\"\nresolve = \"thread_start_rva\"\nvalue = 4294967296\n[[roles]]\nid = \"f\"\nresolve = \"thread_start_rva\"\nvalue = 1.5\n[[roles]]\nid = \"g\"\nresolve = \"thread_start_rva\"\nvalue = true\n[[roles]]\nresolve = \"pool\"\n")),
        ("phases", hook("[[phases]]\nid = \"f\"\nkind = \"frame\"\nopen = \"h\"\nclose = \"core.marker\"\n[[phases]]\nid = \"s\"\nkind = \"stage\"\nopen = \"h\"\nclose = \"h\"\nparent = \"f\"\n[[phases]]\nid = \"t\"\nkind = \"stage\"\nopen = \"z\"\nclose = 5\nparent = \"nope\"\n[[phases]]\nid = \"u\"\nkind = \"other\"\nopen = \"h\"\nclose = \"h\"\n")),
        ("diff bad", mini("[diff]\ngroup_by = \"kind\"\nalign = [\"nope\"]\nzzz = 1\n")),
        ("diff payload", mini("[diff]\ngroup_by = [\"kind\", \"payload.field\"]\nalign = [\"operation\"]\n")),
        ("diff payload bad", mini("[diff]\ngroup_by = [\"payload.\", 5]\n")),
        ("diff align phase", mini("[diff]\nalign = [\"phase\"]\n")),
        ("stores", mini("[[stores]]\nid = \"a\"\nkind = \"file\"\npath = \"x.sav\"\nnote = 5\n[[stores]]\nid = \"B\"\nkind = \"db\"\npath = \"  \"\n[[stores]]\nid = \"c\"\nkind = \"registry\"\npath = 5\n[[stores]]\nkind = \"file\"\npath = \"a\\u0000b\"\n")),
        ("queries", mini("[[queries]]\nid = \"a.b\"\nkinds = [\"core.marker\"]\ngroup_by = [\"kind\"]\nfilter = {z = 1, a = \"x\", m = true}\nlimit = 200\ndescription = 5\n[[queries]]\nid = \"a.b\"\nkinds = []\ngroup_by = []\nfilter = {a = 1.5}\nlimit = 0\n[[queries]]\nid = \"Bad\"\nkinds = [\"nope\"]\ngroup_by = [\"colour\"]\nfilter = 5\nlimit = true\n[[queries]]\nid = \"a.c\"\nmodule = \"q.py\"\nsha256 = \"x\"\n")),
        ("bindings", hook("[[bindings]]\nid = \"t\"\nkind = \"table\"\ntable_rva = \"0x10\"\nstride = 8\nname_offset = 0\nfn_offset = 4\ncount = 2\nargc_offset = 1\nargc_size = 2\n[[bindings]]\nid = \"u\"\nkind = \"table\"\ntable_rva = \"zz\"\nstride = 2\nfn_offset = true\nargc_size = 9\n[[bindings]]\nid = \"v\"\nkind = \"table\"\nstride = 4\nname_offset = 0\nfn_offset = 0\n[[bindings]]\nid = \"c\"\nkind = \"call\"\nregister = \"h\"\nname_arg = 0\nfn_arg = 1\nargc_arg = 15\n[[bindings]]\nid = \"c\"\nkind = \"call\"\nregister = \"z\"\nname_arg = 16\n[[bindings]]\nid = \"n\"\nkind = \"other\"\n[[bindings]]\nkind = \"table\"\n")),
        ("trailing newline names", format!("{MINI}[[hooks]]\nid = \"h\\n\"\nevent = \"core.marker\"\nmodule = \"a.exe\"\nsymbol = \"s\\n\"\nprologue = \"55\"\n")),
        ("text limits", format!("{MINI}[[hooks]]\nid = \"h\"\nevent = \"core.marker\"\nsymbol = \"s\"\nprologue = \"55\"\nnote = \"{}\"\n", "\u{e9}".repeat(600))),
        ("odd repr", format!("{MINI}[[hooks]]\nid = \"it's\"\nevent = \"a\\\"b\"\nsymbol = \"s\"\nprologue = \"55\"\n[[hooks]]\nid = \"\\u00e9\\t\\u2028\"\nevent = \"\\u00e9\"\nsymbol = \"s\"\nprologue = \"55\"\n")),
        ("rows capped", format!("{MINI}{}", "[[roles]]\nid = \"a\"\nresolve = \"pool\"\nvalue = 1\n".repeat(65))),
    ];
    cases
}

/// Manifests the Python raises on instead of refusing (a `TypeError` of a list in a set, and the like). The Rust refuses them;
/// that deliberate difference is in `PORTING.md`.
fn python_raises() -> Vec<(&'static str, String, &'static str)> {
    vec![
        (
            "list event",
            format!("{MINI}[[hooks]]\nid = \"h\"\nevent = [\"x\"]\nsymbol = \"s\"\nprologue = \"55\"\n"),
            "hooks[0].event: ['x'] is neither a core kind nor a kind this profile declares",
        ),
        (
            "table event",
            format!("{MINI}[[hooks]]\nid = \"h\"\nevent = {{a = [1, 1.5, true, \"x\"]}}\nsymbol = \"s\"\nprologue = \"55\"\n"),
            "hooks[0].event: {'a': [1, 1.5, True, 'x']} is neither a core kind nor a kind this profile declares",
        ),
        (
            "int payload",
            format!("{MINI}[[event_kinds]]\nname = \"a.b\"\nextends = \"core.marker\"\npayload = 5\n"),
            "event_kinds[0].payload: must be a table",
        ),
        ("list identity", format!("{MINI}[identity]\nstate = [\"x\"]\n"), "identity.state: ['x'] is not a built-in or declared resolver"),
    ]
}

/// One verification case: its name, the manifest, the images under their module names.
type Verification<'a> = (&'a str, String, Vec<(&'a str, &'a Path)>);

/// A built image on disk, with the Rust's view of its hash.
fn image_file(folder: &Path, name: &str, text: &[u8], exports: &[(&str, u32)]) -> (PathBuf, String) {
    let path = folder.join(name);
    std::fs::write(&path, support::pe_bytes(text, exports)).unwrap();
    let digest = Image::open(&path).unwrap().fingerprint().sha256.clone();
    (path, digest)
}

fn manifest(sha: &str, optional_prologue: &str) -> String {
    format!(
        "[profile]\nid = \"test-app/1\"\n[target]\nbitness = 32\nmodules = [\"main.exe\"]\n[[target.builds]]\nmodule = \"main.exe\"\nimage_sha256 = \"{sha}\"\n[[event_kinds]]\nname = \"app.feature\"\nextends = \"core.state.write\"\n[event_kinds.payload]\nfeature = \"key\"\non = \"bool?\"\n[[hooks]]\nid = \"gate\"\nevent = \"app.feature\"\nsymbol = \"Gate\"\nrequired = true\nfault = \"fatal\"\nprologue = \"55 8B EC 83 EC ??\"\ncapture = [\"a:u32\", \"b:u64@ret\"]\nbuf = {{arg = 2, wide = true}}\nconst = {{z = 1, a = \"x\"}}\n[[hooks]]\nid = \"open\"\nevent = \"core.resource.open\"\nrva = \"0x1000\"\nrequired = false\nprologue = [\"11 22\", \"{optional_prologue}\"]\n[[hooks]]\nid = \"sig\"\nevent = \"core.function.enter\"\nsignature = \"40 53 48\"\nrequired = false\nprologue = \"40 53 48 83 EC ??\"\nprologue_offset = 1\n"
    )
}

fn verify_rust(text: &str, images: &[(&str, &Path)]) -> Value {
    let profile = profile::load_text(text.as_bytes(), None, "profile.toml").unwrap();
    let opened: Vec<(String, Image, PathBuf)> =
        images.iter().map(|(name, path)| ((*name).to_owned(), Image::open(path).unwrap(), path.to_path_buf())).collect();
    let result = profile::verify_profile_at(&profile, &opened);
    let enabled: Vec<Value> =
        result["enabled"].as_array().unwrap().iter().map(|id| profile.hook(id.as_str().unwrap()).unwrap().clone()).collect();
    let required = match profile::require(result.clone()) {
        Ok(_) => json!(true),
        Err(error) => error.payload(),
    };
    json!({"result": result, "specs": profile::probe_specs(&profile, &result), "policy": profile::host_fault_policy(&profile, &enabled), "required": required})
}

/// The fixtures baseline with a stand-in `frameloop.exe` and its linker map, prologues cut to fit the small `.text`.
fn fixtures_case(folder: &Path) -> (String, PathBuf) {
    let path = folder.join("frameloop.exe");
    let text: String = BASELINE
        .lines()
        .map(|line| if line.starts_with("prologue = ") { "prologue = \"55\"\n".to_owned() } else { format!("{line}\n") })
        .collect::<String>()
        .replace("bitness = 64", "bitness = 32");
    std::fs::write(&path, support::pe_bytes(&[0x55; 32], &[])).unwrap();
    let map = "  Address         Publics by Value              Rva+Base               Lib:Object\r\n\r\n 0001:00000000       _fx_frame_begin       0000000000401004 f   frameloop.obj\r\n 0001:00000010       fx_frame_end          0000000000401010 f i frameloop.obj\r\n 0001:00000014       fx_phase_begin        0000000000401014     frameloop.obj\r\n 0002:00000000       fx_job_callback       0000000000500000 f   frameloop.obj\r\n";
    std::fs::write(path.with_extension("map"), map).unwrap();
    (text, path)
}

#[test]
fn profile_footprint_and_stall_agree_with_the_python() {
    let python = PathBuf::from(PYTHON);
    if !python.is_file() {
        println!("skipped: {PYTHON} is absent");
        return;
    }
    let folder = std::env::temp_dir().join(format!("hy-trace-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let folder = hy_trace_path(&folder);

    // ---- what both sides are given ----
    let manifest_cases = manifests();
    let raising = python_raises();
    let mut job_manifests: Vec<Value> = manifest_cases.iter().map(|(name, text)| json!({"name": name, "text": text})).collect();
    job_manifests.extend(raising.iter().map(|(name, text, _)| json!({"name": name, "text": text})));
    job_manifests.push(json!({"name": "not toml", "text": "[[["}));

    let (main, sha) = image_file(&folder, "main.exe", TEXT, &[("Gate", 0x1000), ("Other", 0x1008)]);
    let mut tampered_text = TEXT.to_vec();
    tampered_text[3] = 0x84;
    let (tampered, tampered_sha) = image_file(&folder, "tampered.exe", &tampered_text, &[("Gate", 0x1000)]);
    let (noexport, noexport_sha) = image_file(&folder, "noexport.exe", TEXT, &[]);
    let twice: Vec<u8> = [&TEXT[..16], &TEXT[16..22], &TEXT[16..22], &[0x90; 10]].concat();
    let (ambiguous, ambiguous_sha) = image_file(&folder, "ambiguous.exe", &twice, &[("Gate", 0x1000)]);
    let (gone, gone_sha) = image_file(&folder, "gone.exe", &[0x90; 32], &[("Gate", 0x1000)]);
    let (past, past_sha) = image_file(&folder, "past.exe", TEXT, &[("Gate", 0x101E)]);
    let (fixtures_text, frameloop) = fixtures_case(&folder);
    let verifies: Vec<Verification> = vec![
        ("match", manifest(&sha, "55 8B EC 83 EC 10"), vec![("main.exe", &main)]),
        ("case-insensitive", manifest(&sha, "55 8B EC 83 EC 10"), vec![("MAIN.EXE", &main)]),
        ("optional refused", manifest(&sha, "55 8B EC 83 EC 11"), vec![("main.exe", &main)]),
        ("tampered", manifest(&tampered_sha, "55 8B EC 83 EC 10"), vec![("main.exe", &tampered)]),
        ("other build", manifest(&"0".repeat(64), "55 8B EC 83 EC 10"), vec![("main.exe", &main)]),
        ("no module", manifest(&sha, "55 8B EC 83 EC 10"), vec![]),
        ("no export", manifest(&noexport_sha, "55 8B EC 83 EC 10"), vec![("main.exe", &noexport)]),
        ("ambiguous", manifest(&ambiguous_sha, "55 8B EC 83 EC 10"), vec![("main.exe", &ambiguous)]),
        ("signature gone", manifest(&gone_sha, "55 8B EC 83 EC 10"), vec![("main.exe", &gone)]),
        ("past the section", manifest(&past_sha, "55 8B EC 83 EC 10"), vec![("main.exe", &past)]),
        ("wrong bitness", manifest(&sha, "55 8B EC 83 EC 10").replace("bitness = 32", "bitness = 64"), vec![("main.exe", &main)]),
        ("fixtures with a map", fixtures_text, vec![("frameloop.exe", &frameloop)]),
    ];
    let job_verify: Vec<Value> = verifies
        .iter()
        .map(|(name, text, images)| {
            let images: Map<String, Value> = images.iter().map(|(module, path)| ((*module).to_owned(), json!(path))).collect();
            json!({"name": name, "text": text, "images": images})
        })
        .collect();

    // query modules beside a manifest
    let module_folder = folder.join("modules");
    std::fs::create_dir_all(&module_folder).unwrap();
    let source =
        "def query(rows, params):\n    return {'n': len(rows), 'top': params.get('k'), 'z': [1, 1.5, None, 'caf\\u00e9'], 'a': True}\n";
    std::fs::write(module_folder.join("q.py"), source).unwrap();
    let digest = {
        use sha2::{Digest, Sha256};
        Sha256::digest(source).iter().map(|byte| format!("{byte:02x}")).collect::<String>()
    };
    let changed = "def query(rows, params):\n    print('hello')\n    return {}\n";
    std::fs::write(module_folder.join("printing.py"), changed).unwrap();
    let printing_digest = {
        use sha2::{Digest, Sha256};
        Sha256::digest(changed).iter().map(|byte| format!("{byte:02x}")).collect::<String>()
    };
    std::fs::write(module_folder.join("stale.py"), "def query(rows, params):\n    return {}\n").unwrap();
    let manifest_file = module_folder.join("profile.toml");
    let module_manifest = format!(
        "{BASELINE}\n[[queries]]\nid = \"app.top\"\nmodule = \"q.py\"\nsha256 = \"{digest}\"\ndescription = \"d\"\n[[queries]]\nid = \"app.printing\"\nmodule = \"printing.py\"\nsha256 = \"{printing_digest}\"\n"
    );
    std::fs::write(&manifest_file, &module_manifest).unwrap();
    let job_queries = json!([
        {"name": "declarative", "how": "compile", "id": "app.registry.consumers"},
        {"name": "limit capped", "how": "compile", "id": "app.registry.consumers", "limit": 500, "cursor": "c"},
        {"name": "limit zero", "how": "compile", "id": "app.registry.consumers", "limit": 0, "cursor": ""},
        {"name": "unknown", "how": "compile", "id": "nope"},
        {"name": "module compiled", "how": "compile", "id": "app.top", "file": manifest_file},
        {"name": "module", "how": "run", "id": "app.top", "file": manifest_file, "rows": [{"a": 1}, {"a": 2}], "params": {"k": "x"}},
        {"name": "module no params", "how": "run", "id": "app.top", "file": manifest_file, "rows": [], "params": null},
        {"name": "printing", "how": "run", "id": "app.printing", "file": manifest_file, "rows": [], "params": {}},
        {"name": "not a module", "how": "run", "id": "app.registry.consumers", "file": manifest_file, "rows": [], "params": {}},
    ]);

    let snapshot_root = folder.join("snapshot");
    std::fs::create_dir_all(snapshot_root.join("Sub Dir")).unwrap();
    std::fs::write(snapshot_root.join("a.cfg"), "1").unwrap();
    std::fs::write(snapshot_root.join("Sub Dir").join("B.DAT"), vec![0u8; 3_000_000]).unwrap();

    let row = |hash: &str| json!({"size": 1, "sha256": hash, "readable": true});
    let bad = json!({"size": null, "sha256": null, "readable": false});
    let job_footprint = json!([
        {"name": "changes", "before": {"a": row("1"), "b": row("1"), "c": row("1"), "u": bad},
         "after": {"a": row("2"), "b": row("1"), "d": row("1"), "u": bad},
         "saved": {"x": 1, "y": 2, "z": 1.0, "w": true}, "reloaded": {"x": 1, "y": 3, "z": 1, "w": 1, "new": 5},
         "writes": [{"event_id": "e", "site": "s", "more": 1}, {"site": "t"}]},
        {"name": "same", "before": {"a": row("1")}, "after": {"a": row("1")}, "saved": {}, "reloaded": {}, "writes": null},
    ]);

    let stall_result = json!({"stalled_for_s": 0.612, "stall_s": 0.6, "progress": 20, "capture_index": 3,
        "stacks": {"state": "captured", "pid": 5, "threads": [{"tid": 1, "state": "captured", "frames": [{"pc": 140_737_488_355_328u64, "at": "ntdll.dll+0x10", "how": "unwind"}, {"pc": 1, "at": null, "how": "stack-scan"}], "suspended_before": 0}, {"tid": 2, "state": "unreadable", "reason": "caf\u{e9}"}], "modules": 3, "note": "n"}});
    let registry_key = format!("Software\\HydraFootprintDiff\\k{}", std::process::id());

    let job = json!({"manifests": job_manifests, "verify": job_verify, "queries": job_queries, "snapshot": snapshot_root,
                     "footprint": job_footprint, "stall": {"dir": folder.join("py-stall"), "result": stall_result}, "registry": registry_key});
    let job_file = folder.join("job.json");
    std::fs::write(&job_file, job.to_string()).unwrap();

    // ---- the Python's answers ----
    let answers: Value = serde_json::from_str(&python_at(&python, DRIVER, &[&job_file])).unwrap();
    let answer = |name: &str| answers[name].as_str().unwrap_or_else(|| panic!("no answer for {name}")).to_owned();

    // ---- the comparison ----
    let mut differences: Vec<String> = Vec::new();
    let mut compare = |name: &str, rust: String, python: String| {
        if rust != python {
            differences.push(format!("{name}:\n  rust   {rust}\n  python {python}"));
        }
    };

    let baseline = profile::load_baseline().unwrap();
    compare("baseline", spaced(&loaded(&baseline)), answer("baseline"));

    let mut valid = 0;
    let mut refused = 0;
    for (name, text) in &manifest_cases {
        let rust = load_case(text, None);
        valid += usize::from(rust.get("ok").is_some());
        refused += usize::from(rust.get("refused").is_some());
        compare(name, spaced(&rust), answer(&format!("manifest {name}")));
    }
    for (name, text, first) in &raising {
        let rust = load_case(text, None);
        assert_eq!(rust["refused"]["errors"][0], *first, "{name}");
        let python_said: Value = serde_json::from_str(&answer(&format!("manifest {name}"))).unwrap();
        assert!(python_said.get("raises").is_some(), "{name}: the Python no longer raises: {python_said}");
    }
    let python_not_toml: Value = serde_json::from_str(&answer("manifest not toml")).unwrap();
    let rust_not_toml = load_case("[[[", None);
    assert_eq!(python_not_toml["refused"]["error"], rust_not_toml["refused"]["error"]);
    assert_eq!(rust_not_toml["refused"]["error"], "profile_unreadable");
    assert!(python_not_toml["refused"]["errors"][0].as_str().unwrap().starts_with("not valid TOML: "));
    assert!(rust_not_toml["refused"]["errors"][0].as_str().unwrap().starts_with("not valid TOML: "));

    for (name, text, images) in &verifies {
        compare(name, spaced(&verify_rust(text, images)), answer(&format!("verify {name}")));
    }

    let file_profile = profile::load_file(&manifest_file).unwrap();
    let timeout = Duration::from_secs(profile::TIMEOUT_S);
    let wrap = |result: Result<Value, profile::QueryModuleError>| match result {
        Ok(value) => json!({"ok": value}),
        Err(error) => json!({"refused": error.payload()}),
    };
    let queries = [
        ("declarative", wrap(profile::compile_query(&baseline, "app.registry.consumers", "s1", None, None))),
        ("limit capped", wrap(profile::compile_query(&baseline, "app.registry.consumers", "s1", Some(500), Some("c")))),
        ("limit zero", wrap(profile::compile_query(&baseline, "app.registry.consumers", "s1", Some(0), Some("")))),
        ("unknown", wrap(profile::compile_query(&baseline, "nope", "s1", None, None))),
        ("module compiled", wrap(profile::compile_query(&file_profile, "app.top", "s1", None, None))),
        (
            "module",
            wrap(profile::run_module(&file_profile, "app.top", &[json!({"a": 1}), json!({"a": 2})], &json!({"k": "x"}), &python, timeout)),
        ),
        ("module no params", wrap(profile::run_module(&file_profile, "app.top", &[], &Value::Null, &python, timeout))),
        ("printing", wrap(profile::run_module(&file_profile, "app.printing", &[], &json!({}), &python, timeout))),
        ("not a module", wrap(profile::run_module(&file_profile, "app.registry.consumers", &[], &json!({}), &python, timeout))),
    ];
    let query_count = queries.len();
    for (name, rust) in queries {
        compare(name, spaced(&rust), answer(&format!("query {name}")));
    }

    compare("snapshot", sorted(&footprint::snapshot(std::slice::from_ref(&snapshot_root), &[], &[]).unwrap()), answer("snapshot"));

    for case in job_footprint_cases(&job) {
        let name = case["name"].as_str().unwrap();
        let (a, b) = (&case["before"], &case["after"]);
        let writes = case["writes"].as_array().map(Vec::as_slice);
        let (saved, reloaded) = (Some(&case["saved"]), Some(&case["reloaded"]));
        let rust = json!({"diff": footprint::diff(a, b), "classify": footprint::classify(&footprint::diff(a, b), Some(&footprint::diff(b, a))),
                          "round_trip": footprint::round_trip(a, b, None), "values": footprint::values_round_trip(&case["saved"], &case["reloaded"]),
                          "report": footprint::footprint_report(a, b, a, b, writes, saved, reloaded)});
        compare(name, spaced(&rust), answer(&format!("footprint {name}")));
    }

    let rust_stall = stall::write_stall(&folder.join("rust-stall"), &job["stall"]["result"]).unwrap();
    compare("stall", std::fs::read_to_string(rust_stall).unwrap(), answer("stall"));

    let rust_registry = footprint::snapshot(&[], &[], &[format!("HKCU\\{registry_key}")]);
    let mut cleanup = Command::new(&python);
    cleanup.arg("-c").arg(REGISTRY_CLEANUP).arg(&registry_key);
    let cleaned = cleanup.output().unwrap();
    assert!(cleaned.status.success(), "{}", String::from_utf8_lossy(&cleaned.stderr));
    compare("registry", sorted(&rust_registry.unwrap()), answer("registry"));

    let total = 1 + manifest_cases.len() + verifies.len() + query_count + 2 + 2 + 1;
    println!(
        "compared {total} answers: {} manifests ({valid} loaded, {refused} refused), {} verifications, {query_count} queries, snapshot, registry, 2 footprints, stall; {} manifests where the Python raises",
        manifest_cases.len(),
        verifies.len(),
        raising.len()
    );
    let _ = std::fs::remove_dir_all(&folder);
    assert!(differences.is_empty(), "{} differences:\n{}", differences.len(), differences.join("\n"));
}

fn job_footprint_cases(job: &Value) -> Vec<Value> {
    job["footprint"].as_array().unwrap().clone()
}

/// PATH without a `\\?\` prefix, and in its long form, so that both sides see one text.
fn hy_trace_path(path: &Path) -> PathBuf {
    let canonical = path.canonicalize().unwrap();
    PathBuf::from(canonical.to_string_lossy().trim_start_matches(r"\\?\"))
}

/// What the TOML reader leaves apart, pinned on both sides: integers past i64, dates, nan and inf. `PORTING.md` lists them.
#[test]
fn the_toml_differences_are_the_documented_ones() {
    let python = PathBuf::from(PYTHON);
    if !python.is_file() {
        println!("skipped: {PYTHON} is absent");
        return;
    }
    let script = r#"
import json, sys
from hydralysis import profiles
out = []
for text in json.loads(sys.argv[1]):
    try:
        profiles.load_text(text.encode("utf-8"))
        out.append("ok")
    except profiles.ProfileError as exc:
        out.append(exc.code)
print(json.dumps(out))
"#;
    let hook = |extra: &str| format!("{MINI}{HOOK}{extra}\n");
    // (case, the Python's answer, the Rust's answer)
    let cases: Vec<(String, &str, &str)> = vec![
        (hook("const = {a = 0xcbf29ce484222325}"), "ok", "profile_unreadable"),
        (MINI.replace("bitness = 64", "bitness = 99999999999999999999"), "profile_invalid", "profile_unreadable"),
        (hook("note = 2024-01-01"), "ok", "ok"),
        (hook("const = {a = 2024-01-01}"), "profile_invalid", "ok"),
        (hook("const = {a = nan}"), "profile_invalid", "profile_unreadable"),
        (MINI.replace("bitness = 64", "bitness = inf"), "profile_invalid", "profile_unreadable"),
        (format!("\u{feff}{MINI}"), "profile_unreadable", "profile_unreadable"),
        (MINI.replace('\n', "\r\n"), "ok", "ok"),
    ];
    let texts: Vec<&String> = cases.iter().map(|(text, _, _)| text).collect();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../src").canonicalize().unwrap();
    let root = root.to_string_lossy().trim_start_matches(r"\?\").to_owned();
    let output = Command::new(&python)
        .arg("-c")
        .arg(script)
        .arg(serde_json::to_string(&texts).unwrap())
        .env("PYTHONPATH", root)
        .env("PYTHONIOENCODING", "utf-8")
        .env("HYDRALYSIS_IMPL", "python")
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let answers: Vec<String> = serde_json::from_slice(&output.stdout).unwrap();
    let rust: Vec<String> = texts
        .iter()
        .map(|text| match profile::load_text(text.as_bytes(), None, "profile.toml") {
            Ok(_) => "ok".to_owned(),
            Err(error) => error.code,
        })
        .collect();
    let expected_python: Vec<&str> = cases.iter().map(|(_, python, _)| *python).collect();
    let expected_rust: Vec<&str> = cases.iter().map(|(_, _, rust)| *rust).collect();
    assert_eq!(answers, expected_python);
    assert_eq!(rust, expected_rust);
}
