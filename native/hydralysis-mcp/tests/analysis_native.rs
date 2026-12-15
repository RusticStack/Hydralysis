//! `tests/test_runtime_analysis_native.py` ported 1:1: the `runtime` calls that read a target's saved analysis —
//! a typed read, a snapshot region naming a type, and `writers` — on `hydralysis.exe` against the Python server's
//! recorded answers. The target is the live fixture; the analysis is the fake daemon on a real socket.

#[path = "runtime_world.rs"]
mod runtime_world;
use runtime_world::*;

use std::path::Path;
use std::sync::Mutex;

use hy_test_harness::fakehydra::{self, FakeEngine};
use hy_test_harness::fakewire::{fake_install, fake_runtime, Engine, EngineError};
use hy_test_harness::pyjson::py_dumps;
use hy_test_harness::recordings::Recording;
use serde_json::{json, Value};

const INTERPRETERS: [&str; 3] = ["python.exe", "pythonw.exe", "py.exe"];

/// What `writers` and a typed read ask of the analysis, exactly python's TYPES.
fn types() -> Value {
    json!({
        "/Declared": {"path": "/Declared", "length": 8, "fields": [
            {"field": "first", "offset": 0, "name": "uint", "length": 4, "kind": "BuiltIn"},
            {"offset": 4, "name": "Mode", "length": 4, "kind": "EnumDB", "path": "/Mode"}]},
        "/Mode": {"path": "/Mode", "length": 4, "values": [{"value": "0x1", "name": "ONE"}, {"value": "2", "name": "TWO"}]},
        "/Empty": {"path": "/Empty", "length": 0, "fields": []},
    })
}

/// Python's class attributes `LANDINGS` and `CALLERS`, reset per run.
static LANDINGS: Mutex<Vec<i64>> = Mutex::new(Vec::new());
static CALLERS: Mutex<Vec<(i64, Value)>> = Mutex::new(Vec::new());

/// `AnalysisEngine`: the fake engine with `_script` overridden for `RusticQuery` exactly as python's
/// subclass overrides it — the super answer first, then the action's rows.
struct AnalysisEngine {
    inner: FakeEngine,
}

impl Engine for AnalysisEngine {
    fn call(&mut self, command: &str, fields: Value) -> Result<Value, Box<EngineError>> {
        let is_query = command == "script"
            && fields.get("script").and_then(Value::as_str) == Some("RusticQuery.java");
        let reply = self.inner.call(command, fields.clone())?;
        if !is_query {
            return Ok(reply);
        }
        let args: Vec<Value> = fields
            .get("args")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut body = args
            .first()
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(rest) = body.strip_prefix('@') {
            body = std::fs::read_to_string(rest).unwrap_or_default();
        }
        let request: Value = serde_json::from_str(&body).unwrap_or(json!({}));
        let mut out: Value =
            serde_json::from_str(reply["output"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
        if let Value::Object(map) = &mut out {
            map.shift_remove("result");
        }
        let action = request
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let address = request
            .get("address")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if action == "type" {
            let path = request["options"]["path"].as_str().unwrap_or("").to_owned();
            let table = types();
            if let Some(found) = table.get(&path) {
                out["type"] = found.clone();
            } else {
                out["ok"] = json!(false);
                out["error"] = json!(format!("no data type {path}"));
                out["recoverable"] = json!(true);
            }
        } else if action == "xrefs" {
            let tail = address.rsplit(':').next().unwrap_or("");
            let value =
                i64::from_str_radix(tail.strip_prefix("0x").unwrap_or(tail), 16).unwrap_or(0);
            let rows = if LANDINGS.lock().unwrap().contains(&value) {
                json!([{"from": "0x1", "type": "UNCONDITIONAL_JUMP"}])
            } else {
                CALLERS
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(at, _)| *at == value)
                    .map(|(_, rows)| rows.clone())
                    .unwrap_or(json!([]))
            };
            out["references"] = rows;
        } else if action == "function" {
            out["function"] = json!({"address": address, "name": "f"});
        } else if action == "scan" {
            out["instructions"] = json!([]);
        }
        let mut reply = reply;
        reply["output"] = json!(format!("{}\n", py_dumps(&out)));
        Ok(reply)
    }

    fn reset(&mut self) {
        self.inner.reset();
    }
}

/// The PE's image base, python's `root.base`.
fn image_base(root: &Root) -> i64 {
    let machine = std::fs::read(&root.marked).unwrap();
    let at = u32::from_le_bytes(machine[0x3C..0x40].try_into().unwrap()) as usize;
    i64::from_le_bytes(machine[at + 24 + 24..at + 24 + 32].try_into().unwrap())
}

fn hexu64(value: i64) -> String {
    format!("{:#x}", value)
}

/// `analysis`: the scenario — a typed read, a snapshot of regions that name a type, and `writers`.
fn analysis(s: &mut Script, root: &Root) {
    LANDINGS.lock().unwrap().clear();
    CALLERS.lock().unwrap().clear();
    let never = root.root.join("never");
    let session = s.spawn(
        "spawn",
        &root.marked,
        &root.digest,
        &[
            "hits".into(),
            "1".into(),
            never.to_string_lossy().into_owned(),
        ],
    );
    let owner = s.owned.last().unwrap().1.clone();
    let module_name = root
        .marked
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let site_hex = hexu64(root.site_rva);
    let cell_hex = hexu64(root.cell_rva);
    // a typed read: its layout, an enum among the fields, and every refusal
    s.call("read a type", "read", json!({"session": session, "module": module_name, "rva": site_hex, "type": "/Declared", "target": "fx"}), &[]);
    s.call("read a type, a size", "read", json!({"session": session, "module": module_name, "rva": site_hex, "type": "/Declared", "target": "fx", "size": 4}), &[]);
    s.call("read a type on a view", "read", json!({"session": session, "module": module_name, "rva": site_hex, "type": "/Declared", "target": "fx", "view": "alice"}), &[]);
    s.call(
        "read a type, no target",
        "read",
        json!({"session": session, "module": module_name, "rva": site_hex, "type": "/Declared"}),
        &[],
    );
    s.call("read a type, unknown target", "read", json!({"session": session, "module": module_name, "rva": site_hex, "type": "/Declared", "target": "nope"}), &[]);
    s.call("read a type nobody defines", "read", json!({"session": session, "module": module_name, "rva": site_hex, "type": "/Missing", "target": "fx"}), &[]);
    s.call("read a type with no fields", "read", json!({"session": session, "module": module_name, "rva": site_hex, "type": "/Empty", "target": "fx"}), &[]);
    // a snapshot of regions that name a type
    let region = json!({"name": "cell", "module": module_name, "rva": cell_hex, "type": "/Declared", "target": "fx"});
    s.call(
        "snapshot of a typed region",
        "snapshot",
        json!({"session": session, "regions": [region.clone()]}),
        &[],
    );
    let mut sized = region.clone();
    sized["size"] = json!(4);
    s.call(
        "snapshot of a sized typed region",
        "snapshot",
        json!({"session": session, "regions": [sized]}),
        &[],
    );
    let mut untargeted = region.clone();
    if let Value::Object(map) = &mut untargeted {
        map.shift_remove("target");
    }
    s.call(
        "snapshot, a region with no target",
        "snapshot",
        json!({"session": session, "regions": [untargeted]}),
        &[],
    );
    // writers: refusals
    let site = json!({"rva": site_hex, "instruction": "MOV dword ptr [RCX + 0x8],EAX"});
    let good = json!({"session": session, "owner": owner, "target": "fx", "object": "0x1000", "offset": "0x8", "window_s": 1});
    s.call(
        "writers, not the owner",
        "writers",
        json!({"session": session, "owner": "x"}),
        &[],
    );
    s.call("writers, no rows", "writers", good.clone(), &[]);
    let mut too_many = good.clone();
    too_many["rows"] = json!((0..33).map(|_| site.clone()).collect::<Vec<_>>());
    s.call("writers, too many rows", "writers", too_many, &[]);
    let mut no_target = good.clone();
    no_target["target"] = json!("");
    no_target["rows"] = json!([site.clone()]);
    s.call("writers, no target", "writers", no_target, &[]);
    s.call("writers, no object", "writers", json!({"session": session, "owner": owner, "target": "fx", "rows": [site.clone()], "offset": "0x8"}), &[]);
    let mut bad_offset = good.clone();
    bad_offset["rows"] = json!([site.clone()]);
    bad_offset["offset"] = json!("zz");
    s.call("writers, bad offset", "writers", bad_offset, &[]);
    let mut bad_size = good.clone();
    bad_size["rows"] = json!([site.clone()]);
    bad_size["size"] = json!(65);
    s.call("writers, bad size", "writers", bad_size, &[]);
    let mut bad_window = good.clone();
    bad_window["rows"] = json!([site.clone()]);
    bad_window["window_s"] = json!(61);
    s.call("writers, bad window", "writers", bad_window, &[]);
    // writers: the report of each kind of site
    let mut rows = good.clone();
    rows["rows"] = json!([{"rva": site_hex, "instruction": "MOV EAX, EBX"}]);
    s.call(
        "writers, an instruction with no such operand",
        "writers",
        rows,
        &[],
    );
    let mut rows = good.clone();
    rows["rows"] = json!([{"rva": site_hex, "instruction": "MOV dword ptr [RCX + 0x10],EAX"}]);
    s.call("writers, another offset", "writers", rows, &[]);
    let base = image_base(root);
    LANDINGS.lock().unwrap().push(base + root.site_rva + 3);
    let mut rows = good.clone();
    rows["rows"] = json!([site.clone()]);
    s.call("writers, a jump lands inside", "writers", rows, &[]);
    LANDINGS.lock().unwrap().clear();
    let mut rows = good.clone();
    rows["rows"] = json!([{"site": hexu64(base + root.site_rva), "instruction": "MOV dword ptr [RCX + 0x8],EAX"}]);
    s.call("writers, a site by VA is probed", "writers", rows, &[]);
    let mut rows = good.clone();
    rows["rows"] = json!([site.clone()]);
    s.call("writers, a probed site", "writers", rows, &[]);
    let mut rows = good.clone();
    rows["rows"] = json!([{"rva": cell_hex, "instruction": "MOV dword ptr [RCX + 0x8],EAX"}]);
    s.call(
        "writers, a bad expected byte falls back and finds no argument",
        "writers",
        rows,
        &[],
    );
    let (_, status) = s.quiet("status", json!({"session": session}));
    if status.is_object() {
        let hooks = status.get("hooks").cloned().unwrap_or(Value::Null);
        s.note("no probe is left behind", hooks);
    } else {
        s.note("no probe is left behind", status);
    }
}

/// `run_on`: one pass of the scenario on a fresh rebuild, with the analysis daemon on the wire.
fn run_on(
    root: &mut Root,
    temp: &Path,
    watch: bool,
    seen: &mut Vec<String>,
) -> Vec<(String, bool, Value)> {
    root.rebuild();
    let shared = fakehydra::reset();
    {
        let mut daemon = shared.lock().unwrap();
        let gpr = temp.join("analysed").join("Fx").join("Fx.gpr");
        daemon.add_project(&gpr, &[("/fixture.exe", json!({"sha256": root.digest}))]);
    }
    let gpr = temp.join("analysed").join("Fx").join("Fx.gpr");
    let install = fake_install(&temp.join("install"));
    let runtime = fake_runtime(&temp.join("runtime"));
    let mut values = json!({"hydra_dir": install.to_string_lossy()});
    if let (Value::Object(target), Value::Object(extra)) = (&mut values, &runtime) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    root.settings(values);
    std::fs::create_dir_all(root.root.join("data")).unwrap();
    std::fs::write(
        root.root.join("data").join("targets.json"),
        py_dumps(&json!({"targets": {"fx": {"gpr": gpr.to_string_lossy(), "program": "/fixture.exe", "exe": root.marked.to_string_lossy()}}})),
    )
    .unwrap();
    let factory: hy_test_harness::fakewire::EngineFactory = std::sync::Arc::new(|role: &str| {
        Box::new(AnalysisEngine {
            inner: FakeEngine::new(json!({}), role, ""),
        }) as Box<dyn Engine + Send>
    });
    let wire = fakehydra::wire_daemon_with(&root.root.join("data"), &install, factory);
    let env = env_with(&root.workspace, &[]);
    let server = native(&env, &root.root);
    let mut script = Script::new(server, root);
    server_initialise(&mut script);
    let pid = script.server.pid();
    if watch {
        let seen_in_hook = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let in_hook = seen_in_hook.clone();
        script.after_each = Some(Box::new(move |_action| {
            let names = descendants(pid);
            in_hook
                .lock()
                .unwrap()
                .extend(names.iter().map(|name| name.to_lowercase()));
        }));
        analysis(&mut script, root);
        script.after_each = None;
        seen.extend(seen_in_hook.lock().unwrap().iter().cloned());
    } else {
        analysis(&mut script, root);
    }
    script.finish();
    script.server.close();
    root.workspace.stop_workers();
    wire.close();
    script.rows
}

/// A snapshot counts the fixture's threads at that moment; Windows starts and ends loader and
/// thread-pool workers on its own schedule. Only that count is masked, and it must be one.
fn threads_masked(rows: &mut Vec<Value>) {
    for row in rows.iter_mut() {
        let threads = row[2].get("threads").cloned();
        if let Some(threads) = threads {
            if let Some(count) = threads.get("count") {
                if count.is_i64() {
                    assert!(count.as_i64().unwrap() >= 1, "{}", row[0]);
                    row[2]["threads"]["count"] = json!("<THREADS>");
                }
            }
        }
    }
}

/// `plain`: the module inventory proves the snapshot walks the target's modules; the exact build of
/// Windows' own DLLs belongs to the runner image, and the agent DLL's size to the current build.
fn plain(rows: &Value) -> Value {
    let mut rows = rows.clone();
    if let Value::Array(items) = &mut rows {
        for row in items.iter_mut() {
            let modules = row[2].get("modules").cloned();
            if let Some(Value::Array(mods)) = modules {
                let mut mods = mods;
                for module in mods.iter_mut() {
                    let path = module
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if path.to_lowercase().contains("\\system32\\") {
                        let name = module
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        module["path"] = json!(format!("<SYSTEM32>\\{name}"));
                        module["size"] = json!("<SYSTEM-IMAGE-SIZE>");
                    }
                    if module
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_lowercase()
                        == "hy_agent_dll.dll"
                    {
                        module["size"] = json!("<AGENT-SIZE>");
                    }
                }
                row[2]["modules"] = json!(mods);
            }
        }
    }
    let text = py_dumps(&rows);
    let text = regex::Regex::new(r#"[^ "]*hy_agent_dll[.]dll"#)
        .unwrap()
        .replace_all(&text, "<agent>")
        .into_owned();
    let text = regex::Regex::new(r"p[0-9]+:/fixture")
        .unwrap()
        .replace_all(&text, "p:/fixture")
        .into_owned();
    let text = regex::Regex::new(r"query_s[^0-9]{1,8}[0-9.]+")
        .unwrap()
        .replace_all(&text, "query_s")
        .into_owned();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn test_every_reply_matches_the_python_server_and_the_host_starts_no_python() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-analysis-");
    let root_path = temp.join("w");
    let mut root = Root::new(root_path);
    let mut recording = Recording::new(
        "test_runtime_analysis_native",
        "AnalysisDifferential.test_every_reply_matches_the_python_server_and_the_host_starts_no_python",
    )
    .expect("recording");
    recording
        .relocate("FOLDER", temp.to_string_lossy().into_owned())
        .expect("relocate FOLDER");
    for (key, value) in built_values() {
        recording
            .relocate(key, value)
            .expect("relocate build value");
    }
    let recorded = recording
        .reference("rows", false)
        .expect("the recorded rows");
    let python_rows = rows_of(&recorded);
    let mut seen = Vec::new();
    let host_rows_raw = run_on(&mut root, &temp, true, &mut seen);
    let host_json: Vec<Value> = host_rows_raw
        .iter()
        .map(|(l, r, v)| json!([l, r, v]))
        .collect();
    let (host_stable, _) = stable_apart(&json!(host_json));
    let host_rows: Vec<Value> = host_stable.as_array().unwrap().clone();
    // no interpreter under the server
    let offenders: Vec<&str> = seen
        .iter()
        .map(String::as_str)
        .filter(|name| INTERPRETERS.contains(name))
        .collect();
    assert!(
        offenders.is_empty(),
        "the executable started an interpreter: {offenders:?}"
    );
    // the labels in order
    let python_labels: Vec<String> = python_rows.iter().map(|row| row.0.clone()).collect();
    let host_labels: Vec<String> = host_rows
        .iter()
        .map(|row| row[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(python_labels, host_labels, "the labels");
    // python rows as json arrays
    let python_json: Vec<Value> = python_rows
        .iter()
        .map(|(l, r, v)| json!([l, r, v]))
        .collect();
    let mut host_masked = host_rows;
    threads_masked(&mut host_masked);
    let python_plain = plain(&json!(python_json));
    let host_plain = plain(&json!(host_masked));
    let python_arr = python_plain.as_array().unwrap();
    let host_arr = host_plain.as_array().unwrap();
    let mut different = Vec::new();
    let mut report = String::new();
    for (p, h) in python_arr.iter().zip(host_arr.iter()) {
        if p != h {
            different.push(p[0].as_str().unwrap().to_string());
            let lines = paths_apart(&json!([p[1], p[2]]), &json!([h[1], h[2]]), "");
            report.push_str(&format!("{}\n{}\n", p[0], lines.join("\n")));
        }
    }
    assert!(
        different.is_empty(),
        "{} of {} differ\n{:.8000}",
        different.len(),
        python_arr.len(),
        report
    );
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}
