//! The offline verbs through the vendored `hydra-trace` library, with no executable anywhere: import (JSONL, streamed,
//! minidump), verify with `engine`, rebuild and export, the deadline, and (when `HYDRA_TRACE_REFERENCE_EXE` names a
//! `hydra-trace.exe` built from the release source) the same requests through that executable, compared byte for byte.

use super::*;
use crate::action::TRACE_LIBRARY;
use std::collections::BTreeMap;

fn event(n: u64) -> Value {
    json!({"kind": "core.marker", "source_id": "s", "source_seq": n, "producer_gen": 1, "clock_domain": "qpc", "t_mono_ns": 100 + n,
           "confidence": "exact", "payload": {"zeta": n, "alpha": {"y": 1, "b": [n]}}})
}

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("hy-trace-inproc-{name}-{}", std::process::id()));
    // A leftover from an earlier run is replaced.
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("a scratch folder");
    path
}

fn jsonl(path: &Path, count: u64, tail: &str) {
    let mut body: String = (0..count).map(|n| format!("{}\n", event(n))).collect();
    body.push_str(tail);
    std::fs::write(path, body).expect("an input file");
}

fn call(tool: &TraceTool, action: &str, options: Value) -> Step<Value> {
    run_using(tool, action, Some(&json!("o1")), &as_map(options), &json!({}))
}

fn answer(tool: &TraceTool, action: &str, options: Value) -> Value {
    call(tool, action, options).unwrap_or_else(|stop| panic!("{action}: {stop:?}"))
}

fn text(path: &Path) -> String {
    shown(path)
}

#[test]
fn with_no_override_the_library_runs_the_verbs() {
    if std::env::var_os("HYDRA_TRACE_EXE").is_none_or(|text| text.is_empty()) {
        assert_eq!(find_tool(), TraceTool::Library);
    }
    assert_eq!(TraceTool::Library.describe(), TRACE_LIBRARY);
}

#[test]
fn import_verify_rebuild_and_export_run_in_process() {
    let root = scratch("verbs");
    let (store, input, out) = (root.join("store"), root.join("in.jsonl"), root.join("out"));
    jsonl(&input, 5, "");
    let tool = TraceTool::Library;

    let reply = answer(&tool, "import", json!({"offline": true, "store": text(&store), "input": text(&input)}));
    assert_eq!((reply["op"].clone(), reply["ok"].clone(), reply["exit_code"].clone()), (json!("import"), json!(true), json!(0)), "{reply}");
    assert_eq!(
        (reply["imported"].clone(), reply["outcome"].clone(), reply["report"]["accepted"].clone()),
        (json!(5), json!("clean"), json!(5))
    );
    assert!(reply["report"]["peak_working_set"].as_u64().is_some(), "{reply}");
    assert!(store.join("o1").join("segments").join("s.trace").is_file());

    let reply = answer(&tool, "status", json!({"offline": true, "op": "verify", "store": text(&store), "engine": true}));
    assert_eq!(reply["outcome"], json!("clean"), "{reply}");
    assert_eq!(reply["segments"][0]["records"], json!(5));
    let engine = &reply["engine"];
    assert_eq!((engine["verb"].clone(), engine["ok"].clone()), (json!("verify"), json!(true)), "{reply}");
    assert_eq!(engine["report"]["index_matches_segments"], json!(true), "{reply}");

    let reply = answer(&tool, "status", json!({"offline": true, "op": "rebuild", "store": text(&store)}));
    let digest = reply["stdout"].as_str().unwrap_or_default().trim();
    assert_eq!((reply["ok"].clone(), reply["report"].clone()), (json!(true), json!({})), "{reply}");
    assert!(digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()), "{reply}");
    assert_eq!(engine["report"]["index_digest"], json!(digest), "a rebuild of a clean index gives the digest verify saw");

    let reply = answer(&tool, "export", json!({"offline": true, "store": text(&store), "output": text(&out)}));
    assert_eq!((reply["op"].clone(), reply["ok"].clone()), (json!("export"), json!(true)), "{reply}");
    assert_eq!(reply["report"]["events"], json!(5));
    assert!(out.join("manifest.json").is_file());
    let again = answer(&tool, "export", json!({"offline": true, "store": text(&store), "output": text(&out)}));
    assert_eq!((again["ok"].clone(), again["exit_code"].clone()), (json!(false), json!(1)), "{again}");
    assert!(!again["stderr"].as_str().unwrap_or_default().is_empty(), "the tool says why: {again}");
    let over = answer(&tool, "export", json!({"offline": true, "store": text(&store), "output": text(&out), "overwrite": true}));
    assert_eq!(over["ok"], json!(true), "{over}");
    assert_eq!(over["report"]["bundle_id"], reply["report"]["bundle_id"], "the same session exports the same bundle");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_streamed_import_keeps_the_valid_prefix_and_names_the_damage() {
    let root = scratch("stream");
    let input = root.join("torn.jsonl");
    jsonl(&input, 3, "{\"kind\":\"core.");
    let reply = answer(
        &TraceTool::Library,
        "import",
        json!({"offline": true, "store": text(&root.join("store")), "input": text(&input), "stream": true}),
    );
    assert_eq!(
        (reply["streamed"].clone(), reply["imported"].clone(), reply["outcome"].clone()),
        (json!(true), json!(3), json!("torn_tail"))
    );
    assert_eq!((reply["exit_code"].clone(), reply["ok"].clone(), reply["lines"].clone()), (json!(3), json!(false), json!(4)), "{reply}");
    assert_eq!((reply["damage"]["kind"].clone(), reply["damage"]["line"].clone()), (json!("torn_tail"), json!(4)), "{reply}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_minidump_that_does_not_parse_is_the_tools_own_failure() {
    let root = scratch("dump");
    let dump = root.join("crash.dmp");
    std::fs::write(&dump, b"MDMP").expect("a dump file");
    let reply = answer(&TraceTool::Library, "import", json!({"offline": true, "store": text(&root.join("store")), "input": text(&dump)}));
    assert_eq!(
        (reply["verb"].clone(), reply["ok"].clone(), reply["exit_code"].clone()),
        (json!("import"), json!(false), json!(1)),
        "{reply}"
    );
    assert!(reply["stderr"].as_str().unwrap_or_default().contains("minidump"), "{reply}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_rebuild_of_a_session_that_is_not_there_fails_as_the_tool_does() {
    let root = scratch("absent");
    let reply = answer(&TraceTool::Library, "status", json!({"offline": true, "op": "rebuild", "store": text(&root)}));
    assert_eq!((reply["ok"].clone(), reply["exit_code"].clone(), reply["stdout"].clone()), (json!(false), json!(1), json!("")), "{reply}");
    assert!(!reply["stderr"].as_str().unwrap_or_default().is_empty(), "{reply}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_deadline_stops_an_import_and_answers_tool_timeout() {
    let root = scratch("deadline");
    let input = root.join("in.jsonl");
    jsonl(&input, 3, "");
    let options = json!({"offline": true, "store": text(&root.join("store")), "input": text(&input), "stream": true, "timeout_s": 0});
    let stopped = call(&TraceTool::Library, "import", options).unwrap_err();
    assert_eq!(stopped, Stop::Answer(json!({"error": "tool_timeout", "message": "hydra-trace import ran over 0s and was stopped"})));
    assert!(!hydra_trace::cancel::cancelled(), "the check is removed after the call");
    let _ = std::fs::remove_dir_all(root);
}

/// Every file under ROOT by relative path, without the SQLite index (its pages are not the format) and with the creation
/// time of `session.json` cleared.
fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(folder) = pending.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder").flatten() {
            let path = entry.path();
            let relative = path.strip_prefix(root).expect("under root").to_string_lossy().replace('\\', "/");
            if path.is_dir() {
                pending.push(path);
            } else if !relative.contains("index.db") {
                let mut bytes = std::fs::read(&path).expect("a file");
                if relative.ends_with("session.json") {
                    let mut meta: Value = serde_json::from_slice(&bytes).expect("session.json");
                    meta["created_unix"] = json!(0);
                    bytes = meta.to_string().into_bytes();
                }
                out.insert(relative, bytes);
            }
        }
    }
    out
}

/// TEXT with BASE (at any level of JSON escaping) as `<base>` and every `peak_working_set` figure dropped: the figure is
/// the process's own, the tool's or this test's.
fn comparable(text: &str, base: &str) -> String {
    let once = base.replace('\\', "\\\\");
    let twice = once.replace('\\', "\\\\");
    let mut rest = text.replace(&twice, "<base>").replace(&once, "<base>").replace(base, "<base>");
    let mut out = String::with_capacity(rest.len());
    while let Some(at) = rest.find("peak_working_set") {
        let (head, tail) = rest.split_at(at + "peak_working_set".len());
        out.push_str(head);
        let digits = tail.find(|c: char| c.is_ascii_digit()).unwrap_or(tail.len());
        let end = tail[digits..].find(|c: char| !c.is_ascii_digit()).map_or(tail.len(), |n| digits + n);
        out.push_str(&tail[..digits]);
        rest = tail[end..].to_string();
    }
    out.push_str(&rest);
    out
}

/// The library and the release's executable on the same requests: the same replies (but for the paths and the memory
/// figure) and the same files.
#[test]
fn the_library_writes_what_the_release_executable_writes() {
    let Some(exe) = std::env::var_os("HYDRA_TRACE_REFERENCE_EXE").map(PathBuf::from).filter(|path| path.is_file()) else {
        eprintln!("skipped: set HYDRA_TRACE_REFERENCE_EXE to a hydra-trace.exe built from engine v12.3-hydra.6");
        return;
    };
    let root = scratch("reference");
    let input = root.join("in.jsonl");
    jsonl(&input, 25, "");
    let dump = root.join("crash.dmp");
    std::fs::write(&dump, b"MDMP").expect("a dump file");
    let mut sides = Vec::new();
    for (label, tool) in [("exe", TraceTool::Exe(exe)), ("lib", TraceTool::Library)] {
        let base = root.join(label);
        let store = text(&base.join("store"));
        let replies = vec![
            answer(&tool, "import", json!({"offline": true, "store": store, "input": text(&input)})),
            answer(&tool, "import", json!({"offline": true, "store": store, "input": text(&input), "stream": true, "session": "o2"})),
            answer(&tool, "import", json!({"offline": true, "store": store, "input": text(&dump), "session": "o3"})),
            answer(&tool, "status", json!({"offline": true, "op": "verify", "store": store, "engine": true})),
            // The streamed import hands the input's own key order to the library: its index rows are where an unsorted
            // payload would show (the index digest).
            answer(&tool, "status", json!({"offline": true, "op": "verify", "store": store, "engine": true, "session": "o2"})),
            answer(&tool, "status", json!({"offline": true, "op": "rebuild", "store": store})),
            answer(&tool, "status", json!({"offline": true, "op": "rebuild", "store": store, "session": "o2"})),
            answer(&tool, "export", json!({"offline": true, "store": store, "output": text(&base.join("out"))})),
            answer(&tool, "export", json!({"offline": true, "store": store, "output": text(&base.join("out"))})),
        ];
        let replies: Vec<String> = replies.iter().map(|reply| comparable(&reply.to_string(), &text(&base))).collect();
        sides.push((replies, tree(&base)));
    }
    let (exe_side, lib_side) = (&sides[0], &sides[1]);
    for (index, (want, got)) in exe_side.0.iter().zip(&lib_side.0).enumerate() {
        assert_eq!(want, got, "reply {index}");
    }
    assert_eq!(exe_side.1.keys().collect::<Vec<_>>(), lib_side.1.keys().collect::<Vec<_>>(), "the same files");
    for (path, bytes) in &exe_side.1 {
        assert!(lib_side.1[path] == *bytes, "{path} differs");
    }
    let _ = std::fs::remove_dir_all(root);
}
