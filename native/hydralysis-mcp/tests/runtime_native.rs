//! `tests/test_runtime_native.py` ported 1:1: the `runtime` tool of an x64 session — `hydralysis.exe` against
//! the Python server's recorded answers, and proof the executable starts no Python. Windows-only: skipped
//! elsewhere exactly as Python's `READY` gate skips. The machinery lives in `runtime_world.rs` as python's
//! `test_runtime_native` module shares it.

#[path = "runtime_world.rs"]
mod runtime_world;
use runtime_world::*;

use std::path::{Path, PathBuf};
use std::time::Duration;

use hy_test_harness::host::{request_line, INITIALIZE};
use hy_test_harness::processes;
use hy_test_harness::recordings::{RecordedValue, Recording};
use hy_test_harness::testlib;
use hy_test_harness::workspace::{end_process, is_process, Workspace};
use serde_json::{json, Value};

#[test]
fn test_refusals_with_no_session() {
    differential(
        "RuntimeDifferential.test_refusals_with_no_session",
        refusals_with_no_session,
    );
}

#[test]
fn test_probes_captures_and_snapshots() {
    differential(
        "RuntimeDifferential.test_probes_captures_and_snapshots",
        probes_and_captures,
    );
}

#[test]
fn test_breakpoints() {
    differential("RuntimeDifferential.test_breakpoints", breakpoints);
}

#[test]
fn test_memory_writes() {
    differential("RuntimeDifferential.test_memory_writes", memory_writes);
}

#[test]
fn test_authorized_targets() {
    differential(
        "RuntimeDifferential.test_authorized_targets",
        authorized_targets,
    );
}

#[test]
fn test_watches() {
    differential("RuntimeDifferential.test_watches", watches);
}

#[test]
fn test_a_whole_x64_session_starts_no_python() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let mut root = Root::new(temp.join("w"));
    let mut seen = Vec::new();
    for scenario in [
        refusals_with_no_session as fn(&mut Script, &Root),
        probes_and_captures,
        breakpoints,
        memory_writes,
        authorized_targets,
        watches,
    ] {
        let rows = run_on(&mut root, scenario, true, &mut seen);
        let needed: Vec<String> = rows
            .iter()
            .filter(|(_, _, value)| {
                serde_json::to_string(value)
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains("python worker")
            })
            .map(|(label, _, _)| label.clone())
            .collect();
        assert!(needed.is_empty(), "these calls needed Python: {needed:?}");
    }
    assert!(
        seen.iter().any(|name| name.to_lowercase() == "fixture.exe"),
        "the watcher did see the live tree: {seen:?}"
    );
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_the_recorder_has_nothing_to_install() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let mut root = Root::new(temp.join("w"));
    root.rebuild();
    root.settings(json!({}));
    let env = root.workspace.environment();
    let mut server = native(&env, &root.root);
    server
        .ask(INITIALIZE, Duration::from_secs(90))
        .expect("the server answers");
    let mut texts = Vec::new();
    for (number, (tool, arguments)) in [
        ("runtime", json!({"action": "setup"})),
        (
            "backend",
            json!({"action": "inspect", "component": "runtime"}),
        ),
        (
            "backend",
            json!({"action": "install", "component": "runtime"}),
        ),
    ]
    .iter()
    .enumerate()
    {
        let line = request_line(900 + number as i64, tool, Some(arguments), false);
        let reply: Value = serde_json::from_slice(
            &server
                .ask(&line, Duration::from_secs(30))
                .expect("an answer")
                .expect("a reply line"),
        )
        .unwrap();
        let result = &reply["result"];
        assert!(
            !result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            "{result}"
        );
        texts.push(
            serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        );
    }
    assert_eq!(texts[0]["state"], json!("ready"));
    assert_eq!(texts[1]["ready"], json!(true));
    assert!(texts[1]["catalog"].get("hash").is_some());
    assert_eq!(texts[2]["state"], json!("ready"));
    assert!(
        texts[0]["path"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .ends_with("hy_agent_dll.dll"),
        "the path names the library: {}",
        texts[0]["path"]
    );
    server.close();
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_prologue_with_a_session_starts_no_python() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let mut root = Root::new(temp.join("w"));
    let mut recording = recording(
        "RuntimeDifferential.test_prologue_with_a_session_starts_no_python",
        &temp,
    );
    let recorded = recording
        .reference("rows", false)
        .expect("the recorded rows");
    let reference: Vec<(Value, Value)> = match &recorded {
        RecordedValue::List(items) => items
            .iter()
            .map(|item| {
                let pair = match item {
                    RecordedValue::Tuple(parts) | RecordedValue::List(parts) => parts.clone(),
                    other => panic!("a row is a pair, not {other:?}"),
                };
                (json_of(&pair[0]), json_of(&pair[1]))
            })
            .collect(),
        other => panic!("the recorded rows are a list, not {other:?}"),
    };

    root.rebuild();
    root.settings(json!({}));
    let env = root.workspace.environment();
    let mut server = native(&env, &root.root);
    server
        .ask(INITIALIZE, Duration::from_secs(90))
        .expect("the server answers");
    let mut script = Script::new(server, &root);
    let argv: Vec<String> = vec![
        "hits".into(),
        "1".into(),
        root.root.join("never").to_string_lossy().into_owned(),
    ];
    let marked = root.marked.clone();
    let digest = root.digest.clone();
    let session = script.spawn("spawn", &marked, &digest, &argv);
    let checks = json!([{"name": "site", "address": format!("rva:{:#x}", root.site_rva), "expect": root.prologue}]);
    let exe = root.marked.to_string_lossy().into_owned();
    let mut rows = Vec::new();
    let mut checks_bad = checks[0].clone();
    checks_bad["expect"] = json!("00 00");
    for (number, arguments) in [
        json!({"exe": exe, "checks": checks, "session": session}),
        json!({"exe": exe, "checks": checks, "session": "nope"}),
        json!({"exe": exe, "checks": [checks_bad], "session": session}),
    ]
    .iter()
    .enumerate()
    {
        let line = request_line(800 + number as i64, "prologue", Some(arguments), false);
        let reply: Value = serde_json::from_slice(
            &script
                .server
                .ask(&line, Duration::from_secs(60))
                .expect("an answer")
                .expect("a reply line"),
        )
        .unwrap();
        let result = reply["result"].clone();
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .replace(&session, "<session>");
        rows.push((
            json!(is_error),
            masked(&Value::String(text), &root.root.to_string_lossy(), &[]),
        ));
    }
    script.finish();
    script.server.close();
    let relocated: Vec<(Value, Value)> = reference
        .iter()
        .map(|(a, b)| (a.clone(), relocate_entrypoint(b)))
        .collect();
    assert_eq!(relocated, rows);
    assert!(
        rows[0].1.as_str().unwrap().contains("live_bytes"),
        "the live columns"
    );
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_what_used_to_go_to_python_is_answered_by_the_executable() {
    skip_unless_ready!();
    let temp = tempdir("hydralysis-runtime-");
    let mut root = Root::new(temp.join("w"));
    root.rebuild();
    root.settings(json!({}));
    let env = root.workspace.environment();
    let server = native(&env, &root.root);
    let mut script = Script::new(server, &root);
    server_initialise(&mut script);
    let argv: Vec<String> = vec![
        "hits".into(),
        "1".into(),
        root.root.join("never").to_string_lossy().into_owned(),
    ];
    let marked = root.marked.clone();
    let digest = root.digest.clone();
    let session = script.spawn("spawn", &marked, &digest, &argv);
    let module = json!({"session": session, "module": root.marked.file_name().unwrap().to_string_lossy(), "rva": hexu(root.site_rva)});
    for (action, options) in [
        ("writers", json!({"session": session})),
        (
            "read",
            json!({"session": session, "module": module["module"], "rva": module["rva"], "type": "Declared", "target": "x"}),
        ),
        (
            "snapshot",
            json!({"session": session, "regions": [{"session": session, "module": module["module"], "rva": module["rva"], "type": "Declared", "target": "x"}]}),
        ),
    ] {
        let (_, value) = script.quiet(action, options);
        assert!(
            !serde_json::to_string(&value)
                .unwrap_or_default()
                .to_lowercase()
                .contains("python worker"),
            "{action}: {value}"
        );
    }
    let (_, status) = script.quiet("status", json!({"session": session}));
    assert_eq!(
        status["state"],
        json!("spawn_paused"),
        "handing a call over did not disturb the native session"
    );
    script.finish();
    script.server.close();
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_the_harness_ends_what_a_failed_test_left() {
    skip_unless_ready!();
    let (temp, mut root) = workers_root();
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({}));
    spawned.server.close();
    assert!(
        is_process(spawned.worker_pid, spawned.worker_created_ms),
        "a host that goes away leaves the worker: that is what the harness is for"
    );
    let mut ended = root.workspace.stop_workers();
    ended.sort();
    assert_eq!(ended, vec!["target".to_string(), "worker".to_string()]);
    assert!(!is_process(spawned.worker_pid, spawned.worker_created_ms));
    assert!(!is_process(spawned.target_pid, spawned.target_created_ms));
    assert!(
        root.workspace.stop_workers().is_empty(),
        "nothing is left the second time"
    );
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_the_identity_guards_a_number_used_again() {
    skip_unless_ready!();
    assert!(
        !end_process(std::process::id(), 1),
        "the same pid with another start time is another process"
    );
    let own = processes::created_at(std::process::id())
        .map(filetime_ms)
        .unwrap_or(0);
    assert!(
        is_process(std::process::id(), own),
        "and the right pair is found"
    );
}

#[test]
fn test_the_idle_limit_ends_a_worker_whose_host_and_target_have_gone() {
    skip_unless_ready!();
    let (temp, mut root) = workers_root();
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({"runtime_idle_s": 2}));
    spawned.server.close();
    assert!(end_process(spawned.target_pid, spawned.target_created_ms));
    wait_gone(spawned.worker_pid, spawned.worker_created_ms);
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(spawned.folder.join("state.json")).unwrap())
            .unwrap();
    assert_eq!(state["detached"], json!(true), "{state}");
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_the_idle_limit_ends_a_worker_whose_host_has_gone_and_leaves_the_target_running() {
    skip_unless_ready!();
    let (temp, mut root) = workers_root();
    root.rebuild();
    let mut spawned = spawned_workers(&root.workspace, &root, json!({"runtime_idle_s": 2}));
    spawned.server.close();
    wait_gone(spawned.worker_pid, spawned.worker_created_ms);
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(spawned.folder.join("state.json")).unwrap())
            .unwrap();
    assert!(
        state["ended"].as_str().unwrap_or("").contains("idle"),
        "{state}"
    );
    assert!(
        is_process(spawned.target_pid, spawned.target_created_ms),
        "a detach at the idle limit leaves the target as it found it"
    );
    assert_eq!(
        root.workspace.stop_workers(),
        vec!["target".to_string()],
        "only the target is left to end"
    );
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_a_library_that_does_not_match_its_record_is_refused_before_anything_runs() {
    skip_unless_ready!();
    let (temp, root, library, record) = agent_library_root();
    std::fs::write(&record, format!("{}\n", "0".repeat(64))).unwrap();
    let named = [(
        "HYDRALYSIS_AGENT_DLL",
        library.to_string_lossy().into_owned(),
    )];
    let spawn = agent_spawn(&root, None, &named);
    assert!(spawn.refused, "{}", spawn.value);
    let text = serde_json::to_string(&spawn.value)
        .unwrap_or_else(|_| spawn.value.as_str().unwrap_or("").to_string());
    let text = if spawn.value.is_string() {
        spawn.value.as_str().unwrap().to_string()
    } else {
        text
    };
    assert!(
        text.contains(&format!(
            "does not match the hash recorded for it at build time (recorded {},",
            "0".repeat(64)
        )),
        "{text}"
    );
    assert!(
        text.contains("nothing was injected; reinstall hydralysis.exe with its libraries, or rebuild them with cargo xtask dev"),
        "{text}"
    );
    assert!(
        no_target(&spawn.processes),
        "a refused library left a target"
    );
    let mut recording = Recording::new("test_runtime_native", "AgentLibrary.test_a_library_that_does_not_match_its_record_is_refused_before_anything_runs").expect("recording");
    recording
        .relocate("FOLDER", temp.to_string_lossy().into_owned())
        .expect("relocate");
    for (key, value) in built_values() {
        recording
            .relocate(key, value)
            .expect("relocate build value");
    }
    let reference = recording
        .reference("refusal", false)
        .expect("the recorded refusal");
    let reference = renamed_hints(&json_of(&reference));
    let masked_value = masked(&spawn.value, &root.root.to_string_lossy(), &[]);
    assert_eq!(reference, masked_value);
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_a_library_that_matches_or_was_named_without_a_record_runs() {
    skip_unless_ready!();
    let (temp, root, library, record) = agent_library_root();
    let named = [(
        "HYDRALYSIS_AGENT_DLL",
        library.to_string_lossy().into_owned(),
    )];
    let spawn = agent_spawn(&root, None, &named);
    assert!(!spawn.refused, "{}", spawn.value);
    std::fs::write(
        &record,
        format!("{}\n", hex_sha256(&std::fs::read(&library).unwrap())),
    )
    .unwrap();
    let spawn = agent_spawn(&root, None, &named);
    assert!(!spawn.refused, "{}", spawn.value);
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_a_packaged_library_needs_its_record() {
    skip_unless_ready!();
    let (temp, root, _library, _record) = agent_library_root();
    let package = root.root.join("pkg");
    std::fs::create_dir_all(&package).unwrap();
    let host = package.join("hydralysis.exe");
    std::fs::copy(binary(), &host).unwrap();
    std::fs::copy(packaged_dll(), package.join("hy_agent_dll.dll")).unwrap();
    let spawn = agent_spawn(&root, Some(&host), &[]);
    assert!(spawn.refused, "{}", spawn.value);
    let text = if spawn.value.is_string() {
        spawn.value.as_str().unwrap().to_string()
    } else {
        serde_json::to_string(&spawn.value).unwrap()
    };
    assert!(
        text.contains("has no recorded hash (hy_agent_dll.dll.sha256); nothing was injected"),
        "{text}"
    );
    assert!(no_target(&spawn.processes));
    std::fs::write(
        package.join("hy_agent_dll.dll.sha256"),
        format!("{}\n", hex_sha256(&std::fs::read(packaged_dll()).unwrap())),
    )
    .unwrap();
    let spawn = agent_spawn(&root, Some(&host), &[]);
    assert!(!spawn.refused, "{}", spawn.value);
    root.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_the_package_ships_its_record() {
    skip_unless_ready!();
    let record = packaged_dll().with_file_name(format!(
        "{}.sha256",
        packaged_dll().file_name().unwrap().to_string_lossy()
    ));
    assert_eq!(
        std::fs::read_to_string(record).unwrap().trim(),
        hex_sha256(&std::fs::read(packaged_dll()).unwrap())
    );
}
