//! `tests/test_engine_prepare_native.py` ported: the guarantees of a prepare with `hydralysis.exe`
//! and its worker, against real engines. Skipped everywhere in CI (no real engine install): the
//! verification of this port is line-by-line fidelity, as the python original was skipped there too.

#[path = "engine_prepare_world.rs"]
mod world;
use world::*;

use hy_test_harness::host::exe_path;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::sync::Barrier;
use std::time::Duration;

fn skip_unless_ready() -> bool {
    if exe_path().is_none() || !have_engines() {
        eprintln!("set HYDRALYSIS_ORCH_REAL: these start real daemons; skipping");
        return true;
    }
    false
}

// ---- CreateProject -----------------------------------------------------------------------------------

fn run_on(engine: &Path, expected: Option<&str>) {
    let root = Root::new(engine);
    for name in ["first", "second"] {
        let mut agent = root.host();
        let job = if name == "first" {
            agent.record(
                "prepare",
                &json!({"exe": quick_exe().to_string_lossy(), "target": name}),
            )
        } else {
            // the same build again would be reused: the second process prepares a build of its own
            let copy = root.root().join("copy.exe");
            let mut data = std::fs::read(quick_exe()).unwrap();
            let last = data.len() - 1;
            data[last] ^= 1;
            std::fs::write(&copy, data).unwrap();
            agent.record(
                "prepare",
                &json!({"exe": copy.to_string_lossy(), "target": name}),
            )
        };
        let done = agent.until_ended(job["job_id"].as_str().unwrap_or(""), 600.0);
        assert_eq!(
            done["state"],
            json!("done"),
            "{}",
            &serde_json::to_string(&done).unwrap_or_default()
                [..1500.min(serde_json::to_string(&done).unwrap_or_default().len())]
        );
        assert!(Path::new(done["project"]["gpr"].as_str().unwrap_or("")).is_file());
        assert!(done["verification"]["functions"].as_i64().unwrap_or(0) > 0);
        assert!(
            agent.record("job", &json!({"id": job["job_id"]}))["aliases"]
                .to_string()
                .contains(name)
        );
        agent.close();
    }
    let probe = root.root().join("probe");
    match expected {
        None => {
            root.engine()
                .call(
                    "create_project",
                    json!({"directory": probe.to_string_lossy(), "name": "analysis"}),
                )
                .expect("create_project answers");
            assert!(probe.join("analysis.gpr").is_file());
        }
        Some(code) => {
            let error = root
                .engine()
                .call(
                    "create_project",
                    json!({"directory": probe.to_string_lossy(), "name": "analysis"}),
                )
                .expect_err("create_project is refused");
            assert_eq!(error.code, code);
        }
    }
    root.close();
}

#[test]
fn status_adopt_doctor_and_stop_of_a_real_daemon() {
    if skip_unless_ready() {
        return;
    }
    let root = Root::new(&new_engine());
    let mut agent = root.host();
    assert_eq!(
        agent.record("backend", &json!({"action": "status"}))["daemon"],
        json!("not_running"),
        "status starts nothing"
    );
    let job = agent.record(
        "prepare",
        &json!({"exe": quick_exe().to_string_lossy(), "target": "made"}),
    );
    let done = agent.until_ended(job["job_id"].as_str().unwrap_or(""), 600.0);
    assert_eq!(
        done["state"],
        json!("done"),
        "{}",
        serde_json::to_string(&done).unwrap_or_default()
    );
    let status = agent.record("backend", &json!({"action": "status"}));
    assert_eq!(status["daemon"], json!("running"));
    assert!(py_truthy(&status["ghidraVersion"]));
    let report = agent.record(
        "backend",
        &json!({"action": "doctor", "options": {"verbose": true}}),
    );
    assert_eq!(
        report["sections"]["daemon"]["daemon"],
        json!("running"),
        "{}",
        report["sections"]["daemon"]
    );
    assert!(py_truthy(&report["sections"]["daemon"]["attached"]));
    assert!(
        report["sections"]["engine"]
            .get("hydraVersion")
            .is_some_and(|v| py_truthy(v)),
        "{}",
        report["sections"]["engine"]
    );
    let adopted = agent.record(
        "prepare",
        &json!({"action": "adopt", "path": done["project"]["gpr"], "exe": quick_exe().to_string_lossy(), "target": "adopted"}),
    );
    assert_eq!(adopted["state"], json!("registered"), "{adopted}");
    assert_eq!(
        (adopted["copied"].clone(), adopted["imported"].clone()),
        (json!(false), json!(false)),
        "{adopted}"
    );
    assert_eq!(
        adopted["program"],
        json!(format!(
            "/{}",
            quick_exe().file_name().unwrap().to_string_lossy()
        ))
    );
    agent.record("backend", &json!({"action": "stop"}));
    assert_eq!(
        agent.record("backend", &json!({"action": "status"}))["daemon"],
        json!("not_running")
    );
    agent.close();
    root.close();
}

#[test]
fn the_engine_with_the_command() {
    if skip_unless_ready() {
        return;
    }
    run_on(&new_engine(), None);
}

#[test]
fn the_engine_before_the_command_falls_back_to_the_script() {
    if skip_unless_ready() {
        return;
    }
    run_on(&old_engine_dir(), Some("unknown_command"));
}

// ---- ManyAgents --------------------------------------------------------------------------------------

#[test]
fn many_processes_preparing_one_target_get_one_job() {
    if skip_unless_ready() {
        return;
    }
    const HOSTS: usize = 6;
    let root = Root::new(&new_engine());
    let agents: Vec<Arc<std::sync::Mutex<Agent>>> = (0..HOSTS)
        .map(|_| Arc::new(std::sync::Mutex::new(root.host())))
        .collect();
    let before = Arc::new(Barrier::new(HOSTS));
    let replies: Arc<std::sync::Mutex<Vec<Option<Value>>>> =
        Arc::new(std::sync::Mutex::new(vec![None; HOSTS]));
    let mut threads = Vec::new();
    for index in 0..HOSTS {
        let before = Arc::clone(&before);
        let replies = Arc::clone(&replies);
        let agents = agents.clone();
        threads.push(std::thread::spawn(move || {
            before.wait();
            let reply = agents[index].lock().unwrap().record(
                "prepare",
                &json!({"exe": quick_exe().to_string_lossy(), "target": format!("agent{index}")}),
            );
            replies.lock().unwrap()[index] = Some(reply);
        }));
    }
    for thread in threads {
        let _ = thread.join();
    }
    let replies: Vec<Value> = replies
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.clone().expect("every agent answered"))
        .collect();
    let mut jobs: std::collections::BTreeSet<String> = replies
        .iter()
        .map(|reply| reply["job_id"].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(jobs.len(), 1, "{replies:?}");
    let reused = replies
        .iter()
        .filter(|reply| py_truthy(&reply["reused"]))
        .count();
    assert_eq!(reused, HOSTS - 1, "{replies:?}");
    let job_id = jobs.pop_first().unwrap_or_default();
    // each process follows the job another may have started, to the same end
    for agent in &agents {
        let end = agent.lock().unwrap().until_ended(&job_id, 600.0);
        assert_eq!(
            end["state"],
            json!("done"),
            "{}",
            serde_json::to_string(&end).unwrap_or_default()
        );
    }
    assert_eq!(root.imports_finished(), 1);
    let jobs_dir = root.data.join("preparation").join("jobs");
    assert_eq!(
        std::fs::read_dir(&jobs_dir).map(|d| d.count()).unwrap_or(0),
        1
    );
    let text = agents[0]
        .lock()
        .unwrap()
        .call("job", &json!({"id": job_id}));
    let listed: Value = serde_json::from_str(&text).unwrap_or(json!({}));
    let mut registered: Vec<String> = listed["aliases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str().map(str::to_string))
        .collect();
    registered.sort();
    let mut want: Vec<String> = (0..HOSTS).map(|index| format!("agent{index}")).collect();
    want.sort();
    assert_eq!(registered, want);
    for (index, agent) in agents.iter().enumerate() {
        let again = agent.lock().unwrap().record(
            "prepare",
            &json!({"exe": quick_exe().to_string_lossy(), "target": format!("agent{index}")}),
        );
        assert!(py_truthy(&again["reused"]), "{again}");
        assert_eq!(again["state"], json!("configured"), "{again}");
    }
    for agent in &agents {
        agent.lock().unwrap().close();
    }
    root.close();
}

// ---- Interrupted --------------------------------------------------------------------------------------

fn nothing_left(root: &Root, agent: &mut Agent, job: &Value, target: &str) {
    root.drained(90.0);
    assert!(
        root.programs_of(job["sha256"].as_str().unwrap_or(""))
            .is_empty(),
        "the daemon still holds the interrupted program"
    );
    let gpr = Path::new(job["project_dir"].as_str().unwrap_or(""))
        .join("project")
        .join("analysis.gpr");
    if gpr.is_file() {
        if let Ok(mut engine) = engine_session(&root.settings) {
            if let Ok(opened) = engine.call("open_project", json!({"path": gpr.to_string_lossy()}))
            {
                let listing = engine
                    .call(
                        "list",
                        json!({"project": opened["id"], "programsOnly": true, "limit": 50}),
                    )
                    .unwrap_or(json!({}));
                let entries: Vec<&Value> = listing["entries"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|entry| py_truthy(&entry["program"]))
                    .collect();
                assert!(entries.is_empty(), "{entries:?}");
                let _ = engine.call("close_project", json!({"project": opened["id"]}));
            }
        }
    }
    let backups = agent.call(
        "backend",
        &json!({"action": "backups", "options": {"target": target}}),
    );
    assert!(backups.contains("no analysis target"), "{backups}");
}

fn prepare_again(root: &Root, agent: &mut Agent, first: &str, target: &str) {
    let _ = root;
    let again = agent.record(
        "prepare",
        &json!({"exe": slow_exe().to_string_lossy(), "target": target}),
    );
    assert_ne!(
        again["job_id"],
        json!(first),
        "the interrupted job must not be reused"
    );
    assert!(!py_truthy(&again["reused"]), "{again}");
    let done = agent.until_ended(again["job_id"].as_str().unwrap_or(""), 900.0);
    assert_eq!(
        done["state"],
        json!("done"),
        "{}",
        serde_json::to_string(&done).unwrap_or_default()
    );
}

#[test]
fn a_killed_rust_worker_leaves_no_program_and_preparing_again_works() {
    if skip_unless_ready() {
        return;
    }
    let target = "interrupted";
    let root = Root::new(&new_engine());
    let mut agent = root.host();
    let job = agent.mid_import(&root, &slow_exe(), target);
    hy_test_harness::processes::terminate_pid(job["worker_pid"].as_u64().unwrap_or(0) as u32); // TerminateProcess: the worker gets no chance to clean up
    let ended = agent.until_ended(job["job_id"].as_str().unwrap_or(""), 120.0);
    assert_eq!(
        ended["state"],
        json!("interrupted"),
        "{}",
        serde_json::to_string(&ended).unwrap_or_default()
    );
    assert!(ended["error"]
        .as_str()
        .unwrap_or("")
        .contains("worker exited"));
    assert!(
        Path::new(ended["log_path"].as_str().unwrap_or("")).is_file(),
        "the log is retained"
    );
    nothing_left(&root, &mut agent, &job, target);
    assert!(
        py_truthy(&root.engine().call("ping", json!({})).unwrap_or(json!({}))["pong"]),
        "the daemon survives a client that died mid-import"
    );
    prepare_again(
        &root,
        &mut agent,
        job["job_id"].as_str().unwrap_or(""),
        target,
    );
    agent.close();
    root.close();
}

#[test]
fn cancel_mid_import_leaves_no_program_and_preparing_again_works() {
    if skip_unless_ready() {
        return;
    }
    let target = "interrupted";
    let root = Root::new(&new_engine());
    let mut agent = root.host();
    let job = agent.mid_import(&root, &slow_exe(), target);
    agent.record(
        "job",
        &json!({"id": job["job_id"], "action": "cancel", "owner": job["owner_token"]}),
    );
    let ended = agent.until_ended(job["job_id"].as_str().unwrap_or(""), 180.0);
    assert_eq!(
        ended["state"],
        json!("cancelled"),
        "{}",
        serde_json::to_string(&ended).unwrap_or_default()
    );
    nothing_left(&root, &mut agent, &job, target);
    prepare_again(
        &root,
        &mut agent,
        job["job_id"].as_str().unwrap_or(""),
        target,
    );
    agent.close();
    root.close();
}
