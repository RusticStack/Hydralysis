//! `tests/test_host_concurrency.py`'s `KilledMidEdit`: a host killed holding the views lock
//! mid-edit does not block the next edit. The fake engine holds the edit's engine step — which
//! runs with the view's lock held — while the host process is killed; a survivor's edit of the
//! same view must then go through, with the killed edit recording nothing.
//!
//! The file's `AgentsTogether` class drives the real engine from a cold start; it is ported below
//! (it skips in CI for want of the engine).

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

#[path = "query_world.rs"]
mod query_world;
use query_world::RunWorld;

/// `script_action`: the RusticQuery action a `script` call to the engine carries, or None.
fn script_action(fields: &Value) -> Option<String> {
    if fields.get("script").and_then(Value::as_str) != Some("RusticQuery.java") {
        return None;
    }
    let args = fields.get("args").and_then(Value::as_array)?;
    let body = args.first().and_then(Value::as_str)?;
    let owned;
    let body = if let Some(path) = body.strip_prefix('@') {
        owned = std::fs::read_to_string(path).ok()?;
        &owned
    } else {
        body
    };
    serde_json::from_str::<Value>(body)
        .ok()?
        .get("action")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

type Flag = Arc<(Mutex<bool>, Condvar)>;

fn flag() -> Flag {
    Arc::new((Mutex::new(false), Condvar::new()))
}

fn set(flag: &Flag) {
    let (lock, cvar) = &**flag;
    *lock.lock().unwrap() = true;
    cvar.notify_all();
}

fn wait(flag: &Flag, timeout_s: u64) -> bool {
    let (lock, cvar) = &**flag;
    let mut guard = lock.lock().unwrap();
    let deadline = Instant::now() + Duration::from_secs(timeout_s);
    while !*guard {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let (next, _) = cvar.wait_timeout(guard, left).unwrap();
        guard = next;
    }
    true
}

#[test]
fn a_host_killed_holding_the_views_lock_mid_edit_does_not_block_the_next_edit() {
    if hy_test_harness::host::exe_path().is_none() {
        eprintln!("hydralysis.exe is not built or this host cannot run it; skipping");
        return;
    }
    let world = RunWorld::new().expect("the world builds");
    let held = flag();
    let release = flag();
    {
        let held = held.clone();
        let release = release.clone();
        world.wire.before("script", move |fields| {
            if script_action(fields).as_deref() == Some("apply_overlays")
                && !*release.0.lock().unwrap()
            {
                set(&held);
                wait(&release, 120);
            }
        });
    }
    let edit = json!({"target": "owned", "action": "type_edit", "address": "0x140001000"});
    let options = json!({"source": "cited test evidence", "kind": "rename", "view": "killed", "expect_revision": 0});
    let arguments = |name: &str| {
        let mut opts = options.as_object().unwrap().clone();
        opts.insert("name".into(), json!(name));
        let mut args = edit.as_object().unwrap().clone();
        args.insert("options".into(), Value::Object(opts));
        Value::Object(args)
    };
    let mut doomed = world.host().expect("host");
    doomed.request(
        "initialize",
        Some(json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})),
        Duration::from_secs(30),
    );
    doomed.send_json(&json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                             "params": {"name": "ghidra_query", "arguments": arguments("Doomed")}}));
    assert!(wait(&held, 60), "the edit never reached its engine step");
    doomed.kill();
    set(&release);
    let mut survivor = world.host().expect("host");
    let reply = survivor.call("ghidra_query", Some(arguments("Survivor")));
    assert!(
        !reply
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "{reply}"
    );
    let text = reply["content"][0]["text"].as_str().unwrap_or("");
    let answer: Value = serde_json::from_str(text).unwrap_or_else(|_| panic!("not json: {text}"));
    assert_eq!(
        answer["revision"].as_i64(),
        Some(1),
        "the killed edit recorded nothing"
    );
    survivor.close();
}

// ---- AgentsTogether: agents sharing one target through their own Rust hosts, on the real engine, ----
// ---- from a cold start. No host starts Python. ----------------------------------------------------

#[path = "engine_prepare_world.rs"]
mod prepare_world;
use prepare_world::{have_engines, new_engine, quick_exe, Agent, Root};

use std::sync::Barrier;

fn other_exe() -> std::path::PathBuf {
    system32().join("sort.exe")
}

fn system32() -> std::path::PathBuf {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    std::path::Path::new(&system).join("System32")
}

const PYTHON_NAMES: [&str; 3] = ["python.exe", "pythonw.exe", "py.exe"];

fn read_json_plain(path: &std::path::Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default()).unwrap_or(json!({}))
}

fn read_json_sealed(path: &std::path::Path) -> Value {
    let mut value = read_json_plain(path);
    if let Value::Object(map) = &mut value {
        map.remove("seal");
    }
    value
}

/// python's together: run each callable on a thread of its own, released at once. Returns their
/// results; the first exception raised is raised here (a panic in rust).
fn together<T: Send + 'static>(work: Vec<Box<dyn FnOnce() -> T + Send>>) -> Vec<T> {
    let count = work.len();
    let gate = Arc::new(Barrier::new(count));
    let mut handles = Vec::new();
    for one in work {
        let gate = gate.clone();
        handles.push(std::thread::spawn(move || {
            gate.wait();
            one()
        }));
    }
    handles
        .into_iter()
        .map(|handle| handle.join().expect("a worker panicked"))
        .collect()
}

fn no_python(agents: &[Arc<std::sync::Mutex<Agent>>]) {
    for agent in agents {
        let pid = agent.lock().unwrap().server.pid();
        let names: std::collections::HashSet<String> = hy_test_harness::processes::children_of(pid)
            .iter()
            .map(|n| n.to_lowercase())
            .collect();
        assert!(
            !PYTHON_NAMES.iter().any(|p| names.contains(*p)),
            "{names:?}"
        );
    }
}

fn prepare_race(agents: &[Arc<std::sync::Mutex<Agent>>], target: &str, exe: &std::path::Path) {
    // Every agent asks for the same target at once. Each gets a job that ends done, or is told the
    // target is ready.
    let target = target.to_string();
    let exe_string = exe.to_string_lossy().into_owned();
    let work: Vec<Box<dyn FnOnce() -> Value + Send>> = agents
        .iter()
        .map(|agent| {
            let agent = agent.clone();
            let target = target.clone();
            let exe_string = exe_string.clone();
            Box::new(move || {
                let mut agent = agent.lock().unwrap();
                let job = agent.record("prepare", &json!({"exe": exe_string, "target": target}));
                if job.get("job_id").is_some() {
                    agent.until_ended(job["job_id"].as_str().unwrap_or(""), 600.0)
                } else {
                    job
                }
            }) as Box<dyn FnOnce() -> Value + Send>
        })
        .collect();
    for ended in together(work) {
        assert!(
            ["done", "configured"].contains(&ended["state"].as_str().unwrap_or("")),
            "{}",
            serde_json::to_string(&ended).unwrap_or_default()
        );
    }
}

#[test]
fn agents_on_one_target_neither_corrupt_nor_block() {
    if hy_test_harness::host::exe_path().is_none() || !have_engines() {
        eprintln!("set HYDRALYSIS_ORCH_REAL: these start real daemons; skipping");
        return;
    }
    let world = Root::new(&new_engine());
    let agents: Vec<Arc<std::sync::Mutex<Agent>>> = (0..6)
        .map(|_| Arc::new(std::sync::Mutex::new(world.host())))
        .collect();
    // Cold: no daemon, and three hosts race to start it through their own launchers.
    prepare_race(&agents[..3], "quick", &quick_exe());
    no_python(&agents);
    let daemons: std::collections::HashSet<i64> =
        [
            read_json_plain(&world.data.join("hydra").join("state").join("rusticre.json"))["pid"]
                .as_i64()
                .unwrap_or(0),
        ]
        .into_iter()
        .collect();
    assert_eq!(daemons.len(), 1);
    let record = read_json_sealed(&world.data.join("targets.json"));
    let names: Vec<&str> = record["targets"]
        .as_object()
        .map(|map| map.keys().map(String::as_str).collect())
        .unwrap_or_default();
    assert_eq!(names, ["quick"]);
    let first = agents[0].lock().unwrap().record(
        "ghidra_query",
        &json!({"target": "quick", "action": "functions", "limit": 3}),
    )["functions"][0]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // Queries keep being answered while another agent prepares a second target and a third prepares
    // the first again.
    let prepared = Arc::new(std::sync::Mutex::new(false));
    let answered_during = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut work: Vec<Box<dyn FnOnce() -> usize + Send>> = Vec::new();
    for agent in agents[..4].iter() {
        let agent = agent.clone();
        let first = first.clone();
        let prepared = prepared.clone();
        let answered_during = answered_during.clone();
        work.push(Box::new(move || {
            let mut count = 0;
            loop {
                if *prepared.lock().unwrap() && count >= 3 {
                    break;
                }
                for action in ["functions", "xrefs", "function"] {
                    let reply = agent.lock().unwrap().record(
                        "ghidra_query",
                        &json!({"target": "quick", "action": action, "address": first, "limit": 3}),
                    );
                    assert_eq!(
                        reply["program"].as_str().unwrap_or_default(),
                        "where.exe",
                        "{}",
                        serde_json::to_string(&reply).unwrap_or_default()
                    );
                }
                count += 1;
                if !*prepared.lock().unwrap() {
                    answered_during.lock().unwrap().push(count);
                }
                if *prepared.lock().unwrap() && count >= 3 {
                    break;
                }
            }
            count
        }));
    }
    {
        let prepared = prepared.clone();
        let racers: Vec<Arc<std::sync::Mutex<Agent>>> = agents[4..].to_vec();
        work.push(Box::new(move || {
            prepare_race(&racers, "quick2", &other_exe());
            *prepared.lock().unwrap() = true;
            0
        }));
    }
    together(work);
    assert!(
        !answered_during.lock().unwrap().is_empty(),
        "no query was answered while another agent prepared"
    );
    no_python(&agents);
    let names: Vec<String> = read_json_sealed(&world.data.join("targets.json"))["targets"]
        .as_object()
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(sorted, ["quick", "quick2"]);

    // Each agent's first view at once: its own edit, its own name, and one base between them.
    let first_for_own = first.clone();
    let work: Vec<Box<dyn FnOnce() -> String + Send>> = (0..4)
        .map(|index| {
            let agent = agents[index].clone();
            let first = first_for_own.clone();
            Box::new(move || {
                let options = json!({"source": "cited: test_host_concurrency", "kind": "rename", "name": format!("mine_{index}"),
                                     "view": format!("own{index}"), "expect_revision": 0});
                let mut agent = agent.lock().unwrap();
                agent.record("ghidra_query", &json!({"target": "quick", "action": "type_edit", "address": first, "options": options}));
                agent.record("ghidra_query", &json!({"target": "quick", "action": "function", "address": first, "options": {"view": format!("own{index}")}}))["function"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            }) as Box<dyn FnOnce() -> String + Send>
        })
        .collect();
    assert_eq!(
        together(work),
        vec![
            "mine_0".to_string(),
            "mine_1".to_string(),
            "mine_2".to_string(),
            "mine_3".to_string()
        ]
    );
    let bases: Vec<std::path::PathBuf> = walk_dirs(&world.data)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .map(|n| n.to_string_lossy().starts_with("base-"))
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(bases.len(), 1, "{bases:?}");

    // A same-address edit of one view from four hosts at the same revision: one winner, the others told.
    let work: Vec<Box<dyn FnOnce() -> String + Send>> = (0..4)
        .map(|index| {
            let agent = agents[index].clone();
            let first = first.clone();
            Box::new(move || {
                let options = json!({"source": "cited: test_host_concurrency", "kind": "rename", "name": format!("race_{index}"),
                                     "view": "race", "expect_revision": 0});
                agent.lock().unwrap().call("ghidra_query", &json!({"target": "quick", "action": "type_edit", "address": first, "options": options}))
            }) as Box<dyn FnOnce() -> String + Send>
        })
        .collect();
    let replies = together(work);
    let wins: Vec<&String> = replies
        .iter()
        .filter(|reply| !reply.starts_with("RuntimeError") && !reply.starts_with("ValueError"))
        .collect();
    assert_eq!(wins.len(), 1, "{replies:?}");
    let store_before = agents[0].lock().unwrap().record("ghidra_query", &json!({"target": "quick", "action": "status", "options": {"show": "changes", "view": "race"}}));
    assert!(serde_json::to_string(&store_before)
        .unwrap_or_default()
        .contains("race_"));
    let seen: std::collections::HashSet<String> = agents[..4]
        .iter()
        .map(|agent| {
            agent.lock().unwrap().record("ghidra_query", &json!({"target": "quick", "action": "function", "address": first, "options": {"view": "race"}}))["function"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(regex::Regex::new(r"race_\d")
        .unwrap()
        .is_match(seen.iter().next().unwrap()));

    no_python(&agents);
    // The records read back, and the one daemon stayed the one.
    assert_eq!(
        read_json_plain(&world.data.join("hydra").join("state").join("rusticre.json"))["pid"]
            .as_i64()
            .unwrap_or(0),
        *daemons.iter().next().unwrap()
    );
    let names: Vec<String> = read_json_sealed(&world.data.join("targets.json"))["targets"]
        .as_object()
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(sorted, ["quick", "quick2"]);
    for agent in &agents {
        agent.lock().unwrap().close();
    }
    world.close();
}

fn walk_dirs(folder: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                out.push(entry.path());
                out.extend(walk_dirs(&entry.path()));
            }
        }
    }
    out
}
