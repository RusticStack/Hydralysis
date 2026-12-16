//! `tests/test_engine_export.py` ported: corpus export of `hydralysis.exe` on the real engine at
//! fixture scale: parity against the engine's own count, kill and resume, cancel.

#[path = "engine_real_world.rs"]
mod world;
use world::*;

use hy_test_harness::processes::terminate_pid;
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, Instant};

struct Export {
    world: World,
    enumerated: Vec<String>,
}

impl Export {
    fn new() -> Option<Self> {
        let mut world = World::new(Path::new(&target_binary()), "export", "fixture", json!({}))?;
        // The corpus size, counted independently of the export: the engine's own enumeration, page by page.
        let mut enumerated = Vec::new();
        let mut cursor = String::new();
        loop {
            let page = world.ask(
                "functions",
                "",
                None,
                300,
                json!({"limit": 100, "cursor": cursor}),
            );
            for item in page["functions"].as_array().cloned().unwrap_or_default() {
                enumerated.push(item["address"].as_str().unwrap_or_default().to_string());
            }
            cursor = page["next_cursor"].as_str().unwrap_or_default().to_string();
            if cursor.is_empty() {
                break;
            }
        }
        Some(Self { world, enumerated })
    }

    fn start(&mut self, options: Value) -> Value {
        self.world
            .ask("export", "", None, 300, json!({"options": options}))
    }

    /// The job's own record, as the worker keeps it.
    fn full(&self, job_id: &str) -> Value {
        let path = self
            .world
            .data
            .join("exports")
            .join(job_id)
            .join("job.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap_or_default())
            .unwrap_or(json!({}))
    }

    fn rows_of(&self, job_id: &str) -> Vec<Value> {
        let output = self.full(job_id)["output_path"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        std::fs::read_to_string(output)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    /// The rows of a job without what names the job (its id, the header copy) or times it.
    fn comparable(&self, job_id: &str) -> Vec<Value> {
        let mut rows = Vec::new();
        for row in self.rows_of(job_id) {
            if let Value::Object(map) = row {
                let mut map = map.clone();
                map.shift_remove("job");
                map.shift_remove("provenance");
                if let Value::Object(result_map) = map.get("result").cloned().unwrap_or(json!({})) {
                    let mut result_map = result_map.clone();
                    result_map.shift_remove("query_s");
                    result_map.shift_remove("engine");
                    map.insert("result".to_string(), Value::Object(result_map));
                }
                rows.push(Value::Object(map));
            }
        }
        rows
    }

    fn ended(&mut self, job_id: &str, timeout: f64) -> Value {
        until_ended(&mut self.world.main, job_id, timeout, None)
    }
}

#[test]
fn the_expected_count_is_the_engines_internal_function_count() {
    if skip_unless_real() {
        return;
    }
    let Some(mut export) = Export::new() else {
        return;
    };
    let started = export.start(json!({"mode": "functions"}));
    let job = export.ended(started["id"].as_str().unwrap_or(""), 600.0);
    assert_eq!(
        job["state"],
        json!("done"),
        "{}",
        serde_json::to_string(&job).unwrap_or_default()
    );
    let parity = &job["parity"];
    assert!(!export.enumerated.is_empty());
    assert_eq!(
        parity["expected"].as_u64().unwrap_or(0) as usize,
        export.enumerated.len()
    );
    assert_eq!(
        parity["written"].as_u64().unwrap_or(0) + parity["failed"].as_u64().unwrap_or(0),
        parity["expected"].as_u64().unwrap_or(0)
    );
    assert!(
        py_truthy(&parity["ok"]) && py_truthy(&job["all_succeeded"]) && py_truthy(&job["complete"])
    );
    let snapshot_path = export
        .world
        .data
        .join("exports")
        .join(job["id"].as_str().unwrap_or(""))
        .join("snapshot.json");
    let snapshot: Value =
        serde_json::from_str(&std::fs::read_to_string(snapshot_path).unwrap_or_default())
            .unwrap_or(json!({}));
    let keys: Vec<String> = snapshot["keys"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|k| k.as_str().map(String::from))
        .collect();
    assert_eq!(keys, export.enumerated);
    // The engine's total counts functions the enumeration does not: it can only be at least the internal count.
    let total = parity["engine_function_total"]
        .as_u64()
        .expect("an integer");
    assert!(total >= parity["expected"].as_u64().unwrap_or(0));
    assert_eq!(
        parity["non_internal"].as_u64().unwrap_or(0),
        total - parity["expected"].as_u64().unwrap_or(0)
    );
    export.world.close();
}

#[test]
fn a_kill_at_half_and_a_resume_equal_an_uninterrupted_decompile_export() {
    if skip_unless_real() {
        return;
    }
    let Some(mut export) = Export::new() else {
        return;
    };
    let count = export.enumerated.len().min(60);
    let started = export.start(json!({"mode": "decompile", "limit": count}));
    let whole = export.ended(started["id"].as_str().unwrap_or(""), 900.0);
    assert_eq!(
        whole["state"],
        json!("done"),
        "{}",
        serde_json::to_string(&whole).unwrap_or_default()
    );
    assert_eq!(
        whole["parity"]["expected"].as_u64().unwrap_or(0) as usize,
        count
    );
    // The second job differs only by its timeout, so it is not deduplicated onto the first.
    let job = export.start(json!({"mode": "decompile", "limit": count, "timeout_s": 31}));
    let job_id = job["id"].as_str().unwrap_or("").to_string();
    let output = Path::new(
        &export.full(&job_id)["output_path"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    )
    .to_path_buf();
    let deadline = Instant::now() + Duration::from_secs(600);
    while Instant::now() < deadline {
        let lines = if output.exists() {
            std::fs::read_to_string(&output)
                .unwrap_or_default()
                .lines()
                .count()
        } else {
            0
        };
        if lines >= count / 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let record = export.full(&job_id);
    if record["state"] == json!("done") {
        eprintln!("the export finished before it could be killed at 50%; skipping as python does");
        export.world.close();
        return;
    }
    terminate_pid(record["worker_pid"].as_u64().unwrap_or(0) as u32);
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut status = json!({});
    while Instant::now() < deadline {
        status = export
            .world
            .main
            .record("job", &json!({"id": job_id}), Duration::from_secs(600))
            .unwrap_or(json!({}));
        if !ACTIVE.contains(&status["state"].as_str().unwrap_or("")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        ["interrupted", "failed", "paused"].contains(&status["state"].as_str().unwrap_or("")),
        "{status}"
    );
    let partial = std::fs::read_to_string(&output)
        .unwrap_or_default()
        .lines()
        .count();
    assert!(partial < count);
    assert!(partial > 0);
    let started = export.start(json!({"resume": job_id}));
    let resumed = export.ended(started["id"].as_str().unwrap_or(""), 900.0);
    assert_eq!(
        resumed["state"],
        json!("done"),
        "{}",
        serde_json::to_string(&resumed).unwrap_or_default()
    );
    // The run is limited to count rows, so it is not "complete" (exhausted); parity is against the limit.
    assert!(py_truthy(&resumed["parity"]["ok"]) && py_truthy(&resumed["limited"]));
    assert_eq!(
        (resumed["all_succeeded"].clone(), resumed["failed"].clone()),
        (whole["all_succeeded"].clone(), whole["failed"].clone())
    );
    let first = export.comparable(whole["id"].as_str().unwrap_or(""));
    let second = export.comparable(resumed["id"].as_str().unwrap_or(""));
    let keys1: Vec<&Value> = first.iter().map(|row| &row["key"]).collect();
    let keys2: Vec<&Value> = second.iter().map(|row| &row["key"]).collect();
    assert_eq!(keys1, keys2);
    let tuple = |rows: &[Value]| -> Vec<(Value, Value, Value, Value)> {
        rows.iter()
            .map(|row| {
                (
                    row["key"].clone(),
                    row["state"].clone(),
                    row["c_sha256"].clone(),
                    row["body_sha256"].clone(),
                )
            })
            .collect()
    };
    assert_eq!(tuple(&first), tuple(&second));
    export.world.close();
}

#[test]
fn cancel_latency_on_the_engine() {
    if skip_unless_real() {
        return;
    }
    let Some(mut export) = Export::new() else {
        return;
    };
    let count = export.enumerated.len().min(80);
    let job = export.start(json!({"mode": "decompile", "limit": count, "timeout_s": 32}));
    let job_id = job["id"].as_str().unwrap_or("").to_string();
    let output = Path::new(
        &export.full(&job_id)["output_path"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    )
    .to_path_buf();
    let deadline = Instant::now() + Duration::from_secs(600);
    while Instant::now() < deadline {
        if output.exists()
            && std::fs::read_to_string(&output)
                .unwrap_or_default()
                .lines()
                .count()
                >= 2
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let started = Instant::now();
    let _ = export.world.main.record("job", &json!({"action": "cancel", "id": job_id, "owner": job["owner_token"].as_str().unwrap_or("")}), Duration::from_secs(600));
    let final_state = export.ended(&job_id, 120.0);
    let latency = started.elapsed().as_secs_f64();
    assert!(
        ["cancelled", "done"].contains(&final_state["state"].as_str().unwrap_or("")),
        "{final_state}"
    );
    assert!(latency < 30.0, "latency {latency}");
    export.world.close();
}
