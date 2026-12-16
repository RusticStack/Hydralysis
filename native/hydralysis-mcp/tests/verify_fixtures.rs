//! `tests/fixtures/verify_fixtures.py` ported: the verification checks against the prepared MSVC
//! fixtures, exactly as dormant as the python original — it needs HYDRALYSIS_FIXTURES pointing at a
//! prepared fixture tree (prepare_fixtures), which nothing in CI provides. Compile-only verified,
//! transcribed 1:1. The binary form: `cargo run --test verify_fixtures_bin` is not wired; the
//! python's __main__ entry becomes the single ignored test driving the selected checks.

#![allow(
    unused_assignments,
    unused_variables,
    unused_mut,
    unused_imports,
    dead_code,
    clippy::all
)]
#[path = "verify/parity_groups.rs"]
mod parity_groups;
#[path = "verify/runtime_groups.rs"]
mod runtime_groups;
#[path = "verify/verify_common.rs"]
mod verify_common;

use serde_json::{json, Value};
use std::path::Path;

use parity_groups::*;
use runtime_groups::*;
use verify_common::*;

fn load(out_dir: &str) -> Value {
    let text = std::fs::read_to_string(Path::new(out_dir).join("manifest.json"))
        .unwrap_or_else(|_| "{}".to_string());
    serde_json::from_str(&text).unwrap_or(json!({}))
}

fn run_checks(manifest: &Value, manifest_dir: &str, selected: &[&str]) -> Vec<String> {
    let client = client();
    let exe = std::env::var("HYDRALYSIS_EXE").unwrap_or_else(|_| "hydralysis".to_string());
    let mut failures = Vec::new();
    for name in selected {
        let mut found = match *name {
            "value_flow" => check_value_flow(&client, manifest),
            "writers" => check_writers(&client, manifest),
            "hooked" => check_hooked(&client, manifest),
            "diff" => check_diff(&client, manifest),
            "vcalls" => check_vcalls(&client, manifest),
            "sample" => check_sample(&client, manifest),
            "mcp_typed_read" => check_mcp_typed_read(&client, manifest, &exe),
            "ledger" => check_ledger(&client, manifest),
            "listing" => check_listing(&client, manifest),
            "callgraph" => check_callgraph(&client, manifest),
            "namemap" => check_namemap(&client, manifest, manifest_dir),
            "break_continue" => check_break_continue(&client, manifest),
            "export_hook" => check_export_hook(&client, manifest),
            "capture" => check_capture(&client, manifest),
            "snapshot" => check_snapshot(&client, manifest),
            _ => panic!("unknown check {name}"),
        };
        failures.append(&mut found);
    }
    if failures.is_empty() {
        println!("all checks passed");
    } else {
        println!("{} check(s) failed: {:?}", failures.len(), failures);
    }
    failures
}

const ALL: [&str; 15] = [
    "value_flow",
    "writers",
    "hooked",
    "diff",
    "vcalls",
    "sample",
    "mcp_typed_read",
    "ledger",
    "listing",
    "callgraph",
    "namemap",
    "break_continue",
    "export_hook",
    "capture",
    "snapshot",
];

#[test]
#[ignore = "needs HYDRALYSIS_FIXTURES prepared MSVC fixtures (prepare_fixtures); dormant in CI exactly like the python original"]
fn verify_fixtures() {
    let out_dir = std::env::var("HYDRALYSIS_FIXTURES")
        .expect("HYDRALYSIS_FIXTURES selects the prepared fixture tree");
    let manifest = load(&out_dir);
    let selected: Vec<&str> = match std::env::var("HYDRALYSIS_FIXTURE_CHECKS") {
        Ok(text) => Box::leak(text.into_boxed_str())
            .split(',')
            .map(|c| c.trim())
            .filter(|c| !c.is_empty())
            .collect(),
        Err(_) => ALL.to_vec(),
    };
    let failures = run_checks(&manifest, &out_dir, &selected);
    assert!(
        failures.is_empty(),
        "{} check(s) failed: {:?}",
        failures.len(),
        failures
    );
}

/// Compile-time presence probe for the parity introspection test: every CHECKS group's source
/// must live in one of the three group files (mirrors test_every_check_a_row_cites_exists).
#[test]
fn every_check_group_is_transcribed() {
    let common = include_str!("verify/verify_common.rs");
    let parity = include_str!("verify/parity_groups.rs");
    let runtime = include_str!("verify/runtime_groups.rs");
    let all = format!("{common}{parity}{runtime}");
    for name in [
        "check_value_flow",
        "check_writers",
        "check_hooked",
        "check_diff",
        "check_vcalls",
        "check_sample",
        "check_mcp_typed_read",
        "check_ledger",
        "check_listing",
        "check_callgraph",
        "check_namemap",
        "check_break_continue",
        "check_export_hook",
        "check_capture",
        "check_snapshot",
    ] {
        assert!(
            all.contains(&format!("pub fn {name}")),
            "{name} is not transcribed"
        );
    }
}

// ---- tests/fixtures/prepare_fixtures.py ported: prepare every built fixture as an analysis target ----

/// `prepare_fixtures.py <fixtures out dir>`: prepare every manifest build as fx-<arch>-<name>-<sha8>
/// and wait for the jobs. Dormant exactly like the python original.
#[test]
#[ignore = "needs HYDRALYSIS_FIXTURES built fixtures and a running config; dormant in CI"]
fn prepare_fixtures() {
    let out_dir = std::env::var("HYDRALYSIS_FIXTURES").expect("HYDRALYSIS_FIXTURES");
    let manifest = load(&out_dir);
    let client = client();
    let mut jobs: Vec<(String, Option<String>)> = Vec::new();
    if let Value::Object(map) = &manifest {
        // python iterates the manifest in insertion order
        for (key, build) in map.iter() {
            let target = target_name(key, build);
            let started = client
                .call("prepare", json!({"exe": build["path"], "target": target}))
                .unwrap_or(json!({}));
            let job = started["job_id"].as_str().map(str::to_string);
            println!(
                "{} {} {}",
                target,
                started["state"].as_str().unwrap_or_default(),
                job.clone().unwrap_or_default()
            );
            jobs.push((target, job));
        }
    }
    let mut failed = 0i64;
    for (target, job) in &jobs {
        let Some(job) = job else { continue };
        let mut status = json!({});
        loop {
            status = client.call("job", json!({"id": job})).unwrap_or(json!({}));
            if !["queued", "running"].contains(&status["state"].as_str().unwrap_or_default()) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
        let verification = &status["verification"];
        println!(
            "{} {} {} {}",
            target,
            status["state"].as_str().unwrap_or_default(),
            verification["functions"]
                .as_i64()
                .map(|n| n.to_string())
                .unwrap_or_default(),
            status["error"].as_str().unwrap_or_default()
        );
        failed += (status["state"] != json!("done")) as i64;
    }
    assert_eq!(failed, 0, "{failed} prepare job(s) did not finish done");
}
