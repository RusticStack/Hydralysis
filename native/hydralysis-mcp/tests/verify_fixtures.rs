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
