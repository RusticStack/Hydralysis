//! `tests/test_engine_real.py` ported: end to end on the real engine through `hydralysis.exe`:
//! prepare, query, overlays and their effects, revert, adopt, commit.

#[path = "engine_real_world.rs"]
mod world;
use world::*;

use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

fn hex_of(address: &str) -> String {
    let stripped = address.strip_prefix("0x").unwrap_or(address);
    let value = u64::from_str_radix(stripped, 16).unwrap_or(0);
    format!("{value:#x}")
}

struct Real {
    world: World,
}

impl Real {
    fn new(label: &str) -> Option<Self> {
        let world = World::new(Path::new(&target_binary()), label, "fixture", json!({}))?;
        Some(Self { world })
    }

    fn ask(&mut self, action: &str, address: &str, fields: Value) -> Value {
        self.world.ask(action, address, None, 300, fields)
    }

    fn entry(&mut self) -> String {
        let listed = self.ask("functions", "", json!({"limit": 5}));
        assert!(py_truthy(&listed["functions"]));
        listed["functions"][0]["address"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    fn edit(&mut self, address: &str, view: &str, options: Value) -> Value {
        self.world.edit(address, view, options)
    }

    fn ended(&mut self, job_id: &str, timeout: f64) -> Value {
        until_ended(&mut self.world.main, job_id, timeout, None)
    }
}

#[test]
fn queries_answer_from_the_prepared_project() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let address = real.entry();
    for action in ["decompile", "dossier", "blocks", "pcode", "variables"] {
        let answer = real.ask(action, &address, json!({}));
        assert!(py_truthy(&answer["ok"]), "{action}");
        // the native read plane answers blocks; the others need the engine's decompiler
        let mode = if action == "blocks" {
            "static"
        } else {
            "contained"
        };
        assert_eq!(answer["engine"]["mode"], json!(mode), "{action}");
    }
    let traced = real.ask(
        "trace",
        &address,
        json!({"options": {"brief": true, "depth": 4}}),
    );
    for key in ["constants", "stops", "memory_edges", "selected_operations"] {
        assert!(traced.get(key).is_some(), "{key} missing");
    }
    assert!(traced.get("result").is_none());
    let scanned = real.ask(
        "vcalls",
        "",
        json!({"limit": 5, "options": {"offset": "0x8"}}),
    );
    assert!(scanned.get("callers").is_some());
    assert!(scanned["instructions_scanned"].as_i64().unwrap_or(0) > 0);
    assert!(real
        .ask("vtables", &address, json!({}))
        .get("vtables")
        .is_some());
    let orphans = real.ask("orphans", "", json!({"limit": 5}));
    assert!(orphans.get("orphans").is_some());
    assert!(orphans["instructions_scanned"].as_i64().unwrap_or(0) > 0);
    let warm: Vec<f64> = (0..3)
        .map(|_| {
            real.ask("decompile", &address, json!({}))["query_s"]
                .as_f64()
                .unwrap_or(99.0)
        })
        .collect();
    assert!(
        warm.iter().cloned().fold(f64::INFINITY, f64::min) < 1.0,
        "{warm:?}"
    );
    real.world.close();
}

#[test]
fn a_bulk_export_runs_in_its_own_worker() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let job = real.ask(
        "export",
        "",
        json!({"options": {"mode": "decompile", "limit": 5}}),
    );
    let record = real.ended(job["id"].as_str().unwrap_or(""), 300.0);
    assert_eq!(
        record["state"],
        json!("done"),
        "{}",
        serde_json::to_string(&record).unwrap_or_default()
    );
    assert_eq!(record["succeeded"], json!(5));
    real.world.close();
}

#[test]
fn overlay_edit_read_and_revert() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let address = real.entry();
    let original = real.ask("decompile", &address, json!({}))["function"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let edited = real.edit(
        &address,
        "",
        json!({"kind": "rename", "name": "integration_named"}),
    );
    assert!(py_truthy(&edited["ok"]));
    assert_eq!(edited["view_revision"], edited["revision"]);
    assert!(edited["sync"].get("phases_ms").is_some());
    assert_eq!(
        real.ask("decompile", &address, json!({}))["function"]["name"],
        json!("integration_named")
    );
    let revision = real.world.revision("");
    let reverted = real.ask(
        "type_edit",
        "",
        json!({"options": {"kind": "revert", "ids": [edited["overlay_id"].clone()], "expect_revision": revision}}),
    );
    assert_eq!(reverted["reverted"], json!(1));
    assert_eq!(
        real.ask("decompile", &address, json!({}))["function"]["name"],
        json!(original)
    );
    real.world.close();
}

#[test]
fn revision_is_mandatory_and_stale_edits_are_subject_aware() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let listed = real.ask("functions", "", json!({"limit": 5}))["functions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(listed.len() >= 2);
    let first = listed[0]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let second = listed[1]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let view = "concurrency-fixture";
    let rename = |real: &mut Real, address: &str, name: &str, revision: i64| -> Value {
        real.ask(
            "type_edit",
            address,
            json!({"options": {"kind": "rename", "name": name, "source": "integration test", "view": view, "expect_revision": revision}}),
        )
    };
    let missing = real
        .world
        .main
        .record("ghidra_query", &json!({"target": real.world.target, "action": "type_edit", "timeout_s": 300, "address": first,
                                        "options": {"kind": "rename", "name": "x", "source": "s", "view": view}}), Duration::from_secs(600));
    let missing = missing.expect_err("a refusal for the missing expect_revision");
    assert_eq!(missing.payload()["current_revision"], json!(0));
    let one = rename(&mut real, &first, "concurrency_one", 0);
    assert_eq!(
        (one["revision"].clone(), one["rebased"].clone()),
        (json!(1), json!(false))
    );
    let other = rename(&mut real, &second, "concurrency_two", 0);
    assert_eq!(
        (
            other["revision"].clone(),
            other["rebased"].clone(),
            other["rebased_from"].clone()
        ),
        (json!(2), json!(true), json!(0))
    );
    let clash = real
        .world
        .main
        .record("ghidra_query", &json!({"target": real.world.target, "action": "type_edit", "timeout_s": 300, "address": first,
                                        "options": {"kind": "rename", "name": "concurrency_clash", "source": "integration test",
                                                    "view": view, "expect_revision": 0}}), Duration::from_secs(600))
        .expect_err("a stale edit is refused");
    let body = clash.payload();
    assert_eq!(body["current_revision"], json!(2));
    assert_eq!(
        body["overlapping"],
        json!([format!("address:{}", hex_of(&first))])
    );
    assert_eq!(
        real.ask("decompile", &first, json!({"options": {"view": view}}))["function"]["name"],
        json!("concurrency_one")
    );
    assert_eq!(real.world.revision(view), 2);
    real.world.close();
}

#[test]
fn cited_data_label_is_visible_and_revertible() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let address = data_section_address(&real.world.exe);
    let edited = real.edit(
        &address,
        "",
        json!({"kind": "label", "name": "integration_global", "source": "fixture section table"}),
    );
    let data = real.ask("data", &address, json!({"options": {"table": true}}));
    let names: Vec<String> = data["labels"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|item| item["name"].as_str().map(String::from))
        .collect();
    assert!(names.iter().any(|n| n == "integration_global"), "{names:?}");
    let revision = real.world.revision("");
    real.ask("type_edit", "", json!({"options": {"kind": "revert", "ids": [edited["overlay_id"].clone()], "expect_revision": revision}}));
    let data = real.ask("data", &address, json!({"options": {"table": true}}));
    let names: Vec<String> = data["labels"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|item| item["name"].as_str().map(String::from))
        .collect();
    assert!(
        !names.iter().any(|n| n == "integration_global"),
        "{names:?}"
    );
    real.world.close();
}

#[test]
fn gdt_archive_import_and_revert() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let archive = Path::new(&engine_dir().unwrap_or_default())
        .join("Ghidra/Features/Base/data/pcodetest/EmuTesting.gdt");
    assert!(archive.is_file(), "{}", archive.display());
    let view = "archive-fixture";
    let submit = |real: &mut Real, paths: Value, revision: i64| -> Value {
        let job = real.ask(
            "type_edit",
            "",
            json!({"options": {"kind": "import_archive", "archive": archive.to_string_lossy(), "paths": paths,
                              "source": "bundled EmuTesting.gdt", "view": view, "expect_revision": revision}}),
        );
        real.ended(job["id"].as_str().unwrap_or(""), 300.0)
    };
    let job = submit(&mut real, json!(["/u4"]), 0);
    assert_eq!(job["state"], json!("done"), "{job}");
    assert_eq!(
        real.ask(
            "type",
            "",
            json!({"options": {"path": "/u4", "view": view}})
        )["type"]["length"],
        json!(4)
    );
    assert_eq!(job["result"]["import_report"]["records"], json!(1));
    assert_eq!(job["result"]["import_report"]["archive_types"], json!(1));
    // A bulk import has one effect: its report, with no per-subject before (drift is by input hash).
    let effects = job["result"]["effects"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(effects.len(), 1);
    let effect = &effects[0];
    assert_eq!(
        (
            effect["subject"].clone(),
            effect["field"].clone(),
            effect["before"].clone()
        ),
        (json!("*"), json!("report"), Value::Null)
    );
    assert!(regex::Regex::new(r"^sha256:[0-9a-f]{64}$")
        .unwrap()
        .is_match(effect["after"].as_str().unwrap_or_default()));
    let mismatch = submit(&mut real, json!(["/pointer"]), 1);
    assert_eq!(mismatch["state"], json!("failed"), "{mismatch}");
    assert!(
        mismatch["error"]
            .as_str()
            .unwrap_or_default()
            .to_lowercase()
            .contains("differs"),
        "{mismatch}"
    );
    assert_eq!(
        real.ask("status", "", json!({"options": {"view": view}}))["overlays"]["revision"],
        json!(1)
    );
    assert_eq!(
        real.ask(
            "type",
            "",
            json!({"options": {"path": "/u4", "view": view}})
        )["type"]["length"],
        json!(4)
    );
    let refused = real.world.main.record(
        "ghidra_query",
        &json!({"target": real.world.target, "action": "type", "timeout_s": 300,
                                        "options": {"path": "/u4"}}),
        Duration::from_secs(600),
    );
    assert!(refused.is_err(), "a type outside the view is refused");
    real.ask(
        "type_edit",
        "",
        json!({"options": {"kind": "revert", "ids": [job["result"]["overlay_id"].clone()], "view": view, "expect_revision": 1}}),
    );
    let refused = real.world.main.record(
        "ghidra_query",
        &json!({"target": real.world.target, "action": "type", "timeout_s": 300,
                                        "options": {"path": "/u4", "view": view}}),
        Duration::from_secs(600),
    );
    assert!(refused.is_err(), "the reverted type is refused again");
    real.world.close();
}

// ---- the subject record (effects), on the real engine ------------------------------------------

const VIEW: &str = "subject-record";

fn effect_triples(effects: &Value) -> HashSet<(String, String, String)> {
    effects
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|item| {
            (
                item["field"].as_str().unwrap_or_default().to_string(),
                item["before"].as_str().unwrap_or_default().to_string(),
                item["after"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

#[test]
fn effects_are_reported_for_rename_comment_signature_label_and_struct() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let address = real.entry();
    let subject = format!("address:{}", hex_of(&address));
    let original = real.ask("decompile", &address, json!({"options": {"view": VIEW}}))["function"]
        ["name"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let renamed = real.edit(
        &address,
        VIEW,
        json!({"kind": "rename", "name": "effect_one"}),
    );
    assert_eq!(
        renamed["effects"],
        json!([{"subject": subject, "field": "name", "before": original, "after": "effect_one"}])
    );
    let again = real.edit(
        &address,
        VIEW,
        json!({"kind": "rename", "name": "effect_two"}),
    );
    assert_eq!(
        again["effects"],
        json!([{"subject": subject, "field": "name", "before": "effect_one", "after": "effect_two"}])
    );
    let commented = real.edit(
        &address,
        VIEW,
        json!({"kind": "comment", "comment": "what it does"}),
    );
    let effects = commented["effects"].as_array().cloned().unwrap_or_default();
    assert_eq!(effects.len(), 1);
    let effect = &effects[0];
    assert_eq!(
        (
            effect["subject"].clone(),
            effect["field"].clone(),
            effect["before"].clone()
        ),
        (json!(subject), json!("comment:plate"), json!("absent"))
    );
    assert!(
        effect["after"]
            .as_str()
            .unwrap_or_default()
            .starts_with("what it does\nsource: integration test"),
        "{effect}"
    );
    let signed = real.edit(
        &address,
        VIEW,
        json!({"kind": "signature", "prototype": "int effect_two(int first)"}),
    );
    let effects = signed["effects"].as_array().cloned().unwrap_or_default();
    assert_eq!(effects.len(), 1);
    let effect = &effects[0];
    assert_eq!(
        (effect["subject"].clone(), effect["field"].clone()),
        (json!(subject), json!("signature"))
    );
    assert_eq!(effect["after"], json!("int effect_two(int first)"));
    assert_ne!(effect["before"], effect["after"]);
    let data = data_section_address(&real.world.exe);
    let labelled = real.edit(
        &data,
        VIEW,
        json!({"kind": "label", "name": "effect_global"}),
    );
    assert_eq!(
        labelled["effects"],
        json!([{"subject": format!("address:{}", hex_of(&data)), "field": "label:effect_global", "before": "absent", "after": "present"}])
    );
    let structure = real.edit(
        "",
        VIEW,
        json!({"kind": "struct", "path": "/RusticRE/EffectFixture", "size": 8,
               "fields": [{"offset": 0, "type": "int", "name": "count", "length": 4}]}),
    );
    let effects = structure["effects"].as_array().cloned().unwrap_or_default();
    assert_eq!(effects.len(), 1);
    let effect = &effects[0];
    assert_eq!(
        (
            effect["subject"].clone(),
            effect["field"].clone(),
            effect["before"].clone()
        ),
        (
            json!("type:/RusticRE/EffectFixture"),
            json!("definition"),
            json!("absent")
        )
    );
    assert!(regex::Regex::new(r"^sha256:[0-9a-f]{64}$")
        .unwrap()
        .is_match(effect["after"].as_str().unwrap_or_default()));
    // every record of the view is numbered in order, one per edit (the store's journal, as the answers report it)
    let answers = [&renamed, &again, &commented, &signed, &labelled, &structure];
    let seqs: Vec<i64> = answers
        .iter()
        .map(|answer| answer["seq"].as_i64().unwrap_or(0))
        .collect();
    let base = seqs[0];
    assert_eq!(
        seqs,
        (base..base + answers.len() as i64).collect::<Vec<_>>()
    );
    assert_eq!(
        real.ask("status", "", json!({"options": {"view": VIEW}}))["overlays"]["edits"],
        json!(answers.len())
    );
    real.world.close();
}

#[test]
fn function_edits_report_existence_body_and_name_and_chain_through_delete_and_create() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let row = real.ask("functions", "", json!({"limit": 5}))["functions"][0].clone();
    let entry = u64::from_str_radix(
        row["address"]
            .as_str()
            .unwrap_or_default()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap_or(0);
    let body_texts = row["body"].as_array().cloned().unwrap_or_default();
    let hexparts = regex::Regex::new(r"[0-9a-fA-F]+").unwrap();
    let ranges: Vec<(u64, u64)> = body_texts
        .iter()
        .map(|text| {
            let parts: Vec<u64> = hexparts
                .find_iter(text.as_str().unwrap_or_default())
                .filter_map(|m| u64::from_str_radix(m.as_str(), 16).ok())
                .collect();
            (parts[0], parts[1])
        })
        .collect();
    if ranges.len() != 1 {
        eprintln!("the first function of the fixture has more than one body range; skipping as python does");
        real.world.close();
        return;
    }
    let expect = entry_bytes(&real.world.exe, entry, 16);
    let view = "subject-function";
    let subject = format!("address:{entry:#x}");
    let body = format!("{:#x}-{:#x}", ranges[0].0, ranges[0].1);
    let original = row["name"].as_str().unwrap_or_default().to_string();
    let deleted = real.edit(
        row["address"].as_str().unwrap_or_default(),
        view,
        json!({"kind": "function_delete", "expect": expect}),
    );
    assert_eq!(
        effect_triples(&deleted["effects"]),
        HashSet::from([
            (
                "existence".to_string(),
                "present".to_string(),
                "absent".to_string()
            ),
            ("body".to_string(), body.clone(), "absent".to_string()),
            ("name".to_string(), original.clone(), "absent".to_string()),
        ])
    );
    let created = real.edit(
        row["address"].as_str().unwrap_or_default(),
        view,
        json!({"kind": "function_create", "expect": expect, "name": "effect_recreated",
               "ranges": [{"start": format!("{:#x}", ranges[0].0), "end": format!("{:#x}", ranges[0].1)}]}),
    );
    assert_eq!(
        effect_triples(&created["effects"]),
        HashSet::from([
            (
                "existence".to_string(),
                "absent".to_string(),
                "present".to_string()
            ),
            ("body".to_string(), "absent".to_string(), body.clone()),
            (
                "name".to_string(),
                "absent".to_string(),
                "effect_recreated".to_string()
            ),
        ])
    );
    assert!(created["effects"]
        .as_array()
        .unwrap_or(&vec![])
        .iter()
        .all(|item| item["subject"] == json!(subject)));
    let resized = real.edit(
        row["address"].as_str().unwrap_or_default(),
        view,
        json!({"kind": "function_body", "expect": expect, "name": "effect_again",
               "ranges": [{"start": format!("{:#x}", ranges[0].0), "end": format!("{:#x}", ranges[0].1)}]}),
    );
    assert_eq!(
        effect_triples(&resized["effects"]),
        HashSet::from([
            ("body".to_string(), body.clone(), body.clone()),
            (
                "name".to_string(),
                "effect_recreated".to_string(),
                "effect_again".to_string()
            ),
        ])
    );
    real.world.close();
}

#[test]
fn a_data_type_applied_to_data_reports_its_type_before_and_after() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let data = data_section_address(&real.world.exe);
    let applied = real.edit(
        &data,
        "subject-apply",
        json!({"kind": "apply", "type": "int"}),
    );
    let effects = applied["effects"].as_array().cloned().unwrap_or_default();
    assert_eq!(effects.len(), 1);
    let effect = &effects[0];
    assert_eq!(
        (
            effect["subject"].clone(),
            effect["field"].clone(),
            effect["after"].clone()
        ),
        (
            json!(format!("address:{}", hex_of(&data))),
            json!("type"),
            json!("int")
        )
    );
    assert!(effect.get("before").is_some());
    real.world.close();
}

#[test]
fn a_variable_edit_reports_name_and_type_before_and_after() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let rows = real.ask("functions", "", json!({"limit": 5}))["functions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut found: Option<(Value, Value)> = None;
    for row in rows {
        let variables = real.world.main.record(
            "ghidra_query",
            &json!({"target": real.world.target, "action": "variables", "timeout_s": 300,
                                            "address": row["address"], "options": {"view": VIEW}}),
            Duration::from_secs(600),
        );
        let Ok(variables) = variables else { continue };
        let variables = variables["variables"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if let Some(local) = variables
            .iter()
            .find(|item| py_truthy(&item["variable"]) && py_truthy(&item["name"]))
        {
            found = Some((row.clone(), local.clone()));
            break;
        }
    }
    let Some((row, local)) = found else {
        eprintln!(
            "no decompiled variable in the first functions of the fixture; skipping as python does"
        );
        real.world.close();
        return;
    };
    let renamed = real.edit(
        row["address"].as_str().unwrap_or_default(),
        "subject-variable",
        json!({"kind": "variable", "variable": local["variable"], "type": local["name"], "name": "effect_local"}),
    );
    let effects = renamed["effects"].as_array().cloned().unwrap_or_default();
    assert_eq!(effects.len(), 1);
    let effect = &effects[0];
    let variable = local["variable"].as_str().unwrap_or_default();
    assert_eq!(effect["field"], json!(format!("variable:{variable}")));
    assert!(
        effect["before"]
            .as_str()
            .unwrap_or_default()
            .starts_with(&format!("{variable}:")),
        "{effect}"
    );
    assert!(
        effect["after"]
            .as_str()
            .unwrap_or_default()
            .starts_with("effect_local:"),
        "{effect}"
    );
    real.world.close();
}

#[test]
fn a_removed_main_store_with_an_intact_backup_still_serves_the_overlays() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let view = "subject-backup";
    let address = real.entry();
    let overlays = real.world.data.join("overlays");
    let before: HashSet<String> = if overlays.is_dir() {
        std::fs::read_dir(&overlays)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    } else {
        HashSet::new()
    };
    real.edit(
        &address,
        view,
        json!({"kind": "rename", "name": "backup_one"}),
    );
    real.edit(
        &address,
        view,
        json!({"kind": "rename", "name": "backup_two"}),
    );
    let after: HashSet<String> = std::fs::read_dir(&overlays)
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    let new: Vec<String> = after.difference(&before).cloned().collect();
    assert_eq!(new.len(), 1);
    let path = overlays.join(&new[0]);
    assert!(path
        .with_file_name(format!(
            "{}.bak",
            path.file_name().unwrap().to_string_lossy()
        ))
        .is_file());
    assert!(path
        .with_file_name(format!(
            "{}.log",
            path.file_name().unwrap().to_string_lossy()
        ))
        .is_file());
    std::fs::remove_file(&path).unwrap();
    let mut fresh = real.world.host();
    assert_eq!(
        real.world.ask_on(
            &mut fresh,
            "decompile",
            &address,
            None,
            300,
            json!({"options": {"view": view}})
        )["function"]["name"],
        json!("backup_two")
    );
    fresh.close();
    assert!(
        path.is_file()
            || path
                .with_file_name(format!(
                    "{}.bak",
                    path.file_name().unwrap().to_string_lossy()
                ))
                .is_file()
    );
    real.world.close();
}

#[test]
fn adopt_registers_the_prepared_project_in_place() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("engine") else {
        return;
    };
    let folder = real.world.project_folder();
    let before = tree_hash(&folder);
    let result = real
        .world
        .main
        .record(
            "prepare",
            &json!({"action": "adopt", "path": folder.to_string_lossy(), "sha256": real.world.prepared["sha256"], "target": "adopted-fixture"}),
            Duration::from_secs(600),
        )
        .expect("adopt answers");
    assert!(py_truthy(&result["registered"]), "{result}");
    assert!(!py_truthy(&result["copied"]));
    assert_eq!(
        real.world.ask(
            "functions",
            "",
            Some("adopted-fixture"),
            300,
            json!({"limit": 1})
        )["sha256"],
        real.world.prepared["sha256"]
    );
    assert_eq!(tree_hash(&folder), before);
    real.world.close();
}

// ---- EngineCommit: a commit makes a generation the reads come from ------------------------------

fn commit(real: &mut Real, view: &str, extra: Value) -> Value {
    let revision = real.world.revision(view);
    let mut body = json!({"kind": "commit", "confirm_one_way_upgrade": true, "view": view, "expect_revision": revision});
    if let (Value::Object(target), Value::Object(extra_map)) = (&mut body, &extra) {
        for (key, value) in extra_map {
            target.insert(key.clone(), value.clone());
        }
    }
    let answer = real.ask("type_edit", "", json!({"options": body}));
    if answer.get("id").is_some() {
        real.ended(answer["id"].as_str().unwrap_or(""), 600.0)
    } else {
        answer
    }
}

#[test]
fn caller_commit_without_a_view_sees_its_own_edits() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("commit") else {
        return;
    };
    let agent = "y6-own-edits";
    let first = real.ask("functions", "", json!({"limit": 5}))["functions"][0]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let mine = real.ask("status", "", json!({"options": {"as": agent}}))["view_revision"]
        .as_i64()
        .unwrap_or(0);
    let edited = real.ask(
        "type_edit",
        &first,
        json!({"options": {"kind": "rename", "name": "own_edit_probe", "source": "commit integration test", "as": agent, "expect_revision": mine}}),
    );
    assert_eq!(edited["view"], json!(agent), "{edited}");
    let plan = real.ask(
        "type_edit",
        "",
        json!({"options": {"kind": "commit", "dry_run": true, "confirm_one_way_upgrade": true, "as": agent,
                          "expect_revision": edited["view_revision"]}}),
    );
    assert!(
        py_truthy(&plan["dry_run"]) && py_truthy(&plan["ok"]),
        "{plan}"
    );
    assert_eq!(plan["view"], json!(agent));
    // the shared view holds none of it
    let shared_revision = real.world.revision("shared");
    let refused = real
        .world
        .main
        .record("ghidra_query", &json!({"target": real.world.target, "action": "type_edit", "timeout_s": 300,
                                        "options": {"kind": "commit", "dry_run": true, "confirm_one_way_upgrade": true, "view": "shared",
                                                    "expect_revision": shared_revision}}), Duration::from_secs(600))
        .expect_err("nothing_to_commit");
    assert_eq!(refused.payload()["error"], json!("nothing_to_commit"));
    assert_ne!(
        real.ask("decompile", &first, json!({"options": {"view": "shared"}}))["function"]["name"],
        json!("own_edit_probe")
    );
    real.world.close();
}

#[test]
fn commit_round_trip_and_revert_chain() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("commit") else {
        return;
    };
    let listed = real.ask("functions", "", json!({"limit": 5}))["functions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let first = listed[0]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let second = listed[1]["address"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let master = real.world.project_folder();
    let master_tree = tree_hash(&master);
    let original = real.ask("decompile", &first, json!({"options": {"view": "shared"}}))
        ["function"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    real.world.edit(
        &first,
        "shared",
        json!({"kind": "rename", "name": "committed_one", "source": "commit integration test"}),
    );
    let shared_revision = real.world.revision("shared");
    let plan = real.ask(
        "type_edit",
        "",
        json!({"options": {"kind": "commit", "dry_run": true, "confirm_one_way_upgrade": true, "view": "shared", "expect_revision": shared_revision}}),
    );
    assert!(
        py_truthy(&plan["dry_run"]) && py_truthy(&plan["ok"]),
        "{plan}"
    );
    assert_eq!(tree_hash(&master), master_tree);
    let c1 = commit(&mut real, "shared", json!({}));
    assert_eq!(
        c1["state"],
        json!("done"),
        "{}",
        serde_json::to_string(&c1).unwrap_or_default()
    );
    let lineage = real.ask(
        "status",
        "",
        json!({"options": {"show": "lineage", "view": "shared"}}),
    );
    assert_eq!(
        (lineage["generation"].clone(), lineage["reason"].clone()),
        (json!(1), json!("commit")),
        "{lineage}"
    );
    assert_eq!(
        tree_hash(&master),
        master_tree,
        "the adopted project must stay byte-identical (O1)"
    );
    assert_eq!(
        real.ask("decompile", &first, json!({"options": {"view": "shared"}}))["function"]["name"],
        json!("committed_one")
    );
    assert_ne!(original, "committed_one");
    real.world.edit(
        &second,
        "shared",
        json!({"kind": "rename", "name": "committed_two", "source": "commit integration test"}),
    );
    let c2 = commit(&mut real, "shared", json!({}));
    assert_eq!(
        c2["state"],
        json!("done"),
        "{}",
        serde_json::to_string(&c2).unwrap_or_default()
    );
    assert_eq!(
        real.ask(
            "status",
            "",
            json!({"options": {"show": "lineage", "view": "shared"}})
        )["generation"],
        json!(2)
    );
    assert_eq!(
        real.ask("decompile", &second, json!({"options": {"view": "shared"}}))["function"]["name"],
        json!("committed_two")
    );
    for _ in 0..2 {
        let revision = real.world.revision("shared");
        real.ask("type_edit", "", json!({"options": {"kind": "commit_revert", "view": "shared", "expect_revision": revision}}));
    }
    assert_eq!(
        real.ask(
            "status",
            "",
            json!({"options": {"show": "lineage", "view": "shared"}})
        )["generation"],
        json!(0)
    );
    assert_eq!(
        real.ask("status", "", json!({"options": {"view": "shared"}}))["overlays"]["pending"],
        json!(2)
    );
    assert_eq!(
        real.ask("decompile", &first, json!({"options": {"view": "shared"}}))["function"]["name"],
        json!("committed_one")
    ); // replayed again
    assert_eq!(
        real.ask("decompile", &second, json!({"options": {"view": "shared"}}))["function"]["name"],
        json!("committed_two")
    );
    assert_eq!(tree_hash(&master), master_tree);
    real.world.close();
}

#[test]
fn subset_missing_type_on_the_real_engine() {
    if skip_unless_real() {
        return;
    }
    let Some(mut real) = Real::new("commit") else {
        return;
    };
    let listed = real.ask("functions", "", json!({"limit": 5}))["functions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let address = if listed.len() > 2 {
        listed[2]["address"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    } else {
        listed.last().unwrap()["address"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    let view = "subset-missing-type";
    real.world.edit(
        "",
        view,
        json!({"kind": "struct", "path": "/HydralysisSubsetProbe", "size": 8,
               "fields": [{"offset": 0, "type": "int", "name": "first"}], "source": "commit integration test"}),
    );
    let signature = real.world.edit(
        &address,
        view,
        json!({"kind": "signature", "prototype": "void probe_subset(HydralysisSubsetProbe *item)", "source": "commit integration test"}),
    );
    assert_eq!(
        real.ask("status", "", json!({"options": {"view": view}}))["overlays"]["edits"],
        json!(2)
    );
    let generation = real.ask(
        "status",
        "",
        json!({"options": {"show": "lineage", "view": view}}),
    )["generation"]
        .clone();
    // python tries the subset commit and catches a Refused: the outcome must not be a done job either way
    let revision = real.world.revision(view);
    let attempt = real.world.main.record(
        "ghidra_query",
        &json!({"target": real.world.target, "action": "type_edit", "timeout_s": 300,
                "options": {"kind": "commit", "confirm_one_way_upgrade": true, "view": view, "expect_revision": revision,
                            "only": {"ids": [signature["overlay_id"].clone()]}}}),
        Duration::from_secs(600),
    );
    let outcome = match attempt {
        Ok(answer) => {
            if answer.get("id").is_some() {
                real.ended(answer["id"].as_str().unwrap_or(""), 600.0)
            } else {
                answer
            }
        }
        Err(error) => json!({"state": "refused", "error": error.0}),
    };
    assert_ne!(
        outcome["state"],
        json!("done"),
        "the engine applied a signature whose struct was not in the commit: extend the closure with type references"
    );
    let text = serde_json::to_string(&outcome).unwrap_or_default();
    assert!(text.contains("apply_refused"), "{text}");
    assert!(text.contains("HydralysisSubsetProbe"), "{text}");
    assert_eq!(
        real.ask(
            "status",
            "",
            json!({"options": {"show": "lineage", "view": view}})
        )["generation"],
        generation
    );
    assert_eq!(
        real.ask("status", "", json!({"options": {"view": view}}))["overlays"]["pending"],
        json!(2)
    );
    real.world.close();
}
