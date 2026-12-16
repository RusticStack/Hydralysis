//! The runtime/hook/export verification groups of verify_fixtures (items 2-14, C1/C2, Z10, K2/K5):
//! the live-process checks and the diff/vftable/static analysis groups, transcribed 1:1 from the
//! python original. Dormant exactly like it: needs prepared MSVC fixtures, never runs in CI.
#![allow(dead_code)]
#![allow(
    unused_assignments,
    unused_variables,
    unused_mut,
    unused_imports,
    dead_code,
    clippy::all
)]
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, Instant};

use super::verify_common::*;

/// Item 3: fx_read's value traced back through fx_relay -> fx_store is the constant 0x2A.
pub fn check_value_flow(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let functions = &manifest[format!("{arch}/flow_fixture.exe")]["functions"];
        let name = target(arch, "flow_fixture.exe", manifest);
        let mut options = json!({"timeout_s": 120, "seed": last_load(client, &name, functions["fx_read"].as_str().unwrap_or_default()),
                                 "direction": "backward", "depth": 12, "functions": 4, "callers": 2, "brief": true});
        let trace = client
            .query(
                &name,
                "trace",
                functions["fx_read"].as_str().unwrap_or_default(),
                options.clone(),
            )
            .unwrap_or(json!({}));
        options = json!(null);
        let values: Vec<Value> = trace["constants"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|c| c["role"] == json!("value"))
            .collect();
        let found: Vec<String> = values
            .iter()
            .map(|c| c["value"].as_str().unwrap_or_default().to_string())
            .collect();
        let via: Vec<String> = if values.is_empty() {
            Vec::new()
        } else {
            values[0]["path_to_seed"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|hop| hop["via"].as_str().unwrap_or_default().to_string())
                .collect()
        };
        let ok = found == ["0x2a"] && via.iter().any(|v| v == "field_store");
        println!(
            "{} value_flow {}: value constants {:?} via {:?}",
            if ok { "PASS" } else { "FAIL" },
            arch,
            found,
            via
        );
        if !ok {
            failures.push(format!("value_flow {arch}"));
        }
    }
    failures
}

pub fn entry(client: &Client, name: &str, site: &str) -> u64 {
    let function = client.try_query(name, "function", site, json!({}));
    match function {
        Ok(Some(f)) => int16(f["function"]["address"].as_str().unwrap_or_default()),
        _ => 0,
    }
}

/// Item 13: of the static store sites at Config.limit's offset, the live ones writing g_config
/// are exactly those of fx_store, fx_reset and fx_clamp (x86 folds fx_pair into fx_store).
pub fn check_writers(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let name = target(arch, "flow_fixture.exe", manifest);
        let functions = &build["functions"];
        let mut names: std::collections::HashMap<u64, Vec<String>> =
            std::collections::HashMap::new();
        if let Value::Object(map) = functions {
            for (function, address) in map {
                names
                    .entry(int16(address.as_str().unwrap_or_default()))
                    .or_default()
                    .push(function.clone());
            }
        }
        let rows = client
            .query(
                &name,
                "writes",
                "",
                json!({"limit": 32, "timeout_s": 120, "offset": "0x4"}),
            )
            .unwrap_or(json!({}))["writes"]
            .clone();
        let expected: std::collections::HashSet<&str> =
            ["fx_store", "fx_reset", "fx_clamp"].into_iter().collect();
        let answer;
        {
            let running = Running::new(client.clone(), arch, "flow_fixture.exe", &[], manifest);
            answer = running
                .call(
                    "writers",
                    json!({"target": name, "rows": rows, "object": format!("{:#x}", running.live("g_config")), "offset": "0x4", "size": 4, "window_s": 3}),
                )
                .unwrap_or(json!({}));
            running.close();
        }
        let mut writers: std::collections::HashSet<String> = std::collections::HashSet::new();
        for site in answer["writers"].as_array().cloned().unwrap_or_default() {
            let at = int16(site["site"].as_str().unwrap_or_default());
            let mut found_names = names.get(&at).cloned().unwrap_or_default();
            if found_names.is_empty() {
                found_names = names
                    .get(&entry(
                        client,
                        &name,
                        site["site"].as_str().unwrap_or_default(),
                    ))
                    .cloned()
                    .unwrap_or_else(|| vec![site["site"].as_str().unwrap_or_default().to_string()]);
            }
            writers.extend(found_names);
        }
        let refused: Vec<Value> = answer["sites"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| !py_truthy(&s["probed"]))
            .collect();
        let shared: Vec<Value> = answer["writers"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| py_truthy(&s["other_objects"]))
            .collect();
        let extras: std::collections::HashSet<String> = writers
            .difference(&expected.iter().map(|s| s.to_string()).collect())
            .cloned()
            .collect();
        let extras: Vec<String> = extras.into_iter().filter(|w| w != "fx_pair").collect();
        let mut sorted_writers: Vec<String> = writers.iter().cloned().collect();
        sorted_writers.sort();
        let ok = expected.iter().all(|e| writers.contains(*e)) && extras.is_empty();
        println!(
            "{} writers {}: {:?}; {} of {} sites probed; sites that also wrote other objects: {:?}",
            if ok { "PASS" } else { "FAIL" },
            arch,
            sorted_writers,
            answer["sites"].as_array().map(|s| s.len()).unwrap_or(0) - refused.len(),
            answer["sites"].as_array().map(|s| s.len()).unwrap_or(0),
            shared
                .iter()
                .map(|s| (s["site"].clone(), s["other_objects"].clone()))
                .collect::<Vec<_>>()
        );
        for site in refused.iter().take(3) {
            println!(
                "   not probed {} {}",
                site["site"].as_str().unwrap_or_default(),
                &site["reason"].as_str().unwrap_or_default()
                    [..120.min(site["reason"].as_str().unwrap_or_default().len())]
            );
        }
        if !ok {
            failures.push(format!("writers {arch}"));
        }
    }
    failures
}

/// Item 4: fx_hooked is detoured live (to fx_detour) by the fixture itself.
pub fn check_hooked(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let exe = build["path"].as_str().unwrap_or_default();
        let functions = &build["functions"];
        let base = int16(build["image_base"].as_str().unwrap_or_default());
        let rva = |n: &str| int16(functions[n].as_str().unwrap_or_default()) - base;
        let original = client
            .read(exe, &format!("rva:{:#x}", rva("fx_hooked")), 16)
            .unwrap_or_default();
        let static_answer = client
            .check_prologues(
                exe,
                &[json!({"name": "fx_hooked", "address": format!("rva:{:#x}", rva("fx_hooked")), "expect": hex_space_upper(&original)})],
                Some(build["sha256"].as_str().unwrap_or_default()),
            )
            .unwrap_or(json!({}));
        let scanned = client
            .sigscan(exe, &hex_space_upper(&original[..12]))
            .unwrap_or_default();
        let mut live = json!({});
        let mut probe = json!({});
        let mut entered: Vec<Value> = Vec::new();
        let mut delta = 0i64;
        {
            let running = Running::new(client.clone(), arch, "flow_fixture.exe", &[], manifest);
            delta = running.delta;
            let module = Path::new(exe)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let rows: Vec<Value> = ["fx_hooked", "fx_detour", "fx_flow", "fx_tick"]
                .iter()
                .map(|name| json!({"module": module, "rva": format!("{:#x}", rva(name)), "name": name, "size": 16}))
                .collect();
            live = running
                .call("patches", json!({"rows": rows, "sha256": build["sha256"]}))
                .unwrap_or(json!({}));
            probe = running
                .call(
                    "observe",
                    json!({"module": module, "rva": format!("{:#x}", rva("fx_hooked")), "sha256": build["sha256"],
                           "expect": hex_space_upper(&original[..8]), "accept_patch": true, "limit": 3,
                           "capture": [{"arg": 0, "as": "u32", "label": "value"}]}),
                )
                .unwrap_or(json!({}));
            std::thread::sleep(Duration::from_secs(1));
            entered = running
                .call("status", json!({"limit": 20}))
                .unwrap_or(json!({}))["events"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e["message"]["payload"]["event"] == json!("enter"))
                .collect();
            running.close();
        }
        let flagged: std::collections::HashMap<String, Value> = live["rows"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|row| (row["name"].as_str().unwrap_or_default().to_string(), row))
            .collect();
        let detour = flagged["fx_hooked"]["patch"]["detour"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let detour_at = if detour.is_empty() {
            0
        } else {
            int16(&detour) as i64 - delta
        };
        let clean: Vec<&&str> = ["fx_detour", "fx_flow", "fx_tick"]
            .iter()
            .filter(|name| !py_truthy(&flagged[**name]["patched"]))
            .collect();
        let scanned_hit = scanned.contains(&format!("rva:{:#x}", rva("fx_hooked")));
        let ok = py_truthy(&flagged["fx_hooked"]["patched"])
            && detour_at == int16(functions["fx_detour"].as_str().unwrap_or_default()) as i64
            && !["fx_detour", "fx_flow", "fx_tick"]
                .iter()
                .any(|name| py_truthy(&flagged[*name]["patched"]))
            && py_truthy(&static_answer["matched"])
            && scanned_hit
            && py_truthy(&probe["past_patch"])
            && !entered.is_empty();
        println!(
            "{} hooked {}: patched {} detour {:#x} (fx_detour {}), clean {:?}, static prologue {}, sigscan finds it {}, probe past the detour {} with {} calls",
            if ok { "PASS" } else { "FAIL" },
            arch,
            py_truthy(&flagged["fx_hooked"]["patched"]),
            detour_at,
            functions["fx_detour"].as_str().unwrap_or_default(),
            clean,
            py_truthy(&static_answer["matched"]),
            scanned_hit,
            py_truthy(&probe["past_patch"]),
            entered.len()
        );
        if !ok {
            failures.push(format!("hooked {arch}"));
        }
    }
    failures
}

/// Items 2 and 7: build 1 -> build 2 places every df_ function with the right status.
pub fn check_diff(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let one = &manifest[format!("{arch}/diff1.exe")];
        let two = &manifest[format!("{arch}/diff2.exe")];
        let base = int16(one["image_base"].as_str().unwrap_or_default());
        let mut names_one: std::collections::HashMap<u64, String> =
            std::collections::HashMap::new();
        let mut names_two: std::collections::HashMap<u64, String> =
            std::collections::HashMap::new();
        if let Value::Object(map) = &one["functions"] {
            for (n, a) in map {
                names_one.insert(int16(a.as_str().unwrap_or_default()) - base, n.clone());
            }
        }
        if let Value::Object(map) = &two["functions"] {
            for (n, a) in map {
                names_two.insert(int16(a.as_str().unwrap_or_default()) - base, n.clone());
            }
        }
        let table =
            Path::new(one["path"].as_str().unwrap_or_default()).with_extension("checks.json");
        let mut checks = Vec::new();
        if let Value::Object(map) = &one["functions"] {
            let mut pairs: Vec<(&String, &str)> = map
                .iter()
                .map(|(n, a)| (n, a.as_str().unwrap_or_default()))
                .collect();
            pairs.sort();
            for (name, address) in pairs {
                let at = int16(address) - base;
                checks.push(json!({"name": name, "address": format!("rva:{at:#x}"), "expect": hex_space_upper(&client.read(one["path"].as_str().unwrap_or_default(), &format!("rva:{at:#x}"), 12).unwrap_or_default())}));
            }
        }
        std::fs::write(
            &table,
            serde_json::to_string(&json!({"checks": checks})).unwrap(),
        )
        .unwrap();
        let job = client.query(&target(arch, "diff2.exe", manifest), "diff", "", json!({"timeout_s": 120, "against": target(arch, "diff1.exe", manifest), "checks": table.to_string_lossy()})).unwrap_or(json!({}));
        let mut status = json!({});
        loop {
            status = client
                .call("job", json!({"id": job["id"]}))
                .unwrap_or(json!({}));
            if !["queued", "running"].contains(&status["state"].as_str().unwrap_or_default()) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let summary = if status.get("result").is_some() && !status["result"].is_null() {
            status["result"].clone()
        } else {
            status.clone()
        };
        let mut found: std::collections::HashMap<String, (String, Option<String>)> =
            std::collections::HashMap::new();
        let mut wrong: Vec<String> = Vec::new();
        if let Ok(text) =
            std::fs::read_to_string(summary["files"]["diff"].as_str().unwrap_or_default())
        {
            for line in text.lines() {
                let row: Value = serde_json::from_str(line).unwrap_or(json!({}));
                let source = row["source"]
                    .as_str()
                    .map(|s| int16(s.trim_start_matches("rva:")));
                let destination = row["destination"]
                    .as_str()
                    .map(|s| int16(s.trim_start_matches("rva:")));
                let name = source
                    .and_then(|s| names_one.get(&s))
                    .or(destination.and_then(|d| names_two.get(&d)))
                    .cloned();
                if let Some(n) = name {
                    found.insert(
                        n.clone(),
                        (
                            row["status"].as_str().unwrap_or_default().to_string(),
                            destination.and_then(|d| names_two.get(&d).cloned()),
                        ),
                    );
                }
            }
        }
        for name in IDENTICAL
            .iter()
            .chain(CHANGED.iter())
            .chain(["df_removed", "df_added"].iter())
        {
            let want: Vec<&str> = if IDENTICAL.contains(name) {
                vec!["same", "moved"]
            } else if CHANGED.contains(name) {
                vec!["changed"]
            } else if *name == "df_removed" {
                vec!["gone"]
            } else {
                vec!["new"]
            };
            let got = found.get(*name);
            let partner_ok = ["df_removed", "df_added"].contains(name)
                || got
                    .map(|(_, partner)| partner.as_deref() == Some(*name))
                    .unwrap_or(false);
            if got
                .map(|(status, _)| !want.contains(&status.as_str()))
                .unwrap_or(true)
                || !partner_ok
            {
                wrong.push(format!("{}: {:?}", name, got));
            }
        }
        let moved_table: Value = serde_json::from_str(
            &std::fs::read_to_string(summary["checks"]["file"].as_str().unwrap_or_default())
                .unwrap_or_else(|_| "{}".to_string()),
        )
        .unwrap_or(json!({}));
        let transferred = moved_table["candidates"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let misplaced: Vec<String> = transferred
            .iter()
            .filter(|row| {
                names_two.get(&int16(
                    row["address"]
                        .as_str()
                        .unwrap_or_default()
                        .trim_start_matches("rva:"),
                )) != Some(&row["name"].as_str().unwrap_or_default().to_string())
            })
            .map(|row| row["name"].as_str().unwrap_or_default().to_string())
            .collect();
        let mut unplaced: Vec<String> = moved_table["unplaced"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|row| {
                if row.is_object() {
                    row["name"].as_str().unwrap_or_default().to_string()
                } else {
                    row.as_str().unwrap_or_default().to_string()
                }
            })
            .collect();
        unplaced.sort();
        let ok = wrong.is_empty()
            && misplaced.is_empty()
            && unplaced == ["df_removed"]
            && py_truthy(&moved_table["review_required"])
            && transferred
                .iter()
                .all(|row| py_truthy(&row["review_required"]) && row.get("expect").is_none());
        println!(
            "{} diff {}: {} matched, same {} moved {} changed {} new {} gone {}; wrong {:?}; table: {} placed, misplaced {:?}, unplaced {:?}",
            if ok { "PASS" } else { "FAIL" },
            arch,
            summary["matched"].as_i64().unwrap_or(0),
            summary["same"].as_i64().unwrap_or(0),
            summary["moved"].as_i64().unwrap_or(0),
            summary["changed"].as_i64().unwrap_or(0),
            summary["new"].as_i64().unwrap_or(0),
            summary["gone"].as_i64().unwrap_or(0),
            wrong,
            transferred.len(),
            misplaced,
            unplaced
        );
        if !ok {
            failures.push(format!("diff {arch}"));
        }
    }
    failures
}

/// Item 10: calls through Shape slot 1 (sides).
pub fn check_vcalls(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/vcall_fixture.exe")];
        let name = target(arch, "vcall_fixture.exe", manifest);
        let functions = &build["functions"];
        let data = &build["globals"];
        let slot = if arch == "x64" { "0x8" } else { "0x4" };
        let mut owner: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
        if let Value::Object(map) = functions {
            for (function, address) in map {
                owner
                    .entry(int16(address.as_str().unwrap_or_default()))
                    .or_insert_with(|| function.clone());
            }
        }
        let tables = client
            .query(
                &name,
                "vtables",
                functions["Square::sides"].as_str().unwrap_or_default(),
                json!({}),
            )
            .unwrap_or(json!({}))["vtables"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let in_square = tables.iter().any(|t| {
            int16(t["table"].as_str().unwrap_or_default())
                == int16(data["Square::vftable"].as_str().unwrap_or_default())
                && t["offset"] == json!(slot)
        });
        let implementation = client.query(&name, "vcalls", "", json!({"limit": 50, "timeout_s": 300, "offset": slot, "vtable": data["Square::vftable"]})).unwrap_or(json!({}))["implementation"].clone();
        let target_ok = int16(implementation["target"].as_str().unwrap_or("0"))
            == int16(functions["Square::sides"].as_str().unwrap_or_default());
        // python passes receiver_global= / receiver_from= as flat options, not nested under "verify"
        let sites_flat = |extra: Value| -> Vec<Value> {
            let mut options = json!({"limit": 50, "timeout_s": 300, "offset": slot});
            if let Value::Object(map) = extra {
                for (k, v) in map {
                    options[k] = v;
                }
            }
            client
                .query(&name, "vcalls", "", options)
                .unwrap_or(json!({}))["callers"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|r| {
                    r.get("function").is_some()
                        && !r["function"].is_null()
                        && owner.contains_key(&int16(r["function"].as_str().unwrap_or_default()))
                })
                .collect()
        };
        let by_global: std::collections::HashSet<String> =
            sites_flat(json!({"receiver_global": data["g_square"]}))
                .iter()
                .filter(|r| py_truthy(&r["verified"]))
                .map(|r| owner[&int16(r["function"].as_str().unwrap_or_default())].clone())
                .collect();
        let by_maker: std::collections::HashSet<String> =
            sites_flat(json!({"receiver_from": functions["fx_make_shape"]}))
                .iter()
                .filter(|r| py_truthy(&r["verified"]))
                .map(|r| owner[&int16(r["function"].as_str().unwrap_or_default())].clone())
                .collect();
        let listed = sites_flat(json!({}));
        let folded: Vec<&Value> = listed
            .iter()
            .filter(|r| {
                ["fx_sides_of", "fx_gadget_run"]
                    .contains(&owner[&int16(r["function"].as_str().unwrap_or_default())].as_str())
            })
            .collect();
        let tail = !folded.is_empty() && folded.iter().all(|r| r["receiver_parameter"] == json!(0));
        let ok = in_square
            && target_ok
            && by_global == ["fx_sides_global".to_string()].into_iter().collect()
            && by_maker == ["fx_sides_made".to_string()].into_iter().collect()
            && tail;
        let mut sorted_global: Vec<String> = by_global.iter().cloned().collect();
        sorted_global.sort();
        let mut sorted_maker: Vec<String> = by_maker.iter().cloned().collect();
        sorted_maker.sort();
        let mut site_names: Vec<String> = listed
            .iter()
            .map(|r| {
                let n = owner[&int16(r["function"].as_str().unwrap_or_default())].clone();
                if py_truthy(&r["tail_call"]) {
                    format!("{n} (tail)")
                } else {
                    n
                }
            })
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        site_names.sort();
        println!(
            "{} vcalls {}: Square::sides in Square::vftable at {} {}; implementation {}; receiver_global verifies {:?}; receiver_from verifies {:?}; sites {:?}; folded tail call with parameter receiver {}",
            if ok { "PASS" } else { "FAIL" },
            arch,
            slot,
            in_square,
            target_ok,
            sorted_global,
            sorted_maker,
            site_names,
            tail
        );
        if !ok {
            failures.push(format!("vcalls {arch}"));
        }
    }
    failures
}

/// The probe payloads in the session's event ring, optionally of one event kind.
pub fn payloads(running: &Running, kind: Option<&str>, after: i64) -> Vec<Value> {
    let events = running
        .call("status", json!({"limit": 200, "after": after}))
        .unwrap_or(json!({}))["events"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    events
        .iter()
        .map(|e| e["message"]["payload"].clone())
        .filter(|p| p.is_object() && (kind.is_none() || p["event"] == json!(kind.unwrap())))
        .collect()
}

/// Poll condition until it answers truthy or the deadline passes; answer the last poll.
pub fn wait_for(mut condition: impl FnMut() -> Option<Value>, seconds: f64) -> Option<Value> {
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    while Instant::now() < deadline {
        if let Some(found) = condition() {
            return Some(found);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    condition()
}

pub fn file_head(client: &Client, build: &Value, rva: u64, size: usize) -> String {
    hex_space_upper(
        &client
            .read(
                build["path"].as_str().unwrap_or_default(),
                &format!("rva:{rva:#x}"),
                size,
            )
            .unwrap_or_default(),
    )
}

/// Item 12: fx_tick runs once per ~50 ms frame; a sampled probe reports rate and range.
pub fn check_sample(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let base = int16(build["image_base"].as_str().unwrap_or_default());
        let rva = int16(build["functions"]["fx_tick"].as_str().unwrap_or_default()) - base;
        let capture = if arch == "x64" {
            json!({"reg": "xmm1", "as": "f32", "label": "dt"})
        } else {
            json!({"arg": 1, "as": "f32", "label": "dt"})
        };
        let mut events: Vec<Value> = Vec::new();
        {
            let running = Running::new(client.clone(), arch, "flow_fixture.exe", &[], manifest);
            let module = Path::new(build["path"].as_str().unwrap_or_default())
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let probe = running
                .call(
                    "observe",
                    json!({"module": module, "rva": format!("{rva:#x}"), "sha256": build["sha256"],
                           "expect": hex_space_upper(&client.read(build["path"].as_str().unwrap_or_default(), &format!("rva:{rva:#x}"), 8).unwrap_or_default()),
                           "limit": 10, "capture": [capture], "sample": {"window_s": 3, "capture": 0}}),
                )
                .unwrap_or(json!({}));
            std::thread::sleep(Duration::from_secs(10));
            events = running
                .call("status", json!({"limit": 200}))
                .unwrap_or(json!({}))["events"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|e| e["message"]["payload"].clone())
                .collect();
            let _ = running.call("unload", json!({"hook_id": probe["hook_id"]}));
            running.close();
        }
        let samples: Vec<&Value> = events
            .iter()
            .filter(|e| e["event"] == json!("sample"))
            .collect();
        let calls: Vec<&Value> = events
            .iter()
            .filter(|e| e["event"] == json!("enter"))
            .collect();
        let full: Vec<&&Value> = samples.iter().filter(|x| py_truthy(&x["count"])).collect();
        let ok = samples.len() >= 2
            && calls.is_empty()
            && full.iter().all(|x| {
                x["rate"].as_f64().unwrap_or(0.0) >= 12.0
                    && x["rate"].as_f64().unwrap_or(0.0) <= 21.0
            })
            && full.iter().all(|x| {
                (x["min"].as_f64().unwrap_or(0.0) - 0.25).abs() < 1e-6
                    && (x["max"].as_f64().unwrap_or(0.0) - 0.625).abs() < 1e-6
            });
        println!(
            "{} sample {}: {} summaries, {} per-call events; {:?}",
            if ok { "PASS" } else { "FAIL" },
            arch,
            samples.len(),
            calls.len(),
            samples
                .iter()
                .map(|x| (
                    (x["rate"].as_f64().unwrap_or(0.0) * 10.0).round() / 10.0,
                    x["min"].clone(),
                    x["max"].clone()
                ))
                .collect::<Vec<_>>()
        );
        if !ok {
            failures.push(format!("sample {arch}"));
        }
    }
    failures
}

/// The runtime smoke's steps, committed (C1-24, C2-18).
pub fn check_break_continue(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/runtime_fixture.exe")];
        let name = Path::new(build["path"].as_str().unwrap_or_default())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let base = int16(build["image_base"].as_str().unwrap_or_default());
        let rva = int16(
            build["functions"]["rustic_transform"]
                .as_str()
                .unwrap_or_default(),
        ) - base;
        let log = Path::new(build["path"].as_str().unwrap_or_default()).with_extension("log");
        let _ = std::fs::remove_file(&log);
        let steps = || -> usize {
            if log.exists() {
                std::fs::read_to_string(&log)
                    .unwrap_or_default()
                    .lines()
                    .count()
            } else {
                0
            }
        };
        let mut hit = json!({});
        let mut probe = json!({});
        let (
            mut stopped_at,
            mut stalled,
            mut paused,
            mut resumed,
            mut released,
            mut breaks,
            mut row_patched,
            mut alive,
        ) = (0usize, false, false, false, false, 0usize, true, false);
        let (mut health, mut armor) = (0i32, 0i32);
        let mut absolute_matches = false;
        {
            let running = Running::new(
                client.clone(),
                arch,
                "runtime_fixture.exe",
                &[log.to_string_lossy().into_owned()],
                manifest,
            );
            let _ = wait_for(
                || {
                    if steps() >= 3 {
                        Some(json!(true))
                    } else {
                        None
                    }
                },
                10.0,
            );
            probe = running
                .call(
                    "break",
                    json!({"module": name, "rva": format!("{rva:#x}"), "sha256": build["sha256"], "expect": file_head(client, build, rva, 8),
                           "limit": 1, "capture": [{"arg": 0, "as": "hex", "size": 8, "label": "sample"}, {"arg": 1, "as": "i32", "label": "delta"}]}),
                )
                .unwrap_or(json!({}));
            hit = wait_for(
                || payloads(&running, Some("break"), 0).into_iter().next(),
                10.0,
            )
            .unwrap_or(json!({}));
            let decoded = hit["decoded"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| vec![json!({}), json!({})]);
            let decoded0 = decoded.first().cloned().unwrap_or(json!({}));
            let decoded1 = decoded.get(1).cloned().unwrap_or(json!({}));
            std::thread::sleep(Duration::from_millis(500));
            stopped_at = steps();
            std::thread::sleep(Duration::from_millis(1000));
            stalled = steps() == stopped_at;
            paused = running
                .call("status", json!({"limit": 1}))
                .unwrap_or(json!({}))["paused_hooks"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .contains(&probe["hook_id"]);
            let raw = hex_decode(decoded0["value"].as_str().unwrap_or(&"00".repeat(8)));
            if raw.len() >= 8 {
                health = i32::from_le_bytes(raw[0..4].try_into().unwrap());
                armor = i32::from_le_bytes(raw[4..8].try_into().unwrap());
            }
            let absolute = hex_decode(&running.call("read", json!({"address": decoded0["pointer"].as_str().unwrap_or("0x1"), "size": 8})).unwrap_or(json!({}))["bytes"].as_str().unwrap_or_default().replace(' ', ""));
            absolute_matches = absolute == raw;
            let _ = running.call("continue", json!({"hook_id": probe["hook_id"]}));
            resumed = wait_for(
                || {
                    if steps() >= stopped_at + 10 {
                        Some(json!(true))
                    } else {
                        None
                    }
                },
                5.0,
            )
            .is_some();
            released = running
                .call("status", json!({"limit": 1}))
                .unwrap_or(json!({}))["paused_hooks"]
                .as_array()
                .map(|rows| rows.is_empty())
                .unwrap_or(true);
            breaks = payloads(&running, Some("break"), 0).len();
            let _ = running.call("unload", json!({"hook_id": probe["hook_id"]}));
            let row = running
                .call("patches", json!({"sha256": build["sha256"], "rows": [{"module": name, "rva": format!("{rva:#x}"), "size": 8, "name": "rustic_transform"}]}))
                .unwrap_or(json!({}))["rows"][0]
                .clone();
            row_patched = py_truthy(&row["patched"]);
            let mut running = running;
            running.detach();
            let after = steps();
            alive = wait_for(
                || {
                    if steps() >= after + 10 {
                        Some(json!(true))
                    } else {
                        None
                    }
                },
                5.0,
            )
            .is_some();
            hit["decoded"] = json!([decoded0, decoded1]);
            running.close();
        }
        let decoded1_value = hit["decoded"][1]["value"].as_i64().unwrap_or(-1);
        let ok = hit["event"] == json!("break")
            && decoded1_value == 3
            && stalled
            && paused
            && armor == 7
            && health == (stopped_at % 90) as i32
            && absolute_matches
            && resumed
            && released
            && breaks == 1
            && !row_patched
            && alive;
        println!(
            "{} break_continue {}: broke at step {} (health {} armor {} delta {}), stalled {}, paused {}, absolute read same {}, continued {}, released {}, break events {}, patched after unload {}, running after detach {}",
            if ok { "PASS" } else { "FAIL" },
            arch,
            stopped_at,
            health,
            armor,
            hit["decoded"][1]["value"],
            stalled,
            paused,
            absolute_matches,
            resumed,
            released,
            breaks,
            row_patched,
            alive
        );
        if !ok {
            failures.push(format!("break_continue {arch}"));
        }
    }
    failures
}

/// Z10: flow_fixture exports fx_exported(int), called once per frame with the frame number.
pub fn check_export_hook(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let name = Path::new(build["path"].as_str().unwrap_or_default())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let base = int16(build["image_base"].as_str().unwrap_or_default());
        let rva = int16(
            build["functions"]["fx_exported"]
                .as_str()
                .unwrap_or_default(),
        ) - base;
        let mut probe = json!({});
        let mut enters: Vec<Value> = Vec::new();
        let mut refusals: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut delta = 0i64;
        {
            let running = Running::new(client.clone(), arch, "flow_fixture.exe", &[], manifest);
            delta = running.delta;
            for (label, options) in [
                ("not exported", json!({"export": "fx_hooked"})),
                (
                    "wrong rva",
                    json!({"export": "fx_exported", "rva": format!("{:#x}", rva + 16)}),
                ),
            ] {
                let mut call = json!({"module": name, "sha256": build["sha256"]});
                if let Value::Object(map) = options {
                    for (k, v) in map {
                        call[k] = v;
                    }
                }
                match running.call("observe", call) {
                    Ok(_) => {
                        refusals.insert(label.to_string(), "ACCEPTED".to_string());
                    }
                    Err(error) => {
                        refusals.insert(label.to_string(), error.message);
                    }
                }
            }
            probe = running
                .call("observe", json!({"module": name, "export": "fx_exported", "sha256": build["sha256"], "limit": 6, "capture": [{"arg": 0, "as": "i32", "label": "frame"}]}))
                .unwrap_or(json!({}));
            enters = wait_for(
                || {
                    let rows = payloads(&running, Some("enter"), 0);
                    if rows.len() >= 3 {
                        Some(json!(rows))
                    } else {
                        None
                    }
                },
                10.0,
            )
            .unwrap_or(json!([]))
            .as_array()
            .cloned()
            .unwrap_or_default();
            let _ = running.call("unload", json!({"hook_id": probe["hook_id"]}));
            running.close();
        }
        let frames: Vec<i64> = enters
            .iter()
            .filter(|e| e.get("decoded").is_some())
            .map(|e| e["decoded"][0]["value"].as_i64().unwrap_or(0))
            .collect();
        let addresses: std::collections::HashSet<String> = enters
            .iter()
            .map(|e| e["address"].as_str().unwrap_or_default().to_string())
            .collect();
        let wanted_address = format!(
            "{:#x}",
            int16(
                build["functions"]["fx_exported"]
                    .as_str()
                    .unwrap_or_default()
            ) as i64
                + delta
        );
        let consecutive = frames.len() >= 3 && frames.windows(2).all(|pair| pair[1] > pair[0]);
        let ok = probe["rva"] == json!(format!("{rva:#x}"))
            && probe["export"]["name"] == json!("fx_exported")
            && probe["expect_source"] == json!("file")
            && addresses == [wanted_address].into_iter().collect()
            && consecutive
            && refusals
                .get("not exported")
                .map(|r| r.contains("no export fx_hooked"))
                .unwrap_or(false)
            && refusals
                .get("wrong rva")
                .map(|r| r.contains("is at rva"))
                .unwrap_or(false);
        let mut refusal_faces: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for (k, v) in &refusals {
            refusal_faces.insert(k.clone(), v[..70.min(v.len())].to_string());
        }
        println!(
            "{} export_hook {}: fx_exported rva {} (map {:#x}), expect from {}, frames {:?}, refused: {:?}",
            if ok { "PASS" } else { "FAIL" },
            arch,
            probe["rva"].as_str().unwrap_or_default(),
            rva,
            probe["expect_source"].as_str().unwrap_or_default(),
            &frames[..6.min(frames.len())],
            refusal_faces
        );
        if !ok {
            failures.push(format!("export_hook {arch}"));
        }
    }
    failures
}

/// Z10: capture windows on a live program.
pub fn check_capture(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let name = Path::new(build["path"].as_str().unwrap_or_default())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let frame = json!([{"arg": 0, "as": "i32", "label": "frame"}]);
        let mut windows: Vec<(Value, Value)> = Vec::new();
        let mut verified: Vec<Value> = Vec::new();
        let mut page = json!({});
        {
            let running = Running::new(client.clone(), arch, "flow_fixture.exe", &[], manifest);
            for (label, limit, seconds) in [("limited", 8, 3.0), ("roomy", 200, 1.5)] {
                let started = running
                    .call("capture", json!({"op": "start", "name": label}))
                    .unwrap_or(json!({}));
                let probe = running.call("observe", json!({"module": name, "export": "fx_exported", "sha256": build["sha256"], "limit": limit, "capture": frame})).unwrap_or(json!({}));
                std::thread::sleep(Duration::from_secs_f64(seconds));
                let closed = running
                    .call("capture", json!({"op": "stop"}))
                    .unwrap_or(json!({}));
                let _ = running.call("unload", json!({"hook_id": probe["hook_id"]}));
                windows.push((started, closed));
            }
            for (_, c) in &windows {
                verified.push(
                    running
                        .call("capture", json!({"op": "verify", "capture": c["capture"]}))
                        .unwrap_or(json!({})),
                );
            }
            page = running
                .call(
                    "capture",
                    json!({"op": "read", "capture": windows[0].1["capture"], "limit": 200}),
                )
                .unwrap_or(json!({}));
            running.close();
        }
        let limited = windows[0].1.clone();
        let roomy = windows[1].1.clone();
        let a = limited["hooks"][0].clone();
        let b = roomy["hooks"][0].clone();
        let enters: Vec<Value> = page["events"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e["message"]["payload"]["event"] == json!("enter"))
            .collect();
        let ok = limited["coverage"]
            == json!({"status": "partial", "limitations": ["hit_limit_reached"]})
            && a["recorded"] == json!(8)
            && a["seen"].as_i64().unwrap_or(0) > 20
            && a["lost"].as_i64().unwrap_or(-1) == a["seen"].as_i64().unwrap_or(0) - 8
            && enters.len() == 8
            && roomy["coverage"]["status"] == json!("complete")
            && b["seen"].as_i64().unwrap_or(0) >= 10
            && b["seen"].as_i64().unwrap_or(1000) < 200
            && b["recorded"] == b["seen"]
            && verified.iter().all(|v| py_truthy(&v["ok"]))
            && roomy["evidence"]["from_capture"] == roomy["capture"]
            && roomy["evidence"]["subject_sha256"] == build["sha256"];
        println!(
            "{} capture {}: limited window saw {} recorded {} lost {} ({}); roomy window saw {} recorded {} ({}); log verifies {:?}",
            if ok { "PASS" } else { "FAIL" },
            arch,
            a["seen"],
            a["recorded"],
            a["lost"],
            limited["coverage"]["status"].as_str().unwrap_or_default(),
            b["seen"],
            b["recorded"],
            roomy["coverage"]["status"].as_str().unwrap_or_default(),
            verified.iter().map(|v| py_truthy(&v["ok"])).collect::<Vec<_>>()
        );
        if !ok {
            failures.push(format!("capture {arch}"));
        }
    }
    failures
}

/// Z10: snapshots of a live program and their comparison.
pub fn check_snapshot(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    let layout = json!([{"name": "mode", "offset": 0, "type": "i32"}, {"name": "limit", "offset": 4, "type": "i32"}, {"name": "speed", "offset": 8, "type": "f32"}]);
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let name = Path::new(build["path"].as_str().unwrap_or_default())
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let take = |running: &Running| -> Value {
            running
                .call("snapshot", json!({"name": "g_config", "regions": [{"name": "config", "address": format!("{:#x}", running.live("g_config")), "size": 12, "layout": layout}]}))
                .unwrap_or(json!({}))
        };
        let (mut one, mut two, mut three) = (json!({}), json!({}), json!({}));
        let (mut within, mut across) = (json!({}), json!({}));
        let mut first_session = String::new();
        {
            let first = Running::new(client.clone(), arch, "flow_fixture.exe", &[], manifest);
            first_session = first.session.clone();
            std::thread::sleep(Duration::from_millis(500));
            one = take(&first);
            std::thread::sleep(Duration::from_millis(1500));
            two = take(&first);
            within = first
                .call(
                    "compare",
                    json!({"a": one["snapshot"], "b": two["snapshot"], "predicates": [
                        {"path": "regions/config/fields/mode/value", "op": "unchanged"},
                        {"path": "regions/config/fields/speed/value", "op": "increased"},
                        {"path": "regions/config/fields/limit/value", "op": "between", "value": [0, 100]},
                        {"path": format!("modules/{}/file_sha256", name.to_lowercase()), "op": "eq", "value": build["sha256"]}]}),
                )
                .unwrap_or(json!({}));
            // python keeps the first session alive across the second run (compare other_session)
            let second = Running::new(client.clone(), arch, "flow_fixture.exe", &[], manifest);
            std::thread::sleep(Duration::from_millis(500));
            three = take(&second);
            across = second.call("compare", json!({"other_session": first.session, "a": three["snapshot"], "b": one["snapshot"], "mask": ["regions/*"]})).unwrap_or(json!({}));
            second.close();
            first.close();
        }
        let main_module = one["modules"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .find(|m| m["name"].as_str().unwrap_or_default().to_lowercase() == name.to_lowercase())
            .unwrap_or(json!({}));
        let ok = py_truthy(&within["ok"])
            && !py_truthy(&within["equal"])
            && py_truthy(&across["equal"])
            && main_module["file_sha256"] == build["sha256"]
            && py_truthy(&one["regions_complete"])
            && py_truthy(&one["modules_complete"])
            && one["target"]["exe_sha256"] == build["sha256"]
            && one["target"]["pid"] != three["target"]["pid"];
        println!(
            "{} snapshot {}: predicates {:?}; across two runs equal {} ({} differences, {} masked, first {:?})",
            if ok { "PASS" } else { "FAIL" },
            arch,
            within["predicates"].as_array().cloned().unwrap_or_default().iter().map(|p| {
                let path = p["path"].as_str().unwrap_or_default();
                let parts: Vec<&str> = path.rsplitn(3, '/').collect();
                (parts.get(1).copied().unwrap_or_default().to_string(), py_truthy(&p["ok"]))
            }).collect::<Vec<_>>(),
            py_truthy(&across["equal"]),
            across["difference_count"].as_i64().unwrap_or(0),
            across["masked_differences"].as_i64().unwrap_or(0),
            across["differences"].as_array().cloned().unwrap_or_default().iter().take(3).map(|d| d["path"].clone()).collect::<Vec<_>>()
        );
        if !ok {
            failures.push(format!("snapshot {arch}"));
        }
    }
    failures
}

/// The real stdio MCP server (hydralysis.exe mcp), driven as an agent's client would.
pub struct McpClient {
    pub child: std::process::Child,
    pub next: i64,
    pub out: std::io::BufReader<std::process::ChildStdout>,
}

impl McpClient {
    pub fn new(exe: &str) -> Self {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new(exe)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the MCP server binary must spawn");
        let stdout = child.stdout.take().expect("stdout");
        let mut mcp = Self {
            child,
            next: 0,
            out: std::io::BufReader::new(stdout),
        };
        mcp.request("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "verify_fixtures", "version": "1"}}));
        if let Some(stdin) = mcp.child.stdin.as_mut() {
            let _ = stdin
                .write_all(b"{\"jsonrpc\": \"2.0\", \"method\": \"notifications/initialized\"}\n");
            let _ = stdin.flush();
        }
        mcp
    }

    pub fn request(&mut self, method: &str, params: Value) -> Value {
        use std::io::{BufRead, Write};
        self.next += 1;
        let line = serde_json::to_string(
            &json!({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params}),
        )
        .unwrap()
            + "\n";
        let id = self.next;
        {
            let stdin = self.child.stdin.as_mut().expect("stdin");
            stdin.write_all(line.as_bytes()).unwrap();
            stdin.flush().unwrap();
        }
        loop {
            let mut text = String::new();
            let bytes = self.out.read_line(&mut text).unwrap_or(0);
            if bytes == 0 {
                panic!("the MCP server closed its output");
            }
            let message: Value = serde_json::from_str(&text).unwrap_or(json!({}));
            if message["id"] == json!(id) {
                return message;
            }
        }
    }

    pub fn tool(&mut self, name: &str, arguments: Value) -> Value {
        let answer = self.request("tools/call", json!({"name": name, "arguments": arguments}));
        let result = &answer["result"];
        let text: String = result["content"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|part| part["text"].as_str().unwrap_or_default().to_string())
            .collect();
        if py_truthy(&result["isError"])
            || answer.get("error").is_some() && !answer["error"].is_null()
        {
            panic!(
                "{} failed over MCP: {}",
                name,
                if text.is_empty() {
                    serde_json::to_string(&answer["error"]).unwrap_or_default()
                } else {
                    text
                }
            );
        }
        let trimmed = text.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            serde_json::from_str(&text).unwrap_or(json!(text))
        } else {
            json!(text)
        }
    }

    pub fn close(mut self) {
        if let Some(stdin) = self.child.stdin.take() {
            drop(stdin);
        }
        let _ = self.child.wait();
    }
}

/// Items 5 and 14 over the MCP transport.
pub fn check_mcp_typed_read(client: &Client, manifest: &Value, exe: &str) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    let corpus = Path::new(
        manifest["x64/flow_fixture.exe"]["path"]
            .as_str()
            .unwrap_or_default(),
    )
    .parent()
    .unwrap()
    .parent()
    .unwrap()
    .join("config-corpus.jsonl");
    std::fs::write(
        &corpus,
        serde_json::to_string(&json!({"kind": "struct", "name": "Config", "size": 12, "fields": [
            {"name": "mode", "offset": 0, "type": "int32"}, {"name": "limit", "offset": 4, "type": "int32"},
            {"name": "speed", "offset": 8, "type": "float"}]}))
        .unwrap()
            + "\n",
    )
    .unwrap();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let name = target(arch, "flow_fixture.exe", manifest);
        let mut job = json!({});
        let mut reads: Vec<std::collections::HashMap<String, Value>> = Vec::new();
        let mut sources: Vec<Value> = Vec::new();
        let mut status = json!({});
        {
            let mut mcp = McpClient::new(exe);
            {
                job = mcp.tool(
                    "ghidra_query",
                    json!({"target": name, "action": "type_edit", "timeout_s": 120,
                           "options": {"kind": "import_types", "corpus": corpus.to_string_lossy(), "category": "/fixture",
                                       "source": "flow_fixture.c struct Config"}}),
                );
                while ["queued", "running"].contains(&job["state"].as_str().unwrap_or_default()) {
                    std::thread::sleep(Duration::from_secs(1));
                    job = mcp.tool("job", json!({"id": job["id"]}));
                }
                let stop =
                    Path::new(build["path"].as_str().unwrap_or_default()).with_extension("stop");
                let _ = std::fs::remove_file(&stop);
                let started = mcp.tool(
                    "runtime",
                    json!({"action": "spawn", "options": {"exe": build["path"], "sha256": build["sha256"],
                                                           "argv": [stop.to_string_lossy()], "cwd": Path::new(build["path"].as_str().unwrap_or_default()).parent().unwrap().to_string_lossy()}}),
                );
                let session = started["session"].as_str().unwrap_or_default().to_string();
                let owner = started["owner"].clone();
                mcp.tool(
                    "runtime",
                    json!({"action": "resume", "options": {"session": session, "owner": owner}}),
                );
                let modules = mcp.tool(
                    "runtime",
                    json!({"action": "modules", "options": {"session": session, "limit": 50}}),
                )["modules"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let exe_name = Path::new(build["path"].as_str().unwrap_or_default())
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_lowercase();
                let main_module = modules
                    .iter()
                    .find(|m| m["name"].as_str().unwrap_or_default().to_lowercase() == exe_name)
                    .cloned()
                    .unwrap_or(json!({}));
                let address = int16(build["globals"]["g_config"].as_str().unwrap_or_default())
                    as i64
                    - int16(build["image_base"].as_str().unwrap_or_default()) as i64
                    + int16(main_module["base"].as_str().unwrap_or_default()) as i64;
                for _ in 0..2 {
                    std::thread::sleep(Duration::from_secs(1));
                    let answer = mcp.tool("runtime", json!({"action": "read", "options": {"session": session, "address": format!("{address:#x}"), "type": "Config", "target": name}}));
                    let mut fields = std::collections::HashMap::new();
                    for f in answer["fields"].as_array().cloned().unwrap_or_default() {
                        fields.insert(
                            f["name"].as_str().unwrap_or_default().to_string(),
                            f["value"].clone(),
                        );
                    }
                    reads.push(fields);
                    sources.push(answer["layout_source"].clone());
                }
                status = mcp.tool("ghidra_query", json!({"target": name, "action": "status"}));
                mcp.tool(
                    "runtime",
                    json!({"action": "detach", "options": {"session": session, "owner": owner}}),
                );
                let _ = std::fs::write(&stop, "stop");
            }
            mcp.close();
        }
        // The read names the view and the revision its layout came from.
        let sourced = !sources.is_empty()
            && sources.iter().all(|s| {
                s["revision"].is_i64()
                    && s["revision"] == status["view_revision"]
                    && s["view"] == json!("shared")
                    && s["target"] == json!(name)
            });
        let ok = job["state"] == json!("done")
            && reads.iter().all(|r| {
                r["mode"] == json!(2)
                    && r["limit"].as_i64().unwrap_or(-1) >= 0
                    && r["limit"].as_i64().unwrap_or(1000) <= 100
            })
            && reads.len() == 2
            && reads[1]["speed"].as_f64().unwrap_or(0.0)
                > reads[0]["speed"].as_f64().unwrap_or(0.0)
            && reads[0]["speed"].as_f64().unwrap_or(0.0) > 0.0
            && sourced;
        println!(
            "{} mcp_typed_read {}: import {}; reads {:?}; layout from {} (status view_revision {})",
            if ok { "PASS" } else { "FAIL" },
            arch,
            job["state"].as_str().unwrap_or_default(),
            reads,
            sources.last().cloned().unwrap_or(json!({})),
            status["view_revision"]
        );
        if !ok {
            failures.push(format!("mcp_typed_read {arch}"));
        }
    }
    failures
}

/// Item 9: a claim derived on build 1 is superseded by its re-derivation on build 2.
pub fn check_ledger(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    let arch = "x64";
    let one = &manifest[format!("{arch}/diff1.exe")];
    let two = &manifest[format!("{arch}/diff2.exe")];
    let database = Path::new(one["path"].as_str().unwrap_or_default())
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("ledger-check.db");
    let _ = std::fs::remove_file(&database);
    let out = database.with_extension("md");
    let threshold = |name: &str, address: &str| -> (i64, String) {
        let code = client
            .query(name, "decompile", address, json!({}))
            .unwrap_or(json!({}))["c"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let line = code
            .lines()
            .map(|text| text.trim().to_string())
            .find(|text| text.contains("if (") && text.contains('<'))
            .unwrap_or_default();
        let numbers = regex::Regex::new(r"0x[0-9a-f]+|\b\d+\b").unwrap();
        let first = numbers
            .find_iter(&line)
            .next()
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        (int0(&first), line)
    };
    let first = one["functions"]["df_limit"].as_str().unwrap_or_default();
    let (old_value, old_line) = threshold(&target(arch, "diff1.exe", manifest), first);
    let stored = client
        .call(
            "evidence_add",
            json!({"db": database.to_string_lossy(), "target": "diff-fixture", "build": &one["sha256"].as_str().unwrap_or_default()[..16], "kind": "constant",
                   "name": "df_limit threshold", "note": format!("clamps to {old_value}"), "address": format!("va:{first}"),
                   "source": format!("decompile {first}: {old_line}"), "subsystem": "limits"}),
        )
        .unwrap_or(json!(""));
    let claim_re = regex::Regex::new(r"claim (\d+)").unwrap();
    let old_id: i64 = claim_re
        .captures(stored.as_str().unwrap_or_default())
        .map(|c| c[1].parse().unwrap_or(0))
        .unwrap_or(0);
    let job = client
        .query(
            &target(arch, "diff2.exe", manifest),
            "diff",
            "",
            json!({"timeout_s": 120, "against": target(arch, "diff1.exe", manifest)}),
        )
        .unwrap_or(json!({}));
    let mut status = json!({});
    loop {
        status = client
            .call("job", json!({"id": job["id"]}))
            .unwrap_or(json!({}));
        if !["queued", "running"].contains(&status["state"].as_str().unwrap_or_default()) {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let source_rva = format!(
        "{:#x}",
        int16(first) - int16(one["image_base"].as_str().unwrap_or_default())
    );
    let mut moved = json!({});
    if let Ok(text) = std::fs::read_to_string(
        status["result"]["files"]["diff"]
            .as_str()
            .unwrap_or_default(),
    ) {
        for line in text.lines() {
            let row: Value = serde_json::from_str(line).unwrap_or(json!({}));
            if row["source"].as_str().unwrap_or_default() == source_rva {
                moved = row;
                break;
            }
        }
    }
    let second = format!(
        "{:#x}",
        int16(moved["destination"].as_str().unwrap_or_default())
            + int16(two["image_base"].as_str().unwrap_or_default())
    );
    let (new_value, new_line) = threshold(&target(arch, "diff2.exe", manifest), &second);
    let _ = client.call(
        "evidence_add",
        json!({"db": database.to_string_lossy(), "target": "diff-fixture", "build": &two["sha256"].as_str().unwrap_or_default()[..16], "kind": "constant",
               "name": "df_limit threshold", "note": format!("clamps to {new_value}"), "address": format!("va:{second}"),
               "source": format!("decompile {second}: {new_line} (diff {}, {})", moved["status"].as_str().unwrap_or_default(), moved["method"].as_str().unwrap_or_default()),
               "subsystem": "limits", "supersedes": old_id}),
    );
    let exported = client.call("evidence_list", json!({"db": database.to_string_lossy(), "target": "diff-fixture", "subsystem": "limits", "export": out.to_string_lossy()})).unwrap_or(json!({}));
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    let mut parts = text.splitn(2, "## Superseded");
    let current = parts.next().unwrap_or_default().to_string();
    let superseded = parts.next().unwrap_or_default().to_string();
    let ok = old_value == 100
        && new_value == 250
        && exported["current"] == json!(1)
        && exported["superseded"] == json!(1)
        && current.contains("clamps to 250")
        && current.contains(&new_line)
        && superseded.contains(&format!("#{}", old_id + 1))
        && second == two["functions"]["df_limit"].as_str().unwrap_or_default();
    println!(
        "{} ledger {}: {} -> {} at {} (map {}); export current {}, superseded {}",
        if ok { "PASS" } else { "FAIL" },
        arch,
        old_value,
        new_value,
        second,
        two["functions"]["df_limit"].as_str().unwrap_or_default(),
        exported["current"],
        exported["superseded"]
    );
    if !ok {
        failures.push(format!("ledger {arch}"));
    }
    failures
}
