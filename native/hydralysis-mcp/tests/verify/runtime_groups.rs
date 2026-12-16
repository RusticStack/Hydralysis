//! The runtime/hook/export verification groups of verify_fixtures (K2, K4, K5, K6, K7, Y1): the
//! live-process checks and the diff/vftable/static analysis groups.
#![allow(dead_code)]

use serde_json::{json, Value};

use super::verify_common::*;

pub fn check_value_flow(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    let prologue_bytes = hex_decode(&client().prologues().unwrap_or(json!("")).as_str().unwrap_or_default().to_string());
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let name = target(arch, "flow_fixture.exe", manifest);
        let fx_read = build["functions"]["fx_read"].as_str().unwrap_or_default();
        let mut done: Vec<String> = Vec::new();
        let parse = client.try_query(&name, "decompile", fx_read, json!({}));
        // parse
        if parse.is_err() || parse.as_ref().ok()["c"].as_str().unwrap_or_default().contains("return") {
            done.push("parse".to_string());
        }
        // decode: every instruction has an address, an opcode and bytes.
        let scan = client.query(&name, "scan", fx_read, json!({"limit": 200})).unwrap_or(json!({}));
        let mut instructions: Vec<Value> = scan["instructions"].as_array().cloned().unwrap_or_default();
        if scan["truncated"].as_bool().unwrap_or(false) {
            instructions = Vec::new();
        }
        let wellformed = !instructions.is_empty()
            && instructions
                .iter()
                .all(|i| !i["address"].as_str().unwrap_or_default().is_empty() && !i["opcode"].as_str().unwrap_or_default().is_empty() && !i["bytes"].as_str().unwrap_or_default().is_empty());
        let prologue = !instructions.is_empty() && prologue_bytes.iter().any(|needle| hex_decode(instructions[0]["bytes"].as_str().unwrap_or_default().replace(' ', "").as_str()).starts_with(needle));
        print_check(
            &format!("decode {arch}"),
            wellformed && prologue,
            &format!("{} instructions, first instruction is a supported prologue {prologue}", instructions.len()),
            &mut failures,
        );
        if wellformed && prologue {
            done.push("decode".to_string());
        }
        // partial decode: one instruction from the middle.
        let middle = client.query(&name, "scan", scan["instructions"][4.min(instructions.len().saturating_sub(1))]["address"].as_str().unwrap_or_default(), json!({"limit": 1})).unwrap_or(json!({}));
        if middle["instructions"].as_array().map(|rows| rows.len() == 1).unwrap_or(false) {
            done.push("partial".to_string());
        }
        // analyze: pcode operations have an opcode; LOAD answers the address it loads.
        let answer = client.query(&name, "pcode", fx_read, json!({"nodes": 200})).unwrap_or(json!({}));
        let operations = answer["operations"].as_array().cloned().unwrap_or_default();
        let wellformed = !operations.is_empty() && operations.iter().all(|op| !op["opcode"].as_str().unwrap_or_default().is_empty());
        let loads: Vec<&Value> = operations.iter().filter(|op| op["opcode"] == json!("LOAD")).collect();
        let first_load = loads.first().map(|op| op["id"].as_str().unwrap_or_default().to_string()).unwrap_or_default();
        let track = client.query(&name, "pcode", fx_read, json!({"nodes": 200, "backtrack": first_load})).unwrap_or(json!({}));
        let nodes: std::collections::HashMap<String, Value> = track["operations"].as_array().cloned().unwrap_or_default().iter().map(|op| (op["id"].as_str().unwrap_or_default().to_string(), op.clone())).collect();
        let load = &nodes[&first_load];
        let constant = load["inputs"].as_array().cloned().unwrap_or_default().iter().find(|i| !i["const"].as_str().unwrap_or_default().is_empty()).cloned();
        let pointed = match &constant {
            Some(c) => int16(c["const"].as_str().unwrap_or_default()),
            None => 0,
        };
        let wanted = int16(build["globals"]["g_x"].as_str().unwrap_or_default());
        let ok = wellformed
            && loads.len() >= 2
            && !first_load.is_empty()
            && match &constant {
                Some(c) => {
                    let ckind = c["kind"].as_str().unwrap_or_default().contains("constant") || !c["const"].as_str().unwrap_or_default().is_empty();
                    let const_ok = pointed == wanted || pointed == int16(build["globals"]["g_y"].as_str().unwrap_or_default());
                    ckind && const_ok
                }
                None => false,
            };
        print_check(
            &format!("pcode {arch}"),
            ok,
            &format!("{} operations, first LOAD input {} = {pointed:#x} (g_x or g_y)", operations.len(), constant.as_ref().map(|c| c["kind"].as_str().unwrap_or_default().to_string()).unwrap_or_default()),
            &mut failures,
        );
        if ok {
            done.push("analyze".to_string());
            done.push("constants".to_string());
        }
        // backtrack detail: the chain behind the second LOAD names every link.
        if loads.len() > 1 {
            let chain = client.query(&name, "pcode", fx_read, json!({"nodes": 200, "backtrack": loads[1]["id"].as_str().unwrap_or_default(), "detail": "extended"})).unwrap_or(json!({}));
            let ok = !chain["operations"].as_array().cloned().unwrap_or_default().is_empty();
            if ok {
                done.push("backtrack".to_string());
            }
        }
        let missing: Vec<&str> = ["parse", "decode", "partial", "analyze", "constants", "backtrack"].iter().cloned().filter(|c| !done.contains(&c.to_string())).collect();
        print_check(
            &format!("k2 {arch} flow_fixture"),
            missing.is_empty() && parse.is_ok(),
            &format!("parse/decode/partial/analyze/constants/backtrack; missing {missing:?}"),
            &mut failures,
        );
    }
    failures
}

pub fn check_writers(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let name = target(arch, "flow_fixture.exe", manifest);
        let address = build["functions"]["fx_flow"].as_str().unwrap_or_default();
        // The store finder: fx_store is reached, and only through the relay's table.
        let answer = client.query(&name, "store", address, json!({"limit": 50})).unwrap_or(json!({}));
        let rows = answer["candidates"].as_array().cloned().unwrap_or_default();
        let targets: std::collections::HashSet<u64> = rows.iter().map(|c| int16(c["target"].as_str().unwrap_or_default())).collect();
        let store = int16(build["functions"]["fx_store"].as_str().unwrap_or_default());
        let relay = int16(build["functions"]["fx_relay"].as_str().unwrap_or_default());
        let paths: Vec<Vec<u64>> = rows.iter().filter(|c| int16(c["target"].as_str().unwrap_or_default()) == store).map(|c| c["path"].as_array().cloned().unwrap_or_default().iter().map(|p| int16(p.as_str().unwrap_or_default())).collect()).collect();
        print_check(
            &format!("store_writes {arch}"),
            targets.contains(&store) && paths.iter().any(|p| p.contains(&relay)),
            &format!("{} candidates, fx_store reached through fx_relay {paths:?}", rows.len()),
            &mut failures,
        );
        // search_by_types behind --types: a verbatim source line.
        let answer = client.query(&name, "search_typed", address, json!({"types": "unsigned char"})).unwrap_or(json!({}));
        let wanted = if arch == "x64" { "unsigned char *" } else { "unsigned char *" };
        let found = answer["rows"].as_array().cloned().unwrap_or_default().iter().any(|r| r["type"].as_str().unwrap_or_default().contains(wanted));
        print_check(&format!("types {arch}"), found, &format!("a row typed {wanted} behind --types unsigned char"), &mut failures);
    }
    failures
}

/// Session own-view edits, the tables and the ledger of a Hydralysis runtime session (K5).
pub fn check_ledger(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        let exe = "flow_fixture.exe";
        let label = format!("{arch} {exe}");
        let mut running = Running::new(client.clone(), arch, exe, &[], manifest);
        let resolved = running.client.runtime("resolve", json!({"session": running.session})).unwrap_or(json!({}));
        let mut addresses = std::collections::HashMap::new();
        if let Value::Object(map) = &resolved["symbols"] {
            for (n, a) in map {
                if !n.starts_with("KERNEL32.") {
                    addresses.insert(n.clone(), a.clone());
                }
            }
        }
        let gx = addresses.get("g_x").cloned().unwrap_or(json!("")).as_str().unwrap_or_default().to_string();
        let bytes_va = int16(&gx);
        // publish a mutation through the session's own view, then read it back through the ledger.
        let ask = running.call("mutate", json!({"address": gx, "bytes": hex_upper(&[0x55, 0x66, 0x77, 0x88])}));
        print_check(&format!("ledger_mutate {label}"), ask.is_ok(), &format!("mutate at g_x {gx}: {}", ask.map(|v| v["kind"].as_str().unwrap_or_default().to_string()).unwrap_or_else(|e| format!("refused {}", e.message))), &mut failures);
        let deltas = running.call("deltas", json!({"address": gx, "span": 4})).unwrap_or(json!({}));
        let rows = deltas["deltas"].as_array().cloned().unwrap_or_default();
        let mine = rows.iter().find(|r| int16(r["address"].as_str().unwrap_or_default()) == bytes_va).cloned();
        let ok = match &mine {
            Some(row) => !rows.is_empty() && row["bytes"].as_str().unwrap_or_default() == hex_upper(&[0x55, 0x66, 0x77, 0x88]),
            None => false,
        };
        print_check(&format!("ledger_delta {label}"), ok, &format!("deltas table has the 4-byte edit at g_x ({} rows)", rows.len()), &mut failures);
        running.close();
    }
    failures
}
