//! From a verified profile to the probe specs the runtime worker arms (`capture start` with `trace.probes`): the verified
//! hooks, and only those, as plain data.

use super::Profile;
use crate::pyfmt::{IntParse, parse_int_radix};
use crate::pyvalue::{truthy, truthy_opt};
use hy_query::prologue::parse_expect;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

fn severity(fault: &Value) -> i32 {
    match fault.as_str() {
        Some("fatal") => 1,
        Some("freezes") => 2,
        _ => 0,
    }
}

/// The most restrictive policy among the enabled hooks and the host default (freezes > fatal > tolerant).
pub fn host_fault_policy(profile: &Profile, enabled: &[Value]) -> String {
    let mut chosen = &profile.data["host"]["fault_policy"];
    for hook in enabled {
        if severity(&hook["fault"]) > severity(chosen) {
            chosen = &hook["fault"];
        }
    }
    chosen.as_str().unwrap_or_default().to_owned()
}

/// One spec per verified hook, in profile order.
pub fn probe_specs(profile: &Profile, verification: &Value) -> Vec<Value> {
    let rows = verification["hooks"].as_array().map_or(&[][..], Vec::as_slice);
    let verified: HashMap<&str, &Value> =
        rows.iter().filter(|row| row["status"] == "verified").filter_map(|row| Some((row["hook"].as_str()?, row))).collect();
    let hooks = profile.data["hooks"].as_array().map_or(&[][..], Vec::as_slice);
    let mut specs = Vec::new();
    for hook in hooks {
        let Some(row) = hook["id"].as_str().and_then(|id| verified.get(id)) else {
            continue;
        };
        let text = row["rva"].as_str().unwrap_or_default();
        let located = match parse_int_radix(text.strip_prefix("rva:").unwrap_or(text), 16) {
            IntParse::Value(number) => number,
            IntParse::Invalid | IntParse::NotAscii => 0,
        };
        let site = located + i128::from(hook["prologue_offset"].as_i64().unwrap_or(0));
        let prologues = hook["prologue"].as_array().map_or(&[][..], Vec::as_slice);
        let longest = prologues.iter().filter_map(|text| parse_expect(text.as_str()?).ok()).map(|pattern| pattern.len()).max().unwrap_or(0);
        let constants = hook.get("const").filter(|value| truthy(value)).cloned().unwrap_or_else(|| json!({}));
        let mut spec = Map::new();
        spec.insert("name".into(), hook["id"].clone());
        spec.insert("hook".into(), hook["id"].clone());
        spec.insert("event".into(), hook["event"].clone());
        spec.insert("module".into(), hook["module"].clone());
        spec.insert("rva".into(), json!(format!("{site:#x}")));
        spec.insert("sha256".into(), row["image_sha256"].clone());
        spec.insert("expect_len".into(), json!(longest.clamp(8, 64)));
        spec.insert("nargs".into(), hook["nargs"].clone());
        spec.insert("with_leave".into(), hook["with_leave"].clone());
        spec.insert("stack".into(), hook["stack"].clone());
        spec.insert("required".into(), hook["required"].clone());
        spec.insert("fields".into(), hook["fields"].clone());
        spec.insert("const".into(), constants);
        let buf = &hook["buf"];
        if truthy(buf) {
            spec.insert(
                "buf".into(),
                json!({"ptr_arg": buf["arg"], "len_arg": buf["len_arg"], "wide": buf["wide"], "cstr": truthy_opt(buf.get("cstr")),
                       "fixed": buf["fixed"], "max": buf["max"]}),
            );
        }
        specs.push(Value::Object(spec));
    }
    specs
}
