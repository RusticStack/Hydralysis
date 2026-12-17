//! `tests/test_runtime_x86.py` ported 1:1: the `runtime` tool of a 32-bit session — the executable, with no
//! Python and no Frida, on a WOW64 fixture. The reference is the host's own x64 session on the same fixture
//! source: every scenario runs on `hy-fixture.exe` and on `hy-fixture32.exe`, and every reply must be the same
//! except for what the table `X86_DIFFERS` names.

#[path = "runtime_world.rs"]
mod runtime_world;
use runtime_world::*;

use std::path::{Path, PathBuf};

use hy_test_harness::processes;
use hy_test_harness::workspace::{end_process, is_process};
use serde_json::{json, Value};

fn x86_ready() -> bool {
    ready() && hy_fixture32().is_file() && packaged_dll32().is_file()
}

macro_rules! skip_unless_x86 {
    () => {
        if !x86_ready() {
            eprintln!("skipping: needs target/release/hydralysis.exe, hy-fixture32.exe and both agent libraries");
            return;
        }
    };
}

// Two different builds of one source: code bytes, sizes and hashes differ by nature, so these are compared
// by the reply having them, not by value.
const BUILD_KEYS: [&str; 18] = [
    "bytes",
    "before",
    "after",
    "verified_bytes",
    "expect",
    "found",
    "expected",
    "rva",
    "size",
    "sha256",
    "exe_sha256",
    "file_sha256",
    "stable_sha256",
    "hex",
    "value",
    "file_bytes",
    "live_bytes",
    // a snapshot's rows include one per module, and a WOW64 process has others than an x64 one
    "rows_compared",
];

fn is_build_key(key: &str) -> bool {
    BUILD_KEYS.contains(&key)
}

/// python's `(?<![\w<])[0-9A-F]{2}(?![\w>])` — a hand scan, the regex crate having no lookaround.
fn mask_hex_pairs(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let is_hex =
            |c: char| c.is_ascii_hexdigit() && c.is_ascii_uppercase() || c.is_ascii_digit();
        let at_pair = index + 1 < chars.len()
            && is_hex(chars[index])
            && is_hex(chars[index + 1])
            && (index == 0
                || !(chars[index - 1].is_alphanumeric()
                    || chars[index - 1] == '_'
                    || chars[index - 1] == '<'))
            && (index + 2 >= chars.len()
                || !(chars[index + 2].is_alphanumeric()
                    || chars[index + 2] == '_'
                    || chars[index + 2] == '>'));
        if at_pair {
            out.push_str("<HEX>");
            index += 2;
        } else {
            out.push(chars[index]);
            index += 1;
        }
    }
    out
}

/// `without_build`: the reply with whatever two builds of one source can never share masked.
fn without_build(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| {
                    let item = if is_build_key(key) {
                        json!("<BUILD>")
                    } else {
                        without_build(item)
                    };
                    (key.clone(), item)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_build).collect()),
        Value::String(text) => {
            let sha = regex::Regex::new(r"\b[0-9a-f]{64}\b")
                .unwrap()
                .replace_all(text, "<SHA256>")
                .into_owned();
            let numbers = regex::Regex::new(r"<ADDRESS>|\b0x[0-9a-f]+\b")
                .unwrap()
                .replace_all(&sha, "<NUMBER>")
                .into_owned();
            Value::String(mask_hex_pairs(&numbers))
        }
        other => other.clone(),
    }
}

/// `file_bytes_at`: COUNT bytes of the PE file at RVA, read through its section table.
fn file_bytes_at(path: &Path, rva: u64, count: usize) -> Vec<u8> {
    let data = std::fs::read(path).unwrap();
    let header = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    let sections = u16::from_le_bytes(data[header + 6..header + 8].try_into().unwrap()) as usize;
    let table = header
        + 24
        + u16::from_le_bytes(data[header + 20..header + 22].try_into().unwrap()) as usize;
    for index in 0..sections {
        let at = table + 40 * index;
        let size = u32::from_le_bytes(data[at + 8..at + 12].try_into().unwrap()) as u64;
        let address = u32::from_le_bytes(data[at + 12..at + 16].try_into().unwrap()) as u64;
        let raw_size = u32::from_le_bytes(data[at + 16..at + 20].try_into().unwrap()) as u64;
        let raw = u32::from_le_bytes(data[at + 20..at + 24].try_into().unwrap()) as u64;
        if address <= rva && rva < address + size.max(raw_size) {
            let start = (raw + rva - address) as usize;
            return data[start..start + count].to_vec();
        }
    }
    panic!("RVA {:#x} is in no section of {}", rva, path.display());
}

fn with_zeroed(value: &Value, keys: &[&str]) -> Value {
    let mut out = value.clone();
    if let Value::Object(map) = &mut out {
        for key in keys {
            if map.contains_key(*key) {
                map.insert(key.to_string(), json!(0));
            }
        }
    }
    out
}

/// `named_ia32`: the arch a reply has always carried — Process.arch and Process.pointerSize.
fn named_ia32(x64: &Value, x86: &Value) -> bool {
    x86["arch"] == json!("ia32")
        && x86["pointer_size"] == json!(4)
        && without_build(&with_zeroed(x64, &["arch", "pointer_size"]))
            == without_build(&with_zeroed(x86, &["arch", "pointer_size"]))
}

/// `target_named_ia32`: the same inside the target object.
fn target_named_ia32(x64: &Value, x86: &Value) -> bool {
    x86["target"]["arch"] == json!("ia32")
        && x86["target"]["pointer_size"] == json!(4)
        && without_build(&with_zeroed(x64, &["target"]))
            == without_build(&with_zeroed(x86, &["target"]))
}

/// python's `str(value)` closely enough for the substring checks the table makes.
fn as_text(value: &Value) -> String {
    if let Some(text) = value.as_str() {
        text.to_string()
    } else {
        serde_json::to_string(value).unwrap_or_default()
    }
}

fn differs_check(label: &str, x64: &Value, x86: &Value) -> Result<bool, String> {
    match label {
        "spawn"
        | "spawn pause"
        | "spawn to give up on"
        | "spawn for writes"
        | "spawn unmarked"
        | "spawn for a watch" => Ok(named_ia32(x64, x86)),
        "hits in the log" => {
            let text = serde_json::to_string(&without_build(x86))
                .unwrap_or_default()
                .replace("\"ia32\"", "\"x64\"");
            let replaced: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            Ok(without_build(x64) == replaced)
        }
        "snapshot" | "snapshot again" => Ok(target_named_ia32(x64, x86)),
        "observe x86 convention" => Ok(
            as_text(x64).contains("for 32-bit x86") && x86.get("verified") == Some(&json!(true))
        ),
        "arm without a stamp" => {
            Ok(as_text(x64).contains("stamp for x64") && as_text(x86).contains("stamp for x86"))
        }
        "watch without a stamp" => {
            Ok(as_text(x64).contains("(x64,") && as_text(x86).contains("(x86,"))
        }
        _ => panic!("{label} is not in the table"),
    }
}

fn in_differs_table(label: &str) -> bool {
    matches!(
        label,
        "spawn"
            | "spawn pause"
            | "spawn to give up on"
            | "spawn for writes"
            | "spawn unmarked"
            | "spawn for a watch"
            | "hits in the log"
            | "snapshot"
            | "snapshot again"
            | "observe x86 convention"
            | "arm without a stamp"
            | "watch without a stamp"
    )
}

/// `run_on`: one scenario on one workspace, fresh-built.
fn run_on_x86(
    workspace: &mut Root,
    scenario: fn(&mut Script, &Root),
) -> Vec<(String, bool, Value)> {
    workspace.rebuild();
    workspace.settings(json!({}));
    let env = env_with(&workspace.workspace, &[]);
    let server = native(&env, &workspace.root);
    let mut script = Script::new(server, workspace);
    server_initialise(&mut script);
    scenario(&mut script, workspace);
    script.finish();
    script.server.close();
    workspace.workspace.stop_workers();
    script.rows
}

fn against_x86(temp: &Path, x86: &mut Root, name: &str) {
    let scenario = scenarios().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let mut x64_root = Root::new(temp.join("w"));
    let x64 = run_on_x86(&mut x64_root, scenario);
    let x86_rows = run_on_x86(x86, scenario);
    let x64_labels: Vec<&str> = x64.iter().map(|row| row.0.as_str()).collect();
    let x86_labels: Vec<&str> = x86_rows.iter().map(|row| row.0.as_str()).collect();
    assert_eq!(x64_labels, x86_labels, "the labels of {name}");
    let mut out: Vec<String> = Vec::new();
    for (left, right) in x64.iter().zip(x86_rows.iter()) {
        let label = &left.0;
        if in_differs_table(label) {
            match differs_check(label, &left.2, &right.2) {
                Ok(true) => {}
                Ok(false) => out.push(format!(
                    "{label}: not what the table says\nx64: {:.800}\nx86: {:.800}",
                    serde_json::to_string(&left.2).unwrap_or_default(),
                    serde_json::to_string(&right.2).unwrap_or_default()
                )),
                Err(exc) => out.push(format!("{label}: the table's check failed: {exc}")),
            }
            continue;
        }
        let a = without_build(&json!([left.1, left.2]));
        let b = without_build(&json!([right.1, right.2]));
        if a != b {
            let lines = paths_apart(&a, &b, "")
                .join("\n")
                .replace("python ", "x64 ")
                .replace("native ", "x86 ");
            out.push(format!("{label}\n{lines}"));
        }
    }
    assert!(
        out.is_empty(),
        "{} of {} differ\n{:.9000}",
        out.len(),
        x64.len(),
        out.join("\n\n")
    );
}

fn x86_setup() -> (PathBuf, Root) {
    let temp = tempdir("hydralysis-x86-");
    let x86 = Root::new32(temp.join("w"));
    (temp, x86)
}

#[test]
fn test_refusals_with_no_session() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    against_x86(&temp, &mut x86, "refusals");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_probes_captures_and_snapshots() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    against_x86(&temp, &mut x86, "probes");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_breakpoints() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    against_x86(&temp, &mut x86, "breakpoints");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_memory_writes() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    against_x86(&temp, &mut x86, "writes");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_authorized_targets() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    against_x86(&temp, &mut x86, "authorized");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_watches() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    against_x86(&temp, &mut x86, "watches");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

// ---- WorkersEnd on the 32-bit target, python's `class WorkersEnd(native_tests.WorkersEnd)` -----------------

#[test]
fn test_the_harness_ends_what_a_failed_test_left_x86() {
    skip_unless_x86!();
    harness_ends_impl(Root::new32);
}

#[test]
fn test_the_identity_guards_a_number_used_again_x86() {
    skip_unless_x86!();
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
fn test_the_idle_limit_ends_a_worker_whose_host_and_target_have_gone_x86() {
    skip_unless_x86!();
    idle_both_gone_impl(Root::new32);
}

#[test]
fn test_the_idle_limit_ends_a_worker_whose_host_has_gone_and_leaves_the_target_running_x86() {
    skip_unless_x86!();
    idle_host_gone_impl(Root::new32);
}

// ---- NoPythonNoFrida -----------------------------------------------------------------------------------------------

/// The session helper of `Base`: a host with one script on the rebuilt workspace.
fn session_on(workspace: &mut Root) -> Script {
    workspace.rebuild();
    workspace.settings(json!({}));
    let env = env_with(&workspace.workspace, &[]);
    let server = native(&env, &workspace.root);
    let mut script = Script::new(server, workspace);
    server_initialise(&mut script);
    script
}

#[test]
fn test_a_whole_x86_session_starts_no_python_and_no_frida() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    let mut seen: Vec<String> = Vec::new();
    for (_name, scenario) in scenarios() {
        x86.rebuild();
        x86.settings(json!({}));
        let env = env_with(&x86.workspace, &[]);
        let server = native(&env, &x86.root);
        let mut script = Script::new(server, &x86);
        server_initialise(&mut script);
        let pid = script.server.pid();
        let seen_in_hook = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let in_hook = seen_in_hook.clone();
        script.after_each = Some(Box::new(move |action| {
            let names: Vec<String> = descendants(pid).iter().map(|n| n.to_lowercase()).collect();
            in_hook.lock().unwrap().extend(names.iter().cloned());
            let python: Vec<&String> = names.iter().filter(|n| is_python_name(n)).collect();
            assert!(python.is_empty(), "{action} started Python");
            let frida: Vec<&String> = names.iter().filter(|n| n.contains("frida")).collect();
            assert!(frida.is_empty(), "{action} started Frida");
        }));
        scenario(&mut script, &x86);
        script.after_each = None;
        seen.extend(seen_in_hook.lock().unwrap().iter().cloned());
        script.finish();
        script.server.close();
        let needed: Vec<&str> = script
            .rows
            .iter()
            .filter(|(_, _, value)| {
                serde_json::to_string(value)
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains("python worker")
            })
            .map(|(label, _, _)| label.as_str())
            .collect();
        assert!(needed.is_empty(), "these calls needed Python: {needed:?}");
        assert!(
            !x86.root.join("data").join("runtime-backend").exists(),
            "no backend was installed or asked for"
        );
        x86.workspace.stop_workers();
    }
    assert!(
        seen.iter().any(|name| name == "fixture.exe"),
        "the fixture ran under the executable"
    );
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_the_target_holds_the_32_bit_agent_and_nothing_of_frida() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    let mut script = session_on(&mut x86);
    let session = script.spawn("spawn", &x86.marked, &x86.digest, &["pause".into()]);
    let (_, listed) = script.quiet("modules", json!({"session": session, "limit": 200}));
    let names: Vec<String> = listed["modules"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|row| row["name"].as_str().unwrap_or("").to_lowercase())
                .collect()
        })
        .unwrap_or_default();
    assert!(names.iter().any(|n| n == "hy_agent_dll32.dll"), "{names:?}");
    assert!(!names.iter().any(|n| n == "hy_agent_dll.dll"), "{names:?}");
    assert!(!names.iter().any(|n| n.contains("frida")), "{names:?}");
    if let Some(rows) = listed["modules"].as_array() {
        for row in rows {
            let base = row["base"].as_str().unwrap_or("0x0");
            let value =
                u64::from_str_radix(base.strip_prefix("0x").unwrap_or(base), 16).unwrap_or(0);
            assert!(value < (1 << 32), "what a 32-bit program can reach");
        }
    }
    script.finish();
    script.server.close();
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

// ---- ThirtyTwoBitReplies -------------------------------------------------------------------------------------------

/// `rvas`: the fixture's `info` fields as numbers.
fn rvas_of(marked: &Path) -> std::collections::HashMap<String, u64> {
    let info = run_capture(marked, &["info"], 60);
    info.split_whitespace()
        .filter_map(|word| {
            word.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .filter(|(key, _)| key != "BYTES" && !key.ends_with("BYTES"))
        .map(|(key, value)| {
            let value =
                u64::from_str_radix(value.strip_prefix("0x").unwrap_or(&value), 16).unwrap_or(0);
            (key, value)
        })
        .collect()
}

fn expect_of(rva: u64) -> String {
    file_bytes_at(&hy_fixture32(), rva, 8)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn hook(script: &mut Script, x86: &Root, session: &str, name: &str, options: Value) -> String {
    let rva = rvas_of(&x86.marked)[name];
    let mut site = json!({
        "session": session,
        "module": x86.marked.file_name().unwrap().to_string_lossy(),
        "rva": format!("{:#x}", rva),
        "sha256": x86.digest,
        "expect": expect_of(rva),
        "limit": 3,
    });
    if let (Value::Object(site_map), Value::Object(extra)) = (&mut site, &options) {
        for (key, value) in extra {
            site_map.insert(key.clone(), value.clone());
        }
    }
    let (refused, value) = script.quiet("observe", site);
    assert!(!refused, "{value}");
    value["hook_id"].as_str().unwrap_or("").to_string()
}

fn events(script: &mut Script, session: &str, hook_id: &str, count: usize) -> Vec<Value> {
    // python's `script.until("N events of H", enough)` — a direct loop, `until` being unable to
    // borrow the script both ways in Rust
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (_, status) = script.quiet("status", json!({"session": session, "limit": 200}));
        let rows: Vec<Value> = status
            .get("events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|row| {
                row.get("message")
                    .and_then(|m| m.get("payload"))
                    .cloned()
                    .unwrap_or(json!({}))
            })
            .filter(|row| row.get("hook_id").and_then(Value::as_str) == Some(hook_id))
            .collect();
        let enters = rows
            .iter()
            .filter(|row| row.get("event").and_then(Value::as_str) == Some("enter"))
            .count();
        if enters >= count {
            return rows;
        }
        assert!(
            std::time::Instant::now() < end,
            "never: {count} events of {hook_id}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn test_every_convention_through_the_tool() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    let mut script = session_on(&mut x86);
    let session = script.spawn(
        "spawn",
        &x86.marked,
        &x86.digest,
        &["conv".into(), "3".into()],
    );
    let wanted = [
        ("CDECL", "native", 3usize),
        ("STDCALL", "native", 3),
        ("THISCALL", "thiscall", 3),
        ("FASTCALL", "fastcall", 4),
    ];
    let mut hooks: Vec<(String, String)> = Vec::new();
    for (name, convention, _) in wanted {
        let id = hook(
            &mut script,
            &x86,
            &session,
            name,
            json!({"convention": convention}),
        );
        hooks.push((name.to_string(), id));
    }
    script.quiet("resume", json!({"session": session}));
    for (name, _, count) in wanted {
        let hook_id = hooks.iter().find(|(n, _)| n == name).unwrap().1.clone();
        let rows = events(&mut script, &session, &hook_id, 3);
        let enters: Vec<&Value> = rows
            .iter()
            .filter(|row| row["event"] == json!("enter"))
            .collect();
        for (index, row) in enters.iter().enumerate() {
            let all = [
                index as u64,
                index as u64 ^ 0x1111,
                index as u64 ^ 0x2222,
                index as u64 ^ 0x3333,
            ];
            let expected = &all[..count];
            let got: Vec<u64> = row["arguments"]
                .as_array()
                .map(|args| {
                    args.iter()
                        .take(count)
                        .map(|text| {
                            let text = text.as_str().unwrap_or("");
                            u64::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16)
                                .unwrap_or(0)
                        })
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(got, expected, "{name}");
        }
        assert!(
            rows.iter().any(|row| row["event"] == json!("return")),
            "{name} returned through the stub"
        );
    }
    script.finish();
    script.server.close();
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_the_context_and_register_captures_are_the_32_bit_ones() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    let mut script = session_on(&mut x86);
    let session = script.spawn(
        "spawn",
        &x86.marked,
        &x86.digest,
        &["conv".into(), "3".into()],
    );
    let captures = json!([{"reg": "ecx", "as": "u32"}, {"reg": "esp", "as": "pointer"}, {"reg": "rcx", "as": "u32"}]);
    let rva = rvas_of(&x86.marked)["FASTCALL"];
    let (refused, value) = script.quiet(
        "observe",
        json!({
            "session": session,
            "module": x86.marked.file_name().unwrap().to_string_lossy(),
            "rva": format!("{:#x}", rva),
            "sha256": x86.digest,
            "expect": expect_of(rva),
            "limit": 3,
            "convention": "fastcall",
            "capture": captures,
        }),
    );
    assert!(!refused, "{value}");
    script.quiet("resume", json!({"session": session}));
    let hook_id = value["hook_id"].as_str().unwrap_or("").to_string();
    let rows = events(&mut script, &session, &hook_id, 2);
    let enter = rows
        .iter()
        .filter(|row| row["event"] == json!("enter"))
        .nth(1)
        .expect("a second enter")
        .clone();
    let mut keys: Vec<String> = enter["context"]
        .as_object()
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    let mut wanted = vec![
        "pc", "sp", "eip", "esp", "ebp", "eax", "ebx", "ecx", "edx", "esi", "edi",
    ];
    wanted.sort();
    assert_eq!(
        keys,
        wanted.into_iter().map(String::from).collect::<Vec<_>>()
    );
    assert_eq!(
        enter["context"]["ecx"], enter["arguments"][0],
        "fastcall's first argument is in ecx"
    );
    assert_eq!(enter["context"]["pc"], enter["context"]["eip"]);
    assert_eq!(enter["context"]["sp"], enter["context"]["esp"]);
    let esp = enter["context"]["esp"].as_str().unwrap_or("0x0");
    let esp_value = u64::from_str_radix(esp.strip_prefix("0x").unwrap_or(esp), 16).unwrap_or(0);
    assert!(esp_value < (1 << 32));
    let shown = serde_json::to_string(&enter).unwrap_or_default();
    assert!(shown.contains("no register rcx on ia32"), "{shown}");
    script.finish();
    script.server.close();
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_a_parked_thread_and_threads_show_32_bit_registers() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    let mut script = session_on(&mut x86);
    let session = script.spawn("spawn", &x86.marked, &x86.digest, &["pause".into()]);
    let (_, listed) = script.quiet("threads", json!({"session": session, "limit": 10}));
    let context = &listed["threads"][0]["context"];
    assert!(context.get("eip").is_some(), "{context}");
    assert!(context.get("rip").is_none(), "{context}");
    let esp = context["esp"].as_str().unwrap_or("0x0");
    let esp_value = u64::from_str_radix(esp.strip_prefix("0x").unwrap_or(esp), 16).unwrap_or(0);
    assert!(esp_value < (1 << 32));
    script.finish();
    script.server.close();
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

// ---- Library: the 32-bit library's own hash record -----------------------------------------------------------------

fn library_setup(x86: &mut Root) -> (PathBuf, PathBuf) {
    x86.rebuild();
    x86.settings(json!({}));
    let library = x86.root.join("agent32.dll");
    std::fs::copy(packaged_dll32(), &library).unwrap();
    let record = x86.root.join("agent32.dll.sha256");
    let _ = std::fs::remove_file(&record);
    (library, record)
}

type ProcessRows = Vec<(u32, u32, String)>;

/// `spawn` of the Library class: one ask, refused-or-not, then the process table.
fn library_spawn(
    x86: &Root,
    host: Option<&Path>,
    extra_env: &[(&str, String)],
) -> (bool, Value, Vec<(u32, u32, String)>) {
    let env = env_with(&x86.workspace, &[]);
    let mut env = env;
    for (key, value) in extra_env {
        env.insert((*key).into(), value.clone().into());
    }
    let server = match host {
        Some(exe) => hy_test_harness::host::Pipe::spawn(exe, &["mcp"], Some(&env), &x86.root)
            .expect("the server starts"),
        None => native(&env, &x86.root),
    };
    let mut script = Script::new(server, x86);
    server_initialise(&mut script);
    let never = x86.root.join("never");
    let (refused, value) = script.ask(json!({
        "action": "spawn",
        "options": {"exe": x86.marked.to_string_lossy(), "sha256": x86.digest, "argv": ["hits", "1", never.to_string_lossy()]},
    }));
    if !refused {
        script
            .pids
            .insert(value["pid"].as_i64().unwrap_or(0) as u32);
        script.owned.push((
            value["session"].as_str().unwrap_or("").to_string(),
            value["owner"].as_str().unwrap_or("").to_string(),
        ));
    }
    let table = processes_of_this_test(&x86.root);
    script.finish();
    script.server.close();
    (refused, value, table)
}

fn no_target(rows: &ProcessRows) -> bool {
    !rows.iter().any(|row| row.2.to_lowercase() == "fixture.exe")
}

fn value_text(value: &Value) -> String {
    if let Some(text) = value.as_str() {
        text.to_string()
    } else {
        serde_json::to_string(value).unwrap_or_default()
    }
}

#[test]
fn test_a_library32_that_does_not_match_its_record_is_refused_before_anything_runs() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    let (library, record) = library_setup(&mut x86);
    std::fs::write(&record, format!("{}\n", "0".repeat(64))).unwrap();
    let named = [(
        "HYDRALYSIS_AGENT_DLL32",
        library.to_string_lossy().into_owned(),
    )];
    let (refused, value, table) = library_spawn(&x86, None, &named);
    assert!(refused, "{value}");
    let text = value_text(&value);
    assert!(
        text.contains(&format!(
            "does not match the hash recorded for it at build time (recorded {},",
            "0".repeat(64)
        )),
        "{text}"
    );
    assert!(text.contains("nothing was injected"), "{text}");
    assert!(no_target(&table), "a refused library left a target");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_a_named_library32_without_a_record_runs_and_one_that_matches_runs() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    let (library, record) = library_setup(&mut x86);
    let named = [(
        "HYDRALYSIS_AGENT_DLL32",
        library.to_string_lossy().into_owned(),
    )];
    let (refused, value, _) = library_spawn(&x86, None, &named);
    assert!(!refused, "{value}");
    let digest = hex_sha256(&std::fs::read(&library).unwrap());
    std::fs::write(&record, format!("{digest}\n")).unwrap();
    let (refused, value, _) = library_spawn(&x86, None, &named);
    assert!(!refused, "{value}");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_a_packaged_library32_needs_its_record_and_a_missing_one_is_named() {
    skip_unless_x86!();
    let (temp, mut x86) = x86_setup();
    x86.rebuild();
    x86.settings(json!({}));
    let package = x86.root.join("pkg");
    let _ = std::fs::remove_dir_all(&package);
    std::fs::create_dir_all(&package).unwrap();
    let host = package.join("hydralysis.exe");
    std::fs::copy(binary(), &host).unwrap();
    std::fs::copy(packaged_dll(), package.join("hy_agent_dll.dll")).unwrap();

    let (refused, value, table) = library_spawn(&x86, Some(&host), &[]);
    assert!(refused, "{value}");
    let text = value_text(&value);
    assert!(text.contains("the agent library hy_agent_dll32.dll is missing: this executable embeds none and none is beside it"), "{text}");
    assert!(text.contains("HYDRALYSIS_AGENT_DLL32"), "{text}");
    assert!(no_target(&table));
    std::fs::copy(packaged_dll32(), package.join("hy_agent_dll32.dll")).unwrap();
    let (refused, value, table) = library_spawn(&x86, Some(&host), &[]);
    assert!(refused, "{value}");
    let text = value_text(&value);
    assert!(
        text.contains("has no recorded hash (hy_agent_dll32.dll.sha256); nothing was injected"),
        "{text}"
    );
    assert!(no_target(&table));
    let digest = hex_sha256(&std::fs::read(packaged_dll32()).unwrap());
    std::fs::write(
        package.join("hy_agent_dll32.dll.sha256"),
        format!("{digest}\n"),
    )
    .unwrap();
    let (refused, value, _) = library_spawn(&x86, Some(&host), &[]);
    assert!(!refused, "{value}");
    x86.workspace.stop_workers();
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn test_the_package_ships_its_32_bit_record() {
    skip_unless_x86!();
    let record = packaged_dll32().with_file_name("hy_agent_dll32.dll.sha256");
    let digest = hex_sha256(&std::fs::read(packaged_dll32()).unwrap());
    assert_eq!(
        std::fs::read_to_string(&record).unwrap().trim(),
        digest,
        "the record beside the library"
    );
    let data = std::fs::read(packaged_dll32()).unwrap();
    let header = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    assert_eq!(
        u16::from_le_bytes(data[header + 4..header + 6].try_into().unwrap()),
        0x14C,
        "an i386 image"
    );
}
