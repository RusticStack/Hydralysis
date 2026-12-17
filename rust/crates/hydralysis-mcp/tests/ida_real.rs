//! The `ida` tool on an installed IDA Pro 9, with nothing configured. CI has no IDA: set `HY_IDA_REAL=1` to run it.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

fn skip() -> bool {
    let skipped = std::env::var("HY_IDA_REAL").as_deref() != Ok("1");
    if skipped {
        eprintln!("SKIPPED: needs an installed IDA Pro 9; set HY_IDA_REAL=1");
    }
    skipped
}

/// One `hydralysis call ida` in its own process, so that everything it shows was saved by the one before.
fn ida(root: &Path, args: &Value) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_hydralysis"))
        .args(["call", "ida", "--args", &args.to_string()])
        .env("HYDRALYSIS_ROOT", root)
        .env("IDADIR", "")
        .output()
        .expect("the executable runs");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let reply: Value = serde_json::from_str(&text).unwrap_or_else(|_| panic!("{args}: {text} {}", String::from_utf8_lossy(&output.stderr)));
    assert_eq!(reply["ok"], json!(true), "{args}: {reply}");
    reply["result"].clone()
}

fn windows(folder: &str) -> PathBuf {
    Path::new(&std::env::var_os("SystemRoot").expect("Windows")).join(folder).join("where.exe")
}

fn a_session_on(program: &Path, bits: u64) {
    // IDA and the shell both have to cope with a space in the path
    let root = std::env::temp_dir().join(format!("hydralysis ida {bits} {}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    // a copy: where.exe of the system folder must not get a database beside it
    let exe = root.join("where.exe");
    std::fs::copy(program, &exe).unwrap();
    let ask = |action: &str, more: Value| {
        let mut args = json!({"action": action, "exe": exe.to_string_lossy()});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        ida(&root, &args)
    };

    let opened = ask("open", json!({}));
    assert_eq!((opened["state"].clone(), opened["bits"].clone()), (json!("ready"), json!(bits)), "{opened}");
    let functions = ask("functions", json!({"limit": 200}));
    let rows = functions["functions"].as_array().unwrap();
    assert!(rows.len() > 20, "{functions}");
    let image = hy_pe::Image::open(&exe).unwrap();
    for row in rows {
        let rva = i64::from_str_radix(row["rva"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let shown = row["prologue_hex"].as_str().unwrap();
        let bytes: String =
            image.read_rva(rva, i64::try_from(shown.len() / 2).unwrap()).unwrap().iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(bytes, shown, "{row}");
    }

    let row = rows.iter().find(|row| row["size"].as_u64() > Some(64) && row["thunk"] == json!(false)).expect("a real function");
    let address = format!("rva:{}", row["rva"].as_str().unwrap());
    let code = ask("decompile", json!({"address": address}));
    assert!(code["pseudocode"].as_str().unwrap().contains('{'), "{code}");
    assert!(!ask("disasm", json!({"address": address, "count": 5}))["instructions"].as_array().unwrap().is_empty());

    let rename = format!("import idc, ida_nalt\nidc.set_name(ida_nalt.get_imagebase() + {}, 'hy_renamed')", row["rva"].as_str().unwrap());
    let name = || ask("decompile", json!({"address": address}))["name"].clone();
    ask("script", json!({"code": rename.replace("idc.set_name", "getattr(idc, 'set' + '_name')")}));
    assert_eq!(name(), row["name"], "a script changes nothing unless told to");
    ask("script", json!({"code": rename, "readonly": false}));
    assert_eq!(name(), json!("hy_renamed"), "a change is saved, and no cached answer hides it");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_session_on_a_64_bit_program() {
    if !skip() {
        a_session_on(&windows("System32"), 64);
    }
}

#[test]
fn a_session_on_a_32_bit_program() {
    if !skip() {
        a_session_on(&windows("SysWOW64"), 32);
    }
}
