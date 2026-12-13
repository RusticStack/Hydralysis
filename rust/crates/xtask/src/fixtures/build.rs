//! MSVC verification & semantic-trace fixture builder and linker-map parser.
//!
//! Ported from `tests/fixtures/build_fixtures.py`.

use crate::fixtures::to_json_indent1;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildRow {
    pub output: &'static str,
    pub source: &'static str,
    pub extra: &'static [&'static str],
}

pub const BUILDS: &[BuildRow] = &[
    BuildRow { output: "flow_fixture.exe", source: "flow_fixture.c", extra: &[] },
    BuildRow { output: "vcall_fixture.exe", source: "vcall_fixture.cpp", extra: &["/EHsc", "/GR"] },
    BuildRow { output: "diff1.exe", source: "diff_fixture.c", extra: &[] },
    BuildRow { output: "diff2.exe", source: "diff_fixture.c", extra: &["/DV2"] },
    BuildRow { output: "runtime_fixture.exe", source: "runtime_fixture.c", extra: &[] },
];

pub const TRACE_BUILDS: &[BuildRow] = &[
    BuildRow { output: "trace_app.exe", source: "trace_app.c", extra: &[] },
    BuildRow { output: "trace_plugin_1.dll", source: "trace_plugin.c", extra: &["/DPLUGIN_ID=1"] },
    BuildRow { output: "trace_plugin_2.dll", source: "trace_plugin.c", extra: &["/DPLUGIN_ID=2"] },
    BuildRow { output: "interleave.exe", source: "interleave.c", extra: &[] },
    BuildRow { output: "interleave_mod.dll", source: "interleave_mod.c", extra: &[] },
    BuildRow { output: "layouts.exe", source: "layouts.c", extra: &[] },
    BuildRow { output: "frameloop.exe", source: "frameloop.c", extra: &[] },
    BuildRow { output: "veh_freeze.exe", source: "veh_freeze.c", extra: &[] },
    BuildRow { output: "replica_a.exe", source: "replica_a.c", extra: &[] },
    BuildRow { output: "replica_b.exe", source: "replica_b.c", extra: &[] },
    BuildRow { output: "fnv_names.exe", source: "fnv_names.c", extra: &[] },
    BuildRow { output: "minivm.exe", source: "minivm.c", extra: &[] },
    BuildRow { output: "persist.exe", source: "persist.c", extra: &[] },
    BuildRow { output: "deadlock.exe", source: "deadlock.c", extra: &[] },
    BuildRow { output: "ioctl_client.exe", source: "ioctl_client.c", extra: &[] },
    BuildRow { output: "field_writers.exe", source: "field_writers.c", extra: &[] },
];

pub const TRACE_GROUPS: &[(&str, &[&str])] = &[
    ("trace_app", &["trace_app.exe", "trace_plugin_1.dll", "trace_plugin_2.dll"]),
    ("interleave", &["interleave.exe", "interleave_mod.dll"]),
    ("layouts", &["layouts.exe"]),
    ("frameloop", &["frameloop.exe"]),
    ("veh_freeze", &["veh_freeze.exe"]),
    ("replica", &["replica_a.exe", "replica_b.exe"]),
    ("fnv_names", &["fnv_names.exe"]),
    ("minivm", &["minivm.exe"]),
    ("persist", &["persist.exe"]),
    ("deadlock", &["deadlock.exe"]),
    ("ioctl_client", &["ioctl_client.exe"]),
    ("field_writers", &["field_writers.exe"]),
    ("vcall_fixture", &["vcall_fixture.exe"]),
    ("diff_fixture", &["diff1.exe", "diff2.exe"]),
];

pub const ARCHES: &[(&str, &str)] = &[("x64", "x64"), ("x86", "x86")];

pub fn select(names: Option<&[String]>, table: &[BuildRow]) -> Vec<BuildRow> {
    let Some(names) = names else {
        return table.to_vec();
    };
    let mut wanted: HashSet<&str> = HashSet::new();
    for name in names {
        if let Some((_, outputs)) = TRACE_GROUPS.iter().find(|(group, _)| *group == name.as_str()) {
            wanted.extend(outputs.iter().copied());
        } else {
            wanted.insert(name.as_str());
        }
    }
    table.iter().copied().filter(|row| wanted.contains(row.output)).collect()
}

/// Parses `fx_`/`df_`/`rustic_` function VAs and `g_`/vftable data VAs from an MSVC linker `.map` file.
pub fn parse_map_symbols(map_text: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let symbol_re = Regex::new(r"(?i)^\s*\d{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16})\s+(f\s)?").expect("valid symbol regex");
    let stdcall_re = Regex::new(r"@\d+$").expect("valid stdcall regex");
    let mangled_data_re = Regex::new(r"^\?(g_\w+)@@3.*$").expect("valid mangled data regex");
    let vftable_re = Regex::new(r"^\?\?_7(\w+)@@6B@$").expect("valid vftable regex");
    let virtual_re = Regex::new(r"^\?(\w+)@(\w+)@@U.*$").expect("valid virtual method regex");
    let direct_re = Regex::new(r"^\?(\w+)@(\w+)@@Q.*$").expect("valid direct method regex");

    let mut functions = BTreeMap::new();
    let mut data = BTreeMap::new();

    for line in map_text.lines() {
        let Some(caps) = symbol_re.captures(line) else {
            continue;
        };
        let raw_name = &caps[1];
        let Ok(va) = u64::from_str_radix(&caps[2], 16) else {
            continue;
        };
        let hex_va = format!("0x{va:x}");
        let is_func = caps.get(3).is_some();

        let mut name = raw_name.trim_start_matches('_').to_owned();
        if name.starts_with("fx_") || name.starts_with("df_") || name.starts_with("rustic_") {
            name = stdcall_re.replace(&name, "").into_owned();
        }
        if is_func && (name.starts_with("fx_") || name.starts_with("df_") || name.starts_with("rustic_")) {
            functions.insert(name, hex_va.clone());
        } else if !is_func && name.starts_with("g_") {
            data.insert(name, hex_va.clone());
        }

        if let Some(m) = mangled_data_re.captures(raw_name)
            && !is_func
        {
            data.insert(m[1].to_owned(), hex_va.clone());
        }
        if let Some(m) = vftable_re.captures(raw_name) {
            data.insert(format!("{}::vftable", &m[1]), hex_va);
        } else if let Some(m) = virtual_re.captures(raw_name)
            && is_func
        {
            functions.insert(format!("{}::{}", &m[2], &m[1]), hex_va);
        } else if let Some(m) = direct_re.captures(raw_name)
            && is_func
        {
            functions.insert(format!("{}::{}!direct", &m[2], &m[1]), hex_va);
        }
    }

    (functions, data)
}

pub fn compile_line(row: BuildRow, fixtures_dir: &Path, target: &Path) -> String {
    let mut flags: Vec<&str> = Vec::new();
    if row.output.ends_with(".dll") {
        flags.push("/LD");
    }
    flags.extend_from_slice(row.extra);
    let stem = row.output.rsplit_once('.').map_or(row.output, |(s, _)| s);
    format!(
        "cl /nologo /Brepro /O2 /GS- /MT {} \"{}\" /Fe:\"{}\" /Fo:\"{}\\{stem}.obj\" \
         /link /Brepro /INCREMENTAL:NO /MAP:\"{}\" /DEBUG:NONE",
        flags.join(" "),
        fixtures_dir.join(row.source).display(),
        target.join(row.output).display(),
        target.display(),
        target.join(format!("{stem}.map")).display(),
    )
}

fn vcvars() -> Result<PathBuf, String> {
    let vswhere = Path::new("C:/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe");
    let output = Command::new(vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("cannot run {}: {error}", vswhere.display()))?;
    if !output.status.success() {
        return Err(format!("vswhere failed: {}", output.status));
    }
    let found = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if found.is_empty() {
        return Err("no MSVC build tools found (vswhere)".into());
    }
    Ok(PathBuf::from(found).join("VC/Auxiliary/Build/vcvarsall.bat"))
}

fn build_rows(fixtures_dir: &Path, root: &Path, rows: &[BuildRow], arches: &[(&str, &str)]) -> Result<Value, String> {
    let script = vcvars()?;
    let mut manifest = Map::new();
    for &(arch, host) in arches {
        let target = root.join(arch);
        std::fs::create_dir_all(&target).map_err(|error| format!("cannot create {}: {error}", target.display()))?;
        let mut lines =
            vec!["@echo off".to_owned(), format!("call \"{}\" {host} >nul", script.display()), "if errorlevel 1 exit /b 90".to_owned()];
        for &row in rows {
            lines.push(format!("echo BUILD {}", row.output));
            lines.push(compile_line(row, fixtures_dir, &target));
            lines.push("if errorlevel 1 exit /b 91".to_owned());
        }
        let batch_tag = Sha256::digest(rows.iter().map(|r| r.output).collect::<Vec<_>>().join(",").as_bytes());
        let batch_name = format!("build_{:02x}{:02x}{:02x}{:02x}.bat", batch_tag[0], batch_tag[1], batch_tag[2], batch_tag[3]);
        let batch = target.join(batch_name);
        std::fs::write(&batch, format!("{}\r\n", lines.join("\r\n")))
            .map_err(|error| format!("cannot write {}: {error}", batch.display()))?;

        let result = Command::new("cmd")
            .args(["/c", &batch.to_string_lossy()])
            .current_dir(&target)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("cannot start cmd.exe: {error}"))?;
        let _ = std::fs::remove_file(&batch);
        if !result.status.success() {
            let stdout = String::from_utf8_lossy(&result.stdout);
            let stderr = String::from_utf8_lossy(&result.stderr);
            let out_tail = &stdout[stdout.len().saturating_sub(3000)..];
            let err_tail = &stderr[stderr.len().saturating_sub(3000)..];
            return Err(format!("build for {arch} failed ({}):\n{out_tail}\n{err_tail}", result.status));
        }

        for &row in rows {
            let path = target.join(row.output);
            let stem = row.output.rsplit_once('.').map_or(row.output, |(s, _)| s);
            let map_path = target.join(format!("{stem}.map"));
            let map_bytes = std::fs::read(&map_path).map_err(|error| format!("cannot read {}: {error}", map_path.display()))?;
            let map_text = String::from_utf8_lossy(&map_bytes);
            let (functions, data) = parse_map_symbols(&map_text);
            let binary_bytes = std::fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            let digest = Sha256::digest(&binary_bytes).iter().fold(String::with_capacity(64), |mut acc, b| {
                let _ = write!(acc, "{b:02x}");
                acc
            });
            let image_base = if arch == "x64" { "0x140000000" } else { "0x400000" };
            println!("{arch} {} {} functions in the map", row.output, functions.len());
            manifest.insert(
                format!("{arch}/{}", row.output),
                json!({
                    "path": path.to_string_lossy(),
                    "sha256": digest,
                    "image_base": image_base,
                    "functions": functions,
                    "globals": data,
                }),
            );
        }
    }
    Ok(Value::Object(manifest))
}

pub fn run(workspace_root: &Path, out_dir: &Path, arch: Option<&str>, only: Option<&[String]>) -> Result<(), String> {
    let fixtures_dir = workspace_root.join("tests/fixtures");
    let root = std::path::absolute(out_dir).map_err(|error| format!("cannot resolve {}: {error}", out_dir.display()))?;
    let arches: Vec<(&str, &str)> = ARCHES.iter().copied().filter(|(a, _)| arch.is_none_or(|wanted| *a == wanted)).collect();
    let classic = select(only, BUILDS);
    let trace = select(only, TRACE_BUILDS);
    std::fs::create_dir_all(&root).map_err(|error| format!("cannot create {}: {error}", root.display()))?;
    if !classic.is_empty() {
        let doc = build_rows(&fixtures_dir, &root, &classic, &arches)?;
        std::fs::write(root.join("manifest.json"), to_json_indent1(&doc)?)
            .map_err(|error| format!("cannot write manifest.json: {error}"))?;
    }
    if !trace.is_empty() {
        let doc = build_rows(&fixtures_dir, &root, &trace, &arches)?;
        std::fs::write(root.join("trace_manifest.json"), to_json_indent1(&doc)?)
            .map_err(|error| format!("cannot write trace_manifest.json: {error}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_expands_trace_groups_and_direct_outputs() {
        let app = select(Some(&["trace_app".into()]), TRACE_BUILDS);
        let names: Vec<&str> = app.iter().map(|r| r.output).collect();
        assert_eq!(names, vec!["trace_app.exe", "trace_plugin_1.dll", "trace_plugin_2.dll"]);

        let frameloop = select(Some(&["frameloop".into()]), TRACE_BUILDS);
        assert_eq!(frameloop.len(), 1);
        assert_eq!(frameloop[0].output, "frameloop.exe");
        assert!(select(Some(&["frameloop".into()]), BUILDS).is_empty());

        let diff = select(Some(&["diff_fixture".into()]), BUILDS);
        assert_eq!(diff.iter().map(|r| r.output).collect::<Vec<_>>(), vec!["diff1.exe", "diff2.exe"]);
    }

    #[test]
    fn parse_map_symbols_extracts_c_stdcall_globals_and_cpp_vcall_entries() {
        let sample = "\
 0001:00000100       _fx_pool_thread@4          00401100 f   frameloop.obj
 0001:00000200       fx_frame_begin             0000000140001200 f   frameloop.obj
 0001:00000300       ?put@Counter@@UEAAX_J@Z    0000000140001300 f   vcall_fixture.obj
 0001:00000400       ?put@Counter@@QEAAXH@Z     0000000140001400 f   vcall_fixture.obj
 0002:00000010       ??_7Counter@@6B@           0000000140002010     vcall_fixture.obj
 0003:00000020       _g_entity                  00403020     frameloop.obj
 0003:00000030       ?g_counter@@3VCounter@@A   0000000140003030     vcall_fixture.obj
";
        let (funcs, data) = parse_map_symbols(sample);
        assert_eq!(funcs.get("fx_pool_thread").map(String::as_str), Some("0x401100"));
        assert_eq!(funcs.get("fx_frame_begin").map(String::as_str), Some("0x140001200"));
        assert_eq!(funcs.get("Counter::put").map(String::as_str), Some("0x140001300"));
        assert_eq!(funcs.get("Counter::put!direct").map(String::as_str), Some("0x140001400"));
        assert_eq!(data.get("Counter::vftable").map(String::as_str), Some("0x140002010"));
        assert_eq!(data.get("g_entity").map(String::as_str), Some("0x403020"));
        assert_eq!(data.get("g_counter").map(String::as_str), Some("0x140003030"));
    }

    #[test]
    fn compile_line_includes_ld_for_dlls_and_repro_flags() {
        let row = TRACE_BUILDS[1]; // trace_plugin_1.dll
        let line = compile_line(row, Path::new("tests/fixtures"), Path::new("out/x64"));
        assert!(line.contains("/Brepro /O2 /GS- /MT /LD /DPLUGIN_ID=1"));
        assert!(line.contains("/MAP:"));
        assert!(line.contains("/DEBUG:NONE"));
    }
}
