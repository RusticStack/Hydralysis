//! The surface-parity check groups of verify_fixtures (Z8): listing, callgraph, namemap — each
//! against the linker map of the MSVC fixtures. Part of the parity verify chain; see
//! verify_fixtures.rs for the runtime groups.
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
use std::path::{Path, PathBuf};

use super::verify_common::*;

pub fn check_listing(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        for exe in EXES {
            let build = &manifest[format!("{arch}/{exe}")];
            let name = target(arch, exe, manifest);
            let label = format!("{arch} {exe}");
            let base = int16(build["image_base"].as_str().unwrap_or_default());
            // get_program_info: the identity from the PE header and from the saved analysis agree with the build.
            let header = client
                .call("fingerprint", json!({"exe": build["path"]}))
                .unwrap_or(json!(""));
            let header_text = header.as_str().unwrap_or_default().to_string();
            let answer = client
                .query(&name, "functions", "", json!({"limit": 1}))
                .unwrap_or(json!({}));
            let bits = if arch == "x64" { 64 } else { 32 };
            let ok = header_text.contains(build["sha256"].as_str().unwrap_or_default())
                && header_text.contains(&format!(
                    "image_base {}",
                    build["image_base"].as_str().unwrap_or_default()
                ))
                && header_text.contains(&format!("bits {bits}"))
                && answer["sha256"] == build["sha256"]
                && int16(answer["image_base"].as_str().unwrap_or_default()) == base;
            print_check(
                &format!("metadata {label}"),
                ok,
                &format!(
                    "sha256 {} base {} bits {}",
                    &build["sha256"].as_str().unwrap_or_default()
                        [..12.min(build["sha256"].as_str().unwrap_or_default().len())],
                    build["image_base"].as_str().unwrap_or_default(),
                    bits
                ),
                &mut failures,
            );
            // list_functions: paged listing equals one big page, has no duplicates, and lists the map's functions.
            let listed = pages(client, &name, 100);
            let single = pages(client, &name, 200);
            let addresses: Vec<u64> = listed
                .iter()
                .map(|f| int16(f["address"].as_str().unwrap_or_default()))
                .collect();
            let unique_map = unique(&build["functions"]);
            let address_set: std::collections::HashSet<u64> = addresses.iter().cloned().collect();
            let mut missing: Vec<String> = Vec::new();
            for (address, names) in &unique_map {
                if !address_set.contains(address) {
                    missing.extend(names.iter().cloned());
                }
            }
            missing.sort();
            let expected_missing: Vec<&str> = unlisted(exe).to_vec();
            let dedup: std::collections::HashSet<u64> = addresses.iter().cloned().collect();
            let single_addresses: Vec<u64> = single
                .iter()
                .map(|f| int16(f["address"].as_str().unwrap_or_default()))
                .collect();
            let ok = addresses.len() == dedup.len()
                && addresses == single_addresses
                && missing
                    == expected_missing
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>();
            print_check(
                &format!("functions {label}"),
                ok,
                &format!("{} listed over {} pages of 100 (the same over pages of 200); map functions not listed {:?} (expected {:?})", addresses.len(), addresses.len().div_ceil(100), missing, expected_missing),
                &mut failures,
            );
            // list_methods / bounds: every listed map function starts at the map address and ends before the next map entry.
            let by: std::collections::HashMap<u64, &Value> = listed
                .iter()
                .map(|f| (int16(f["address"].as_str().unwrap_or_default()), f))
                .collect();
            let entries: Vec<u64> = unique_map.keys().cloned().collect();
            let mut bad = Vec::new();
            for (position, address) in entries.iter().enumerate() {
                if let Some(function) = by.get(address) {
                    let (start, end) = body(function);
                    let following = entries.get(position + 1);
                    if start != *address || (following.is_some() && end >= *following.unwrap()) {
                        bad.push((format!("{address:#x}"), format!("{end:#x}")));
                    }
                }
            }
            print_check(
                &format!("bounds {label}"),
                bad.is_empty(),
                &format!(
                    "{} map functions with exact entry and no body over the next entry; bad {:?}",
                    entries.len(),
                    bad
                ),
                &mut failures,
            );
            // search_functions_by_name: contains matches the analysis name; without symbols that is FUN_<address>.
            let sample = entries
                .iter()
                .find(|a| by.contains_key(*a))
                .cloned()
                .unwrap_or(0);
            let wanted = by[&sample]["name"].as_str().unwrap_or_default().to_string();
            let hits = client
                .query(
                    &name,
                    "functions",
                    "",
                    json!({"contains": wanted, "limit": 100}),
                )
                .unwrap_or(json!({}))["functions"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let mapped = unique_map[&sample].first().cloned().unwrap_or_default();
            let nothing = client
                .query(
                    &name,
                    "functions",
                    "",
                    json!({"contains": mapped, "limit": 100}),
                )
                .unwrap_or(json!({}));
            let ok = wanted == format!("FUN_{sample:08x}")
                && hits
                    .iter()
                    .any(|f| int16(f["address"].as_str().unwrap_or_default()) == sample)
                && nothing["functions"]
                    .as_array()
                    .map(|rows| rows.is_empty())
                    .unwrap_or(false);
            print_check(
                &format!("search {label}"),
                ok,
                &format!("contains the analysis name ({wanted}) finds it; the map name ({mapped}) finds nothing until read through name:"),
                &mut failures,
            );
            // list_segments: the PE sections, in order.
            let sections = sections(build["path"].as_str().unwrap_or_default());
            let wanted_names: Vec<String> = sections
                .iter()
                .map(|s| s["name"].as_str().unwrap_or_default().to_string())
                .collect();
            let answer = client
                .query(&name, "sections", "", json!({}))
                .unwrap_or(json!({}));
            let got: Vec<String> = answer["sections"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|s| s["name"].as_str().unwrap_or_default().to_string())
                .collect();
            print_check(
                &format!("segments {label}"),
                got == wanted_names,
                &format!("PE sections {wanted_names:?}; analysis sections {got:?}"),
                &mut failures,
            );
            // list_imports: the linker map's __imp_ rows.
            let imports = map_imports(build);
            let answer = client
                .query(&name, "imports", "", json!({"limit": 400}))
                .unwrap_or(json!({}));
            let listed_imports: std::collections::HashSet<(String, String)> = answer["imports"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|row| {
                    (
                        row["module"].as_str().unwrap_or_default().to_lowercase(),
                        row["name"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect();
            let wanted_imports: std::collections::HashSet<(String, String)> = imports
                .iter()
                .map(|(module, name, _)| (module.clone(), name.clone()))
                .collect();
            let missing: Vec<_> = wanted_imports.difference(&listed_imports).collect();
            let some: Vec<&str> = some_imports(exe).to_vec();
            let some_ok = some
                .iter()
                .all(|name| wanted_imports.iter().any(|(_, n)| n == name));
            print_check(
                &format!("imports {label}"),
                missing.is_empty() && some_ok,
                &format!(
                    "{} map imports, missing {missing:?}; fixture kernel32 calls present {some_ok}",
                    wanted_imports.len()
                ),
                &mut failures,
            );
            // list_exports: the fixtures export nothing.
            let answer = client
                .query(&name, "exports", "", json!({}))
                .unwrap_or(json!({}));
            let exports_empty = answer["exports"]
                .as_array()
                .map(|rows| rows.is_empty())
                .unwrap_or(true);
            print_check(
                &format!("exports {label}"),
                exports_empty,
                "the fixtures have an empty export table",
                &mut failures,
            );
            // list_strings: the source literals, at their bytes.
            if exe.starts_with("diff") {
                let answer = client
                    .query(&name, "strings", "", json!({"limit": 200}))
                    .unwrap_or(json!({}));
                let found: std::collections::HashSet<String> = answer["strings"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|row| row["value"].as_str().unwrap_or_default().to_string())
                    .collect();
                let missing: Vec<&&str> = literals(exe)
                    .iter()
                    .filter(|literal| !found.contains(**literal))
                    .collect();
                print_check(
                    &format!("strings {label}"),
                    missing.is_empty(),
                    &format!("source literals missing {missing:?}"),
                    &mut failures,
                );
            }
        }
        // list_data_items: the RTTI vftable labels of vcall_fixture, per address.
        let build = &manifest[format!("{arch}/vcall_fixture.exe")];
        let name = target(arch, "vcall_fixture.exe", manifest);
        let mut wrong = Vec::new();
        for symbol in ["Square::vftable", "Triangle::vftable"] {
            let data = client
                .query(
                    &name,
                    "data",
                    build["globals"][symbol].as_str().unwrap_or_default(),
                    json!({}),
                )
                .unwrap_or(json!({}));
            let label_names: Vec<String> = data["labels"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|item| item["name"].as_str().unwrap_or_default().to_string())
                .collect();
            if !label_names.iter().any(|n| n == symbol) {
                wrong.push((symbol, label_names));
            }
        }
        let mut slots = Vec::new();
        for klass in ["Square", "Triangle"] {
            let data = client
                .query(
                    &name,
                    "data",
                    build["globals"][format!("{klass}::vftable")]
                        .as_str()
                        .unwrap_or_default(),
                    json!({}),
                )
                .unwrap_or(json!({}));
            let values: Vec<u64> = data["data"]["components"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|c| int16(c["value"].as_str().unwrap_or_default()))
                .collect();
            slots.push(
                values.len() >= 2
                    && values[0]
                        == int16(
                            build["functions"][format!("{klass}::area")]
                                .as_str()
                                .unwrap_or_default(),
                        )
                    && values[1]
                        == int16(
                            build["functions"][format!("{klass}::sides")]
                                .as_str()
                                .unwrap_or_default(),
                        ),
            );
        }
        print_check(
            &format!("data {arch} vcall_fixture.exe"),
            wrong.is_empty() && slots.iter().all(|slot| *slot),
            &format!("vftable labels equal the map names (bad {wrong:?}); area and sides slots of Square and Triangle match the map"),
            &mut failures,
        );
    }
    failures
}

fn owner_of(
    entries: &std::collections::BTreeMap<u64, Vec<String>>,
    listed: &[Value],
    site: u64,
) -> Vec<String> {
    for function in listed {
        let (start, end) = body(function);
        if start <= site && site <= end {
            return entries.get(&start).cloned().unwrap_or_default();
        }
    }
    Vec::new()
}

pub fn check_callgraph(client: &Client, manifest: &Value) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    for arch in ARCHES {
        for exe in EXES {
            let build = &manifest[format!("{arch}/{exe}")];
            let name = target(arch, exe, manifest);
            let label = format!("{arch} {exe}");
            let base = int16(build["image_base"].as_str().unwrap_or_default());
            let unique_map = unique(&build["functions"]);
            let listed = pages(client, &name, 100);
            let listed_at: std::collections::HashMap<u64, Value> = listed
                .iter()
                .map(|f| (int16(f["address"].as_str().unwrap_or_default()), f.clone()))
                .collect();
            let known: Vec<u64> = unique_map
                .keys()
                .filter(|a| listed_at.contains_key(*a))
                .cloned()
                .collect();
            let mut expected: std::collections::HashMap<u64, std::collections::HashSet<u64>> =
                std::collections::HashMap::new();
            for (caller, callees) in edges(exe) {
                let caller_va = int16(build["functions"][caller].as_str().unwrap_or_default());
                let set: std::collections::HashSet<u64> = callees
                    .iter()
                    .map(|c| int16(build["functions"][*c].as_str().unwrap_or_default()))
                    .collect();
                expected.insert(caller_va, set);
            }
            let mut bad_calls: Vec<String> = Vec::new();
            let mut bad_refs: Vec<String> = Vec::new();
            let mut bad_pe: Vec<String> = Vec::new();
            let (mut extra, mut computed, mut tail) = (0usize, 0usize, 0usize);
            for address in &known {
                let dossier = client
                    .query(&name, "dossier", &format!("{address:#x}"), json!({}))
                    .unwrap_or(json!({}));
                let found: std::collections::HashSet<u64> = dossier["callees"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|edge| int16(edge["to"].as_str().unwrap_or_default()))
                    .filter(|to| unique_map.contains_key(to))
                    .collect();
                if found
                    != *expected
                        .get(address)
                        .unwrap_or(&std::collections::HashSet::new())
                {
                    bad_calls.push(format!("{address:#x}"));
                }
                let (start, end) = body(&listed_at[address]);
                if dossier["callees"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .any(|edge| {
                        let from = int16(edge["from"].as_str().unwrap_or_default());
                        !(start <= from && from <= end)
                    })
                {
                    bad_calls.push(format!("{address:#x} a callee site outside the body"));
                }
                // get_xrefs_to: the references action and the dossier's callers are the same call sites.
                let references = client
                    .query(&name, "xrefs", &format!("{address:#x}"), json!({}))
                    .unwrap_or(json!({}))["references"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let sites: std::collections::HashSet<u64> = references
                    .iter()
                    .map(|r| int16(r["from"].as_str().unwrap_or_default()))
                    .collect();
                let calls: std::collections::HashSet<u64> = dossier["callers"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|r| int16(r["from"].as_str().unwrap_or_default()))
                    .collect();
                let others_call = references
                    .iter()
                    .filter(|r| !calls.contains(&int16(r["from"].as_str().unwrap_or_default())))
                    .any(|r| r["type"].as_str().unwrap_or_default().contains("CALL"));
                let owners: std::collections::HashSet<Vec<String>> = calls
                    .iter()
                    .map(|s| owner_of(&unique_map, &listed, *s))
                    .collect();
                let wanted: std::collections::HashSet<Vec<String>> = expected
                    .iter()
                    .filter(|(_, callees)| callees.contains(address))
                    .map(|(c, _)| unique_map[c].clone())
                    .collect();
                if !calls.is_subset(&sites) || others_call || !wanted.is_subset(&owners) {
                    bad_refs.push(format!("{address:#x}"));
                }
                // The PE-only callers/callees tools against the direct E8/E9 edges.
                let direct: std::collections::HashSet<u64> = calls
                    .iter()
                    .filter(|s| {
                        file_bytes(build["path"].as_str().unwrap_or_default(), *s - base, 1)
                            == [0xe8]
                            || file_bytes(build["path"].as_str().unwrap_or_default(), *s - base, 1)
                                == [0xe9]
                    })
                    .cloned()
                    .collect();
                let pe_answer = client
                    .call(
                        "callers",
                        json!({"exe": build["path"], "address": format!("va:{address:#x}")}),
                    )
                    .unwrap_or(json!(""));
                let pe_sites: std::collections::HashSet<u64> =
                    tool_rows(pe_answer.as_str().unwrap_or_default())
                        .iter()
                        .map(|row| base + int16(row[0].trim_start_matches("rva:")))
                        .collect();
                computed += calls.len() - direct.len();
                if !direct.is_subset(&pe_sites) {
                    bad_pe.push(format!("{address:#x} callers"));
                }
                let pe_answer = client
                    .call(
                        "callees",
                        json!({"exe": build["path"], "address": format!("va:{address:#x}")}),
                    )
                    .unwrap_or(json!(""));
                let pe_calls: Vec<(u64, u64)> = tool_rows(pe_answer.as_str().unwrap_or_default())
                    .iter()
                    .map(|row| {
                        (
                            base + int16(row[0].trim_start_matches("rva:")),
                            base + int16(row[2].trim_start_matches("rva:")),
                        )
                    })
                    .collect();
                let inside: std::collections::HashSet<(u64, u64)> = pe_calls
                    .iter()
                    .filter(|(s, _)| start <= *s && *s <= end)
                    .cloned()
                    .collect();
                extra += pe_calls.len() - inside.len();
                let truth_calls: std::collections::HashSet<(u64, u64)> = dossier["callees"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter(|e| {
                        file_bytes(
                            build["path"].as_str().unwrap_or_default(),
                            int16(e["from"].as_str().unwrap_or_default()) - base,
                            1,
                        ) == [0xe8]
                    })
                    .map(|e| {
                        (
                            int16(e["from"].as_str().unwrap_or_default()),
                            int16(e["to"].as_str().unwrap_or_default()),
                        )
                    })
                    .collect();
                tail += dossier["callees"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter(|e| {
                        file_bytes(
                            build["path"].as_str().unwrap_or_default(),
                            int16(e["from"].as_str().unwrap_or_default()) - base,
                            1,
                        ) != [0xe8]
                    })
                    .count();
                if !truth_calls.is_subset(&inside) {
                    bad_pe.push(format!("{address:#x} callees"));
                }
            }
            print_check(
                &format!("callees {label}"),
                bad_calls.is_empty(),
                &format!(
                    "{} functions, edges from the sources; mismatches {bad_calls:?}",
                    known.len()
                ),
                &mut failures,
            );
            print_check(&format!("xrefs_to {label}"), bad_refs.is_empty(), &format!("callers equal the xref sites and cover the expected callers; mismatches {bad_refs:?}"), &mut failures);
            print_check(
                &format!("pe_callgraph {label}"),
                bad_pe.is_empty(),
                &format!("PE callers/callees contain every direct E8/E9 edge of the analysis; {computed} computed call(s) and {tail} tail jump(s) are only in the analysis, the callees tool decoded {extra} site(s) past leaf functions; mismatches {bad_pe:?}"),
                &mut failures,
            );
            // get_function_by_address: any address inside a body answers the same function.
            let mut odd = Vec::new();
            for address in &known {
                let (start, end) = body(&listed_at[address]);
                let inner = client
                    .query(&name, "function", &format!("{end:#x}"), json!({}))
                    .unwrap_or(json!({}))["function"]
                    .clone();
                if int16(inner["address"].as_str().unwrap_or_default()) != start {
                    odd.push((
                        format!("{end:#x}"),
                        inner["address"].as_str().unwrap_or_default().to_string(),
                    ));
                }
            }
            print_check(
                &format!("function_by_address {label}"),
                odd.is_empty(),
                &format!(
                    "{} map functions answered from their last byte; mismatches {odd:?}",
                    known.len()
                ),
                &mut failures,
            );
        }
    }
    failures
}

pub fn write_map(
    manifest: &Value,
    arch: &str,
    exe: &str,
    out_dir: &Path,
    extra: &[Value],
    digest: &str,
) -> PathBuf {
    let build = &manifest[format!("{arch}/{exe}")];
    let base = int16(build["image_base"].as_str().unwrap_or_default());
    let mut entries: Vec<Value> = Vec::new();
    if let Value::Object(map) = &build["functions"] {
        for (n, a) in map {
            entries.push(json!({"name": n, "rva": format!("{:#x}", int16(a.as_str().unwrap_or_default()) - base)}));
        }
    }
    entries.extend(extra.iter().cloned());
    let path = out_dir.join(format!(
        "namemap-{arch}-{exe}{}.json",
        if digest.is_empty() {
            String::new()
        } else {
            format!("-{}", &digest[..6.min(digest.len())])
        }
    ));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let sha = if digest.is_empty() {
        build["sha256"].as_str().unwrap_or_default().to_string()
    } else {
        digest.to_string()
    };
    let map_name = Path::new(build["path"].as_str().unwrap_or_default())
        .with_extension("map")
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    std::fs::write(&path, serde_json::to_string(&json!({"sha256": sha, "source": format!("linker map {map_name}, function rows (Z8 parity)"), "entries": entries})).unwrap()).unwrap();
    path
}

// ---- namemap: decompile by name, read_memory through the map, refusals ---------------------------

pub fn check_namemap(client: &Client, manifest: &Value, manifest_dir: &str) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    let out_dir = Path::new(manifest_dir).join("namemap");
    for arch in ARCHES {
        for exe in EXES {
            let build = &manifest[format!("{arch}/{exe}")];
            let name = target(arch, exe, manifest);
            let label = format!("{arch} {exe}");
            let base = int16(build["image_base"].as_str().unwrap_or_default());
            let listed: std::collections::HashSet<u64> = pages(client, &name, 100)
                .iter()
                .map(|f| int16(f["address"].as_str().unwrap_or_default()))
                .collect();
            let _ = client.query(&name, "address_map", "", json!({"path": write_map(manifest, arch, exe, &out_dir, &[], "").to_string_lossy()}));
            let mut wrong: Vec<String> = Vec::new();
            let mut undone: Vec<String> = Vec::new();
            if let Value::Object(map) = &build["functions"] {
                for (symbol, address) in map {
                    let where_va = int16(address.as_str().unwrap_or_default());
                    if listed.contains(&where_va) {
                        let answer = client
                            .query(&name, "function", &format!("name:{symbol}"), json!({}))
                            .unwrap_or(json!({}));
                        let resolved = &answer["address_resolution"];
                        if int16(answer["function"]["address"].as_str().unwrap_or_default())
                            != where_va
                            || int16(resolved["rva"].as_str().unwrap_or_default())
                                != where_va - base
                        {
                            wrong.push(format!("{symbol}"));
                        }
                    } else {
                        undone.push(symbol.clone());
                    }
                    // read_memory: the bytes behind a name are the file's bytes at the mapped address.
                    let text = client.call("bytes", json!({"exe": build["path"], "address": format!("name:{symbol}"), "size": 16})).unwrap_or(json!(""));
                    let line = text
                        .as_str()
                        .unwrap_or_default()
                        .lines()
                        .find(|line| !line.starts_with('#'))
                        .unwrap_or_default();
                    let read = hex_decode(&line.replace(' ', ""));
                    if read
                        != file_bytes(
                            build["path"].as_str().unwrap_or_default(),
                            where_va - base,
                            16,
                        )
                    {
                        wrong.push(format!("{symbol} bytes"));
                    }
                    // The saved analysis' own instruction bytes (Ghidra memory) equal those file bytes too.
                    if listed.contains(&where_va) {
                        let scanned = client
                            .query(
                                &name,
                                "scan",
                                &format!("{where_va:#x}"),
                                json!({"limit": 2}),
                            )
                            .unwrap_or(json!({}))["instructions"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default();
                        let mut memory = Vec::new();
                        for instruction in &scanned {
                            memory.extend(hex_decode(
                                &instruction["bytes"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .replace(' ', ""),
                            ));
                        }
                        if memory
                            != file_bytes(
                                build["path"].as_str().unwrap_or_default(),
                                where_va - base,
                                memory.len(),
                            )
                        {
                            wrong.push(format!("{symbol} ghidra memory"));
                        }
                    }
                }
            }
            print_check(
                &format!("namemap {label}"),
                wrong.is_empty(),
                &format!("{} names resolved to the map address, {} unlisted name(s) {undone:?} read through the map; mismatches {wrong:?}",
                         build["functions"].as_object().map(|m| m.len()).unwrap_or(0) - undone.len(), undone.len()),
                &mut failures,
            );
        }
        let build = &manifest[format!("{arch}/flow_fixture.exe")];
        let name = target(arch, "flow_fixture.exe", manifest);
        // decompile_function by name: the same function the address form decompiles.
        let by_name = client
            .query(&name, "decompile", "name:fx_read", json!({}))
            .unwrap_or(json!({}));
        let by_address = client
            .query(
                &name,
                "decompile",
                build["functions"]["fx_read"].as_str().unwrap_or_default(),
                json!({}),
            )
            .unwrap_or(json!({}));
        let ok = by_name["function"] == by_address["function"]
            && by_name["c"] == by_address["c"]
            && by_name["c"].as_str().unwrap_or_default().contains("return");
        print_check(
            &format!("decompile_by_name {arch}"),
            ok,
            &format!(
                "name:fx_read decompiles to {} as the address form",
                by_name["function"]["address"].as_str().unwrap_or_default()
            ),
            &mut failures,
        );
        // Negative rows: an unknown name, a map for another build and two maps that disagree are refused.
        let mut refusals: Vec<String> = Vec::new();
        if client
            .query(&name, "function", "name:not_in_any_map", json!({}))
            .is_ok()
        {
            refusals.push("unknown name accepted".to_string());
        } else if let Err(error) = client.query(&name, "function", "name:not_in_any_map", json!({}))
        {
            if !error.message.contains(refusal_text("unknown name")) {
                refusals.push(format!(
                    "unknown name: unexpected {}",
                    &error.message[..160.min(error.message.len())]
                ));
            }
        }
        let other = write_map(
            manifest,
            arch,
            "flow_fixture.exe",
            &out_dir,
            &[],
            manifest[format!("{arch}/diff1.exe")]["sha256"]
                .as_str()
                .unwrap_or_default(),
        );
        match client.query(
            &name,
            "address_map",
            "",
            json!({"path": other.to_string_lossy()}),
        ) {
            Ok(_) => refusals.push("other build accepted".to_string()),
            Err(error) => {
                if !error.message.contains(refusal_text("other build")) {
                    refusals.push(format!(
                        "other build: unexpected {}",
                        &error.message[..160.min(error.message.len())]
                    ));
                }
            }
        }
        for (variant, rva) in [("a", 0x1000u64), ("b", 0x1010)] {
            let path = out_dir.join(format!("conflict-{arch}-{variant}.json"));
            std::fs::write(
                &path,
                serde_json::to_string(&json!({"sha256": build["sha256"], "source": format!("Z8 conflict probe {variant}"),
                                              "entries": [{"name": "z8_conflict", "rva": format!("{rva:#x}")}]}))
                .unwrap(),
            )
            .unwrap();
            let _ = client.query(
                &name,
                "address_map",
                "",
                json!({"path": path.to_string_lossy()}),
            );
            let _ = std::fs::remove_file(&path); // the rows are loaded; do not leave the probe files in the fixtures dir
        }
        match client.query(&name, "function", "name:z8_conflict", json!({})) {
            Ok(_) => refusals.push("conflicting rows resolved".to_string()),
            Err(error) => {
                if !error.message.to_lowercase().contains("ambiguous") {
                    refusals.push(format!(
                        "conflict: unexpected {}",
                        &error.message[..160.min(error.message.len())]
                    ));
                }
            }
        }
        print_check(
            &format!("namemap_refusals {arch}"),
            refusals.is_empty(),
            &format!("unknown name, another build's map and conflicting rows are refused; problems {refusals:?}"),
            &mut failures,
        );
        // read_memory / list_segments / list_classes gap: ghidra_query has no such action.
        let mut gaps: Vec<String> = Vec::new();
        for action in ["memory", "read_memory", "segments", "classes", "namespaces"] {
            match client.query(
                &name,
                action,
                build["functions"]["fx_read"].as_str().unwrap_or_default(),
                json!({}),
            ) {
                Ok(_) => gaps.push(format!("{action} exists")),
                Err(error) => {
                    // Only the engine's explicit unknown-action refusal proves the action does not exist.
                    if !error.message.contains(UNKNOWN_ACTION) {
                        gaps.push(format!(
                            "{action}: unexpected error {}",
                            &error.message[..160.min(error.message.len())]
                        ));
                    }
                }
            }
        }
        print_check(
            &format!("documented_gaps {arch}"),
            gaps.is_empty(),
            &format!("no ghidra_query action for memory, segments, classes or namespaces (the tool-mapping gaps); found or unexpected {gaps:?}"),
            &mut failures,
        );
    }
    failures
}
