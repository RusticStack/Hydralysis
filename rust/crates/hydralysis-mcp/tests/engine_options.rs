//! `tests/test_engine_options.py` ported: the production decompile path (RusticQuery, as
//! `hydralysis.exe` runs it) uses the program's own decompiler options. Real engine only, and the
//! public MSVC fixtures: HYDRALYSIS_INTEGRATION_FIXTURES names the build directory.

#[path = "engine_real_world.rs"]
mod world;
use world::*;

use serde_json::json;
use std::path::Path;

fn have(parts: &[&str]) -> bool {
    if !ready() || fixtures_dir().is_none() {
        return false;
    }
    let base = Path::new(&fixtures_dir().unwrap_or_default()).join("x86");
    parts.iter().all(|part| base.join(part).is_file())
}

/// `_symbol`: the address the linker map gives NAME (a decorated symbol), as 0x....
fn symbol(stem: &str, name: &str) -> String {
    let build = Path::new(&fixtures_dir().unwrap_or_default())
        .join("x86")
        .join(format!("{stem}.map"));
    let text = std::fs::read_to_string(&build).unwrap_or_default();
    // python: re.compile(r"^\s*\d+:[0-9a-f]+\s+%s\s+([0-9a-f]{8})\s+f" % re.escape(name), re.M)
    let pattern = regex::Regex::new(&format!(
        r"(?m)^\s*\d+:[0-9a-f]+\s+{}\s+([0-9a-f]{{8}})\s+f",
        regex::escape(name)
    ))
    .unwrap();
    let found = pattern
        .captures(&text)
        .unwrap_or_else(|| panic!("{name} is not in {stem}.map"));
    format!("0x{}", &found[1])
}

fn decompile(world: &mut World, stem: &str, name: &str) -> String {
    let address = symbol(stem, name);
    let answer = world.ask("decompile", &address, None, 300, json!({}));
    assert!(answer["ok"].as_bool().unwrap_or(false), "{answer}");
    answer["c"].as_str().unwrap_or_default().to_string()
}

#[test]
fn constants_in_read_only_data_are_folded_as_the_ghidra_window_does() {
    if !have(&["diff1.exe", "diff1.map"]) {
        eprintln!("set HYDRALYSIS_INTEGRATION_ENGINE/CLIENT/FIXTURES; skipping");
        return;
    }
    // df_scale: `value * 1.5f - 0.25f` with both constants in .rdata. The native defaults keep them as
    // DAT_ names; the program's own options (respect read-only on) print the values.
    let stem = "diff1";
    let exe = Path::new(&fixtures_dir().unwrap_or_default())
        .join("x86")
        .join(format!("{stem}.exe"));
    let mut world = World::new(
        &exe,
        &format!("engine-options-{stem}"),
        "diffone",
        json!({}),
    )
    .expect("the world builds");
    let c = decompile(&mut world, stem, "_df_scale");
    assert!(c.contains("1.5"), "{c}");
    assert!(c.contains("0.25"), "{c}");
    assert!(
        !regex::Regex::new(r"DAT_[0-9a-f]{8}").unwrap().is_match(&c),
        "{c}"
    );
    world.close();
}

#[test]
fn a_thiscall_method_keeps_its_convention_and_its_this_parameter() {
    if !have(&["vcall_fixture.exe", "vcall_fixture.map"]) {
        eprintln!("set HYDRALYSIS_INTEGRATION_ENGINE/CLIENT/FIXTURES; skipping");
        return;
    }
    // Square::area reads this->side; MSVC passes `this` in ECX. The signature names the convention and
    // `this` is a parameter, not an `in_ECX` local.
    let stem = "vcall_fixture";
    let exe = Path::new(&fixtures_dir().unwrap_or_default())
        .join("x86")
        .join(format!("{stem}.exe"));
    let mut world = World::new(
        &exe,
        &format!("engine-options-{stem}"),
        "vcallx86",
        json!({}),
    )
    .expect("the world builds");
    let c = decompile(&mut world, stem, "?area@Square@@UAEHXZ");
    let first = c.trim().lines().next().unwrap_or_default();
    assert!(
        regex::Regex::new(r"__(thiscall|fastcall)")
            .unwrap()
            .is_match(first),
        "{first}"
    );
    assert!(!c.contains("in_ECX"), "{c}");
    world.close();
}
