//! Port of `tests/test_trace_fixtures.py`: smoke tests of the semantic-trace fixtures.
//!
//! Each fixture is built with MSVC for x64 and x86, run, and compared with the parts of its
//! expected-answer file that need no tracing: exit codes, stdout lines, files produced, and that
//! the functions and data the file names exist in the linker map. The tests skip only when MSVC is
//! truly absent; a build or run that fails with MSVC present is a failure. No tracing code is involved.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use hy_test_harness::fixtures::{
    build_group, execute, fnv1a64, functions_of, load_expected, msvc_available, read_jsonl,
    runs_of, BuiltArch,
};
use hy_test_harness::workdir::workdir;
use serde_json::Value;

struct GroupBuilt {
    #[allow(dead_code)]
    root: hy_test_harness::workdir::WorkDir,
    arches: BTreeMap<String, BuiltArch>,
    expected: Value,
}

impl GroupBuilt {
    fn new(group: &str) -> Self {
        let root = workdir(&format!("trace-fx-{group}")).expect("workdir");
        let arches = build_group(group, root.path(), &["x64", "x86"]);
        let expected = load_expected(group);
        Self {
            root,
            arches,
            expected,
        }
    }
}

/// `@unittest.skipUnless(MSVC, ...)`: the whole file skips when the build tools are absent.
macro_rules! skip_unless_msvc {
    () => {
        if !msvc_available() {
            eprintln!("skipping: MSVC build tools (vswhere) are not installed");
            return;
        }
    };
}

fn base_programs(group: &str, g: &GroupBuilt) {
    // Every entry of the expected file on each architecture; a sequence shares one work dir.
    for (arch, built) in &g.arches {
        let shared = if g.expected.get("sequence").is_some() {
            Some(workdir(&format!("trace-run-{group}")).expect("workdir"))
        } else {
            None
        };
        for run in runs_of(&g.expected) {
            let problems = if let Some(shared) = &shared {
                execute(&run, &built.dir, shared.path(), None)
            } else {
                let scratch = workdir(&format!("trace-run-{group}")).expect("workdir");
                execute(&run, &built.dir, scratch.path(), None)
            };
            assert_eq!(
                problems,
                Vec::<String>::new(),
                "arch {arch} run {}",
                run["id"]
            );
        }
    }
}

fn base_named(g: &GroupBuilt) {
    for (arch, built) in &g.arches {
        let (functions, data) = functions_of(built);
        if let Some(map) = g.expected.get("functions").and_then(Value::as_object) {
            for (role, name) in map {
                assert!(
                    functions.contains(name.as_str().unwrap_or_default()),
                    "arch {arch} role {role}"
                );
            }
        }
        if let Some(map) = g.expected.get("data").and_then(Value::as_object) {
            for (role, name) in map {
                assert!(
                    data.contains(name.as_str().unwrap_or_default()),
                    "arch {arch} data {role}"
                );
            }
        }
    }
}

fn base_well_formed(g: &GroupBuilt, group: &str) {
    assert_eq!(g.expected["fixture"].as_str().unwrap_or_default(), group);
    assert!(
        g.expected
            .get("answers")
            .is_some_and(|a| !a.is_null() && a != &Value::Object(Default::default())),
        "answers"
    );
    for run in runs_of(&g.expected) {
        for key in [
            "id",
            "program",
            "args",
            "max_seconds",
            "exit_code",
            "stdout_lines",
        ] {
            assert!(run.get(key).is_some(), "run missing {key}");
        }
    }
}

fn files_in(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap_or_default(),
            )
        })
        .collect()
}

fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn as_i64(v: &Value) -> i64 {
    v.as_i64()
        .unwrap_or_else(|| v.as_f64().unwrap_or(0.0) as i64)
}

macro_rules! fixture_group {
    ($mod:ident, $group:literal, |$built:ident| { $($extra:tt)* }) => {
        mod $mod {
            use super::*;
            static BUILT: OnceLock<GroupBuilt> = OnceLock::new();
            pub fn built() -> &'static GroupBuilt {
                BUILT.get_or_init(|| GroupBuilt::new($group))
            }
            #[test]
            fn programs_match_expected_answers() {
                skip_unless_msvc!();
                base_programs($group, built());
            }
            #[test]
            fn named_functions_and_data_exist_in_the_map() {
                skip_unless_msvc!();
                base_named(built());
            }
            #[test]
            fn expected_file_is_well_formed() {
                skip_unless_msvc!();
                base_well_formed(built(), $group);
            }
            $($extra)*
        }
    };
}

fixture_group!(trace_app, "trace_app", |_b| {
    #[test]
    fn two_configs_differ_where_the_answers_say() {
        skip_unless_msvc!();
        let g = built();
        let mut outputs = BTreeMap::new();
        for config in ["A", "B"] {
            let run = g.expected["runs"]
                .as_array()
                .expect("runs")
                .iter()
                .find(|r| r["id"].as_str() == Some(&format!("config_{config}")))
                .expect("config run")
                .clone();
            let scratch = workdir("trace-app").expect("workdir");
            assert_eq!(
                execute(&run, &g.arches["x64"].dir, scratch.path(), None),
                Vec::<String>::new()
            );
            outputs.insert(config, files_in(scratch.path()));
        }
        assert_ne!(outputs["A"]["trace_app.cfg"], outputs["B"]["trace_app.cfg"]);
        assert_eq!(
            outputs["A"]["trace_app.data"],
            outputs["B"]["trace_app.data"]
        );
        assert!(!outputs["A"].contains_key("trace_app.extra"));
        assert!(outputs["B"].contains_key("trace_app.extra"));
    }
});

fixture_group!(interleave, "interleave", |_b| {
    #[test]
    fn answers_name_every_op_once() {
        skip_unless_msvc!();
        let g = built();
        let pools = &g.expected["answers"]["pools"];
        let mut ops: Vec<i64> = pools["P"]["ops"]
            .as_array()
            .into_iter()
            .flatten()
            .map(as_i64)
            .collect();
        ops.extend(
            pools["Q"]["ops"]
                .as_array()
                .into_iter()
                .flatten()
                .map(as_i64),
        );
        let unique: std::collections::BTreeSet<i64> = ops.iter().copied().collect();
        assert_eq!(ops.len(), unique.len());
        assert_eq!(as_i64(&g.expected["answers"]["missing_link"]["op"]), 9999);
    }
});

fixture_group!(layouts, "layouts", |_b| {
    #[test]
    fn stream_decodes_with_an_independent_reader() {
        skip_unless_msvc!();
        let g = built();
        let answers = &g.expected["answers"];
        let stream = hex_decode(answers["stream_hex"].as_str().expect("stream_hex"));
        let mut offset = 0usize;
        let mut layout = 1u16;
        let mut seen: Vec<(u16, usize, u16)> = Vec::new();
        while offset < stream.len() {
            let kind = u16::from_le_bytes([stream[offset], stream[offset + 1]]);
            let length = u16::from_le_bytes([stream[offset + 2], stream[offset + 3]]);
            seen.push((kind, offset, length));
            if kind == 0xF0 {
                layout = u16::from_le_bytes([stream[offset + 4], stream[offset + 5]]);
            }
            offset += length as usize;
        }
        assert_eq!(offset, stream.len());
        assert_eq!(layout, 2);
        assert_eq!(
            seen.iter().map(|(k, _o, _l)| *k).collect::<Vec<_>>(),
            vec![1, 1, 1, 0xF0, 2, 2, 2]
        );
        let wanted: Vec<i64> = answers["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|m| as_i64(&m["offset"]))
            .collect();
        let got: Vec<i64> = seen.iter().map(|(_k, o, _l)| *o as i64).collect();
        assert_eq!(wanted, got);
    }
});

fixture_group!(frameloop, "frameloop", |_b| {
    #[test]
    fn longer_run_of_the_overhead_benchmark_shape() {
        skip_unless_msvc!();
        let g = built();
        let out = std::process::Command::new(g.arches["x64"].dir.join("frameloop.exe"))
            .arg("--frames=2000")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("frameloop");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        assert!(lines.contains(&"FX frames=2000"));
        assert!(lines.contains(&"FX verdicts survived=200 overwritten=1800 read_before_write=0"));
    }
});

fixture_group!(veh_freeze, "veh_freeze", |_b| {});

fixture_group!(vcall_fixture, "vcall_fixture", |_b| {
    #[test]
    fn the_two_overloads_are_distinct_functions() {
        skip_unless_msvc!();
        let g = built();
        for (arch, built_arch) in &g.arches {
            let functions = &built_arch.manifest["vcall_fixture.exe"]["functions"];
            assert_ne!(
                functions["Counter::put"], functions["Counter::put!direct"],
                "{arch}"
            );
        }
    }
});

fixture_group!(replica, "replica", |_b| {
    #[test]
    fn logs_show_the_delay_the_outage_and_the_owner_only_object() {
        skip_unless_msvc!();
        let g = built();
        let answers = &g.expected["answers"];
        for (arch, built_arch) in &g.arches {
            let scratch = workdir("trace-replica").expect("workdir");
            let run = g.expected["runs"].as_array().expect("runs")[0].clone();
            assert_eq!(
                execute(&run, &built_arch.dir, scratch.path(), None),
                Vec::<String>::new(),
                "{arch}"
            );
            let owner = read_jsonl(&scratch.path().join("owner.jsonl"));
            let replica = read_jsonl(&scratch.path().join("replica.jsonl"));
            // clock calibration from the three sync markers
            let syncs: Vec<&Value> = replica.iter().filter(|r| r["kind"] == "sync").collect();
            assert_eq!(
                syncs.len() as i64,
                as_i64(&answers["clock"]["markers"]),
                "{arch}"
            );
            let mut offsets: Vec<i64> = syncs
                .iter()
                .map(|s| as_i64(&s["t_ms"]) - as_i64(&s["owner_sent_ms"]))
                .collect();
            offsets.sort();
            let low = as_i64(&answers["clock"]["offset_range_ms"][0]);
            let high = as_i64(&answers["clock"]["offset_range_ms"][1]);
            assert!(
                low <= offsets[offsets.len() / 2] && offsets[offsets.len() / 2] <= high,
                "{arch} {offsets:?}"
            );
            let offset = offsets[0];
            // mirrors: exactly the sent ticks, each lagging its owner publication by about the injected delay
            let mirrors: Vec<&Value> = replica.iter().filter(|r| r["kind"] == "mirror").collect();
            let mirror_seqs: Vec<i64> = mirrors.iter().map(|m| as_i64(&m["seq"])).collect();
            let wanted_seqs: Vec<i64> = answers["mirror_seqs_expected"]
                .as_array()
                .into_iter()
                .flatten()
                .map(as_i64)
                .collect();
            assert_eq!(mirror_seqs, wanted_seqs, "{arch}");
            let truth: BTreeMap<i64, &Value> = owner
                .iter()
                .filter(|r| r["kind"] == "truth" && as_i64(&r["obj"]) == 1)
                .map(|r| (as_i64(&r["seq"]), r))
                .collect();
            assert_eq!(truth.len(), 200, "{arch}");
            let mut lags: Vec<i64> = mirrors
                .iter()
                .map(|m| as_i64(&m["t_ms"]) - offset - as_i64(&truth[&as_i64(&m["seq"])]["t_ms"]))
                .collect();
            lags.sort();
            let dlow = as_i64(&answers["delay_tolerance_ms"][0]);
            let dhigh = as_i64(&answers["delay_tolerance_ms"][1]);
            assert!(
                dlow - 10 <= lags[lags.len() / 2] && lags[lags.len() / 2] <= dhigh + 40,
                "{arch} {}",
                lags[lags.len() / 2]
            );
            for m in &mirrors {
                assert_eq!(
                    as_i64(&m["value"]),
                    as_i64(&truth[&as_i64(&m["seq"])]["value"]),
                    "{arch}"
                );
            }
            // outage: no mirror for the outage ticks, extrapolated ticks cover it
            assert!(
                !mirrors
                    .iter()
                    .any(|m| (60..160).contains(&as_i64(&m["seq"]))),
                "{arch}"
            );
            let extrapolated = replica
                .iter()
                .filter(|r| r["kind"] == "extrapolated")
                .count() as i64;
            assert!(
                extrapolated >= as_i64(&answers["extrapolated_ticks_min"]),
                "{arch}"
            );
            // owner-only object
            let creates: Vec<i64> = owner
                .iter()
                .filter(|r| r["kind"] == "create")
                .map(|r| as_i64(&r["obj"]))
                .collect();
            assert_eq!(creates, vec![2], "{arch}");
            assert!(
                !replica
                    .iter()
                    .any(|r| r.get("obj").filter(|o| o.is_number()) == Some(&serde_json::json!(2))),
                "{arch}"
            );
        }
    }
});

fixture_group!(fnv_names, "fnv_names", |_b| {
    #[test]
    fn hashes_in_the_answers_are_fnv1a64_and_the_pair_collides() {
        skip_unless_msvc!();
        let g = built();
        let answers = &g.expected["answers"];
        if let Some(map) = answers["algorithm"]["test_vector"].as_object() {
            for (text, value) in map {
                assert_eq!(
                    format!("0x{:016x}", fnv1a64(text)),
                    value.as_str().unwrap_or_default()
                );
            }
        }
        let mut hashes = std::collections::BTreeSet::new();
        for row in answers["records"].as_array().into_iter().flatten() {
            let hash_text = row["hash"].as_str().unwrap_or_default();
            let stripped = hash_text.strip_prefix("0x").unwrap_or(hash_text);
            assert_eq!(
                u64::from_str_radix(stripped, 16).expect("hash"),
                fnv1a64(row["name"].as_str().unwrap_or_default())
            );
            hashes.insert(hash_text.to_string());
        }
        assert_eq!(hashes.len(), 64);
        let a = answers["collision"]["names"][0]
            .as_str()
            .unwrap_or_default();
        let b = answers["collision"]["names"][1]
            .as_str()
            .unwrap_or_default();
        assert_ne!(a, b);
        assert_eq!(fnv1a64(a), fnv1a64(b));
        assert!(!hashes.contains(answers["collision"]["hash"].as_str().unwrap_or_default()));
    }

    #[test]
    fn the_hash_constants_are_in_the_binary() {
        skip_unless_msvc!();
        let g = built();
        for (arch, built_arch) in &g.arches {
            let data = std::fs::read(built_arch.dir.join("fnv_names.exe")).expect("fnv_names.exe");
            let records = &g.expected["answers"]["records"];
            let mut rows: Vec<Value> = records
                .as_array()
                .into_iter()
                .flatten()
                .take(5)
                .cloned()
                .collect();
            rows.push(g.expected["answers"]["collision"].clone());
            for row in &rows {
                let hash_text = row["hash"].as_str().unwrap_or_default();
                let stripped = hash_text.strip_prefix("0x").unwrap_or(hash_text);
                let value = u64::from_str_radix(stripped, 16).expect("hash");
                let needle = if arch == "x64" {
                    value.to_le_bytes().to_vec()
                } else {
                    (value as u32).to_le_bytes().to_vec()
                };
                assert!(
                    data.windows(needle.len()).any(|w| w == needle),
                    "{arch} {row}"
                );
            }
        }
    }
});

fixture_group!(minivm, "minivm", |_b| {
    #[test]
    fn twelve_natives_ten_from_the_table() {
        skip_unless_msvc!();
        let g = built();
        let natives = g.expected["answers"]["natives"]
            .as_array()
            .expect("natives");
        assert_eq!(natives.len(), 12);
        assert_eq!(
            natives
                .iter()
                .filter(|n| n["registered_by"] == "table")
                .count(),
            10
        );
        for (arch, built_arch) in &g.arches {
            let (functions, _data) = functions_of(built_arch);
            for native in natives {
                assert!(
                    functions.contains(native["native"].as_str().unwrap_or_default()),
                    "{arch}"
                );
            }
        }
    }
});

fixture_group!(persist, "persist", |_b| {
    #[test]
    fn the_intervention_changes_only_one_value() {
        skip_unless_msvc!();
        let g = built();
        let steps: BTreeMap<String, Value> = g.expected["sequence"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| (s["id"].as_str().unwrap_or_default().to_string(), s.clone()))
            .collect();
        let before = hex_decode(
            steps["save_with_intervention"]["files"]["persist_before.dat"]["hex"]
                .as_str()
                .expect("hex"),
        );
        let after = hex_decode(
            steps["save_with_intervention"]["files"]["persist_save.dat"]["hex"]
                .as_str()
                .expect("hex"),
        );
        let changed: Vec<usize> = (0..before.len())
            .filter(|&i| before[i] != after[i])
            .collect();
        let want = as_i64(&g.expected["answers"]["intervention"]["record"]["byte_offset_of_value"])
            as usize;
        assert_eq!(changed, vec![want]);
    }
});

fixture_group!(deadlock, "deadlock", |_b| {});

fixture_group!(diff_fixture, "diff_fixture", |_b| {
    #[test]
    fn builds_differ_by_the_documented_changes() {
        skip_unless_msvc!();
        let g = built();
        for built_arch in g.arches.values() {
            let one = &built_arch.manifest["diff1.exe"];
            let two = &built_arch.manifest["diff2.exe"];
            assert_ne!(one["sha256"], two["sha256"]);
            let f1 = one["functions"].as_object().expect("functions");
            let f2 = two["functions"].as_object().expect("functions");
            assert!(f1.contains_key("df_removed"));
            assert!(!f2.contains_key("df_removed"));
            assert!(f2.contains_key("df_added"));
            assert!(!f1.contains_key("df_added"));
            for name in ["df_render", "df_mix", "df_decode_amount"] {
                assert!(f1.contains_key(name));
                assert!(f2.contains_key(name));
            }
        }
    }
});

fixture_group!(ioctl_client, "ioctl_client", |_b| {});
