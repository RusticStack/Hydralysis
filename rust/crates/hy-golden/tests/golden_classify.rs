//! `tests/test_golden_classify.py` ported 1:1: the cause classifier on the same small synthetic
//! captures (invented C text, no engine, no game data).

use std::path::{Path, PathBuf};

use hy_golden::capture::CaptureWriter;
use hy_golden::classify::{CAUSES, compare, compare_fixtures, flipped, is_accepted, primary, render_markdown, signals};
use serde_json::{Map, Value, json};

const BASE: &str = "int demo(int param_1)\n\n{\n  int iVar1;\n\n  iVar1 = FUN_00401000(param_1);\n  if (iVar1 == 0) {\n    return 1;\n  }\n  return iVar1 + 1;\n}\n";

fn baddata() -> String {
    BASE.replace("return iVar1 + 1;", "halt_baddata();")
}
fn switch() -> String {
    BASE.replace("return iVar1 + 1;", "switch (iVar1) {\n  case 1:\n    return 2;\n  }\n  return 3;")
}
fn warn() -> String {
    format!("/* WARNING: Removing unreachable block (ram,0x00401010) */\n{BASE}")
}
fn looped() -> String {
    BASE.replace("if (iVar1 == 0)", "while (iVar1 == 0)")
}
fn conv() -> String {
    BASE.replace("int demo", "int __thiscall demo")
}
fn cast() -> String {
    BASE.replace("FUN_00401000(param_1)", "(int)FUN_00401000((char *)param_1)")
}
fn const_changed() -> String {
    BASE.replace("iVar1 + 1", "iVar1 + 2")
}
fn reorder() -> String {
    BASE.replace("if (iVar1 == 0) {\n    return 1;\n  }\n  return iVar1 + 1;", "if (iVar1 != 0) {\n    return iVar1 + 1;\n  }\n  return 1;")
}
fn locals() -> String {
    BASE.replace("  int iVar1;", "  uint iVar1;")
}
const SECRET: &str = "SECRET_GAME_IDENT_QQ";
fn secret_c() -> String {
    BASE.replace("param_1", SECRET)
}
fn store5() -> String {
    BASE.replace("  iVar1 = FUN", "  *(int *)param_1 = 5;\n  iVar1 = FUN")
}
fn store6() -> String {
    store5().replace("= 5;", "= 6;")
}
fn two() -> String {
    BASE.replace(
        "  iVar1 = FUN_00401000(param_1);",
        "  iVar1 = FUN_00401000(param_1);\n  param_1 = iVar1 << 2;\n  iVar1 = iVar1 + param_1;",
    )
}
fn two_swapped() -> String {
    two().replace("  param_1 = iVar1 << 2;\n  iVar1 = iVar1 + param_1;", "  iVar1 = iVar1 + param_1;\n  param_1 = iVar1 << 2;")
}
fn blockcomment() -> String {
    format!("/* WARNING: first line\n * second line of the note\n */\n{BASE}")
}
fn stacked() -> String {
    BASE.replace("  int iVar1;", "  int iVar1;\n  int uStack_8;").replace("  iVar1 = FUN", "  uStack_8 = 0;\n  iVar1 = FUN")
}
fn unimpl() -> String {
    BASE.replace("return iVar1 + 1;", "halt_unimplemented();")
}

struct Scratch(PathBuf);
impl Scratch {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "hy-classify-{}-{}-{}",
            tag,
            std::process::id(),
            uuid::Uuid::new_v4().as_simple().to_string()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `capture()`: rows of entry -> (status, c), extra header keys as json.
fn capture(root: &Path, name: &str, rows: &[(&str, (&str, Option<&str>))], extra: &[(String, Value)]) -> PathBuf {
    let mut header = Map::new();
    header.insert("label".into(), json!(name));
    header.insert("path".into(), json!("explicit"));
    header.insert("program_sha256".into(), json!("ab".repeat(32)));
    let mut engine = Map::new();
    engine.insert("ghidra_version".into(), json!("12.3"));
    header.insert("engine".into(), Value::Object(engine));
    for (key, value) in extra {
        header.insert(key.clone(), value.clone());
    }
    let directory = root.join(name);
    let mut writer = CaptureWriter::new(&directory, header, "standard").unwrap();
    for (entry, (status, c)) in rows {
        writer.add(
            entry,
            &format!("FUN_{:0>8}", &entry[2..]),
            json!(10),
            status,
            Some(1.0),
            *c,
            if *status == "ok" { None } else { Some("refused") },
            &[],
        );
    }
    writer.close(None);
    directory
}

// ---- Causes ------------------------------------------------------------------------------------

#[test]
fn each_cause_is_recognised() {
    let cases: Vec<(String, &str)> = vec![
        (baddata(), "bad-data-limit"),
        (switch(), "switch-jump-table"),
        (looped(), "control-flow"),
        (conv(), "calling-convention"),
        (cast(), "types-casts"),
        (const_changed(), "constants-data"),
        (reorder(), "condition-inversion"),
        (locals(), "local-types"),
    ];
    for (changed, cause) in cases {
        assert_eq!(primary(&signals(BASE, &changed)), cause, "{cause}");
    }
}

#[test]
fn warning_only_and_naming_only() {
    assert_eq!(signals(BASE, &warn()), ["warning-comment"]);
    assert_eq!(primary(&signals(BASE, &BASE.replace("param_1", "param_2"))), "variable-names");
}

#[test]
fn unmatched_is_other_and_the_list_is_never_empty() {
    assert_eq!(signals(BASE, &format!("{BASE}\nextra;")), ["other"]);
}

#[test]
fn every_cause_has_a_policy_entry() {
    for (name, _) in CAUSES {
        assert!(matches!(hy_golden::classify::policy(name).0, "accepted" | "open"));
    }
}

// ---- Rules -------------------------------------------------------------------------------------

#[test]
fn pointer_store_is_code_not_a_comment() {
    let found = signals(&store5(), &store6());
    assert!(!found.contains(&"warning-comment".to_string()));
    assert_eq!(primary(&found), "constants-data");
    assert!(!is_accepted(&found));
}

#[test]
fn comment_continuation_lines_are_comment_only_inside_an_open_block() {
    assert_eq!(signals(&blockcomment(), &blockcomment().replace("second line", "other words")), ["warning-comment"]);
    assert!(is_accepted(&signals(&blockcomment(), &blockcomment().replace("second line", "other words"))));
    assert_eq!(signals(&warn(), &warn().replace("Removing unreachable block", "Control flow encountered")), ["warning-comment"]);
}

#[test]
fn comment_change_next_to_a_code_change_is_not_comment_only() {
    let found =
        signals(&warn(), &warn().replace("Removing unreachable block", "Control flow encountered").replace("iVar1 + 1", "iVar1 + 2"));
    assert!(!found.contains(&"warning-comment".to_string()));
    assert_eq!(primary(&found), "constants-data");
}

#[test]
fn flipped_condition_with_a_store_change_is_not_accepted() {
    let both = store6().replace("iVar1 == 0", "iVar1 != 0");
    let found = signals(&store5(), &both);
    assert!(!found.contains(&"condition-inversion".to_string()));
    assert!(!is_accepted(&found));
    assert_eq!(primary(&found), "constants-data");
}

#[test]
fn flipped_condition_with_constants_in_the_body_is_not_accepted() {
    let found = signals(BASE, &reorder().replace("iVar1 + 1", "iVar1 + 2"));
    assert!(!found.contains(&"condition-inversion".to_string()));
    assert!(!is_accepted(&found));
}

#[test]
fn pure_flip_is_accepted() {
    let found = signals(BASE, &reorder());
    assert_eq!(primary(&found), "condition-inversion");
    assert!(is_accepted(&found));
}

#[test]
fn operator_is_compared_not_only_the_operands() {
    assert!(!signals(BASE, &BASE.replace("iVar1 == 0", "iVar1 < 0")).contains(&"condition-inversion".to_string()));
    let lt = BASE.replace("iVar1 == 0", "iVar1 < 0");
    // the negation with the branches swapped, and the mirror alone, are presentation differences
    assert!(signals(&lt, &reorder().replace("iVar1 != 0", "iVar1 >= 0")).contains(&"condition-inversion".to_string()));
    assert!(signals(&lt, &lt.replace("iVar1 < 0", "0 > iVar1")).contains(&"condition-inversion".to_string()));
    assert!(!signals(&lt, &lt.replace("iVar1 < 0", "iVar1 >= 0")).contains(&"condition-inversion".to_string()));
    assert!(!signals(&lt, &lt.replace("iVar1 < 0", "iVar1 > 0")).contains(&"condition-inversion".to_string()));
    assert!(!signals(&lt, &lt.replace("iVar1 < 0", "0 < iVar1")).contains(&"condition-inversion".to_string()));
}

#[test]
fn lone_polarity_flip_is_not_accepted() {
    let found = signals(BASE, &BASE.replace("iVar1 == 0", "iVar1 != 0"));
    assert!(!found.contains(&"condition-inversion".to_string()));
    assert!(!is_accepted(&found));
}

#[test]
fn compound_condition_needs_the_connective_to_swap() {
    let a = BASE.replace("iVar1 == 0", "iVar1 < 0 && param_1 < 3");
    let moved = reorder().replace("iVar1 != 0", "iVar1 < 0 && param_1 < 3"); // branches swapped, condition text replaced below
    let same = moved.replace("iVar1 < 0 && param_1 < 3", "iVar1 >= 0 && param_1 >= 3");
    let demorgan = moved.replace("iVar1 < 0 && param_1 < 3", "iVar1 >= 0 || param_1 >= 3");
    assert!(!signals(&a, &same).contains(&"condition-inversion".to_string()));
    assert!(signals(&a, &demorgan).contains(&"condition-inversion".to_string()));
}

#[test]
fn equality_must_be_negated_in_a_compound_condition() {
    // == with && must become != with ||; keeping == while only the connective swaps is a different test
    assert!(!flipped("if (a == 1 && b == 2) {", "if (a == 1 || b == 2) {"));
    assert!(!flipped("if (a < 0 && b == 3) {", "if (a >= 0 || b == 3) {"));
    assert!(!flipped("if (a != 1 && b != 2) {", "if (a != 1 || b != 2) {"));
    assert!(flipped("if (a == 1 && b == 2) {", "if (a != 1 || b != 2) {"));
    assert!(flipped("if (a < 0 && b == 3) {", "if (a >= 0 || b != 3) {"));
    let a = BASE.replace("iVar1 == 0", "iVar1 == 1 && param_1 == 2");
    let wrong = reorder().replace("iVar1 != 0", "iVar1 == 1 || param_1 == 2");
    let right = reorder().replace("iVar1 != 0", "iVar1 != 1 || param_1 != 2");
    assert!(!signals(&a, &wrong).contains(&"condition-inversion".to_string()));
    assert!(signals(&a, &right).contains(&"condition-inversion".to_string()));
}

#[test]
fn constants_are_a_multiset() {
    let found = signals(BASE, &BASE.replace("iVar1 + 1", "iVar1 + 1 + 1"));
    assert!(found.contains(&"constants-data".to_string()));
}

#[test]
fn operand_swap_alone_is_not_a_constants_change() {
    let found = signals(BASE, &BASE.replace("iVar1 == 0", "0 == iVar1"));
    assert!(!found.contains(&"constants-data".to_string()));
    assert!(is_accepted(&found));
}

#[test]
fn block_reorder() {
    let found = signals(&two(), &two_swapped());
    assert_eq!(primary(&found), "block-reorder");
    assert!(is_accepted(&found));
    assert_ne!(primary(&signals(&two(), &two_swapped().replace("<< 2", "<< 3"))), "block-reorder");
}

#[test]
fn stack_layout() {
    assert!(signals(BASE, &stacked()).contains(&"stack-layout".to_string()));
    assert!(!signals(BASE, &const_changed()).contains(&"stack-layout".to_string()));
}

#[test]
fn unimplemented_instruction() {
    assert_eq!(primary(&signals(BASE, &unimpl())), "unimplemented-instruction");
    assert!(!signals(BASE, &baddata()).contains(&"unimplemented-instruction".to_string()));
}

#[test]
fn accepted_count_excludes_a_function_with_another_signal() {
    let work = Scratch::new("accepted-split");
    let a = capture(work.path(), "a", &[("0x401000", ("ok", Some(store5().as_str()))), ("0x401010", ("ok", Some(BASE)))], &[]);
    let b = capture(
        work.path(),
        "b",
        &[
            ("0x401000", ("ok", Some(store6().replace("iVar1 == 0", "iVar1 != 0").as_str()))),
            ("0x401010", ("ok", Some(reorder().as_str()))),
        ],
        &[],
    );
    let report = compare(&a, &b, None).unwrap();
    assert_eq!(report["changed"], 2);
    assert_eq!(report["accepted_functions"], 1);
    assert_eq!(report["open_functions"], 1);
    assert_eq!(report["accepted_by_cause"]["condition-inversion"], 1);
}

#[test]
fn accepted_primary_with_an_open_secondary_signal_is_not_accepted() {
    // condition-inversion primary (branches swapped) plus a new else: control-flow matches too, so the function stays open
    let with_else = reorder().replace("  }\n  return 1;", "  } else {\n    return 1;\n  }");
    let found = signals(BASE, &with_else);
    assert_eq!(primary(&found), "condition-inversion");
    assert!(found.contains(&"control-flow".to_string()));
    assert!(!is_accepted(&found));
    assert!(is_accepted(&signals(BASE, &reorder())));
}

// ---- Reports -----------------------------------------------------------------------------------

fn pair(tmp: &Path) -> (PathBuf, PathBuf) {
    let a = capture(
        tmp,
        "a",
        &[
            ("0x401000", ("ok", Some(BASE))),
            ("0x401010", ("ok", Some(BASE))),
            ("0x401020", ("ok", Some(BASE))),
            ("0x401030", ("ok", Some(BASE))),
            ("0x401040", ("ok", Some(BASE))),
        ],
        &[("options".into(), json!({"x": "1"}))],
    );
    let b = capture(
        tmp,
        "b",
        &[
            ("0x401000", ("ok", Some(BASE))),
            ("0x401010", ("ok", Some(baddata().as_str()))),
            ("0x401020", ("ok", Some(switch().as_str()))),
            ("0x401030", ("ok", Some(warn().as_str()))),
            ("0x401040", ("ok", Some(secret_c().as_str()))),
        ],
        &[("options".into(), json!({"x": "1", "maxBadData": "1000000"}))],
    );
    (a, b)
}

#[test]
fn counts_by_cause_and_policy() {
    let work = Scratch::new("classify");
    let (a, b) = pair(work.path());
    let report = compare(&a, &b, None).unwrap();
    assert_eq!(report["functions_compared"], 5);
    assert_eq!(report["identical_or_normalised"], 1);
    assert_eq!(report["changed"], 4);
    assert_eq!(report["match_pct"].as_f64().unwrap(), 20.0);
    let sum: u64 = report["by_primary_cause"].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum();
    assert_eq!(sum, 4);
    assert_eq!(report["by_primary_cause"]["bad-data-limit"], 1);
    assert_eq!(report["by_primary_cause"]["switch-jump-table"], 1);
    assert_eq!(report["accepted_functions"].as_u64().unwrap() + report["open_functions"].as_u64().unwrap(), 4);
    assert!(report["reported_not_gated"].as_bool().unwrap());
}

#[test]
fn pinned_option_is_not_counted_as_an_options_difference() {
    let work = Scratch::new("classify");
    let (a, b) = pair(work.path());
    let options = &compare(&a, &b, None).unwrap()["options"];
    assert!(options["equal_apart_from_pinned"].as_bool().unwrap());
    assert_eq!(options["pinned_in_B"], "1000000");
    assert!(options["pinned_in_A"].is_null());
}

#[test]
fn other_option_difference_is_named() {
    let work = Scratch::new("classify");
    let a = capture(work.path(), "a", &[("0x401000", ("ok", Some(BASE)))], &[("options".into(), json!({"x": "1"}))]);
    let b = capture(work.path(), "b", &[("0x401000", ("ok", Some(BASE)))], &[("options".into(), json!({"x": "2"}))]);
    let options = &compare(&a, &b, None).unwrap()["options"];
    assert!(!options["equal_apart_from_pinned"].as_bool().unwrap());
    assert_eq!(options["differing_other_than_pinned"], json!(["x"]));
}

#[test]
fn unpinned_effect() {
    let work = Scratch::new("classify");
    let (a, b) = pair(work.path());
    // unpinned: the bad-data function is cut short, the pinned capture is not
    let u = capture(
        work.path(),
        "u",
        &[
            ("0x401000", ("ok", Some(BASE))),
            ("0x401010", ("ok", Some(baddata().as_str()))),
            ("0x401020", ("ok", Some(switch().as_str()))),
            ("0x401030", ("ok", Some(warn().as_str()))),
            ("0x401040", ("ok", Some(BASE))),
        ],
        &[("options".into(), json!({"x": "1", "maxBadData": "4"}))],
    );
    let report = compare(&a, &b, Some(&u)).unwrap();
    let effect = &report["maxBadData_effect"];
    assert_eq!(effect["functions_with_bad_data_text_unpinned"], 1);
    assert_eq!(report["functions_with_bad_data_text"], json!({"A": 0, "B": 1}));
    assert_eq!(effect["changed_in_both"], 3);
    assert_eq!(effect["changed_only_when_pinned"], 1);
    assert_eq!(effect["changed_only_when_unpinned"], 0);
    assert_eq!(effect["functions_where_pinned_and_unpinned_B_differ"], 1);
}

#[test]
fn report_holds_no_c_text_name_or_address() {
    let work = Scratch::new("classify");
    let (a, b) = pair(work.path());
    let report = compare(&a, &b, None).unwrap();
    let text = serde_json::to_string(&report).unwrap() + &render_markdown(&report);
    assert!(!report["contains_c_text"].as_bool().unwrap());
    for forbidden in [SECRET, "iVar1", "FUN_0", "0x4010", "halt_baddata"] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn different_program_or_path_is_refused() {
    let work = Scratch::new("classify");
    let a = capture(work.path(), "a", &[("0x401000", ("ok", Some(BASE)))], &[]);
    let b = capture(work.path(), "b", &[("0x401000", ("ok", Some(BASE)))], &[("program_sha256".into(), json!("cd".repeat(32)))]);
    assert!(compare(&a, &b, None).is_err());
    let c = capture(work.path(), "c", &[("0x401000", ("ok", Some(BASE)))], &[("path".into(), json!("production"))]);
    assert!(compare(&a, &c, None).is_err());
}

#[test]
fn failed_functions_are_counted_not_classified() {
    let work = Scratch::new("classify");
    let a = capture(work.path(), "a", &[("0x401000", ("ok", Some(BASE))), ("0x401010", ("ok", Some(BASE)))], &[]);
    let b = capture(work.path(), "b", &[("0x401000", ("ok", Some(BASE))), ("0x401010", ("failed", None))], &[]);
    let report = compare(&a, &b, None).unwrap();
    assert_eq!(report["counts"]["failed_only_in_B"], 1);
    assert_eq!(report["changed"], 0);
}

#[test]
fn exit_status_is_zero_whatever_the_match_and_two_on_a_bad_path() {
    let work = Scratch::new("classify");
    let (a, b) = pair(work.path());
    let out = work.path().join("r.json");
    let args: Vec<String> = [
        "classify",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--json",
        out.to_str().unwrap(),
        "--markdown",
        work.path().join("r.md").to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(hy_golden::classify::main(&args), 0);
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(written["match_pct"].as_f64().unwrap(), 20.0);
    let bad: Vec<String> =
        ["classify", work.path().join("nope").to_str().unwrap(), b.to_str().unwrap()].iter().map(|s| s.to_string()).collect();
    assert_eq!(hy_golden::classify::main(&bad), 2);
}

#[test]
fn fixtures_command() {
    let work = Scratch::new("classify");
    for root in ["ra", "rb"] {
        for fx in ["f1", "f2"] {
            let changed = root == "rb" && fx == "f2";
            let second = if changed { const_changed() } else { BASE.to_string() };
            capture(
                &work.path().join(root).join(fx),
                "explicit",
                &[("0x401000", ("ok", Some(BASE))), ("0x401010", ("ok", Some(second.as_str())))],
                &[],
            );
        }
    }
    let report = compare_fixtures(&work.path().join("ra"), &work.path().join("rb")).unwrap();
    let mut names: Vec<&str> = report["fixtures"].as_object().unwrap().keys().map(String::as_str).collect();
    names.sort();
    assert_eq!(names, ["f1", "f2"]);
    assert_eq!(report["totals"], json!({"compared": 4, "identical": 3, "changed": 1}));
}
