//! Structure guards on `RusticQuery.java`. Port of `tests/test_query_script.py`: the behaviour itself is checked on the
//! real engine; these only keep a new decompile entry point from being added that bypasses the shared options setup.

fn script() -> String {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(repo.join("native/hydralysis-mcp/resources/scripts/RusticQuery.java"))
        .unwrap()
}

use std::path::Path;

fn count(needle: &str, text: &str) -> usize {
    text.matches(needle).count()
}

/// The method body of SIGNATURE, brace-counted from its opening brace exactly like the Python original.
fn body<'a>(text: &'a str, signature: &str) -> &'a str {
    let start = text
        .find(signature)
        .unwrap_or_else(|| panic!("{signature} not found", signature = signature));
    let open = text[start..]
        .find('{')
        .map(|i| start + i)
        .unwrap_or_else(|| panic!("{signature} has no opening brace", signature = signature));
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for (index, byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open..=index];
                }
            }
            _ => {}
        }
    }
    &text[open..]
}

#[test]
fn one_decompiler_factory_and_it_sets_options_before_opening_the_program() {
    let text = script();
    assert_eq!(count("new DecompInterface(", &text), 1);
    let factory = &text[text.find("new DecompInterface(").unwrap()..];
    assert!(factory.find("applyProgramOptions(").unwrap() < factory.find(".openProgram(").unwrap());
}

#[test]
fn options_come_from_the_program() {
    let text = script();
    let start = text.find("void applyProgramOptions(").unwrap();
    let helper = &text[start..text[start..].find("\n    }").map(|i| start + i).unwrap()];
    assert!(helper.contains("grabFromProgram(program)"));
    assert!(helper.contains("setOptions("));
}

#[test]
fn every_decompile_goes_through_a_borrowed_decompiler() {
    let text = script();
    let positions: Vec<usize> = text
        .match_indices(".decompileFunction(")
        .map(|(i, _)| i)
        .collect();
    assert!(!positions.is_empty());
    for position in positions {
        let window = &text[position.saturating_sub(400)..position];
        assert!(
            window.contains("borrow(currentProgram)"),
            "decompileFunction at byte {position} is not borrowed",
            position = position
        );
    }
}

#[test]
fn a_reused_decompiler_gets_the_options_again_when_the_program_changed() {
    let text = script();
    let start = text
        .find("seen != program.getModificationNumber()")
        .unwrap();
    let end = text[start..]
        .find("return found;")
        .map(|i| start + i)
        .unwrap();
    assert!(text[start..end].contains("applyProgramOptions(found, program)"));
}

#[test]
fn an_effect_is_reported_only_from_type_edit_and_only_through_effect() {
    let text = script();
    let edit = body(&text, "private void typeEdit(");
    for field in [
        "definition",
        "existence",
        "body",
        "name",
        "label:",
        "\"type\"",
        "comment:plate",
        "signature",
        "variable:",
    ] {
        assert!(
            edit.contains(field),
            "typeEdit is missing {field}",
            field = field
        );
    }
    assert_eq!(
        count("currentEffects.add(", &text),
        1,
        "effect() is the one writer"
    );
    let start = text.find("action.equals(\"decompile\")").unwrap();
    let end = text[start..]
        .find("out.addProperty(\"total_characters\"")
        .map(|i| start + i)
        .unwrap();
    let decompile = &text[start..end];
    assert!(!decompile.contains("effect"));
    assert!(!decompile.contains("startTransaction"));
}

#[test]
fn the_probe_is_read_only() {
    let text = script();
    for signature in ["private String probe(", "private void annotationProbe("] {
        let probe = body(&text, signature);
        for write in [
            "startTransaction",
            ".setName(",
            ".setComment(",
            ".createLabel(",
            "createData(",
            "setBody(",
        ] {
            assert!(
                !probe.contains(write),
                "{signature} must not contain {write}",
                signature = signature,
                write = write
            );
        }
    }
}

#[test]
fn verify_before_runs_before_the_edit_and_fails_the_whole_transaction() {
    let text = script();
    let apply = body(&text, "private void applyOverlays(");
    assert!(
        apply.find("verifyBefore(edit, deadline)").unwrap()
            < apply.find("typeEdit(text(edit").unwrap()
    );
    assert!(apply.contains("endTransaction(transaction, success)"));
    assert!(text.contains("class VerifyMismatch extends IllegalArgumentException"));
}

#[test]
fn a_null_state_clears_the_overlay_marker() {
    let text = script();
    assert!(body(&text, "private void applyOverlays(").contains("removeOption(STATE_OPTION)"));
}

#[test]
fn apply_overlays_and_the_probe_are_dispatched_by_name() {
    let text = script();
    for action in ["apply_overlays", "annotation_probe", "overlay_state"] {
        assert!(
            text.contains(&format!("action.equals(\"{action}\")")),
            "missing dispatch for {action}",
            action = action
        );
    }
}
