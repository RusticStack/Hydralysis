//! Port of `tests/test_release.py`: release preparation (Z14) — version consistency, the changelog, the policy text and the
//! release workflow, as plain functions of text. The workflow checks parse release.yml into its steps with the same minimal
//! YAML reader as the Python original and assert on the commands a step really runs.

use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("the repository root")
}

fn read(rel: &str) -> String {
    // Python's read_text uses universal newlines: CRLF reads as LF, as the workflow files checkout on Windows.
    fs::read_to_string(repository().join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}", rel = rel, e = e))
        .replace("\r\n", "\n")
}

/// `testlib._pin`: the engine pin of `hy-orch/src/connection.rs`, so a bump moves the test too.
fn pin(name: &str) -> String {
    let text = read("rust/crates/hy-orch/src/connection.rs");
    let pattern = format!("pub const {name}: [^=]+= (.+);");
    let found = Regex::new(&pattern).expect("pin pattern").captures(&text);
    let Some(found) = found else {
        panic!("no pin {name} in hy-orch/src/connection.rs", name = name)
    };
    found[1].trim().trim_matches('"').to_string()
}

fn version() -> String {
    // tomllib's answer for the one key of this file: [package] version.
    let text = read("rust/crates/hydralysis-mcp/Cargo.toml");
    let mut in_package = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[package]";
            continue;
        }
        if in_package && trimmed.starts_with("version") {
            let (_, value) = trimmed.split_once('=').expect("version assignment");
            return value.trim().trim_matches('"').to_string();
        }
    }
    panic!("no package version in rust/crates/hydralysis-mcp/Cargo.toml")
}

#[derive(Default)]
struct Step {
    name: Option<String>,
    uses: Option<String>,
    shell: Option<String>,
    if_condition: Option<String>,
    continue_on_error: Option<String>,
    with: Vec<(String, String)>,
    run: Vec<String>,
    other_keys: Vec<String>,
}

impl Step {
    fn get_with(&self, key: &str) -> Option<&str> {
        self.with
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }
}

/// `workflow_steps`: the steps of release.yml's build job. A step starts with `- ` at the steps' indent; `run: |` collects
/// the deeper lines — the same minimal YAML reader as the Python original, line for line.
fn workflow_steps(text: &str) -> Vec<Step> {
    let lines: Vec<&str> = text.lines().collect();
    let build = lines
        .iter()
        .position(|line| *line == "  build:")
        .expect("a build job");
    let mut start = None;
    for (i, line) in lines.iter().enumerate() {
        if i > build && line.trim() == "steps:" {
            start = Some(i);
            break;
        }
    }
    let start = start.expect("steps");
    let mut steps: Vec<Step> = Vec::new();
    let mut item_indent: Option<usize> = None;
    let mut key_indent = 0usize;
    let mut in_with = false;
    let comment = Regex::new(r"\s+#.*$").unwrap();
    let mut i = start + 1;
    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if item_indent.is_none() {
            item_indent = Some(indent);
        }
        let item = item_indent.unwrap();
        let body: String;
        if indent < item {
            break;
        }
        if indent == item {
            if !line.trim_start().starts_with("- ") {
                break;
            }
            steps.push(Step::default());
            in_with = false;
            body = line.trim_start()[2..].to_string();
            key_indent = indent + 2;
        } else {
            body = line.trim().to_string();
        }
        let (key, _, value) = {
            let partition: Vec<&str> = body.splitn(2, ':').collect();
            let key = partition[0].trim().to_string();
            let value = partition.get(1).copied().unwrap_or("").trim().to_string();
            (key, "", value)
        };
        let step = steps.last_mut().expect("a step");
        if indent > key_indent && in_with {
            step.with.push((key, value));
        } else if key == "run" && (value == "|" || value == "|-" || value == ">") {
            i += 1;
            while i < lines.len()
                && (lines[i].trim().is_empty()
                    || lines[i].len() - lines[i].trim_start().len() > key_indent)
            {
                step.run.push(lines[i].trim().to_string());
                i += 1;
            }
            continue;
        } else if key == "run" {
            step.run.push(value);
        } else if key == "with" {
            in_with = true;
        } else {
            let cleaned = comment.replace(&value, "").to_string();
            match key.as_str() {
                "name" => step.name = Some(cleaned),
                "uses" => step.uses = Some(cleaned),
                "shell" => step.shell = Some(cleaned),
                "if" => step.if_condition = Some(cleaned),
                "continue-on-error" => step.continue_on_error = Some(cleaned),
                _ => step.other_keys.push(key.clone()),
            }
            in_with = key == "with";
        }
        i += 1;
    }
    steps
}

/// `live`: the lines a shell executes: no blank lines, no comments.
fn live(run: &[String]) -> Vec<&str> {
    run.iter()
        .map(String::as_str)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

// ---- VersionTests -------------------------------------------------------------------------------------------------

#[test]
fn the_executable_and_its_catalog_agree() {
    let catalog: serde_json::Value =
        serde_json::from_str(&read("rust/crates/hydralysis-mcp/catalog.json")).expect("catalog JSON");
    assert_eq!(catalog["version"].as_str().expect("version"), version());
}

#[test]
fn changelog_names_the_version_family() {
    let version = version();
    let family: Vec<&str> = version.split('.').collect();
    let needle = format!("({}.{}.0", family[0], family[1]);
    assert!(read("CHANGELOG.md").contains(&needle), "{needle}");
}

// ---- ChangelogTests -----------------------------------------------------------------------------------------------

#[test]
fn carries_the_050_note() {
    let text = read("CHANGELOG.md");
    for needle in [
        "`saved`",
        "`overlay_save_debounce_s`",
        "`.sync.lock`",
        "`options.as`",
        "hydra.4",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn states_the_limits() {
    let text = read("CHANGELOG.md");
    for needle in ["Windows x64", "ReFS", "one-way upgrade", "restart"] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn no_strong_claims_or_gui() {
    for rel in ["CHANGELOG.md", "docs/versioning.md"] {
        let text = read(rel).to_lowercase();
        for banned in ["never corrupt", "never block", "any number of", " gui"] {
            assert!(!text.contains(banned), "{rel}: {banned}");
        }
    }
}

// ---- VersioningTests ----------------------------------------------------------------------------------------------

#[test]
fn policy_sections() {
    let text = read("docs/versioning.md");
    for needle in [
        "What a version means",
        "Which release pins which engine",
        "Rolling back a pin",
        "Upgrade and backup policy",
        "bump-hydra",
        "confirm_one_way_upgrade",
        "private",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
}

#[test]
fn current_pin_is_in_the_table() {
    assert!(read("docs/versioning.md").contains(&pin("RELEASE")));
}

// ---- WorkflowTests ------------------------------------------------------------------------------------------------

fn release_yml() -> String {
    read(".github/workflows/release.yml")
}

fn step<'a>(steps: &'a [Step], name_prefix: &str) -> (usize, &'a Step) {
    let found: Vec<(usize, &Step)> = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| step.name.as_deref().unwrap_or("").starts_with(name_prefix))
        .collect();
    assert_eq!(found.len(), 1, "{name_prefix}");
    (found[0].0, found[0].1)
}

fn assert_unconditional(step: &Step) {
    let name = step.name.as_deref().unwrap_or("");
    assert!(step.if_condition.is_none(), "{name}");
    assert!(step.continue_on_error.is_none(), "{name}");
    let banned = Regex::new(r"\|\|\s*(true|:)(\s|$)|set \+e").expect("banned");
    for line in live(&step.run) {
        assert!(!banned.is_match(line), "{line}");
    }
}

#[test]
fn triggers_are_dispatch_and_tag_only() {
    let text = release_yml();
    assert!(text.contains("workflow_dispatch:"));
    assert!(text.contains("tags: [\"v*\"]"));
    assert!(!text.contains("pull_request"));
}

#[test]
fn no_step_may_fail_silently() {
    assert!(!release_yml().contains("continue-on-error"));
}

#[test]
fn builds_the_executable_and_checksums() {
    let text = release_yml();
    let steps = workflow_steps(&text);
    let (build_i, build) = step(&steps, "Build the single executable");
    assert_unconditional(build);
    assert_eq!(live(&build.run), ["cargo xtask dist --out dist"]);
    let (sums_i, sums) = step(&steps, "SHA256SUMS");
    assert_unconditional(sums);
    assert_eq!(sums.shell.as_deref(), Some("bash")); // bash -eo pipefail: a failing line fails the step
    assert_eq!(
        live(&sums.run)[..2],
        [
            "cd dist",
            "sha256sum hydralysis.exe hydralysis.pdb > SHA256SUMS"
        ]
    );
    let upload: Vec<(usize, &Step)> = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| {
            step.uses
                .as_deref()
                .unwrap_or("")
                .starts_with("actions/upload-artifact@")
        })
        .collect();
    assert_eq!(upload.len(), 1);
    let (upload_i, upload_step) = upload[0];
    // a dry run uploads the artifact; a tag push attaches the same files to the draft release instead
    assert_eq!(
        upload_step.if_condition.as_deref(),
        Some("github.ref_type != 'tag'")
    );
    assert_eq!(upload_step.get_with("path"), Some("dist/*"));
    assert_eq!(upload_step.get_with("if-no-files-found"), Some("error"));
    let (verify_i, _) = step(&steps, "Verify the executable alone in an empty folder");
    assert!(build_i < sums_i);
    assert!(sums_i < upload_i);
    assert!(build_i < verify_i);
    assert!(verify_i < upload_i); // nothing is attached before the executable was checked
}

#[test]
fn no_python_package_is_built_or_installed() {
    let text = release_yml();
    for banned in [
        "maturin",
        "build_wheel",
        "smoke_wheel",
        "pip install",
        "build_native",
        "*.whl",
    ] {
        assert!(!text.contains(banned), "{banned}");
    }
}

#[test]
fn tag_must_equal_version() {
    assert!(release_yml().contains("\"${GITHUB_REF_NAME}\" != \"v${version}\""));
}

#[test]
fn release_is_a_draft_on_tags_only() {
    let text = release_yml();
    assert!(text.contains("--draft"));
    assert!(text.contains("github.ref_type == 'tag'"));
    assert!(!text.contains("--latest"));
    assert!(!text.contains("gh repo edit"));
    assert!(!text.contains("visibility"));
}

#[test]
fn actions_are_pinned_by_sha() {
    let uses_line = Regex::new(r"^\s*(?:- )?uses:\s+(\S+)").expect("uses");
    let sha = Regex::new(r"@[0-9a-f]{40}$").expect("sha");
    for line in release_yml().lines() {
        if let Some(found) = uses_line.captures(line) {
            let action = &found[1];
            if !action.starts_with("./.github/workflows/") {
                // a workflow of this repository, same commit
                assert!(sha.is_match(action), "{line}");
            }
        }
    }
}

#[test]
fn the_draft_body_is_this_versions_section_only() {
    let text = release_yml();
    assert!(!text.contains("--notes-file CHANGELOG.md"));
    assert!(text.contains("awk -v h=\"## ${VERSION}\""));
    assert!(text.contains("--notes-file \"$RUNNER_TEMP/notes.md\""));
}

#[test]
fn the_release_waits_for_the_rust_and_engine_jobs() {
    let text = release_yml();
    // tests.yml runs unless .github/local-test-record.json covers this commit (only documents or workflows changed)
    let tests_job = Regex::new(
        r"\n  tests:\n    needs: local\n    if: needs\.local\.outputs\.tested != 'true'\n    uses: \./\.github/workflows/tests\.yml\n",
    )
    .expect("tests job");
    assert!(tests_job.is_match(&text));
    let build_needs =
        Regex::new(r"\n  build:\n    needs: \[local, tests\]\n").expect("build needs");
    assert!(build_needs.is_match(&text));
    assert!(text.contains("needs.tests.result == 'success' || needs.tests.result == 'skipped'"));
    assert!(text.contains("grep -v -E '\\.md$|^\\.github/'"));
    let tests = read(".github/workflows/tests.yml");
    assert!(tests.contains("\n  workflow_call:\n"));
    assert!(Regex::new(r"\n  rust:\n").expect("rust").is_match(&tests));
    assert!(Regex::new(r"\n  engine:\n")
        .expect("engine")
        .is_match(&tests));
}

#[test]
fn checks_the_executable_alone() {
    // In an empty folder the built executable reports the tag version and `backend inspect` reports ready. The tag step is
    // the one that fails on a tag other than v<version> and exports VERSION.
    let text = release_yml();
    let steps = workflow_steps(&text);
    let (tag_i, tag) = step(&steps, "Tag matches the executable's version");
    assert_unconditional(tag);
    assert_eq!(tag.shell.as_deref(), Some("bash"));
    let tag_lines = live(&tag.run);
    assert!(tag_lines
        .iter()
        .any(|line| line.contains("\"${GITHUB_REF_NAME}\" != \"v${version}\"")));
    assert!(tag_lines
        .iter()
        .any(|line| line.contains("rust/crates/hydralysis-mcp/Cargo.toml")));
    assert!(tag_lines.contains(&"echo \"VERSION=$version\" >> \"$GITHUB_ENV\""));
    let (build_i, _) = step(&steps, "Build the single executable");
    let (verify_i, verify) = step(&steps, "Verify the executable alone in an empty folder");
    assert_unconditional(verify);
    assert_eq!(verify.shell.as_deref(), Some("bash"));
    assert!(tag_i < verify_i);
    assert!(build_i < verify_i);
    let lines = live(&verify.run);
    let expected: [&[&str]; 4] = [
        &["cp dist/hydralysis.exe \"$RUNNER_TEMP/fresh/\""],
        &["test \"$(./hydralysis.exe --version)\" = \"hydralysis ${VERSION}\""],
        &["./hydralysis.exe backend inspect", "inspect.json"],
        &[
            "python -c",
            "json.load(open('inspect.json'))",
            "assert r.get('ready') is True",
        ],
    ];
    let mut at: i32 = -1;
    for parts in expected {
        let hits: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| {
                line.starts_with(parts[0]) && parts[1..].iter().all(|part| line.contains(part))
            })
            .map(|(n, _)| n)
            .collect();
        assert!(!hits.is_empty(), "{parts:?}");
        assert!(hits[0] as i32 > at, "{parts:?}"); // in this order
        at = hits[0] as i32;
    }
}
