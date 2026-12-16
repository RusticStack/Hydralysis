//! `tests/test_engine_scripts.py` ported: `ghidra_run` of `hydralysis.exe` on the real engine.
//! The executable stages a script into `<root>/hydra/user-scripts` (with `owners.json`) and the
//! engine runs it; the job record is `<root>/jobs/job-*.json`.

#[path = "engine_real_world.rs"]
mod world;
use world::*;

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn binary() -> Option<PathBuf> {
    hy_test_harness::host::exe_path()
}

const NAME_OF_FIRST: &str = r#"import ghidra.app.script.GhidraScript;
public class %(cls)s extends GhidraScript {
    public void run() throws Exception {
        println("first=" + currentProgram.getFunctionManager().getFunctions(true).next().getName());
    }
}
"#;

const MARK: &str = r#"import ghidra.app.script.GhidraScript;
public class %(cls)s extends GhidraScript {
    public void run() throws Exception {
        println("%(text)s args=" + getScriptArgs().length + " program=" + currentProgram.getName());
    }
}
"#;

const RENAME_FIRST: &str = r#"import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;
public class Mutate extends GhidraScript {
    public void run() throws Exception {
        var function = currentProgram.getFunctionManager().getFunctions(true).next();
        function.setName("zz_mutated_by_script", SourceType.USER_DEFINED);
        println("renamed=" + function.getName());
    }
}
"#;

const OLD_STYLE: &str = r#"// Usage: OldCount <prefix>   counts the functions whose name starts with the prefix
//@category Hydralysis.Tests
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
public class OldCount extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String prefix = args.length > 0 ? args[0] : "";
        int total = 0, matching = 0;
        for (Function f = getFirstFunction(); f != null; f = getFunctionAfter(f)) {
            total++;
            if (f.getName().startsWith(prefix)) matching++;
        }
        println("total=" + total + " matching=" + matching);
    }
}
"#;

const BROKEN: &str = r#"import ghidra.app.script.GhidraScript;
public class Broken extends GhidraScript {
    public void run() throws Exception { int x = "not an int"; }
}
"#;

fn mark(cls: &str, text: &str) -> String {
    MARK.replace("%(cls)s", cls).replace("%(text)s", text)
}

/// The shared staging fixture of the class: one prepared project plus a copy of it, a scripts
/// folder each, the daemon already running.
struct Staging {
    world: World,
    folder: PathBuf,
    copy: PathBuf,
    scripts: PathBuf,
    original_hash: String,
    daemon_pid: i64,
    staged: PathBuf,
}

impl Staging {
    fn new() -> Option<Self> {
        let mut world = World::new(Path::new(&target_binary()), "scripts", "fixture", json!({}))?;
        let folder = world.project_folder();
        let scripts = world.root.join("my-scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        let target = world.ask("status", "", None, 300, json!({}))["target"].clone();
        let record = json!({
            "gpr": target["gpr"],
            "program": target["program"],
            "exe": world.exe.to_string_lossy(),
            "scripts": scripts.to_string_lossy(),
        });
        // a COPY of the prepared project for the mutating script: the original's tree hash is the control
        let copy = world.root.join("project-copy");
        copy_dir(&folder, &copy);
        let gpr = std::fs::read_dir(&copy)
            .unwrap()
            .flatten()
            .find(|entry| entry.file_name().to_string_lossy().ends_with(".gpr"))
            .map(|entry| entry.path().to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut copied = record.clone();
        copied["gpr"] = json!(gpr);
        world.settings["targets"] = json!({"scripted": record, "scripted-copy": copied});
        world.write_config();
        let original_hash = tree_hash(&folder);
        // the daemon is running before any script is staged
        world.ask("functions", "", Some("scripted"), 300, json!({"limit": 3}));
        let daemon_pid = world
            .engine()
            .call("status", json!({}))
            .unwrap_or(json!({}))["pid"]
            .as_i64()
            .unwrap_or(0);
        let staged = world.data.join("hydra").join("user-scripts");
        Some(Self {
            world,
            folder,
            copy,
            scripts,
            original_hash,
            daemon_pid,
            staged,
        })
    }

    fn write(&self, name: &str, text: &str, folder: Option<&Path>) -> PathBuf {
        let path = folder.unwrap_or(&self.scripts).join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn run_script(&mut self, name: &str, args: &[&str], target: &str) -> Result<String, Refused> {
        self.world.main.tool(
            "ghidra_run",
            &json!({"target": target, "script": name, "args": args, "timeout_s": 120}),
            Duration::from_secs(600),
        )
    }

    fn latest_job(&self, script: &str) -> Value {
        let jobs = self.world.data.join("jobs");
        let mut rows: Vec<Value> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(jobs) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("job-") && name.ends_with(".json") {
                    if let Ok(row) = serde_json::from_str::<Value>(
                        &std::fs::read_to_string(entry.path()).unwrap_or_default(),
                    ) {
                        if row["script"].as_str() == Some(script) {
                            rows.push(row);
                        }
                    }
                }
            }
        }
        rows.sort_by_key(|row| row["started_at"].as_i64().unwrap_or(0));
        rows.last().cloned().unwrap_or(json!({}))
    }

    fn daemon_pid_now(&self) -> i64 {
        self.world
            .engine()
            .call("status", json!({}))
            .unwrap_or(json!({}))["pid"]
            .as_i64()
            .unwrap_or(0)
    }
}

fn copy_dir(source: &Path, target: &Path) {
    std::fs::create_dir_all(target).unwrap();
    for entry in std::fs::read_dir(source).unwrap().flatten() {
        let destination = target.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &destination);
        } else {
            std::fs::copy(entry.path(), destination).unwrap();
        }
    }
}

#[test]
fn a_java_script_staged_after_the_daemon_started_runs() {
    if skip_unless_real() {
        return;
    }
    let Some(mut staging) = Staging::new() else {
        return;
    };
    staging.write("Late.java", &mark("Late", "late-mark"), None);
    let output = staging
        .run_script("Late", &["a", "b", "c"], "scripted")
        .expect("the script runs");
    assert!(output.contains("late-mark args=3"), "{output}");
    assert!(output.contains("state=done"), "{output}");
    assert_eq!(
        staging.daemon_pid_now(),
        staging.daemon_pid,
        "the daemon was restarted for the script"
    );
    assert!(staging.staged.join("Late.java").is_file());
    assert_eq!(staging.latest_job("Late.java")["state"], json!("done"));
    staging.world.close();
}

#[test]
fn a_changed_script_of_the_same_name_runs_its_new_text() {
    if skip_unless_real() {
        return;
    }
    let Some(mut staging) = Staging::new() else {
        return;
    };
    staging.write("Edit.java", &mark("Edit", "version-one"), None);
    assert!(staging
        .run_script("Edit", &[], "scripted")
        .unwrap_or_default()
        .contains("version-one"));
    staging.write("Edit.java", &mark("Edit", "version-two"), None);
    let output = staging
        .run_script("Edit", &[], "scripted")
        .unwrap_or_default();
    assert!(output.contains("version-two"), "{output}");
    assert!(!output.contains("version-one"), "{output}");
    staging.world.close();
}

#[test]
fn a_different_script_of_the_same_name_from_another_folder_is_refused() {
    if skip_unless_real() {
        return;
    }
    let Some(mut staging) = Staging::new() else {
        return;
    };
    let other = staging.world.root.join("other-scripts");
    std::fs::create_dir_all(&other).unwrap();
    staging.write("Same.java", &mark("Same", "from-first"), None);
    staging.write("Same.java", &mark("Same", "from-other"), Some(&other));
    let mut scripted = staging.world.settings["targets"]["scripted"].clone();
    scripted["scripts"] = json!(other.to_string_lossy());
    staging.world.settings["targets"]["scripted-other"] = scripted;
    staging.world.write_config();
    assert!(staging
        .run_script("Same", &[], "scripted")
        .unwrap_or_default()
        .contains("from-first"));
    let caught = staging
        .run_script("Same", &[], "scripted-other")
        .expect_err("a refusal");
    assert!(caught.0.contains("ValueError"), "{}", caught.0);
    assert!(caught.0.contains("a different Same.java"), "{}", caught.0);
    let staged = std::fs::read_to_string(staging.staged.join("Same.java")).unwrap_or_default();
    assert!(
        staged.contains("from-first"),
        "the refused script must not replace the staged one"
    );
    let owners: Value = serde_json::from_str(
        &std::fs::read_to_string(staging.staged.join("owners.json")).unwrap_or_default(),
    )
    .unwrap_or(json!({}));
    let resolved = staging
        .scripts
        .join("Same.java")
        .canonicalize()
        .unwrap_or_else(|_| staging.scripts.join("Same.java"));
    // canonicalize answers in the verbatim form; the host records the plain path
    let resolved = resolved.to_string_lossy();
    let resolved = resolved.strip_prefix(r"\\?\").unwrap_or(&resolved);
    assert_eq!(owners["Same.java"], json!(resolved));
    staging.world.close();
}

#[test]
fn the_name_of_a_hydralysis_script_is_refused() {
    if skip_unless_real() {
        return;
    }
    let Some(mut staging) = Staging::new() else {
        return;
    };
    staging.write("RusticQuery.java", &mark("RusticQuery", "impostor"), None);
    let caught = staging
        .run_script("RusticQuery", &[], "scripted")
        .expect_err("a refusal");
    assert!(
        caught.0.contains("one of Hydralysis's own scripts"),
        "{}",
        caught.0
    );
    staging.world.close();
}

#[test]
fn a_compile_error_is_reported_with_the_compiler_text_and_the_daemon_takes_the_next_script() {
    if skip_unless_real() {
        return;
    }
    let Some(mut staging) = Staging::new() else {
        return;
    };
    staging.write("Broken.java", BROKEN, None);
    let caught = staging
        .run_script("Broken", &[], "scripted")
        .expect_err("a refusal");
    assert!(caught.0.contains("script did not load"), "{}", caught.0);
    assert!(
        caught
            .0
            .contains("Broken.java:3: error: incompatible types"),
        "{}",
        caught.0
    );
    let record = staging.latest_job("Broken.java");
    assert_eq!(record["state"], json!("failed"));
    assert!(
        record["error"]
            .as_str()
            .unwrap_or_default()
            .contains("incompatible types"),
        "{record}"
    );
    staging.write("AfterBroken.java", &mark("AfterBroken", "still-fine"), None);
    assert!(staging
        .run_script("AfterBroken", &[], "scripted")
        .unwrap_or_default()
        .contains("still-fine"));
    assert_eq!(staging.daemon_pid_now(), staging.daemon_pid);
    staging.world.close();
}

#[test]
fn a_py_script_never_runs_and_changes_nothing() {
    if skip_unless_real() {
        return;
    }
    let Some(mut staging) = Staging::new() else {
        return;
    };
    staging.write("Snake.py", "print('hello from python')\n", None);
    let before = tree_hash(&staging.folder);
    let caught = staging
        .run_script("Snake.py", &[], "scripted")
        .expect_err("a refusal");
    let message = &caught.0;
    assert!(!message.contains("hello from python"), "{message}");
    if message.starts_with("RuntimeError") {
        assert!(message.contains("script did not load"), "{message}");
        assert!(message.contains("PyGhidra"), "{message}");
        assert_eq!(staging.latest_job("Snake.py")["state"], json!("failed"));
    } else {
        assert!(message.contains(".java"), "{message}");
    }
    assert_eq!(tree_hash(&staging.folder), before);
    staging.write(
        "AfterSnake.java",
        &mark("AfterSnake", "java-still-works"),
        None,
    );
    assert!(staging
        .run_script("AfterSnake", &[], "scripted")
        .unwrap_or_default()
        .contains("java-still-works"));
    staging.world.close();
}

#[test]
fn a_representative_old_style_script_runs_with_arguments_and_is_listed_with_its_usage() {
    if skip_unless_real() {
        return;
    }
    let Some(mut staging) = Staging::new() else {
        return;
    };
    staging.write("OldCount.java", OLD_STYLE, None);
    let exe = binary().expect("the exe exists");
    let listed = std::process::Command::new(exe)
        .args([
            "ghidra-scripts",
            "--target",
            "scripted",
            "--filter",
            "OldCount",
        ])
        .envs(
            staging
                .world
                .environment()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        )
        .current_dir(&staging.world.root)
        .output()
        .expect("the command runs");
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(stdout.contains("OldCount.java"), "{stdout}");
    assert!(stdout.contains("Usage: OldCount <prefix>"), "{stdout}");
    let output = staging
        .run_script("OldCount", &["FUN_"], "scripted")
        .unwrap_or_default();
    let matching: i64 = output
        .split("matching=")
        .nth(1)
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let total: i64 = output
        .split("total=")
        .nth(1)
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(matching > 0);
    assert!(total >= matching);
    // FlatProgramAPI walks the program's own functions: the count `ghidra_query functions` enumerates (internal only)
    let mut enumerated = 0usize;
    let mut cursor = String::new();
    loop {
        let page = staging.world.ask(
            "functions",
            "",
            Some("scripted"),
            300,
            json!({"limit": 200, "cursor": cursor}),
        );
        enumerated += page["functions"]
            .as_array()
            .map(|rows| rows.len())
            .unwrap_or(0);
        cursor = page["next_cursor"].as_str().unwrap_or_default().to_string();
        if cursor.is_empty() {
            break;
        }
    }
    assert_eq!(
        total as usize, enumerated,
        "the script's count is the engine's"
    );
    staging.world.close();
}

#[test]
fn a_mutating_script_on_a_copy_leaves_the_tree_hash_unchanged() {
    if skip_unless_real() {
        return;
    }
    let Some(mut staging) = Staging::new() else {
        return;
    };
    staging.write("Mutate.java", RENAME_FIRST, None);
    staging.write(
        "NameOfFirst.java",
        &NAME_OF_FIRST.replace("%(cls)s", "NameOfFirst"),
        None,
    );
    let before_copy = tree_hash(&staging.copy);
    let output = staging
        .run_script("NameOfFirst", &[], "scripted-copy")
        .unwrap_or_default();
    let original_name = output
        .split("first=")
        .nth(1)
        .and_then(|tail| tail.split_whitespace().next())
        .unwrap_or_default()
        .to_string();
    assert_ne!(original_name, "zz_mutated_by_script");
    let output = staging
        .run_script("Mutate", &[], "scripted-copy")
        .unwrap_or_default();
    assert!(output.contains("renamed=zz_mutated_by_script"), "{output}");
    // hydra.3 runs a script on a program as "contained"; hydra.4 runs it "private". Both roll the change back.
    assert!(
        regex::Regex::new(r"mode=(contained|private)\b")
            .unwrap()
            .is_match(&output),
        "{output}"
    );
    assert_eq!(
        tree_hash(&staging.copy),
        before_copy,
        "the script changed the copy's tree"
    );
    assert_eq!(
        tree_hash(&staging.folder),
        staging.original_hash,
        "the script changed the original's tree"
    );
    // the rename is rolled back, so the next reader sees the original name
    let again = staging
        .run_script("NameOfFirst", &[], "scripted-copy")
        .unwrap_or_default();
    assert!(again.contains(&format!("first={original_name}")), "{again}");
    // the daemon's view: no project is open writable and no program has a writer or unsaved edits
    let engine = staging.world.engine();
    let programs = engine.call("programs", json!({})).unwrap_or(json!({}))["programs"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for project in engine.call("status", json!({})).unwrap_or(json!({}))["projects"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        assert!(!py_truthy(&project["writable"]), "{project}");
    }
    for program in programs {
        assert_eq!(program["mode"], json!("read_only"), "{program}");
        assert!(!py_truthy(&program["writer"]), "{program}");
        assert_eq!(program["unsavedEdits"], json!(0), "{program}");
    }
    staging.world.close();
}
