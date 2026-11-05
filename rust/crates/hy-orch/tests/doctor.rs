//! `tests/test_doctor.py`, what does not need a daemon: the settings are handed in as `api.dispatch` does there. Every finding, with a
//! daemon and with the words compared to Python's, is in `tests/test_mcp_differential_orch.py`.
#![cfg(windows)]

use std::path::Path;
use std::time::{Duration, SystemTime};

use hy_orch::connection::{CLIENT_VERSION, PROTOCOL, RELEASE};
use hy_orch::doctor;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn world() -> (TempDir, Value) {
    let temp = tempfile::Builder::new().prefix("hyorch").tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a temp folder");
    let client = temp.path().join("client.py");
    std::fs::write(&client, format!("PROTOCOL = {PROTOCOL}\nCLIENT_VERSION = \"{CLIENT_VERSION}\"\nHYDRA_RELEASE = \"{RELEASE}\"\n"))
        .expect("the client");
    let settings = json!({"root": temp.path().join("data").to_string_lossy(), "hydra_dir": temp.path().join("engine").to_string_lossy(), "hydra_client": client.to_string_lossy()});
    (temp, settings)
}

fn run(settings: &Value, options: &Value) -> Value {
    let options: Map<String, Value> = options.as_object().expect("an object").clone();
    serde_json::from_str(&doctor::handle(settings, &options).expect("a report")).expect("JSON")
}

fn ids(report: &Value) -> Vec<&str> {
    report["findings"].as_array().expect("findings").iter().map(|item| item["id"].as_str().expect("an id")).collect()
}

#[test]
fn no_daemon_means_not_running_and_no_process_started() {
    let (temp, settings) = world();
    let report = run(&settings, &json!({"verbose": true}));
    assert_eq!(report["sections"]["daemon"]["daemon"], json!("not_running"), "{report}");
    assert_eq!(report["sections"]["daemon"]["attached"], json!(false));
    assert!(!temp.path().join("data").join("hydra").exists(), "the doctor wrote nothing");
}

#[test]
fn every_section_reports_in_order() {
    let (_temp, settings) = world();
    let report = run(&settings, &json!({"verbose": true}));
    let names: Vec<&String> = report["sections"].as_object().expect("sections").keys().collect();
    assert_eq!(
        names,
        [
            "root",
            "engine",
            "jdk",
            "filesystem",
            "daemon",
            "other_daemons",
            "lanes",
            "lineage",
            "backups",
            "stores",
            "clients",
            "launch",
            "tmp",
            "connections"
        ]
    );
    assert_eq!(report["sections"]["connections"]["abandoned"]["probeCap"], json!(3));
}

#[test]
fn leftover_tmp_files_are_reported_and_never_deleted() {
    let (temp, settings) = world();
    let data = temp.path().join("data");
    std::fs::create_dir_all(&data).expect("the root");
    let old = data.join("x.json.abc.tmp");
    std::fs::write(&old, "x").expect("a file");
    std::fs::File::options()
        .write(true)
        .open(&old)
        .and_then(|file| file.set_modified(SystemTime::now() - Duration::from_secs(3600)))
        .expect("a time");
    let young = data.join("y.tmp");
    std::fs::write(&young, "y").expect("a file");
    let report = run(&settings, &json!({"verbose": true}));
    assert!(ids(&report).contains(&"tmp_leftovers"), "{report}");
    assert_eq!(report["sections"]["tmp"]["files"], json!([old.to_string_lossy()]));
    assert!(old.exists() && young.exists());
}

#[test]
fn sections_option_limits_and_rejects_unknown() {
    let (_temp, settings) = world();
    let report = run(&settings, &json!({"sections": ["jdk"], "verbose": true}));
    assert_eq!(report["sections"].as_object().expect("sections").keys().collect::<Vec<_>>(), ["jdk"]);
    let options = json!({"sections": ["nope"]});
    let failure = doctor::handle(&settings, options.as_object().expect("an object")).expect_err("an unknown section");
    assert!(failure.parts().1.starts_with("unknown doctor section(s) ['nope']; known: root, engine,"), "{}", failure.parts().1);
    let options = json!({"sections": "jdk"});
    let failure = doctor::handle(&settings, options.as_object().expect("an object")).expect_err("not a list");
    assert_eq!(failure.parts().1, "doctor options.sections must be a list of section names");
}

#[test]
fn the_jdk_is_read_from_its_release_file_never_run() {
    let (temp, mut settings) = world();
    let home = temp.path().join("jdk");
    std::fs::create_dir(&home).expect("a folder");
    std::fs::write(home.join("release"), "JAVA_VERSION=\"21.0.2\"\n").expect("the release file");
    settings.as_object_mut().expect("an object").insert("java_home".to_owned(), json!(home.to_string_lossy()));
    let report = run(&settings, &json!({"sections": ["jdk"]}));
    assert_eq!(ids(&report), ["jdk_too_old"]);
    assert_eq!(report["summary"]["errors"], json!(1));
}

fn state_of(temp: &Path) -> std::path::PathBuf {
    let state = temp.join("data").join("hydra").join("state");
    std::fs::create_dir_all(&state).expect("the state folder");
    state
}

#[test]
fn the_launch_outcome_warns_when_the_daemon_dies_with_the_harness() {
    let (temp, settings) = world();
    std::fs::write(state_of(temp.path()).join("rusticre.launch.json"), r#"{"spawn": "ok", "survival": "daemon_dies_with_harness"}"#)
        .expect("the outcome");
    assert!(ids(&run(&settings, &json!({"sections": ["launch"]}))).contains(&"daemon_dies_with_harness"));
}

#[test]
fn a_stale_endpoint_is_noted_and_left_alone() {
    let (temp, settings) = world();
    let endpoint = state_of(temp.path()).join("rusticre.json");
    std::fs::write(&endpoint, r#"{"host": "127.0.0.1", "port": 1, "token": "t", "pid": 77}"#).expect("the endpoint");
    let report = run(&settings, &json!({"sections": ["daemon"]}));
    assert!(ids(&report).contains(&"daemon_stale_endpoint"), "{report}");
    assert!(report["findings"].to_string().contains("pid 77"));
    assert!(endpoint.exists());
}
