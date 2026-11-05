//! `tests/test_preparation.py` (`PreparationTests`). A launcher that starts nothing stands where the Python test patches `popen`.
//! `WorkerTests` run against a fake engine in `tests/test_mcp_differential_orch.py` and a real one in `tests/test_engine_prepare_native.py`.
#![cfg(windows)]

use std::cell::Cell;
use std::io::{Read, Write};
use std::path::Path;

use hy_orch::backends;
use hy_orch::connection::{CLIENT_VERSION, PROTOCOL, RELEASE};
use hy_orch::fail::Fail;
use hy_orch::http::Fetch;
use hy_orch::preparation::{self as prep, Launcher};
use hy_orch::{targets, worker};
use hy_store::config::{read_json, unix_now};
use serde_json::{Value, json};
use tempfile::TempDir;

/// A pid no process has.
const NO_PID: u32 = 0x00FF_FFF0;

struct Counted {
    calls: Cell<u32>,
    during: Option<fn(&Path)>,
}

impl Counted {
    fn new() -> Self {
        Self { calls: Cell::new(0), during: None }
    }
}

impl Launcher for Counted {
    fn launch(&self, job: &Path, _log: std::fs::File, _harness: &str) -> std::io::Result<u32> {
        self.calls.set(self.calls.get() + 1);
        if let Some(during) = self.during {
            during(job);
        }
        Ok(NO_PID)
    }
}

struct World {
    temp: TempDir,
    settings: Value,
    exe: String,
}

fn world() -> World {
    // not the system's: a dot-prefixed folder anywhere on the way is refused as a data root, and this machine's TEMP has one
    let temp = tempfile::Builder::new().prefix("hyorch").tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a temp folder");
    let root = temp.path();
    let exe = root.join("fresh.exe");
    std::fs::write(&exe, b"owned executable fixture").expect("the executable");
    let engine = root.join("engine");
    let native = engine.join("Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe");
    std::fs::create_dir_all(native.parent().expect("a parent")).expect("folders");
    let mut stub = b"MZ".to_vec();
    stub.extend([0u8; 58]);
    stub.extend(64u32.to_le_bytes());
    stub.extend(b"PE\0\0\x64\x86");
    std::fs::write(&native, &stub).expect("the decompiler");
    std::fs::write(engine.join("Ghidra/application.properties"), "application.version=12.3\napplication.java.min=25\n")
        .expect("properties");
    let lib = engine.join("Ghidra/Features/HeadlessSession/lib");
    std::fs::create_dir_all(&lib).expect("folders");
    let mut jar = zip::ZipWriter::new(std::fs::File::create(lib.join("HeadlessSession.jar")).expect("a jar"));
    jar.start_file("hydra.properties", zip::write::SimpleFileOptions::default()).expect("a member");
    jar.write_all(format!("hydra.version={RELEASE}\n").as_bytes()).expect("its body");
    jar.finish().expect("the jar");
    let client = root.join("client.py");
    std::fs::write(&client, format!("PROTOCOL = {PROTOCOL}\nCLIENT_VERSION = \"{CLIENT_VERSION}\"\nHYDRA_RELEASE = \"{RELEASE}\"\n"))
        .expect("the client");
    let java = root.join("jdk");
    std::fs::create_dir_all(java.join("bin")).expect("folders");
    for name in ["java.exe", "javac.exe"] {
        std::fs::write(java.join("bin").join(name), &stub).expect("the JDK");
    }
    std::fs::write(java.join("release"), "JAVA_VERSION=\"25.0.4.1\"\n").expect("the release file");
    let settings = json!({"root": root.join("data").to_string_lossy(), "hydra_dir": engine.to_string_lossy(), "hydra_client": client.to_string_lossy(), "java_home": java.to_string_lossy()});
    World { exe: exe.to_string_lossy().into_owned(), temp, settings }
}

fn not_ready(world: &World) -> Value {
    let mut settings = world.settings.clone();
    let map = settings.as_object_mut().expect("an object");
    map.remove("hydra_dir");
    map.remove("hydra_client");
    settings
}

fn job_file(settings: &Value, job: &str) -> std::path::PathBuf {
    Path::new(settings["root"].as_str().expect("a root")).join("preparation").join("jobs").join(job).join("job.json")
}

fn text(fail: &Fail) -> String {
    let (class, message) = fail.parts();
    format!("{class}: {message}")
}

fn id_of(record: &serde_json::Map<String, Value>) -> String {
    record["job_id"].as_str().expect("a job id").to_owned()
}

#[test]
fn returns_durable_job_immediately_and_deduplicates_same_build() {
    let world = world();
    let launcher = Counted::new();
    let first = prep::prepare(&world.settings, &world.exe, "fresh", 3600, false, &launcher).expect("a job");
    let second = prep::prepare(&world.settings, &world.exe, "another-alias", 3600, false, &launcher).expect("the same job");
    assert_eq!(first["job_id"], second["job_id"]);
    assert_eq!(launcher.calls.get(), 1);
    assert!(targets::registry(&world.settings).expect("a registry").is_empty());
    assert_eq!(second["aliases"], json!(["another-alias", "fresh"]));
    assert_eq!(second["reused"], json!(true));
    assert_eq!(first["owner_token"].as_str().expect("a token").len(), 32);
}

#[test]
fn completed_hash_reuses_saved_analysis_and_registers_alias_without_launch() {
    let world = world();
    let launcher = Counted::new();
    let record = prep::prepare(&world.settings, &world.exe, "fresh", 3600, false, &launcher).expect("a job");
    let gpr = world.temp.path().join("saved").join("analysis.gpr");
    std::fs::create_dir(gpr.parent().expect("a parent")).expect("a folder");
    std::fs::write(&gpr, "saved").expect("a project");
    let digest = backends::sha256(Path::new(&world.exe)).expect("a digest");
    let item = json!({"gpr": gpr.to_string_lossy(), "program": "/fresh.exe", "sha256": digest, "exe": world.exe});
    prep::update_job(
        &job_file(&world.settings, &id_of(&record)),
        vec![("state", json!("done")), ("finished_at", json!(unix_now())), ("project", item)],
    )
    .expect("an update");
    let result = prep::prepare(&world.settings, &world.exe, "second", 3600, false, &launcher).expect("reused");
    assert_eq!(launcher.calls.get(), 1);
    assert_eq!(result["reused"], json!(true));
    assert_eq!(targets::registry(&world.settings).expect("a registry")["second"]["sha256"], json!(digest));
}

#[test]
fn engines_are_not_installed_unless_asked() {
    let world = world();
    let launcher = Counted::new();
    let failure = prep::prepare(&not_ready(&world), &world.exe, "fresh", 3600, false, &launcher).expect_err("not ready");
    assert!(text(&failure).contains("backend install"), "{}", text(&failure));
    assert_eq!(launcher.calls.get(), 0);
}

#[test]
fn cancel_is_a_durable_request_and_does_not_kill_arbitrary_pid() {
    let world = world();
    let record = prep::prepare(&world.settings, &world.exe, "fresh", 3600, false, &Counted::new()).expect("a job");
    let result = prep::cancel(&world.settings, &id_of(&record), "").expect("cancelled");
    assert_eq!(result["state"], json!("cancelling"));
    assert!(job_file(&world.settings, &id_of(&record)).with_file_name("cancel.request").exists());
}

#[test]
fn cancel_by_another_client_is_refused() {
    let world = world();
    let record = prep::prepare(&world.settings, &world.exe, "fresh", 3600, false, &Counted::new()).expect("a job");
    let failure = prep::cancel(&world.settings, &id_of(&record), "not the token").expect_err("not the owner");
    assert_eq!(failure.parts().0, "PermissionError");
    assert!(!job_file(&world.settings, &id_of(&record)).with_file_name("cancel.request").exists());
    let token = record["owner_token"].as_str().expect("a token");
    assert_eq!(prep::cancel(&world.settings, &id_of(&record), token).expect("the owner")["state"], json!("cancelling"));
}

#[test]
fn dead_worker_is_interrupted_not_successful() {
    let world = world();
    let record = prep::prepare(&world.settings, &world.exe, "fresh", 3600, false, &Counted::new()).expect("a job");
    let path = job_file(&world.settings, &id_of(&record));
    prep::update_job(&path, vec![("created_at", json!(unix_now() - 60.0))]).expect("an update");
    let result = prep::status(&world.settings, &id_of(&record)).expect("a status");
    assert_eq!(result["state"], json!("interrupted"));
    assert!(result["error"].as_str().expect("an error").contains("retained log"));
    assert!(targets::registry(&world.settings).expect("a registry").is_empty());
}

#[test]
fn a_young_job_is_not_declared_dead() {
    let world = world();
    let record = prep::prepare(&world.settings, &world.exe, "fresh", 3600, false, &Counted::new()).expect("a job");
    assert_eq!(prep::status(&world.settings, &id_of(&record)).expect("a status")["state"], json!("queued"));
}

/// The smallest PE32+ with one section of this name.
fn pe_with_section(name: &[u8; 8]) -> Vec<u8> {
    let mut image = vec![0u8; 0x400];
    image[..2].copy_from_slice(b"MZ");
    image[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    image[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    image[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    image[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    image[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());
    let optional = coff + 20;
    image[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    image[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    image[optional + 24..optional + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    image[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    image[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
    image[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    image[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    image[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    let section = optional + 240;
    image[section..section + 8].copy_from_slice(name);
    image[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    image[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    image[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    image[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    image[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    image
}

#[test]
fn wrapper_preflight_blocks_before_backend_setup_or_launch() {
    let world = world();
    std::fs::write(&world.exe, pe_with_section(b".bind\0\0\0")).expect("a wrapped build");
    let launcher = Counted::new();
    // an engine that is not ready must not matter: the job is blocked before the backend is looked at
    let result = prep::prepare(&not_ready(&world), &world.exe, "", 3600, false, &launcher).expect("a blocked job");
    assert_eq!(result["state"], json!("blocked"), "{result:?}");
    assert!(result["error"].as_str().expect("an error").contains("needs_unwrapped_artifact"));
    assert_eq!(launcher.calls.get(), 0);
}

#[test]
fn install_jobs_are_component_scoped() {
    let world = world();
    let launcher = Counted::new();
    let first = prep::start_install(&world.settings, "analysis", &launcher).expect("a job");
    let duplicate = prep::start_install(&world.settings, "analysis", &launcher).expect("the same job");
    let runtime = prep::start_install(&world.settings, "runtime", &launcher).expect("another job");
    assert_eq!(first["job_id"], duplicate["job_id"]);
    assert_ne!(first["job_id"], runtime["job_id"]);
    assert_eq!(launcher.calls.get(), 2);
}

#[test]
fn fast_worker_identity_is_not_replaced_by_the_launcher_pid() {
    let world = world();
    let launcher = Counted {
        calls: Cell::new(0),
        during: Some(|job| {
            prep::update_job(job, vec![("state", json!("running")), ("worker_pid", json!(2222)), ("worker_started_ms", json!(999))])
                .expect("an update");
        }),
    };
    let record = prep::start_install(&world.settings, "analysis", &launcher).expect("a job");
    assert_eq!(record["worker_pid"], json!(2222));
    assert_eq!(record["worker_started_ms"], json!(999));
}

#[test]
fn plan_never_creates_job_registry_download_or_import() {
    let world = world();
    let result = prep::plan(&not_ready(&world), &world.exe, "", 3600, true).expect("a plan");
    assert_eq!(result["would_import"], json!(true));
    assert_eq!(result["would_install"], json!(true));
    assert!(result["reason"].as_str().expect("a reason").contains("adopt"));
    assert!(!Path::new(world.settings["root"].as_str().expect("a root")).exists());
}

#[test]
fn configured_or_aliased_analysis_is_never_reimported() {
    let world = world();
    let mut settings = world.settings.clone();
    settings
        .as_object_mut()
        .expect("an object")
        .insert("targets".to_owned(), json!({"existing": {"gpr": "saved/analysis.gpr", "program": "fresh.exe", "exe": world.exe}}));
    let launcher = Counted::new();
    let proposed = prep::plan(&settings, &world.exe, "", 3600, false).expect("a plan");
    let known = prep::prepare(&settings, &world.exe, "existing", 3600, false, &launcher).expect("configured");
    let alias = prep::prepare(&settings, &world.exe, "another-agent-alias", 3600, false, &launcher).expect("configured");
    assert_eq!(proposed["would_import"], json!(false));
    assert_eq!(proposed["matching_target"], json!("existing"));
    assert_eq!(known["state"], json!("configured"));
    assert_eq!(alias["target"], json!("existing"));
    assert_eq!(launcher.calls.get(), 0);
}

struct Refuses;

impl Fetch for Refuses {
    fn open(&self, url: &str) -> Result<Box<dyn Read>, String> {
        panic!("a download of {url}");
    }
}

#[test]
fn cancelled_queued_setup_never_starts_installation() {
    for component in ["analysis", "runtime"] {
        let world = world();
        let record = prep::start_install(&not_ready(&world), component, &Counted::new()).expect("a job");
        let settings = not_ready(&world);
        prep::cancel(&settings, &id_of(&record), "").expect("cancelled");
        worker::run_with(&job_file(&settings, &id_of(&record)), &Refuses).expect("the worker");
        assert_eq!(prep::status(&settings, &id_of(&record)).expect("a status")["state"], json!("cancelled"), "{component}");
    }
}

#[test]
fn dot_root_is_refused_before_any_job_or_launch() {
    let world = world();
    let mut settings = world.settings.clone();
    settings
        .as_object_mut()
        .expect("an object")
        .insert("root".to_owned(), json!(world.temp.path().join(".hidden").join("data").to_string_lossy()));
    let launcher = Counted::new();
    let failure = prep::prepare(&settings, &world.exe, "fresh", 3600, false, &launcher).expect_err("a dot root");
    assert!(text(&failure).contains("dot-prefixed"), "{}", text(&failure));
    assert_eq!(launcher.calls.get(), 0);
}

#[test]
fn locked_times_out_with_python_s_refusal_while_another_holds_the_file() {
    let world = world();
    let path = world.temp.path().join("x.lock");
    let _held = prep::locked(&path, 1.0).expect("the lock");
    let Err(failure) = prep::locked(&path, 0.1) else { panic!("a second holder of a held lock") };
    assert!(text(&failure).contains("job/target registry"), "{}", text(&failure));
}

#[test]
fn process_start_ms_knows_this_process_and_not_a_dead_one() {
    assert!(prep::process_start_ms(std::process::id()) > 0);
    assert_eq!(prep::process_start_ms(NO_PID), 0);
}

#[test]
fn a_record_python_wrote_is_read_and_one_rust_wrote_is_sealed() {
    let world = world();
    let job = "prepare-0123456789ab";
    let path = job_file(&world.settings, job);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("a folder");
    // what `json.dumps(indent=2)` leaves with no seal: an old record, a foreign writer
    std::fs::write(&path, format!("{{\n  \"job_id\": \"{job}\",\n  \"state\": \"done\",\n  \"created_at\": 5.0,\n  \"finished_at\": 7.5,\n  \"log_path\": \"none\"\n}}\n")).expect("a record");
    let found = prep::status(&world.settings, job).expect("a status");
    assert_eq!((found["state"].as_str(), found["elapsed_s"].as_f64()), (Some("done"), Some(2.5)));
    prep::update_job(&path, vec![("note", json!("x"))]).expect("an update");
    assert!(read_json(&path).expect("a record").contains_key("note"));
    assert!(std::fs::read_to_string(&path).expect("the file").contains("\"seal\""));
}
