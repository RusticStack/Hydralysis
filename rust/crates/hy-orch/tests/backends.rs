//! `tests/test_backends.py`, plus the WinHTTP path the Python test patches away: a fetch from a local socket.
#![cfg(windows)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use hy_orch::backends::{self, Asset, Install, client_asset, download, engine_asset, ensure, extract, inspect, jdk_asset, resolved};
use hy_orch::connection::{CLIENT_VERSION, PROTOCOL, RELEASE};
use hy_orch::fail::Fail;
use hy_orch::http::{Fetch, WinHttp};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;

const SCRUBBED: &str = "HYORCH_TEST_SCRUBBED";

fn never() -> bool {
    false
}

fn workdir() -> TempDir {
    // not the system's: a dot-prefixed folder anywhere on the way is refused as a data root, and this machine's TEMP has one
    tempfile::Builder::new().prefix("hyorch").tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a temp folder")
}

fn message(fail: &Fail) -> String {
    let (class, text) = fail.parts();
    format!("{class}: {text}")
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pe_stub() -> Vec<u8> {
    let mut stub = b"MZ".to_vec();
    stub.extend([0u8; 58]);
    stub.extend(64u32.to_le_bytes());
    stub.extend(b"PE\0\0\x64\x86");
    stub
}

fn zip_of(path: &Path, members: &[(&str, &[u8])]) {
    let mut package = zip::ZipWriter::new(std::fs::File::create(path).expect("a zip"));
    for (name, body) in members {
        package.start_file(*name, SimpleFileOptions::default()).expect("a member");
        package.write_all(body).expect("its body");
    }
    package.finish().expect("the zip");
}

/// `BackendSetupTests.installed`.
fn installed(root: &Path, release: Option<&str>, client_release: &str) -> Value {
    let engine = root.join("hydra-engine");
    let java = root.join("existing-jdk");
    let native = engine.join("Ghidra/Features/Decompiler/os/win_x86_64/decompile.exe");
    std::fs::create_dir_all(native.parent().expect("a parent")).expect("folders");
    std::fs::write(&native, pe_stub()).expect("the decompiler");
    std::fs::write(engine.join("Ghidra/application.properties"), "application.version=12.3\napplication.java.min=25\n")
        .expect("properties");
    let lib = engine.join("Ghidra/Features/HeadlessSession/lib");
    std::fs::create_dir_all(&lib).expect("folders");
    if let Some(release) = release {
        zip_of(&lib.join("HeadlessSession.jar"), &[("hydra.properties", format!("hydra.version={release}\n").as_bytes())]);
    }
    let client = root.join("client").join("ghidra_session.py");
    std::fs::create_dir_all(client.parent().expect("a parent")).expect("folders");
    std::fs::write(
        &client,
        format!("PROTOCOL = {PROTOCOL}\nCLIENT_VERSION = \"{CLIENT_VERSION}\"\nHYDRA_RELEASE = \"{client_release}\"\n"),
    )
    .expect("the client");
    std::fs::create_dir_all(java.join("bin")).expect("folders");
    for name in ["java.exe", "javac.exe"] {
        std::fs::write(java.join("bin").join(name), pe_stub()).expect("the JDK");
    }
    std::fs::write(java.join("release"), "JAVA_VERSION=\"25.0.4.1\"\n").expect("the release file");
    json!({"root": root.join("data").to_string_lossy(), "hydra_dir": engine.to_string_lossy(), "hydra_client": client.to_string_lossy(), "java_home": java.to_string_lossy()})
}

/// True in the child: the test's body runs in a process with no ambient environment, so nothing else sees its variables.
fn in_scrubbed_child(test: &str, environment: &[(&str, &str)]) -> bool {
    if std::env::var_os(SCRUBBED).is_some() {
        return true;
    }
    let mut child = Command::new(std::env::current_exe().expect("this test"));
    child.args(["--exact", test, "--test-threads=1"]).env_clear().env(SCRUBBED, "1").env("PATH", "");
    for name in ["SystemRoot", "TEMP", "TMP", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(name) {
            child.env(name, value);
        }
    }
    child.envs(environment.iter().copied());
    let output = child.output().expect("the child");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{shown}");
    assert!(shown.contains("1 passed"), "the child ran no test: {shown}");
    false
}

fn set(settings: &mut Value, key: &str, value: Value) {
    settings.as_object_mut().expect("an object").insert(key.to_owned(), value);
}

/// Sets a time on a file or a folder (`os.utime`).
fn touch(path: &Path, when: SystemTime) {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_FLAG_BACKUP_SEMANTICS`: what lets a folder be opened at all.
    const FOLDERS_TOO: u32 = 0x0200_0000;
    std::fs::File::options().write(true).custom_flags(FOLDERS_TOO).open(path).and_then(|file| file.set_modified(when)).expect("a time");
}

/// Everything under ROOT, folders too: a young folder is one the memo must not trust.
fn rewind(root: &Path, when: SystemTime) {
    for entry in std::fs::read_dir(root).expect("a folder").flatten() {
        if entry.path().is_dir() {
            rewind(&entry.path(), when);
        }
        touch(&entry.path(), when);
    }
    touch(root, when);
}

#[test]
fn reuses_existing_backend_without_download_or_machine_environment_change() {
    struct Refuses;
    impl Fetch for Refuses {
        fn open(&self, url: &str) -> Result<Box<dyn Read>, String> {
            panic!("a download of {url}");
        }
    }
    let temp = workdir();
    let settings = installed(temp.path(), Some(RELEASE), RELEASE);
    let before: Vec<_> = std::env::vars_os().collect();
    let observed = ensure(&settings, Install::Yes, &never, &Refuses).expect("ensure");
    assert_eq!(observed["hydra_dir"].as_str().map(PathBuf::from), Some(hy_store::config::resolved(&temp.path().join("hydra-engine"))));
    assert_eq!(std::env::vars_os().collect::<Vec<_>>(), before);
    let saved = hy_store::config::read_json(&temp.path().join("data").join("backend.json")).expect("backend.json");
    assert_eq!(saved["java_home"].as_str().map(PathBuf::from), Some(hy_store::config::resolved(&temp.path().join("existing-jdk"))));
}

#[test]
fn stock_ghidra_given_as_the_engine_is_rejected() {
    let temp = workdir();
    let report = inspect(&installed(temp.path(), None, RELEASE)).expect("inspect");
    assert_eq!(report["ready"], json!(false));
    assert_eq!(report["engine"], Value::Null);
    assert!(
        report["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .any(|item| item["reason"].as_str().unwrap_or_default().contains("stock Ghidra"))
    );
}

#[test]
fn stock_ghidra_settings_are_ignored_and_change_nothing() {
    const NAME: &str = "stock_ghidra_settings_are_ignored_and_change_nothing";
    // Same bogus path in both: the child cannot be told a temp path before it exists, so it is fixed and never created.
    let bogus = r"C:\no-such-ghidra-hyorch";
    if !in_scrubbed_child(NAME, &[("GHIDRA_INSTALL_DIR", bogus)]) {
        return;
    }
    let temp = workdir();
    let settings = installed(temp.path(), Some(RELEASE), RELEASE);
    let mut named = settings.clone();
    set(&mut named, "ghidra_dir", json!(bogus));
    let observed = inspect(&named).expect("inspect");
    assert_eq!(observed["ready"], json!(true), "{observed}");
    let mut seen: Vec<&str> =
        observed["ignored"].as_array().expect("ignored").iter().map(|item| item["setting"].as_str().expect("a name")).collect();
    seen.sort_unstable();
    assert_eq!(seen, ["GHIDRA_INSTALL_DIR", "ghidra_dir"]);
    for item in observed["ignored"].as_array().expect("ignored") {
        assert!(item["notice"].as_str().expect("a notice").contains("is ignored"));
    }
    assert!(!observed["checks"].to_string().contains("no-such-ghidra"));
}

#[test]
fn a_valid_engine_named_only_by_stock_ghidra_settings_is_never_discovered() {
    const NAME: &str = "a_valid_engine_named_only_by_stock_ghidra_settings_is_never_discovered";
    if !in_scrubbed_child(NAME, &[]) {
        return;
    }
    let temp = workdir();
    let mut settings = installed(temp.path(), Some(RELEASE), RELEASE);
    let engine = settings.as_object_mut().expect("an object").remove("hydra_dir").expect("the engine");
    set(&mut settings, "ghidra_dir", engine);
    let report = inspect(&settings).expect("inspect");
    assert_eq!(report["engine"], Value::Null);
    assert_eq!(report["ready"], json!(false));
    assert_eq!(report["ignored"][0]["setting"], json!("ghidra_dir"));
    assert_eq!(report["checks"], json!([]));
}

#[test]
fn unpinned_hydra_release_is_refused_unless_allowed() {
    let temp = workdir();
    let mut settings = installed(temp.path(), Some("12.4-hydra.1"), "12.4-hydra.1");
    let report = inspect(&settings).expect("inspect");
    assert_eq!(report["ready"], json!(false));
    assert!(report["checks"].to_string().contains(&format!("pins {RELEASE}")));
    set(&mut settings, "hydra_allow_unpinned", json!(true));
    assert_eq!(inspect(&settings).expect("inspect")["engine"]["ready"], json!(true));
}

#[test]
fn client_of_another_release_is_refused() {
    let temp = workdir();
    let report = inspect(&installed(temp.path(), Some(RELEASE), "dev")).expect("inspect");
    assert_eq!(report["client"], Value::Null);
    assert!(report["checks"].as_array().expect("checks").iter().any(|item| item["component"] == "client"));
}

#[test]
fn resolved_names_what_is_missing_and_never_installs() {
    const NAME: &str = "resolved_names_what_is_missing_and_never_installs";
    if !in_scrubbed_child(NAME, &[]) {
        return;
    }
    let temp = workdir();
    let mut settings = installed(temp.path(), Some(RELEASE), RELEASE);
    // The Python test takes the JDK away by patching discovery, which Rust has no seam for: a machine with a JDK in Program Files
    // always finds it, so the client is what goes missing here. The words `jdk missing` are not reached on such a machine.
    set(&mut settings, "hydra_client", json!(temp.path().join("no-client.py").to_string_lossy()));
    let failure = resolved(&settings).expect_err("no client");
    assert!(message(&failure).contains("client missing"), "{}", message(&failure));
    assert!(!temp.path().join("data").join("downloads").exists(), "nothing was fetched");
}

/// The Python test counts `inspect` calls. Here a change the stamp cannot see shows the memo was used, and one it can shows it was left.
#[test]
fn resolved_is_kept_while_nothing_it_was_judged_by_changes() {
    const NAME: &str = "resolved_is_kept_while_nothing_it_was_judged_by_changes";
    if !in_scrubbed_child(NAME, &[]) {
        return;
    }
    let temp = workdir();
    let settings = installed(temp.path(), Some(RELEASE), RELEASE);
    let old = SystemTime::now() - Duration::from_secs(3600);
    rewind(temp.path(), old);
    let first = resolved(&settings).expect("resolved");
    assert_eq!(resolved(&settings).expect("resolved"), first);
    let release = temp.path().join("existing-jdk").join("release");
    // the same size and the same time: nothing tells the memo, so a second judgement would have refused this JDK
    std::fs::write(&release, "JAVA_VERSION=\"17.0.1.0\"\n").expect("the release file");
    assert_eq!(std::fs::metadata(&release).expect("stat").len(), "JAVA_VERSION=\"25.0.4.1\"\n".len() as u64);
    touch(&release, old);
    assert_eq!(resolved(&settings).expect("the memo"), first);
    touch(&release, old + Duration::from_secs(60));
    // judged again: this JDK is refused, and the answer is a refusal or another JDK this machine has
    assert_ne!(resolved(&settings).ok().as_ref(), Some(&first), "a JDK too old was kept");
}

#[test]
fn a_replaced_client_is_judged_again() {
    const NAME: &str = "a_replaced_client_is_judged_again";
    if !in_scrubbed_child(NAME, &[]) {
        return;
    }
    let temp = workdir();
    let settings = installed(temp.path(), Some(RELEASE), RELEASE);
    let old = SystemTime::now() - Duration::from_secs(3600);
    rewind(temp.path(), old);
    resolved(&settings).expect("resolved");
    let client = temp.path().join("client").join("ghidra_session.py");
    std::fs::write(&client, "PROTOCOL = 1\n").expect("the client");
    touch(&client, old + Duration::from_secs(60));
    assert!(resolved(&settings).is_err(), "a client of another protocol was kept");
}

#[test]
fn install_is_required_when_discovery_is_not_ready() {
    const NAME: &str = "install_is_required_when_discovery_is_not_ready";
    if !in_scrubbed_child(NAME, &[]) {
        return;
    }
    struct Refuses;
    impl Fetch for Refuses {
        fn open(&self, url: &str) -> Result<Box<dyn Read>, String> {
            panic!("a download of {url}");
        }
    }
    let temp = workdir();
    let settings = json!({"root": temp.path().join("data").to_string_lossy()});
    let failure = ensure(&settings, Install::No, &never, &Refuses).expect_err("not ready");
    assert!(message(&failure).contains("required"), "{}", message(&failure));
}

#[test]
fn directory_names_do_not_prove_native_backend_architecture() {
    let temp = workdir();
    let native = temp.path().join("decompile.exe");
    let mut body = b"MZ".to_vec();
    body.extend([0u8; 200]);
    std::fs::write(&native, body).expect("a file");
    assert!(!hy_query::system::native_compatible(&native));
}

// ---- the download ------------------------------------------------------------------------------------------------

struct Body(Vec<u8>, Arc<AtomicUsize>);

impl Fetch for Body {
    fn open(&self, _url: &str) -> Result<Box<dyn Read>, String> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(std::io::Cursor::new(self.0.clone())))
    }
}

fn asset(body: &[u8], digest: String) -> Asset {
    Asset { url: "https://example.invalid/backend.zip".to_owned(), sha256: digest, size: body.len() as u64 }
}

#[test]
fn download_checks_digest_before_archive_can_be_used() {
    let temp = workdir();
    let body = b"not a matching backend archive";
    let failure =
        download(&asset(body, "0".repeat(64)), temp.path(), &never, &Body(body.to_vec(), Arc::default())).expect_err("a bad digest");
    assert!(message(&failure).contains("SHA256"), "{}", message(&failure));
    assert!(!temp.path().join("backend.zip").exists());
    let parts = std::fs::read_dir(temp.path())
        .expect("a folder")
        .flatten()
        .filter(|item| item.file_name().to_string_lossy().ends_with(".part"))
        .count();
    assert_eq!(parts, 1, "the partial download is kept");
}

#[test]
fn verified_download_is_cached_without_second_network_request() {
    let temp = workdir();
    let body = b"verified official asset fixture";
    let count = Arc::new(AtomicUsize::new(0));
    let fetch = Body(body.to_vec(), Arc::clone(&count));
    let pinned = asset(body, hex(&Sha256::digest(body)));
    let path = download(&pinned, temp.path(), &never, &fetch).expect("a download");
    assert_eq!(download(&pinned, temp.path(), &never, &fetch).expect("the cache"), path);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[test]
fn a_cancelled_download_stops_and_keeps_no_archive() {
    let temp = workdir();
    let body = vec![7u8; 4 * 1024 * 1024];
    let pinned = asset(&body, hex(&Sha256::digest(&body)));
    let failure = download(&pinned, temp.path(), &|| true, &Body(body, Arc::default())).expect_err("cancelled");
    assert!(failure.is_interrupted(), "{}", message(&failure));
    assert!(!temp.path().join("backend.zip").exists());
}

/// One HTTP answer per connection, for WinHTTP itself.
fn local_server(status: &'static str, body: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a socket");
    let port = listener.local_addr().expect("its address").port();
    let count = Arc::new(AtomicUsize::new(0));
    let served = Arc::clone(&count);
    std::thread::spawn(move || {
        for connection in listener.incoming().flatten() {
            let mut connection = connection;
            let mut request = [0u8; 4096];
            let _ = connection.read(&mut request);
            served.fetch_add(1, Ordering::SeqCst);
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = connection.write_all(head.as_bytes());
            let _ = connection.write_all(&body);
        }
    });
    (format!("http://127.0.0.1:{port}/backend.zip"), count)
}

#[test]
fn winhttp_streams_a_real_response_to_a_checked_file() {
    let temp = workdir();
    let body: Vec<u8> = (0..300_000u32).map(|value| (value % 251) as u8).collect();
    let (url, count) = local_server("200 OK", body.clone());
    let pinned = Asset { url, sha256: hex(&Sha256::digest(&body)), size: body.len() as u64 };
    let path = download(&pinned, temp.path(), &never, &WinHttp).expect("a download");
    assert_eq!(std::fs::read(path).expect("the file"), body);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[test]
fn winhttp_reports_an_error_status_and_a_short_body() {
    let temp = workdir();
    let (url, _) = local_server("404 Not Found", b"gone".to_vec());
    let pinned = Asset { url, sha256: "0".repeat(64), size: 4 };
    let failure = download(&pinned, temp.path(), &never, &WinHttp).expect_err("a 404");
    assert!(message(&failure).contains("HTTP Error 404"), "{}", message(&failure));
    let (url, _) = local_server("200 OK", b"short".to_vec());
    let pinned = Asset { url, sha256: hex(&Sha256::digest(b"short")), size: 50 };
    assert!(download(&pinned, temp.path(), &never, &WinHttp).is_err(), "a body shorter than the pin");
}

/// The pins are copied from Python: a release that changes one there has to change it here.
#[test]
fn the_pinned_assets_are_the_ones_python_names() {
    let hydra = include_str!("../../../../src/hydralysis/hydra.py");
    let setup = include_str!("../../../../src/hydralysis/backends.py");
    for (found, source) in [(jdk_asset(), setup), (engine_asset(), hydra), (client_asset(), hydra)] {
        assert!(source.contains(&found.sha256), "{} is not pinned in Python", found.sha256);
        let size = found.size.to_string();
        let spaced =
            size.as_bytes().rchunks(3).rev().map(|group| String::from_utf8_lossy(group).into_owned()).collect::<Vec<_>>().join("_");
        assert!(source.contains(&size) || source.contains(&spaced), "the size {size} is not in Python");
    }
    assert!(hydra.contains(&format!("RELEASE = \"{RELEASE}\"")));
}

// ---- the archive -------------------------------------------------------------------------------------------------

fn files_under(folder: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).expect("a folder").flatten() {
        if entry.path().is_dir() {
            found.extend(files_under(&entry.path()));
        } else {
            found.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    found.sort();
    found
}

#[test]
fn zip_traversal_and_symlinks_are_refused_before_extraction() {
    let temp = workdir();
    for name in ["../escaped", "C:/escaped", "root\\..\\..\\escaped"] {
        let archive = temp.path().join("bad.zip");
        zip_of(&archive, &[(name, b"untrusted")]);
        let failure = extract(&archive, &temp.path().join("install"), &never).expect_err(name);
        assert!(message(&failure).contains("unsafe"), "{name}: {}", message(&failure));
    }
    let archive = temp.path().join("symlink.zip");
    let mut package = zip::ZipWriter::new(std::fs::File::create(&archive).expect("a zip"));
    package.add_symlink("root/link", "outside", SimpleFileOptions::default()).expect("a link");
    package.finish().expect("the zip");
    let failure = extract(&archive, &temp.path().join("install"), &never).expect_err("a link");
    assert!(message(&failure).contains("unsafe"), "{}", message(&failure));
    // refused before anything is written: as in Python only the empty `unpack-*` folders remain
    assert_eq!(files_under(temp.path()), ["bad.zip", "symlink.zip"]);
}

#[test]
fn extract_never_replaces_an_existing_installation() {
    let temp = workdir();
    let archive = temp.path().join("good.zip");
    zip_of(&archive, &[("jdk-fixture/release", b"valid fixture")]);
    let destination = temp.path().join("install");
    let result = extract(&archive, &destination, &never).expect("extracted");
    std::fs::write(result.join("owner-note"), "keep").expect("a note");
    let failure = extract(&archive, &destination, &never).expect_err("already there");
    assert!(message(&failure).contains("refusing to replace"), "{}", message(&failure));
    assert_eq!(std::fs::read_to_string(result.join("owner-note")).expect("the note"), "keep");
}

#[test]
fn sha256_of_a_file_is_lowercase_hex() {
    let temp = workdir();
    let path = temp.path().join("a");
    std::fs::write(&path, b"abc").expect("a file");
    assert_eq!(backends::sha256(&path).expect("a digest"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}
