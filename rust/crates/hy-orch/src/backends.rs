//! `backends.py` and `hydra.install`: discover or privately install the engines Hydralysis uses, never their MCPs.
//!
//! SETTINGS is the JSON object `hy_store::config::load` gives, as in Python.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use hy_core::watch::Watch;
use hy_engine::hydra as pure;
use hy_engine::pytext::{self, Dumps};
use hy_query::system;
use hy_store::config::{self, py_repr, py_truthy, read_json, resolved as resolve_path, root_path, write_json};
use hy_views::locks::LaneLock;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::connection::{CLIENT_VERSION, PROTOCOL, PROTOCOL_MIN, RELEASE};
use crate::fail::Fail;
use crate::http::Fetch;

type Res<T> = Result<T, Fail>;

/// A pinned release asset (`backends.ASSETS`, `hydra.ASSETS`).
#[derive(Debug, Clone)]
pub struct Asset {
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

/// `backends.ASSETS["jdk"]`.
#[must_use]
pub fn jdk_asset() -> Asset {
    Asset {
        url: "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.4.1%2B1/OpenJDK25U-jdk_x64_windows_hotspot_25.0.4.1_1.zip"
            .to_owned(),
        sha256: "00c847d804f4a78e9f04f2683faf14fed898535b177b7fc704486cb0284e9283".to_owned(),
        size: 141_167_264,
    }
}

const RELEASE_BASE: &str = "https://github.com/RusticStack/hydra-engine/releases/download/v";

/// `hydra.ASSETS["engine"]`.
#[must_use]
pub fn engine_asset() -> Asset {
    Asset {
        url: format!("{RELEASE_BASE}{RELEASE}/hydra-engine-{RELEASE}-win_x86_64.zip"),
        sha256: "06469b20f84fcbd4691e22bed627fcca78659acef0d14eeb8882b823c7326874".to_owned(),
        size: 383_429_213,
    }
}

/// `hydra.ASSETS["client"]`.
#[must_use]
pub fn client_asset() -> Asset {
    Asset {
        url: format!("{RELEASE_BASE}{RELEASE}/hydra-client-{RELEASE}.zip"),
        sha256: "527924842c5f678d5e1f556140fb96044bded1b6970dd9d5bc7d53fb93cc7c81".to_owned(),
        size: 53_197,
    }
}

/// The pins `hy_engine::hydra` takes.
#[must_use]
pub fn pins() -> pure::Pins {
    pure::Pins { release: RELEASE.to_owned(), protocol: PROTOCOL, protocol_min: PROTOCOL_MIN, client_version: CLIENT_VERSION.to_owned() }
}

/// `backends.sha256`.
///
/// # Errors
/// The file system's.
pub fn sha256(path: &Path) -> std::io::Result<String> {
    let mut digest = Sha256::new();
    let mut handle = fs::File::open(path)?;
    let mut block = vec![0u8; 1024 * 1024];
    loop {
        let read = handle.read(&mut block)?;
        if read == 0 {
            break;
        }
        digest.update(&block[..read]);
    }
    Ok(hex(&digest.finalize()))
}

pub(crate) fn hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    data.iter().fold(String::with_capacity(data.len() * 2), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn path_of(candidate: &Value) -> Res<Option<PathBuf>> {
    if !py_truthy(candidate) {
        return Ok(None);
    }
    candidate.as_str().map(|text| Some(PathBuf::from(text))).ok_or_else(|| Fail::delegate("a backend path that is not a string"))
}

/// Windows paths compare case-insensitively, as pathlib does.
fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

fn engine_candidates(settings: &Value, root: &Path, saved: &Map<String, Value>) -> Res<Vec<PathBuf>> {
    let mut found = Vec::new();
    found.extend(path_of(settings.get("hydra_dir").unwrap_or(&Value::Null))?);
    found.extend(config::env("HYDRA_DIR").filter(|text| !text.is_empty()).map(PathBuf::from));
    found.extend(path_of(saved.get("hydra_dir").unwrap_or(&Value::Null))?);
    found.extend(system::children(&root.join("backends"), "hydra-[0-9]*"));
    Ok(found)
}

fn ignored(settings: &Value) -> Vec<Value> {
    let environment = std::env::var("GHIDRA_INSTALL_DIR").ok().filter(|text| !text.is_empty());
    let mut notices = Vec::new();
    for (setting, source, present) in [
        ("ghidra_dir", "config", settings.get("ghidra_dir").is_some_and(py_truthy)),
        ("GHIDRA_INSTALL_DIR", "environment", environment.is_some()),
    ] {
        if present {
            notices.push(json!({"setting": setting, "source": source, "notice": format!(
                "{setting} ({source}) is ignored: Hydralysis runs Hydra Engine only and never uses a stock Ghidra; use hydra_dir or HYDRALYSIS_HYDRA_DIR to point at an engine"
            )}));
        }
    }
    notices
}

/// `hydra.SESSION_MODULE`.
fn session_module() -> PathBuf {
    ["Ghidra", "Features", "HeadlessSession"].iter().collect()
}

fn client_candidates(settings: &Value, root: &Path, saved: &Map<String, Value>, engine: Option<&str>, allow: bool) -> Res<Vec<PathBuf>> {
    let mut found = Vec::new();
    found.extend(path_of(settings.get("hydra_client").unwrap_or(&Value::Null))?);
    found.extend(path_of(saved.get("hydra_client").unwrap_or(&Value::Null))?);
    found.push(root.join("backends").join(format!("hydra-client-{RELEASE}")).join("ghidra_session.py"));
    if let Some(engine) = engine.filter(|_| allow) {
        found.push(Path::new(engine).join(session_module()).join("support").join("ghidra_session.py"));
    }
    Ok(found)
}

/// `hydra.load_client`'s checks on the file: `ValueError` in the original's words. The library is never imported here.
fn check_client(path: &Path, allow: bool) -> Res<pure::Stamps> {
    if !path.is_file() {
        return Err(Fail::value(format!("Hydra client missing: {}; run backend install", path.display())));
    }
    Ok(pure::check_client_file(path, &path.to_string_lossy(), allow, &pins())?)
}

/// `shutil.which(name)`: the current directory first (Python on Windows), then PATH; PATHEXT for a name without an extension.
pub(crate) fn which(name: &str) -> Option<PathBuf> {
    let extensions: Vec<String> = if Path::new(name).extension().is_some() {
        vec![String::new()]
    } else {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned())
            .split(';')
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let mut folders: Vec<PathBuf> = Vec::new();
    if std::env::var_os("NoDefaultCurrentDirectoryInExePath").is_none() {
        folders.push(PathBuf::from("."));
    }
    if let Some(path) = std::env::var_os("PATH") {
        folders.extend(std::env::split_paths(&path).filter(|folder| !folder.as_os_str().is_empty()));
    }
    for folder in folders {
        for extension in &extensions {
            let candidate = folder.join(format!("{name}{extension}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn children(root: &Path, pattern: &str) -> Vec<PathBuf> {
    system::children(root, pattern)
}

fn program_files() -> PathBuf {
    PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| "C:/Program Files".to_owned()))
}

/// The leading digits of `JAVA_VERSION` (`re.match(r"(\d+)", ...)`).
fn java_major(version: &str) -> i64 {
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or(0)
}

/// `backends.inspect`: the report of what is installed.
///
/// # Errors
/// A record that cannot be read, a setting that is not a path.
pub fn inspect(settings: &Value) -> Res<Value> {
    let root = root_path(settings)?;
    let saved = read_json(&root.join("backend.json"))?;
    let allow = settings.get("hydra_allow_unpinned").is_some_and(py_truthy);
    let mut engine: Option<Value> = None;
    let mut checks: Vec<Value> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for candidate in engine_candidates(settings, &root, &saved)? {
        let path = resolve_path(&candidate);
        if seen.iter().any(|item| same_path(item, &path)) {
            continue;
        }
        seen.push(path.clone());
        let report = pure::inspect_engine(&path, allow, &pins())?;
        if report["ready"] == Value::Bool(true) {
            engine = Some(report);
            break;
        }
        checks.push(report);
    }
    let mut client = None;
    let engine_path = engine.as_ref().and_then(|report| report["path"].as_str());
    for candidate in client_candidates(settings, &root, &saved, engine_path, allow)? {
        let path = resolve_path(&candidate);
        match check_client(&path, allow) {
            Ok(_) => {
                client = Some(json!({"path": path.to_string_lossy(), "release": RELEASE}));
                break;
            }
            Err(Fail::Raise { class, message }) if class == "ValueError" => {
                checks.push(json!({"component": "client", "path": path.to_string_lossy(), "ready": false, "reason": message}));
            }
            Err(other) => return Err(other),
        }
    }
    let java = find_jdk(settings, &root, &saved, engine.as_ref(), &mut checks)?;
    checks.truncate(12);
    let ready = engine.is_some() && client.is_some() && java.is_some();
    let portable = system::machine().is_some_and(|name| matches!(name.to_lowercase().as_str(), "amd64" | "x86_64"));
    Ok(json!({
        "root": root.to_string_lossy(), "ready": ready, "engine": engine, "client": client, "jdk": java, "checks": checks,
        "ignored": ignored(settings), "pinned_release": RELEASE, "protocol": PROTOCOL, "portable_install_supported": portable,
    }))
}

fn find_jdk(
    settings: &Value,
    root: &Path,
    saved: &Map<String, Value>,
    engine: Option<&Value>,
    checks: &mut Vec<Value>,
) -> Res<Option<Value>> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.extend(path_of(settings.get("java_home").unwrap_or(&Value::Null))?);
    candidates.extend(std::env::var("JAVA_HOME").ok().filter(|text| !text.is_empty()).map(PathBuf::from));
    candidates.extend(path_of(saved.get("java_home").unwrap_or(&Value::Null))?);
    candidates.extend(children(&root.join("backends"), "jdk*"));
    if let Some(javac) = which("javac.exe") {
        let real = resolve_path(&javac);
        if let Some(home) = real.parent().and_then(Path::parent) {
            candidates.push(home.to_path_buf());
        }
    }
    candidates.extend(children(&program_files().join("Eclipse Adoptium"), "jdk*"));
    let minimum = engine.and_then(|report| report["java_min"].as_i64()).unwrap_or(25);
    let maximum = engine.and_then(|report| report["java_max"].as_i64());
    for candidate in candidates {
        let path = resolve_path(&candidate);
        let release = system::properties(&path.join("release"));
        let version = release.get("JAVA_VERSION").cloned();
        let major = java_major(version.as_deref().unwrap_or(""));
        let tools =
            system::native_compatible(&path.join("bin").join("java.exe")) && system::native_compatible(&path.join("bin").join("javac.exe"));
        if tools && major >= minimum && maximum.is_none_or(|top| major <= top) {
            return Ok(Some(json!({"path": path.to_string_lossy(), "version": version, "major": major})));
        }
        checks.push(json!({"component": "jdk", "path": path.to_string_lossy(), "ready": false,
                           "reason": format!("full JDK missing or outside the engine's Java bounds ({minimum}+)")}));
    }
    Ok(None)
}

// ---- resolved, its memo and its stamp --------------------------------------------------------------------------------

/// `RACY_NS`: a file changed this close to the inspection may have changed after it was read (racy git).
const RACY_NS: i128 = 2_000_000_000;

type Stat = Option<(i128, u64)>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    stats: Vec<Stat>,
    environment: Vec<Option<String>>,
}

#[derive(Debug, Clone)]
struct Known {
    stamp: Stamp,
    report: Value,
    answer: Map<String, Value>,
    /// The paths the stamp was taken of.
    paths: Vec<PathBuf>,
    /// The folders of `paths`, watched since before the stamp was last found equal, and when that was.
    watch: Option<(Arc<Watch>, Instant)>,
}

/// How long a quiet [`Watch`] is trusted before the stamp is compared again in full. Within it, a change the watched
/// folders do not report (a junction above them retargeted) is seen at the next full comparison.
const WATCH_TRUST: Duration = Duration::from_secs(2);

/// The variables the stamp reads.
const STAMPED_ENVIRONMENT: [&str; 5] = ["HYDRALYSIS_HYDRA_DIR", "RUSTICRE_HYDRA_DIR", "JAVA_HOME", "PATH", "ProgramFiles"];

fn environment() -> Vec<Option<String>> {
    STAMPED_ENVIRONMENT.iter().map(|name| std::env::var(name).ok()).collect()
}

fn memo() -> &'static Mutex<HashMap<String, Known>> {
    static RESOLVED: OnceLock<Mutex<HashMap<String, Known>>> = OnceLock::new();
    RESOLVED.get_or_init(Mutex::default)
}

/// `st_mtime_ns` of a file's metadata.
pub(crate) fn mtime_ns(metadata: &fs::Metadata) -> i128 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |since| i128::try_from(since.as_nanos()).unwrap_or(i128::MAX))
}

/// `backends._STAMPED`: what a candidate is judged by.
fn stamped_parts() -> Vec<PathBuf> {
    vec![
        PathBuf::new(),
        ["Ghidra", "application.properties"].iter().collect(),
        session_module().join("lib").join("HeadlessSession.jar"),
        ["Ghidra", "Features", "Decompiler", "os"].iter().collect(),
        PathBuf::from("release"),
        ["bin", "java.exe"].iter().collect(),
        ["bin", "javac.exe"].iter().collect(),
    ]
}

/// `backends._stamp`: `None` when the report left failures out, so it cannot be told what to watch. With it, the paths
/// it was taken of.
fn stamp(settings: &Value, report: Option<&Value>) -> Res<Option<(Stamp, Vec<PathBuf>)>> {
    let root = root_path(settings)?;
    let mut paths =
        vec![root.join("backend.json"), root.join("backend.json.bak"), root.join("backends"), program_files().join("Eclipse Adoptium")];
    if let Some(report) = report {
        let checks = report["checks"].as_array().map_or(&[][..], Vec::as_slice);
        if checks.len() >= 12 {
            return Ok(None);
        }
        let chosen: Vec<&str> = ["engine", "client", "jdk"].iter().filter_map(|name| report[*name]["path"].as_str()).collect();
        let judged = chosen.iter().copied().chain(checks.iter().filter_map(|check| check["path"].as_str()));
        for item in judged {
            paths.extend(
                stamped_parts()
                    .iter()
                    .map(|part| if part.as_os_str().is_empty() { PathBuf::from(item) } else { Path::new(item).join(part) }),
            );
        }
        if let Some(first) = chosen.first() {
            let native: PathBuf = [first, &"Ghidra", &"Features", &"Decompiler", &"os"].iter().collect();
            let mut decompilers = Vec::new();
            for folder in fs::read_dir(&native).into_iter().flatten().flatten() {
                for item in fs::read_dir(folder.path()).into_iter().flatten().flatten() {
                    if item.file_name().to_string_lossy().to_lowercase().starts_with("decompile") {
                        decompilers.push(item.path());
                    }
                }
            }
            decompilers.sort();
            paths.extend(decompilers);
        }
    }
    Ok(Some((Stamp { stats: stats_of(&paths), environment: environment() }, paths)))
}

/// The write time and size of every path (`None` when it cannot be read), in order. A path under one already found missing (not found), or found to be a file, is missing
/// without asking the file system: nothing can be found below either (a candidate client is a file, a failed candidate
/// is often absent, and each comes with six paths below it).
fn stats_of(paths: &[PathBuf]) -> Vec<Stat> {
    let mut leaves: Vec<&Path> = Vec::new();
    paths
        .iter()
        .map(|path| {
            if leaves.iter().any(|leaf| path != leaf && path.starts_with(leaf)) {
                return None;
            }
            let found = hy_core::stat::stat(path);
            match &found {
                Ok(found) if found.is_file() => leaves.push(path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => leaves.push(path),
                _ => {}
            }
            found.ok().map(|found| (found.mtime_ns(), found.len))
        })
        .collect()
}

fn resolved_answer(settings: &Value, report: &Value) -> Map<String, Value> {
    let mut answer = settings.as_object().cloned().unwrap_or_default();
    answer.insert("root".to_owned(), report["root"].clone());
    answer.insert("hydra_dir".to_owned(), report["engine"]["path"].clone());
    answer.insert("hydra_client".to_owned(), report["client"]["path"].clone());
    answer.insert("java_home".to_owned(), report["jdk"]["path"].clone());
    answer
}

/// `backends.resolved`: settings with verified engine paths, or a clear error. Never installs.
///
/// A ready answer is kept while nothing it was judged by changed; a failed one is always inspected again.
///
/// # Errors
/// `ValueError` naming what is missing; what [`inspect`] raises.
pub fn resolved(settings: &Value) -> Res<Value> {
    let key = config::dumps_sorted(settings);
    let known = memo().lock().unwrap_or_else(PoisonError::into_inner).get(&key).cloned();
    if let Some(known) = known {
        // Nothing the stamp looks at can have changed: no watched folder saw a change since it was last found equal.
        if known.watch.as_ref().is_some_and(|(watch, since)| since.elapsed() < WATCH_TRUST && watch.quiet())
            && environment() == known.stamp.environment
        {
            return Ok(Value::Object(known.answer));
        }
        // Armed before the comparison, so a change after it is reported, and one before it is in the comparison.
        let watch = Watch::arm(&known.paths).map(Arc::new);
        let now = Instant::now();
        if let Some((stamp, paths)) = stamp(settings, Some(&known.report))?
            && stamp == known.stamp
        {
            let watch = watch.filter(|_| paths == known.paths).map(|watch| (watch, now));
            if let Some(entry) = memo().lock().unwrap_or_else(PoisonError::into_inner).get_mut(&key) {
                entry.watch = watch;
            }
            return Ok(Value::Object(known.answer));
        }
    }
    let started = i128::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_nanos()))
        .unwrap_or(i128::MAX);
    let report = inspect(settings)?;
    if report["ready"] != Value::Bool(true) {
        let missing: Vec<&str> = ["engine", "client", "jdk"].into_iter().filter(|name| report[*name].is_null()).collect();
        return Err(Fail::value(format!(
            "analysis engine unavailable ({} missing); run backend inspect, then backend install. Queries never install or import implicitly. Details: {}",
            missing.join(", "),
            pytext::dumps(&report, Dumps::Spaced)
        )));
    }
    let answer = resolved_answer(settings, &report);
    if let Some((stamp, paths)) = stamp(settings, Some(&report))? {
        let settled = stamp.stats.iter().flatten().all(|(mtime, _)| *mtime < started - RACY_NS);
        if settled {
            let known = Known { stamp, report, answer: answer.clone(), paths, watch: None };
            memo().lock().unwrap_or_else(PoisonError::into_inner).insert(key, known);
        }
    }
    Ok(Value::Object(answer))
}

// ---- download and extract --------------------------------------------------------------------------------------------

/// What a long step asks between blocks.
pub type Cancelled<'a> = &'a dyn Fn() -> bool;

/// How long one download may take (`backends._download`).
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(1800);

/// `backends._download`: streaming, bounded, size and SHA-256 checked, cancellable; the archive is cached once verified.
///
/// # Errors
/// `ValueError` for a bad archive, `InterruptedError` when cancelled, `TimeoutError` past the limit; `URLError` with the words of the fetch.
pub fn download(asset: &Asset, directory: &Path, cancelled: Cancelled<'_>, fetch: &dyn Fetch) -> Res<PathBuf> {
    fs::create_dir_all(directory)?;
    let filename = asset.url.rsplit('/').next().unwrap_or_default();
    let archive = directory.join(filename);
    if archive.exists() {
        if sha256(&archive)? != asset.sha256 {
            return Err(Fail::value(format!("cached backend archive failed SHA256; preserved for inspection: {}", archive.display())));
        }
        return Ok(archive);
    }
    let token = uuid::Uuid::new_v4().simple().to_string();
    let partial = directory.join(format!("{filename}.{}.part", &token[..8]));
    let started = Instant::now();
    let mut digest = Sha256::new();
    let mut total = 0u64;
    let mut response = fetch.open(&asset.url).map_err(|why| Fail::raise("URLError", why))?;
    let mut output = fs::OpenOptions::new().write(true).create_new(true).open(&partial)?;
    let mut block = vec![0u8; 1024 * 1024];
    loop {
        if cancelled() {
            return Err(Fail::interrupted("backend download cancelled; partial archive retained"));
        }
        if started.elapsed() > DOWNLOAD_LIMIT {
            return Err(Fail::raise("TimeoutError", "backend download exceeded 1800 seconds"));
        }
        let read = response.read(&mut block)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > asset.size {
            return Err(Fail::value("backend archive exceeds pinned release size"));
        }
        output.write_all(&block[..read])?;
        digest.update(&block[..read]);
    }
    output.flush()?;
    drop(output);
    if total != asset.size || hex(&digest.finalize()) != asset.sha256 {
        return Err(Fail::value(format!("downloaded backend archive failed size/SHA256 verification: {}", partial.display())));
    }
    fs::rename(&partial, &archive)?;
    Ok(archive)
}

/// One member as the central directory has it: Python's `ZipInfo.filename` and `external_attr`.
#[derive(Debug)]
struct Member {
    name: String,
    external: u32,
}

fn le16(data: &[u8], at: usize) -> Option<u64> {
    data.get(at..at + 2).map(|raw| u64::from(u16::from_le_bytes([raw[0], raw[1]])))
}

fn le32(data: &[u8], at: usize) -> Option<u64> {
    data.get(at..at + 4).map(|raw| u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])))
}

/// The members' attributes, which the zip crate derives instead of showing on a DOS-made archive. Only for the safety refusals.
fn central_directory(archive: &Path) -> Option<Vec<Member>> {
    let data = fs::read(archive).ok()?;
    let tail = data.len().saturating_sub(66_000);
    let end = data[tail..].windows(4).rposition(|window| window == b"PK\x05\x06")? + tail;
    let mut offset = le32(&data, end + 16)?;
    let mut count = le16(&data, end + 10)?;
    if offset == 0xFFFF_FFFF || count == 0xFFFF {
        let locator = end.checked_sub(20).filter(|at| data.get(*at..at + 4) == Some(b"PK\x06\x07"))?;
        let record = usize::try_from(u64::from_le_bytes(data.get(locator + 8..locator + 16)?.try_into().ok()?)).ok()?;
        count = u64::from_le_bytes(data.get(record + 32..record + 40)?.try_into().ok()?);
        offset = u64::from_le_bytes(data.get(record + 48..record + 56)?.try_into().ok()?);
    }
    let mut at = usize::try_from(offset).ok()?;
    let mut members = Vec::new();
    for _ in 0..count {
        if data.get(at..at + 4) != Some(b"PK\x01\x02") {
            return None;
        }
        let name_length = usize::try_from(le16(&data, at + 28)?).ok()?;
        let extra = usize::try_from(le16(&data, at + 30)?).ok()?;
        let comment = usize::try_from(le16(&data, at + 32)?).ok()?;
        let external = u32::try_from(le32(&data, at + 38)?).ok()?;
        let name = String::from_utf8_lossy(data.get(at + 46..at + 46 + name_length)?).replace('\\', "/");
        members.push(Member { name, external });
        at += 46 + name_length + extra + comment;
    }
    Some(members)
}

/// `Path(filename).parts[0]`, or nothing for a name with no parts.
fn first_part(name: &str) -> Option<&str> {
    name.split('/').find(|part| !part.is_empty() && *part != ".")
}

const S_IFMT: u32 = 0o170_000;
const S_IFLNK: u32 = 0o120_000;
/// `backends._extract`: what an archive may unpack to.
const MAX_UNPACKED: u64 = 8 * 1024 * 1024 * 1024;

/// `backends._extract`: same refusals, same messages; a partial directory is retained, an installation never replaced.
///
/// # Errors
/// `ValueError` for an unsafe or malformed archive, `InterruptedError` when cancelled.
pub fn extract(archive: &Path, directory: &Path, cancelled: Cancelled<'_>) -> Res<PathBuf> {
    let token = uuid::Uuid::new_v4().simple().to_string();
    let temporary = directory.join(format!("unpack-{token}"));
    fs::create_dir_all(&temporary)?;
    let bad = |why: &dyn std::fmt::Display| Fail::raise("BadZipFile", why.to_string());
    let mut package = zip::ZipArchive::new(fs::File::open(archive)?).map_err(|why| bad(&why))?;
    let members = central_directory(archive).ok_or_else(|| bad(&"File is not a zip file"))?;
    let mut total = 0u64;
    for index in 0..package.len() {
        total = total.saturating_add(package.by_index_raw(index).map_err(|why| bad(&why))?.size());
    }
    if total > MAX_UNPACKED {
        return Err(Fail::value("backend archive uncompressed size exceeds 8 GiB"));
    }
    let base = resolve_path(&temporary);
    for member in &members {
        let target = resolve_path(&temporary.join(&member.name));
        let symlink = (member.external >> 16) & S_IFMT == S_IFLNK;
        if !target.starts_with(&base) || member.name.contains(':') || symlink {
            return Err(Fail::value(format!("unsafe backend archive member: {}", member.name)));
        }
    }
    let mut roots: Vec<&str> = members.iter().filter_map(|member| first_part(&member.name)).collect();
    roots.sort_unstable();
    roots.dedup();
    let [only] = roots[..] else {
        return Err(Fail::value("backend archive must have exactly one root directory"));
    };
    for index in 0..package.len() {
        if cancelled() {
            return Err(Fail::interrupted("backend extraction cancelled; partial directory retained"));
        }
        let mut entry = package.by_index(index).map_err(|why| bad(&why))?;
        let name = entry.name().replace('\\', "/");
        let relative: PathBuf = name.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
        let target = temporary.join(relative);
        if name.ends_with('/') {
            fs::create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        std::io::copy(&mut entry, &mut fs::File::create(&target)?)?;
    }
    let extracted = temporary.join(only);
    let destination = directory.join(only);
    if destination.exists() {
        return Err(Fail::value(format!("refusing to replace existing backend directory: {}", destination.display())));
    }
    fs::rename(&extracted, &destination)?;
    fs::remove_dir(&temporary)?;
    Ok(destination)
}

/// `hydra.install`: download, verify and unpack the pinned engine and its client under root/backends.
///
/// # Errors
/// See [`download`], [`extract`]; `ValueError` when what was installed does not validate.
fn install(settings: &Value, cancelled: Cancelled<'_>, fetch: &dyn Fetch) -> Res<(String, String)> {
    let root = root_path(settings)?;
    let backends = root.join("backends");
    fs::create_dir_all(&backends)?;
    let engine = backends.join(format!("hydra-{RELEASE}"));
    let client_dir = backends.join(format!("hydra-client-{RELEASE}"));
    if !engine.exists() {
        let archive = download(&engine_asset(), &root.join("downloads"), cancelled, fetch)?;
        let scratch = backends.join(format!("unpack-hydra-{RELEASE}"));
        fs::rename(extract(&archive, &scratch, cancelled)?, &engine)?;
        let _ = fs::remove_dir_all(&scratch);
    }
    let client_file = client_dir.join("ghidra_session.py");
    if !client_file.is_file() {
        let archive = download(&client_asset(), &root.join("downloads"), cancelled, fetch)?;
        let scratch = backends.join(format!("unpack-hydra-client-{RELEASE}"));
        fs::rename(extract(&archive, &scratch, cancelled)?, &client_dir)?;
        let _ = fs::remove_dir_all(&scratch);
    }
    let report = pure::inspect_engine(&resolve_path(&engine), false, &pins())?;
    if report["ready"] != Value::Bool(true) {
        return Err(Fail::value(format!("installed Hydra engine did not validate: {}", config::py_str(&report["reason"]))));
    }
    check_client(&resolve_path(&client_file), false)?;
    Ok((engine.to_string_lossy().into_owned(), client_file.to_string_lossy().into_owned()))
}

/// `backends.ensure`: the settings with engine paths, installing when INSTALL says so, one installer at a time.
///
/// # Errors
/// `ValueError` when nothing usable is there and no install was asked for; see [`install`].
pub fn ensure(settings: &Value, wanted: Install, cancelled: Cancelled<'_>, fetch: &dyn Fetch) -> Res<Value> {
    let report = inspect(settings)?;
    let root = PathBuf::from(report["root"].as_str().unwrap_or_default());
    fs::create_dir_all(&root)?;
    let mut lock = LaneLock::new(root.join(".backend.lock"));
    // Workers that start together must not fail each other: wait a bounded time, then read the state again.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !lock.acquire() {
        if cancelled() {
            return Err(Fail::interrupted("backend setup cancelled"));
        }
        if Instant::now() > deadline {
            return Err(Fail::value("backend setup is already running"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut settings = settings.as_object().cloned().unwrap_or_default();
    let mut report = inspect(&Value::Object(settings.clone()))?;
    if report["ready"] != Value::Bool(true) {
        if wanted == Install::No {
            return Err(Fail::value(format!("Hydra Engine {RELEASE}, its client and a full JDK 25+ are required; run backend install")));
        }
        if report["portable_install_supported"] != Value::Bool(true) {
            return Err(Fail::value(
                "portable installation supports Windows x64 (the only released Hydra build); configure hydra_dir, hydra_client and java_home on this host",
            ));
        }
        if report["engine"].is_null() || report["client"].is_null() {
            if cancelled() {
                return Err(Fail::interrupted("backend setup cancelled"));
            }
            let (engine, client) = install(&Value::Object(settings.clone()), cancelled, fetch)?;
            settings.insert("hydra_dir".to_owned(), Value::String(engine));
            settings.insert("hydra_client".to_owned(), Value::String(client));
            report = inspect(&Value::Object(settings.clone()))?;
        }
        if report["jdk"].is_null() {
            if cancelled() {
                return Err(Fail::interrupted("backend setup cancelled"));
            }
            let archive = download(&jdk_asset(), &root.join("downloads"), cancelled, fetch)?;
            let home = extract(&archive, &root.join("backends"), cancelled)?;
            settings.insert("java_home".to_owned(), Value::String(home.to_string_lossy().into_owned()));
            report = inspect(&Value::Object(settings.clone()))?;
        }
        if report["ready"] != Value::Bool(true) {
            return Err(Fail::value(format!("installed backends did not satisfy validation: {}", py_repr(&report))));
        }
    }
    let answer = resolved_answer(&Value::Object(settings), &report);
    write_json(
        &root.join("backend.json"),
        &json!({"hydra_dir": answer["hydra_dir"], "hydra_client": answer["hydra_client"], "java_home": answer["java_home"]}),
    )?;
    Ok(Value::Object(answer))
}

/// Whether [`ensure`] may install what is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Install {
    No,
    Yes,
}

/// `hydra.load_client`'s stamp check. The library is never imported: an unpinned one of the older protocol is spoken to by the same
/// wire, which negotiates down.
///
/// # Errors
/// [`Fail::Delegate`] with no library named, what [`check_client`] raises.
pub fn require_native_client(settings: &Value) -> Res<()> {
    let Some(path) = settings.get("hydra_client").and_then(Value::as_str) else {
        return Err(Fail::delegate("no client library named"));
    };
    let allow = settings.get("hydra_allow_unpinned").is_some_and(py_truthy);
    // The check reads and scans the whole library (about 150 KB) on every call; a file that passed and has not changed since
    // (same size and write time) passes again. A failure is never kept: it is checked again, and words its own error.
    let key = (path.to_owned(), allow);
    let mark = hy_core::stat::stat(Path::new(path)).ok().filter(hy_core::stat::Stat::is_file).map(|found| (found.mtime_ns(), found.len));
    let passed = || clients_passed().lock().unwrap_or_else(PoisonError::into_inner);
    if mark.is_some() && passed().get(&key) == mark.as_ref() {
        return Ok(());
    }
    let started = now_ns();
    check_client(Path::new(path), allow)?;
    // A write in the same instant as the read may not show in the write time (racy git): such a pass is not kept.
    if let Some(mark) = mark.filter(|(mtime, _)| *mtime < started - RACY_NS) {
        passed().insert(key, mark);
    }
    Ok(())
}

/// A client library's path and whether an unpinned one is allowed.
type ClientKey = (String, bool);
/// A file's write time (ns) and size.
type FileMark = (i128, u64);

/// Client libraries that passed [`require_native_client`], with the write time and size they had.
fn clients_passed() -> &'static Mutex<HashMap<ClientKey, FileMark>> {
    static PASSED: OnceLock<Mutex<HashMap<ClientKey, FileMark>>> = OnceLock::new();
    PASSED.get_or_init(Mutex::default)
}

fn now_ns() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| i128::try_from(since.as_nanos()).unwrap_or(i128::MAX))
}

/// `Path(text).resolve()` for a job path given on a command line.
#[must_use]
pub fn absolute(path: &Path) -> PathBuf {
    resolve_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_below_a_file_or_a_missing_path_equal_asking_each() {
        let folder = std::env::temp_dir().join(format!("hy-orch-stats-of-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("dir")).expect("a folder");
        std::fs::write(folder.join("file.py"), "x").expect("a file");
        std::fs::write(folder.join("dir").join("inner.txt"), "yy").expect("a file");
        let paths: Vec<PathBuf> = [
            "file.py",
            "file.py/Ghidra/application.properties",
            "missing",
            "missing/bin/java.exe",
            "dir",
            "dir/inner.txt",
            "dir/absent/release",
            "file.py",
        ]
        .iter()
        .map(|part| folder.join(part))
        .collect();
        let each: Vec<Stat> = paths.iter().map(|path| hy_core::stat::stat(path).ok().map(|found| (found.mtime_ns(), found.len))).collect();
        assert_eq!(stats_of(&paths), each);
        assert!(each[0].is_some() && each[1].is_none() && each[5].is_some());
        std::fs::remove_dir_all(&folder).expect("cleaned");
    }
}
