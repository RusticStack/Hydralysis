//! `cargo xtask bump-hydra`: the port of `tools/bump_hydra.py` (PROTOCOL-3.md section 5).
//!
//! Nothing here tags, pushes or publishes. The command reads the release's engine and client archives, checks their
//! stamps and checksums, computes every anchored edit first, and only then writes the declared edit set.

use regex::{Captures, Regex};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

const RELEASE_RE: &str = r"^\d+\.\d+-hydra\.\d+$";
const LITERAL: &str = r"\d+\.\d+-hydra\.\d+";

const CONNECTION: &str = "rust/crates/hy-orch/src/connection.rs";
const LINK: &str = "rust/crates/hy-host/src/link.rs";
const BACKENDS: &str = "rust/crates/hy-orch/src/backends.rs";
const CATALOG: &str = "rust/crates/hydralysis-mcp/catalog.json";
const FAKE: &str = "rust/crates/hy-test-harness/src/fakehydra.rs";
const README: &str = "README.md";
const THIRD_PARTY: &str = "THIRD_PARTY.md";
const EDIT_SET: [&str; 7] = [CONNECTION, LINK, BACKENDS, CATALOG, FAKE, README, THIRD_PARTY];

const SITE_SITE: &str = "src/lib/site.ts";
const SITE_INSTALL: &str = "src/docs/pages/installation.ts";
const SITE_CLIENTS: &str = "src/docs/pages/clients.ts";
const SITE_MCP: &str = "src/docs/pages/mcp-server.ts";
const SITE_EDIT_SET: [&str; 4] = [SITE_SITE, SITE_INSTALL, SITE_CLIENTS, SITE_MCP];

const JAR_SUFFIX: &str = "Features/HeadlessSession/lib/HeadlessSession.jar";

#[derive(Debug)]
pub struct BumpError(String);

impl std::fmt::Display for BumpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BumpError {}

fn bad(message: impl Into<String>) -> BumpError {
    BumpError(message.into())
}

type Result<T> = std::result::Result<T, BumpError>;

#[derive(Default)]
pub struct Options {
    pub release: String,
    pub dist: Option<PathBuf>,
    pub engine_zip: Option<PathBuf>,
    pub client_zip: Option<PathBuf>,
    pub sums: Option<PathBuf>,
    pub root: PathBuf,
    pub site_root: Option<PathBuf>,
    pub allow_unstamped_engine: bool,
    pub write: bool,
    pub check: bool,
}

pub fn parse(mut args: impl Iterator<Item = OsString>, default_root: PathBuf) -> std::result::Result<Options, String> {
    let mut options = Options { root: default_root, ..Options::default() };
    let mut modes = 0;
    while let Some(arg) = args.next() {
        let Some(flag) = arg.to_str() else { return Err(format!("non-UTF-8 argument {}", arg.to_string_lossy())) };
        let mut value = |name: &str| -> std::result::Result<PathBuf, String> {
            args.next().map(PathBuf::from).ok_or_else(|| format!("{name} needs a path"))
        };
        match flag {
            "--release" => options.release = args.next().and_then(|v| v.into_string().ok()).ok_or("--release needs a value")?,
            "--dist" => options.dist = Some(value("--dist")?),
            "--engine-zip" => options.engine_zip = Some(value("--engine-zip")?),
            "--client-zip" => options.client_zip = Some(value("--client-zip")?),
            "--sums" => options.sums = Some(value("--sums")?),
            "--root" => options.root = value("--root")?,
            "--site-root" => options.site_root = Some(value("--site-root")?),
            "--allow-unstamped-engine" => options.allow_unstamped_engine = true,
            "--write" => {
                modes += 1;
                options.write = true;
            }
            "--check" => {
                modes += 1;
                options.check = true;
            }
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    if options.release.is_empty() {
        return Err("--release is required".into());
    }
    if modes > 1 {
        return Err("--write and --check are mutually exclusive".into());
    }
    Ok(options)
}

fn sha256_of(path: &Path) -> Result<(String, u64)> {
    let mut file = fs::File::open(path).map_err(|e| bad(format!("cannot read {}: {e}", path.display())))?;
    let mut digest = Sha256::new();
    let mut size = 0u64;
    let mut block = vec![0u8; 1 << 20]; // not on the stack: a Windows main thread has 1 MiB
    loop {
        let n = file.read(&mut block).map_err(|e| bad(format!("cannot read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        digest.update(&block[..n]);
        size += n as u64;
    }
    let hex = digest.finalize().iter().fold(String::with_capacity(64), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    });
    Ok((hex, size))
}

fn read_client_stamps(client_zip: &Path) -> Result<BTreeMap<String, String>> {
    let file = fs::File::open(client_zip).map_err(|e| bad(format!("cannot open {}: {e}", client_zip.display())))?;
    let mut archive = ZipArchive::new(file).map_err(|e| bad(format!("{}: {e}", client_zip.display())))?;
    let mut names = Vec::new();
    for index in 0..archive.len() {
        let name = archive.by_index(index).map_err(|e| bad(format!("{}: {e}", client_zip.display())))?.name().to_owned();
        if name.ends_with("/ghidra_session.py") || name == "ghidra_session.py" {
            names.push(name);
        }
    }
    if names.len() != 1 {
        return Err(bad(format!("{}: expected one ghidra_session.py, found {}", client_zip.display(), names.len())));
    }
    let mut entry = archive.by_name(&names[0]).map_err(|e| bad(format!("{}: {e}", client_zip.display())))?;
    let mut raw = Vec::new();
    entry.read_to_end(&mut raw).map_err(|e| bad(format!("{}: {e}", client_zip.display())))?;
    let text = String::from_utf8_lossy(&raw);
    let mut stamps = BTreeMap::new();
    for name in ["HYDRA_RELEASE", "CLIENT_VERSION", "PROTOCOL"] {
        let re = Regex::new(&format!(r#"(?m)^{name}\s*=\s*"?([^"\n]+?)"?\s*$"#)).expect("regex");
        let Some(found) = re.captures(&text) else {
            return Err(bad(format!("{}: ghidra_session.py has no {name} line", client_zip.display())));
        };
        stamps.insert(name.to_owned(), found[1].to_owned());
    }
    Ok(stamps)
}

fn read_engine_version(engine_zip: &Path) -> Result<Option<String>> {
    let file = fs::File::open(engine_zip).map_err(|e| bad(format!("cannot open {}: {e}", engine_zip.display())))?;
    let mut archive = ZipArchive::new(file).map_err(|e| bad(format!("{}: {e}", engine_zip.display())))?;
    let mut jars = Vec::new();
    for index in 0..archive.len() {
        let name = archive.by_index(index).map_err(|e| bad(format!("{}: {e}", engine_zip.display())))?.name().to_owned();
        if name.ends_with(JAR_SUFFIX) {
            jars.push(name);
        }
    }
    if jars.len() != 1 {
        return Err(bad(format!("{}: expected one {JAR_SUFFIX}, found {}", engine_zip.display(), jars.len())));
    }
    let mut entry = archive.by_name(&jars[0]).map_err(|e| bad(format!("{}: {e}", engine_zip.display())))?;
    let mut jar_bytes = Vec::new();
    entry.read_to_end(&mut jar_bytes).map_err(|e| bad(format!("{}: {e}", engine_zip.display())))?;
    let mut jar =
        ZipArchive::new(Cursor::new(jar_bytes)).map_err(|e| bad(format!("{}: HeadlessSession.jar: {e}", engine_zip.display())))?;
    let Ok(mut properties) = jar.by_name("hydra.properties") else { return Ok(None) };
    let mut raw = Vec::new();
    properties.read_to_end(&mut raw).map_err(|e| bad(format!("{}: hydra.properties: {e}", engine_zip.display())))?;
    let text = String::from_utf8_lossy(&raw);
    let re = Regex::new(r"(?m)^hydra\.version=(\S*)").expect("regex");
    Ok(re.captures(&text).and_then(|found| {
        let value = found[1].to_owned();
        (!value.is_empty()).then_some(value)
    }))
}

fn parse_sums(path: &Path) -> Result<BTreeMap<String, String>> {
    let text = fs::read_to_string(path).map_err(|e| bad(format!("cannot read {}: {e}", path.display())))?;
    let mut sums = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.splitn(2, char::is_whitespace);
        let (Some(digest), Some(name)) = (parts.next(), parts.next()) else { continue };
        sums.insert(name.trim().trim_start_matches('*').to_owned(), digest.to_lowercase());
    }
    Ok(sums)
}

#[derive(Clone)]
struct Asset {
    name: String,
    sha256: String,
    size: u64,
}

struct Info {
    release: String,
    protocol: u32,
    client_version: String,
    engine: Asset,
    client: Asset,
    engine_stamp: Option<String>,
}

fn gather(options: &Options) -> Result<Info> {
    if !Regex::new(RELEASE_RE).expect("regex").is_match(&options.release) {
        return Err(bad(format!("release {:?} is not <ghidra version>-hydra.<n> (for example 12.3-hydra.4)", options.release)));
    }
    let mut engine_zip = options.engine_zip.clone();
    let mut client_zip = options.client_zip.clone();
    let mut sums = options.sums.clone();
    if let Some(dist) = &options.dist {
        if engine_zip.is_none() {
            engine_zip = Some(dist.join(format!("hydra-engine-{}-win_x86_64.zip", options.release)));
        }
        if client_zip.is_none() {
            client_zip = Some(dist.join(format!("hydra-client-{}.zip", options.release)));
        }
        if sums.is_none() && dist.join("SHA256SUMS").is_file() {
            sums = Some(dist.join("SHA256SUMS"));
        }
    }
    let (Some(engine_zip), Some(client_zip)) = (engine_zip, client_zip) else {
        return Err(bad("give --dist, or both --engine-zip and --client-zip"));
    };
    for path in [&engine_zip, &client_zip] {
        if !path.is_file() {
            return Err(bad(format!("missing archive: {}", path.display())));
        }
    }
    let stamps = read_client_stamps(&client_zip)?;
    if stamps["HYDRA_RELEASE"] != options.release {
        return Err(bad(format!("the client zip is stamped HYDRA_RELEASE={}, not {}", stamps["HYDRA_RELEASE"], options.release)));
    }
    if !Regex::new(r"^\d+$").expect("regex").is_match(&stamps["PROTOCOL"])
        || !Regex::new(r"^\d+\.\d+\.\d+$").expect("regex").is_match(&stamps["CLIENT_VERSION"])
    {
        return Err(bad(format!("the client zip stamps are malformed: {stamps:?}")));
    }
    let engine_stamp = read_engine_version(&engine_zip)?;
    if engine_stamp.as_deref() != Some(options.release.as_str()) && !options.allow_unstamped_engine {
        return Err(bad(format!(
            "the engine zip's hydra.properties says hydra.version={}, not {}: Hydralysis would classify this engine as stock (the release workflow stamps it; see CHANGELOG/README of the engine)",
            engine_stamp.as_deref().unwrap_or("(empty)"),
            options.release
        )));
    }
    let mut assets = Vec::new();
    for path in [&engine_zip, &client_zip] {
        let (sha256, size) = sha256_of(path)?;
        assets.push(Asset { name: path.file_name().expect("file name").to_string_lossy().into_owned(), sha256, size });
    }
    if let Some(sums_path) = sums {
        let listed = parse_sums(&sums_path)?;
        for asset in &assets {
            let Some(want) = listed.get(&asset.name) else {
                return Err(bad(format!("{} does not list {}", sums_path.display(), asset.name)));
            };
            if want != &asset.sha256 {
                return Err(bad(format!(
                    "{} lists {want} for {} but the file hashes to {}",
                    sums_path.display(),
                    asset.name,
                    asset.sha256
                )));
            }
        }
    }
    Ok(Info {
        release: options.release.clone(),
        protocol: stamps["PROTOCOL"].parse().map_err(|_| bad("the client zip stamps are malformed"))?,
        client_version: stamps["CLIENT_VERSION"].clone(),
        engine: assets.remove(0),
        client: assets.remove(0),
        engine_stamp,
    })
}

fn replace_exact(text: &str, pattern: &str, count: usize, what: &str, replacement: impl Fn(&Captures<'_>) -> String) -> Result<String> {
    let re = Regex::new(pattern).map_err(|e| bad(format!("{what}: bad internal pattern {pattern}: {e}")))?;
    let found = re.find_iter(text).count();
    if found != count {
        return Err(bad(format!("{what}: expected {count} match(es) of {pattern}, found {found}")));
    }
    Ok(re.replace_all(text, |captures: &Captures<'_>| replacement(captures)).into_owned())
}

fn edit_connection(text: &str, info: &Info) -> Result<String> {
    let text = replace_exact(text, &format!(r#"(?m)^(pub const RELEASE: &str = "){LITERAL}(";)"#), 1, CONNECTION, |m| {
        format!("{}{}{}", &m[1], info.release, &m[2])
    })?;
    let text = replace_exact(&text, r"(?m)^(pub const PROTOCOL: i64 = )\d+(;)", 1, CONNECTION, |m| {
        format!("{}{}{}", &m[1], info.protocol, &m[2])
    })?;
    replace_exact(&text, r#"(?m)^(pub const CLIENT_VERSION: &str = ")\d+\.\d+\.\d+(";)"#, 1, CONNECTION, |m| {
        format!("{}{}{}", &m[1], info.client_version, &m[2])
    })
}

fn edit_link(text: &str, info: &Info) -> Result<String> {
    let text = replace_exact(text, &format!(r#"(?m)^(pub const RELEASE: &str = "){LITERAL}(";)"#), 1, LINK, |m| {
        format!("{}{}{}", &m[1], info.release, &m[2])
    })?;
    replace_exact(&text, r"(?m)^(pub const PROTOCOL: i64 = )\d+(;)", 1, LINK, |m| format!("{}{}{}", &m[1], info.protocol, &m[2]))
}

fn rust_size(size: u64) -> String {
    let digits = size.to_string();
    let mut out = String::new();
    for (index, c) in digits.bytes().enumerate() {
        if index != 0 && (digits.len() - index).is_multiple_of(3) {
            out.push('_');
        }
        out.push(c as char);
    }
    out
}

fn edit_backends(text: &str, info: &Info) -> Result<String> {
    let mut text = text.to_owned();
    for (name, asset) in [("engine", &info.engine), ("client", &info.client)] {
        let pattern = format!(
            r#"(pub fn {name}_asset\(\) -> Asset \{{\r?\n(?:[^\n]*\n){{1,3}}?\s*sha256: ")[0-9a-f]{{64}}(".to_owned\(\),\r?\n\s*size: )[0-9_]+(,)"#
        );
        text = replace_exact(&text, &pattern, 1, BACKENDS, |m| {
            format!("{}{}{}{}", &m[1], asset.sha256, &m[2], rust_size(asset.size)) + &m[3]
        })?;
    }
    Ok(text)
}

fn edit_catalog(text: &str, info: &Info) -> Result<String> {
    let text =
        replace_exact(text, &format!(r#"("hydra_release":"){LITERAL}(")"#), 1, CATALOG, |m| format!("{}{}{}", &m[1], info.release, &m[2]))?;
    replace_exact(&text, r#"("hydra_protocol":)\d+(,)"#, 1, CATALOG, |m| format!("{}{}{}", &m[1], info.protocol, &m[2]))
}

fn edit_fake(text: &str, info: &Info) -> Result<String> {
    replace_exact(text, &format!(r#"("hydraVersion": "){LITERAL}(")"#), 1, FAKE, |m| format!("{}{}{}", &m[1], info.release, &m[2]))
}

fn edit_readme(text: &str, info: &Info) -> Result<String> {
    replace_exact(text, &format!(r"(installs the pinned Hydra release \(\*\*){LITERAL}(\*\*)"), 1, README, |m| {
        format!("{}{}{}", &m[1], info.release, &m[2])
    })
}

fn edit_third_party(text: &str, info: &Info) -> Result<String> {
    replace_exact(text, &format!(r"(the pinned headless release \(){LITERAL}(\))"), 1, THIRD_PARTY, |m| {
        format!("{}{}{}", &m[1], info.release, &m[2])
    })
}

fn edit_site_site(text: &str, info: &Info) -> Result<String> {
    let mut text = replace_exact(text, &format!(r#"(?m)(^\s*release: "){LITERAL}(",)"#), 1, SITE_SITE, |m| {
        format!("{}{}{}", &m[1], info.release, &m[2])
    })?;
    if Regex::new(r"(?m)^\s*protocol: \d+,").expect("regex").is_match(&text) {
        text = replace_exact(&text, r"(?m)(^\s*protocol: )\d+(,)", 1, SITE_SITE, |m| format!("{}{}{}", &m[1], info.protocol, &m[2]))?;
    }
    Ok(text)
}

fn edit_site_install(text: &str, info: &Info) -> Result<String> {
    replace_exact(text, &format!(r"(hydra-engine-){LITERAL}(-win_x86_64\.zip)"), 2, SITE_INSTALL, |m| {
        format!("{}{}{}", &m[1], info.release, &m[2])
    })
}

fn edit_site_clients(text: &str, info: &Info) -> Result<String> {
    replace_exact(text, &format!(r#"("hydraVersion": "){LITERAL}(")"#), 1, SITE_CLIENTS, |m| format!("{}{}{}", &m[1], info.release, &m[2]))
}

fn edit_site_mcp(text: &str, info: &Info) -> Result<String> {
    replace_exact(text, &format!(r"(release \(){LITERAL}(: the engine and its client\))"), 1, SITE_MCP, |m| {
        format!("{}{}{}", &m[1], info.release, &m[2])
    })
}

fn edit_file(
    base: &Path,
    relative: &str,
    edit: impl FnOnce(&str) -> Result<String>,
    changes: &mut BTreeMap<PathBuf, String>,
) -> Result<()> {
    let path = base.join(relative);
    if !path.is_file() {
        return Err(bad(format!("missing file: {}", path.display())));
    }
    let old = fs::read_to_string(&path).map_err(|e| bad(format!("cannot read {}: {e}", path.display())))?;
    let new = edit(&old)?;
    if new != old {
        changes.insert(path, new);
    }
    Ok(())
}

fn plan(options: &Options, info: &Info) -> Result<BTreeMap<PathBuf, String>> {
    let mut changes = BTreeMap::new();
    edit_file(&options.root, CONNECTION, |text| edit_connection(text, info), &mut changes)?;
    edit_file(&options.root, LINK, |text| edit_link(text, info), &mut changes)?;
    edit_file(&options.root, BACKENDS, |text| edit_backends(text, info), &mut changes)?;
    edit_file(&options.root, CATALOG, |text| edit_catalog(text, info), &mut changes)?;
    edit_file(&options.root, FAKE, |text| edit_fake(text, info), &mut changes)?;
    edit_file(&options.root, README, |text| edit_readme(text, info), &mut changes)?;
    edit_file(&options.root, THIRD_PARTY, |text| edit_third_party(text, info), &mut changes)?;
    if let Some(site) = &options.site_root {
        edit_file(site, SITE_SITE, |text| edit_site_site(text, info), &mut changes)?;
        edit_file(site, SITE_INSTALL, |text| edit_site_install(text, info), &mut changes)?;
        edit_file(site, SITE_CLIENTS, |text| edit_site_clients(text, info), &mut changes)?;
        edit_file(site, SITE_MCP, |text| edit_site_mcp(text, info), &mut changes)?;
    }
    Ok(changes)
}

fn temporary_for(path: &Path) -> PathBuf {
    let name = path.file_name().expect("file name").to_string_lossy();
    path.with_file_name(format!("{name}.bump-tmp"))
}

fn write_all(changes: &BTreeMap<PathBuf, String>) -> Result<()> {
    let mut pending = Vec::new();
    let mut done: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let outcome = (|| -> Result<()> {
        for (path, text) in changes {
            let temporary = temporary_for(path);
            fs::write(&temporary, text).map_err(|e| bad(format!("cannot write {}: {e}", temporary.display())))?;
            pending.push((temporary, path.clone()));
        }
        while !pending.is_empty() {
            let (temporary, path) = pending.remove(0);
            let before =
                if path.exists() { Some(fs::read(&path).map_err(|e| bad(format!("cannot read {}: {e}", path.display())))?) } else { None };
            fs::rename(&temporary, &path).map_err(|e| bad(format!("cannot replace {}: {e}", path.display())))?;
            done.push((path, before));
        }
        Ok(())
    })();
    if outcome.is_err() {
        for (path, before) in done.iter().rev() {
            match before {
                Some(bytes) => {
                    let _ = fs::write(path, bytes);
                }
                None => {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
    for (temporary, _) in pending {
        let _ = fs::remove_file(temporary);
    }
    outcome
}

pub fn run(options: &Options) -> std::result::Result<(u8, Value), BumpError> {
    let info = gather(options)?;
    let changes = plan(options, &info)?;
    let mut allowed: Vec<PathBuf> = EDIT_SET.iter().map(|relative| options.root.join(relative)).collect();
    if let Some(site) = &options.site_root {
        allowed.extend(SITE_EDIT_SET.iter().map(|relative| site.join(relative)));
    }
    let canonical = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let allowed: Vec<PathBuf> = allowed.iter().map(|path| canonical(path)).collect();
    let stray: Vec<PathBuf> = changes.keys().filter(|path| !allowed.contains(&canonical(path))).cloned().collect();
    if !stray.is_empty() {
        return Err(bad(format!("internal error, edits outside the edit set: {stray:?}")));
    }
    if options.write {
        write_all(&changes)?;
    }
    let report = json!({
        "release": info.release,
        "protocol": info.protocol,
        "clientVersion": info.client_version,
        "assets": {
            "engine": {"name": info.engine.name, "sha256": info.engine.sha256, "size": info.engine.size},
            "client": {"name": info.client.name, "sha256": info.client.sha256, "size": info.client.size},
        },
        "engineStamp": info.engine_stamp,
        "written": options.write,
        "changed": changes.keys().map(|path| path.to_string_lossy()).collect::<Vec<_>>(),
    });
    Ok((u8::from(options.check && !changes.is_empty()), report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    const RELEASE: &str = "12.3-hydra.9";
    const CLIENT_PY: &str = "PROTOCOL = 3\nPROTOCOL_MIN = 2\nCLIENT_VERSION = \"1.7.0\"\nHYDRA_RELEASE = \"12.3-hydra.9\"\n";

    fn workspace() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).unwrap().to_path_buf()
    }

    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut zip = zip::ZipWriter::new(fs::File::create(path).unwrap());
        for (name, bytes) in entries {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap();
    }

    fn make_client(path: &Path, text: &str) {
        write_zip(path, &[("hydra-client-12.3-hydra.9/ghidra_session.py", text.as_bytes())]);
    }

    fn make_engine(path: &Path, stamp: &str) {
        let mut jar = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut jar);
            zip.start_file("hydra.properties", SimpleFileOptions::default()).unwrap();
            zip.write_all(format!("# stamped\nhydra.version={stamp}\n").as_bytes()).unwrap();
            zip.finish().unwrap();
        }
        write_zip(path, &[("ghidra_12.3_DEV/Ghidra/Features/HeadlessSession/lib/HeadlessSession.jar", &jar.into_inner())]);
    }

    struct Sandbox {
        _root: tempfile::TempDir,
        tree: PathBuf,
        site: PathBuf,
        dist: PathBuf,
        engine: PathBuf,
        client: PathBuf,
    }

    impl Sandbox {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let tree = root.path().join("tree");
            for relative in EDIT_SET.iter().chain(["docs/golden-harness.md", "docs/verification-fixtures.md"].iter()) {
                let target = tree.join(relative);
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                fs::copy(workspace().join(relative), target).unwrap();
            }
            let site = root.path().join("site");
            let files = [
                (
                    SITE_SITE,
                    "export const site = {\n  name: \"Hydra Engine\",\n  release: \"12.3-hydra.2\",\n  ghidra: \"12.3 DEV\",\n};\n",
                ),
                (
                    SITE_INSTALL,
                    "Get-FileHash hydra-engine-12.3-hydra.2-win_x86_64.zip\nExpand-Archive hydra-engine-12.3-hydra.2-win_x86_64.zip C:\\tools\np: A version is `-hydra.` and a counter: `12.3-hydra.2` is the second release.\n",
                ),
                (SITE_CLIENTS, " \"hydraVersion\": \"12.3-hydra.2\", \"ghidraVersion\": \"12.3\", \"installId\": \"...\"\n"),
                (
                    SITE_MCP,
                    "`backend install` fetches the pinned Hydra Engine release (12.3-hydra.2: the engine and its client) and a JDK\n",
                ),
                ("src/routes/changelog.tsx", "id: \"12.3-hydra.2\",\n"),
            ];
            for (relative, text) in files {
                let path = site.join(relative);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            let dist = root.path().join("dist");
            fs::create_dir_all(&dist).unwrap();
            let engine = dist.join(format!("hydra-engine-{RELEASE}-win_x86_64.zip"));
            let client = dist.join(format!("hydra-client-{RELEASE}.zip"));
            make_engine(&engine, RELEASE);
            make_client(&client, CLIENT_PY);
            Self { _root: root, tree, site, dist, engine, client }
        }

        fn options(&self) -> Options {
            Options { release: RELEASE.into(), dist: Some(self.dist.clone()), root: self.tree.clone(), ..Options::default() }
        }

        fn snapshot(&self, base: &Path) -> BTreeMap<String, Vec<u8>> {
            let mut out = BTreeMap::new();
            for entry in walkdir(base) {
                if entry.is_file() {
                    out.insert(entry.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"), fs::read(entry).unwrap());
                }
            }
            out
        }
    }

    fn walkdir(base: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(entries) = fs::read_dir(base) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    out.extend(walkdir(&path));
                } else {
                    out.push(path);
                }
            }
        }
        out.sort();
        out
    }

    fn write_sums(sandbox: &Sandbox, bad_client: bool) {
        let mut lines = Vec::new();
        for path in [&sandbox.engine, &sandbox.client] {
            let digest = if bad_client && path == &sandbox.client { "0".repeat(64) } else { sha256_of(path).unwrap().0 };
            lines.push(format!("{} *{}", digest, path.file_name().unwrap().to_string_lossy()));
        }
        fs::write(sandbox.dist.join("SHA256SUMS"), lines.join("\n") + "\n").unwrap();
    }

    #[test]
    fn a_write_changes_exactly_the_edit_set_and_is_idempotent() {
        let sandbox = Sandbox::new();
        write_sums(&sandbox, false);
        let before = sandbox.snapshot(&sandbox.tree);
        let mut options = sandbox.options();
        options.write = true;
        let (code, report) = run(&options).unwrap();
        assert_eq!(code, 0);
        assert_eq!(report["written"], json!(true));
        let after = sandbox.snapshot(&sandbox.tree);
        let changed: Vec<String> = after.keys().filter(|key| after[*key] != before[*key]).cloned().collect();
        let mut changed = changed;
        changed.sort();
        let mut expected = EDIT_SET.iter().map(|path| path.replace('\\', "/")).collect::<Vec<_>>();
        expected.sort();
        assert_eq!(changed, expected);
        assert_eq!(after["docs/golden-harness.md"], before["docs/golden-harness.md"]);
        let connection = fs::read_to_string(sandbox.tree.join(CONNECTION)).unwrap();
        assert!(connection.contains(&format!("pub const RELEASE: &str = \"{RELEASE}\";")));
        assert!(connection.contains("pub const PROTOCOL: i64 = 3;"));
        assert!(connection.contains("pub const CLIENT_VERSION: &str = \"1.7.0\";"));
        let catalog: Value = serde_json::from_str(&fs::read_to_string(sandbox.tree.join(CATALOG)).unwrap()).unwrap();
        assert_eq!(catalog["hydra_release"], json!(RELEASE));
        assert_eq!(catalog["hydra_protocol"], json!(3));
        let fake = fs::read_to_string(sandbox.tree.join(FAKE)).unwrap();
        assert!(fake.contains(&format!("\"hydraVersion\": \"{RELEASE}\"")));
        // the rust port consolidates python's two hello paths into one
        assert_eq!(fake.matches("\"protocol\": 2").count(), 1);
        let once = sandbox.snapshot(&sandbox.tree);
        run(&options).unwrap();
        assert_eq!(sandbox.snapshot(&sandbox.tree), once);
        options.write = false;
        options.check = true;
        let (code, report) = run(&options).unwrap();
        assert_eq!(code, 0);
        assert_eq!(report["changed"], json!([]));
    }

    #[test]
    fn a_default_run_only_reports_and_check_fails_while_pending() {
        let sandbox = Sandbox::new();
        let before = sandbox.snapshot(&sandbox.tree);
        let mut options = sandbox.options();
        let (code, report) = run(&options).unwrap();
        assert_eq!(code, 0);
        assert_eq!(report["written"], json!(false));
        assert_eq!(report["changed"].as_array().unwrap().len(), EDIT_SET.len());
        assert_eq!(sandbox.snapshot(&sandbox.tree), before);
        options.check = true;
        let (code, _) = run(&options).unwrap();
        assert_eq!(code, 1);
    }

    #[test]
    fn release_and_archive_refusals_write_nothing() {
        let sandbox = Sandbox::new();
        let before = sandbox.snapshot(&sandbox.tree);
        for bad_release in ["hydra.4", "12.3-hydra", "12.3-hydra.x", "v12.3-hydra.4", "12.3-hydra.4 "] {
            let mut options = sandbox.options();
            options.release = bad_release.into();
            options.write = true;
            assert!(run(&options).is_err(), "{bad_release}");
        }
        assert_eq!(sandbox.snapshot(&sandbox.tree), before);

        make_engine(&sandbox.engine, "");
        let mut options = sandbox.options();
        options.write = true;
        assert!(run(&options).is_err());
        options.allow_unstamped_engine = true;
        options.write = false;
        assert!(run(&options).is_ok());

        make_engine(&sandbox.engine, RELEASE);
        make_client(&sandbox.client, &CLIENT_PY.replace(RELEASE, "12.3-hydra.1"));
        assert!(run(&options).is_err());
        assert_eq!(sandbox.snapshot(&sandbox.tree), before);
    }

    #[test]
    fn malformed_archives_and_missing_files_are_refused_before_any_write() {
        let sandbox = Sandbox::new();
        let before = sandbox.snapshot(&sandbox.tree);
        let mut options = sandbox.options();
        options.write = true;

        make_engine(&sandbox.engine, "12.3-hydra.dev");
        assert!(run(&options).is_err());
        make_engine(&sandbox.engine, RELEASE);
        make_client(
            &sandbox.client,
            "PROTOCOL = 3
",
        );
        assert!(run(&options).is_err());
        make_client(&sandbox.client, CLIENT_PY);

        fs::remove_file(&sandbox.client).unwrap();
        assert!(run(&options).is_err());
        make_client(&sandbox.client, CLIENT_PY);

        fs::write(sandbox.dist.join("SHA256SUMS"), format!("{} *other.zip\n", "1".repeat(64))).unwrap();
        assert!(run(&options).is_err());
        assert_eq!(sandbox.snapshot(&sandbox.tree), before);
    }

    #[test]
    fn an_extra_literal_on_an_anchor_line_is_refused_before_any_write() {
        let sandbox = Sandbox::new();
        let fake = sandbox.tree.join(FAKE);
        fs::write(&fake, fs::read_to_string(&fake).unwrap() + "\nX = {\"hydraVersion\": \"12.3-hydra.2\"}\n").unwrap();
        let before = sandbox.snapshot(&sandbox.tree);
        let mut options = sandbox.options();
        options.write = true;
        assert!(run(&options).is_err());
        assert_eq!(sandbox.snapshot(&sandbox.tree), before);
    }

    #[test]
    fn checksum_mismatch_and_moved_anchors_are_refused_before_any_write() {
        let sandbox = Sandbox::new();
        write_sums(&sandbox, true);
        let before = sandbox.snapshot(&sandbox.tree);
        let mut options = sandbox.options();
        options.write = true;
        assert!(run(&options).is_err());
        assert_eq!(sandbox.snapshot(&sandbox.tree), before);

        fs::remove_file(sandbox.dist.join("SHA256SUMS")).unwrap();
        let third = sandbox.tree.join(THIRD_PARTY);
        fs::write(&third, fs::read_to_string(&third).unwrap().replace("the pinned headless release (", "the headless release (")).unwrap();
        let before = sandbox.snapshot(&sandbox.tree);
        assert!(run(&options).is_err());
        assert_eq!(sandbox.snapshot(&sandbox.tree), before);
    }

    #[test]
    fn the_site_edit_set_is_exact_and_its_history_stays() {
        let sandbox = Sandbox::new();
        let before = sandbox.snapshot(&sandbox.site);
        let mut options = sandbox.options();
        options.write = true;
        options.site_root = Some(sandbox.site.clone());
        run(&options).unwrap();
        let after = sandbox.snapshot(&sandbox.site);
        let changed: Vec<String> = after.keys().filter(|key| after[*key] != before[*key]).cloned().collect();
        let mut changed = changed;
        changed.sort();
        let mut expected = SITE_EDIT_SET.iter().map(|path| path.replace('\\', "/")).collect::<Vec<_>>();
        expected.sort();
        assert_eq!(changed, expected);
        assert_eq!(after["src/routes/changelog.tsx"], before["src/routes/changelog.tsx"]);
        let install = String::from_utf8(after["src/docs/pages/installation.ts"].clone()).unwrap();
        assert!(install.contains("`12.3-hydra.2` is the second release"));
        assert_eq!(install.matches(RELEASE).count(), 2);
    }

    #[test]
    fn a_protocol_constant_in_site_ts_follows_the_pin() {
        let sandbox = Sandbox::new();
        let site_file = sandbox.site.join(SITE_SITE);
        fs::write(&site_file, fs::read_to_string(&site_file).unwrap().replace("  ghidra:", "  protocol: 2,\n  ghidra:")).unwrap();
        let mut options = sandbox.options();
        options.write = true;
        options.site_root = Some(sandbox.site.clone());
        run(&options).unwrap();
        assert!(fs::read_to_string(site_file).unwrap().contains("protocol: 3,"));
    }

    #[test]
    fn crlf_files_keep_their_bytes_apart_from_the_pin() {
        let sandbox = Sandbox::new();
        let third = sandbox.tree.join(THIRD_PARTY);
        let lf = fs::read_to_string(&third).unwrap();
        fs::write(&third, lf.replace('\n', "\r\n")).unwrap();
        let mut options = sandbox.options();
        options.write = true;
        run(&options).unwrap();
        let data = fs::read(&third).unwrap();
        assert_eq!(data.iter().filter(|&&byte| byte == b'\n').count(), data.windows(2).filter(|w| w == b"\r\n").count());
        assert!(String::from_utf8(data).unwrap().contains(RELEASE));
    }
}
