//! The build tasks of the workspace. No Python takes part in either; the static C runtime comes from `.cargo/config.toml`.
//!
//! `cargo xtask dist [--out DIR] [--jobs N] [--offline]`: the single executable, the product.
//!
//! 1. Both agent libraries (`hy-agent-dll` for x64 and for `i686-pc-windows-msvc`), profile `exe`.
//! 2. `hydralysis.exe` (crate `hydralysis-mcp`), profile `exe`, with `HYDRALYSIS_EMBED_AGENTS` naming the two libraries so that
//!    `rust/crates/hydralysis-mcp/build.rs` embeds them, and `/PDBALTPATH:%_PDB%` so that the image names its PDB without a build path.
//! 3. `hydralysis.exe`, `hydralysis.pdb` and `hydralysis.exe.sha256` in the output folder (default `<target>/dist`).
//!
//! `cargo xtask dist --pgo --engine DIR [--client FILE] [--java-home DIR] [--pgo-binaries A B]`: the same executable built with
//! profile-guided optimisation: instrumented, trained against a real engine, rebuilt with the merged profile (see `pgo.rs`).
//! `cargo xtask dist --pgo-profile FILE`: the profile-use build from a kept profile, without training. Plain `dist` is unchanged.
//!
//! `cargo xtask dev [--fixtures] [--jobs N] [--offline]`: the development layout the test suites drive, profile `release`.
//!
//! * `<target>/release/hydralysis.exe` with no agent embedded, `hy_agent_dll.dll` beside it as cargo leaves it, and
//!   `hy_agent_dll32.dll` copied there from the x86 build (a development build finds the libraries beside it).
//! * `<target>/dev-bin/`: `hydralysis.exe` and both libraries, each with its `<library>.sha256` record, as an installed folder
//!   holds them (the record is required outside a build tree).
//! * With `--fixtures`, the runtime test targets: `hy-fixture.exe` and `hy-fixture32.exe` in `<target>/release`.

use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod bump;
mod ci_engine;
mod fixtures;
mod golden;
mod pgo;
mod run_tests;
mod soak;
mod surfaces;
mod tool_golden;

const X86_TARGET: &str = "i686-pc-windows-msvc";
const PROFILE: &str = "exe";

struct Options {
    out: Option<PathBuf>,
    jobs: Option<String>,
    offline: bool,
    fixtures: bool,
    pgo: Option<pgo::Pgo>,
}

const USAGE: &str = "usage: cargo xtask dist [--out DIR] [--jobs N] [--offline]
       cargo xtask dist --pgo --engine DIR [--client FILE] [--java-home DIR] [--pgo-binaries A B] [--out DIR] [--jobs N] [--offline]
       cargo xtask dist --pgo-profile FILE [--out DIR] [--jobs N] [--offline]
       cargo xtask dev [--fixtures] [--jobs N] [--offline]
       cargo xtask surfaces [--check] [--ghidramcp PATH] [--rea-metadata PATH] [--output PATH]
       cargo xtask ci-engine [--exe PATH] pins|install ROOT|hermetic [ROOT] [--java JDK]
       cargo xtask bump-hydra --release RELEASE (--dist DIR | --engine-zip ZIP --client-zip ZIP) [--root ROOT] [--site-root ROOT] [--write|--check]
       cargo xtask run-tests [-j N] [--root DIR] [-k TEXT] [--record] [--list] [--strict]
       cargo xtask fixtures build <out_dir> [--arch x64|x86] [--only NAME[,NAME...]]
       cargo xtask fixtures gen-fnv-names [--output PATH]
       cargo xtask fixtures make-trace-expected [--out-dir DIR]
       cargo xtask fixtures prepare <out_dir> [--exe PATH]
       cargo xtask golden <diff|timing|treehash|project-copy|classify|fixtures> ...\n       cargo xtask tool-golden record --out FILE [--data DIR] [--engine DIR] [--client FILE] [--keep] [-- SERVER...] | compare BASELINE CANDIDATE | selfcheck [--data DIR] [--engine DIR] [--client FILE]";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(task) = args.next() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let task = task.to_string_lossy().into_owned();
    if task == "surfaces" {
        let options = match surfaces::parse(args) {
            Ok(options) => options,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
        };
        return match surfaces::surfaces(&workspace(), &options) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("xtask surfaces: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if task == "soak" {
        let rest: Vec<String> = args.map(|s| s.to_string_lossy().into_owned()).collect();
        return ExitCode::from(soak::main(&rest) as u8);
    }
    if task == "golden" {
        let rest: Vec<String> = args.map(|s| s.to_string_lossy().into_owned()).collect();
        return golden::main(&rest);
    }
    if task == "tool-golden" {
        let rest: Vec<String> = args.map(|a| a.to_string_lossy().into_owned()).collect();
        return ExitCode::from(tool_golden::main(&rest, &workspace()) as u8);
    }
    if task == "bump-hydra" {
        let options = match bump::parse(args, workspace()) {
            Ok(options) => options,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
        };
        return match bump::run(&options) {
            Ok((code, report)) => {
                println!("{}", serde_json::to_string_pretty(&report).expect("report"));
                ExitCode::from(code)
            }
            Err(error) => {
                eprintln!("bump_hydra: refused, nothing written: {error}");
                ExitCode::from(2)
            }
        };
    }
    if task == "run-tests" {
        let options = match run_tests::parse(args) {
            Ok(options) => options,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
        };
        return match run_tests::run(&workspace(), &options) {
            Ok(code) => ExitCode::from(code as u8),
            Err(message) => {
                eprintln!("xtask run-tests: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if task == "ci-engine" {
        let options = match ci_engine::parse(args, &workspace()) {
            Ok(options) => options,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
        };
        return match ci_engine::run(&workspace(), &options) {
            Ok(code) => ExitCode::from(code as u8),
            Err(message) => {
                eprintln!("xtask ci-engine: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if task == "fixtures" {
        let command = match fixtures::parse(args) {
            Ok(command) => command,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
        };
        return match fixtures::run(&workspace(), &command) {
            Ok(code) => ExitCode::from(code as u8),
            Err(message) => {
                eprintln!("xtask fixtures: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if task != "dist" && task != "dev" {
        eprintln!(
            "unknown task {task}; the tasks are dist, dev, surfaces, ci-engine, fixtures, bump-hydra and run-tests
{USAGE}"
        );
        return ExitCode::from(2);
    }
    let options = match parse(args, &task) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let done = if task == "dist" { dist(&options) } else { dev(&options) };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask {task}: {message}");
            ExitCode::FAILURE
        }
    }
}

fn parse(mut args: impl Iterator<Item = OsString>, task: &str) -> Result<Options, String> {
    let mut options = Options { out: None, jobs: None, offline: false, fixtures: false, pgo: None };
    let mut pgo = pgo::Pgo::default();
    let mut wants_pgo = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--pgo") if task == "dist" => wants_pgo = true,
            Some("--engine") if task == "dist" => pgo.engine = Some(path(&mut args, "--engine")?),
            Some("--client") if task == "dist" => pgo.client = Some(path(&mut args, "--client")?),
            Some("--java-home") if task == "dist" => pgo.java_home = Some(path(&mut args, "--java-home")?),
            Some("--pgo-profile") if task == "dist" => pgo.profile = Some(path(&mut args, "--pgo-profile")?),
            Some("--pgo-binaries") if task == "dist" => {
                pgo.binaries = Some((path(&mut args, "--pgo-binaries")?, path(&mut args, "--pgo-binaries")?));
            }
            Some("--fixtures") if task == "dev" => options.fixtures = true,
            Some("--out") if task == "dist" => options.out = Some(PathBuf::from(args.next().ok_or("--out needs a folder")?)),
            Some("--jobs") => options.jobs = Some(args.next().and_then(|n| n.into_string().ok()).ok_or("--jobs needs a number")?),
            Some("--offline") => options.offline = true,
            _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
        }
    }
    if wants_pgo || pgo.profile.is_some() {
        if pgo.profile.is_none() && pgo.engine.is_none() {
            return Err("--pgo trains against a real engine: pass --engine <Hydra Engine install> (or --pgo-profile FILE)".into());
        }
        options.pgo = Some(pgo);
    } else if pgo.engine.is_some() || pgo.client.is_some() || pgo.java_home.is_some() || pgo.binaries.is_some() {
        return Err("--engine, --client, --java-home and --pgo-binaries go with --pgo".into());
    }
    Ok(options)
}

fn path(args: &mut dyn Iterator<Item = OsString>, flag: &str) -> Result<PathBuf, String> {
    args.next().map(PathBuf::from).ok_or(format!("{flag} needs a path"))
}

/// The workspace root: this crate is `rust/crates/xtask`.
fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).expect("rust/crates/xtask has three parents").to_path_buf()
}

fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()).map_or_else(|| root.join("target"), PathBuf::from)
}

/// `cargo SUBCOMMAND --locked --profile PROFILE` in the workspace, with no compiler wrapper (cc-rs builds capstone and SQLite with
/// cl.exe, which a wrapper from a machine's cargo configuration cannot take).
fn cargo(root: &Path, subcommand: &str, profile: &str, options: &Options) -> Command {
    let mut command = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command
        .current_dir(root)
        .arg(subcommand)
        .args(["--locked", "--profile", profile])
        .env("RUSTC_WRAPPER", "")
        .env("CC_KNOWN_WRAPPER_CUSTOM", "");
    if let Some(jobs) = &options.jobs {
        command.args(["--jobs", jobs]);
    }
    if options.offline {
        command.arg("--offline");
    }
    command
}

pub(crate) fn run(mut command: Command) -> Result<(), String> {
    let status = command.status().map_err(|error| format!("cannot start {command:?}: {error}"))?;
    if status.success() { Ok(()) } else { Err(format!("{command:?} failed: {status}")) }
}

pub(crate) fn copy(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::copy(from, to).map(drop).map_err(|error| format!("cannot copy {} to {}: {error}", from.display(), to.display()))
}

fn sha256_of(path: &Path) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(Sha256::digest(&data).iter().fold(String::with_capacity(64), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    }))
}

fn dist(options: &Options) -> Result<(), String> {
    let root = workspace();
    let target = target_dir(&root);
    let mut x64 = cargo(&root, "build", PROFILE, options);
    x64.args(["-p", "hy-agent-dll"]);
    run(x64)?;
    let mut x86 = cargo(&root, "build", PROFILE, options);
    x86.args(["--target", X86_TARGET, "-p", "hy-agent-dll"]);
    run(x86)?;

    let staged = target.join(PROFILE).join("embed");
    std::fs::create_dir_all(&staged).map_err(|error| format!("cannot create {}: {error}", staged.display()))?;
    copy(&target.join(PROFILE).join("hy_agent_dll.dll"), &staged.join("hy_agent_dll.dll"))?;
    copy(&target.join(X86_TARGET).join(PROFILE).join("hy_agent_dll.dll"), &staged.join("hy_agent_dll32.dll"))?;

    let built = match &options.pgo {
        None => {
            let mut host = cargo(&root, "rustc", PROFILE, options);
            host.args(["-p", "hydralysis-mcp", "--bin", "hydralysis", "--", "-C", "link-arg=/PDBALTPATH:%_PDB%"])
                .env("HYDRALYSIS_EMBED_AGENTS", &staged);
            run(host)?;
            target.join(PROFILE)
        }
        Some(pgo) => dist_pgo(&root, &target, &staged, options, pgo)?,
    };

    let out = options.out.clone().unwrap_or_else(|| target.join("dist"));
    std::fs::create_dir_all(&out).map_err(|error| format!("cannot create {}: {error}", out.display()))?;
    for name in ["hydralysis.exe", "hydralysis.pdb"] {
        copy(&built.join(name), &out.join(name))?;
    }
    let exe = out.join("hydralysis.exe");
    let digest = sha256_of(&exe)?;
    let record = out.join("hydralysis.exe.sha256");
    std::fs::write(&record, format!("{digest}  hydralysis.exe\n"))
        .map_err(|error| format!("cannot write {}: {error}", record.display()))?;
    println!("{}", exe.display());
    println!("{digest}");
    Ok(())
}

/// The host with `flag` (`-Cprofile-generate=...` or `-Cprofile-use=...`) on every crate of the target, in its own target folder.
/// `--target` keeps the flag off the build scripts and proc-macros (they run on the build machine); `--config` adds it to the
/// target's flags of `.cargo/config.toml` (cargo joins the arrays). Returns the folder that holds `hydralysis.exe` and its PDB.
fn host_with(root: &Path, folder: &Path, staged: &Path, options: &Options, flag: &str) -> Result<PathBuf, String> {
    let host_target = "x86_64-pc-windows-msvc";
    let mut host = cargo(root, "rustc", PROFILE, options);
    host.args(["--target", host_target, "--config", &format!("target.{host_target}.rustflags=[\"{flag}\"]")])
        .args(["-p", "hydralysis-mcp", "--bin", "hydralysis", "--", "-C", "link-arg=/PDBALTPATH:%_PDB%"])
        .env("CARGO_TARGET_DIR", folder)
        .env("HYDRALYSIS_EMBED_AGENTS", staged)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    run(host)?;
    Ok(folder.join(host_target).join(PROFILE))
}

/// `dist --pgo`: instrumented host, training, merged profile, profile-use host; or only the last with `--pgo-profile`.
fn dist_pgo(root: &Path, target: &Path, staged: &Path, options: &Options, pgo: &pgo::Pgo) -> Result<PathBuf, String> {
    let folder = target.join("pgo");
    let profile = match &pgo.profile {
        Some(profile) => std::path::absolute(profile).map_err(|error| format!("{}: {error}", profile.display()))?,
        None => {
            let raw = folder.join("raw");
            let flag = format!("-Cprofile-generate={}", pgo::toml_path(&raw));
            let instrumented = host_with(root, &folder.join("gen"), staged, options, &flag)?;
            pgo::fresh_raw(&raw)?;
            let built = (target.join(PROFILE).join("hy_agent_dll.dll"), target.join(X86_TARGET).join(PROFILE).join("hy_agent_dll.dll"));
            let binaries = pgo.binaries.clone().unwrap_or(built);
            pgo::train(&instrumented.join("hydralysis.exe"), pgo, (&binaries.0, &binaries.1), &folder.join("train"), &raw)?;
            let profile = folder.join("hydralysis.profdata");
            let merged = pgo::merge(&raw, &profile)?;
            println!("pgo profile: {merged} raw profiles merged into {}", profile.display());
            profile
        }
    };
    if !profile.is_file() {
        return Err(format!("no profile at {}", profile.display()));
    }
    println!("pgo profile sha256 {}  {}", sha256_of(&profile)?, profile.display());
    let flag = format!("-Cprofile-use={}", pgo::toml_path(&profile));
    host_with(root, &folder.join("use"), staged, options, &flag)
}

/// `<library>.sha256`: what the runtime checks before it injects a library from an installed folder.
fn record_hash(library: &Path) -> Result<(), String> {
    let record = library.with_file_name(format!("{}.sha256", library.file_name().and_then(|name| name.to_str()).unwrap_or_default()));
    std::fs::write(
        &record,
        format!(
            "{}
",
            sha256_of(library)?
        ),
    )
    .map_err(|error| format!("cannot write {}: {error}", record.display()))
}

fn dev(options: &Options) -> Result<(), String> {
    let root = workspace();
    let target = target_dir(&root);
    let mut x64 = cargo(&root, "build", "release", options);
    x64.args(["-p", "hy-agent-dll", "-p", "hydralysis-mcp"]);
    if options.fixtures {
        x64.args(["-p", "hy-runtime", "--bins", "--lib"]);
    }
    run(x64)?;
    let mut x86 = cargo(&root, "build", "release", options);
    x86.args(["--target", X86_TARGET, "-p", "hy-agent-dll"]);
    if options.fixtures {
        x86.args(["-p", "hy-fixture32"]);
    }
    run(x86)?;

    let built = target.join("release");
    let built_x86 = target.join(X86_TARGET).join("release");
    // The two libraries have one name in their own target folders: beside the host each has its own.
    copy(&built_x86.join("hy_agent_dll.dll"), &built.join("hy_agent_dll32.dll"))?;
    if options.fixtures {
        copy(&built_x86.join("hy-fixture32.exe"), &built.join("hy-fixture32.exe"))?;
    }
    let bin = target.join("dev-bin");
    std::fs::create_dir_all(&bin).map_err(|error| format!("cannot create {}: {error}", bin.display()))?;
    copy(&built.join("hydralysis.exe"), &bin.join("hydralysis.exe"))?;
    for (from, name) in [(built.join("hy_agent_dll.dll"), "hy_agent_dll.dll"), (built_x86.join("hy_agent_dll.dll"), "hy_agent_dll32.dll")] {
        copy(&from, &bin.join(name))?;
        record_hash(&bin.join(name))?;
    }
    println!("{}", built.join("hydralysis.exe").display());
    println!("{}", bin.join("hydralysis.exe").display());
    Ok(())
}
