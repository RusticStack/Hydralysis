//! `cargo xtask dist [--out DIR] [--jobs N] [--offline]`: the single executable.
//!
//! 1. Both agent libraries (`hy-agent-dll` for x64 and for `i686-pc-windows-msvc`), profile `exe`.
//! 2. `hydralysis.exe` (crate `hydralysis-mcp`), profile `exe`, with `HYDRALYSIS_EMBED_AGENTS` naming the two libraries so that
//!    `native/hydralysis-mcp/build.rs` embeds them, and `/PDBALTPATH:%_PDB%` so that the image names its PDB without a build path.
//! 3. `hydralysis.exe`, `hydralysis.pdb` and `hydralysis.exe.sha256` in the output folder (default `<target>/dist`).
//!
//! No Python takes part. The static C runtime comes from `.cargo/config.toml`.

use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const X86_TARGET: &str = "i686-pc-windows-msvc";
const PROFILE: &str = "exe";

struct Options {
    out: Option<PathBuf>,
    jobs: Option<String>,
    offline: bool,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(task) = args.next() else {
        eprintln!("usage: cargo xtask dist [--out DIR] [--jobs N] [--offline]");
        return ExitCode::from(2);
    };
    if task != "dist" {
        eprintln!("unknown task {}; the only one is dist", task.to_string_lossy());
        return ExitCode::from(2);
    }
    let options = match parse(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    match dist(&options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask dist: {message}");
            ExitCode::FAILURE
        }
    }
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options { out: None, jobs: None, offline: false };
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--out") => options.out = Some(PathBuf::from(args.next().ok_or("--out needs a folder")?)),
            Some("--jobs") => options.jobs = Some(args.next().and_then(|n| n.into_string().ok()).ok_or("--jobs needs a number")?),
            Some("--offline") => options.offline = true,
            _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
        }
    }
    Ok(options)
}

/// The workspace root: this crate is `rust/crates/xtask`.
fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).expect("rust/crates/xtask has three parents").to_path_buf()
}

fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()).map_or_else(|| root.join("target"), PathBuf::from)
}

/// `cargo SUBCOMMAND --locked --profile exe` in the workspace, with no compiler wrapper (cc-rs builds capstone and SQLite with cl.exe,
/// which a wrapper from a machine's cargo configuration cannot take).
fn cargo(root: &Path, subcommand: &str, options: &Options) -> Command {
    let mut command = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command
        .current_dir(root)
        .arg(subcommand)
        .args(["--locked", "--profile", PROFILE])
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

fn run(mut command: Command) -> Result<(), String> {
    let status = command.status().map_err(|error| format!("cannot start {command:?}: {error}"))?;
    if status.success() { Ok(()) } else { Err(format!("{command:?} failed: {status}")) }
}

fn copy(from: &Path, to: &Path) -> Result<(), String> {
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
    let mut x64 = cargo(&root, "build", options);
    x64.args(["-p", "hy-agent-dll"]);
    run(x64)?;
    let mut x86 = cargo(&root, "build", options);
    x86.args(["--target", X86_TARGET, "-p", "hy-agent-dll"]);
    run(x86)?;

    let staged = target.join(PROFILE).join("embed");
    std::fs::create_dir_all(&staged).map_err(|error| format!("cannot create {}: {error}", staged.display()))?;
    copy(&target.join(PROFILE).join("hy_agent_dll.dll"), &staged.join("hy_agent_dll.dll"))?;
    copy(&target.join(X86_TARGET).join(PROFILE).join("hy_agent_dll.dll"), &staged.join("hy_agent_dll32.dll"))?;

    let mut host = cargo(&root, "rustc", options);
    host.args(["-p", "hydralysis-mcp", "--bin", "hydralysis", "--", "-C", "link-arg=/PDBALTPATH:%_PDB%"])
        .env("HYDRALYSIS_EMBED_AGENTS", &staged);
    run(host)?;

    let out = options.out.clone().unwrap_or_else(|| target.join("dist"));
    std::fs::create_dir_all(&out).map_err(|error| format!("cannot create {}: {error}", out.display()))?;
    let built = target.join(PROFILE);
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
