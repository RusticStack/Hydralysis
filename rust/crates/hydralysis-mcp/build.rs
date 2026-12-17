//! What the executable carries besides its code: the two agent libraries, when the build is asked to embed them.
//!
//! `HYDRALYSIS_EMBED_AGENTS` names a folder holding `hy_agent_dll.dll` (x64) and `hy_agent_dll32.dll` (x86); `cargo xtask dist`
//! builds both and sets it. The libraries go into the executable with the SHA-256 computed here, which the runtime checks on every
//! injection (`hy_recorder::unpack`). Without the variable nothing is embedded: a development build finds the libraries beside it,
//! as `tools/build_native.py` lays them out.

use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const VARIABLE: &str = "HYDRALYSIS_EMBED_AGENTS";
const LIBRARIES: [&str; 2] = ["hy_agent_dll.dll", "hy_agent_dll32.dll"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed={VARIABLE}");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let source = match std::env::var_os(VARIABLE).filter(|value| !value.is_empty()) {
        None => "/// No agent library is embedded in this build.\npub const AGENTS: Option<[(&[u8], &str); 2]> = None;\n".to_string(),
        Some(folder) => embedded(Path::new(&folder)),
    };
    std::fs::write(out.join("agents.rs"), source).expect("write agents.rs");
    delay_load();
}

/// The system libraries that only some commands use are loaded on their first call, not when the process starts: WinHTTP (an
/// engine download), Winsock (the engine connection), PSAPI, USERENV and BCRYPT. `--version`, `help` and the MCP server up to its
/// first engine call never load them (24 to 32% fewer CPU cycles to the first reply, measured in `_logs/h8/opt3`). They are
/// Windows' own libraries, always present, so a delayed load cannot fail where the import would have.
fn delay_load() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.ends_with("-windows-msvc") {
        return;
    }
    for library in [
        "winhttp.dll",
        "WS2_32.dll",
        "psapi.dll",
        "USERENV.dll",
        "bcrypt.dll",
    ] {
        println!("cargo:rustc-link-arg-bin=hydralysis=/DELAYLOAD:{library}");
    }
    println!("cargo:rustc-link-arg-bin=hydralysis=delayimp.lib");
}

fn embedded(folder: &Path) -> String {
    let mut entries = String::new();
    for name in LIBRARIES {
        let path = folder.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let data = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("{VARIABLE}: cannot read {}: {error}", path.display()));
        assert!(
            data.starts_with(b"MZ"),
            "{VARIABLE}: {} is not a PE file",
            path.display()
        );
        let digest =
            Sha256::digest(&data)
                .iter()
                .fold(String::with_capacity(64), |mut text, byte| {
                    let _ = write!(text, "{byte:02x}");
                    text
                });
        let shown = path
            .to_str()
            .unwrap_or_else(|| panic!("{VARIABLE}: {} is not UTF-8", path.display()));
        let _ = writeln!(entries, "    (include_bytes!({shown:?}), {digest:?}),");
    }
    format!("/// The agent libraries embedded in this build, x64 then x86, with their SHA-256.\npub const AGENTS: Option<[(&[u8], &str); 2]> = Some([\n{entries}]);\n")
}
