//! An instrumented build (`-Cprofile-generate`, PGO training) gets `cfg(hy_pgo_gen)`: [`hy_core::process::exit`] then writes the
//! profile counters itself before the process ends (see `src/process.rs`).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(hy_pgo_gen)");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    if flags.split('\x1f').any(|flag| flag.contains("profile-generate")) {
        println!("cargo:rustc-cfg=hy_pgo_gen");
    }
}
