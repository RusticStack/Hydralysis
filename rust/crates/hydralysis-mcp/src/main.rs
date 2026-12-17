//! `hydralysis`: the one executable of the product. The command line, the stdio MCP server, every job worker (it starts itself) and
//! the agents it injects (embedded, unpacked on first use: `hy_recorder::unpack`).
//!
//! Speaks the same stdio MCP as `hydralysis mcp` (hydralysis/mcp.py) with a resident footprint of a few megabytes: the
//! catalog, lanes, output cap and every tool are native. No call starts Python: an input the Rust readers do not model
//! exactly is refused as `NotImplementedError` and changes nothing (`tools::unmodelled`).
//!
//! No path of this executable starts Python. A profile's own Python query module is refused by `trace query`, and no variable
//! chooses another implementation: `HYDRALYSIS_IMPL`, `HYDRALYSIS_MCP` and `HYDRALYSIS_PYTHON` are not read.

mod catalog;
mod cli;
mod env;
#[cfg(windows)]
mod export_job;
mod ida_tool;
mod pool;
mod pyerror;
mod pyjson;
mod recorder;
mod server;
mod tools;
mod trace_tool;
mod wire;

use std::io::BufReader;

/// The version of this build. `Catalog.version` must agree: see the test below.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The agent libraries this build carries (`build.rs`): `None` unless `HYDRALYSIS_EMBED_AGENTS` named them at build time.
mod embedded {
    include!(concat!(env!("OUT_DIR"), "/agents.rs"));
}

/// Hand the carried agent libraries to the recorder, which unpacks one on first use. Two pointers stored; nothing is read or written.
#[cfg(windows)]
fn register_agents() {
    if let Some([(x64, x64_sha256), (x86, x86_sha256)]) = embedded::AGENTS {
        hy_recorder::unpack::embed(
            hy_recorder::unpack::Embedded {
                bytes: x64,
                sha256: x64_sha256,
            },
            hy_recorder::unpack::Embedded {
                bytes: x86,
                sha256: x86_sha256,
            },
        );
    }
}

#[cfg(not(windows))]
fn register_agents() {}

fn main() {
    register_agents();
    // a dead publish worker whose changeset was decided ends its job `done` (or with its conflict), not `interrupted`
    let _ = hy_orch::jobs::DECIDED_PUBLISH.set(hy_host::jobs::reconcile_decided_publish);
    let first = std::env::args().nth(1);
    match first.as_deref() {
        Some("--version") | Some("-V") => {
            println!("{} {}", invoked_as(), VERSION);
            return;
        }
        Some("publish-job") => {
            let path = std::env::args().nth(2).unwrap_or_default();
            hy_core::process::exit(hy_host::jobs::publish_main(std::path::Path::new(&path)));
        }
        Some("overlay-job") => {
            let path = std::env::args().nth(2).unwrap_or_default();
            hy_core::process::exit(hy_host::jobs::overlay_main(std::path::Path::new(&path)));
        }
        Some("decompile-job") => {
            let path = std::env::args().nth(2).unwrap_or_default();
            hy_core::process::exit(hy_host::jobs::decompile_main(std::path::Path::new(&path)));
        }
        // The worker of a `ghidra_query action=export` job (`export_worker.run`).
        #[cfg(windows)]
        Some("export-job") => {
            let path = std::env::args().nth(2).unwrap_or_default();
            let generation = std::env::args().nth(3).unwrap_or_default();
            hy_core::process::exit(export_job::main(std::path::Path::new(&path), &generation));
        }
        // The background worker of a `prepare` or `backend action=install` job, started by this host (hidden).
        #[cfg(windows)]
        Some("--preparation-worker") => {
            let Some(job) = std::env::args_os().nth(2) else {
                eprintln!("usage: hydralysis-mcp --preparation-worker <job.json>");
                hy_core::process::exit(2);
            };
            if let Err(failure) = hy_orch::worker::run(std::path::Path::new(&job)) {
                let (class, message) = failure.parts();
                eprintln!("{class}: {message}");
                hy_core::process::exit(1);
            }
            return;
        }
        // The process that owns a traced target: `hy_recorder::Runner` starts it with the session's folder.
        #[cfg(windows)]
        Some("--runtime-worker") => {
            let Some(directory) = std::env::args_os().nth(2) else {
                eprintln!("--runtime-worker needs the session folder");
                hy_core::process::exit(2);
            };
            hy_core::process::exit(recorder::worker_main(std::path::Path::new(&directory)));
        }
        // `hydralysis-mcp` alone is the server, for someone who renamed the file to keep a registration; any other name with no arguments
        // prints the help. No such file ships: docs/clients.md says how a registration changes.
        None if invoked_as() == "hydralysis-mcp" => {
            serve();
            return;
        }
        _ => {}
    }
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    hy_core::process::exit(cli::main(&args, &|| {
        serve();
        0
    }));
}

/// The executable's own name.
fn invoked_as() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|path| {
            path.file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "hydralysis".to_string())
}

/// The stdio MCP server, to the end of its input.
fn serve() {
    let server = server::Server::new(Box::new(std::io::stdout()));
    let stdin = std::io::stdin();
    let mut input = BufReader::with_capacity(64 * 1024, stdin.lock());
    server.serve(&mut input);
    hy_host::query::end_session();
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_version_is_the_catalogs() {
        assert_eq!(
            super::VERSION,
            super::catalog::Catalog::load().version,
            "Cargo.toml and catalog.json name different versions: a release changes both"
        );
    }
}
