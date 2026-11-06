//! `hydralysis`: the one executable of the product. The command line, the stdio MCP server, every job worker (it starts itself) and
//! the agents it injects (embedded, unpacked on first use: `hy_recorder::unpack`).
//!
//! Speaks the same stdio MCP as hydralysis/mcp.py with a resident footprint of a few megabytes: the
//! catalog, lanes, output cap and every tool with a Rust body are native; the other tool bodies run in a short-lived
//! Python worker (`python -m hydralysis.worker`), started on the first delegated call and closed when idle.
//!
//! Environment: HYDRALYSIS_PYTHON (the interpreter of the worker, default `python`), HYDRALYSIS_WORKER_IDLE_S (default 30).

mod catalog;
mod cli;
mod env;
mod pyerror;
mod pyjson;
mod pyregex;
mod recorder;
mod server;
mod tools;
mod trace_tool;
mod wire;
mod worker;

use std::io::BufReader;

/// The version of this build. `Catalog.version` must agree: see the test below.
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let first = std::env::args().nth(1);
    match first.as_deref() {
        Some("--version") | Some("-V") => {
            println!("{} {}", invoked_as(), VERSION);
            return;
        }
        Some("publish-job") => {
            let path = std::env::args().nth(2).unwrap_or_default();
            std::process::exit(hy_host::jobs::publish_main(std::path::Path::new(&path)));
        }
        Some("overlay-job") => {
            let path = std::env::args().nth(2).unwrap_or_default();
            std::process::exit(hy_host::jobs::overlay_main(std::path::Path::new(&path)));
        }
        // The process that owns a traced target: `hy_recorder::Runner` starts it with the session's folder.
        #[cfg(windows)]
        Some("--runtime-worker") => {
            let Some(directory) = std::env::args_os().nth(2) else {
                eprintln!("--runtime-worker needs the session folder");
                std::process::exit(2);
            };
            std::process::exit(recorder::worker_main(std::path::Path::new(&directory)));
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
    std::process::exit(cli::main(&args, &|| {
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
    let worker = worker::Worker::new();
    let server = server::Server::new(Box::new(std::io::stdout()), worker);
    let stdin = std::io::stdin();
    let mut input = BufReader::with_capacity(64 * 1024, stdin.lock());
    server.serve(&mut input);
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_version_is_the_catalogs() {
        assert_eq!(
            super::VERSION,
            super::catalog::Catalog::load().version,
            "Cargo.toml and catalog.json name different versions: tools/gen_mcp_catalog.py writes the catalog"
        );
    }
}
