//! hydralysis-mcp: the native MCP host for Hydralysis.
//!
//! Speaks the same stdio MCP as `hydralysis mcp` (hydralysis/mcp.py) with a resident footprint of a few megabytes: the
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

fn main() {
    let first = std::env::args().nth(1);
    match first.as_deref() {
        Some("--version") | Some("-V") => {
            println!("{} {}", invoked_as(), catalog::Catalog::load().version);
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
        Some("decompile-job") => {
            let path = std::env::args().nth(2).unwrap_or_default();
            std::process::exit(hy_host::jobs::decompile_main(std::path::Path::new(&path)));
        }
        // The background worker of a `prepare` or `backend action=install` job, started by this host (hidden).
        #[cfg(windows)]
        Some("--preparation-worker") => {
            let Some(job) = std::env::args_os().nth(2) else {
                eprintln!("usage: hydralysis-mcp --preparation-worker <job.json>");
                std::process::exit(2);
            };
            if let Err(failure) = hy_orch::worker::run(std::path::Path::new(&job)) {
                let (class, message) = failure.parts();
                eprintln!("{class}: {message}");
                std::process::exit(1);
            }
            return;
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
        // `hydralysis-mcp` alone is the server, for a client registered on that name; any other name with no arguments prints the help.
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
        .unwrap_or_else(|| "hydralysis-mcp".to_string())
}

/// The stdio MCP server, to the end of its input.
fn serve() {
    let worker = worker::Worker::new();
    let server = server::Server::new(Box::new(std::io::stdout()), worker);
    let stdin = std::io::stdin();
    let mut input = BufReader::with_capacity(64 * 1024, stdin.lock());
    server.serve(&mut input);
    hy_host::query::end_session();
}
