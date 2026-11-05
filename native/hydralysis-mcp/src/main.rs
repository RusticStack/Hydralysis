//! hydralysis-mcp: the native MCP host for Hydralysis.
//!
//! Speaks the same stdio MCP as `hydralysis mcp` (hydralysis/mcp.py) with a resident footprint of a few megabytes: the
//! catalog, lanes, output cap and every tool with a Rust body are native; the other tool bodies run in a short-lived
//! Python worker (`python -m hydralysis.worker`), started on the first delegated call and closed when idle.
//!
//! Environment: HYDRALYSIS_PYTHON (the interpreter of the worker, default `python`), HYDRALYSIS_WORKER_IDLE_S (default 30).

mod catalog;
mod env;
mod pyerror;
mod pyjson;
mod pyregex;
mod server;
mod tools;
mod wire;
mod worker;

use std::io::BufReader;

fn main() {
    let first = std::env::args().nth(1);
    match first.as_deref() {
        Some("--version") | Some("-V") => {
            println!("hydralysis-mcp {}", catalog::Catalog::load().version);
            return;
        }
        Some("--help") | Some("-h") => {
            println!("hydralysis-mcp: stdio MCP server for Hydralysis (see hydralysis/mcp.py). No arguments.");
            return;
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
        _ => {}
    }
    let worker = worker::Worker::new();
    let server = server::Server::new(Box::new(std::io::stdout()), worker);
    let stdin = std::io::stdin();
    let mut input = BufReader::with_capacity(64 * 1024, stdin.lock());
    server.serve(&mut input);
}
