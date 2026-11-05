//! The runtime worker alone: `hy-recorder-worker --runtime-worker <session dir>`, what a native host runs as itself.

use std::path::PathBuf;

fn main() {
    let mut arguments = std::env::args_os().skip(1);
    match (arguments.next(), arguments.next()) {
        (Some(flag), Some(directory)) if flag == "--runtime-worker" => {
            std::process::exit(hy_recorder::worker_main(&PathBuf::from(directory)))
        }
        _ => {
            eprintln!("usage: hy-recorder-worker --runtime-worker <session dir>");
            std::process::exit(2);
        }
    }
}
