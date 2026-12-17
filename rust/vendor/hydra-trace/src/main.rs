//! `hydra-trace`: offline tool for TRACE-1 sessions. The verbs live in [`hydra_trace::tool`] (vendoring note: the
//! engine's `main.rs` held them; the command line and its output are unchanged).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = hydra_trace::tool::run(
        &args,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    ExitCode::from(code)
}
