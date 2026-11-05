//! The `hydralysis` command line (cli.py, `_entry.py`): every subcommand, in this process, with the same output bytes as Python.
//!
//! A subcommand is one call of the dispatcher the MCP server uses. What that dispatcher still delegates goes to the Python worker
//! through `Worker::api_call`, which calls `api.call` itself: a CLI reply has no `next:` line and no output cap, unlike an MCP one.

pub mod argparse;
mod extra;
mod payload;
mod pyos;
mod table;

use crate::catalog::Catalog;
use crate::tools::{self, Outcome};
use crate::trace_tool::TraceHost;
use crate::worker::{CallState, Worker};
use argparse::{Exit, Namespace, Val};
use hy_engine::pytext::{self, Dumps, Layout};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

const HELP_TEXTS: &str = include_str!("../../cli_help.json");

/// Python's text stdio on Windows: every `\n` goes out as `\r\n`.
fn native_newlines(text: &str) -> Vec<u8> {
    if cfg!(windows) {
        text.replace('\n', "\r\n").into_bytes()
    } else {
        text.as_bytes().to_vec()
    }
}

fn print_out(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&native_newlines(text));
    let _ = out.flush();
}

fn print_err(text: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(&native_newlines(text));
    let _ = err.flush();
}

/// `(usage, help)` of a parser, as the Python parser wrote them at 80 columns.
fn texts_of(all: &Value) -> impl Fn(&str) -> (String, String) + '_ {
    move |prog: &str| {
        let entry = &all[prog];
        let usage = entry["usage"].as_str().unwrap_or_default().to_string();
        let help = entry["help"].as_str().unwrap_or_default().to_string();
        (usage, help)
    }
}

/// `_mode.requested`: what the environment asks for.
fn python_requested() -> bool {
    let read = |key: &str| std::env::var(key).unwrap_or_default();
    if read("HYDRALYSIS_NATIVE").trim() == "0" {
        return true;
    }
    !matches!(
        read("HYDRALYSIS_IMPL").trim().to_lowercase().as_str(),
        "" | "auto" | "rust"
    )
}

/// `_mode.mcp_mode`.
fn mcp_mode() -> String {
    let read = |key: &str| std::env::var(key).unwrap_or_default();
    let chosen = [read("HYDRALYSIS_MCP"), read("RUSTICRE_MCP")]
        .into_iter()
        .find(|value| !value.is_empty())
        .unwrap_or_default();
    let chosen = chosen.trim().to_lowercase();
    if chosen == "python" || chosen == "native" {
        return chosen;
    }
    if python_requested() {
        "python".to_string()
    } else {
        "auto".to_string()
    }
}

/// `HYDRALYSIS_IMPL=python`: the Python command line, in a process of its own, on this process's streams. Goes with the fallback.
fn run_python(args: &[String]) -> i32 {
    let python = std::env::var("HYDRALYSIS_PYTHON")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "python".to_string());
    let status = std::process::Command::new(&python)
        .args([
            "-P",
            "-c",
            "import sys; from hydralysis.cli import main; sys.exit(main(sys.argv[1:]))",
        ])
        .args(args)
        .status();
    match status {
        Ok(status) => status.code().unwrap_or(1),
        Err(failure) => {
            print_err(&format!(
                "hydralysis: Python was asked for and {python} does not start: {failure}\n"
            ));
            2
        }
    }
}

/// One tool call: the native route, or the worker's `api.call`.
struct Dispatcher {
    worker: Arc<Worker>,
    trace: TraceHost,
}

impl Dispatcher {
    fn new(catalog: &Catalog) -> Dispatcher {
        let worker = Worker::new();
        let trace = TraceHost::new(Arc::clone(&worker), catalog);
        Dispatcher { worker, trace }
    }

    fn call(&self, tool: &str, arguments: &Value) -> Result<String, String> {
        let state = Arc::new(CallState::default());
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match tool {
            "trace" => self.trace.call(Some(arguments), None, &state),
            "runtime" => self.trace.runtime_call(Some(arguments), None),
            "prologue" => self.trace.prologue_call(Some(arguments), None),
            _ => tools::native_call(tool, Some(arguments), None, None),
        }));
        match attempt {
            Ok(Outcome::Reply(text)) => Ok(text),
            Ok(Outcome::Refused(detail)) => Err(detail),
            Ok(Outcome::Delegate) | Err(_) => self.worker.api_call(tool, arguments),
        }
    }
}

/// `_await_decompile_job`: a decompile that became an engine job is followed, with progress on stderr, and its result is the answer.
fn await_decompile_job(
    dispatcher: &Dispatcher,
    output: String,
    wait_s: i64,
) -> Result<String, String> {
    let Ok(Value::Object(mut reply)) = serde_json::from_str::<Value>(&output) else {
        return Ok(output);
    };
    let plain = |value: Option<&Value>| value.map_or_else(String::new, hy_store::config::py_str);
    if !plain(reply.get("id")).starts_with("decompile-") {
        return Ok(output);
    }
    let pretty = |value: &Value| pytext::dumps_with(value, Layout::Pretty(2), false, false);
    let deadline = Instant::now() + Duration::from_secs(u64::try_from(wait_s.max(0)).unwrap_or(0));
    let mut shown = String::new();
    while matches!(
        reply.get("state").and_then(Value::as_str),
        Some("queued" | "running")
    ) {
        let id = plain(reply.get("id"));
        let line = format!(
            "{id} {}: {}",
            plain(reply.get("state")),
            plain(reply.get("stage"))
        );
        if line != shown {
            print_err(&format!("{line}\n"));
            shown = line;
        }
        if Instant::now() >= deadline {
            reply.insert(
                "waiting_stopped".to_string(),
                Value::String(format!(
                    "still running after {wait_s} s; `job` with this id reports it"
                )),
            );
            return Ok(pretty(&Value::Object(reply)));
        }
        std::thread::sleep(Duration::from_secs(5));
        let next = dispatcher.call("job", &json!({"id": id}))?;
        reply = match serde_json::from_str::<Value>(&next) {
            Ok(Value::Object(map)) => map,
            _ => {
                return Err(format!(
                    "RuntimeError: decompile job {id}: unreadable status"
                ))
            }
        };
    }
    if reply.get("state").and_then(Value::as_str) != Some("done") {
        return Err(format!(
            "RuntimeError: decompile job {} {}: {}",
            plain(reply.get("id")),
            plain(reply.get("state")),
            reply
                .get("error")
                .map_or_else(String::new, hy_store::config::py_str)
        ));
    }
    match reply.get("result") {
        Some(result) => Ok(pretty(result)),
        None => Err("KeyError: 'result'".to_string()),
    }
}

/// `client.parse`: a tool's answer as data, JSON when it is JSON, else the text.
fn parsed(text: &str) -> Value {
    let stripped = pytext::py_lstrip(text);
    if stripped.starts_with(['{', '[']) {
        if let Ok(value) = serde_json::from_str::<Value>(text) {
            return value;
        }
    }
    Value::String(text.to_string())
}

/// `json.dumps` of a value, ASCII, with the default separators.
fn dumps_ascii(value: &Value) -> String {
    pytext::dumps_with(value, Layout::Spaced, false, true)
}

/// `_call_json`: the stable machine contract.
fn call_json(dispatcher: &Dispatcher, args: &Namespace) -> i32 {
    let tool = match args.get("tool") {
        Some(Val::Text(tool)) => tool.as_str(),
        _ => "",
    };
    let answer = payload::options_of(args, "args_file", "args")
        .and_then(|payload| dispatcher.call(tool, &Value::Object(payload)));
    match answer {
        Ok(text) => {
            print_out(&format!(
                "{}\n",
                dumps_ascii(&json!({"ok": true, "result": parsed(&text)}))
            ));
            0
        }
        Err(detail) => {
            print_out(&format!(
                "{}\n",
                dumps_ascii(&json!({"ok": false, "error": detail}))
            ));
            1
        }
    }
}

/// `_mode.report`, for this process: it holds no extension, and it is the MCP host.
fn mode_report(catalog: &Catalog) -> Value {
    let agent = std::env::var("HYDRALYSIS_AGENT_DLL")
        .ok()
        .filter(|value| !value.is_empty())
        .filter(|value| std::path::Path::new(value).is_file());
    let agent = agent.or_else(|| {
        crate::recorder::agent_dll()
            .ok()
            .map(|path| path.to_string_lossy().into_owned())
    });
    let host = std::env::current_exe()
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let mut report = Map::new();
    report.insert("mode".to_string(), json!("rust"));
    report.insert("reason".to_string(), Value::Null);
    report.insert("package_version".to_string(), json!(catalog.version));
    report.insert("extension".to_string(), Value::Null);
    report.insert("extension_stamp".to_string(), Value::Null);
    report.insert("agent_dll".to_string(), json!(agent));
    report.insert("mcp".to_string(), json!(mcp_mode()));
    report.insert("mcp_host".to_string(), json!(host));
    Value::Object(report)
}

fn finish(exit: Exit) -> i32 {
    if !exit.out.is_empty() {
        print_out(&exit.out);
    }
    if !exit.err.is_empty() {
        print_err(&exit.err);
    }
    exit.code
}

/// The process for `hydralysis ARGS`. SERVE runs the MCP server in this process.
pub fn main(args: &[String], serve: &dyn Fn() -> i32) -> i32 {
    // The Python fallback goes first: it decides for itself, including what a bad argument prints.
    let mcp_asked = args.first().is_some_and(|first| first == "mcp");
    if if mcp_asked {
        mcp_mode() == "python"
    } else {
        python_requested()
    } {
        return run_python(args);
    }
    tools::plain_refusals();
    let all: Value = serde_json::from_str(HELP_TEXTS).unwrap_or(Value::Null);
    let texts = texts_of(&all);
    if args.first().is_some_and(|first| first == "environment") {
        return match extra::environment_main(&args[1..], &texts) {
            Some(code) => code,
            None => run_python(args),
        };
    }
    if args.first().is_some_and(|first| first == "evidence-bundle") {
        return extra::bundle_main(&args[1..], &texts);
    }
    let parser = table::build();
    let namespace = match parser.parse(args, &texts) {
        Ok(namespace) => namespace,
        Err(exit) => return finish(exit),
    };
    let Some(Val::Text(command)) = namespace.get("command") else {
        let (_, help) = texts("hydralysis");
        print_out(&help);
        return 2;
    };
    match command.as_str() {
        "mcp" => return serve(),
        "tools" => {
            print_out(&format!("{}\n", table::tool_names().join("\n")));
            return 0;
        }
        _ => {}
    }
    let catalog = Catalog::load();
    if command == "mode" {
        print_out(&format!(
            "{}\n",
            pytext::dumps(&mode_report(&catalog), Dumps::Indent2)
        ));
        return 0;
    }
    let dispatcher = Dispatcher::new(&catalog);
    let code = if command == "call" {
        call_json(&dispatcher, &namespace)
    } else {
        match run_tool(&dispatcher, command, &namespace) {
            Ok(text) => {
                print_out(&format!("{text}\n"));
                0
            }
            Err(detail) => {
                print_err(&format!("{detail}\n"));
                1
            }
        }
    };
    dispatcher.worker.shutdown();
    code
}

fn run_tool(
    dispatcher: &Dispatcher,
    command: &str,
    namespace: &Namespace,
) -> Result<String, String> {
    let (tool, arguments) = payload::pair(command, namespace)?;
    let output = dispatcher.call(&tool, &arguments)?;
    if command == "ghidra-query" {
        let wait = match namespace.get("wait") {
            Some(Val::Int(value)) => value.as_i64().unwrap_or(i64::MAX),
            _ => 0,
        };
        if wait != 0 {
            return await_decompile_job(dispatcher, output, wait);
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::argparse::py_int;
    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(ToString::to_string).collect()
    }

    fn parse(args: &[&str]) -> Result<Namespace, Exit> {
        let all: Value = serde_json::from_str(HELP_TEXTS).unwrap();
        let texts = texts_of(&all);
        table::build().parse(&strings(args), &texts)
    }

    fn message(args: &[&str]) -> String {
        let Err(exit) = parse(args) else {
            panic!("a refusal");
        };
        assert_eq!(exit.code, 2);
        exit.err.lines().last().unwrap_or("").to_string()
    }

    #[test]
    fn int_takes_what_python_int_takes() {
        assert_eq!(py_int(" 12 "), Some(json!(12)));
        assert_eq!(py_int("+1_000"), Some(json!(1000)));
        assert_eq!(py_int("-5"), Some(json!(-5)));
        assert_eq!(
            py_int("99999999999999999999"),
            Some(json!("99999999999999999999"))
        );
        assert_eq!(
            py_int("-000099999999999999999999"),
            Some(json!("-99999999999999999999"))
        );
        for bad in ["", "1__0", "_1", "1_", "0x10", "1.5", "a"] {
            assert_eq!(py_int(bad), None, "{bad}");
        }
    }

    #[test]
    fn refusals_of_the_parser_use_its_words() {
        assert_eq!(
            message(&["fingerprint"]),
            "hydralysis fingerprint: error: the following arguments are required: --exe"
        );
        assert_eq!(
            message(&["disasm"]),
            "hydralysis disasm: error: the following arguments are required: --exe, address"
        );
        assert_eq!(
            message(&["bytes", "--exe", "a", "b", "--size", "x"]),
            "hydralysis bytes: error: argument --size: invalid int value: 'x'"
        );
        assert_eq!(
            message(&["xrefs", "--c=1"]),
            "hydralysis xrefs: error: the following arguments are required: --exe, address"
        );
        assert_eq!(
            message(&["tools", "x"]),
            "hydralysis: error: unrecognized arguments: x"
        );
        assert!(message(&["fingerprnt"]).contains("maybe you meant 'fingerprint'?"));
        assert_eq!(
            message(&["backend", "--options", "{}", "--options-file", "x"]),
            "hydralysis backend: error: argument --options-file: not allowed with argument --options"
        );
        assert_eq!(
            message(&["backend", "--options", "[1]"]),
            "hydralysis backend: error: argument --options: options must be a JSON object"
        );
        assert_eq!(message(&["evidence-list", "--include-superseded=1"]), "hydralysis evidence-list: error: argument --include-superseded: ignored explicit argument '1'");
    }

    #[test]
    fn help_prints_before_a_later_bad_value_and_after_an_earlier_one() {
        let exit = parse(&["bytes", "-h", "--size", "x"]).err().unwrap();
        assert_eq!(
            (exit.code, exit.out.starts_with("usage: hydralysis bytes")),
            (0, true)
        );
        assert_eq!(
            parse(&["bytes", "--size", "x", "-h"]).err().unwrap().code,
            2
        );
    }

    #[test]
    fn abbreviations_and_interleaving_read_as_argparse_does() {
        let parsed = parse(&["ghidra-run", "--tar", "t", "S", "a", "b", "--time", "5"])
            .ok()
            .unwrap();
        assert_eq!(parsed["target"], Val::Text("t".to_string()));
        assert_eq!(parsed["script"], Val::Text("S".to_string()));
        assert_eq!(parsed["script_args"], Val::List(strings(&["a", "b"])));
        assert_eq!(parsed["timeout"], Val::Int(json!(5)));
        let negative = parse(&["bytes", "--exe", "x", "-5"]).ok().unwrap();
        assert_eq!(negative["address"], Val::Text("-5".to_string()));
        let spaced = parse(&["strings", "--exe", "x", "--", "-a b"])
            .ok()
            .unwrap();
        assert_eq!(spaced["pattern"], Val::Text("-a b".to_string()));
    }

    #[test]
    fn help_texts_cover_every_parser() {
        let all: Value = serde_json::from_str(HELP_TEXTS).unwrap();
        let parser = table::build();
        assert!(all["hydralysis"]["help"].is_string());
        for (name, inner) in &parser.commands {
            assert_eq!(inner.prog, format!("hydralysis {name}"));
            assert!(all[inner.prog]["usage"].is_string(), "{name}");
            assert!(all[inner.prog]["help"].is_string(), "{name}");
        }
    }
}
