//! The parser of `hydralysis`, as cli.py builds it. Order is observable: it decides which option an abbreviation can match and in
//! which order missing arguments are named.

use super::argparse::{Arg, Kind, Nargs, Parser, Val};
use serde_json::{Map, Value};

const HELP: Arg = Arg {
    dest: "help",
    flags: &["-h", "--help"],
    nargs: Nargs::Zero,
    kind: Kind::Help,
    required: false,
    choices: &[],
    default: Val::None,
};

const BACKEND_ACTIONS: &[&str] = &[
    "inspect", "install", "status", "stop", "help", "doctor", "backups",
];
/// `sorted({...} | ADVANCED_ACTIONS)`.
const QUERY_ACTIONS: &[&str] = &[
    "address_map",
    "blocks",
    "data",
    "decompile",
    "diff",
    "dossier",
    "export",
    "function",
    "functions",
    "orphans",
    "pcode",
    "scan",
    "status",
    "stop",
    "trace",
    "type",
    "type_edit",
    "types",
    "variables",
    "vcalls",
    "vtables",
    "writes",
    "xrefs",
];
/// `api.TOOL_NAMES`.
const TOOL_NAMES: &[&str] = &[
    "fingerprint",
    "imports",
    "disasm",
    "inspect",
    "xrefs",
    "callers",
    "callees",
    "function",
    "bytes",
    "strings",
    "sigscan",
    "prologue",
    "evidence_add",
    "evidence_list",
    "ghidra_run",
    "ghidra_query",
    "ida",
    "backend",
    "prepare",
    "job",
    "runtime",
    "trace",
];

fn text(value: &str) -> Val {
    Val::Text(value.to_string())
}

fn number(value: i64) -> Val {
    Val::Int(Value::from(value))
}

fn flag(dest: &'static str, flags: &'static [&'static str], kind: Kind, default: Val) -> Arg {
    Arg {
        dest,
        flags,
        nargs: Nargs::One,
        kind,
        required: false,
        choices: &[],
        default,
    }
}

fn required(dest: &'static str, flags: &'static [&'static str]) -> Arg {
    Arg {
        required: true,
        ..flag(dest, flags, Kind::Text, Val::None)
    }
}

fn string(dest: &'static str, flags: &'static [&'static str], default: &str) -> Arg {
    flag(dest, flags, Kind::Text, text(default))
}

fn optional_string(dest: &'static str, flags: &'static [&'static str]) -> Arg {
    flag(dest, flags, Kind::Text, Val::None)
}

fn int(dest: &'static str, flags: &'static [&'static str], default: i64) -> Arg {
    flag(dest, flags, Kind::Int, number(default))
}

fn optional_int(dest: &'static str, flags: &'static [&'static str]) -> Arg {
    flag(dest, flags, Kind::Int, Val::None)
}

fn choice(
    dest: &'static str,
    flags: &'static [&'static str],
    choices: &'static [&'static str],
    default: Val,
) -> Arg {
    Arg {
        choices,
        ..flag(dest, flags, Kind::Text, default)
    }
}

fn switch(dest: &'static str, flags: &'static [&'static str]) -> Arg {
    Arg {
        nargs: Nargs::Zero,
        ..flag(dest, flags, Kind::True, Val::Flag(false))
    }
}

fn positional(dest: &'static str) -> Arg {
    Arg {
        required: true,
        ..flag(dest, &[], Kind::Text, Val::None)
    }
}

fn optional_positional(dest: &'static str, default: Val) -> Arg {
    Arg {
        nargs: Nargs::Optional,
        ..flag(dest, &[], Kind::Text, default)
    }
}

const EXE: &[&str] = &["--exe"];
const LIMIT: &[&str] = &["--limit"];
const CURSOR: &[&str] = &["--cursor"];
const PATTERN: &[&str] = &["--pattern"];
const TARGET: &[&str] = &["--target"];
const TIMEOUT: &[&str] = &["--timeout"];
const ACTION: &[&str] = &["--action"];
const DB: &[&str] = &["--db"];
const ADDRESS: &[&str] = &["--address"];
const SUBSYSTEM: &[&str] = &["--subsystem"];
const BUILD: &[&str] = &["--build"];

/// `_options_arguments`: `--options` and `--options-file`, exclusive.
fn with_options(mut parser: Parser) -> Parser {
    let first = parser.args.len();
    parser.args.push(flag(
        "options",
        &["--options"],
        Kind::Options,
        Val::Options(Map::new()),
    ));
    parser
        .args
        .push(optional_string("options_file", &["--options-file"]));
    parser.exclusive.push((first, first + 1));
    parser
}

fn parser(prog: &'static str, args: Vec<Arg>) -> Parser {
    let mut all = vec![HELP];
    all.extend(args);
    Parser {
        prog,
        args: all,
        exclusive: Vec::new(),
        commands: Vec::new(),
    }
}

/// The whole parser.
pub fn build() -> Parser {
    let exe = || required("exe", EXE);
    let address = || positional("address");
    let cursor = || int("cursor", CURSOR, 0);
    let pattern = || string("pattern", PATTERN, "");
    let mut commands: Vec<(&'static str, Parser)> = vec![
        (
            "fingerprint",
            parser(
                "hydralysis fingerprint",
                vec![
                    exe(),
                    optional_int("limit", LIMIT),
                    cursor(),
                    pattern(),
                    choice(
                        "detail",
                        &["--detail"],
                        &["header", "sections", "exports", "functions"],
                        text("header"),
                    ),
                ],
            ),
        ),
        ("sections", parser("hydralysis sections", vec![exe()])),
        (
            "imports",
            parser(
                "hydralysis imports",
                vec![exe(), int("limit", LIMIT, 80), cursor(), pattern()],
            ),
        ),
        (
            "exports",
            parser(
                "hydralysis exports",
                vec![exe(), int("limit", LIMIT, 80), cursor(), pattern()],
            ),
        ),
        (
            "disasm",
            parser(
                "hydralysis disasm",
                vec![exe(), address(), int("count", &["--count"], 40)],
            ),
        ),
        (
            "inspect",
            parser("hydralysis inspect", vec![exe(), address()]),
        ),
        (
            "xrefs",
            parser(
                "hydralysis xrefs",
                vec![exe(), address(), int("limit", LIMIT, 40), cursor()],
            ),
        ),
        (
            "callers",
            parser(
                "hydralysis callers",
                vec![exe(), address(), int("limit", LIMIT, 40), cursor()],
            ),
        ),
        (
            "callees",
            parser(
                "hydralysis callees",
                vec![exe(), address(), int("limit", LIMIT, 40), cursor()],
            ),
        ),
        (
            "function",
            parser("hydralysis function", vec![exe(), address()]),
        ),
        (
            "bytes",
            parser(
                "hydralysis bytes",
                vec![exe(), address(), int("size", &["--size"], 32)],
            ),
        ),
        (
            "strings",
            parser(
                "hydralysis strings",
                vec![
                    exe(),
                    positional("pattern"),
                    int("limit", LIMIT, 30),
                    cursor(),
                    int("min_length", &["--min-length"], 4),
                ],
            ),
        ),
        (
            "sigscan",
            parser(
                "hydralysis sigscan",
                vec![
                    exe(),
                    positional("pattern"),
                    int("limit", LIMIT, 30),
                    cursor(),
                ],
            ),
        ),
        (
            "prologue",
            parser(
                "hydralysis prologue",
                vec![
                    exe(),
                    optional_positional("address", Val::None),
                    optional_string("expect", &["--expect"]),
                    optional_string("checks_file", &["--checks-file"]),
                    choice("offset_kind", &["--offset-kind"], &["rva", "va"], Val::None),
                ],
            ),
        ),
        (
            "evidence-add",
            parser(
                "hydralysis evidence-add",
                vec![
                    required("target", TARGET),
                    required("build", BUILD),
                    required("kind", &["--kind"]),
                    required("name", &["--name"]),
                    required("note", &["--note"]),
                    required("source", &["--source"]),
                    string("address", ADDRESS, ""),
                    string("prologue", &["--prologue"], ""),
                    string("subsystem", SUBSYSTEM, ""),
                    optional_int("supersedes", &["--supersedes"]),
                    string("db", DB, ""),
                ],
            ),
        ),
        (
            "evidence-list",
            parser(
                "hydralysis evidence-list",
                vec![
                    string("target", TARGET, ""),
                    int("limit", LIMIT, 50),
                    string("subsystem", SUBSYSTEM, ""),
                    string("address", ADDRESS, ""),
                    string("build", BUILD, ""),
                    switch("include_superseded", &["--include-superseded"]),
                    string("export", &["--export"], ""),
                    string("db", DB, ""),
                ],
            ),
        ),
        (
            "ghidra-run",
            parser(
                "hydralysis ghidra-run",
                vec![
                    required("target", TARGET),
                    string("view", &["--view"], ""),
                    positional("script"),
                    Arg {
                        nargs: Nargs::Star,
                        ..flag("script_args", &[], Kind::Text, Val::List(Vec::new()))
                    },
                    int("timeout", TIMEOUT, 600),
                ],
            ),
        ),
        (
            "ghidra-scripts",
            parser(
                "hydralysis ghidra-scripts",
                vec![
                    required("target", TARGET),
                    string("filter", &["--filter"], ""),
                ],
            ),
        ),
        (
            "ghidra-query",
            with_options(parser(
                "hydralysis ghidra-query",
                vec![
                    required("target", TARGET),
                    optional_positional("address", text("")),
                    choice("action", ACTION, QUERY_ACTIONS, text("decompile")),
                    int("limit", LIMIT, 40),
                    string("cursor", CURSOR, ""),
                    string("contains", &["--contains"], ""),
                    int("timeout", TIMEOUT, 30),
                    optional_int("max_characters", &["--max-characters"]),
                    optional_int("max_result_mb", &["--max-result-mb"]),
                    optional_int("max_result_kb", &["--max-result-kb"]),
                    optional_int("offset", &["--offset"]),
                    int("wait", &["--wait"], 3600),
                ],
            )),
        ),
        (
            "backend",
            with_options(parser(
                "hydralysis backend",
                vec![
                    Arg {
                        choices: BACKEND_ACTIONS,
                        ..optional_positional("action", Val::None)
                    },
                    choice("action_flag", ACTION, BACKEND_ACTIONS, Val::None),
                    choice(
                        "component",
                        &["--component"],
                        &["analysis", "runtime"],
                        text("analysis"),
                    ),
                ],
            )),
        ),
        (
            "prepare",
            parser(
                "hydralysis prepare",
                vec![
                    string("exe", EXE, ""),
                    optional_string("adopt", &["--adopt"]),
                    string("sha256", &["--sha256"], ""),
                    string("program", &["--program"], ""),
                    string("target", TARGET, ""),
                    int("timeout", TIMEOUT, 3600),
                    switch("install", &["--install"]),
                    switch("plan", &["--plan"]),
                ],
            ),
        ),
        (
            "job",
            parser(
                "hydralysis job",
                vec![
                    optional_positional("id", text("")),
                    choice("action", ACTION, &["status", "cancel"], text("status")),
                    int("limit", LIMIT, 20),
                    string("owner", &["--owner"], ""),
                ],
            ),
        ),
        (
            "runtime",
            with_options(parser("hydralysis runtime", vec![positional("action")])),
        ),
        ("ghidra-jobs", parser("hydralysis ghidra-jobs", Vec::new())),
        ("tools", parser("hydralysis tools", Vec::new())),
        ("environment", parser("hydralysis environment", Vec::new())),
        (
            "evidence-bundle",
            parser("hydralysis evidence-bundle", Vec::new()),
        ),
        ("mcp", parser("hydralysis mcp", Vec::new())),
    ];
    let mut called = parser(
        "hydralysis call",
        vec![
            Arg {
                choices: TOOL_NAMES,
                ..positional("tool")
            },
            flag("args", &["--args"], Kind::Options, Val::Options(Map::new())),
            optional_string("args_file", &["--args-file"]),
        ],
    );
    called.exclusive.push((2, 3));
    commands.push(("call", called));

    let mut top = parser(
        "hydralysis",
        vec![Arg {
            dest: "command",
            flags: &[],
            nargs: Nargs::Parser,
            kind: Kind::Commands,
            required: false,
            choices: &[],
            default: Val::None,
        }],
    );
    top.commands = commands;
    top
}

fn with_commands(
    prog: &'static str,
    required: bool,
    commands: Vec<(&'static str, Parser)>,
) -> Parser {
    let mut top = parser(
        prog,
        vec![Arg {
            dest: "command",
            flags: &[],
            nargs: Nargs::Parser,
            kind: Kind::Commands,
            required,
            choices: &[],
            default: Val::None,
        }],
    );
    top.commands = commands;
    top
}

/// `environment.main`'s parser.
pub fn environment() -> Parser {
    with_commands(
        "hydralysis environment",
        false,
        vec![
            (
                "describe",
                parser("hydralysis environment describe", Vec::new()),
            ),
            (
                "banner",
                parser("hydralysis environment banner", Vec::new()),
            ),
            (
                "doctor",
                parser("hydralysis environment doctor", Vec::new()),
            ),
            (
                "init",
                parser(
                    "hydralysis environment init",
                    vec![
                        optional_string("root", &["--root"]),
                        optional_string("config", &["--config"]),
                        switch("force", &["--force"]),
                    ],
                ),
            ),
        ],
    )
}

/// `evidence_bundle.main`'s parser.
pub fn evidence_bundle() -> Parser {
    with_commands(
        "hydralysis evidence-bundle",
        true,
        vec![
            (
                "export",
                parser(
                    "hydralysis evidence-bundle export",
                    vec![
                        positional("out"),
                        string("db", DB, ""),
                        string("game", &["--target", "--game"], ""),
                        string("subsystem", SUBSYSTEM, ""),
                        string("build", BUILD, ""),
                        string("captures", &["--captures"], ""),
                        string("traces", &["--traces"], ""),
                        switch("overwrite", &["--overwrite"]),
                    ],
                ),
            ),
            (
                "verify",
                parser(
                    "hydralysis evidence-bundle verify",
                    vec![positional("bundle")],
                ),
            ),
            (
                "compare",
                parser(
                    "hydralysis evidence-bundle compare",
                    vec![positional("left"), positional("right")],
                ),
            ),
            (
                "import",
                parser(
                    "hydralysis evidence-bundle import",
                    vec![positional("bundle"), string("db", DB, "")],
                ),
            ),
        ],
    )
}

/// `api.TOOL_NAMES`, what `hydralysis tools` prints.
pub fn tool_names() -> &'static [&'static str] {
    TOOL_NAMES
}

#[cfg(test)]
mod catalog_tests {
    use super::*;

    #[test]
    fn cli_tool_names_are_the_catalog_order() {
        let catalog = crate::catalog::Catalog::load();
        let names: Vec<&str> = catalog
            .tools
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert_eq!(TOOL_NAMES, names.as_slice());
    }
}
