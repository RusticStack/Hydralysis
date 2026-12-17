//! `hydralysis environment` and `hydralysis evidence-bundle`: `environment.main` and `evidence_bundle.main`, which used to be reached
//! only as `python -m`. The first is how a new install pins its data root.

use super::argparse::{Exit, Parser, Val};
use super::{print_err, print_out, table};
use hy_engine::environment;
use hy_engine::pytext::{self, Dumps};
use hy_store::bundle::{self, ExportOptions};
use hy_store::config;
use hy_store::evidence::{Ctx, EvidenceError};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

fn run(
    parser: &Parser,
    args: &[String],
    texts: &dyn Fn(&str) -> (String, String),
) -> Result<super::argparse::Namespace, Exit> {
    parser.parse(args, texts)
}

fn printed(value: &Value) {
    print_out(&format!("{}\n", pytext::dumps(value, Dumps::Indent2)));
}

fn text<'n>(namespace: &'n super::argparse::Namespace, key: &str) -> &'n str {
    match namespace.get(key) {
        Some(Val::Text(found)) => found,
        _ => "",
    }
}

/// `environment.init`: pin the data root in the per-user configuration and create the folder. Keeps an existing file unless FORCE.
fn init(
    root: &str,
    config_file: &str,
    force: bool,
    report: impl Fn() -> Value,
) -> Result<Value, String> {
    let words = |error: &dyn std::fmt::Display| error.to_string();
    let target = if config_file.is_empty() {
        match config::config_source().0 {
            Some(found) => found,
            None => config::user_config_dir()
                .map_err(|error| words(&error))?
                .join(config::config_names()[0]),
        }
    } else {
        PathBuf::from(config_file)
    };
    let mut existing = Map::new();
    if target.is_file() {
        if !force {
            return Ok(json!({
                "written": false,
                "config": shown(&target),
                "reason": "exists; use --force to replace it",
                "environment": report(),
            }));
        }
        let read = std::fs::read(&target).ok();
        if let Some(Ok(Value::Object(found))) = read.as_deref().map(serde_json::from_slice::<Value>)
        {
            existing = found;
        }
    }
    let chosen = if root.is_empty() {
        let kept = existing
            .get("root")
            .filter(|value| config::py_truthy(value))
            .map(config::py_str);
        match kept.or_else(|| config::env("ROOT").filter(|value| !value.is_empty())) {
            Some(found) => found,
            None => shown(&config::default_root().map_err(|error| words(&error))?),
        }
    } else {
        root.to_owned()
    };
    let mut settings = existing.clone();
    settings.insert("root".into(), Value::String(chosen));
    let resolved = config::root_path(&Value::Object(settings)).map_err(|error| words(&error))?;
    std::fs::create_dir_all(&resolved).map_err(|error| os_words(&error, &resolved))?;
    if let Some(parent) = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|error| os_words(&error, parent))?;
    }
    let mut written = existing;
    written.insert("root".into(), Value::String(shown(&resolved)));
    let mut body = pytext::dumps(&Value::Object(written), Dumps::Indent2);
    body.push('\n');
    let mut temporary = target.clone().into_os_string();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    std::fs::write(&temporary, body.replace('\n', "\r\n"))
        .map_err(|error| os_words(&error, &temporary))?;
    std::fs::rename(&temporary, &target).map_err(|error| os_words(&error, &temporary))?;
    Ok(
        json!({"written": true, "config": shown(&target), "root": shown(&resolved), "environment": report()}),
    )
}

/// `str(OSError)`: the words after the class name.
fn os_words(failure: &std::io::Error, path: &Path) -> String {
    let words = super::pyos::win_error(failure, &shown(path));
    words
        .split_once(": ")
        .map_or(words.clone(), |(_, rest)| rest.to_owned())
}

/// `str(Path)`, as a reply shows it.
fn shown(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\")
}

/// `hydralysis environment ARGS`. `None`: a configuration that cannot be read, which Python words.
pub fn environment_main(args: &[String], texts: &dyn Fn(&str) -> (String, String)) -> Option<i32> {
    let parser = table::environment();
    let namespace = match run(&parser, args, texts) {
        Ok(namespace) => namespace,
        Err(exit) => return Some(super::finish(exit)),
    };
    let version = crate::catalog::Catalog::load().version;
    let report = || environment::describe(&version);
    let command = match text(&namespace, "command") {
        "" => "describe",
        given => given,
    };
    if command == "init" {
        let force = matches!(namespace.get("force"), Some(Val::Flag(true)));
        report()?;
        return Some(
            match init(
                text(&namespace, "root"),
                text(&namespace, "config"),
                force,
                || report().unwrap_or(Value::Null),
            ) {
                Ok(result) => {
                    printed(&result);
                    0
                }
                Err(message) => {
                    print_err(&format!("hydralysis init: {message}\n"));
                    2
                }
            },
        );
    }
    let found = report()?;
    Some(match command {
        "banner" => {
            print_out(&format!("{}\n", environment::banner(&found)));
            0
        }
        "doctor" => {
            let findings = found.get("warnings").cloned().unwrap_or_else(|| json!([]));
            let failed = findings.as_array().is_some_and(|items| {
                items
                    .iter()
                    .any(|item| item.get("level").and_then(Value::as_str) == Some("error"))
            });
            printed(&json!({"findings": findings, "banner": environment::banner(&found)}));
            i32::from(failed)
        }
        _ => {
            printed(&found);
            0
        }
    })
}

/// `Path(given)`: what a reply shows is the path as `str(Path)` spells it.
fn path_of(given: &str) -> PathBuf {
    PathBuf::from(config::py_path_str(given).unwrap_or_else(|| given.to_owned()))
}

fn path_or_none(given: &str) -> Option<PathBuf> {
    (!given.is_empty()).then(|| path_of(given))
}

/// `hydralysis evidence-bundle ARGS`.
pub fn bundle_main(args: &[String], texts: &dyn Fn(&str) -> (String, String)) -> i32 {
    let parser = table::evidence_bundle();
    let namespace = match run(&parser, args, texts) {
        Ok(namespace) => namespace,
        Err(exit) => return super::finish(exit),
    };
    let command = text(&namespace, "command").to_owned();
    let ledger = || {
        config::evidence_path(text(&namespace, "db"))
            .map_err(|error| EvidenceError::Value(error.to_string()))
    };
    let result = match command.as_str() {
        "export" => ledger().and_then(|database| {
            let options = ExportOptions {
                game: text(&namespace, "game").to_owned(),
                subsystem: text(&namespace, "subsystem").to_owned(),
                build: text(&namespace, "build").to_owned(),
                captures_dir: path_or_none(text(&namespace, "captures")),
                traces_dir: path_or_none(text(&namespace, "traces")),
                overwrite: matches!(namespace.get("overwrite"), Some(Val::Flag(true))),
                ctx: Ctx::default(),
                environment: None,
            };
            bundle::export_bundle(&database, &path_of(text(&namespace, "out")), &options)
        }),
        "verify" => bundle::verify_bundle(&path_of(text(&namespace, "bundle"))),
        "compare" => bundle::compare_bundles(
            &path_of(text(&namespace, "left")),
            &path_of(text(&namespace, "right")),
        ),
        _ => ledger().and_then(|database| {
            bundle::import_bundle(
                &path_of(text(&namespace, "bundle")),
                &database,
                &Ctx::default(),
            )
        }),
    };
    match result {
        Ok(result) => {
            printed(&result);
            match command.as_str() {
                "verify" => i32::from(result.get("ok") != Some(&Value::Bool(true))),
                "compare" => {
                    i32::from(result.get("status").and_then(Value::as_str) != Some("equal"))
                }
                _ => 0,
            }
        }
        Err(EvidenceError::Bundle(error)) => {
            printed(&error.payload());
            1
        }
        Err(EvidenceError::Integrity(error)) => {
            printed(&json!({"error": error.code, "message": error.to_string()}));
            1
        }
        Err(other) => {
            print_err(&format!("{other}\n"));
            1
        }
    }
}
