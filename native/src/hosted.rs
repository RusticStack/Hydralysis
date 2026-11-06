//! `hosted_call_rs(name, args_json, host)`: the engine-driven functions of views, commits and working copies on the native
//! path (`hy_host::NativeHost`, its own connections through `hydra-client`). Nothing here calls back into Python for the engine.
//! `host` answers the two things only the Python process knows: who the caller is, and which reader rows it holds on a copy that
//! is about to be discarded (`hydralysis.viewnative.EngineHost`).

use std::sync::Arc;

use hy_host::copies::ReaderHook;
use hy_host::host::NativeHost;
use hy_views::error::Error;
use hy_views::{views, workcopy};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde_json::{json, Map, Value};

fn object(value: Option<&Value>) -> Result<Map<String, Value>, Error> {
    value
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| Error::value("expected an object"))
}

fn dispatch(host: &NativeHost, name: &str, args: &[Value]) -> Result<Value, Error> {
    let settings = object(args.first())?;
    if name == "views_drain" {
        let lineage = args.get(1).and_then(Value::as_str).unwrap_or_default();
        let stop = args.get(2).and_then(Value::as_str);
        let timeout = args.get(3).and_then(Value::as_i64).unwrap_or(600);
        let done = hy_views::publish::drain(host, &settings, lineage, stop, timeout, None)?;
        return Ok(json!({"led": done.led, "built": done.built, "failure": done.failure}));
    }
    if name == "views_start_job" {
        let text = |at: usize| args.get(at).and_then(Value::as_str).unwrap_or_default();
        let who = args.get(6);
        let who_field = |key: &str| {
            who.and_then(|w| w.get(key))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let worker = hy_host::jobs::WorkerLaunch {
            program: text(4).into(),
            env: object(args.get(5))?,
            who: hy_views::jobowner::Identity {
                client: who_field("client"),
                harness: who_field("harness"),
            },
        };
        let job = hy_host::jobs::start_publish(
            &settings,
            text(1),
            &object(args.get(2))?,
            text(3),
            &worker,
        )?;
        return Ok(Value::Object(job));
    }
    let target = object(args.get(1))?;
    let number = |at: usize| args.get(at).and_then(Value::as_i64);
    let null = Value::Null;
    match name {
        "workcopy_edit" => workcopy::edit(
            host,
            &settings,
            &target,
            args.get(2).and_then(Value::as_str).unwrap_or_default(),
            args.get(3).cloned().unwrap_or(Value::Null),
            number(4).unwrap_or(0),
        ),
        "workcopy_revert" => {
            let ids: Vec<String> = args
                .get(2)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let cascade = args.get(4).and_then(Value::as_bool).unwrap_or(false);
            workcopy::revert(host, &settings, &target, &ids, number(3), cascade)
        }
        "workcopy_add_proposals" => {
            let records = args
                .get(2)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            workcopy::add_proposals(
                host,
                &settings,
                &target,
                &records,
                number(3),
                number(4).unwrap_or(0),
                args.get(5).unwrap_or(&null),
            )
        }
        "workcopy_sync" => {
            let store = object(args.get(2))?;
            let extra = args.get(4).and_then(Value::as_array);
            let sweep = args.get(5).and_then(Value::as_bool).unwrap_or(true);
            host.copies().sync(
                &settings,
                &target,
                &store,
                number(3).unwrap_or(0),
                extra.map(Vec::as_slice),
                sweep,
            )
        }
        "workcopy_repair" => host
            .copies()
            .repair(&settings, &target, number(2).unwrap_or(300)),
        "workcopy_retire_copies" => {
            let keep: Vec<String> = args
                .get(2)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            host.copies().retire_copies(&settings, &target, &keep)
        }
        "views_rebase" => views::rebase(
            host,
            &settings,
            &target,
            args.get(2).unwrap_or(&null),
            number(3).unwrap_or(300),
        ),
        "views_merge" => views::merge(
            host,
            &settings,
            &target,
            &object(args.get(2))?,
            &object(args.get(3))?,
            number(4).unwrap_or(300),
        ),
        "views_seal_changeset" => {
            views::seal_changeset(host, &settings, &target, args.get(2).unwrap_or(&null))
        }
        "views_run_publish_job" => hy_views::publish::run_publish_job(
            host,
            &settings,
            &target,
            &object(args.get(2))?,
            number(3).unwrap_or(600),
            None,
        ),
        "commits_run_commit" => hy_host::commit::run_commit(
            host,
            &settings,
            &target,
            args.get(2).unwrap_or(&null),
            number(3).unwrap_or(600),
            None,
        ),
        other => Err(Error::value(format!("unknown native function {other}"))),
    }
}

/// `{"ok": value}` or `{"err": ...}` as in `views_call_rs`.
#[pyfunction]
fn hosted_call_rs(py: Python<'_>, name: &str, args: &str, host: Py<PyAny>) -> PyResult<String> {
    let parsed: Value =
        serde_json::from_str(args).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let list = parsed.as_array().cloned().unwrap_or_default();
    let settings = list
        .first()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let who: String = host.bind(py).call_method0("attribution")?.extract()?;
    let who: Value =
        serde_json::from_str(&who).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let hook_host = host.clone_ref(py);
    let hook: ReaderHook = Arc::new(move |gprs: &[String]| {
        Python::attach(|py| {
            let text = Value::from(gprs.to_vec()).to_string();
            // A row left open is swept at the view's next use: a reader's close is best effort in the original too.
            let _ = hook_host.bind(py).call_method1("close_readers", (text,));
        });
    });
    let native = NativeHost::new(&settings)
        .with_attribution(who)
        .with_readers(hook);
    let answer = py.detach(|| dispatch(&native, name, &list));
    Ok(match answer {
        Ok(v) => json!({"ok": v}),
        Err(e) => json!({"err": crate::views::error_json(&e)}),
    }
    .to_string())
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(hosted_call_rs, module)?)?;
    Ok(())
}
