//! The `hydralysis/environment` metadata of the initialize reply.
//!
//! The report (`environment.describe()`: configuration, data root, engine release, file system) is computed here, once,
//! when the host starts. Only a configuration that cannot be read goes to the Python worker, which words that error.

use crate::worker::Worker;
use serde_json::{json, Value};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub struct EnvSlot {
    value: Mutex<Option<Value>>,
    ready: Condvar,
}

impl EnvSlot {
    pub fn new() -> Arc<EnvSlot> {
        Arc::new(EnvSlot {
            value: Mutex::new(None),
            ready: Condvar::new(),
        })
    }

    fn set(&self, value: Value) {
        *self
            .value
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(value);
        self.ready.notify_all();
    }

    /// The report once it is known (it always is within `timeout`).
    pub fn get(&self, timeout: Duration, version: &str) -> Value {
        let guard = self
            .value
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (guard, _) = self
            .ready
            .wait_timeout_while(guard, timeout, |value| value.is_none())
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .clone()
            .unwrap_or_else(|| unavailable(version, "the environment report was not ready in time"))
    }
}

fn unavailable(version: &str, why: &str) -> Value {
    json!({
        "version": version, "root": null, "root_source": null, "config": null, "config_source": "none",
        "engine_release": null, "engine_dir": null, "filesystem": {"fs": null, "cow": null, "drive": null},
        "warnings": [], "error": why
    })
}

/// Resolve the report in the background; the banner goes to stderr as soon as it is known.
pub fn resolve(slot: Arc<EnvSlot>, worker: Arc<Worker>, version: String) {
    let _ = std::thread::Builder::new()
        .name("environment".into())
        .spawn(move || {
            let native = std::panic::catch_unwind(|| hy_engine::environment::describe(&version));
            if let Ok(Some(report)) = native {
                eprint!("{}", hy_engine::environment::announcement(&report));
                slot.set(report);
                return;
            }
            match worker.environment() {
                Ok((report, banner)) => {
                    eprint!("{banner}");
                    slot.set(report);
                }
                Err(why) => {
                    eprintln!("hydralysis: the environment report is unavailable: {why}");
                    slot.set(unavailable(&version, &why));
                }
            }
        });
}
