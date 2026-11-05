/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
//! The registry of daemons (PROTOCOL-3.md, 3.8):
//! `<userStateRoot>/registry/<sha256(install|stateDir|instance)>.json`. An entry is live while its
//! instance lock is held. Files and names are the same as the Python launcher's, so each sees the
//! other's daemons.

use std::path::{Path, PathBuf};

use super::config::{IfBusy, user_state_root, write_shared};
use super::environ::{Environ, normcase, pure, show};
use super::lock::lock_is_held;
use super::pyjson::{Dict, PyValue, loads};
use super::sys;
use crate::json::sha256_hex;

/// `registry_key`: the entry's file stem.
#[must_use]
pub fn registry_key(install: &Path, state: &Path, instance: &str) -> String {
    sha256_hex(
        format!(
            "{}|{}|{instance}",
            normcase(&show(install)),
            normcase(&show(state))
        )
        .as_bytes(),
    )
}

/// The instance lock an entry names, or `None` when the entry is unreadable.
fn entry_lock(entry: &PyValue) -> Option<PathBuf> {
    let d = entry.as_dict()?;
    let state = d.get("stateDir")?;
    let instance = d.get("instance")?;
    Some(pure(&state.py_str()).join(format!("{}.lock", instance.py_str())))
}

fn read_entry(path: &Path) -> Option<PyValue> {
    loads(&std::fs::read_to_string(path).ok()?).ok()
}

fn registry_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("json"))
        })
        .collect();
    out.sort_by_key(|p| show(p).to_lowercase());
    out
}

/// `time.strftime("%Y-%m-%dT%H:%M:%S%z")`.
fn started_at() -> String {
    let (stamp, zone) = sys::local_time();
    format!("{}{zone}", stamp.replace('|', "T"))
}

/// `registry_write`: writes the entry atomically and prunes the entries of daemons that are gone.
/// A registry that cannot be written never fails a launch (answers `None`).
pub(crate) fn registry_write(
    install: &Path,
    install_version: &str,
    state: &Path,
    instance: &str,
    pid: &PyValue,
    version: &str,
    environ: &Environ,
) -> Option<PathBuf> {
    let dir = user_state_root(environ).join("registry");
    std::fs::create_dir_all(&dir).ok()?;
    let file = dir.join(format!("{}.json", registry_key(install, state, instance)));
    for old in registry_files(&dir) {
        if old == file {
            continue;
        }
        let gone = read_entry(&old)
            .and_then(|e| entry_lock(&e))
            .is_none_or(|lock| !lock_is_held(&lock));
        if gone {
            let _ = std::fs::remove_file(&old);
        }
    }
    let mut entry = Dict::new();
    entry.insert("pid", pid.clone());
    entry.insert("stateDir", show(state));
    entry.insert("instance", instance);
    entry.insert("install", show(install));
    entry.insert(
        "hydraVersion",
        if version.is_empty() {
            install_version
        } else {
            version
        },
    );
    entry.insert("startedAt", started_at());
    write_shared(&file, &PyValue::Dict(entry).dumps(Some(1)), IfBusy::Retry).ok()?;
    Some(file)
}

/// `registry_live`: the registry's live entries, those whose instance lock is held.
#[must_use]
pub fn registry_live(environ: &Environ) -> Vec<Dict> {
    registry_files(&user_state_root(environ).join("registry"))
        .iter()
        .filter_map(|f| read_entry(f))
        .filter(|e| entry_lock(e).is_some_and(|lock| lock_is_held(&lock)))
        .filter_map(|e| e.as_dict().cloned())
        .collect()
}

/// `find_duplicate`: a live daemon of the same install under another state dir.
#[must_use]
pub fn find_duplicate(install: &Path, state: &Path, environ: &Environ) -> Option<Dict> {
    let text_of = |d: &Dict, k: &str| d.get(k).map_or_else(String::new, PyValue::py_str);
    let install = normcase(&show(install));
    let state = normcase(&show(state));
    registry_live(environ).into_iter().find(|e| {
        normcase(&text_of(e, "install")) == install && normcase(&text_of(e, "stateDir")) != state
    })
}
