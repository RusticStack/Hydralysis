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
//! The daemon launcher: a port of the launcher half of `ghidra_session.py` (Windows).
//!
//! Finds the install and a JDK, builds the JVM command line (byte-identical to Python's, which is
//! what `JVM-FLOOR.md`'s shipped defaults mean), starts the daemon outside the caller's job, and
//! finds, joins, stops and kills it. The endpoint, lock, launch and registry files are shared with
//! the Python launcher, so a daemon started by either is served by the other.
//!
//! ```no_run
//! use hydra_client::launcher::{Daemon, DaemonOptions, ENDPOINT_WAIT_S, Start};
//!
//! # fn main() -> hydra_client::Result<()> {
//! let daemon = Daemon::new(DaemonOptions {
//!     ghidra: Some("C:/ghidra_12.3_DEV".to_owned()),
//!     state: Some("C:/state".to_owned()),
//!     ..DaemonOptions::default()
//! })?;
//! let joined = daemon.connect("my-tool", "claude-code", Start::IfAbsent, ENDPOINT_WAIT_S)?;
//! let ping = joined.session.call("ping", serde_json::Map::new(), Some(5.0))?;
//! assert_eq!(ping["pong"], true);
//! # Ok(())
//! # }
//! ```
//!
//! `PORTING.md` maps every Python name to its Rust one and lists the deliberate differences.

mod aot;
mod config;
mod daemon;
mod environ;
mod error;
mod install;
mod launch;
mod lock;
pub mod pyjson;
mod registry;
mod spawn;
mod sys;

pub use aot::{
    AOT_STORE_KEEP, AOT_STORE_MAX_AGE, AotOptions, build_aot, cli_value, install_aot,
    prune_aot_store,
};
pub use config::{
    Config, DEFAULT_INSTANCE, IfBusy, defaults, engine_flags, ensure_state, heap_bytes,
    load_config, state_dir, user_state_dir, user_state_root, write_shared,
};
pub use daemon::{Daemon, DaemonOptions, DaemonSession, ENDPOINT_WAIT_S, Force, Start};
pub use environ::{Environ, Machine, list2cmdline, pure, resolve};
pub use error::{LaunchCode, LaunchError, UNCODED};
pub use install::{Install, Jdk, LaunchProperties, find_jdk};
pub use launch::{AotUse, JvmCommand, Launch};
pub use lock::{FileLock, lock_is_held};
pub use pyjson::{Dict, PyValue};
pub use registry::{find_duplicate, registry_key, registry_live};
pub use spawn::{Route, SPAWN_ROUTES, SpawnOutcome};

/// The caller's job (`caller_job()`): `(in_job, kill_on_close, limit_flags)`.
#[must_use]
pub fn caller_job() -> (bool, Option<bool>, Option<String>) {
    let job = sys::caller_job();
    (
        job.in_job,
        job.kill_on_close(),
        job.limit_flags.map(|f| format!("{f:#x}")),
    )
}
