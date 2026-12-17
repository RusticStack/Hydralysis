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
//! `LaunchError`: why the session could not be started or found.

use std::fmt;

use super::pyjson::{Dict, PyValue};

/// Why a start failed (`LAUNCH_CODES`). `IncompatibleError` stays a session error with its own
/// code, `incompatible`, as `Error::Session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LaunchCode {
    /// No JDK was found.
    NoJdk,
    /// Only JDKs outside the install's Java range were found.
    JdkTooOld,
    /// The install is not usable.
    BadInstall,
    /// Another process held the start lock for the whole wait.
    LockHeld,
    /// An explicit `maxHeap` is above the free physical memory.
    HeapTooLarge,
    /// The JVM exited while starting.
    ExitedEarly,
    /// A JVM is alive but does not answer (wedged, or not listening yet).
    NoAnswer,
    /// `singleton: "per-install"` and a live daemon of this install runs elsewhere.
    DuplicateDaemon,
    /// `attach`/`Start::Never` and no daemon runs.
    NotRunning,
}

impl LaunchCode {
    /// The protocol text of the code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoJdk => "no_jdk",
            Self::JdkTooOld => "jdk_too_old",
            Self::BadInstall => "bad_install",
            Self::LockHeld => "lock_held",
            Self::HeapTooLarge => "heap_too_large",
            Self::ExitedEarly => "exited_early",
            Self::NoAnswer => "no_answer",
            Self::DuplicateDaemon => "duplicate_daemon",
            Self::NotRunning => "not_running",
        }
    }
}

/// The code of a [`LaunchError`] that has none yet (Python's `code=None`).
pub const UNCODED: &str = "launch_error";

/// `ghidra_session.LaunchError` (and `DuplicateDaemonError`, whose `holder` and `ways_out` are
/// `details["holder"]` and `details["suggest"]`).
#[derive(Debug, Clone, PartialEq)]
pub struct LaunchError {
    /// `str(e)`.
    pub message: String,
    /// `e.code`.
    pub code: Option<LaunchCode>,
    /// `e.details`: `javaMin`, `tried[]`, `logTail`, `holder`, `suggest`, depending on the code.
    pub details: PyValue,
}

impl LaunchError {
    /// An error that has no code (a configuration the launcher refuses).
    #[must_use]
    pub fn plain(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: None,
            details: PyValue::Dict(Dict::new()),
        }
    }

    /// An error with a code and its details.
    #[must_use]
    pub fn coded(message: impl Into<String>, code: LaunchCode, details: Dict) -> Self {
        Self {
            message: message.into(),
            code: Some(code),
            details: PyValue::Dict(details),
        }
    }

    /// The code's text, or [`UNCODED`].
    #[must_use]
    pub fn code_str(&self) -> &'static str {
        self.code.map_or(UNCODED, LaunchCode::as_str)
    }

    /// The JSON object `{"message", "code", "details"}`: what a differential test compares, and
    /// what a caller in another language rebuilds its exception from.
    #[must_use]
    pub fn to_dict(&self) -> Dict {
        let mut d = Dict::new();
        d.insert("message", self.message.as_str());
        d.insert("code", self.code.map(LaunchCode::as_str));
        d.insert("details", self.details.clone());
        d
    }
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LaunchError {}

impl From<LaunchError> for crate::error::Error {
    fn from(e: LaunchError) -> Self {
        Self::Launch(e)
    }
}
