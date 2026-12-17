//! Sandbox policy validation for `ida.script` (`execute_python` contract).

use crate::error::{IdaError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_MAX_SCRIPT_BYTES: usize = 64 * 1024;
pub const DEFAULT_TIMEOUT_S: u64 = 60;
pub const DEFAULT_MAX_TIMEOUT_S: u64 = 600;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// Policy governing vetted `ida.script` execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub max_script_bytes: usize,
    pub default_timeout_s: u64,
    pub max_timeout_s: u64,
    pub max_output_bytes: usize,
    pub readonly: bool,
    pub denied_patterns: Vec<String>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            max_script_bytes: DEFAULT_MAX_SCRIPT_BYTES,
            default_timeout_s: DEFAULT_TIMEOUT_S,
            max_timeout_s: DEFAULT_MAX_TIMEOUT_S,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            readonly: true,
            denied_patterns: vec!["subprocess.".into(), "os.system".into(), "shutil.rmtree".into()],
        }
    }
}

/// A script validated against [`SandboxPolicy`], carrying its SHA-256 provenance digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedScript {
    pub code: String,
    pub sha256: String,
    pub timeout_s: u64,
    pub readonly: bool,
}

const READONLY_MUTATING_TOKENS: &[&str] = &[
    "ida_name.set_name",
    "idc.set_name",
    "ida_bytes.patch_",
    "ida_bytes.set_cmt",
    "ida_funcs.set_func_cmt",
    "ida_typeinf.apply_tinfo",
    "save_database",
];

impl SandboxPolicy {
    /// Validate script size, timeout bounds, denied patterns, and readonly restrictions.
    pub fn validate(&self, code: &str, timeout_s: Option<u64>, readonly: Option<bool>) -> Result<ValidatedScript> {
        if code.trim().is_empty() {
            return Err(IdaError::SandboxRefused("script code must not be empty".into()));
        }
        if code.contains('\0') {
            return Err(IdaError::SandboxRefused("script code must not contain NUL bytes".into()));
        }
        if code.len() > self.max_script_bytes {
            return Err(IdaError::SandboxRefused(format!(
                "script exceeds maximum size ({} > {} bytes)",
                code.len(),
                self.max_script_bytes
            )));
        }

        let effective_timeout = timeout_s.unwrap_or(self.default_timeout_s);
        if effective_timeout == 0 || effective_timeout > self.max_timeout_s {
            return Err(IdaError::SandboxRefused(format!(
                "script timeout_s must be in 1..={} (got {effective_timeout})",
                self.max_timeout_s
            )));
        }

        for pattern in &self.denied_patterns {
            if !pattern.is_empty() && code.contains(pattern.as_str()) {
                return Err(IdaError::SandboxRefused(format!("script contains disallowed pattern `{pattern}`")));
            }
        }

        let effective_readonly = readonly.unwrap_or(self.readonly);
        if effective_readonly {
            for token in READONLY_MUTATING_TOKENS {
                if code.contains(token) {
                    return Err(IdaError::SandboxRefused(format!(
                        "a readonly script cannot call `{token}`; give options.readonly=false to change the database"
                    )));
                }
            }
        }

        let sha256 = hex_lower(&Sha256::digest(code.as_bytes()));
        Ok(ValidatedScript { code: code.to_owned(), sha256, timeout_s: effective_timeout, readonly: effective_readonly })
    }

    /// Cap script output to `max_output_bytes` on a valid UTF-8 boundary.
    #[must_use]
    pub fn cap_output(&self, output: &str) -> (String, bool) {
        if output.len() <= self.max_output_bytes {
            return (output.to_owned(), false);
        }
        let mut end = self.max_output_bytes;
        while end > 0 && !output.is_char_boundary(end) {
            end -= 1;
        }
        (output[..end].to_owned(), true)
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
