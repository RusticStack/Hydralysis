//! Byte-identical port of `Workspace` in `tests/test_mcp_differential.py`: fixed paths
//! under one temp folder, rebuilt for each server, so paths in replies are equal.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::pe;

/// Fixed paths under one temp folder, rebuilt for each server, so paths in replies are equal.
pub struct Workspace {
    pub root: PathBuf,
}

impl Workspace {
    pub fn new(root: PathBuf) -> Self {
        let workspace = Self { root };
        workspace.rebuild();
        workspace
    }

    /// Ends the runtime workers and targets of this workspace's sessions, each by its identity:
    /// a test that fails before it detaches leaves them running, and the worker's binary cannot
    /// be rebuilt while it runs. What it ended, for a test to look at.
    pub fn stop_workers(&self) -> Vec<String> {
        let mut ended = Vec::new();
        let sessions = self.root.join("data").join("runtime-sessions");
        let Ok(folders) = std::fs::read_dir(&sessions) else {
            return ended;
        };
        for folder in folders.flatten() {
            let folder = folder.path();
            let read = |name: &str| -> serde_json::Value {
                let text = std::fs::read_to_string(folder.join(format!("{name}.json"))).unwrap_or_default().replace("\r\n", "\n");
                serde_json::from_str(&text).unwrap_or(serde_json::Value::Null)
            };
            let ready = read("ready");
            let state = read("state");
            let pid = ready.get("pid").and_then(serde_json::Value::as_i64);
            if let Some(pid) = pid {
                let started = ready.get("started_ms").and_then(serde_json::Value::as_i64).unwrap_or(0);
                if end_process(pid as u32, started) {
                    ended.push("worker".to_owned());
                }
            }
            let target = state
                .get("pid")
                .and_then(serde_json::Value::as_i64)
                .or_else(|| ready.get("target").and_then(|t| t.get("pid")).and_then(serde_json::Value::as_i64));
            let created = state
                .get("target_created_ms")
                .and_then(serde_json::Value::as_i64)
                .or_else(|| ready.get("target_created_ms").and_then(serde_json::Value::as_i64));
            if let (Some(target), Some(created)) = (target, created)
                && end_process(target as u32, created)
            {
                ended.push("target".to_owned());
            }
        }
        ended
    }

    pub fn rebuild(&self) {
        self.stop_workers();
        let _ = std::fs::remove_dir_all(&self.root);
        std::fs::create_dir_all(self.root.join("home")).unwrap();
        std::fs::write(self.root.join("home").join("hydralysis.local.json"), "{}").unwrap();
        std::fs::create_dir_all(self.root.join("data").join("jobs")).unwrap();
        let plain = self.root.join("plain.exe");
        pe::build_pe(&plain, Some("1.2.3.4")).unwrap();
        pe::build_pe(&self.root.join("noversion.exe"), None).unwrap();
        for (name, bytes) in pe::mutants(&std::fs::read(&plain).unwrap()) {
            std::fs::write(self.root.join(name), bytes).unwrap();
        }
        // Python wrote json.dumps defaults: ", "/": " separators and ensure_ascii escapes.
        std::fs::write(
            self.root.join("data").join("jobs").join("job-0123456789ab.json"),
            "{\"id\": \"job-0123456789ab\", \"state\": \"done\", \"note\": \"caf\\u00e9\"}",
        )
        .unwrap();
        std::fs::write(self.root.join("broken.json"), "{").unwrap();
    }

    /// The scrubbed environment Python passes to the server: no HYDRALYSIS_/RUSTICRE_ variables
    /// (case-insensitive), the home variables all pointing at the workspace home.
    pub fn environment(&self) -> BTreeMap<OsString, OsString> {
        let mut env: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
        env.retain(|name, _| {
            let upper = name.to_string_lossy().to_uppercase();
            !upper.starts_with("HYDRALYSIS_") && !upper.starts_with("RUSTICRE_")
        });
        let home = self.root.join("home");
        let set = |env: &mut BTreeMap<OsString, OsString>, key: &str, value: PathBuf| {
            env.insert(OsString::from(key), value.into_os_string());
        };
        set(&mut env, "HYDRALYSIS_ROOT", self.root.join("data"));
        set(&mut env, "HYDRALYSIS_CONFIG", home.join("hydralysis.local.json"));
        for key in ["APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOME"] {
            set(&mut env, key, home.clone());
        }
        // What `tests/recordings.py` sets into the process environment at import when the run has
        // none: the recordings were made with a stock-Ghidra variable set, and `backend inspect`
        // answers list it as ignored. A replay must see what they saw.
        let ghidra = env.get(OsString::from("GHIDRA_INSTALL_DIR").as_os_str());
        if ghidra.is_none_or(|value| value.is_empty()) {
            env.insert(OsString::from("GHIDRA_INSTALL_DIR"), OsString::from(r"C:\stock-ghidra-the-recordings-saw-set"));
        }
        env
    }
}

/// True while PID is still the process that started at CREATED_MS (unix milliseconds):
/// a number used again since then is somebody else's process.
pub fn is_process(pid: u32, created_ms: i64) -> bool {
    opened_process(pid, created_ms, false)
}

/// Ends PID if it is still the process that started at CREATED_MS.
pub fn end_process(pid: u32, created_ms: i64) -> bool {
    opened_process(pid, created_ms, true)
}

#[cfg(windows)]
fn opened_process(pid: u32, created_ms: i64, end: bool) -> bool {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess,
        WaitForSingleObject,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let result = (|| {
            let mut times = [FILETIME::default(); 4];
            if GetProcessTimes(handle, &mut times[0], &mut times[1], &mut times[2], &mut times[3]) == 0 {
                return false;
            }
            let ticks = ((times[0].dwHighDateTime as u64) << 32) | times[0].dwLowDateTime as u64;
            let created = ticks / 10_000;
            if created as i64 - 11_644_473_600_000 != created_ms || WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 {
                return false;
            }
            if end {
                TerminateProcess(handle, 1);
                WaitForSingleObject(handle, 10_000);
            }
            true
        })();
        CloseHandle(handle);
        result
    }
}

#[cfg(not(windows))]
fn opened_process(_pid: u32, _created_ms: i64, _end: bool) -> bool {
    // The runtime workers exist only on Windows; on any other host there is nothing to end.
    false
}

pub use crate::pe::{build_pe, build_pe_bytes, mutants, version_resource};

pub fn workspace_in(root: &Path) -> Workspace {
    Workspace::new(root.to_path_buf())
}
