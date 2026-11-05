//! The target process: its identity by the operating system, and the control surface of `rust_frida.ControlScript`
//! (what is mapped where, read through the process handle).

use crate::error::{Result, RunnerError};
use crate::py::hex;
use hy_runtime::session::{ModuleInfo, Session};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};

struct ProcessHandle(HANDLE);

impl ProcessHandle {
    fn open(pid: u32, what: &str) -> std::result::Result<Self, OsFailure> {
        // SAFETY: a plain query open; the handle is owned here and closed on drop.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() { Err(OsFailure::last(what)) } else { Ok(Self(handle)) }
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is open and owned by this value.
        unsafe { CloseHandle(self.0) };
    }
}

/// An `OSError` of the process queries: errno text and Windows error, for the identity recheck's message.
#[derive(Debug)]
pub struct OsFailure {
    pub code: i32,
    pub message: String,
}

impl OsFailure {
    fn last(what: &str) -> Self {
        let error = std::io::Error::last_os_error();
        Self { code: error.raw_os_error().unwrap_or(0), message: format!("[WinError {}] {what}", error.raw_os_error().unwrap_or(0)) }
    }
}

impl From<OsFailure> for RunnerError {
    fn from(failure: OsFailure) -> Self {
        RunnerError::new("OSError", failure.message)
    }
}

/// `_created_ms`: the process's creation time in Unix milliseconds.
pub fn created_ms(pid: u32) -> std::result::Result<i64, OsFailure> {
    let handle = ProcessHandle::open(pid, "cannot query selected process identity")?;
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut times = [zero; 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: the handle is open and every out-pointer is a live FILETIME.
    if unsafe { GetProcessTimes(handle.0, created, exited, kernel, user) } == 0 {
        return Err(OsFailure::last("cannot read selected process creation time"));
    }
    let ticks = (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime);
    Ok((ticks / 10_000) as i64 - 11_644_473_600_000)
}

/// `_process_path`: the full image path of a process.
pub fn process_path(pid: u32) -> std::result::Result<String, OsFailure> {
    let handle = ProcessHandle::open(pid, "cannot inspect selected process path")?;
    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;
    // SAFETY: the buffer holds `size` UTF-16 units and outlives the call.
    if unsafe { QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut size) } == 0 {
        return Err(OsFailure::last("cannot inspect selected process path"));
    }
    Ok(String::from_utf16_lossy(&buffer[..size as usize]))
}

/// `Path.resolve()` as text: the absolute path without the extended prefix `canonicalize` adds, or the path made absolute
/// when it does not exist.
pub fn resolve(path: &Path) -> PathBuf {
    let full = std::fs::canonicalize(path).unwrap_or_else(|_| hy_core::fsio::abspath(path));
    let text = full.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => full,
    }
}

/// `os.path.normcase` for a Windows path.
pub fn normcase(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

/// `_same_path`.
pub fn same_path(a: &str, b: &str) -> bool {
    normcase(&resolve(Path::new(a)).to_string_lossy()) == normcase(&resolve(Path::new(b)).to_string_lossy())
}

/// `_protection`: `rwx` of a Windows page protection.
pub fn protection(protect: u32) -> String {
    let readable = protect & (0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80) != 0;
    let writable = protect & (0x04 | 0x08 | 0x40 | 0x80) != 0;
    let executable = protect & (0x10 | 0x20 | 0x40 | 0x80) != 0;
    format!("{}{}{}", if readable { "r" } else { "-" }, if writable { "w" } else { "-" }, if executable { "x" } else { "-" })
}

fn os_runtime(error: &std::io::Error) -> RunnerError {
    RunnerError::new("OSError", error.to_string())
}

fn module_row(module: &ModuleInfo) -> Value {
    json!({"name": module.name, "path": module.path, "base": hex(module.base), "size": module.size})
}

/// The attached process. The session's mutex is the one the recorder's threads share.
#[derive(Clone)]
pub struct Control {
    pub session: Arc<Mutex<Session>>,
    pub pid: u32,
}

impl Control {
    pub fn new(session: Arc<Mutex<Session>>, pid: u32) -> Self {
        Self { session, pid }
    }

    pub fn lock(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The process has exited (or cannot be asked).
    pub fn exited(&self) -> bool {
        self.lock().exit_code().is_some()
    }

    fn rows(&self) -> Result<Vec<ModuleInfo>> {
        self.lock().modules().map_err(|e| os_runtime(&e))
    }

    pub fn info(&self, selected: Option<&str>) -> Result<Value> {
        let modules = self.rows()?;
        let wanted = selected.filter(|s| !s.is_empty()).map(str::to_lowercase);
        let matches: Vec<&ModuleInfo> = modules.iter().filter(|m| wanted.as_deref() == Some(m.path.to_lowercase().as_str())).collect();
        let main = if let [only] = matches[..] { Some(only) } else { modules.first() };
        let Some(main) = main else {
            return Err(RunnerError::runtime("the process has no modules yet"));
        };
        Ok(
            json!({"pid": self.pid, "arch": "x64", "pointer_size": 8, "selected_module_found": matches.len() == 1, "main": module_row(main)}),
        )
    }

    pub fn modules(&self, limit: usize) -> Result<Value> {
        let modules = self.rows()?;
        let rows: Vec<Value> = modules.iter().take(limit).map(module_row).collect();
        Ok(json!({"total": modules.len(), "truncated": modules.len() > limit, "modules": rows}))
    }

    pub fn threads(&self, limit: usize) -> Value {
        let report = self.lock().thread_report();
        let rows: Vec<Value> = report
            .iter()
            .take(limit)
            .map(|thread| {
                let context: Map<String, Value> =
                    thread.regs.iter().map(|(name, value)| ((*name).to_owned(), json!(hex(*value)))).collect();
                json!({"id": thread.tid, "state": thread.state.as_str(), "context": context})
            })
            .collect();
        json!({"total": report.len(), "truncated": report.len() > limit, "threads": rows})
    }

    /// The loaded module with this exact path or name.
    pub fn module(&self, name: &str) -> Result<Map<String, Value>> {
        let modules = self.rows()?;
        let found: Vec<&ModuleInfo> = modules.iter().filter(|m| m.path == name || m.name == name).collect();
        match found[..] {
            [only] => match module_row(only) {
                Value::Object(row) => Ok(row),
                _ => Err(RunnerError::runtime("module row")),
            },
            _ => Err(RunnerError::runtime("module must match exactly one loaded path/name")),
        }
    }

    pub fn locate(&self, address: u64) -> Result<Value> {
        let region = self.lock().query(address);
        let range =
            region.map_or(Value::Null, |(base, size, protect)| json!({"base": hex(base), "size": size, "protection": protection(protect)}));
        let modules = self.rows()?;
        let module = modules.iter().find(|m| m.base <= address && address < m.base + u64::from(m.size));
        Ok(json!({"range": range, "module": module.map_or(Value::Null, module_row)}))
    }

    pub fn read(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        let session = self.lock();
        let (base, length, protect) = session.query(address).map_err(|e| os_runtime(&e))?;
        if !protection(protect).starts_with('r') || address.saturating_add(size as u64) > base.saturating_add(length) {
            return Err(RunnerError::runtime("read exceeds readable memory range"));
        }
        session.read_memory(address, size).map_err(|e| os_runtime(&e))
    }
}

/// `_environment`'s counterpart for the target: this process's environment with its names upper-cased as Python's
/// `os.environ` holds them, the restore list of a Python runner applied, then the overrides.
pub fn target_environment(overrides: &Map<String, Value>) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?.to_uppercase(), value.into_string().ok()?)))
        .filter(|(key, _)| key != "HYDRALYSIS_TARGET_ENV_RESTORE")
        .collect();
    let set = |env: &mut Vec<(String, String)>, key: &str, value: Option<&str>| {
        env.retain(|(k, _)| k != key);
        if let Some(value) = value {
            env.push((key.to_owned(), value.to_owned()));
        }
    };
    if let Some(Ok(Value::Object(restore))) =
        std::env::var("HYDRALYSIS_TARGET_ENV_RESTORE").ok().filter(|t| !t.is_empty()).map(|t| serde_json::from_str::<Value>(&t))
    {
        for (key, value) in &restore {
            set(&mut env, key, value.as_str());
        }
    }
    for (key, value) in overrides {
        set(&mut env, key, value.as_str());
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_has_an_identity() {
        let pid = std::process::id();
        assert!(created_ms(pid).unwrap() > 1_000_000_000_000);
        let path = process_path(pid).unwrap();
        assert!(same_path(&path, &std::env::current_exe().unwrap().to_string_lossy()));
        assert!(created_ms(u32::MAX - 3).is_err());
    }

    #[test]
    fn protection_reads_as_rwx() {
        assert_eq!(protection(0x20), "r-x");
        assert_eq!(protection(0x04), "rw-");
        assert_eq!(protection(0x01), "---");
    }

    #[test]
    fn overrides_win_over_the_inherited_environment() {
        let extra = serde_json::json!({"HY_RECORDER_TEST": "1"});
        let env = target_environment(extra.as_object().unwrap());
        assert_eq!(env.iter().filter(|(k, _)| k == "HY_RECORDER_TEST").count(), 1);
    }
}
