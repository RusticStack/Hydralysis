//! The target process: its identity by the operating system, and the control surface of `rust_frida.ControlScript`
//! (what is mapped where, read through the process handle).

use crate::error::{Result, RunnerError};
use crate::py::hex;
use hy_runtime::proto::Hit;
use hy_runtime::session::{Event, ModuleInfo, Session};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};

/// The recorder's sites end here; the observe and break probes own the rest.
pub const OBSERVE_BASE: usize = 48;
/// What may wait for a reader that is not there: an older entry goes first.
const MAX_WAITING_HITS: usize = 65_536;
const MAX_WAITING_EVENTS: usize = 4_096;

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
    process_times(pid).map(|(created, _)| created)
}

/// The process's creation time in Unix milliseconds and whether it has exited. A process that has exited still opens while any
/// handle to it is open (another tool, a snapshot), so an open that succeeds does not by itself mean the process runs.
pub fn process_times(pid: u32) -> std::result::Result<(i64, bool), OsFailure> {
    let handle = ProcessHandle::open(pid, "cannot query selected process identity")?;
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut times = [zero; 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: the handle is open and every out-pointer is a live FILETIME.
    if unsafe { GetProcessTimes(handle.0, created, exited, kernel, user) } == 0 {
        return Err(OsFailure::last("cannot read selected process creation time"));
    }
    let ticks = (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime);
    let exited = times[1].dwHighDateTime != 0 || times[1].dwLowDateTime != 0;
    Ok(((ticks / 10_000) as i64 - 11_644_473_600_000, exited))
}

/// `enumerate_processes`: every process of this machine by the system's snapshot, in its order, with the executable's name.
pub fn processes() -> Result<Vec<(u32, String)>> {
    // SAFETY: a plain snapshot; the handle is owned here and closed on every path.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot as isize == -1 {
        return Err(RunnerError::os(&std::io::Error::last_os_error()));
    }
    let snapshot = ProcessHandle(snapshot);
    let mut rows = Vec::new();
    // SAFETY: all-zero is a valid PROCESSENTRY32W; dwSize says which layout it is.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: the handle is the open snapshot and the entry a live, sized PROCESSENTRY32W.
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
    while more {
        let end = entry.szExeFile.iter().position(|unit| *unit == 0).unwrap_or(entry.szExeFile.len());
        rows.push((entry.th32ProcessID, String::from_utf16_lossy(&entry.szExeFile[..end])));
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
    }
    Ok(rows)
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

/// What one reader of the session's rings and event channel took for another. The two readers are the recorder's threads (its own
/// sites, modules) and the session's hub (probes, watch hits).
#[derive(Default)]
struct Waiting {
    trace: Vec<Hit>,
    observe: Vec<Hit>,
    modules: Vec<Event>,
    watches: Vec<Event>,
}

impl Waiting {
    fn sort_hits(&mut self, hits: Vec<Hit>) {
        for hit in hits {
            if usize::from(hit.site) < OBSERVE_BASE {
                self.trace.push(hit);
            } else {
                self.observe.push(hit);
            }
        }
        if self.observe.len() > MAX_WAITING_HITS {
            let extra = self.observe.len() - MAX_WAITING_HITS;
            self.observe.drain(..extra);
        }
    }

    fn sort_events(&mut self, events: Vec<Event>) {
        for event in events {
            match event.kind {
                5 | 6 => self.modules.push(event),
                3 => self.watches.push(event),
                _ => {}
            }
        }
        for queue in [&mut self.modules, &mut self.watches] {
            if queue.len() > MAX_WAITING_EVENTS {
                let extra = queue.len() - MAX_WAITING_EVENTS;
                queue.drain(..extra);
            }
        }
    }
}

/// What a target runs as. The names are the ones a reply has always carried (`Process.arch` under Frida).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X64,
    Ia32,
}

impl Arch {
    pub fn name(self) -> &'static str {
        match self {
            Arch::X64 => "x64",
            Arch::Ia32 => "ia32",
        }
    }

    pub fn pointer_size(self) -> usize {
        match self {
            Arch::X64 => 8,
            Arch::Ia32 => 4,
        }
    }

    /// The name a conformance stamp has: `watch-stamps/<name>.json`, and its `arch` field.
    pub fn stamp_name(self) -> &'static str {
        match self {
            Arch::X64 => "x64",
            Arch::Ia32 => "x86",
        }
    }
}

/// The attached process. The session's mutex is the one the recorder's threads share.
#[derive(Clone)]
pub struct Control {
    pub session: Arc<Mutex<Session>>,
    pub pid: u32,
    waiting: Arc<Mutex<Waiting>>,
}

impl Control {
    pub fn new(session: Arc<Mutex<Session>>, pid: u32) -> Self {
        Self { session, pid, waiting: Arc::new(Mutex::new(Waiting::default())) }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The recorder's hits: what the rings hold now, and what the hub drained before it. The caller holds the session (its counters
    /// go with these hits); the lock order is session, then waiting.
    pub fn take_trace_hits(&self, session: &mut Session) -> Vec<Hit> {
        let drained = session.drain();
        let mut waiting = self.waiting();
        waiting.sort_hits(drained);
        std::mem::take(&mut waiting.trace)
    }

    /// The probes' hits. While a recorder runs its pump drains the rings, so a shut flow window keeps backing up to the rings
    /// (where it is counted) and not to this process: `drain` is false then.
    pub fn take_observe_hits(&self, drain: bool) -> Vec<Hit> {
        let drained = if drain { self.lock().drain() } else { Vec::new() };
        let mut waiting = self.waiting();
        waiting.sort_hits(drained);
        std::mem::take(&mut waiting.observe)
    }

    /// The modules the loader mapped and unmapped, for the recorder's hub.
    pub fn take_module_events(&self, session: &mut Session) -> Vec<Event> {
        let events = session.events();
        let mut waiting = self.waiting();
        waiting.sort_events(events);
        std::mem::take(&mut waiting.modules)
    }

    /// The hits of a hardware watch, for the session's hub.
    pub fn take_watch_events(&self) -> Vec<Event> {
        let events = self.lock().events();
        let mut waiting = self.waiting();
        waiting.sort_events(events);
        std::mem::take(&mut waiting.watches)
    }

    pub fn lock(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn arch(&self) -> Arch {
        if self.lock().wow64 { Arch::Ia32 } else { Arch::X64 }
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
            json!({"pid": self.pid, "arch": self.arch().name(), "pointer_size": self.arch().pointer_size(), "selected_module_found": matches.len() == 1, "main": module_row(main)}),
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
