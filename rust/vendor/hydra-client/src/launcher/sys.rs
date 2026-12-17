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
//! The Windows calls the launcher makes, with safe signatures. Everything `unsafe` in this crate
//! is in this file.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    CloseHandle, FALSE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    STILL_ACTIVE, SYSTEMTIME, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_LIMIT_INFORMATION,
    JobObjectBasicLimitInformation, QueryInformationJobObject,
};
use windows_sys::Win32::System::SystemInformation::{
    GetLocalTime, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};
use windows_sys::Win32::System::Threading::{
    GetActiveProcessorCount, GetActiveProcessorGroupCount, GetCurrentProcess, GetExitCodeProcess,
    GetProcessAffinityMask, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

/// `GetTimeZoneInformation`'s answer while daylight saving time is in effect.
const TIME_ZONE_ID_DAYLIGHT: u32 = 2;
/// `ALL_PROCESSOR_GROUPS`.
const ALL_GROUPS: u16 = 0xffff;

/// (total, available) physical memory in bytes.
pub(super) fn memory_status() -> Option<(u64, u64)> {
    // SAFETY: an all-zero MEMORYSTATUSEX is a valid value of a plain C structure.
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = u32::try_from(size_of::<MEMORYSTATUSEX>()).ok()?;
    // SAFETY: `status` is live, writable and has its length set, as the call requires.
    let ok = unsafe { GlobalMemoryStatusEx(&raw mut status) };
    (ok != 0).then_some((status.ullTotalPhys, status.ullAvailPhys))
}

/// The CPUs in this process's affinity mask; `None` with more than one processor group, where the
/// mask covers only one of them, or when the call fails.
pub(super) fn affinity_cpus() -> Option<usize> {
    // SAFETY: the call takes no arguments.
    if unsafe { GetActiveProcessorGroupCount() } > 1 {
        return None;
    }
    let (mut process, mut system) = (0usize, 0usize);
    // SAFETY: the pseudo handle needs no closing and the call takes no arguments.
    let me = unsafe { GetCurrentProcess() };
    // SAFETY: both out pointers are live, writable locals.
    let ok = unsafe { GetProcessAffinityMask(me, &raw mut process, &raw mut system) };
    if ok == 0 {
        return None;
    }
    usize::try_from(process.count_ones())
        .ok()
        .filter(|n| *n > 0)
}

/// The CPUs of the machine, over all processor groups.
pub(super) fn machine_cpus() -> usize {
    // SAFETY: the call takes a plain value.
    let n = unsafe { GetActiveProcessorCount(ALL_GROUPS) };
    usize::try_from(n).unwrap_or(1).max(1)
}

/// What [`caller_job`] finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallerJob {
    pub(crate) in_job: bool,
    /// Unknown when not in a job or when the job cannot be queried.
    pub(crate) limit_flags: Option<u32>,
}

impl CallerJob {
    pub(crate) fn kill_on_close(self) -> Option<bool> {
        self.limit_flags
            .map(|f| f & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0)
    }
}

/// The job this process is in.
pub(crate) fn caller_job() -> CallerJob {
    let mut in_job = FALSE;
    // SAFETY: the pseudo handle needs no closing and the call takes no arguments.
    let me = unsafe { GetCurrentProcess() };
    // SAFETY: a null job handle means "any job"; the out pointer is a live local.
    let ok = unsafe { IsProcessInJob(me, null_mut(), &raw mut in_job) };
    if ok == 0 || in_job == 0 {
        return CallerJob {
            in_job: false,
            limit_flags: None,
        };
    }
    // SAFETY: an all-zero JOBOBJECT_BASIC_LIMIT_INFORMATION is a valid plain structure.
    let mut info: JOBOBJECT_BASIC_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let size = u32::try_from(size_of::<JOBOBJECT_BASIC_LIMIT_INFORMATION>()).unwrap_or(0);
    // SAFETY: a null handle reads the calling process's job; `info` is live and of the class
    // named and the size given.
    let ok = unsafe {
        QueryInformationJobObject(
            null_mut(),
            JobObjectBasicLimitInformation,
            (&raw mut info).cast::<c_void>(),
            size,
            null_mut(),
        )
    };
    CallerJob {
        in_job: true,
        limit_flags: (ok != 0).then_some(info.LimitFlags),
    }
}

/// A process handle, closed on drop.
struct Process(HANDLE);

impl Process {
    fn open(access: u32, pid: u32) -> Option<Self> {
        // SAFETY: plain values; the result is checked.
        let handle = unsafe { OpenProcess(access, FALSE, pid) };
        (!handle.is_null()).then_some(Self(handle))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcess and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// `Some(code)` once the process has ended, `None` while it runs; a process that cannot be opened
/// is gone (or not ours to see) and answers `Some(-1)`, as `_PidProc.poll` does.
pub(crate) fn exit_code(pid: u32) -> Option<i64> {
    let Some(process) = Process::open(PROCESS_QUERY_LIMITED_INFORMATION, pid) else {
        return Some(-1);
    };
    let mut code = 0u32;
    // SAFETY: the handle is open and the out pointer a live local.
    let ok = unsafe { GetExitCodeProcess(process.0, &raw mut code) };
    let still = u32::try_from(STILL_ACTIVE).unwrap_or(259);
    (ok != 0 && code != still).then_some(i64::from(code))
}

/// `TerminateProcess`; a process that cannot be opened is left alone.
pub(crate) fn kill_pid(pid: u32) {
    if let Some(process) = Process::open(PROCESS_TERMINATE, pid) {
        // SAFETY: the handle is open with terminate access.
        unsafe { TerminateProcess(process.0, 1) };
    }
}

/// Waits until the process is gone (true) or the timeout passes (false).
pub(crate) fn wait_pid_exit(pid: u32, timeout_ms: u32) -> bool {
    let Some(process) = Process::open(PROCESS_SYNCHRONIZE, pid) else {
        return true;
    };
    // SAFETY: the handle is open with synchronize access.
    unsafe { WaitForSingleObject(process.0, timeout_ms) == WAIT_OBJECT_0 }
}

/// `(pid, image name)` of the direct children of `pid`.
pub(crate) fn children_of(pid: u32) -> Vec<(u32, String)> {
    // SAFETY: plain values; the result is checked.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: an all-zero PROCESSENTRY32W is a valid plain structure.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0);
    // SAFETY: the snapshot is open; `entry` is live with its size set.
    let mut more = unsafe { Process32FirstW(snapshot, &raw mut entry) } != 0;
    while more {
        if entry.th32ParentProcessID == pid {
            let len = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            out.push((
                entry.th32ProcessID,
                String::from_utf16_lossy(&entry.szExeFile[..len]),
            ));
        }
        // SAFETY: as for Process32FirstW.
        more = unsafe { Process32NextW(snapshot, &raw mut entry) } != 0;
    }
    // SAFETY: the snapshot came from CreateToolhelp32Snapshot and is closed once.
    unsafe { CloseHandle(snapshot) };
    out
}

/// The local time as `strftime` fields, and `%z` (`+0100`).
pub(crate) fn local_time() -> (String, String) {
    // SAFETY: an all-zero SYSTEMTIME is a valid plain structure.
    let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: the out pointer is a live local.
    unsafe { GetLocalTime(&raw mut t) };
    // SAFETY: an all-zero TIME_ZONE_INFORMATION is a valid plain structure.
    let mut z: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the out pointer is a live local.
    let id = unsafe { GetTimeZoneInformation(&raw mut z) };
    let bias = if id == TIME_ZONE_ID_DAYLIGHT {
        z.Bias + z.DaylightBias
    } else {
        z.Bias + z.StandardBias
    };
    let (sign, minutes) = if bias > 0 { ('-', bias) } else { ('+', -bias) };
    (
        format!(
            "{:04}-{:02}-{:02}|{:02}:{:02}:{:02}",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
        ),
        format!("{sign}{:02}{:02}", minutes / 60, minutes % 60),
    )
}

/// This process's standard handles kept out of the children started while it lives, as
/// `subprocess.Popen`'s `close_fds` does in Python. A caller that reads the launcher's output through
/// a pipe waits for every holder of that pipe to go: a daemon that inherited it would hold it for its
/// whole life. A child that wants them gets its own duplicates from `Command`.
pub(super) struct StdHandlesKept {
    cleared: Vec<HANDLE>,
    _one_at_a_time: std::sync::MutexGuard<'static, ()>,
}

static STD_HANDLES: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl StdHandlesKept {
    pub(super) fn new() -> Self {
        let guard = STD_HANDLES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut cleared = Vec::new();
        for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            // SAFETY: takes a constant and returns a value; no pointers.
            let handle = unsafe { GetStdHandle(which) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                continue;
            }
            let mut flags = 0u32;
            // SAFETY: `flags` is a live u32; a handle that is not valid only fails the call.
            let read = unsafe { GetHandleInformation(handle, &raw mut flags) };
            if read == 0 || flags & HANDLE_FLAG_INHERIT == 0 {
                continue;
            }
            // SAFETY: no pointers; a handle that is not valid only fails the call.
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } != 0 {
                cleared.push(handle);
            }
        }
        Self {
            cleared,
            _one_at_a_time: guard,
        }
    }
}

impl Drop for StdHandlesKept {
    fn drop(&mut self) {
        for handle in &self.cleared {
            // SAFETY: no pointers; the flag goes back as it was found.
            let _ =
                unsafe { SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        }
    }
}
