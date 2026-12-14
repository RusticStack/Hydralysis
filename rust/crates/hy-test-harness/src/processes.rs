//! Windows process introspection, byte-identical to the ctypes logic in `tests/test_mcp_differential.py`:
//! `created_at`, `started_by`, `children_of` with the same pid-reuse guard.

#[cfg(windows)]
pub use imp::{children_of, created_at, started_by};

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    /// When the process started (FILETIME ticks); None when it cannot be asked (gone, or not ours to open).
    pub fn created_at(pid: u32) -> Option<u64> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut times = [FILETIME::default(); 4];
            let asked = GetProcessTimes(handle, &mut times[0], &mut times[1], &mut times[2], &mut times[3]);
            CloseHandle(handle);
            if asked == 0 {
                return None;
            }
            let first = times[0];
            Some(((first.dwHighDateTime as u64) << 32) | first.dwLowDateTime as u64)
        }
    }

    /// A snapshot row's parent id is the id its creator had, and Windows reuses ids: a process that started before the parent
    /// is not its child. Unknown times count as a child.
    pub fn started_by(child: u32, parent_created: Option<u64>) -> bool {
        let Some(parent_created) = parent_created else {
            return true;
        };
        match created_at(child) {
            None => true,
            Some(child_created) => child_created >= parent_created,
        }
    }

    /// Names of the processes whose parent is `pid` in the snapshot, with the pid-reuse guard.
    pub fn children_of(pid: u32) -> Vec<String> {
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut names = Vec::new();
            let parent_created = created_at(pid);
            let mut ok = Process32FirstW(snapshot, &mut entry);
            while ok != 0 {
                if entry.th32ParentProcessID == pid && started_by(entry.th32ProcessID, parent_created) {
                    let len = entry.szExeFile.iter().position(|unit| *unit == 0).unwrap_or(entry.szExeFile.len());
                    names.push(String::from_utf16_lossy(&entry.szExeFile[..len]));
                }
                ok = Process32NextW(snapshot, &mut entry);
            }
            CloseHandle(snapshot);
            names
        }
    }
}

#[cfg(not(windows))]
pub use stub::{children_of, created_at, started_by};

#[cfg(not(windows))]
mod stub {
    pub fn created_at(_pid: u32) -> Option<u64> {
        None
    }

    pub fn started_by(_child: u32, _parent_created: Option<u64>) -> bool {
        true
    }

    pub fn children_of(_pid: u32) -> Vec<String> {
        Vec::new()
    }
}

/// An exclusive byte-range lock on a file, held until the guard drops — the instance lock of the
/// orch differential's fake engine (`msvcrt.locking` in Python).
pub struct FileLock {
    #[cfg(windows)]
    file: std::fs::File,
    #[cfg(not(windows))]
    _private: (),
}

#[cfg(windows)]
pub fn lock_file_exclusive(file: std::fs::File) -> FileLock {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx};
    let mut overlapped: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
    unsafe {
        LockFileEx(file.as_raw_handle() as HANDLE, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &mut overlapped);
    }
    FileLock { file }
}

#[cfg(not(windows))]
pub fn lock_file_exclusive(file: std::fs::File) -> FileLock {
    let _ = file;
    FileLock { _private: () }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
            let mut overlapped: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
            unsafe {
                UnlockFileEx(self.file.as_raw_handle() as HANDLE, 0, 1, 0, &mut overlapped);
            }
        }
    }
}
