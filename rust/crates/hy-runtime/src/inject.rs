//! Remote-thread DLL injection into a process this host created suspended, of its own bitness or a 32-bit one under WOW64.
use crate::pe_exports;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

fn last() -> io::Error {
    io::Error::last_os_error()
}

fn at(stage: &str) -> io::Error {
    let e = io::Error::last_os_error();
    if std::env::var_os("HY_DEBUG_INJECT").is_some() {
        eprintln!("inject: {stage} failed: {e}");
    }
    e
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Run `start(param)` in a new remote thread and wait for it. Returns the thread's exit code.
///
/// # Safety
/// `start` must be a valid thread entry point in the target process.
pub unsafe fn run_remote(process: HANDLE, start: usize, param: *const core::ffi::c_void, timeout_ms: u32) -> io::Result<u32> {
    unsafe {
        let f: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32 = core::mem::transmute(start);
        let t = CreateRemoteThread(process, core::ptr::null(), 0, Some(f), param, 0, core::ptr::null_mut());
        if t.is_null() {
            return Err(at("CreateRemoteThread"));
        }
        let w = WaitForSingleObject(t, timeout_ms);
        let mut code = 0u32;
        GetExitCodeThread(t, &mut code);
        CloseHandle(t);
        if w != WAIT_OBJECT_0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "remote thread did not finish"));
        }
        Ok(code)
    }
}

/// Load `dll` into the target (LoadLibraryW via remote thread); returns the remote module base.
///
/// kernel32 sits at the same base in every process of a boot session, so the host's `LoadLibraryW` address is valid
/// in the target even before its loader has run (same bitness only; a 32-bit target goes through [`load_library_wow64`]).
///
/// # Safety
/// `process` must be a handle to a process the caller spawned, with full access.
pub unsafe fn load_library(process: HANDLE, pid: u32, dll: &Path) -> io::Result<usize> {
    unsafe {
        let path: Vec<u16> = dll.as_os_str().encode_wide().chain(Some(0)).collect();
        let bytes = path.len() * 2;
        let remote = VirtualAllocEx(process, core::ptr::null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if remote.is_null() {
            return Err(at("VirtualAllocEx"));
        }
        if WriteProcessMemory(process, remote, path.as_ptr().cast(), bytes, core::ptr::null_mut()) == 0 {
            return Err(at("WriteProcessMemory"));
        }
        let k32 = GetModuleHandleW(wide("kernel32.dll").as_ptr());
        let ll = GetProcAddress(k32, c"LoadLibraryW".as_ptr().cast()).ok_or_else(last)? as usize;
        // On a timeout the thread may still read the path: the block is left in the target (the `?` returns before the free).
        let code = run_remote(process, ll, remote, 10_000)?;
        VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        if code == 0 {
            return Err(io::Error::other("LoadLibraryW failed in the target"));
        }
        module_base(pid, dll.file_name().and_then(|n| n.to_str()).unwrap_or(""))
    }
}

/// Whether a target's address is one its 32-bit code can reach.
pub fn in_32bit_space(address: usize) -> bool {
    address <= u32::MAX as usize
}

/// Whether the process is a 32-bit one on this 64-bit system.
///
/// # Safety
/// `process` must be a valid process handle.
pub unsafe fn is_wow64(process: HANDLE) -> io::Result<bool> {
    let mut answer = 0;
    // SAFETY: the caller guarantees the handle; `answer` is a live BOOL.
    if unsafe { IsWow64Process(process, &mut answer) } == 0 {
        return Err(at("IsWow64Process"));
    }
    Ok(answer != 0)
}

/// A value for a remote thread's parameter: the address of bytes this host put in the target, freed on drop, or a plain value.
pub struct RemoteBlock {
    process: HANDLE,
    address: *mut core::ffi::c_void,
    owned: bool,
}

impl RemoteBlock {
    pub fn value(value: usize) -> RemoteBlock {
        RemoteBlock { process: core::ptr::null_mut(), address: value as *mut _, owned: false }
    }

    /// # Safety
    /// `process` must be a valid handle with VM access, and outlive the block.
    pub unsafe fn write(process: HANDLE, bytes: &[u8]) -> io::Result<RemoteBlock> {
        // SAFETY: the caller guarantees the handle; `bytes` is live for the call.
        unsafe {
            let address = VirtualAllocEx(process, core::ptr::null(), bytes.len(), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if address.is_null() {
                return Err(at("VirtualAllocEx"));
            }
            let block = RemoteBlock { process, address, owned: true };
            if WriteProcessMemory(process, address, bytes.as_ptr().cast(), bytes.len(), core::ptr::null_mut()) == 0 {
                return Err(at("WriteProcessMemory"));
            }
            Ok(block)
        }
    }

    pub fn address(&self) -> *const core::ffi::c_void {
        self.address
    }

    /// Give up the block without freeing it: a remote thread that did not finish in time may still read it, and freeing it under
    /// that thread would fault in the target. A few bytes leaked in the target is the safe outcome.
    pub fn leak(mut self) {
        self.owned = false;
    }
}

/// Whether `run_remote` failed because its thread is still running (it may still use what it was given).
pub fn still_running(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::TimedOut
}

impl Drop for RemoteBlock {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: the block is this value's own allocation; a remote thread that was using it has ended.
            unsafe { VirtualFreeEx(self.process, self.address, 0, MEM_RELEASE) };
        }
    }
}

/// What a thread with nothing to do runs in a 32-bit target: `xor eax, eax; ret 4`.
const EMPTY_THREAD_X86: [u8; 5] = [0x33, 0xC0, 0xC2, 0x04, 0x00];

/// Have the target's 32-bit loader run, in a process spawned suspended: until it has, the 32-bit `kernel32` is not there.
///
/// Any new thread of a process that has not initialized runs the loader before its start address, as the remote thread of an x64 injection
/// does. So this is one thread with an empty start routine, and the primary thread stays suspended and has run no code of the program:
/// the agent then loads as it does on x64.
unsafe fn run_32bit_loader(process: HANDLE) -> io::Result<()> {
    // SAFETY: the caller guarantees the handle; the code is executable and only then run.
    unsafe {
        let block = RemoteBlock::write(process, &EMPTY_THREAD_X86)?;
        let mut old = 0;
        if VirtualProtectEx(process, block.address(), EMPTY_THREAD_X86.len(), PAGE_EXECUTE_READ, &mut old) == 0 {
            return Err(at("VirtualProtectEx"));
        }
        if let Err(e) = run_remote(process, block.address() as usize, core::ptr::null(), 10_000) {
            if still_running(&e) {
                // The thread has yet to run the code: freeing it now would make it execute freed memory.
                block.leak();
            }
            return Err(e);
        }
        Ok(())
    }
}

/// The module called `name` among the target's 32-bit modules: `(base, path)`.
fn module_32(pid: u32, name: &str) -> io::Result<(usize, String)> {
    // SAFETY: a plain snapshot, closed on every path; the entry is sized by dwSize.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE {
            return Err(at("CreateToolhelp32Snapshot"));
        }
        let mut e: MODULEENTRY32W = core::mem::zeroed();
        e.dwSize = core::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut ok = Module32FirstW(snap, &mut e);
        let text = |w: &[u16]| String::from_utf16_lossy(&w[..w.iter().position(|&c| c == 0).unwrap_or(w.len())]);
        let mut found = Err(io::Error::new(io::ErrorKind::NotFound, format!("{name} is not in the target")));
        while ok != 0 {
            if in_32bit_space(e.modBaseAddr as usize) && text(&e.szModule).eq_ignore_ascii_case(name) {
                found = Ok((e.modBaseAddr as usize, text(&e.szExePath)));
                break;
            }
            ok = Module32NextW(snap, &mut e);
        }
        CloseHandle(snap);
        found
    }
}

/// Load `dll`, a 32-bit library, into a 32-bit target; returns the remote module base.
///
/// The host's `LoadLibraryW` is not the target's: the address comes from where the target has the 32-bit `kernel32` and that file's
/// export table.
///
/// # Safety
/// `process` must be a handle to a process with full access.
pub unsafe fn load_library_wow64(process: HANDLE, pid: u32, dll: &Path) -> io::Result<usize> {
    // SAFETY: the caller guarantees the handle; the start address is the target's own LoadLibraryW, the parameter a path written there.
    unsafe {
        let (kernel32, file) = match module_32(pid, "kernel32.dll") {
            Ok(found) => found,
            Err(_) => {
                run_32bit_loader(process)?;
                module_32(pid, "kernel32.dll")?
            }
        };
        let image = std::fs::read(&file)?;
        let (rva, _) =
            pe_exports::find_export(&image, "LoadLibraryW").ok_or_else(|| io::Error::other(format!("{file} has no LoadLibraryW")))?;
        let path: Vec<u16> = dll.as_os_str().encode_wide().chain(Some(0)).collect();
        let bytes: Vec<u8> = path.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        let remote = RemoteBlock::write(process, &bytes)?;
        let code = match run_remote(process, kernel32 + rva as usize, remote.address(), 10_000) {
            Ok(code) => code,
            Err(e) => {
                if still_running(&e) {
                    // LoadLibraryW may not have read the path yet.
                    remote.leak();
                }
                return Err(e);
            }
        };
        drop(remote);
        if code == 0 {
            return Err(io::Error::other("LoadLibraryW failed in the target"));
        }
        module_32(pid, dll.file_name().and_then(|n| n.to_str()).unwrap_or("")).map(|(base, _)| base)
    }
}

pub fn module_base(pid: u32, name: &str) -> io::Result<usize> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE {
            return Err(at("CreateToolhelp32Snapshot"));
        }
        let mut e: MODULEENTRY32W = core::mem::zeroed();
        e.dwSize = core::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut ok = Module32FirstW(snap, &mut e);
        let mut found = Err(io::Error::new(io::ErrorKind::NotFound, "module not in target"));
        while ok != 0 {
            let n = String::from_utf16_lossy(&e.szModule[..e.szModule.iter().position(|&c| c == 0).unwrap_or(0)]);
            if n.eq_ignore_ascii_case(name) {
                found = Ok(e.modBaseAddr as usize);
                break;
            }
            ok = Module32NextW(snap, &mut e);
        }
        CloseHandle(snap);
        found
    }
}
