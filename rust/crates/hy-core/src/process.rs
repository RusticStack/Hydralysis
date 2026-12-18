/// `std::process::exit`, after an instrumented build (PGO training, `cfg(hy_pgo_gen)`) wrote its profile counters: on Windows
/// `std::process::exit` ends the process without the C runtime's exit handlers, which is where the LLVM profile runtime writes
/// them. In any other build this is `std::process::exit`.
pub fn exit(code: i32) -> ! {
    #[cfg(hy_pgo_gen)]
    {
        unsafe extern "C" {
            fn __llvm_profile_write_file() -> i32;
        }
        // SAFETY: every -Cprofile-generate build links the LLVM profile runtime, which defines it; it takes no arguments and
        // only writes the counters to the file LLVM_PROFILE_FILE names.
        unsafe {
            __llvm_profile_write_file();
        }
    }
    std::process::exit(code)
}

/// When the running process PID started (Windows: its creation time; elsewhere the start `/proc` gives), or `None` once no such
/// process runs, or where this system cannot tell. A PID is reused; a PID with its start names one process.
#[must_use]
pub fn started(pid: u32) -> Option<u64> {
    imp::started(pid)
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject};

    const SYNCHRONIZE: u32 = 0x0010_0000;

    pub(super) fn started(pid: u32) -> Option<u64> {
        // SAFETY: OpenProcess takes no pointers; a handle it returns is closed below and used only until then.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: HANDLE is the process handle opened above with the rights both calls need, closed once after them; the
        // FILETIME pointers are to locals.
        let running = unsafe {
            let alive = WaitForSingleObject(handle, 0) == WAIT_TIMEOUT;
            let timed = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) != 0;
            CloseHandle(handle);
            alive && timed
        };
        running.then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn started(pid: u32) -> Option<u64> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // the fields after the name, which is in parentheses and may hold spaces: state first, the start 20th
        let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
        if fields.next()? == "Z" {
            return None;
        }
        fields.nth(18)?.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_process_is_named_by_its_start_while_it_runs() {
        let me = super::started(std::process::id()).expect("this process runs");
        assert_eq!(super::started(std::process::id()), Some(me));
        let mut child = std::process::Command::new(if cfg!(windows) { "cmd" } else { "true" })
            .args(if cfg!(windows) { &["/c", "exit"][..] } else { &[][..] })
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert_eq!(super::started(pid), None, "an ended process has no start");
    }
}
