//! Ending the process.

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
