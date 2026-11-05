//! A small Rust target the live tests drive. Modes (first argument):
//!   info              print the RVA and first bytes of `fx_hit` and the RVA of the data cell
//!   churn N           N short-lived threads, each calling `fx_hit` three times (thread-exit ring reuse)
//!   pause             call `fx_hit(7)` once on the main thread (breakpoint tests)
//!   watch [LINGER_MS]  print ADDR, wait, write the cell five times, then once from a late thread; linger (default 50 ms) before exiting
//!   hits N FILE       wait until FILE exists, call `fx_hit` N times (5 ms apart), then stay alive (capture-window tests)
//!   loadlib [LINGER_MS]  load winmm.dll, free it again, linger (default 600 ms): module notification tests
//!   write             print ADDR, wait until the cell reads 0x3333 (compare-and-swap write tests)
//!   patched FILE      detour `fx_spare` with `jmp rel32` to `fx_hit` (as another tool would), print PATCHED, wait until FILE exists,
//!                     call `fx_spare` three times (5 ms apart, arguments 0..2), stay alive (live-patch tests)
//!   env FILE          write `cwd|RRE_PROOF|HYDRALYSIS_TARGET_ENV_RESTORE|PYTHONPATH|TEMP` to FILE, stay alive (spawn cwd/env tests)
//!   calls N           N calls of `fx_hit` with 0..N on this thread, every answer checked; DONE, or exit 3
//!   spin THREADS N FILE  wait until FILE exists, then THREADS threads each call `fx_hit` N times and check every answer; DONE, or exit 3
//!   inflight GO STOP  wait until GO exists, then loop over `fx_slow` (20 ms inside) until STOP exists; print IN at the first call, DONE after
//!   bench N FILE      wait until FILE exists, then time N calls of `fx_hit`: print NS=<nanoseconds per call>
//! 64-bit only:
//!   tails N           N rounds of a call through a thunk, through a tail call and direct, each answer checked; DONE, or exit 3
//! 32-bit only, the calling conventions and the prologues a hook has to handle (`x86`):
//!   conv N            N rounds of a call by every convention, each answer checked; DONE, or exit 3
//!   prologues N       N rounds of a call of every prologue kind, each answer checked; DONE, or exit 3
//!   frames N          N rounds of nested calls through frames with and without a frame pointer; DONE
//!   writefile         DONE, written with `WriteFile` itself (the standard library goes around it, to `NtWriteFile`)
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The body of `fx_hit`: one multiplier for a word of either width.
const MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;

const fn fx_answer(x: usize) -> usize {
    x.wrapping_mul(MULTIPLIER as usize).rotate_left(13) ^ x
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "system" fn fx_hit(x: usize) -> usize {
    std::hint::black_box(fx_answer(x))
}

/// A call that takes a while: a hook is taken away with this on the stack.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "system" fn fx_slow(x: usize) -> usize {
    std::thread::sleep(Duration::from_millis(20));
    std::hint::black_box(x.wrapping_add(1))
}

/// Calling conventions, and code whose first bytes are exactly what a test needs. The Rust functions are what a compiler makes of each
/// convention; the assembly is a prologue no compiler can be relied on to produce.
#[cfg(target_arch = "x86")]
mod x86 {
    use std::hint::black_box;

    #[unsafe(no_mangle)]
    #[inline(never)]
    pub extern "cdecl" fn fx_cdecl(a: u32, b: u32, c: u32) -> u32 {
        black_box(a.wrapping_mul(3) ^ b.wrapping_mul(5) ^ c.wrapping_mul(7))
    }

    #[unsafe(no_mangle)]
    #[inline(never)]
    pub extern "stdcall" fn fx_stdcall(a: u32, b: u32, c: u32) -> u32 {
        black_box(a.wrapping_mul(11) ^ b.wrapping_mul(13) ^ c.wrapping_mul(17))
    }

    #[unsafe(no_mangle)]
    #[inline(never)]
    pub extern "thiscall" fn fx_thiscall(this: u32, a: u32, b: u32) -> u32 {
        black_box(this.wrapping_mul(19) ^ a.wrapping_mul(23) ^ b.wrapping_mul(29))
    }

    #[unsafe(no_mangle)]
    #[inline(never)]
    pub extern "fastcall" fn fx_fastcall(a: u32, b: u32, c: u32, d: u32) -> u32 {
        black_box(a.wrapping_mul(31) ^ b.wrapping_mul(37) ^ c.wrapping_mul(41) ^ d.wrapping_mul(43))
    }

    /// Sixteen words passed by value on the stack.
    #[repr(C)]
    pub struct Sixteen([u32; 16]);

    /// A callee that removes much more than it takes: `ret 0x40`, with arguments only some of which a reader looks at.
    #[unsafe(no_mangle)]
    #[inline(never)]
    pub extern "stdcall" fn fx_stdcall_big(a: Sixteen) -> u32 {
        black_box(a.0.iter().fold(0u32, |sum, x| sum.wrapping_add(*x)))
    }

    core::arch::global_asm!(
        ".text",
        // mov eax, [esp + 4]; ret: the whole function is the five bytes, followed by padding.
        ".p2align 4, 0xCC",
        ".globl _fxa_short5",
        "_fxa_short5:",
        "mov eax, dword ptr [esp + 4]",
        "ret",
        // xor eax, eax; ret: shorter than the jump, with padding to take it.
        ".p2align 4, 0xCC",
        ".globl _fxa_ret3",
        "_fxa_ret3:",
        "xor eax, eax",
        "ret",
        // A thunk: the prologue is one relative jump.
        ".p2align 4, 0xCC",
        ".globl _fxa_jmp5",
        "_fxa_jmp5:",
        ".byte 0xE9",
        ".long _fxa_target - (. + 4)",
        // A short relative jump over padding.
        ".p2align 4, 0xCC",
        ".globl _fxa_jmp2",
        "_fxa_jmp2:",
        ".byte 0xEB, 0x06",
        ".byte 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC",
        "mov eax, dword ptr [esp + 4]",
        "add eax, 2",
        "ret",
        // A conditional branch in the first bytes: the stub has to reach both of its ends.
        ".p2align 4, 0xCC",
        ".globl _fxa_jcc",
        "_fxa_jcc:",
        "mov eax, dword ptr [esp + 4]",
        "test eax, eax",
        "jz 3f",
        "add eax, 100",
        "ret",
        ".byte 0xCC",
        "3:",
        "mov eax, 55",
        "ret",
        // A conditional branch as the very first instruction after a two-byte test.
        ".p2align 4, 0xCC",
        ".globl _fxa_jcc_first",
        "_fxa_jcc_first:",
        "test ecx, ecx",
        "jz 4f",
        "mov eax, 1",
        "ret",
        "4:",
        "mov eax, 2",
        "ret",
        // The hotpatch prologue of a system DLL.
        ".p2align 4, 0xCC",
        ".globl _fxa_hot",
        "_fxa_hot:",
        ".byte 0x8B, 0xFF",
        "push ebp",
        "mov ebp, esp",
        "mov eax, dword ptr [ebp + 8]",
        "add eax, 3",
        "pop ebp",
        "ret",
        // The jump target of the thunk above.
        ".p2align 4, 0xCC",
        ".globl _fxa_target",
        "_fxa_target:",
        "mov eax, dword ptr [esp + 4]",
        "add eax, 1",
        "ret",
        // A short function with another one right behind it: a hook here would overwrite the second.
        ".p2align 4, 0xCC",
        ".globl _fxa_tight",
        "_fxa_tight:",
        "xor eax, eax",
        "ret",
        ".globl _fxa_tight_next",
        "_fxa_tight_next:",
        "mov eax, 7",
        "ret",
        // A loop whose head is inside the first five bytes.
        ".p2align 4, 0xCC",
        ".globl _fxa_backedge",
        "_fxa_backedge:",
        "xor eax, eax",
        "2:",
        "inc eax",
        "cmp eax, 3",
        "jne 2b",
        "ret",
        // A call as the first instruction.
        ".p2align 4, 0xCC",
        ".globl _fxa_calls",
        "_fxa_calls:",
        "call _fxa_ret3",
        "ret",
        // Frames for the stack walk: outer (frame) -> middle (frame) -> leaf, and frameless -> leaf.
        ".p2align 4, 0xCC",
        ".globl _fxa_leaf",
        "_fxa_leaf:",
        "push ebp",
        "mov ebp, esp",
        "mov eax, dword ptr [ebp + 8]",
        "add eax, 9",
        "pop ebp",
        "ret",
        ".p2align 4, 0xCC",
        ".globl _fxa_middle",
        "_fxa_middle:",
        "push ebp",
        "mov ebp, esp",
        "push dword ptr [ebp + 8]",
        "call _fxa_leaf",
        ".globl _fxa_middle_ret",
        "_fxa_middle_ret:",
        "add esp, 4",
        "pop ebp",
        "ret",
        ".p2align 4, 0xCC",
        ".globl _fxa_outer",
        "_fxa_outer:",
        "push ebp",
        "mov ebp, esp",
        "push dword ptr [ebp + 8]",
        "call _fxa_middle",
        ".globl _fxa_outer_ret",
        "_fxa_outer_ret:",
        "add esp, 4",
        "pop ebp",
        "ret",
        // No frame: ebp still holds the caller's frame, this function's own return address is on the stack and in no frame.
        ".p2align 4, 0xCC",
        ".globl _fxa_frameless",
        "_fxa_frameless:",
        "push dword ptr [esp + 4]",
        "call _fxa_leaf",
        ".globl _fxa_frameless_ret",
        "_fxa_frameless_ret:",
        "add esp, 4",
        "ret",
        ".p2align 4, 0xCC",
        ".globl _fxa_above_frameless",
        "_fxa_above_frameless:",
        "push ebp",
        "mov ebp, esp",
        "push dword ptr [ebp + 8]",
        "call _fxa_frameless",
        ".globl _fxa_above_frameless_ret",
        "_fxa_above_frameless_ret:",
        "add esp, 4",
        "pop ebp",
        "ret",
        ".p2align 4, 0xCC",
    );

    unsafe extern "C" {
        pub fn fxa_short5(x: u32) -> u32;
        pub fn fxa_ret3() -> u32;
        pub fn fxa_jmp5(x: u32) -> u32;
        pub fn fxa_jmp2(x: u32) -> u32;
        pub fn fxa_jcc(x: u32) -> u32;
        pub fn fxa_hot(x: u32) -> u32;
        pub fn fxa_target(x: u32) -> u32;
        pub fn fxa_tight() -> u32;
        pub fn fxa_tight_next() -> u32;
        pub fn fxa_backedge() -> u32;
        pub fn fxa_calls() -> u32;
        pub fn fxa_leaf(x: u32) -> u32;
        pub fn fxa_middle(x: u32) -> u32;
        pub fn fxa_outer(x: u32) -> u32;
        pub fn fxa_frameless(x: u32) -> u32;
        pub fn fxa_above_frameless(x: u32) -> u32;
        pub fn fxa_jcc_first();
        pub fn fxa_middle_ret();
        pub fn fxa_outer_ret();
        pub fn fxa_frameless_ret();
        pub fn fxa_above_frameless_ret();
    }

    /// Every function above by name, for `info`.
    pub fn table() -> Vec<(&'static str, usize)> {
        vec![
            ("CDECL", fx_cdecl as *const () as usize),
            ("STDCALL", fx_stdcall as *const () as usize),
            ("THISCALL", fx_thiscall as *const () as usize),
            ("FASTCALL", fx_fastcall as *const () as usize),
            ("STDBIG", fx_stdcall_big as *const () as usize),
            ("SHORT5", fxa_short5 as *const () as usize),
            ("RET3", fxa_ret3 as *const () as usize),
            ("JMP5", fxa_jmp5 as *const () as usize),
            ("JMP2", fxa_jmp2 as *const () as usize),
            ("JCC", fxa_jcc as *const () as usize),
            ("JCCFIRST", fxa_jcc_first as *const () as usize),
            ("HOT", fxa_hot as *const () as usize),
            ("TARGET", fxa_target as *const () as usize),
            ("TIGHT", fxa_tight as *const () as usize),
            ("TIGHTNEXT", fxa_tight_next as *const () as usize),
            ("BACKEDGE", fxa_backedge as *const () as usize),
            ("CALLS", fxa_calls as *const () as usize),
            ("LEAF", fxa_leaf as *const () as usize),
            ("MIDDLE", fxa_middle as *const () as usize),
            ("OUTER", fxa_outer as *const () as usize),
            ("FRAMELESS", fxa_frameless as *const () as usize),
            ("ABOVEFRAMELESS", fxa_above_frameless as *const () as usize),
            ("MIDDLERET", fxa_middle_ret as *const () as usize),
            ("OUTERRET", fxa_outer_ret as *const () as usize),
            ("FRAMELESSRET", fxa_frameless_ret as *const () as usize),
            ("ABOVEFRAMELESSRET", fxa_above_frameless_ret as *const () as usize),
        ]
    }

    fn check(what: &str, got: u32, want: u32) {
        if got != want {
            eprintln!("{what}: got {got:#x}, want {want:#x}");
            std::process::exit(3);
        }
    }

    pub fn conv(rounds: u32) {
        for i in 0..rounds {
            let (a, b, c, d) = (i, i ^ 0x1111, i ^ 0x2222, i ^ 0x3333);
            check("cdecl", fx_cdecl(a, b, c), a.wrapping_mul(3) ^ b.wrapping_mul(5) ^ c.wrapping_mul(7));
            check("stdcall", fx_stdcall(a, b, c), a.wrapping_mul(11) ^ b.wrapping_mul(13) ^ c.wrapping_mul(17));
            check("thiscall", fx_thiscall(a, b, c), a.wrapping_mul(19) ^ b.wrapping_mul(23) ^ c.wrapping_mul(29));
            check("fastcall", fx_fastcall(a, b, c, d), a.wrapping_mul(31) ^ b.wrapping_mul(37) ^ c.wrapping_mul(41) ^ d.wrapping_mul(43));
            let big = Sixteen([i; 16]);
            check("stdcall big", fx_stdcall_big(big), i.wrapping_mul(16));
        }
    }

    pub fn prologues(rounds: u32) {
        for i in 0..rounds {
            let x = i.wrapping_add(1);
            // SAFETY: these functions take a word on the stack (or nothing) and only compute from it.
            unsafe {
                check("short5", fxa_short5(x), x);
                check("ret3", fxa_ret3(), 0);
                check("jmp5", fxa_jmp5(x), x + 1);
                check("jmp2", fxa_jmp2(x), x + 2);
                check("jcc taken", fxa_jcc(0), 55);
                check("jcc not taken", fxa_jcc(x), x + 100);
                check("hot", fxa_hot(x), x + 3);
                check("target", fxa_target(x), x + 1);
                check("tight", fxa_tight(), 0);
                check("tight next", fxa_tight_next(), 7);
                check("backedge", fxa_backedge(), 3);
                check("calls", fxa_calls(), 0);
            }
        }
    }

    pub fn write_file() {
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_OUTPUT_HANDLE};
        let line = b"DONE\n";
        let mut written = 0u32;
        // SAFETY: the buffer and the out-parameter outlive the call; a redirected stdout is an ordinary synchronous handle.
        let ok =
            unsafe { WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line.as_ptr(), line.len() as u32, &mut written, std::ptr::null_mut()) };
        assert!(ok != 0 && written == line.len() as u32, "WriteFile: {ok}, {written} bytes");
    }

    pub fn frames(rounds: u32) {
        for i in 0..rounds {
            // SAFETY: these functions take a word on the stack and only compute from it.
            unsafe {
                check("outer", fxa_outer(i), i + 9);
                check("above frameless", fxa_above_frameless(i), i + 9);
            }
        }
    }
}

/// Tail calls on x64: the jump leaves the return address where the caller put it, so the function jumped to has the same return slot.
#[cfg(target_arch = "x86_64")]
mod x64 {
    core::arch::global_asm!(
        ".text",
        ".p2align 4, 0xCC",
        ".globl fxa_target",
        "fxa_target:",
        "mov eax, ecx",
        "add eax, 1",
        "ret",
        // A thunk: the whole function is the jump.
        ".p2align 4, 0xCC",
        ".globl fxa_thunk",
        "fxa_thunk:",
        ".byte 0xE9",
        ".long fxa_target - (. + 4)",
        // What an optimizer makes of `return target(x)` under a frame: the frame is gone again before the jump.
        ".p2align 4, 0xCC",
        ".globl fxa_tail",
        "fxa_tail:",
        "sub rsp, 40",
        "mov eax, ecx",
        "add rsp, 40",
        ".byte 0xE9",
        ".long fxa_target - (. + 4)",
        ".p2align 4, 0xCC",
    );

    unsafe extern "C" {
        pub fn fxa_target(x: u32) -> u32;
        pub fn fxa_thunk(x: u32) -> u32;
        pub fn fxa_tail(x: u32) -> u32;
    }

    pub fn table() -> Vec<(&'static str, usize)> {
        vec![
            ("TARGET", fxa_target as *const () as usize),
            ("THUNK", fxa_thunk as *const () as usize),
            ("TAIL", fxa_tail as *const () as usize),
        ]
    }

    /// N rounds of a call through the thunk, through the tail call and direct, each answer checked: exit 3 on a wrong one.
    pub fn tails(rounds: u32) {
        for i in 0..rounds {
            // SAFETY: these functions take one word in `ecx` and only compute from it.
            let answers = unsafe { [fxa_thunk(i), fxa_tail(i), fxa_target(i)] };
            if answers != [i + 1; 3] {
                eprintln!("round {i}: {answers:?}");
                std::process::exit(3);
            }
        }
    }
}

/// A function nobody calls: `patched` mode writes a detour over its first bytes. No call, no stack frame in its first 5 bytes.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "system" fn fx_spare(x: u64) -> u64 {
    std::hint::black_box(x.wrapping_add(0x1234_5678_9ABC_DEF1).rotate_right(7) ^ 0x55)
}

/// Overwrite the start of `fx_spare` with `jmp rel32` to `fx_hit`.
fn detour_spare() {
    use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, VirtualProtect};
    let spare = fx_spare as *const () as usize;
    let rel = (fx_hit as *const () as usize).wrapping_sub(spare + 5) as u32;
    let mut old = 0;
    // SAFETY: `spare` is the start of a function in this image; 5 bytes are made writable, written once, and restored.
    unsafe {
        assert!(VirtualProtect(spare as *const _, 5, PAGE_EXECUTE_READWRITE, &mut old) != 0, "VirtualProtect failed");
        let code = spare as *mut u8;
        code.write(0xE9);
        (code.add(1) as *mut u32).write_unaligned(rel);
        VirtualProtect(spare as *const _, 5, old, &mut old);
    }
}

fn hex_at(function: usize, count: usize) -> String {
    // SAFETY: reads `count` bytes of code of a function in this image.
    (0..count).map(|i| format!("{:02x}", unsafe { *(function as *const u8).add(i) })).collect()
}

static CELL: AtomicU64 = AtomicU64::new(0x1111);

fn base() -> usize {
    unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(core::ptr::null()) as usize }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("info");
    match mode {
        "info" => {
            let f = fx_hit as *const () as usize;
            let bytes: Vec<String> = (0..32).map(|i| format!("{:02x}", unsafe { *(f as *const u8).add(i) })).collect();
            let spare = fx_spare as *const () as usize;
            println!(
                "RVA={:x} BYTES={} CELL={:x} SPARE={:x} SPAREBYTES={} SLOW={:x}",
                f - base(),
                bytes.join(""),
                &CELL as *const AtomicU64 as usize - base(),
                spare - base(),
                hex_at(spare, 16),
                fx_slow as *const () as usize - base()
            );
            #[cfg(target_arch = "x86")]
            for (name, address) in x86::table() {
                println!("{name}={:x}", address - base());
            }
            #[cfg(target_arch = "x86_64")]
            for (name, address) in x64::table() {
                println!("{name}={:x}", address - base());
            }
        }
        "churn" => {
            let n: usize = args[2].parse().unwrap();
            for i in 0..n {
                std::thread::spawn(move || {
                    for k in 0..3 {
                        fx_hit(i * 3 + k);
                    }
                })
                .join()
                .unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
            println!("DONE");
        }
        "pause" => {
            fx_hit(7);
            println!("AFTER");
        }
        "hits" => {
            let n: usize = args[2].parse().unwrap();
            let gate = std::path::Path::new(&args[3]);
            while !gate.exists() {
                std::thread::sleep(Duration::from_millis(5));
            }
            for i in 0..n {
                fx_hit(i);
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_secs(120));
        }
        "loadlib" => {
            use windows_sys::Win32::Foundation::FreeLibrary;
            use windows_sys::Win32::System::LibraryLoader::LoadLibraryA;
            std::thread::sleep(Duration::from_millis(400));
            let module = unsafe { LoadLibraryA(c"winmm.dll".as_ptr().cast()) };
            std::thread::sleep(Duration::from_millis(100));
            if !module.is_null() {
                unsafe { FreeLibrary(module) };
            }
            let linger: u64 = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(600);
            std::thread::sleep(Duration::from_millis(linger));
            println!("DONE");
        }
        "watch" => {
            println!("ADDR={:x}", &CELL as *const AtomicU64 as usize);
            std::thread::sleep(Duration::from_millis(600));
            for v in 1..=5u64 {
                CELL.store(v, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(400));
                CELL.store(99, Ordering::SeqCst);
            })
            .join()
            .unwrap();
            let linger: u64 = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(50);
            std::thread::sleep(Duration::from_millis(linger));
            println!("DONE");
        }
        "write" => {
            println!("ADDR={:x} BASE={:x}", &CELL as *const AtomicU64 as usize, base());
            for _ in 0..20_000 {
                if CELL.load(Ordering::SeqCst) == 0x3333 {
                    println!("SAW");
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            println!("TIMEOUT");
            std::process::exit(2);
        }
        "patched" => {
            detour_spare();
            println!("PATCHED BYTES={}", hex_at(fx_spare as *const () as usize, 16));
            let gate = std::path::Path::new(&args[2]);
            while !gate.exists() {
                std::thread::sleep(Duration::from_millis(5));
            }
            for i in 0..3 {
                fx_spare(i);
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_secs(120));
        }
        "calls" => {
            let n: usize = args[2].parse().unwrap();
            for i in 0..n {
                if fx_hit(i) != fx_answer(i) {
                    eprintln!("call {i}: a wrong answer");
                    std::process::exit(3);
                }
            }
            println!("DONE");
        }
        "spin" => {
            let (threads, n): (usize, usize) = (args[2].parse().unwrap(), args[3].parse().unwrap());
            let gate = std::path::Path::new(&args[4]);
            while !gate.exists() {
                std::thread::sleep(Duration::from_millis(1));
            }
            let workers: Vec<_> = (0..threads)
                .map(|t| {
                    std::thread::spawn(move || {
                        for i in 0..n {
                            let x = i.wrapping_mul(t + 1);
                            if fx_hit(x) != fx_answer(x) {
                                eprintln!("thread {t} call {i}: a wrong answer");
                                std::process::exit(3);
                            }
                        }
                    })
                })
                .collect();
            for worker in workers {
                worker.join().unwrap();
            }
            println!("DONE");
        }
        "inflight" => {
            let (go, stop) = (std::path::Path::new(&args[2]), std::path::Path::new(&args[3]));
            while !go.exists() {
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut said = false;
            let mut i = 0usize;
            while !stop.exists() {
                if fx_slow(i) != i.wrapping_add(1) {
                    eprintln!("call {i}: a wrong answer");
                    std::process::exit(3);
                }
                i += 1;
                if !said {
                    said = true;
                    println!("IN");
                }
            }
            println!("DONE");
        }
        "bench" => {
            let n: usize = args[2].parse().unwrap();
            let gate = std::path::Path::new(&args[3]);
            while !gate.exists() {
                std::thread::sleep(Duration::from_millis(1));
            }
            let started = std::time::Instant::now();
            for i in 0..n {
                fx_hit(i);
            }
            println!("NS={:.2}", started.elapsed().as_nanos() as f64 / n as f64);
        }
        #[cfg(target_arch = "x86_64")]
        "tails" => {
            x64::tails(args[2].parse().unwrap());
            println!("DONE");
        }
        #[cfg(target_arch = "x86")]
        "writefile" => x86::write_file(),
        #[cfg(target_arch = "x86")]
        "conv" => {
            x86::conv(args[2].parse().unwrap());
            println!("DONE");
        }
        #[cfg(target_arch = "x86")]
        "prologues" => {
            x86::prologues(args[2].parse().unwrap());
            println!("DONE");
        }
        #[cfg(target_arch = "x86")]
        "frames" => {
            x86::frames(args[2].parse().unwrap());
            println!("DONE");
        }
        "env" => {
            let var = |name: &str| std::env::var(name).unwrap_or_else(|_| "none".into());
            let cwd = std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default();
            let line = [cwd, var("RRE_PROOF"), var("HYDRALYSIS_TARGET_ENV_RESTORE"), var("PYTHONPATH"), var("TEMP")].join("|");
            std::fs::write(&args[2], line).expect("write the proof file");
            std::thread::sleep(Duration::from_secs(120));
        }
        other => {
            eprintln!("unknown mode {other}");
            std::process::exit(64);
        }
    }
}
