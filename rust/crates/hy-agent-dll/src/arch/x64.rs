//! x86-64: a 5-byte `jmp rel32` at the site into a per-site stub near it that saves the argument registers, calls `on_hit`,
//! restores, runs the relocated stolen prologue and jumps back. Arguments are read by the Windows x64 convention; the stack is
//! walked with the unwind tables.
use crate::hook::{self, Hook, Prepared, enc};
use crate::ring::{self, Entry, Shadow};
use core::sync::atomic::Ordering;
use hy_agent_proto as p;
use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction};
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Memory::*;

/// Capacity of a record's argument words.
pub const ARG_WORDS: usize = p::MAX_ARGS;
/// `CONTEXT_CONTROL` for `GetThreadContext`.
pub const CONTEXT_CONTROL: CONTEXT_FLAGS = 0x0010_0001;

#[inline(always)]
pub fn teb_tid() -> u32 {
    let v: usize;
    unsafe {
        core::arch::asm!("mov {}, gs:[0x48]", out(reg) v, options(nostack, readonly, preserves_flags));
    }
    v as u32
}

#[inline(always)]
pub fn teb_last_error() -> u32 {
    let v: u32;
    unsafe {
        core::arch::asm!("mov {:e}, gs:[0x68]", out(reg) v, options(nostack, readonly, preserves_flags));
    }
    v
}

/// The thread's TLS slot `idx` (< 64) read straight from the TEB.
#[inline(always)]
pub unsafe fn tls_slot(idx: u32) -> usize {
    let v: usize;
    unsafe {
        core::arch::asm!("mov {}, gs:[{} * 8 + 0x1480]", out(reg) v, in(reg) idx as usize, options(nostack, readonly, preserves_flags));
    }
    v
}

#[inline(always)]
pub fn rdtsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

pub fn invariant_tsc() -> bool {
    core::arch::x86_64::__cpuid(0x8000_0007).edx & (1 << 8) != 0
}

/// The session tag from the `hy_agent_init` parameter: on x64 the 64-bit tag is the parameter itself.
pub unsafe fn session_tag(param: *mut core::ffi::c_void) -> u64 {
    param as usize as u64
}

/// The program counter of a thread's context.
pub fn context_pc(context: &CONTEXT) -> u64 {
    context.Rip
}

/// `(pc, dr6)` of an exception's context.
pub unsafe fn exception_debug_state(context: *const CONTEXT) -> (u64, u64) {
    unsafe { ((*context).Rip, (*context).Dr6) }
}

pub unsafe fn clear_dr6(context: *mut CONTEXT) {
    unsafe { (*context).Dr6 = 0 };
}

/// The word of the stub frame holding the return address.
#[inline(always)]
pub unsafe fn return_slot(fr: *const usize) -> *mut usize {
    unsafe { fr.add(8) as *mut usize }
}

/// The calling convention a site's arguments are read by: x64 has one.
#[inline(always)]
pub unsafe fn convention(_cfg: *const u8) -> u32 {
    p::CONV_NATIVE
}

/// Argument `i` of a hit: rcx rdx r8 r9, then the stack past the shadow space.
#[inline(always)]
pub unsafe fn arg(fr: *const usize, i: usize, _convention: u32) -> u64 {
    unsafe { if i < 4 { *fr.add(5 - i) as u64 } else { *fr.add(9 + i) as u64 } }
}

/// Words a record carries after its arguments: none on x64.
#[inline(always)]
pub unsafe fn extra_words(_fr: *const usize, _flags: u32, _out: *mut u64) -> usize {
    0
}

/// Entries whose frame was unwound without returning (exception, longjmp) are stale. Returns the return address the new entry
/// keeps, which on x64 is the one on the stack.
///
/// Except after a tail call (`jmp` from one hooked function to another, a thunk over its target): it arrives with the same slot, which
/// already holds the return stub. Kept as it is, the stub would return to itself with no entry left and the agent's `ud2` would end the target.
/// The real address is the outer entry's, and that entry cannot get its own return any more.
#[inline(always)]
pub unsafe fn pop_stale(s: &mut Shadow, slot: *mut usize, ring: *mut u8) -> usize {
    unsafe {
        let mut kept = *slot;
        while s.depth > 0 && s.ents[s.depth - 1].slot <= slot as usize {
            let top = &s.ents[s.depth - 1];
            if top.slot == slot as usize && kept == hook::RET_STUB.load(Ordering::Relaxed) {
                kept = top.ret_addr as usize;
            }
            s.depth -= 1;
            ring::bump32(ring, p::R_UNRETURNED);
        }
        kept
    }
}

/// One 8-byte store to `addr` that need not be 8-byte aligned. No `&AtomicU64` is formed (a reference to a misaligned
/// atomic is undefined behaviour); a plain `mov` inside one cache line is a single atomic store on x86-64.
///
/// # Safety
/// `addr..addr + 8` must be writable and lie within one 64-byte cache line.
pub(crate) unsafe fn store_qword(addr: usize, value: u64) {
    // SAFETY: the caller guarantees the range is writable; `mov` has no other requirements.
    unsafe {
        core::arch::asm!("mov qword ptr [{0}], {1}", in(reg) addr, in(reg) value, options(nostack, preserves_flags));
    }
}

fn alloc_near(site: usize, size: usize) -> Option<usize> {
    let lo = site.saturating_sub(0x6000_0000) & !0xFFFF;
    let hi = site + 0x6000_0000;
    let mut a = site & !0xFFFF;
    // Search outward from the site: nearest free region first.
    let mut step = 0usize;
    while step < 0x6000_0000 {
        for cand in [a.wrapping_sub(step), a + step] {
            if cand < lo || cand > hi {
                continue;
            }
            let ptr = unsafe { VirtualAlloc(cand as *const _, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE) };
            if !ptr.is_null() {
                return Some(ptr as usize);
            }
        }
        step += 0x10000;
        a = site & !0xFFFF;
    }
    None
}

/// Decode, relocate and assemble the stub for `addr`. Does not touch the site.
pub unsafe fn prepare(site: u16, cfg: *mut u8, addr: usize) -> Result<Prepared, u32> {
    unsafe {
        let flags = (cfg.add(p::S_FLAGS) as *const u32).read_unaligned();
        let code = core::slice::from_raw_parts(addr as *const u8, 32);
        let mut dec = Decoder::with_ip(64, code, addr as u64, DecoderOptions::NONE);
        let mut stolen: Vec<Instruction> = Vec::new();
        let mut len = 0usize;
        while len < 5 {
            let i = dec.decode();
            if i.is_invalid() {
                return Err(p::ERR_DECODE);
            }
            len += i.len();
            stolen.push(i);
        }
        for i in &stolen {
            if matches!(i.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) {
                let t = i.near_branch_target() as usize;
                if t > addr && t < addr + len {
                    return Err(p::ERR_DECODE);
                }
            }
        }
        let mem = alloc_near(addr, 4096).ok_or(p::ERR_NO_STUB_ROOM)?;
        let hook = Box::leak(Box::new(Hook { site, cfg, addr })) as *const Hook as u64;
        let stack = flags & p::F_STACK != 0;
        let extra: i32 = if stack { 64 } else { 0 };

        let tls = ring::TLS_IDX.load(Ordering::Relaxed);
        let mut a = enc(CodeAssembler::new(64))?;
        let mut tail = a.create_label();
        let mut main_counted = a.create_label();
        let mut main_plain = a.create_label();
        if tls < 64 {
            // Inline gate (no call, no xmm save): count the hit in this thread's ring and skip it when the sampling
            // policy says so. Only a kept hit, or a thread with no ring yet, takes the full path below.
            let ctr = (p::RING_CTR + site as usize * p::CTR_SIZE) as i32;
            let mut keep = a.create_label();
            let mut slow = a.create_label();
            enc(a.pushfq())?;
            enc(a.push(r10))?;
            enc(a.push(r11))?;
            enc(a.mov(r10, qword_ptr(0x1480u64 + 8 * tls as u64).gs()))?;
            enc(a.test(r10, r10))?;
            enc(a.jz(slow))?;
            enc(a.inc(qword_ptr(r10 + ctr)))?;
            enc(a.mov(r11, qword_ptr(r10 + ctr + 16)))?;
            enc(a.test(r11, r11))?;
            enc(a.jz(keep))?;
            enc(a.dec(r11))?;
            enc(a.mov(qword_ptr(r10 + ctr + 16), r11))?;
            enc(a.pop(r11))?;
            enc(a.pop(r10))?;
            enc(a.popfq())?;
            enc(a.jmp(tail))?;
            enc(a.set_label(&mut keep))?;
            enc(a.pop(r11))?;
            enc(a.pop(r10))?;
            enc(a.popfq())?;
            enc(a.jmp(main_counted))?;
            enc(a.set_label(&mut slow))?;
            enc(a.pop(r11))?;
            enc(a.pop(r10))?;
            enc(a.popfq())?;
        } else {
            enc(a.jmp(main_plain))?;
        }
        enc(a.set_label(&mut main_plain))?;
        emit_main(&mut a, hook, stack, extra, false)?;
        enc(a.jmp(tail))?;
        enc(a.set_label(&mut main_counted))?;
        emit_main(&mut a, hook, stack, extra, true)?;
        enc(a.set_label(&mut tail))?;
        for i in stolen {
            enc(a.add_instruction(i))?;
        }
        enc(a.jmp((addr + len) as u64))?;
        let code = enc(a.assemble(mem as u64))?;
        core::ptr::copy_nonoverlapping(code.as_ptr(), mem as *mut u8, code.len());
        FlushInstructionCache(-1isize as _, mem as *const _, code.len());

        let rel = i32::try_from(mem as i64 - (addr as i64 + 5)).map_err(|_| p::ERR_NO_STUB_ROOM)?;
        let mut orig = [0u8; 16];
        core::ptr::copy_nonoverlapping(addr as *const u8, orig.as_mut_ptr(), 16);
        Ok(hook::patch_from(addr, len, orig, rel))
    }
}

/// The full save / call / restore sequence. `counted`: the inline gate already counted the hit and decided to keep it.
fn emit_main(a: &mut CodeAssembler, hook: u64, stack: bool, extra: i32, counted: bool) -> Result<(), u32> {
    enc(a.pushfq())?;
    for r in [rax, rcx, rdx, r8, r9, r10, r11] {
        enc(a.push(r))?;
    }
    if stack {
        for r in [rbx, rbp, rsi, rdi, r12, r13, r14, r15] {
            enc(a.push(r))?;
        }
    }
    enc(a.sub(rsp, 104))?;
    let xs = [xmm0, xmm1, xmm2, xmm3];
    for (n, x) in xs.iter().enumerate() {
        enc(a.movups(xmmword_ptr(rsp + 40 + 16 * n as i32), *x))?;
    }
    enc(a.mov(rcx, hook))?;
    enc(a.lea(rdx, qword_ptr(rsp + 104 + extra)))?;
    if stack {
        enc(a.lea(r8, qword_ptr(rsp + 104)))?;
    } else {
        enc(a.xor(r8d, r8d))?;
    }
    enc(a.mov(r9d, u32::from(counted)))?;
    enc(a.mov(rax, hook::on_hit as *const () as usize as u64))?;
    enc(a.call(rax))?;
    for (n, x) in xs.iter().enumerate() {
        enc(a.movups(*x, xmmword_ptr(rsp + 40 + 16 * n as i32)))?;
    }
    enc(a.add(rsp, 104))?;
    if stack {
        for r in [r15, r14, r13, r12, rdi, rsi, rbp, rbx] {
            enc(a.pop(r))?;
        }
    }
    for r in [r11, r10, r9, r8, rdx, rcx, rax] {
        enc(a.pop(r))?;
    }
    enc(a.popfq())?;
    Ok(())
}

pub unsafe fn make_return_stub() -> Result<usize, u32> {
    unsafe {
        let mut a = enc(CodeAssembler::new(64))?;
        enc(a.sub(rsp, 8))?;
        enc(a.push(rax))?;
        enc(a.push(rdx))?;
        enc(a.sub(rsp, 56))?;
        enc(a.movups(xmmword_ptr(rsp + 32), xmm0))?;
        enc(a.lea(rcx, qword_ptr(rsp + 56)))?;
        enc(a.mov(rax, on_return as *const () as usize as u64))?;
        enc(a.call(rax))?;
        enc(a.movups(xmm0, xmmword_ptr(rsp + 32)))?;
        enc(a.add(rsp, 56))?;
        enc(a.pop(rdx))?;
        enc(a.pop(rax))?;
        enc(a.ret())?;
        let mem = VirtualAlloc(core::ptr::null(), 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE) as usize;
        if mem == 0 {
            return Err(p::ERR_NO_STUB_ROOM);
        }
        let bytes = enc(a.assemble(mem as u64))?;
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), mem as *mut u8, bytes.len());
        FlushInstructionCache(-1isize as _, mem as *const _, bytes.len());
        Ok(mem)
    }
}

/// Collect up to `depth` return addresses starting with the one at `slot` (the hooked function's caller).
pub unsafe fn walk(
    site_addr: usize,
    slot: *mut usize,
    _fr: *const usize,
    saved: *const usize,
    _flags: u32,
    depth: usize,
    out: *mut u64,
) -> usize {
    unsafe {
        #[repr(C, align(16))]
        struct Ctx(CONTEXT);
        let mut c: Ctx = core::mem::zeroed();
        let ctx = &mut c.0;
        ctx.Rip = site_addr as u64;
        ctx.Rsp = slot as u64;
        if !saved.is_null() {
            // push order rbx rbp rsi rdi r12 r13 r14 r15 -> ascending memory r15 .. rbx
            ctx.R15 = *saved as u64;
            ctx.R14 = *saved.add(1) as u64;
            ctx.R13 = *saved.add(2) as u64;
            ctx.R12 = *saved.add(3) as u64;
            ctx.Rdi = *saved.add(4) as u64;
            ctx.Rsi = *saved.add(5) as u64;
            ctx.Rbp = *saved.add(6) as u64;
            ctx.Rbx = *saved.add(7) as u64;
        }
        let mut n = 0;
        while n < depth {
            let mut image = 0u64;
            let rf = RtlLookupFunctionEntry(ctx.Rip, &mut image, core::ptr::null_mut());
            if rf.is_null() {
                ctx.Rip = *(ctx.Rsp as *const u64);
                ctx.Rsp += 8;
            } else {
                let mut handler = core::ptr::null_mut();
                let mut frame = 0u64;
                RtlVirtualUnwind(0, image, ctx.Rip, rf, ctx, &mut handler, &mut frame, core::ptr::null_mut());
            }
            if ctx.Rip == 0 {
                break;
            }
            out.add(n).write(ctx.Rip);
            n += 1;
        }
        n
    }
}

/// Reached by `ret` from a hooked function whose return address was swapped. `frame[0]` rdx, `[1]` rax, `[2]` the slot
/// that the final `ret` of the trampoline pops: we write the real return address there.
unsafe extern "system" fn on_return(frame: *mut u64) {
    unsafe {
        let tsc_end = ring::now();
        let last_error = ring::teb_last_error();
        let placeholder = frame.add(2) as usize;
        let retval = *frame.add(1);
        let ring = ring::my_ring();
        let mut orig = 0u64;
        ring::SHADOW.with(|s| {
            let s = &mut *s.get();
            while s.depth > 0 && s.ents[s.depth - 1].slot < placeholder {
                s.depth -= 1;
                if !ring.is_null() {
                    ring::bump32(ring, p::R_UNRETURNED);
                }
            }
            if s.depth == 0 || s.ents[s.depth - 1].slot != placeholder {
                // Cannot happen unless the stack was corrupted; there is no safe place to return to.
                core::arch::asm!("ud2");
            }
            s.depth -= 1;
            let e: &mut Entry = &mut s.ents[s.depth];
            orig = e.ret_addr;
            hook::complete_return(e, ring, tsc_end, retval, last_error);
        });
        *frame.add(2) = orig;
    }
}

/// What a parked thread leaves for the host: the stub frame as it is.
pub unsafe fn copy_frame(fr: *const usize, slot: *mut u8) {
    unsafe { core::ptr::copy_nonoverlapping(fr as *const u64, slot as *mut u64, p::P_FRAME_WORDS) };
}

/// A breakpoint event's data: return address, first and second argument register.
pub unsafe fn pause_event_data(fr: *const usize) -> [u64; 5] {
    unsafe { [*fr.add(8) as u64, *fr.add(5) as u64, *fr.add(4) as u64, 0, 0] }
}
