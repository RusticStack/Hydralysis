//! 32-bit x86 under WOW64: a 5-byte `jmp rel32` at the site into a per-site stub that saves the whole register state, calls
//! `on_hit`, restores, runs the relocated stolen prologue and jumps back.
//!
//! What the instruction set changes against x64:
//! - Arguments live on the stack by default. `thiscall` passes `this` in ecx, `fastcall` the first two in ecx and edx.
//! - A callee may clean its stack (`ret N`: stdcall, thiscall, fastcall). The return stub is reached with esp past those N bytes, so
//!   the entry that is returning is found by position, not by an exact slot: see `on_return`.
//! - There are no unwind tables. The stack walk follows the EBP chain, which frame-pointer-less code does not keep up: see `walk`.
//! - No 8-byte integer store: the patch goes through `movq`.
use crate::hook::{self, Hook, Prepared, enc};
use crate::ring::{self, Shadow};
use core::sync::atomic::Ordering;
use hy_agent_proto as p;
use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction};
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Memory::*;

/// Capacity of a record's words: the arguments, then the registers of a site that asks for them.
pub const ARG_WORDS: usize = p::MAX_ARGS + p::REG_WORDS;
/// `CONTEXT_CONTROL` for `GetThreadContext`.
pub const CONTEXT_CONTROL: CONTEXT_FLAGS = 0x0001_0001;

// The stub frame, ascending from `fr`: `pushad`, then `pushfd`, then what the caller pushed.
const FR_EDI: usize = 0;
const FR_ESI: usize = 1;
const FR_EBP: usize = 2;
const FR_EBX: usize = 4;
const FR_EDX: usize = 5;
const FR_ECX: usize = 6;
const FR_EAX: usize = 7;
const FR_RET: usize = 9;
const FR_STACK_ARGS: usize = 10;

/// The return stub's frame: `pushad`, `pushfd`, then the placeholder its `ret` pops.
const RET_FRAME_PLACEHOLDER: usize = 9;
const RET_FRAME_WORDS: usize = 10;

/// xmm0..7 are all volatile and any of them may hold an argument (`vectorcall`, or a compiler's private convention).
const XMM_SAVE: i32 = 8 * 16;
/// How far past the stolen bytes a branch back into them is looked for.
const SCAN_BYTES: usize = 256;
/// Where the TLS slots start in the 32-bit TEB.
const TEB_TLS_SLOTS: u32 = 0xE10;

#[inline(always)]
fn teb_word(offset: usize) -> usize {
    let v: usize;
    // SAFETY: fs always addresses the current thread's TEB in 32-bit code; `offset` is a pointer-sized TEB field.
    unsafe {
        core::arch::asm!("mov {}, fs:[{}]", out(reg) v, in(reg) offset, options(nostack, readonly, preserves_flags));
    }
    v
}

#[inline(always)]
pub fn teb_tid() -> u32 {
    teb_word(0x24) as u32
}

#[inline(always)]
pub fn teb_last_error() -> u32 {
    teb_word(0x34) as u32
}

/// The thread's TLS slot `idx` (< 64) read straight from the TEB.
#[inline(always)]
pub unsafe fn tls_slot(idx: u32) -> usize {
    teb_word(TEB_TLS_SLOTS as usize + idx as usize * 4)
}

/// `(StackLimit, StackBase)` of the running stack.
#[inline(always)]
fn stack_bounds() -> (usize, usize) {
    (teb_word(8), teb_word(4))
}

#[inline(always)]
pub fn rdtsc() -> u64 {
    // SAFETY: rdtsc is available on every CPU this code runs on.
    unsafe { core::arch::x86::_rdtsc() }
}

pub fn invariant_tsc() -> bool {
    core::arch::x86::__cpuid(0x8000_0007).edx & (1 << 8) != 0
}

/// The session tag from the `hy_agent_init` parameter. A 32-bit thread parameter cannot hold it: the host writes it in this process and
/// passes its address.
pub unsafe fn session_tag(param: *mut core::ffi::c_void) -> u64 {
    if param.is_null() {
        return 0;
    }
    // SAFETY: the host wrote the 8 bytes and keeps them until this thread has finished.
    unsafe { (param as *const u64).read_unaligned() }
}

/// The program counter of a thread's context.
pub fn context_pc(context: &CONTEXT) -> u64 {
    u64::from(context.Eip)
}

/// `(pc, dr6)` of an exception's context.
pub unsafe fn exception_debug_state(context: *const CONTEXT) -> (u64, u64) {
    // SAFETY: the system passes a live context.
    unsafe { (u64::from((*context).Eip), u64::from((*context).Dr6)) }
}

pub unsafe fn clear_dr6(context: *mut CONTEXT) {
    // SAFETY: the system passes a live context.
    unsafe { (*context).Dr6 = 0 };
}

/// The word of the stub frame holding the return address.
#[inline(always)]
pub unsafe fn return_slot(fr: *const usize) -> *mut usize {
    // SAFETY: `fr` is the stub's frame, which ends with the word the caller's `call` pushed.
    unsafe { fr.add(FR_RET) as *mut usize }
}

/// The calling convention a site's arguments are read by.
#[inline(always)]
pub unsafe fn convention(cfg: *const u8) -> u32 {
    // SAFETY: `cfg` is the site's table row.
    unsafe { (cfg.add(p::S_CONVENTION) as *const u32).read() }
}

/// One stack word above the return address. A function near the top of its stack has fewer words above it than the 8 a record
/// asks for, and the page past the stack base may not be mapped: such a word reads as 0. A stack the TEB does not describe (a fiber's
/// own, a coroutine) is read through the kernel, which fails instead of faulting.
#[inline(always)]
unsafe fn stack_word(fr: *const usize, n: usize) -> u64 {
    // SAFETY: `fr` is the stub's frame; the bounds below are checked before the read.
    unsafe {
        let at = fr.add(FR_STACK_ARGS + n);
        let (limit, base) = stack_bounds();
        if (at as usize) >= limit && (fr as usize) < base {
            return if (at as usize) + 4 <= base { *at as u64 } else { 0 };
        }
        let mut word = 0usize;
        let mut got = 0usize;
        ReadProcessMemory(-1isize as _, at as *const _, (&raw mut word).cast(), 4, &mut got);
        word as u64
    }
}

/// Argument `i` of a hit under the site's convention.
#[inline(always)]
pub unsafe fn arg(fr: *const usize, i: usize, convention: u32) -> u64 {
    // SAFETY: `fr` is the stub's frame.
    unsafe {
        match (convention, i) {
            (p::CONV_THISCALL | p::CONV_FASTCALL, 0) => *fr.add(FR_ECX) as u64,
            (p::CONV_FASTCALL, 1) => *fr.add(FR_EDX) as u64,
            (p::CONV_THISCALL, _) => stack_word(fr, i - 1),
            (p::CONV_FASTCALL, _) => stack_word(fr, i - 2),
            _ => stack_word(fr, i),
        }
    }
}

/// The registers at the hit, after the arguments, for a site that asks: eax ecx edx ebx esp ebp esi edi. Esp is the return address's
/// slot, as the function sees it.
#[inline(always)]
pub unsafe fn extra_words(fr: *const usize, flags: u32, out: *mut u64) -> usize {
    if flags & p::F_REGS == 0 {
        return 0;
    }
    // SAFETY: `fr` is the stub's frame; `out` has room for `REG_WORDS` (`ARG_WORDS` allows for them).
    unsafe {
        let top = return_slot(fr) as usize;
        let words =
            [*fr.add(FR_EAX), *fr.add(FR_ECX), *fr.add(FR_EDX), *fr.add(FR_EBX), top, *fr.add(FR_EBP), *fr.add(FR_ESI), *fr.add(FR_EDI)];
        for (i, word) in words.iter().enumerate() {
            out.add(i).write(*word as u64);
        }
    }
    p::REG_WORDS
}

/// Entries whose frame was unwound without returning are stale. Returns the return address the new entry keeps.
///
/// A tail call (`jmp` from one hooked function to another, a thunk over its target) arrives with the same slot, which already holds the
/// return stub: the real address is the outer entry's, and that entry cannot get its own return any more.
#[inline(always)]
pub unsafe fn pop_stale(s: &mut Shadow, slot: *mut usize, ring: *mut u8) -> usize {
    // SAFETY: `slot` is the frame's return address word; `ring` is this thread's.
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

/// One 8-byte store to `addr` that need not be 8-byte aligned: `movq` inside one cache line is a single atomic store on every processor
/// that runs WOW64. No `&AtomicU64` is formed (a reference to a misaligned atomic is undefined behaviour).
///
/// # Safety
/// `addr..addr + 8` must be writable and lie within one 64-byte cache line.
pub(crate) unsafe fn store_qword(addr: usize, value: u64) {
    // SAFETY: the caller guarantees the range is writable; `value` is read from its own stack slot.
    unsafe {
        core::arch::asm!(
            "movq {x}, qword ptr [{v}]",
            "movq qword ptr [{a}], {x}",
            a = in(reg) addr,
            v = in(reg) &value,
            x = out(xmm_reg) _,
            options(nostack, preserves_flags)
        );
    }
}

/// Bytes of code from `addr`: as many of `SCAN_BYTES` as are mapped. The site may be the last bytes of a section.
unsafe fn read_code(addr: usize) -> ([u8; SCAN_BYTES], usize) {
    let mut code = [0u8; SCAN_BYTES];
    let mut got = 0usize;
    let to_page_end = 4096 - (addr & 4095);
    // SAFETY: a kernel-checked read of this process into the local buffer; a page that is not mapped makes it fail, not fault.
    unsafe {
        ReadProcessMemory(-1isize as _, addr as *const _, code.as_mut_ptr().cast(), to_page_end.min(SCAN_BYTES), &mut got);
        if got == to_page_end && got < SCAN_BYTES {
            let mut more = 0usize;
            ReadProcessMemory(-1isize as _, (addr + got) as *const _, code.as_mut_ptr().add(got).cast(), SCAN_BYTES - got, &mut more);
            got += more;
        }
    }
    (code, got)
}

fn is_padding(i: &Instruction) -> bool {
    matches!(i.code(), Code::Int3 | Code::Nopd | Code::Nopw | Code::Nop_rm32 | Code::Nop_rm16)
}

/// The instructions a 5-byte jump replaces, and their length.
///
/// Refused (`ERR_DECODE`), because each would crash or misbehave in the target:
/// - a function that ends inside the 5 bytes with something other than padding after it: the jump would overwrite the next function;
/// - a call: the callee may read its return address (`call $+5; pop eax`, `__SEH_prolog4`), which would be the stub's;
/// - a branch, in the bytes or in the code after them up to its first `ret`, whose target is inside the bytes.
fn stolen_instructions(code: &[u8], addr: usize) -> Result<(Vec<Instruction>, usize), u32> {
    let mut dec = Decoder::with_ip(32, code, addr as u64, DecoderOptions::NONE);
    let mut stolen: Vec<Instruction> = Vec::new();
    let mut len = 0usize;
    let mut ended = false;
    while len < 5 {
        let i = dec.decode();
        if i.is_invalid() || (ended && !is_padding(&i)) {
            return Err(p::ERR_DECODE);
        }
        let flow = i.flow_control();
        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall) {
            return Err(p::ERR_DECODE);
        }
        ended |= matches!(flow, FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch);
        len += i.len();
        stolen.push(i);
    }
    let into_the_bytes = |i: &Instruction| {
        matches!(i.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch) && {
            let t = i.near_branch_target() as usize;
            t > addr && t < addr + len
        }
    };
    if stolen.iter().any(into_the_bytes) {
        return Err(p::ERR_DECODE);
    }
    while !ended && dec.can_decode() {
        let i = dec.decode();
        if i.is_invalid() || i.flow_control() == FlowControl::Return {
            break;
        }
        if into_the_bytes(&i) {
            return Err(p::ERR_DECODE);
        }
    }
    Ok((stolen, len))
}

/// Decode, relocate and assemble the stub for `addr`. Does not touch the site.
pub unsafe fn prepare(site: u16, cfg: *mut u8, addr: usize) -> Result<Prepared, u32> {
    // SAFETY: `cfg` is the site's row; the stub is written to memory allocated here and only then reachable.
    unsafe {
        let (code, got) = read_code(addr);
        let (stolen, len) = stolen_instructions(&code[..got], addr)?;
        let mem = VirtualAlloc(core::ptr::null(), 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE) as usize;
        if mem == 0 {
            return Err(p::ERR_NO_STUB_ROOM);
        }
        let hook = Box::leak(Box::new(Hook { site, cfg, addr })) as *const Hook as u32;
        let tls = ring::TLS_IDX.load(Ordering::Relaxed);
        let mut a = enc(CodeAssembler::new(32))?;
        let mut tail = a.create_label();
        let mut main_counted = a.create_label();
        let mut main_plain = a.create_label();
        if tls < 64 {
            // Inline gate (no call, no xmm save): count the hit in this thread's ring and skip it when the sampling policy says so. Only a
            // kept hit, or a thread with no ring yet, takes the full path. `next` fits its low word: it is set from the 32-bit mask.
            let ctr = (p::RING_CTR + site as usize * p::CTR_SIZE) as i32;
            let mut keep = a.create_label();
            let mut slow = a.create_label();
            enc(a.pushfd())?;
            enc(a.push(eax))?;
            enc(a.push(ecx))?;
            enc(a.mov(eax, dword_ptr(u64::from(TEB_TLS_SLOTS + 4 * tls)).fs()))?;
            enc(a.test(eax, eax))?;
            enc(a.jz(slow))?;
            enc(a.add(dword_ptr(eax + ctr), 1))?;
            enc(a.adc(dword_ptr(eax + ctr + 4), 0))?;
            enc(a.mov(ecx, dword_ptr(eax + ctr + 16)))?;
            enc(a.test(ecx, ecx))?;
            enc(a.jz(keep))?;
            enc(a.dec(ecx))?;
            enc(a.mov(dword_ptr(eax + ctr + 16), ecx))?;
            enc(a.pop(ecx))?;
            enc(a.pop(eax))?;
            enc(a.popfd())?;
            enc(a.jmp(tail))?;
            enc(a.set_label(&mut keep))?;
            enc(a.pop(ecx))?;
            enc(a.pop(eax))?;
            enc(a.popfd())?;
            enc(a.jmp(main_counted))?;
            enc(a.set_label(&mut slow))?;
            enc(a.pop(ecx))?;
            enc(a.pop(eax))?;
            enc(a.popfd())?;
        } else {
            enc(a.jmp(main_plain))?;
        }
        enc(a.set_label(&mut main_plain))?;
        emit_main(&mut a, hook, false)?;
        enc(a.jmp(tail))?;
        enc(a.set_label(&mut main_counted))?;
        emit_main(&mut a, hook, true)?;
        enc(a.set_label(&mut tail))?;
        for i in stolen {
            enc(a.add_instruction(i))?;
        }
        enc(a.jmp((addr + len) as u64))?;
        let assembled = enc(a.assemble(u64::from(mem as u32)))?;
        core::ptr::copy_nonoverlapping(assembled.as_ptr(), mem as *mut u8, assembled.len());
        FlushInstructionCache(-1isize as _, mem as *const _, assembled.len());
        // In 32-bit code a rel32 reaches everything, by wrapping.
        let rel = (mem as u32).wrapping_sub(addr as u32 + 5) as i32;
        // The site may be the last bytes of a section, so only the bytes read are kept, and only the stolen ones are ever written.
        let mut orig = [0u8; 16];
        let kept = got.min(16);
        orig[..kept].copy_from_slice(&code[..kept]);
        Ok(hook::patch_from(addr, len, orig, rel))
    }
}

/// The full save / call / restore sequence. `counted`: the inline gate already counted the hit and decided to keep it.
fn emit_main(a: &mut CodeAssembler, hook: u32, counted: bool) -> Result<(), u32> {
    enc(a.pushfd())?;
    enc(a.pushad())?;
    enc(a.mov(eax, esp))?;
    save_xmm(a)?;
    // The code around a mid-function site may have the direction flag set; the agent's code is entitled to it clear.
    enc(a.cld())?;
    enc(a.push(u32::from(counted)))?;
    enc(a.push(0u32))?;
    enc(a.push(eax))?;
    enc(a.push(hook))?;
    enc(a.mov(eax, hook::on_hit as *const () as usize as u32))?;
    enc(a.call(eax))?;
    restore_xmm(a)?;
    enc(a.popad())?;
    enc(a.popfd())?;
    Ok(())
}

fn save_xmm(a: &mut CodeAssembler) -> Result<(), u32> {
    enc(a.sub(esp, XMM_SAVE))?;
    for (n, x) in [xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7].iter().enumerate() {
        enc(a.movups(xmmword_ptr(esp + 16 * n as i32), *x))?;
    }
    Ok(())
}

fn restore_xmm(a: &mut CodeAssembler) -> Result<(), u32> {
    for (n, x) in [xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7].iter().enumerate() {
        enc(a.movups(*x, xmmword_ptr(esp + 16 * n as i32)))?;
    }
    enc(a.add(esp, XMM_SAVE))?;
    Ok(())
}

/// The stub a swapped return address leads to. It is entered with esp past the callee's own cleanup; the word below esp, already popped,
/// becomes the placeholder that the final `ret` takes the real return address from, so esp ends exactly where the callee left it.
pub unsafe fn make_return_stub() -> Result<usize, u32> {
    // SAFETY: the stub is written to memory allocated here and only then reachable.
    unsafe {
        let mut a = enc(CodeAssembler::new(32))?;
        enc(a.lea(esp, dword_ptr(esp - 4)))?;
        enc(a.pushfd())?;
        enc(a.pushad())?;
        enc(a.mov(eax, esp))?;
        save_xmm(&mut a)?;
        enc(a.cld())?;
        enc(a.push(eax))?;
        enc(a.mov(eax, on_return as *const () as usize as u32))?;
        enc(a.call(eax))?;
        restore_xmm(&mut a)?;
        enc(a.popad())?;
        enc(a.popfd())?;
        enc(a.ret())?;
        let mem = VirtualAlloc(core::ptr::null(), 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE) as usize;
        if mem == 0 {
            return Err(p::ERR_NO_STUB_ROOM);
        }
        let bytes = enc(a.assemble(u64::from(mem as u32)))?;
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), mem as *mut u8, bytes.len());
        FlushInstructionCache(-1isize as _, mem as *const _, bytes.len());
        Ok(mem)
    }
}

/// Up to `depth` return addresses: the one at `slot` for a function entry, then the EBP chain.
///
/// The chain is proved link by link: each frame must lie inside this thread's stack, above the last, and hold a return address in
/// executable memory. Code built without frame pointers does not keep EBP as a frame link: past such a function the walk either stops
/// (EBP does not prove out) or skips the callers that keep no frame. A full walk needs unwind data that x86 images do not have.
pub unsafe fn walk(
    _site_addr: usize,
    slot: *mut usize,
    fr: *const usize,
    _saved: *const usize,
    flags: u32,
    depth: usize,
    out: *mut u64,
) -> usize {
    // SAFETY: `slot` and `fr` are in the stub's frame; every other read is inside the stack bounds checked here.
    unsafe {
        let (limit, base) = stack_bounds();
        let mut n = 0;
        if flags & p::F_INSTRUCTION == 0 && n < depth {
            out.write(*slot as u64);
            n = 1;
        }
        let mut code_lo = 0usize;
        let mut code_hi = 0usize;
        let mut link = *fr.add(FR_EBP);
        while n < depth {
            if link & 3 != 0 || link < limit || link.saturating_add(8) > base {
                break;
            }
            let next = *(link as *const usize);
            let ret = *((link + 4) as *const usize);
            if !(code_lo..code_hi).contains(&ret) {
                match executable_range(ret) {
                    Some((lo, hi)) => (code_lo, code_hi) = (lo, hi),
                    None => break,
                }
            }
            out.add(n).write(ret as u64);
            n += 1;
            if next <= link {
                break;
            }
            link = next;
        }
        n
    }
}

/// The region holding `address` when it is executable.
fn executable_range(address: usize) -> Option<(usize, usize)> {
    // SAFETY: all-zero is a valid MEMORY_BASIC_INFORMATION; the query only reads the address space.
    unsafe {
        let mut info: MEMORY_BASIC_INFORMATION = core::mem::zeroed();
        if VirtualQuery(address as *const _, &mut info, core::mem::size_of::<MEMORY_BASIC_INFORMATION>()) == 0 {
            return None;
        }
        let code = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        (info.State == MEM_COMMIT && info.Protect & code != 0)
            .then(|| (info.BaseAddress as usize, info.BaseAddress as usize + info.RegionSize))
    }
}

/// Reached by `ret` or `ret N` from a hooked function whose return address was swapped. `frame` is the `pushad` area; `[9]` is the
/// placeholder the stub's final `ret` pops.
///
/// Which entry is returning: esp is now past that entry's slot and the arguments its callee removed, and not past any frame older than
/// it, whose slot lies at or above esp. So it is the oldest entry whose slot is below esp. Younger entries were unwound without returning.
unsafe extern "system" fn on_return(frame: *mut usize) {
    // SAFETY: `frame` is the stub's; the shadow stack is this thread's.
    unsafe {
        let tsc_end = ring::now();
        let last_error = ring::teb_last_error();
        let top = frame.add(RET_FRAME_WORDS) as usize;
        let retval = *frame.add(FR_EAX) as u64;
        let ring = ring::my_ring();
        let mut orig = 0u64;
        ring::SHADOW.with(|s| {
            let s = &mut *s.get();
            let Some(index) = s.ents[..s.depth].iter().position(|e| e.slot + 4 <= top) else {
                // Cannot happen unless the stack was corrupted; there is no safe place to return to.
                core::arch::asm!("ud2");
                return;
            };
            if !ring.is_null() {
                for _ in index + 1..s.depth {
                    ring::bump32(ring, p::R_UNRETURNED);
                }
            }
            s.depth = index;
            let e = &mut s.ents[index];
            orig = e.ret_addr;
            hook::complete_return(e, ring, tsc_end, retval, last_error);
        });
        frame.add(RET_FRAME_PLACEHOLDER).write(orig as usize);
    }
}

/// What a parked thread leaves for the host: the frame's words, each in a 64-bit slot.
pub unsafe fn copy_frame(fr: *const usize, slot: *mut u8) {
    // SAFETY: the words up to the return address are the stub's own, the rest are checked by `stack_word`; the slot has room for them.
    unsafe {
        for i in 0..p::P_FRAME_WORDS {
            let word = if i < FR_STACK_ARGS { *fr.add(i) as u64 } else { stack_word(fr, i - FR_STACK_ARGS) };
            (slot as *mut u64).add(i).write(word);
        }
    }
}

/// A breakpoint event's data: return address, ecx, edx.
pub unsafe fn pause_event_data(fr: *const usize) -> [u64; 5] {
    // SAFETY: `fr` is the stub's frame.
    unsafe { [*fr.add(FR_RET) as u64, *fr.add(FR_ECX) as u64, *fr.add(FR_EDX) as u64, 0, 0] }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: usize = 0x40_0000;

    fn check(code: &[u8]) -> Result<usize, u32> {
        stolen_instructions(code, ADDR).map(|(_, len)| len)
    }

    #[test]
    fn a_hotpatch_prologue_takes_exactly_five_bytes() {
        assert_eq!(check(&[0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10, 0xC3]), Ok(5));
    }

    #[test]
    fn instructions_are_taken_whole() {
        // push ebp; mov ebp, esp; sub esp, 0x100 (a 6-byte instruction across the fifth byte)
        assert_eq!(check(&[0x55, 0x8B, 0xEC, 0x81, 0xEC, 0, 1, 0, 0, 0xC3]), Ok(9));
    }

    #[test]
    fn a_short_function_needs_padding_after_it() {
        // xor eax, eax; ret; then padding: the jump fits.
        assert_eq!(check(&[0x33, 0xC0, 0xC3, 0xCC, 0xCC, 0xCC]), Ok(5));
        assert_eq!(check(&[0xC3, 0x90, 0x90, 0x90, 0x90, 0x90]), Ok(5));
        // Another function starts right after it: refused.
        assert_eq!(check(&[0x33, 0xC0, 0xC3, 0x55, 0x8B, 0xEC]), Err(p::ERR_DECODE));
        // Code that runs out before 5 bytes (the end of a section): refused.
        assert_eq!(check(&[0x33, 0xC0, 0xC3]), Err(p::ERR_DECODE));
    }

    #[test]
    fn a_relative_jump_may_be_the_whole_prologue() {
        assert_eq!(check(&[0xE9, 0x10, 0x20, 0, 0, 0xCC]), Ok(5));
        assert_eq!(check(&[0xEB, 0x20, 0xCC, 0xCC, 0xCC, 0xCC]), Ok(5));
        // A short jump over code that is not padding: the code it skips may be another function's.
        assert_eq!(check(&[0xEB, 0x20, 0x55, 0x8B, 0xEC, 0xCC]), Err(p::ERR_DECODE));
    }

    #[test]
    fn an_import_thunk_is_taken() {
        // jmp dword ptr [abs]: absolute, so it runs as well from the stub.
        assert_eq!(check(&[0xFF, 0x25, 0, 0x20, 0x40, 0, 0xCC]), Ok(6));
    }

    #[test]
    fn a_call_in_the_bytes_is_refused() {
        assert_eq!(check(&[0xE8, 0, 0, 0, 0, 0x58, 0xC3]), Err(p::ERR_DECODE));
        assert_eq!(check(&[0x55, 0xFF, 0x15, 0, 0x20, 0x40, 0, 0xC3]), Err(p::ERR_DECODE));
    }

    #[test]
    fn a_branch_into_the_bytes_is_refused() {
        // test ecx, ecx; jz to the last stolen byte.
        assert_eq!(check(&[0x85, 0xC9, 0x74, 0x00, 0x90, 0x90, 0xC3]), Err(p::ERR_DECODE));
        // A later loop whose back edge lands inside the first five bytes:
        // push ebp; mov ebp, esp; nop; nop; nop; dec ecx; jnz to ADDR + 1; pop ebp; ret
        assert_eq!(check(&[0x55, 0x8B, 0xEC, 0x90, 0x90, 0x90, 0x49, 0x75, 0xF8, 0x5D, 0xC3]), Err(p::ERR_DECODE));
        // The same loop going back to the start itself reruns the hook and is taken.
        assert_eq!(check(&[0x55, 0x8B, 0xEC, 0x90, 0x90, 0x90, 0x49, 0x75, 0xF7, 0x5D, 0xC3]), Ok(5));
    }

    #[test]
    fn a_forward_branch_past_the_bytes_is_taken() {
        // test ecx, ecx; jz over the bytes; nops; ret
        assert_eq!(check(&[0x85, 0xC9, 0x74, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3]), Ok(5));
    }

    #[test]
    fn the_scan_stops_at_the_first_return() {
        // What follows a `ret` belongs to something else: a branch there is not this function's.
        assert_eq!(check(&[0x55, 0x8B, 0xEC, 0x90, 0x90, 0xC3, 0x75, 0xFA]), Ok(5));
    }

    #[test]
    fn the_teb_describes_this_thread() {
        // SAFETY: GetCurrentThreadId has no preconditions.
        let tid = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
        assert_eq!(teb_tid(), tid);
        // SAFETY: as above.
        unsafe { windows_sys::Win32::Foundation::SetLastError(1234) };
        assert_eq!(teb_last_error(), 1234);
        let (limit, base) = stack_bounds();
        let here = 0u8;
        assert!((limit..base).contains(&(&raw const here as usize)));
    }

    #[test]
    fn a_tls_slot_reads_what_tls_set_value_wrote() {
        use windows_sys::Win32::System::Threading::{TlsAlloc, TlsSetValue};
        // SAFETY: the slot is this test's own.
        unsafe {
            let index = TlsAlloc();
            assert!(index < 64, "the test process has few TLS slots in use: {index}");
            TlsSetValue(index, 0x1234_5678usize as *const _);
            assert_eq!(tls_slot(index), 0x1234_5678);
        }
    }
}
