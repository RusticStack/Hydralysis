//! Which instructions a 5-byte `jmp rel32` at a site replaces, and whether replacing them is safe. Shared by both engines: the
//! hazards are the same on x86 and x86-64, only the decoder's bitness differs.
use hy_agent_proto as p;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;

/// How far past the stolen bytes a branch back into them is looked for.
pub(crate) const SCAN_BYTES: usize = 256;

/// Bytes of code from `addr`: as many of `SCAN_BYTES` as are mapped. The site may be the last bytes of a section, followed by an
/// unmapped page.
///
/// # Safety
/// None beyond the call itself: the read goes through the kernel, so an unmapped page fails instead of faulting.
pub(crate) unsafe fn read_code(addr: usize) -> ([u8; SCAN_BYTES], usize) {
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
    matches!(i.code(), Code::Int3 | Code::Nopd | Code::Nopw | Code::Nopq | Code::Nop_rm32 | Code::Nop_rm16 | Code::Nop_rm64)
}

/// The instructions a 5-byte jump replaces, and their length. `bitness` is 32 or 64.
///
/// Refused (`ERR_DECODE`), because each would crash or misbehave in the target:
/// - a function that ends inside the 5 bytes with something other than padding after it: the jump would overwrite the next function;
/// - a branch, in the bytes or in the code after them up to its first `ret`, whose target is inside the bytes;
/// - with `refuse_calls`, a call: the callee may read its return address (`call $+5; pop eax`, `__SEH_prolog4`), which would be the
///   stub's. 32-bit code does this; x86-64 code addresses its data RIP-relative and has no such idiom, and a relocated call returns
///   into the stub, which then jumps back past the bytes, so x86-64 keeps taking calls.
pub(crate) fn stolen_instructions(bitness: u32, code: &[u8], addr: usize, refuse_calls: bool) -> Result<(Vec<Instruction>, usize), u32> {
    let mut dec = Decoder::with_ip(bitness, code, addr as u64, DecoderOptions::NONE);
    let mut stolen: Vec<Instruction> = Vec::new();
    let mut len = 0usize;
    let mut ended = false;
    while len < 5 {
        let i = dec.decode();
        if i.is_invalid() || (ended && !is_padding(&i)) {
            return Err(p::ERR_DECODE);
        }
        let flow = i.flow_control();
        if refuse_calls && matches!(flow, FlowControl::Call | FlowControl::IndirectCall) {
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

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: usize = 0x40_0000;

    fn check32(code: &[u8]) -> Result<usize, u32> {
        stolen_instructions(32, code, ADDR, true).map(|(_, len)| len)
    }

    fn check64(code: &[u8]) -> Result<usize, u32> {
        stolen_instructions(64, code, ADDR, false).map(|(_, len)| len)
    }

    #[test]
    fn a_hotpatch_prologue_takes_exactly_five_bytes() {
        assert_eq!(check32(&[0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10, 0xC3]), Ok(5));
    }

    #[test]
    fn instructions_are_taken_whole() {
        // push ebp; mov ebp, esp; sub esp, 0x100 (a 6-byte instruction across the fifth byte)
        assert_eq!(check32(&[0x55, 0x8B, 0xEC, 0x81, 0xEC, 0, 1, 0, 0, 0xC3]), Ok(9));
        // x64: sub rsp, 0x28; mov [rsp+0x30], rcx
        assert_eq!(check64(&[0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0x4C, 0x24, 0x30, 0xC3]), Ok(9));
    }

    #[test]
    fn a_short_function_needs_padding_after_it() {
        for check in [check32, check64] {
            // xor eax, eax; ret; then padding: the jump fits.
            assert_eq!(check(&[0x33, 0xC0, 0xC3, 0xCC, 0xCC, 0xCC]), Ok(5));
            assert_eq!(check(&[0xC3, 0x90, 0x90, 0x90, 0x90, 0x90]), Ok(5));
            // Another function starts right after it: refused.
            assert_eq!(check(&[0x33, 0xC0, 0xC3, 0x55, 0x8B, 0xEC]), Err(p::ERR_DECODE));
            // Code that runs out before 5 bytes (the end of a section): refused.
            assert_eq!(check(&[0x33, 0xC0, 0xC3]), Err(p::ERR_DECODE));
        }
        // x64: `xor eax, eax; ret` followed by `sub rsp, 0x28` of the next function.
        assert_eq!(check64(&[0x31, 0xC0, 0xC3, 0x48, 0x83, 0xEC, 0x28]), Err(p::ERR_DECODE));
        // Multi-byte padding (`nop dword ptr [rax]`) counts as padding.
        assert_eq!(check64(&[0xC3, 0x0F, 0x1F, 0x00, 0xCC, 0xCC]), Ok(5));
    }

    #[test]
    fn a_relative_jump_may_be_the_whole_prologue() {
        for check in [check32, check64] {
            assert_eq!(check(&[0xE9, 0x10, 0x20, 0, 0, 0xCC]), Ok(5));
            assert_eq!(check(&[0xEB, 0x20, 0xCC, 0xCC, 0xCC, 0xCC]), Ok(5));
            // A short jump over code that is not padding: the code it skips may be another function's.
            assert_eq!(check(&[0xEB, 0x20, 0x55, 0x8B, 0xEC, 0xCC]), Err(p::ERR_DECODE));
        }
    }

    #[test]
    fn an_import_thunk_is_taken() {
        // jmp dword ptr [abs]: absolute, so it runs as well from the stub.
        assert_eq!(check32(&[0xFF, 0x25, 0, 0x20, 0x40, 0, 0xCC]), Ok(6));
        // x64: jmp qword ptr [rip+disp], relocated by the assembler.
        assert_eq!(check64(&[0xFF, 0x25, 0, 0x20, 0, 0, 0xCC]), Ok(6));
    }

    #[test]
    fn a_call_in_the_bytes_is_refused_on_x86_only() {
        assert_eq!(check32(&[0xE8, 0, 0, 0, 0, 0x58, 0xC3]), Err(p::ERR_DECODE));
        assert_eq!(check32(&[0x55, 0xFF, 0x15, 0, 0x20, 0x40, 0, 0xC3]), Err(p::ERR_DECODE));
        assert_eq!(check64(&[0xE8, 0x10, 0, 0, 0, 0xC3]), Ok(5));
    }

    #[test]
    fn a_branch_into_the_bytes_is_refused() {
        for check in [check32, check64] {
            // test ecx, ecx; jz to the last stolen byte.
            assert_eq!(check(&[0x85, 0xC9, 0x74, 0x00, 0x90, 0x90, 0xC3]), Err(p::ERR_DECODE));
        }
        // A later loop whose back edge lands inside the first five bytes is refused; the same loop going back to the start itself
        // reruns the hook and is taken. x86: push ebp; mov ebp, esp; nop x3; dec ecx; jnz to ADDR + 1 / ADDR; pop ebp; ret
        assert_eq!(check32(&[0x55, 0x8B, 0xEC, 0x90, 0x90, 0x90, 0x49, 0x75, 0xF8, 0x5D, 0xC3]), Err(p::ERR_DECODE));
        assert_eq!(check32(&[0x55, 0x8B, 0xEC, 0x90, 0x90, 0x90, 0x49, 0x75, 0xF7, 0x5D, 0xC3]), Ok(5));
        // x64: push rbp; mov ebp, esp; nop x3; dec ecx (FF C9); jnz to ADDR + 1 / ADDR; pop rbp; ret
        assert_eq!(check64(&[0x55, 0x8B, 0xEC, 0x90, 0x90, 0x90, 0xFF, 0xC9, 0x75, 0xF7, 0x5D, 0xC3]), Err(p::ERR_DECODE));
        assert_eq!(check64(&[0x55, 0x8B, 0xEC, 0x90, 0x90, 0x90, 0xFF, 0xC9, 0x75, 0xF6, 0x5D, 0xC3]), Ok(5));
    }

    #[test]
    fn a_forward_branch_past_the_bytes_is_taken() {
        for check in [check32, check64] {
            // test ecx, ecx; jz over the bytes; nops; ret
            assert_eq!(check(&[0x85, 0xC9, 0x74, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3]), Ok(5));
        }
    }

    #[test]
    fn the_scan_stops_at_the_first_return() {
        for check in [check32, check64] {
            // What follows a `ret` belongs to something else: a branch there is not this function's.
            assert_eq!(check(&[0x55, 0x8B, 0xEC, 0x90, 0x90, 0xC3, 0x75, 0xFA]), Ok(5));
        }
    }

    #[test]
    fn code_is_read_up_to_an_unmapped_page() {
        use windows_sys::Win32::System::Memory::*;
        // SAFETY: two reserved pages, the first committed; freed at the end.
        unsafe {
            let base = VirtualAlloc(core::ptr::null(), 8192, MEM_RESERVE, PAGE_NOACCESS) as usize;
            assert_ne!(base, 0);
            assert_ne!(VirtualAlloc(base as *const _, 4096, MEM_COMMIT, PAGE_READWRITE) as usize, 0);
            (base as *mut u8).add(4090).write_bytes(0xC3, 6);
            let (code, got) = read_code(base + 4090);
            assert_eq!(got, 6);
            assert_eq!(&code[..6], &[0xC3; 6]);
            VirtualFree(base as *mut _, 0, MEM_RELEASE);
        }
    }
}
