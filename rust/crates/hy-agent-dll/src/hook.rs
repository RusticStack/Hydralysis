//! Inline hooks: a 5-byte `jmp rel32` at the site into a per-site stub, assembled by `arch`, that calls `on_hit`.
//!
//! Return capture: `on_hit` swaps the return address on the stack for the shared return trampoline and keeps the
//! entry data (and the real return address) on a per-thread shadow stack; the trampoline completes the record.
use crate::ring::{self, Entry};
use crate::{arch, pause, threads};
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};
use hy_agent_proto as p;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Memory::*;

pub static RET_STUB: AtomicUsize = AtomicUsize::new(0);

/// Immutable per-site data the stub passes to `on_hit` (leaked; stubs live for the process).
#[repr(C)]
pub struct Hook {
    pub site: u16,
    pub cfg: *mut u8,
    pub addr: usize,
}

/// Everything prepared before the other threads are suspended.
pub struct Prepared {
    pub addr: usize,
    pub len: usize,
    pub orig: [u8; 16],
    pub patch: [u8; 16],
}

pub(crate) fn enc<T, E>(r: Result<T, E>) -> Result<T, u32> {
    r.map_err(|_| p::ERR_ENCODE)
}

/// The bytes that replace `len` bytes at `addr`: a jump by `rel`, then `nop`s up to the next instruction. `orig` holds what is there now.
pub(crate) fn patch_from(addr: usize, len: usize, orig: [u8; 16], rel: i32) -> Prepared {
    let mut patch = orig;
    patch[0] = 0xE9;
    patch[1..5].copy_from_slice(&rel.to_le_bytes());
    for b in patch.iter_mut().take(len).skip(5) {
        *b = 0x90;
    }
    Prepared { addr, len, orig, patch }
}

/// Write `bytes[..len]` over the site. The caller has the other threads suspended. When the first 8 bytes sit in one
/// cache line the patch is a single atomic 8-byte store, so a thread that was not stopped (a thread created in the
/// window) sees either the old or the new bytes.
pub unsafe fn write_site(addr: usize, bytes: &[u8; 16], len: usize) -> Result<(), u32> {
    unsafe {
        let mut old = 0u32;
        if VirtualProtect(addr as *const _, 16, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
            return Err(p::ERR_PROTECT);
        }
        if (addr & 63) <= 56 && len <= 8 {
            let cur = (addr as *const u64).read_unaligned();
            let mut word = cur.to_le_bytes();
            word[..len].copy_from_slice(&bytes[..len]);
            arch::store_qword(addr, u64::from_le_bytes(word));
        } else {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, len);
        }
        VirtualProtect(addr as *const _, 16, old, &mut old);
        FlushInstructionCache(-1isize as _, addr as *const _, 16);
        Ok(())
    }
}

/// Install a prepared hook with every other thread stopped and none of them inside the stolen bytes.
pub unsafe fn commit(pr: &Prepared) -> Result<(), u32> {
    unsafe {
        let mut result = Err(p::ERR_THREAD_IN_SITE);
        for _ in 0..200 {
            let stopped = threads::suspend_others().map_err(|_| p::ERR_SUSPEND)?;
            if !stopped.any_in(pr.addr, pr.addr + pr.len) {
                result = write_site(pr.addr, &pr.patch, pr.len);
                drop(stopped);
                break;
            }
            drop(stopped);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        result
    }
}

/// Put the original bytes back. A thread already inside the stub finishes it and returns to the (restored) site;
/// one whose instruction pointer is still inside the patched bytes must first leave them, or restoring the site can
/// resume it in the middle of an instruction.
pub unsafe fn retire(pr: &Prepared) -> Result<(), u32> {
    unsafe {
        let mut result = Err(p::ERR_THREAD_IN_SITE);
        for _ in 0..200 {
            let stopped = threads::suspend_others().map_err(|_| p::ERR_SUSPEND)?;
            if !stopped.any_in(pr.addr, pr.addr + pr.len) {
                result = write_site(pr.addr, &pr.orig, pr.len);
                drop(stopped);
                break;
            }
            drop(stopped);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        result
    }
}

/// Read up to `want` bytes of a buffer. Returns `(length kept, extra record flags, failed)`. A wide string stops after
/// its UTF-16 terminator, a C string before its NUL; a read cut by an unmapped page keeps what was readable.
#[inline(always)]
unsafe fn capture(dst: *mut MaybeUninit<u8>, src: u64, want: usize, mode: u32) -> (usize, u8, bool) {
    unsafe {
        if want == 0 {
            return (0, 0, false);
        }
        let mut got = 0usize;
        ReadProcessMemory(-1isize as _, src as usize as *const _, dst as *mut _, want, &mut got);
        if got == 0 {
            return (0, 0, true);
        }
        let b = dst as *const u8;
        let wide = mode & p::F_BUF_WIDE != 0;
        let mut rf = 0u8;
        if got < want && !wide {
            rf |= p::RF_BUF_TRUNC;
        }
        if wide {
            let mut i = 0;
            let mut found = false;
            while i + 1 < got {
                if *b.add(i) == 0 && *b.add(i + 1) == 0 {
                    got = i + 2;
                    found = true;
                    break;
                }
                i += 2;
            }
            if !found && got == want {
                rf |= p::RF_BUF_TRUNC;
            }
        } else if mode & p::F_BUF_CSTR != 0 {
            let mut i = 0;
            while i < got && *b.add(i) != 0 {
                i += 1;
            }
            if i == got && got == want {
                rf |= p::RF_BUF_TRUNC;
            } else {
                got = i;
            }
        }
        (got, rf, false)
    }
}

/// Called by the stub with its frame: `arch` says which word of it is what.
pub(crate) unsafe extern "system" fn on_hit(h: *const Hook, fr: *const usize, saved: *const usize, counted: usize) {
    // A panic must not unwind through the stub (and out of an `extern "system"` fn, which aborts the target):
    // the hit is lost, the target runs on.
    // SAFETY: same contract as `on_hit_inner`; the stub passes valid frame pointers.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe { on_hit_inner(h, fr, saved, counted) }));
}

unsafe fn on_hit_inner(h: *const Hook, fr: *const usize, saved: *const usize, counted: usize) {
    unsafe {
        let h = &*h;
        let cfg = h.cfg;
        let ring = ring::my_ring();
        if ring.is_null() {
            return;
        }
        let c = ring::ctr(ring, h.site as usize);
        let next = c.add(2);
        if counted == 0 {
            c.write_volatile(c.read_volatile() + 1); // hits
            let skip = next.read_volatile();
            if skip != 0 {
                next.write_volatile(skip - 1);
                return;
            }
        }
        c.add(1).write_volatile(c.add(1).read_volatile() + 1); // kept
        let mask = (cfg.add(p::S_MASK) as *const u32).read_volatile();
        next.write_volatile(mask as u64);

        let flags = (cfg.add(p::S_FLAGS) as *const u32).read();
        let want_return = flags & p::F_RETURN != 0;
        let slot = arch::return_slot(fr);

        // The entry lives in the shadow stack when a return record is wanted, else on this frame.
        let mut local = MaybeUninit::<Entry>::uninit();
        let mut shadow_entry: *mut Entry = core::ptr::null_mut();
        let mut return_address = *slot;
        if want_return {
            ring::SHADOW.with(|s| {
                let s = &mut *s.get();
                return_address = arch::pop_stale(s, slot, ring);
                if s.depth < p::SHADOW_DEPTH {
                    shadow_entry = &mut s.ents[s.depth] as *mut Entry;
                    s.depth += 1;
                }
            });
        }
        let e: &mut Entry = if shadow_entry.is_null() { &mut *local.as_mut_ptr() } else { &mut *shadow_entry };
        // Only the scalar fields are written eagerly; the arrays are filled up to their used length.
        e.site = h.site;
        // A record kept while the sampling policy was thinning this site says so.
        e.rec_flags = if mask != 0 { p::RF_SAMPLED } else { 0 };
        e.tid = ring::teb_tid();
        e.ret_addr = return_address as u64;
        e.slot = slot as usize;
        e.buflen = 0;
        e.buf_addr = 0;
        e.buf_on_return = false;
        if want_return {
            e.rec_flags |= p::RF_HAS_RETURN;
            if shadow_entry.is_null() {
                e.rec_flags |= p::RF_NO_SHADOW;
            }
        }
        let convention = arch::convention(cfg);
        let nargs = ((cfg.add(p::S_NARGS) as *const u32).read() as usize).min(p::MAX_ARGS);
        for i in 0..nargs {
            e.args[i] = MaybeUninit::new(arch::arg(fr, i, convention));
        }
        // Registers, on an architecture whose records can carry them, follow the arguments.
        let extra = arch::extra_words(fr, flags, e.args.as_mut_ptr().add(nargs) as *mut u64);
        e.nargs = (nargs + extra) as u8;
        // Buffer capture.
        let buf_arg = (cfg.add(p::S_BUF_PTR_ARG) as *const i32).read();
        if (0..16).contains(&buf_arg) {
            let ptr = arch::arg(fr, buf_arg as usize, convention);
            let len_arg = (cfg.add(p::S_BUF_LEN_ARG) as *const i32).read();
            let max = ((cfg.add(p::S_BUF_MAX) as *const u32).read() as usize).min(p::BUF_MAX);
            let mut rf = 0u8;
            let want = if flags & (p::F_BUF_WIDE | p::F_BUF_CSTR) != 0 {
                max
            } else if len_arg >= 0 {
                let w = arch::arg(fr, len_arg as usize, convention) as u32 as usize;
                if w > max {
                    rf |= p::RF_BUF_TRUNC;
                }
                w.min(max)
            } else {
                ((cfg.add(p::S_BUF_FIXED) as *const u32).read() as usize).min(max)
            };
            if flags & p::F_BUF_WIDE != 0 {
                rf |= p::RF_BUF_WIDE;
            }
            if ptr != 0 {
                e.buf_addr = ptr;
                e.buf_ptr = ptr;
                e.buf_len = want as u32;
                e.buf_mode = flags;
                e.rec_flags |= rf;
                if flags & p::F_BUF_ON_RETURN != 0 && want_return && !shadow_entry.is_null() {
                    e.buf_on_return = true;
                } else {
                    let (n, more, failed) = capture(e.buf.as_mut_ptr(), ptr, want, flags);
                    e.buflen = n as u16;
                    e.rec_flags |= more;
                    if failed {
                        e.rec_flags |= p::RF_BUF_FAILED;
                        ring::bump32(ring, p::R_READ_FAILED);
                    }
                }
            }
        }
        e.nstack = 0;
        if flags & p::F_STACK != 0 {
            let depth = ((cfg.add(p::S_STACK_DEPTH) as *const u32).read() as usize).min(p::MAX_STACK);
            e.nstack = arch::walk(h.addr, slot, fr, saved, flags, depth, e.stack.as_mut_ptr() as *mut u64) as u8;
        }
        e.tsc = ring::now();

        if !shadow_entry.is_null() {
            *slot = RET_STUB.load(Ordering::Relaxed);
        } else {
            ring::emit(ring, e, false, 0, 0, 0);
        }
        if flags & p::F_PAUSE != 0 {
            pause::park(h.site, fr);
        }
    }
}

/// Finish the record of a call that returned: a buffer wanted at return is read now, then the record goes to the ring.
pub(crate) unsafe fn complete_return(e: &mut Entry, ring: *mut u8, tsc_end: u64, retval: u64, last_error: u32) {
    unsafe {
        if e.buf_on_return {
            let (n, more, failed) = capture(e.buf.as_mut_ptr(), e.buf_ptr, e.buf_len as usize, e.buf_mode);
            e.buflen = n as u16;
            e.rec_flags |= more;
            if failed {
                e.rec_flags |= p::RF_BUF_FAILED;
                if !ring.is_null() {
                    ring::bump32(ring, p::R_READ_FAILED);
                }
            }
        }
        if !ring.is_null() {
            ring::emit(ring, e, true, tsc_end, retval, last_error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_qword_writes_a_misaligned_word_without_touching_neighbours() {
        #[repr(align(64))]
        struct Line([u8; 64]);
        let mut line = Line([0xAA; 64]);
        let addr = line.0.as_mut_ptr() as usize + 3; // misaligned, still inside the cache line
        // SAFETY: addr..addr+8 is inside `line`, which is writable and 64-byte aligned.
        unsafe { arch::store_qword(addr, 0x0102_0304_0506_0708) };
        assert_eq!(&line.0[3..11], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert!(line.0[..3].iter().chain(&line.0[11..]).all(|&b| b == 0xAA));
    }
}
