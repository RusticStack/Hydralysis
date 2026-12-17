//! Vectored exception handler for hardware watchpoints. The host arms the debug registers (SetThreadContext on
//! every thread); this handler absorbs the single-step trap, records the hit and clears DR6.
use crate::{a32, arch, ring};
use core::sync::atomic::{AtomicU32, Ordering};
use hy_agent_proto as p;
use std::sync::{Mutex, MutexGuard};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::Threading::*;

const SINGLE_STEP: i32 = 0x8000_0004u32 as i32;
const CONTINUE_EXECUTION: i32 = -1;
const CONTINUE_SEARCH: i32 = 0;

pub unsafe extern "system" fn veh(ep: *mut EXCEPTION_POINTERS) -> i32 {
    unsafe {
        let rec = (*ep).ExceptionRecord;
        if (*rec).ExceptionCode != SINGLE_STEP {
            return CONTINUE_SEARCH;
        }
        let sec = ring::section();
        if sec.is_null() {
            return CONTINUE_SEARCH;
        }
        // Once any watch existed every single-step is ours: a trap raised just before a disarm is delivered after it
        // and must still be absorbed, or the thread dies with 0x80000004.
        let seen = &*(sec.add(p::H_WATCH_SEEN) as *const AtomicU32);
        if seen.load(Ordering::Acquire) == 0 {
            (&*(sec.add(p::H_VEH_FOREIGN) as *const AtomicU32)).fetch_add(1, Ordering::Relaxed);
            return CONTINUE_SEARCH;
        }
        let ctx = (*ep).ContextRecord;
        let (pc, dr6) = arch::exception_debug_state(ctx);
        let bits = (dr6 & 0xF) as u32;
        for s in 0..p::MAX_WATCH {
            if bits & (1 << s) == 0 {
                continue;
            }
            let w = sec.add(p::watch_offset(s));
            let hits = &*(w.add(p::W_HITS) as *const AtomicU32);
            let n = hits.fetch_add(1, Ordering::AcqRel);
            let limit = (w.add(p::W_LIMIT) as *const u32).read_volatile();
            if limit == 0 || n < limit {
                let addr = (w.add(p::W_ADDR) as *const u64).read_volatile();
                ring::push_event(p::EV_WATCH_HIT, 0, s as u32, [pc, dr6, addr, bits as u64, 0]);
            }
        }
        arch::clear_dr6(ctx);
        CONTINUE_EXECUTION
    }
}

// The host programs every thread it can see when a watch is armed, but hardware debug registers are per-thread and a
// thread created afterwards would otherwise depend on the host happening to poll in time. The agent's control thread
// therefore keeps watch slots programmed from inside the target; it uses the native context type, which also avoids
// the host's WOW64 boundary for 32-bit targets.
static PROGRAMMED_THREADS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

fn programmed_threads() -> MutexGuard<'static, Vec<u32>> {
    PROGRAMMED_THREADS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn dr7_bits(slot: usize, size: u32, kind: u32) -> u64 {
    let rw: u64 = if kind == 1 { 0b01 } else { 0b11 };
    let len: u64 = match size {
        1 => 0b00,
        2 => 0b01,
        4 => 0b11,
        _ => 0b10,
    };
    (1u64 << (2 * slot)) | (rw << (16 + 4 * slot)) | (len << (18 + 4 * slot))
}

fn dr7_mask(slot: usize) -> u64 {
    (0b11u64 << (2 * slot)) | (0xFu64 << (16 + 4 * slot))
}

#[cfg(target_arch = "x86_64")]
const DEBUG_CONTEXT_FLAGS: u32 = 0x0010_0010;
#[cfg(target_arch = "x86")]
const DEBUG_CONTEXT_FLAGS: u32 = 0x0001_0010;

#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

#[cfg(target_arch = "x86_64")]
fn dr7_of(context: &CONTEXT) -> u64 {
    context.Dr7
}

#[cfg(target_arch = "x86")]
fn dr7_of(context: &CONTEXT) -> u64 {
    u64::from(context.Dr7)
}

/// Whether any slot is currently armed in the shared table.
pub unsafe fn watches_active() -> bool {
    unsafe {
        let sec = ring::section();
        if sec.is_null() {
            return false;
        }
        (0..p::MAX_WATCH).any(|slot| (sec.add(p::watch_offset(slot) + p::W_ARMED) as *const u32).read_volatile() != 0)
    }
}

fn armed_slots(sec: *mut u8) -> [(u64, u64); p::MAX_WATCH] {
    let mut slots = [(0, 0); p::MAX_WATCH];
    unsafe {
        for (slot, out) in slots.iter_mut().enumerate() {
            let w = sec.add(p::watch_offset(slot));
            if (w.add(p::W_ARMED) as *const u32).read_volatile() == 0 {
                continue;
            }
            let size = (w.add(p::W_LEN) as *const u32).read_volatile();
            let kind = (w.add(p::W_KIND) as *const u32).read_volatile();
            if ![1, 2, 4, 8].contains(&size) || ![1, 3].contains(&kind) {
                continue;
            }
            let address = (w.add(p::W_ADDR) as *const u64).read_volatile();
            *out = (address, dr7_bits(slot, size, kind));
        }
    }
    slots
}

fn set_slot_address(context: &mut CONTEXT, slot: usize, address: u64) {
    match slot {
        0 => context.Dr0 = address as _,
        1 => context.Dr1 = address as _,
        2 => context.Dr2 = address as _,
        _ => context.Dr3 = address as _,
    }
}

unsafe fn program_thread(thread_id: u32, slots: &[(u64, u64); p::MAX_WATCH]) -> bool {
    unsafe {
        let thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, 0, thread_id);
        if thread.is_null() {
            return false;
        }
        let mut ok = false;
        if SuspendThread(thread) != u32::MAX {
            let mut context = AlignedContext(CONTEXT::default());
            context.0.ContextFlags = DEBUG_CONTEXT_FLAGS;
            if GetThreadContext(thread, &mut context.0) != 0 {
                let mut dr7 = dr7_of(&context.0);
                for (slot, &(address, bits)) in slots.iter().enumerate() {
                    if bits == 0 {
                        continue;
                    }
                    set_slot_address(&mut context.0, slot, address);
                    dr7 = (dr7 & !dr7_mask(slot)) | bits;
                }
                context.0.Dr6 = 0;
                context.0.Dr7 = dr7 as _;
                ok = SetThreadContext(thread, &context.0) != 0;
            }
            ResumeThread(thread);
        }
        CloseHandle(thread);
        ok
    }
}

/// Says a pass over the threads runs, and stops saying so on every way out of it.
struct Pass(*mut u8);
impl Drop for Pass {
    fn drop(&mut self) {
        a32(self.0, p::H_WATCH_BUSY).store(0, Ordering::SeqCst);
    }
}

/// Program newly-created threads of this process with the currently armed watch slots.
///
/// Threads are remembered because suspending every thread continuously would be needlessly disruptive; when no watch is active
/// the remembered set is dropped so a later watch starts clean.
pub unsafe fn service_watch_threads() {
    unsafe {
        let sec = ring::section();
        if sec.is_null() || a32(sec, p::H_STATUS).load(Ordering::Acquire) != 1 {
            return;
        }
        // The host changes the same registers. Either it sees this pass and waits for its end, or the pass sees the hold and
        // leaves; without that a disarmed slot came back from the list read below.
        a32(sec, p::H_WATCH_BUSY).store(1, Ordering::SeqCst);
        let _pass = Pass(sec);
        if a32(sec, p::H_WATCH_HOLD).load(Ordering::SeqCst) != 0 {
            return;
        }
        if !watches_active() {
            let mut programmed = programmed_threads();
            programmed.clear();
            a32(sec, p::H_WATCH_THREADS).store(0, Ordering::Release);
            return;
        }
        let slots = armed_slots(sec);
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return;
        }
        let mut entry: THREADENTRY32 = core::mem::zeroed();
        entry.dwSize = core::mem::size_of::<THREADENTRY32>() as u32;
        let pid = GetCurrentProcessId();
        let own = GetCurrentThreadId();
        let mut live = Vec::new();
        let mut has = Thread32First(snapshot, &mut entry) != 0;
        while has {
            let thread_id = entry.th32ThreadID;
            if entry.th32OwnerProcessID == pid {
                live.push(thread_id);
                if thread_id != own && !programmed_threads().contains(&thread_id) && program_thread(thread_id, &slots) {
                    programmed_threads().push(thread_id);
                }
            }
            has = Thread32Next(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
        // Thread ids are reusable. Forget every id whose thread exited, or a later thread that reuses it would run
        // without the watch registers.
        let mut programmed = programmed_threads();
        programmed.retain(|thread_id| live.contains(thread_id));
        a32(sec, p::H_WATCH_THREADS).store(programmed.len() as u32, Ordering::Release);
    }
}
