//! Hardware watchpoints through the debug registers. The host sets DR0-3/DR7 on every thread (SetThreadContext on a
//! suspended thread); the agent's vectored handler records the hits. A slot is a state machine
//! `arming -> armed -> disarming -> clear | tainted` that reaches `clear` only through a DR7 readback of every
//! thread.
use crate::authorize::Action;
use crate::memory::{Gate, MemError};
use crate::session::Session;
use hy_agent_proto as proto;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Threading::*;

pub const SLOTS: usize = proto::MAX_WATCH;
pub const DISARM_ATTEMPTS: usize = 5;
pub const DISARM_PAUSE: Duration = Duration::from_millis(20);
/// How long the agent may take to finish the pass over the threads it is in.
const HOLD_WAIT: Duration = Duration::from_secs(2);
const CONTEXT_DEBUG_REGISTERS_AMD64: CONTEXT_FLAGS = 0x0010_0010;
const WOW64_CONTEXT_DEBUG_REGISTERS: u32 = 0x0001_0010;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Arming,
    Armed,
    Disarming,
    Clear,
    Tainted,
}

impl Phase {
    pub fn can_move_to(self, to: Phase) -> bool {
        use Phase::*;
        matches!(
            (self, to),
            (Arming, Armed) | (Arming, Disarming) | (Armed, Disarming) | (Disarming, Clear) | (Disarming, Tainted) | (Tainted, Disarming)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Write,
    ReadWrite,
}

#[derive(Clone, Debug)]
pub struct WatchSlot {
    pub address: u64,
    pub size: u32,
    pub kind: Kind,
    pub phase: Phase,
    pub threads: HashSet<u32>,
}

#[derive(Default)]
pub struct WatchState {
    pub slots: [Option<WatchSlot>; SLOTS],
}

fn dr7_bits(slot: usize, size: u32, kind: Kind) -> u64 {
    let rw: u64 = if kind == Kind::Write { 0b01 } else { 0b11 };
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

/// CONTEXT must sit on a 16-byte boundary; the windows-sys type does not promise it.
#[repr(C, align(16))]
struct Ctx(CONTEXT);

struct Thread(HANDLE);
impl Drop for Thread {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// A thread's debug registers, whichever context its process's bitness calls for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DebugRegisters {
    address: [u64; SLOTS],
    dr6: u64,
    dr7: u64,
}

fn get_debug_registers(thread: HANDLE, wow64: bool) -> Result<DebugRegisters, std::io::Error> {
    // SAFETY: the thread is suspended and its handle has THREAD_GET_CONTEXT; all-zero is a valid context of either kind.
    unsafe {
        if wow64 {
            let mut c: WOW64_CONTEXT = core::mem::zeroed();
            c.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
            if Wow64GetThreadContext(thread, &mut c) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            return Ok(DebugRegisters {
                address: [c.Dr0.into(), c.Dr1.into(), c.Dr2.into(), c.Dr3.into()],
                dr6: c.Dr6.into(),
                dr7: c.Dr7.into(),
            });
        }
        let mut c: Ctx = core::mem::zeroed();
        c.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        if GetThreadContext(thread, &mut c.0) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(DebugRegisters { address: [c.0.Dr0, c.0.Dr1, c.0.Dr2, c.0.Dr3], dr6: c.0.Dr6, dr7: c.0.Dr7 })
    }
}

fn set_debug_registers(thread: HANDLE, wow64: bool, regs: &DebugRegisters) -> Result<(), std::io::Error> {
    // SAFETY: the thread is suspended and its handle has THREAD_SET_CONTEXT; the flags limit the write to the debug registers.
    let ok = unsafe {
        if wow64 {
            let mut c: WOW64_CONTEXT = core::mem::zeroed();
            c.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
            (c.Dr0, c.Dr1, c.Dr2, c.Dr3) = (regs.address[0] as u32, regs.address[1] as u32, regs.address[2] as u32, regs.address[3] as u32);
            (c.Dr6, c.Dr7) = (regs.dr6 as u32, regs.dr7 as u32);
            Wow64SetThreadContext(thread, &c)
        } else {
            let mut c: Ctx = core::mem::zeroed();
            c.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
            (c.0.Dr0, c.0.Dr1, c.0.Dr2, c.0.Dr3) = (regs.address[0], regs.address[1], regs.address[2], regs.address[3]);
            (c.0.Dr6, c.0.Dr7) = (regs.dr6, regs.dr7);
            SetThreadContext(thread, &c.0)
        }
    };
    if ok == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

/// Set or clear one slot on a thread. Returns the DR7 read back afterwards, `None` when the thread is gone.
fn program_thread(tid: u32, wow64: bool, slot: usize, program: Option<(u64, u64)>) -> Result<Option<u64>, std::io::Error> {
    unsafe {
        let h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, 0, tid);
        if h.is_null() {
            let e = std::io::Error::last_os_error();
            return if e.raw_os_error() == Some(87) { Ok(None) } else { Err(e) };
        }
        let t = Thread(h);
        if SuspendThread(t.0) == u32::MAX {
            return Ok(None);
        }
        let result = (|| {
            let mut regs = get_debug_registers(t.0, wow64)?;
            match program {
                Some((addr, bits)) => {
                    regs.address[slot] = addr;
                    regs.dr7 = (regs.dr7 & !dr7_mask(slot)) | bits;
                }
                None => {
                    regs.dr7 &= !dr7_mask(slot);
                    regs.address[slot] = 0;
                }
            }
            regs.dr6 = 0;
            set_debug_registers(t.0, wow64, &regs)?;
            Ok(Some(get_debug_registers(t.0, wow64)?.dr7))
        })();
        ResumeThread(t.0);
        result
    }
}

/// Read DR7 of a thread without changing it. `None` when the thread is gone or cannot be suspended.
fn read_thread_dr7(tid: u32, wow64: bool) -> Option<u64> {
    unsafe {
        let h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, 0, tid);
        if h.is_null() {
            return None;
        }
        let t = Thread(h);
        if SuspendThread(t.0) == u32::MAX {
            return None;
        }
        let regs = get_debug_registers(t.0, wow64);
        ResumeThread(t.0);
        regs.ok().map(|regs| regs.dr7)
    }
}

impl Session {
    /// Runs CHANGE while the agent's own programming of the threads stands still, so neither undoes the other's registers. `None`
    /// when the agent did not finish its pass in time.
    fn with_watch_hold<T>(&mut self, change: impl FnOnce(&mut Self) -> T) -> Option<T> {
        let (hold, busy) = (self.shared_u32(proto::H_WATCH_HOLD), self.shared_u32(proto::H_WATCH_BUSY));
        hold.store(1, Ordering::SeqCst);
        let deadline = Instant::now() + HOLD_WAIT;
        while busy.load(Ordering::SeqCst) != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        // a target that ended in the middle of a pass has no thread left to change
        let still = busy.load(Ordering::SeqCst) == 0 || self.threads().is_empty();
        let done = still.then(|| change(self));
        self.shared_u32(proto::H_WATCH_HOLD).store(0, Ordering::SeqCst);
        done
    }

    fn shared_u32<'a>(&self, offset: usize) -> &'a AtomicU32 {
        // SAFETY: an aligned u32 of the header.
        unsafe { &*(self.view.add(offset) as *const AtomicU32) }
    }

    /// Arm a hardware watch. Needs the policy gate; size 1/2/4/8, naturally aligned, data memory only.
    pub fn arm_watch(&mut self, gate: &Gate, address: u64, size: u32, kind: Kind, limit: u32) -> Result<usize, MemError> {
        if ![1, 2, 4, 8].contains(&size) || !address.is_multiple_of(size as u64) {
            return Err(MemError::BadRequest("a watch is 1, 2, 4 or 8 bytes and naturally aligned".into()));
        }
        self.identity.verify().map_err(|e| MemError::BadRequest(e.to_string()))?;
        if let Gate::Authorized(a) = gate {
            let module = self.module_of(address);
            a.check(Action::Watch, address, size as u64, module.as_ref()).map_err(MemError::Refused)?;
        }
        self.require_data_span(address, size as u64)?;
        let slot = (0..SLOTS)
            .find(|&i| self.watch.slots[i].as_ref().is_none_or(|w| w.phase == Phase::Clear))
            .ok_or_else(|| MemError::BadRequest("all four debug-register slots are in use".into()))?;
        self.with_watch_hold(|session| session.arm_slot(slot, address, size, kind, limit))
            .unwrap_or_else(|| Err(MemError::BadRequest("arming failed: the agent did not finish its pass over the threads".into())))
    }

    fn arm_slot(&mut self, slot: usize, address: u64, size: u32, kind: Kind, limit: u32) -> Result<usize, MemError> {
        self.watch.slots[slot] = Some(WatchSlot { address, size, kind, phase: Phase::Arming, threads: HashSet::new() });
        // The agent's handler owns every single-step from now on; publish the slot before any register is set.
        let w = proto::watch_offset(slot);
        self.wr32(w + proto::W_HITS, 0);
        self.wr32(w + proto::W_LIMIT, limit);
        self.wr32(w + proto::W_LEN, size);
        self.wr32(w + proto::W_KIND, if kind == Kind::Write { 1 } else { 3 });
        unsafe { (self.view.add(w + proto::W_ADDR) as *mut u64).write_volatile(address) };
        self.wr32(w + proto::W_ARMED, 1);
        self.wr32(proto::H_WATCH_SEEN, 1);
        let bits = dr7_bits(slot, size, kind);
        for tid in self.threads() {
            match program_thread(tid, self.wow64, slot, Some((address, bits))) {
                Ok(Some(dr7)) if dr7 & bits == bits => {
                    self.watch.slots[slot].as_mut().unwrap().threads.insert(tid);
                }
                Ok(None) => {}
                other => {
                    let why = match other {
                        Ok(Some(dr7)) => format!("thread {tid} read back DR7 {dr7:#x}"),
                        Err(e) => format!("thread {tid}: {e}"),
                        Ok(None) => unreachable!(),
                    };
                    let _ = self.disarm_slot(slot);
                    return Err(MemError::BadRequest(format!("arming failed: {why}")));
                }
            }
        }
        self.watch.slots[slot].as_mut().unwrap().phase = Phase::Armed;
        Ok(slot)
    }

    /// Program the armed slots into threads created since the last call (the agent cannot, so the host polls).
    pub fn sync_watch_threads(&mut self) {
        if self.watch.slots.iter().flatten().any(|w| w.phase == Phase::Armed) {
            let _ = self.with_watch_hold(Self::sync_slots);
        }
    }

    fn sync_slots(&mut self) {
        let tids = self.threads();
        for slot in 0..SLOTS {
            let Some(w) = self.watch.slots[slot].as_ref().filter(|w| w.phase == Phase::Armed) else {
                continue;
            };
            let (addr, bits) = (w.address, dr7_bits(slot, w.size, w.kind));
            for &tid in tids.iter().filter(|t| !w.threads.contains(t)).collect::<Vec<_>>() {
                if let Ok(Some(dr7)) = program_thread(tid, self.wow64, slot, Some((addr, bits)))
                    && dr7 & bits == bits
                {
                    self.watch.slots[slot].as_mut().unwrap().threads.insert(tid);
                }
            }
        }
    }

    /// Disarm a slot. `Clear` only after a DR7 readback of every live thread shows the slot off; otherwise `Tainted`
    /// (a tainted target must not be detached: an armed register with no handler kills the thread with 0x80000004).
    pub fn disarm_watch(&mut self, slot: usize) -> Result<Phase, MemError> {
        self.with_watch_hold(|session| session.disarm_slot(slot))
            .unwrap_or_else(|| Err(MemError::BadRequest("disarming failed: the agent did not finish its pass over the threads".into())))
    }

    fn disarm_slot(&mut self, slot: usize) -> Result<Phase, MemError> {
        let Some(w) = self.watch.slots.get_mut(slot).and_then(|w| w.as_mut()) else {
            return Err(MemError::BadRequest(format!("slot {slot} is not in use")));
        };
        if !w.phase.can_move_to(Phase::Disarming) {
            return Err(MemError::BadRequest(format!("slot {slot} is {:?}", w.phase)));
        }
        w.phase = Phase::Disarming;
        // also when the slot ends up tainted: the agent must not give a new thread a watch that is on its way out
        self.wr32(proto::watch_offset(slot) + proto::W_ARMED, 0);
        let mask = dr7_mask(slot);
        let mut clean = false;
        for attempt in 0..DISARM_ATTEMPTS {
            clean = true;
            for tid in self.threads() {
                match program_thread(tid, self.wow64, slot, None) {
                    Ok(Some(dr7)) if dr7 & mask == 0 => {}
                    Ok(None) => {}
                    _ => clean = false,
                }
            }
            if clean {
                break;
            }
            if attempt + 1 < DISARM_ATTEMPTS {
                std::thread::sleep(DISARM_PAUSE);
            }
        }
        let phase = if clean { Phase::Clear } else { Phase::Tainted };
        self.watch.slots[slot].as_mut().unwrap().phase = phase;
        Ok(phase)
    }

    /// DR7 of every thread of the target, read fresh: `(readable rows as (tid, dr7), tids that could not be read)`.
    /// A thread that exited between the listing and the read is not "unreadable": it is gone.
    pub fn read_dr7(&self) -> (Vec<(u32, u64)>, Vec<u32>) {
        let (mut rows, mut unreadable) = (Vec::new(), Vec::new());
        for tid in self.threads() {
            match read_thread_dr7(tid, self.wow64) {
                Some(dr7) => rows.push((tid, dr7)),
                None if self.threads().contains(&tid) => unreadable.push(tid),
                None => {}
            }
        }
        (rows, unreadable)
    }

    /// The threads a slot has been programmed into (sorted).
    pub fn watch_threads(&self, slot: usize) -> Vec<u32> {
        let mut v: Vec<u32> =
            self.watch.slots.get(slot).and_then(|w| w.as_ref()).map(|w| w.threads.iter().copied().collect()).unwrap_or_default();
        v.sort_unstable();
        v
    }

    pub fn watch_hits(&self, slot: usize) -> u32 {
        self.rd32(proto::watch_offset(slot) + proto::W_HITS)
    }

    /// True when any slot is tainted: detach is refused unless the owner forces it.
    pub fn watch_tainted(&self) -> bool {
        self.watch.slots.iter().flatten().any(|w| w.phase == Phase::Tainted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_edges() {
        use Phase::*;
        assert!(Arming.can_move_to(Armed));
        assert!(Armed.can_move_to(Disarming));
        assert!(Disarming.can_move_to(Clear));
        assert!(Disarming.can_move_to(Tainted));
        assert!(Tainted.can_move_to(Disarming));
        assert!(!Clear.can_move_to(Armed));
        assert!(!Armed.can_move_to(Clear));
    }

    #[test]
    fn dr7_encoding() {
        // slot 1, 4 bytes, write: L1 = bit 2; RW1 = 01 at 20; LEN1 = 11 at 22.
        assert_eq!(dr7_bits(1, 4, Kind::Write), (1 << 2) | (0b01 << 20) | (0b11 << 22));
        assert_eq!(dr7_bits(0, 8, Kind::ReadWrite), 1 | (0b11 << 16) | (0b10 << 18));
        assert_eq!(dr7_mask(2) & dr7_bits(2, 2, Kind::Write), dr7_bits(2, 2, Kind::Write));
    }
}

#[cfg(test)]
mod abi {
    #[test]
    fn context_is_16_aligned() {
        assert_eq!(core::mem::align_of::<super::Ctx>(), 16);
        assert_eq!(core::mem::size_of::<windows_sys::Win32::System::Diagnostics::Debug::CONTEXT>(), 1232);
    }
}
