//! Live tests of the 32-bit agent: a 64-bit host, a real WOW64 process (`hy-fixture32`), the real i686 agent DLL.
//!
//! Injected code that is wrong takes the target down, so nearly every test ends on the target's exit code and on the target's own check
//! of the answers it got back from the hooked functions: a stub that corrupts a register or the stack shows up as exit 3 or a crash.
#![cfg(windows)]

use hy_runtime::authorize::{Authorization, normalize};
use hy_runtime::memory::{Gate, MemError};
use hy_runtime::pe_exports;
use hy_runtime::proto::{self, Hit};
use hy_runtime::session::{Session, SiteSpec};
use hy_runtime::watch::{Kind, Phase};
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const TARGET: &str = "i686-pc-windows-msvc";
const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;

/// A target suspended by a test that failed would stay for good, and hold its file against the next build: everything this run starts
/// is in a job that ends with it.
fn targets_end_with_this_run() {
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: the handle stays open for the life of the process on purpose; the struct is what the call reads, with its size.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
        assert_ne!(SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size), 0);
        assert_ne!(AssignProcessToJobObject(job, GetCurrentProcess()), 0);
    }
}

/// The agent and the fixture for `i686-pc-windows-msvc`, built once for the whole run.
fn built() -> &'static (PathBuf, PathBuf) {
    static BUILT: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    BUILT.get_or_init(|| {
        targets_end_with_this_run();
        let exe = std::env::current_exe().unwrap();
        let root = exe.parent().unwrap().parent().unwrap().parent().unwrap().to_path_buf();
        let profile = if cfg!(debug_assertions) { "debug" } else { "release" };
        let mut cmd = std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
        cmd.args(["build", "--jobs", "2", "--target", TARGET, "-p", "hy-agent-dll", "-p", "hy-fixture32"])
            .current_dir(env!("CARGO_MANIFEST_DIR"));
        if !cfg!(debug_assertions) {
            cmd.arg("--release");
        }
        assert!(cmd.status().unwrap().success(), "building for {TARGET} failed");
        let dir = root.join(TARGET).join(profile);
        let (dll, fixture) = (dir.join("hy_agent_dll.dll"), dir.join("hy-fixture32.exe"));
        assert!(dll.is_file() && fixture.is_file(), "{} has no agent or fixture", dir.display());
        (dll, fixture)
    })
}

fn agent() -> &'static Path {
    &built().0
}

fn fixture() -> &'static Path {
    &built().1
}

fn work(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join("hy-runtime-tests").join(format!("x86-{name}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

fn text(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn kv(out: &str, key: &str) -> String {
    out.split_whitespace().find_map(|w| w.strip_prefix(key)).map(str::to_string).unwrap_or_else(|| panic!("{key} not in {out:?}"))
}

fn wait_for(path: &Path, needle: &str, timeout: Duration) -> String {
    let end = Instant::now() + timeout;
    loop {
        let t = text(path);
        if t.contains(needle) {
            return t;
        }
        assert!(Instant::now() < end, "{needle} never appeared in {t:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait_exit(s: &mut Session, timeout: Duration, mut tick: impl FnMut(&mut Session)) {
    let end = Instant::now() + timeout;
    while s.running() {
        if Instant::now() >= end {
            s.terminate();
            panic!("target did not exit in {timeout:?}");
        }
        tick(s);
        std::thread::sleep(Duration::from_millis(2));
    }
    tick(s);
}

fn run_collect(s: &mut Session, timeout: Duration) -> Vec<Hit> {
    let mut hits = Vec::new();
    wait_exit(s, timeout, |s| hits.extend(s.drain()));
    hits
}

/// Where everything is in the fixture: the names `info` prints, and the image for the expected bytes.
struct Fixture {
    rva: HashMap<String, u64>,
    image: Vec<u8>,
}

impl Fixture {
    fn load() -> &'static Fixture {
        static INFO: OnceLock<Fixture> = OnceLock::new();
        INFO.get_or_init(|| {
            let out = std::process::Command::new(fixture()).arg("info").output().unwrap();
            assert!(out.status.success());
            let mut rva = HashMap::new();
            for word in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                if let Some((k, v)) = word.split_once('=')
                    && let Ok(value) = u64::from_str_radix(v, 16)
                {
                    rva.insert(k.to_string(), value);
                }
            }
            Fixture { rva, image: std::fs::read(fixture()).unwrap() }
        })
    }

    fn at(&self, name: &str) -> u64 {
        self.rva[name]
    }

    fn site(&self, name: &str) -> SiteSpec {
        let rva = self.at(name);
        SiteSpec::new(rva, pe_exports::bytes_at_rva(&self.image, rva as u32, 16).unwrap().to_vec())
    }

    /// `fx_hit` under the name `info` gives it.
    fn hit_site(&self) -> SiteSpec {
        self.site("RVA")
    }
}

fn spawn_armed(args: &[&str], sites: &[SiteSpec], out: &Path) -> Session {
    let mut s = Session::spawn_with(fixture(), &strings(args), sites, Some(out)).expect("spawn");
    s.inject(agent()).expect("inject");
    s
}

fn fx_answer(x: u32) -> u32 {
    x.wrapping_mul(0x7F4A_7C15).rotate_left(13) ^ x
}

/// A site's outcome on a target that ran to its end, with the target's own verdict checked first.
fn finished(s: &mut Session, out: &Path) -> Vec<Hit> {
    let hits = run_collect(s, Duration::from_secs(60));
    assert_eq!(s.exit_code(), Some(0), "target output: {}", text(out));
    assert!(text(out).contains("DONE"), "{}", text(out));
    hits
}

// ---------------------------------------------------------------- injection

/// The primary thread has not run, so the 32-bit `kernel32` is not in the process yet: the host has to bring it in.
#[test]
fn a_suspended_spawn_gets_the_agent_and_every_call_is_recorded() {
    let fx = Fixture::load();
    let out = work("spawn").join("out.txt");
    let mut site = fx.hit_site();
    site.nargs = 1;
    site.flags = proto::F_RETURN;
    let mut s = Session::spawn_with(fixture(), &strings(&["calls", "200"]), &[site], Some(&out)).unwrap();
    s.inject(agent()).expect("the suspended spawn takes the agent");
    assert_eq!(s.site_status(0), (proto::SITE_ARMED, 0), "the site was armed before the first instruction of the target");
    s.resume();
    let hits = finished(&mut s, &out);
    assert_eq!(hits.len(), 200);
    for (i, h) in hits.iter().enumerate() {
        assert_eq!(h.args, vec![i as u64], "the argument of call {i}");
        assert_eq!(h.retval as u32, fx_answer(i as u32), "the answer of call {i}");
        assert_ne!(h.flags & proto::RF_RETURNED, 0);
        assert!(h.tsc_end >= h.tsc && h.tsc > 0);
        assert_ne!(h.ret_addr, 0);
    }
    let c = s.counters();
    assert_eq!((c.sites[0].hits, c.sites[0].kept, c.dropped, c.unreturned), (200, 200, 0, 0));
}

#[test]
fn a_running_target_takes_the_agent_and_a_site_armed_live() {
    let fx = Fixture::load();
    let dir = work("attach");
    let out = dir.join("out.txt");
    let gate = dir.join("go");
    let mut s = Session::spawn_with(fixture(), &strings(&["spin", "2", "50000", gate.to_str().unwrap()]), &[], Some(&out)).unwrap();
    s.resume();
    std::thread::sleep(Duration::from_millis(100));
    s.inject(agent()).unwrap();
    s.ping().unwrap();
    let mut site = fx.hit_site();
    site.nargs = 1;
    assert_eq!(s.arm_site(0, &site).unwrap(), Ok(()));
    std::fs::write(&gate, b"").unwrap();
    let hits = finished(&mut s, &out);
    let c = s.counters();
    assert_eq!(c.sites[0].hits, 100_000);
    assert_eq!(hits.len() as u64 + c.dropped, 100_000);
}

/// `Session::attach` starts from the process id alone: no handles left over from a spawn.
#[test]
fn attach_by_pid_finds_a_target_that_runs_already() {
    let fx = Fixture::load();
    let dir = work("attach-pid");
    let (out, gate) = (dir.join("out.txt"), dir.join("go"));
    let mut started = Session::spawn_with(fixture(), &strings(&["spin", "1", "1000", gate.to_str().unwrap()]), &[], Some(&out)).unwrap();
    started.resume();
    std::thread::sleep(Duration::from_millis(100));
    let mut site = fx.hit_site();
    site.nargs = 1;
    let mut s = Session::attach(started.pid, &[site]).unwrap();
    s.inject(agent()).unwrap();
    assert_eq!(s.site_status(0), (proto::SITE_ARMED, 0));
    std::fs::write(&gate, b"").unwrap();
    wait_exit(&mut started, Duration::from_secs(30), |_| {});
    assert_eq!(started.exit_code(), Some(0));
    assert!(text(&out).contains("DONE"));
}

/// A library of the wrong width in a target is an error the loader reports late and badly: the host says so before it writes anything.
#[test]
fn the_wrong_library_is_refused_before_anything_is_written() {
    let exe = std::env::current_exe().unwrap();
    let mut cmd = std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.args(["build", "--jobs", "2", "-p", "hy-agent-dll"]).current_dir(env!("CARGO_MANIFEST_DIR"));
    if !cfg!(debug_assertions) {
        cmd.arg("--release");
    }
    assert!(cmd.status().unwrap().success(), "building the 64-bit agent failed");
    let agent64 = exe.parent().unwrap().parent().unwrap().join("hy_agent_dll.dll");

    let out = work("wrong").join("out.txt");
    let mut s = Session::spawn_with(fixture(), &strings(&["calls", "1"]), &[], Some(&out)).unwrap();
    let err = s.inject(&agent64).expect_err("a 64-bit library in a 32-bit target");
    assert!(err.to_string().contains("is 64-bit and the target is 32-bit"), "{err}");
    s.terminate();

    let out = work("wrong64").join("out.txt");
    let mut s = Session::spawn_with(Path::new(env!("CARGO_BIN_EXE_hy-fixture")), &strings(&["calls", "1"]), &[], Some(&out)).unwrap();
    let err = s.inject(agent()).expect_err("a 32-bit library in a 64-bit target");
    assert!(err.to_string().contains("is 32-bit and the target is 64-bit"), "{err}");
    s.terminate();
}

#[test]
fn modules_are_the_32_bit_ones() {
    let fx = Fixture::load();
    let out = work("modules").join("out.txt");
    let s = spawn_armed(&["pause"], &[], &out);
    let modules = s.modules().unwrap();
    assert!(modules.iter().all(|m| m.base < 1 << 32), "only what a 32-bit reader can reach");
    let mut bases: Vec<u64> = modules.iter().map(|m| m.base).collect();
    bases.sort_unstable();
    bases.dedup();
    assert_eq!(bases.len(), modules.len(), "each module once, the executable too: {modules:?}");
    let main = modules.iter().find(|m| m.name.eq_ignore_ascii_case("hy-fixture32.exe")).expect("the exe");
    assert!(modules.iter().any(|m| m.name.eq_ignore_ascii_case("kernel32.dll")));
    let bytes = s.read_memory(main.base + fx.at("RVA"), 16).unwrap();
    assert_eq!(bytes, pe_exports::bytes_at_rva(&fx.image, fx.at("RVA") as u32, 16).unwrap());
    assert!(s.read_memory(1 << 33, 8).is_err(), "above 4 GiB the target has nothing of its own");
    s.terminate();
}

// ---------------------------------------------------------------- calling conventions

/// One record per call, with the arguments the convention puts where the reader looks. The target checks every answer against what the
/// body computes, so a callee that cleans the stack (`ret N`) under a hook cannot go wrong without an exit 3 or a crash.
#[test]
fn every_calling_convention_reads_its_arguments_and_its_return() {
    let fx = Fixture::load();
    let table = [
        ("CDECL", proto::CONV_NATIVE, 3u32),
        ("STDCALL", proto::CONV_NATIVE, 3),
        ("THISCALL", proto::CONV_THISCALL, 3),
        ("FASTCALL", proto::CONV_FASTCALL, 4),
    ];
    let sites: Vec<SiteSpec> = table
        .iter()
        .map(|(name, convention, nargs)| {
            let mut site = fx.site(name);
            site.convention = *convention;
            site.nargs = *nargs;
            site.flags = proto::F_RETURN;
            site
        })
        .collect();
    let out = work("conv").join("out.txt");
    let mut s = spawn_armed(&["conv", "300"], &sites, &out);
    for (i, row) in table.iter().enumerate() {
        assert_eq!(s.site_status(i), (proto::SITE_ARMED, 0), "{}", row.0);
    }
    s.resume();
    let hits = finished(&mut s, &out);
    let mults: [&[u32]; 4] = [&[3, 5, 7], &[11, 13, 17], &[19, 23, 29], &[31, 37, 41, 43]];
    for (site, (name, _, nargs)) in table.iter().enumerate() {
        let of: Vec<&Hit> = hits.iter().filter(|h| h.site as usize == site).collect();
        assert_eq!(of.len(), 300, "{name}");
        for (i, h) in of.iter().enumerate() {
            let i = i as u32;
            let want: Vec<u64> = [i, i ^ 0x1111, i ^ 0x2222, i ^ 0x3333][..*nargs as usize].iter().map(|v| *v as u64).collect();
            assert_eq!(h.args, want, "{name} call {i}");
            let answer = want.iter().zip(mults[site]).fold(0u32, |sum, (arg, m)| sum ^ (*arg as u32).wrapping_mul(*m));
            assert_eq!(h.retval as u32, answer, "{name} call {i}");
            assert_ne!(h.flags & proto::RF_RETURNED, 0, "{name} call {i}");
        }
    }
    let c = s.counters();
    assert_eq!((c.dropped, c.unreturned), (0, 0));
}

/// Sixteen words removed by the callee: the return stub's entry is found by the slot, far below where the stack ends up.
#[test]
fn a_callee_that_removes_a_large_frame_returns_through_the_stub() {
    let fx = Fixture::load();
    let mut site = fx.site("STDBIG");
    site.nargs = proto::MAX_ARGS as u32;
    site.flags = proto::F_RETURN;
    let out = work("big").join("out.txt");
    let mut s = spawn_armed(&["conv", "100"], &[site], &out);
    s.resume();
    let hits = finished(&mut s, &out);
    assert_eq!(hits.len(), 100);
    for (i, h) in hits.iter().enumerate() {
        assert_eq!(h.args, vec![i as u64; proto::MAX_ARGS]);
        assert_eq!(h.retval as u32, (i as u32).wrapping_mul(16));
    }
    assert_eq!(s.counters().unreturned, 0);
}

#[test]
fn the_registers_are_there_when_a_site_asks_for_them() {
    let fx = Fixture::load();
    let mut site = fx.site("FASTCALL");
    site.convention = proto::CONV_FASTCALL;
    site.nargs = 2;
    site.flags = proto::F_REGS;
    let out = work("regs").join("out.txt");
    let mut s = spawn_armed(&["conv", "20"], &[site], &out);
    s.resume();
    let hits = finished(&mut s, &out);
    assert_eq!(hits.len(), 20);
    for (i, h) in hits.iter().enumerate() {
        let i = i as u64;
        assert_eq!(h.args.len(), 2 + proto::REG_WORDS, "arguments, then eax ecx edx ebx esp ebp esi edi");
        assert_eq!((h.args[0], h.args[1]), (i, i ^ 0x1111));
        assert_eq!((h.args[3], h.args[4]), (i, i ^ 0x1111), "ecx and edx, the same words as the arguments");
        let esp = h.args[6];
        assert_ne!(esp, 0);
        assert_eq!(esp & 3, 0, "a stack pointer is aligned");
    }
}

// ---------------------------------------------------------------- prologues

/// Each of these starts with code a five-byte jump has to replace with care. The target calls them all and checks every answer.
#[test]
fn hooks_at_short_and_relative_prologues_keep_the_function_correct() {
    let fx = Fixture::load();
    let names = ["SHORT5", "RET3", "JMP5", "JMP2", "JCC", "HOT"];
    let sites: Vec<SiteSpec> = names
        .iter()
        .map(|name| {
            let mut site = fx.site(name);
            site.nargs = 1;
            site.flags = proto::F_RETURN;
            site
        })
        .collect();
    let out = work("prologues").join("out.txt");
    let mut s = spawn_armed(&["prologues", "200"], &sites, &out);
    for (i, name) in names.iter().enumerate() {
        assert_eq!(s.site_status(i), (proto::SITE_ARMED, 0), "{name}");
    }
    s.resume();
    let hits = finished(&mut s, &out);
    let count = |i: usize| hits.iter().filter(|h| h.site as usize == i).count();
    assert_eq!(count(0), 200, "SHORT5");
    assert_eq!(count(1), 400, "RET3 is also what CALLS calls");
    assert_eq!(count(2), 200, "JMP5");
    assert_eq!(count(3), 200, "JMP2");
    assert_eq!(count(4), 400, "JCC is called both ways");
    assert_eq!(count(5), 200, "HOT");
    let answers = |i: usize| hits.iter().filter(|h| h.site as usize == i).map(|h| h.retval as u32).collect::<Vec<u32>>();
    assert_eq!(answers(0), (1..=200).collect::<Vec<u32>>(), "the answers of SHORT5, seen by the return stub");
    assert_eq!(answers(2), (2..=201).collect::<Vec<u32>>(), "the thunk's jump was moved into the stub and still lands");
    assert_eq!(answers(3), (3..=202).collect::<Vec<u32>>());
    assert_eq!(answers(5), (4..=203).collect::<Vec<u32>>());
    assert_eq!(s.counters().dropped, 0);
}

/// A hook here would write over the next function or into the target of a branch: refused, and nothing written.
#[test]
fn prologues_that_cannot_take_a_jump_are_refused_and_left_alone() {
    let fx = Fixture::load();
    let names = ["TIGHT", "BACKEDGE", "CALLS"];
    let sites: Vec<SiteSpec> = names.iter().map(|name| fx.site(name)).collect();
    let out = work("refused").join("out.txt");
    let mut s = spawn_armed(&["prologues", "20"], &sites, &out);
    for (i, name) in names.iter().enumerate() {
        assert_eq!(s.site_status(i), (proto::SITE_FAILED, proto::ERR_DECODE), "{name}");
    }
    s.resume();
    let hits = finished(&mut s, &out);
    assert!(hits.is_empty(), "a refused site records nothing");
}

/// A thunk and the function it jumps to, both hooked: one return address, two hooks. The target has to get its true return address back;
/// the thunk's own call cannot return any more, so it counts as unreturned and leaves no record, the same as any frame that was unwound.
#[test]
fn a_tail_call_between_hooked_functions_returns_to_the_true_caller() {
    let fx = Fixture::load();
    let mut outer = fx.site("JMP5");
    outer.nargs = 1;
    outer.flags = proto::F_RETURN;
    let mut inner = fx.site("TARGET");
    inner.nargs = 1;
    inner.flags = proto::F_RETURN;
    let out = work("tail").join("out.txt");
    let mut s = spawn_armed(&["prologues", "50"], &[outer, inner], &out);
    s.resume();
    let hits = finished(&mut s, &out);
    let through: Vec<&Hit> = hits.iter().filter(|h| h.site == 0).collect();
    let direct: Vec<&Hit> = hits.iter().filter(|h| h.site == 1).collect();
    assert!(through.is_empty(), "the thunk's call never returns as such: {} records", through.len());
    assert_eq!(direct.len(), 100, "called directly and through the thunk");
    assert!(direct.iter().all(|h| h.flags & proto::RF_RETURNED != 0), "the function the thunk went to returned");
    let c = s.counters();
    assert_eq!((c.sites[0].hits, c.sites[1].hits, c.unreturned), (50, 100, 50));
}

// ---------------------------------------------------------------- a target that has gone

/// Every thread of the process stopped: the agent's control thread cannot answer, whatever the timing. A process that ended is the only thing
/// that can end a wait on it, so these tests need no race to be lost. This run's job ends the target if a test fails.
fn freeze_threads(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, SuspendThread, THREAD_SUSPEND_RESUME};
    // SAFETY: the snapshot and thread handles are closed here; the entry is what the calls read, with its size.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut more = Thread32First(snapshot, &mut entry) != 0;
        while more {
            if entry.th32OwnerProcessID == pid {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                assert!(!thread.is_null());
                assert_ne!(SuspendThread(thread), u32::MAX);
                CloseHandle(thread);
            }
            more = Thread32Next(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
}

fn terminate_by_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
    // SAFETY: a plain open of a process this test spawned, closed here.
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        assert!(!handle.is_null());
        assert_ne!(TerminateProcess(handle, 1), 0);
        CloseHandle(handle);
    }
}

fn idle_target(name: &str) -> Session {
    let dir = work(name);
    let never = dir.join("never");
    let mut s = spawn_armed(&["hits", "1", never.to_str().unwrap()], &[], &dir.join("out.txt"));
    s.resume();
    s.ping().expect("the agent answers while the target runs");
    s
}

/// Longest a verb may take on a process that has gone: room for a busy machine, and under the verbs' own timeouts of 5 and 30 s.
const AT_ONCE: Duration = Duration::from_secs(4);

#[test]
fn every_control_verb_on_a_target_that_has_gone_answers_at_once() {
    let fx = Fixture::load();
    let mut s = idle_target("gone");
    s.terminate();
    wait_exit(&mut s, Duration::from_secs(10), |_| {});
    let spec = fx.hit_site();
    let started = Instant::now();
    assert!(s.ping().is_err(), "ping");
    assert!(started.elapsed() < AT_ONCE, "ping took {:?}", started.elapsed());
    let started = Instant::now();
    assert!(s.arm_site(0, &spec).is_err(), "arm");
    assert!(started.elapsed() < AT_ONCE, "arm took {:?}", started.elapsed());
    let started = Instant::now();
    assert!(s.retire_site(0).is_err(), "retire");
    assert!(started.elapsed() < AT_ONCE, "retire took {:?}", started.elapsed());
    let started = Instant::now();
    assert!(s.detach_sites().is_err(), "detach");
    assert!(started.elapsed() < AT_ONCE, "detach took {:?}", started.elapsed());
}

#[test]
fn a_target_that_ends_during_a_control_wait_ends_the_wait() {
    let mut s = idle_target("mid-wait");
    let pid = s.pid;
    freeze_threads(pid);
    // The verb's end is taken in the thread, the exit's moment here: the wait was still on when the target went, and it ended
    // after (not before) that moment. A start taken inside the thread would begin after this thread's sleep began, so a duration
    // measured there could come out under the sleep on a busy machine though the wait lasted until the exit (498.7 ms, once).
    let waiting = std::thread::spawn(move || {
        let answer = s.detach_sites();
        (answer, Instant::now(), s)
    });
    std::thread::sleep(Duration::from_millis(500));
    assert!(!waiting.is_finished(), "a frozen agent cannot have answered");
    let ended = Instant::now();
    terminate_by_pid(pid);
    let (answer, finished, _s) = waiting.join().unwrap();
    assert!(answer.is_err(), "the agent cannot have answered");
    assert!(finished >= ended, "it was waiting when the target ended: it answered {:?} before", ended - finished);
    assert!(finished - ended < AT_ONCE, "the exit ended the wait, {:?} after it", finished - ended);
}

/// A running target whose agent does not answer is not a gone one: the verb's own timeout still applies.
#[test]
fn a_silent_agent_in_a_running_target_still_times_out() {
    let mut s = idle_target("silent");
    freeze_threads(s.pid);
    let started = Instant::now();
    let error = s.ping().expect_err("a frozen agent cannot answer");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    assert!(started.elapsed() >= Duration::from_secs(5), "{:?}", started.elapsed());
    assert!(s.running());
    s.terminate();
}

// ---------------------------------------------------------------- the stack walk

/// An unbroken chain of frames is walked to its end: the return addresses are the ones the fixture names.
#[test]
fn the_walk_follows_a_chain_of_frames() {
    let fx = Fixture::load();
    let mut site = fx.site("LEAF");
    site.nargs = 1;
    site.flags = proto::F_STACK;
    site.stack_depth = 6;
    let out = work("walk").join("out.txt");
    let mut s = spawn_armed(&["frames", "5"], &[site], &out);
    let base = s.modules().unwrap().into_iter().find(|m| m.name.eq_ignore_ascii_case("hy-fixture32.exe")).unwrap().base;
    s.resume();
    let hits = finished(&mut s, &out);
    assert_eq!(hits.len(), 10, "five rounds, two paths");
    let (middle, outer) = (base + fx.at("MIDDLERET"), base + fx.at("OUTERRET"));
    let chained: Vec<&Hit> = hits.iter().filter(|h| h.stack.first() == Some(&middle)).collect();
    assert_eq!(chained.len(), 5);
    for h in chained {
        assert_eq!(h.stack[1], outer, "the frame of the caller's caller: {:x?}", h.stack);
        assert!(h.stack.len() >= 3, "{:x?}", h.stack);
    }
}

/// The limit of a walk over frame pointers, on the record: a function without one is not in the walk (past the first word, which is read
/// from the stack), and the frames around it are still real ones.
#[test]
fn the_walk_skips_a_function_without_a_frame_pointer() {
    let fx = Fixture::load();
    let mut site = fx.site("LEAF");
    site.nargs = 1;
    site.flags = proto::F_STACK;
    site.stack_depth = 6;
    let out = work("frameless").join("out.txt");
    let mut s = spawn_armed(&["frames", "5"], &[site], &out);
    let base = s.modules().unwrap().into_iter().find(|m| m.name.eq_ignore_ascii_case("hy-fixture32.exe")).unwrap().base;
    s.resume();
    let hits = finished(&mut s, &out);
    let (inside, above) = (base + fx.at("FRAMELESSRET"), base + fx.at("ABOVEFRAMELESSRET"));
    let through: Vec<&Hit> = hits.iter().filter(|h| h.stack.first() == Some(&inside)).collect();
    assert_eq!(through.len(), 5);
    for h in through {
        assert!(!h.stack[1..].contains(&above), "the frameless function's own caller is not on the chain: {:x?}", h.stack);
    }
}

/// A chain that leaves the stack bounds or points at nothing stops; it is never followed into a fault.
#[test]
fn the_walk_at_every_prologue_of_a_real_program_does_not_fault() {
    let fx = Fixture::load();
    let mut site = fx.hit_site();
    site.nargs = 1;
    site.flags = proto::F_STACK | proto::F_RETURN;
    site.stack_depth = proto::MAX_STACK as u32;
    let out = work("walk-all").join("out.txt");
    let mut s = spawn_armed(&["calls", "2000"], &[site], &out);
    s.resume();
    let hits = finished(&mut s, &out);
    assert_eq!(hits.len(), 2000);
    assert!(hits.iter().all(|h| !h.stack.is_empty()));
}

// ---------------------------------------------------------------- concurrency

#[test]
fn eight_threads_through_a_hook_get_their_own_answers() {
    let fx = Fixture::load();
    let dir = work("spin");
    let (out, gate) = (dir.join("out.txt"), dir.join("go"));
    let mut site = fx.hit_site();
    site.nargs = 1;
    site.flags = proto::F_RETURN;
    let mut s = spawn_armed(&["spin", "8", "100000", gate.to_str().unwrap()], &[site], &out);
    s.resume();
    std::fs::write(&gate, b"").unwrap();
    let hits = finished(&mut s, &out);
    let c = s.counters();
    assert_eq!(c.sites[0].hits, 800_000, "the count is exact under contention");
    assert_eq!(hits.len() as u64 + c.dropped, 800_000, "every record is delivered or counted as dropped");
    assert_eq!(c.unreturned, 0);
    for h in &hits {
        assert_eq!(h.retval as u32, fx_answer(h.args[0] as u32), "a record is one thread's call, never a mix of two");
    }
}

#[test]
fn thread_exit_frees_the_ring_for_reuse() {
    let fx = Fixture::load();
    let out = work("churn").join("out.txt");
    let mut site = fx.hit_site();
    site.nargs = 1;
    let mut s = spawn_armed(&["churn", "300"], &[site], &out);
    s.resume();
    let hits = finished(&mut s, &out);
    let c = s.counters();
    assert_eq!(hits.len(), 900);
    assert_eq!((c.dropped, c.no_ring), (0, 0));
    assert!(s.ring_count() < 64, "300 threads shared {} rings", s.ring_count());
}

#[test]
fn sampling_counts_every_skip_exactly() {
    let fx = Fixture::load();
    let mut site = fx.hit_site();
    site.nargs = 1;
    site.stride = 4;
    let out = work("sample").join("out.txt");
    let mut s = spawn_armed(&["calls", "200"], &[site], &out);
    s.resume();
    let hits = finished(&mut s, &out);
    let c = s.counters();
    assert_eq!((c.sites[0].hits, c.sites[0].kept, c.sites[0].skipped()), (200, 50, 150));
    assert_eq!(hits.iter().map(|h| h.args[0]).collect::<Vec<u64>>(), (0..200).step_by(4).collect::<Vec<u64>>());
}

// ---------------------------------------------------------------- taking hooks away

/// Calls are inside the hooked function (it sleeps there) when the site retires: their return addresses still lead to the stub, which
/// has to stay and to hand each of them back to its caller.
#[test]
fn retiring_a_site_with_calls_in_flight_keeps_the_target_alive() {
    let fx = Fixture::load();
    let dir = work("inflight");
    let (out, go, stop) = (dir.join("out.txt"), dir.join("go"), dir.join("stop"));
    let mut site = fx.site("SLOW");
    site.nargs = 1;
    site.flags = proto::F_RETURN;
    let mut s = spawn_armed(&["inflight", go.to_str().unwrap(), stop.to_str().unwrap()], &[site], &out);
    s.resume();
    std::fs::write(&go, b"").unwrap();
    wait_for(&out, "IN", Duration::from_secs(20));
    for _ in 0..5 {
        assert_eq!(s.retire_site(0).unwrap(), Ok(()));
        let mut site = fx.site("SLOW");
        site.nargs = 1;
        site.flags = proto::F_RETURN;
        assert_eq!(s.arm_site(0, &site).unwrap(), Ok(()));
        std::thread::sleep(Duration::from_millis(7));
    }
    std::fs::write(&stop, b"").unwrap();
    finished(&mut s, &out);
}

#[test]
fn the_agent_shuts_down_with_a_call_in_flight_and_the_target_runs_on() {
    let fx = Fixture::load();
    let dir = work("shutdown");
    let (out, go, stop) = (dir.join("out.txt"), dir.join("go"), dir.join("stop"));
    let mut site = fx.site("SLOW");
    site.nargs = 1;
    site.flags = proto::F_RETURN;
    let mut s = spawn_armed(&["inflight", go.to_str().unwrap(), stop.to_str().unwrap()], &[site], &out);
    s.resume();
    std::fs::write(&go, b"").unwrap();
    wait_for(&out, "IN", Duration::from_secs(20));
    s.detach_sites().unwrap();
    s.shutdown_agent();
    std::thread::sleep(Duration::from_millis(200));
    assert!(s.running(), "the target outlives the agent");
    std::fs::write(&stop, b"").unwrap();
    finished(&mut s, &out);
}

// ---------------------------------------------------------------- breakpoints

#[test]
fn a_breakpoint_parks_until_continued() {
    let fx = Fixture::load();
    let out = work("bp").join("out.txt");
    let mut site = fx.hit_site();
    site.nargs = 1;
    site.flags = proto::F_PAUSE;
    let mut s = spawn_armed(&["pause"], &[site], &out);
    s.resume();
    let t0 = Instant::now();
    let p = loop {
        if let Some(p) = s.paused().into_iter().next() {
            break p;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "never parked");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(p.frame[10], 7, "the first stack argument of the hit is in the parked frame");
    assert_ne!(p.tid, 0);
    std::thread::sleep(Duration::from_millis(300));
    assert!(s.running() && !text(&out).contains("AFTER"), "the thread is held");
    assert!(s.events().iter().any(|e| e.kind == proto::EV_BREAKPOINT && e.slot as usize == p.slot));
    assert!(s.continue_breakpoint(p.slot, false));
    wait_exit(&mut s, Duration::from_secs(20), |_| {});
    assert!(text(&out).contains("AFTER"));
    assert_eq!(s.exit_code(), Some(0));
}

#[test]
fn the_watchdog_releases_a_parked_thread() {
    let fx = Fixture::load();
    let out = work("wd").join("out.txt");
    let mut site = fx.hit_site();
    site.flags = proto::F_PAUSE;
    let mut s = spawn_armed(&["pause"], &[site], &out);
    s.resume();
    let mut released = Vec::new();
    wait_exit(&mut s, Duration::from_secs(20), |s| released.extend(s.watchdog(Duration::from_millis(250))));
    assert_eq!(released.len(), 1, "exactly one auto-continue");
    assert!(text(&out).contains("AFTER"));
    assert_eq!(s.exit_code(), Some(0));
}

// ---------------------------------------------------------------- memory and watchpoints

fn auth_for(rva_start: u64, rva_end: u64, actions: &[&str]) -> Authorization {
    normalize(&json!({"sha256": "0".repeat(64), "actions": actions, "max_size": 8,
        "ranges": [{"module": "hy-fixture32.exe", "rva_start": rva_start, "rva_end": rva_end}]}))
    .unwrap()
}

#[test]
fn cas_write_undo_and_refusals() {
    let fx = Fixture::load();
    let cell = fx.at("CELL");
    let out = work("write").join("out.txt");
    let mut s = Session::spawn_with(fixture(), &strings(&["write"]), &[], Some(&out)).unwrap();
    s.resume();
    let t = wait_for(&out, "BASE=", Duration::from_secs(20));
    let addr = u64::from_str_radix(&kv(&t, "ADDR="), 16).unwrap();
    let base = u64::from_str_radix(&kv(&t, "BASE="), 16).unwrap();
    assert!(addr < 1 << 32);
    let v = |x: u64| x.to_le_bytes().to_vec();
    let gate = Gate::Fixture;
    assert!(matches!(s.write_cas(&gate, addr, &v(0x9999), &v(1), "a good enough reason"), Err(MemError::CasMismatch { .. })));
    assert!(matches!(
        s.write_cas(&gate, base + fx.at("RVA"), &[0u8; 8], &v(1), "patching code is refused"),
        Err(MemError::ExecutableRange(_))
    ));
    let outside = Gate::Authorized(auth_for(cell + 0x100, cell + 0x200, &["write"]));
    assert!(
        matches!(s.write_cas(&outside, addr, &v(0x1111), &v(0x2222), "outside the declared range"), Err(MemError::Refused(r)) if r.code == "outside_authorized_range")
    );
    let inside = Gate::Authorized(auth_for(cell, cell + 8, &["write"]));
    let id = s.write_cas(&inside, addr, &v(0x1111), &v(0x2222), "authorized write inside range").unwrap();
    assert_eq!(s.read_memory(addr, 8).unwrap(), v(0x2222));
    s.undo_write(&inside, id).unwrap();
    assert_eq!(s.read_memory(addr, 8).unwrap(), v(0x1111));
    s.write_cas(&gate, addr, &v(0x1111), &v(0x3333), "let the target finish").unwrap();
    wait_exit(&mut s, Duration::from_secs(20), |_| {});
    assert!(text(&out).contains("SAW"));
    assert_eq!(s.exit_code(), Some(0));
}

#[test]
fn a_watchpoint_records_writes_from_old_and_new_threads_and_disarms_clean() {
    let out = work("watch").join("out.txt");
    let mut s = Session::spawn_with(fixture(), &strings(&["watch"]), &[], Some(&out)).unwrap();
    s.inject(agent()).unwrap();
    s.resume();
    let t = wait_for(&out, "ADDR=", Duration::from_secs(20));
    let addr = u64::from_str_radix(&kv(&t, "ADDR="), 16).unwrap();
    assert!(matches!(s.arm_watch(&Gate::Fixture, addr + 1, 8, Kind::Write, 100), Err(MemError::BadRequest(_))));
    let slot = s.arm_watch(&Gate::Fixture, addr, 8, Kind::Write, 100).unwrap();
    let mut events = Vec::new();
    let mut seen = 0;
    wait_exit(&mut s, Duration::from_secs(60), |s| {
        s.sync_watch_threads();
        events.extend(s.events());
        seen = s.watch_hits(slot);
    });
    events.extend(s.events());
    let watch: Vec<_> = events.iter().filter(|e| e.kind == proto::EV_WATCH_HIT).collect();
    assert_eq!(s.exit_code(), Some(0), "no 0x80000004: the handler absorbed every trap");
    assert_eq!(seen.max(s.watch_hits(slot)), 6, "five writes from the main thread, one from the late thread");
    assert_eq!(watch.len(), 6);
    assert!(watch.iter().all(|e| e.data[2] == addr && e.data[3] & 1 != 0));
    let tids: std::collections::HashSet<u32> = watch.iter().map(|e| e.tid).collect();
    assert_eq!(tids.len(), 2, "the late thread was covered");
}

/// The debug registers of a 32-bit thread are reached through `Wow64SetThreadContext`; what is read back is the same 32-bit view.
#[test]
fn disarm_reads_back_every_thread_and_clears() {
    let out = work("disarm").join("out.txt");
    let mut s = Session::spawn_with(fixture(), &strings(&["write"]), &[], Some(&out)).unwrap();
    s.inject(agent()).unwrap();
    s.resume();
    let t = wait_for(&out, "ADDR=", Duration::from_secs(20));
    let addr = u64::from_str_radix(&kv(&t, "ADDR="), 16).unwrap();
    let slot = s.arm_watch(&Gate::Fixture, addr, 8, Kind::ReadWrite, 10).unwrap();
    assert!(!s.watch_tainted());
    assert_eq!(s.disarm_watch(slot).unwrap(), Phase::Clear);
    let armed = s.arm_watch(&Gate::Fixture, addr, 8, Kind::Write, 10).unwrap();
    let (rows, unreadable) = s.read_dr7();
    assert!(unreadable.is_empty(), "every thread readable: {unreadable:?}");
    assert!(!rows.is_empty());
    assert!(rows.iter().all(|&(_, dr7)| dr7 & (0b11 << (2 * armed)) != 0), "slot {armed} is enabled on every thread: {rows:x?}");
    assert_eq!(s.disarm_watch(armed).unwrap(), Phase::Clear);
    let (rows, _) = s.read_dr7();
    assert!(rows.iter().all(|&(_, dr7)| dr7 & (0b11 << (2 * armed)) == 0));
    s.write_cas(&Gate::Fixture, addr, &0x1111u64.to_le_bytes(), &0x3333u64.to_le_bytes(), "let the target finish").unwrap();
    wait_exit(&mut s, Duration::from_secs(20), |_| {});
    assert_eq!(s.exit_code(), Some(0));
}

// ---------------------------------------------------------------- the rest of the target's life

fn event_name(data: &[u64; 5]) -> String {
    let mut bytes = Vec::new();
    for w in &data[2..5] {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..n]).to_ascii_lowercase()
}

#[test]
fn the_loader_reports_a_module_loaded_and_unloaded_while_the_agent_is_in() {
    let out = work("loadlib").join("out.txt");
    let mut s = Session::spawn_with(fixture(), &strings(&["loadlib"]), &[], Some(&out)).unwrap();
    s.inject(agent()).unwrap();
    s.resume();
    let mut events = Vec::new();
    wait_exit(&mut s, Duration::from_secs(30), |s| events.extend(s.events()));
    events.extend(s.events());
    let of = |kind: u16| events.iter().filter(|e| e.kind == kind && event_name(&e.data) == "winmm.dll").collect::<Vec<_>>();
    let (loaded, unloaded) = (of(proto::EV_MODULE_LOAD), of(proto::EV_MODULE_UNLOAD));
    assert_eq!(loaded.len(), 1, "one load of winmm.dll: {events:?}");
    assert_eq!(unloaded.len(), 1, "one unload of winmm.dll");
    assert_eq!(loaded[0].data[0], unloaded[0].data[0], "same base");
    assert!(loaded[0].data[1] > 0, "the size of the image is reported");
    assert_ne!(s.exit_code(), Some(STATUS_ACCESS_VIOLATION));
}

/// `WriteFile` of the WOW64 `KernelBase` starts with `push 18h; push offset table; call __SEH_prolog4`: the absolute address in the stolen
/// bytes is one the loader relocated, so what is proven is what is live (the recorder does the same from the file and its relocations).
#[test]
fn a_system_export_with_a_relocated_prologue_reads_its_stack_arguments_and_the_buffer() {
    let image = std::fs::read(r"C:\Windows\SysWOW64\KernelBase.dll").unwrap();
    let (rva, _) = pe_exports::find_export(&image, "WriteFile").expect("WriteFile export");
    let out = work("export").join("out.txt");
    let mut s = Session::spawn_with(fixture(), &strings(&["writefile"]), &[], Some(&out)).unwrap();
    s.inject(agent()).unwrap();
    let base = s.modules().unwrap().into_iter().find(|m| m.name.eq_ignore_ascii_case("kernelbase.dll")).expect("kernelbase").base;
    let mut site = SiteSpec::new(rva as u64, s.read_memory(base + rva as u64, 16).unwrap());
    site.module = "kernelbase.dll".into();
    site.export = Some("WriteFile".into());
    site.nargs = 3;
    site.flags = proto::F_RETURN;
    site.buf_ptr_arg = 1;
    site.buf_len_arg = 2;
    site.buf_max = 256;
    assert_eq!(s.arm_site(0, &site).unwrap(), Ok(()), "the export hook must arm");
    s.resume();
    let hits = finished(&mut s, &out);
    let done = hits.iter().find(|h| h.buf.starts_with(b"DONE")).unwrap_or_else(|| panic!("no write of DONE in {} hits", hits.len()));
    assert_eq!(done.args[2], 5);
    assert_eq!(done.retval as u32, 1, "WriteFile returned TRUE");
}

// ---------------------------------------------------------------- real compiler output: the frameloop fixture

/// The x86 frameloop and its map, when `HY_FIXTURES_X86` names the folder (`tests/fixtures/trace_fixtures.py`).
fn frameloop() -> Option<(PathBuf, Vec<u8>, String)> {
    built();
    let dir = PathBuf::from(std::env::var_os("HY_FIXTURES_X86")?);
    let exe = dir.join("frameloop.exe");
    Some((exe.clone(), std::fs::read(&exe).ok()?, std::fs::read_to_string(dir.join("frameloop.map")).ok()?))
}

fn frameloop_site(image: &[u8], map: &str, name: &str, flags: u32, nargs: u32) -> SiteSpec {
    let base = map
        .lines()
        .find_map(|l| l.trim().strip_prefix("Preferred load address is "))
        .map(|h| u64::from_str_radix(h.trim(), 16).unwrap())
        .unwrap();
    let line = map.lines().find(|l| l.split_whitespace().nth(1) == Some(name)).unwrap_or_else(|| panic!("{name} not in the map"));
    let rva = u64::from_str_radix(line.split_whitespace().nth(2).unwrap(), 16).unwrap() - base;
    let mut site = SiteSpec::new(rva, pe_exports::bytes_at_rva(image, rva as u32, 16).unwrap().to_vec());
    site.flags = flags;
    site.nargs = nargs;
    site
}

#[test]
fn msvc_code_keeps_its_answers_under_hooks() {
    let Some((exe, image, map)) = frameloop() else {
        println!("skipped: HY_FIXTURES_X86 does not name a built x86 frameloop");
        return;
    };
    let dir = work("frameloop");
    let out = dir.join("out.txt");
    let mut s = Session::spawn_with(&exe, &strings(&["--frames=300"]), &[], Some(&out)).unwrap();
    s.inject(agent()).unwrap();
    let base = s.modules().unwrap().into_iter().find(|m| m.name.eq_ignore_ascii_case("frameloop.exe")).unwrap().base;
    // The file's bytes hold absolute addresses the loader relocated: what is proven is what is live, as the recorder's check does from the relocations.
    for (slot, (name, flags)) in [("_fx_job_callback", proto::F_RETURN), ("_fx_frame_begin", proto::F_STACK)].into_iter().enumerate() {
        let mut site = frameloop_site(&image, &map, name, flags, 1);
        site.expect = s.read_memory(base + site.rva, 16).unwrap();
        assert_eq!(s.arm_site(slot, &site).unwrap(), Ok(()), "{name}");
    }
    s.resume();
    let hits = run_collect(&mut s, Duration::from_secs(60));
    assert_eq!(s.exit_code(), Some(0), "{}", text(&out));
    let of = |site: u32| hits.iter().filter(|h| u32::from(h.site) == site).collect::<Vec<_>>();
    assert_eq!(of(0).len(), 300);
    for (i, h) in of(0).iter().enumerate() {
        assert_eq!(h.args, vec![i as u64], "call {i}");
        assert_eq!(h.retval as u32, i as u32);
    }
    assert_eq!(of(1).len(), 300);
    assert!(text(&out).contains("callback_sum=44850"), "{}", text(&out));
}
