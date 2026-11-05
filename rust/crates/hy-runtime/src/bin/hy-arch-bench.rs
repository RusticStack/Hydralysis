//! The same fixture source on both agents, in the same window: spawn and attach to the first read, a hook's cost per call, the target's
//! memory. Each round runs both architectures, and the order rotates, so a slow moment of the machine falls on both.
//!
//! hy-arch-bench <agent64.dll> <hy-fixture.exe> <agent32.dll> <hy-fixture32.exe> [--rounds N] [--calls N]
//!
//! One JSON line per round and architecture, then the medians. What it does not cover: the tool's layer (the recorder, the log), a real
//! program's hook mix, and a host other than this one. The fixture's `fx_hit` is one word of work on each architecture, so the hooked and
//! the bare time are compared per architecture and the difference is what is carried across.
#![cfg(windows)]

use hy_runtime::proto;
use hy_runtime::session::{Session, SiteSpec};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

struct Target {
    name: &'static str,
    agent: PathBuf,
    fixture: PathBuf,
    rva: u64,
    expect: Vec<u8>,
}

impl Target {
    fn new(name: &'static str, agent: &str, fixture: &str, work: &Path) -> Target {
        let fixture = PathBuf::from(fixture);
        let out = work.join(format!("{name}-info.txt"));
        let mut session = Session::spawn_with(&fixture, &["info".into()], &[], Some(&out)).expect("spawn for info");
        session.resume();
        finish(&mut session, Duration::from_secs(30));
        let text = std::fs::read_to_string(&out).expect("info output");
        let field = |key: &str| text.split_whitespace().find_map(|word| word.strip_prefix(key)).expect("field").to_string();
        let bytes = field("BYTES=");
        let expect = (0..16).map(|i| u8::from_str_radix(&bytes[2 * i..2 * i + 2], 16).expect("hex")).collect();
        Target { name, agent: PathBuf::from(agent), fixture, rva: u64::from_str_radix(&field("RVA="), 16).expect("rva"), expect }
    }

    fn site(&self, flags: u32) -> SiteSpec {
        let mut site = SiteSpec::new(self.rva, self.expect.clone());
        site.nargs = 1;
        site.flags = flags;
        site
    }
}

fn finish(session: &mut Session, limit: Duration) {
    let end = Instant::now() + limit;
    while session.running() {
        assert!(Instant::now() < end, "the target did not finish");
        session.drain();
        std::thread::sleep(Duration::from_millis(1));
    }
    session.drain();
}

/// The target's working set and private bytes, in bytes.
fn memory_of(pid: u32) -> (usize, usize) {
    // SAFETY: the handle is ours and closed here; the struct is what the call fills, with its size set.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        GetProcessMemoryInfo(process, &mut counters, counters.cb);
        CloseHandle(process);
        (counters.WorkingSetSize, counters.PagefileUsage)
    }
}

fn spawn_to_read(target: &Target, work: &Path, round: u32) -> f64 {
    let out = work.join(format!("{}-{round}-spawn.txt", target.name));
    let gate = work.join("never");
    let args = vec!["hits".to_string(), "1".to_string(), gate.display().to_string()];
    let started = Instant::now();
    let mut session = Session::spawn_with(&target.fixture, &args, &[], Some(&out)).expect("spawn");
    session.inject(&target.agent).expect("inject");
    let base = session.modules().expect("modules").into_iter().find(|m| m.name.to_ascii_lowercase().contains("fixture")).expect("exe").base;
    let read = session.read_memory(base + target.rva, 8).expect("read");
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(read, target.expect[..8]);
    session.terminate();
    elapsed
}

fn attach_to_read(target: &Target, work: &Path, round: u32) -> f64 {
    let out = work.join(format!("{}-{round}-attach.txt", target.name));
    let gate = work.join("never");
    let args = vec!["hits".to_string(), "1".to_string(), gate.display().to_string()];
    let running = Session::spawn_with(&target.fixture, &args, &[], Some(&out)).expect("spawn");
    running.resume();
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    let mut session = Session::attach(running.pid, &[]).expect("attach");
    session.inject(&target.agent).expect("inject");
    let base = session.modules().expect("modules").into_iter().find(|m| m.name.to_ascii_lowercase().contains("fixture")).expect("exe").base;
    session.read_memory(base + target.rva, 8).expect("read");
    let elapsed = started.elapsed().as_secs_f64() * 1000.0;
    running.terminate();
    elapsed
}

/// What the fixture says one call took, on its own clock.
fn per_call(target: &Target, work: &Path, label: &str, flags: Option<u32>, calls: u64, round: u32) -> (f64, (usize, usize)) {
    let dir = work.join(format!("{}-{label}-{round}", target.name));
    std::fs::create_dir_all(&dir).expect("work");
    let (out, gate) = (dir.join("out.txt"), dir.join("go"));
    let args = vec!["bench".to_string(), calls.to_string(), gate.display().to_string()];
    let sites: Vec<SiteSpec> = flags.iter().map(|flags| target.site(*flags)).collect();
    let mut session = Session::spawn_with(&target.fixture, &args, &sites, Some(&out)).expect("spawn");
    session.inject(&target.agent).expect("inject");
    if flags.is_some() {
        assert_eq!(session.site_status(0), (proto::SITE_ARMED, 0));
    }
    session.resume();
    std::thread::sleep(Duration::from_millis(20));
    let before = memory_of(session.pid);
    std::fs::write(&gate, b"").expect("gate");
    finish(&mut session, Duration::from_secs(300));
    let text = std::fs::read_to_string(&out).expect("bench output");
    let ns = text.split_whitespace().find_map(|word| word.strip_prefix("NS=")).expect("NS=").parse().expect("number");
    (ns, before)
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let option = |name: &str, default: u64| args.iter().position(|a| a == name).map_or(default, |at| args[at + 1].parse().expect("number"));
    let (rounds, calls) = (option("--rounds", 5) as u32, option("--calls", 2_000_000));
    let work = std::env::temp_dir().join(format!("hy-arch-bench-{}", std::process::id()));
    std::fs::create_dir_all(&work).expect("work");
    let targets = [Target::new("x64", &args[1], &args[2], &work), Target::new("x86", &args[3], &args[4], &work)];
    let mut rows: Vec<(usize, [f64; 7])> = Vec::new();
    for round in 0..rounds {
        // Rotated: x64 first in one round, x86 first in the next.
        let order = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for at in order {
            let target = &targets[at];
            let spawn = spawn_to_read(target, &work, round);
            let attach = attach_to_read(target, &work, round);
            let (bare, _) = per_call(target, &work, "bare", None, calls, round);
            let (entry, memory) = per_call(target, &work, "entry", Some(0), calls, round);
            let (returned, _) = per_call(target, &work, "return", Some(proto::F_RETURN), calls, round);
            let row = [spawn, attach, bare, entry, returned, memory.0 as f64 / 1024.0, memory.1 as f64 / 1024.0];
            println!(
                "{{\"round\":{round},\"arch\":\"{}\",\"spawn_to_read_ms\":{spawn:.2},\"attach_to_read_ms\":{attach:.2},\"bare_ns\":{bare:.2},\"entry_ns\":{entry:.2},\"return_ns\":{returned:.2},\"working_set_kib\":{:.0},\"private_kib\":{:.0}}}",
                target.name, row[5], row[6]
            );
            rows.push((at, row));
        }
    }
    for (at, target) in targets.iter().enumerate() {
        let column = |c: usize| median(rows.iter().filter(|(which, _)| *which == at).map(|(_, row)| row[c]).collect());
        println!(
            "median {}: spawn to read {:.2} ms, attach to read {:.2} ms, bare {:.2} ns, entry hook +{:.2} ns, return hook +{:.2} ns, working set {:.0} KiB, private {:.0} KiB",
            target.name,
            column(0),
            column(1),
            column(2),
            column(3) - column(2),
            column(4) - column(2),
            column(5),
            column(6)
        );
    }
    let _ = std::fs::remove_dir_all(&work);
}
