//! `cargo xtask run-tests`: the parallel unittest runner, ported from `tools/run_tests.py`.
//!
//! CI's serial `python -m unittest discover` remains the gate. This command is the fast local runner: it plans test
//! classes and slow tests into independent unittest processes, keeps each in its own temporary root, reruns failures
//! alone, and rewrites `tests/timings.json` only when asked.

use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wait_timeout::ChildExt;

const SPLIT_S: f64 = 40.0;
const SLOW_S: f64 = 12.0;
const DEFAULT_COST_S: f64 = 1.5;
const CHUNK: usize = 60;
const FAILED_LOADER: &str = "unittest.loader._FailedTest.";
const SKIPPED_MODULE: &str = "unittest.loader.ModuleSkipped.";

#[derive(Clone, Debug, PartialEq)]
struct Task {
    name: String,
    args: Vec<String>,
    ids: Vec<String>,
    cost: f64,
}

#[derive(Clone, Debug)]
struct Verdict {
    task: Task,
    ran: usize,
    failed: Vec<String>,
    problem: String,
    text: String,
    ok: bool,
    durations: BTreeMap<String, f64>,
    seconds: f64,
}

#[derive(Default)]
pub struct Options {
    jobs: Option<usize>,
    root: Option<PathBuf>,
    select: String,
    rerun_alone: usize,
    strict: bool,
    task_timeout: f64,
    integration: bool,
    record: bool,
    keep: bool,
    list: bool,
    python: Option<PathBuf>,
}

pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options { rerun_alone: 1, task_timeout: 1800.0, ..Options::default() };
    while let Some(arg) = args.next() {
        let Some(flag) = arg.to_str() else { return Err(format!("non-UTF-8 argument {}", arg.to_string_lossy())) };
        let mut text = |name: &str| -> Result<String, String> {
            args.next().and_then(|v| v.into_string().ok()).ok_or_else(|| format!("{name} needs a value"))
        };
        match flag {
            "-j" | "--jobs" => options.jobs = Some(text(flag)?.parse().map_err(|_| format!("{flag} needs a positive number"))?),
            "--root" => options.root = Some(PathBuf::from(text(flag)?)),
            "-k" => options.select = text(flag)?,
            "--rerun-alone" => options.rerun_alone = text(flag)?.parse().map_err(|_| "--rerun-alone needs a number")?,
            "--strict" => options.strict = true,
            "--task-timeout" => options.task_timeout = text(flag)?.parse().map_err(|_| "--task-timeout needs seconds")?,
            "--integration" => options.integration = true,
            "--record" => options.record = true,
            "--keep" => options.keep = true,
            "--list" => options.list = true,
            "--python" => options.python = Some(PathBuf::from(text(flag)?)),
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    if options.jobs == Some(0) {
        return Err("--jobs needs a positive number".into());
    }
    Ok(options)
}

fn granted_cpus() -> usize {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut set: libc::cpu_set_t = core::mem::zeroed();
        if libc::sched_getaffinity(0, core::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0 {
            let count = (0..libc::CPU_SETSIZE as usize).filter(|cpu| libc::CPU_ISSET(*cpu, &set)).count();
            if count != 0 {
                return count;
            }
        }
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessAffinityMask};
        let (mut process, mut system) = (0usize, 0usize);
        if GetProcessAffinityMask(GetCurrentProcess(), &mut process, &mut system) != 0 && process != 0 {
            return process.count_ones() as usize;
        }
    }
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).max(1)
}

fn default_jobs() -> usize {
    granted_cpus().saturating_sub(2).max(2)
}

fn test_id(ident: &str) -> String {
    ident.strip_prefix(FAILED_LOADER).unwrap_or(ident).to_owned()
}

fn timings_path(root: &Path) -> PathBuf {
    root.join("tests").join("timings.json")
}

fn read_timings(root: &Path) -> (BTreeMap<String, f64>, BTreeSet<String>) {
    let Ok(text) = fs::read_to_string(timings_path(root)) else { return (BTreeMap::new(), BTreeSet::new()) };
    let Ok(data) = serde_json::from_str::<Value>(&text) else { return (BTreeMap::new(), BTreeSet::new()) };
    let seconds = data
        .get("seconds")
        .and_then(Value::as_object)
        .map(|object| object.iter().filter_map(|(k, v)| v.as_f64().map(|n| (k.clone(), n))).collect())
        .unwrap_or_default();
    let serial = data
        .get("serial")
        .and_then(Value::as_array)
        .map(|rows| rows.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default();
    (seconds, serial)
}

fn list_tests(root: &Path, python: &Path, pattern: &str) -> Result<Vec<String>, String> {
    let tests = root.join("tests");
    let helper = r#"
import json, sys, unittest
root = sys.argv[1]
sys.path.insert(0, root)
out = []
def walk(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            walk(item)
        else:
            out.append(item.id())
walk(unittest.TestLoader().discover(root, top_level_dir=root))
print(json.dumps(out))
"#;
    let output =
        Command::new(python).arg("-c").arg(helper).arg(&tests).output().map_err(|e| format!("cannot start {}: {e}", python.display()))?;
    if !output.status.success() {
        return Err(format!("test discovery failed: {}", String::from_utf8_lossy(&output.stderr)));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().last().ok_or("test discovery printed nothing")?;
    let ids: Vec<String> = serde_json::from_str(line).map_err(|e| format!("test discovery printed malformed JSON: {e}"))?;
    let skipped: Vec<String> = ids.iter().filter_map(|id| id.strip_prefix(SKIPPED_MODULE).map(str::to_owned)).collect();
    if !skipped.is_empty() {
        println!("skipped at import (no test to run): {}", skipped.join(", "));
    }
    Ok(ids
        .into_iter()
        .map(|id| test_id(&id))
        .filter(|id| !id.starts_with(SKIPPED_MODULE) && (pattern.is_empty() || id.contains(pattern)))
        .collect())
}

fn plan(ids: &[String], timings: &BTreeMap<String, f64>, whole_classes: bool) -> Vec<Task> {
    let mut classes: Vec<(String, Vec<String>)> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for ident in ids {
        let class = if ident.matches('.').count() >= 2 {
            ident.rsplit_once('.').map(|(class, _)| class).unwrap_or(ident).to_owned()
        } else {
            ident.clone()
        };
        let index = *positions.entry(class.clone()).or_insert_with(|| {
            classes.push((class.clone(), Vec::new()));
            classes.len() - 1
        });
        classes[index].1.push(ident.clone());
    }
    let mut tasks = Vec::new();
    for (class, members) in classes {
        let cost: BTreeMap<String, f64> = members.iter().map(|m| (m.clone(), timings.get(m).copied().unwrap_or(DEFAULT_COST_S))).collect();
        let total: f64 = cost.values().sum();
        if whole_classes && (total <= SPLIT_S || members.len() == 1) {
            tasks.push(Task { name: class.clone(), args: vec![class.clone()], ids: members, cost: total });
            continue;
        }
        let slow: Vec<String> = members.iter().filter(|m| cost[*m] >= SLOW_S).cloned().collect();
        let rest: Vec<String> = members.iter().filter(|m| cost[*m] < SLOW_S).cloned().collect();
        for member in slow {
            tasks.push(Task { name: member.clone(), args: vec![member.clone()], ids: vec![member.clone()], cost: cost[&member] });
        }
        for (n, part) in rest.chunks(CHUNK).enumerate() {
            let part = part.to_vec();
            tasks.push(Task {
                name: format!("{class}#{n}"),
                args: part.clone(),
                ids: part.to_vec(),
                cost: part.iter().map(|m| cost[m]).sum(),
            });
        }
    }
    tasks.sort_by(|a, b| b.cost.partial_cmp(&a.cost).unwrap_or(std::cmp::Ordering::Equal));
    tasks
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}

fn judge(task: &Task, code: Option<i32>, text: &str) -> Verdict {
    let ran_re = regex(r"(?m)^Ran (\d+) tests? in ");
    let header_re = regex(r"(?m)^(?:FAIL|ERROR): \S+ \(([\w.]+)\)");
    let duration_re = regex(r"(?m)^\s*([0-9]+\.[0-9]+)s\s+\S+ \(([\w.]+)\)\s*$");
    let ran = ran_re.captures(text).and_then(|m| m[1].parse().ok()).unwrap_or(0);
    let mut failed: Vec<String> = header_re.captures_iter(text).map(|m| test_id(&m[1])).collect::<BTreeSet<_>>().into_iter().collect();
    failed.sort();
    let mut problem = String::new();
    if code.is_none() {
        problem = "timed out".into();
    } else if code != Some(0) && failed.is_empty() {
        problem = format!("exited {} without a test failure", code.unwrap_or(-1));
    } else if code == Some(0) && ran_re.captures(text).is_none() {
        problem = "exited 0 without printing 'Ran N tests'".into();
    } else if code == Some(0) && ran != task.ids.len() {
        problem = format!("ran {ran} tests, {} were planned", task.ids.len());
    }
    let durations =
        duration_re.captures_iter(text).filter_map(|m| m[1].parse::<f64>().ok().map(|seconds| (test_id(&m[2]), seconds))).collect();
    let ok = code == Some(0) && problem.is_empty();
    Verdict { task: task.clone(), ran, failed, problem, text: text.to_owned(), ok, durations, seconds: 0.0 }
}

fn unique_root(parent: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    static SERIAL: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..100 {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let path = parent.join(format!("run-{}-{nanos}-{}", std::process::id(), SERIAL.fetch_add(1, Ordering::Relaxed)));
        if fs::create_dir(&path).is_ok() {
            return Ok(path);
        }
    }
    Err(format!("cannot make a run directory under {}", parent.display()))
}

fn kill_tree(child: &mut std::process::Child) {
    if cfg!(windows) {
        let _ = Command::new("taskkill").args(["/PID", &child.id().to_string(), "/T", "/F"]).output();
    }
    #[cfg(unix)]
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
}

fn clean_label(text: &str) -> String {
    regex(r"[^\w.#-]").replace_all(text, "_").chars().take(80).collect()
}

fn run_task(task: &Task, root: &Path, tests: &Path, python: &Path, label: &str, integration: bool, timeout: f64) -> Verdict {
    let started = Instant::now();
    let work = root.join(label);
    let tmp = work.join("tmp");
    let _ = fs::create_dir_all(&tmp);
    let mut command = Command::new(python);
    command.arg("-m").arg("unittest").arg("--durations").arg("0").args(&task.args).current_dir(tests);
    command.env_clear();
    for (key, value) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_uppercase();
        if upper.starts_with("GHIDRA") || (!integration && upper.starts_with("HYDRALYSIS_INTEGRATION")) {
            continue;
        }
        command.env(key, value);
    }
    let inherited_pythonpath = std::env::var_os("PYTHONPATH");
    let mut pythonpath = tests.as_os_str().to_owned();
    if let Some(existing) = inherited_pythonpath {
        pythonpath.push(if cfg!(windows) { ";" } else { ":" });
        pythonpath.push(existing);
    }
    #[cfg(unix)]
    command.process_group(0);
    command
        .env("PYTHONPATH", pythonpath)
        .env("HYDRALYSIS_REQUIRE_BINARIES", "1")
        .env("HYDRALYSIS_TEST_ROOT", work.join("root"))
        .env("TEMP", &tmp)
        .env("TMP", &tmp)
        .env("TMPDIR", &tmp)
        .env("PYTHONUNBUFFERED", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let outcome = (|| -> Result<(Option<i32>, String), String> {
        let mut child = command.spawn().map_err(|e| format!("cannot start unittest: {e}"))?;
        let mut stdout = child.stdout.take().ok_or("unittest stdout was not piped")?;
        let mut stderr = child.stderr.take().ok_or("unittest stderr was not piped")?;
        let reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stdout.read_to_end(&mut bytes);
            bytes
        });
        let error_reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stderr.read_to_end(&mut bytes);
            bytes
        });
        let mut status_code = None;
        let expired = match child.wait_timeout(Duration::from_secs_f64(timeout)) {
            Ok(Some(status)) => {
                status_code = status.code();
                false
            }
            Ok(None) => {
                kill_tree(&mut child);
                let _ = child.wait();
                true
            }
            Err(e) => return Err(format!("cannot wait for unittest: {e}")),
        };
        let mut bytes = reader.join().unwrap_or_default();
        bytes.extend(error_reader.join().unwrap_or_default());
        Ok((if expired { None } else { Some(status_code.unwrap_or(-1)) }, String::from_utf8_lossy(&bytes).into_owned()))
    })();
    let (code, text) = outcome.unwrap_or_else(|error| (Some(-1), error));
    let logs = root.join("logs");
    let _ = fs::create_dir_all(&logs);
    let _ = fs::write(logs.join(format!("{label}-{}.log", clean_label(&task.name))), &text);
    let _ = fs::remove_dir_all(&work);
    let mut verdict = judge(task, code, &text);
    verdict.seconds = started.elapsed().as_secs_f64();
    verdict
}

fn print_failure_details(real: &[String], texts: &BTreeMap<String, String>, problems: &[Verdict], under_load: &[String]) {
    for ident in real {
        println!("{}\nFAILED ALONE: {}\n{}", "=".repeat(70), ident, texts.get(ident).map(|t| tail(t)).unwrap_or_default());
    }
    for verdict in problems {
        println!("{}\nTASK PROBLEM ({}): {}\n{}", "=".repeat(70), verdict.problem, verdict.task.name, tail(&verdict.text));
    }
    for ident in under_load {
        println!("failed under load, passed alone: {ident}");
    }
}

fn tail(text: &str) -> String {
    text.chars().rev().take(3000).collect::<String>().chars().rev().collect()
}

pub fn run(root: &Path, options: &Options) -> Result<i32, String> {
    let started = Instant::now();
    let tests = root.join("tests");
    let python = options.python.clone().unwrap_or_else(|| PathBuf::from("python"));
    let (timings, serial) = read_timings(root);
    let ids = list_tests(root, &python, &options.select)?;
    let parallel_ids: Vec<String> = ids.iter().filter(|id| !serial.contains(*id)).cloned().collect();
    let serial_ids: Vec<String> = ids.iter().filter(|id| serial.contains(*id)).cloned().collect();
    let tasks = plan(&parallel_ids, &timings, options.select.is_empty());
    let serial_tasks = plan(&serial_ids, &BTreeMap::new(), false);
    if options.list {
        for task in &tasks {
            println!("{:7.1}  {} ({} tests)", task.cost, task.name, task.ids.len());
        }
        let serial_names = serial_tasks.iter().flat_map(|task| task.ids.iter().cloned()).collect::<Vec<_>>().join(", ");
        println!("serial: {}", if serial_names.is_empty() { "-" } else { &serial_names });
        return Ok(0);
    }
    let jobs = options.jobs.unwrap_or_else(default_jobs);
    let parent = options.root.clone().unwrap_or_else(std::env::temp_dir);
    let run_root = unique_root(&parent)?;
    println!(
        "{} tests, {} tasks on {jobs} workers, {} serial; work directory {}",
        ids.len(),
        tasks.len(),
        serial_tasks.len(),
        run_root.display()
    );

    let parallel_started = Instant::now();
    let task_count = tasks.len();
    let mut results = Vec::new();
    if !tasks.is_empty() {
        let queue = Arc::new(Mutex::new(tasks.iter().cloned().enumerate().collect::<VecDeque<_>>()));
        let (sender, receiver) = mpsc::channel::<Verdict>();
        let mut workers = Vec::new();
        for _ in 0..jobs {
            let queue = Arc::clone(&queue);
            let sender = sender.clone();
            let run_root = run_root.clone();
            let tests = tests.clone();
            let python = python.clone();
            let integration = options.integration;
            let timeout = options.task_timeout;
            workers.push(std::thread::spawn(move || {
                loop {
                    let next = queue.lock().expect("queue").pop_front();
                    let Some((index, task)) = next else { break };
                    let verdict = run_task(&task, &run_root, &tests, &python, &format!("p{index:03}"), integration, timeout);
                    let _ = sender.send(verdict);
                }
            }));
        }
        drop(sender);
        for (done, verdict) in receiver.iter().enumerate() {
            if !verdict.ok || verdict.seconds > 60.0 {
                println!(
                    "[{:3}/{}] {} {:6.1}s {}{}",
                    done + 1,
                    task_count,
                    if verdict.ok { "ok  " } else { "FAIL" },
                    verdict.seconds,
                    verdict.task.name,
                    if verdict.problem.is_empty() { String::new() } else { format!(" ({})", verdict.problem) }
                );
            }
            results.push(verdict);
        }
        for worker in workers {
            let _ = worker.join();
        }
    }
    let parallel_wall = parallel_started.elapsed();
    let parallel_count = results.len();
    let initial_ran: usize = results.iter().map(|result| result.ran).sum();
    let mut recorded_durations = BTreeMap::new();
    for result in &results {
        recorded_durations.extend(result.durations.clone());
    }
    let serial_results: Vec<Verdict> = serial_tasks
        .iter()
        .enumerate()
        .map(|(n, task)| run_task(task, &run_root, &tests, &python, &format!("s{n:03}"), options.integration, options.task_timeout))
        .collect();

    for result in &serial_results {
        recorded_durations.extend(result.durations.clone());
    }
    let initial_ran = initial_ran + serial_results.iter().map(|result| result.ran).sum::<usize>();

    let mut texts = BTreeMap::new();
    for result in results.iter().chain(serial_results.iter()) {
        for failed in &result.failed {
            texts.insert(failed.clone(), result.text.clone());
        }
    }

    let mut under_load = Vec::new();
    let mut real = Vec::new();
    let mut problems = Vec::new();
    let mut recovered = 0usize;
    for (n, result) in results.into_iter().chain(serial_results).enumerate() {
        if result.ok {
            continue;
        }
        let mut verdict = result.clone();
        if n < parallel_count && options.rerun_alone > 0 {
            for k in 0..options.rerun_alone {
                verdict =
                    run_task(&result.task, &run_root, &tests, &python, &format!("r{n:03}-{k}"), options.integration, options.task_timeout);
                if verdict.ok {
                    break;
                }
            }
        }
        if verdict.ok {
            recovered = recovered.saturating_add(verdict.ran.saturating_sub(result.ran));
            if result.failed.is_empty() {
                under_load.extend(result.task.ids.clone());
            } else {
                under_load.extend(result.failed.clone());
            }
        } else {
            if !verdict.problem.is_empty() {
                for failed in &verdict.failed {
                    texts.insert(failed.clone(), verdict.text.clone());
                }
                problems.push(verdict.clone());
            }
            real.extend(verdict.failed);
        }
    }
    real.sort();
    real.dedup();
    under_load.sort();
    under_load.dedup();
    under_load.retain(|ident| !real.contains(ident));

    let ran = initial_ran + recovered;
    let planned = ids.len();
    if options.record {
        let mut seconds = timings.clone();
        // As in the Python runner, timings come from the first parallel and serial passes, not the diagnostic reruns.
        seconds.extend(recorded_durations);
        write_timings(root, &serial, &seconds)?;
        println!("timings recorded: {}", timings_path(root).display());
    }

    println!();
    print_failure_details(&real, &texts, &problems, &under_load);
    let missing = planned as isize - ran as isize;
    if missing != 0 && problems.is_empty() && real.is_empty() {
        println!("the tasks ran {ran} tests, {planned} were planned");
    }
    println!(
        "\nRan {ran} of {planned} tests in {:.0} s (parallel phase {:.0} s), {} failed alone, {} failed only under load, {} task problems",
        started.elapsed().as_secs_f64(),
        parallel_wall.as_secs_f64(),
        real.len(),
        under_load.len(),
        problems.len()
    );
    let bad = !real.is_empty() || !problems.is_empty() || missing != 0 || (options.strict && !under_load.is_empty());
    if !bad && !options.keep {
        let _ = fs::remove_dir_all(&run_root);
    } else {
        println!("logs and work directory kept in {}", run_root.display());
    }
    println!("{}", if bad { "FAILED" } else { "OK" });
    Ok(i32::from(bad))
}

fn write_timings(root: &Path, serial: &BTreeSet<String>, seconds: &BTreeMap<String, f64>) -> Result<(), String> {
    let mut rounded = serde_json::Map::new();
    for (name, value) in seconds {
        rounded.insert(name.clone(), json!((value * 100.0).round() / 100.0));
    }
    let text = serde_json::to_string_pretty(&json!({"serial": serial.iter().collect::<Vec<_>>(), "seconds": Value::Object(rounded)}))
        .map_err(|e| e.to_string())?
        + "\n";
    fs::write(timings_path(root), text).map_err(|e| format!("cannot write {}: {e}", timings_path(root).display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(class: &str, count: usize) -> Vec<String> {
        (0..count).map(|i| format!("test_mod.{class}.test_{i:02}")).collect()
    }

    fn timings(entries: &[(&String, f64)]) -> BTreeMap<String, f64> {
        entries.iter().map(|(name, seconds)| ((*name).clone(), *seconds)).collect()
    }

    #[test]
    fn a_cheap_class_is_one_task_that_names_the_class() {
        let members = ids("Small", 5);
        let tasks = plan(&members, &BTreeMap::new(), true);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].name, "test_mod.Small");
        assert_eq!(tasks[0].args, ["test_mod.Small"]);
        assert_eq!(tasks[0].ids, members);
    }

    #[test]
    fn a_class_over_the_limit_gets_slow_tests_then_chunks() {
        let members = ids("Big", 100);
        let timings = timings(&[(&members[3], 200.0), (&members[7], 100.0)]);
        let tasks = plan(&members, &timings, true);
        assert_eq!(tasks[0].args, [members[3].clone()]);
        assert_eq!(tasks[1].args, [members[7].clone()]);
        let mut rest: Vec<String> = tasks[2..].iter().flat_map(|task| task.args.clone()).collect();
        rest.sort();
        let mut wanted: Vec<String> =
            members.iter().filter(|member| ![members[3].clone(), members[7].clone()].contains(member)).cloned().collect();
        wanted.sort();
        assert_eq!(rest, wanted);
        assert!(tasks.iter().all(|task| task.args.len() <= CHUNK));
        let mut planned: Vec<String> = tasks.iter().flat_map(|task| task.ids.clone()).collect();
        planned.sort();
        assert_eq!(planned, members);
    }

    #[test]
    fn the_longest_task_starts_first_and_every_test_is_planned_once() {
        let members = [ids("A", 3), ids("B", 3)].concat();
        let timings = timings(&[(&members[4], 30.0)]);
        let tasks = plan(&members, &timings, true);
        assert_eq!(tasks[0].name, "test_mod.B");
        let mut planned: Vec<String> = tasks.iter().flat_map(|task| task.ids.clone()).collect();
        planned.sort();
        assert_eq!(planned, members);
    }

    #[test]
    fn a_selection_names_its_tests_never_the_whole_class() {
        let members = ids("Small", 5)[..2].to_vec();
        let tasks = plan(&members, &BTreeMap::new(), false);
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].args, members);
        assert_eq!(tasks[0].ids, tasks[0].args);
    }

    #[test]
    fn an_import_failure_stays_a_task_named_after_its_module() {
        let tasks = plan(&["test_broken".to_owned()], &BTreeMap::new(), true);
        assert_eq!(tasks[0].args, ["test_broken"]);
        assert_eq!(test_id("unittest.loader._FailedTest.test_broken"), "test_broken");
    }

    fn task() -> Task {
        Task { name: "t".into(), args: vec!["t".into()], ids: vec!["m.C.a".into(), "m.C.b".into()], cost: 1.0 }
    }

    #[test]
    fn a_clean_task_is_ok() {
        let verdict = judge(&task(), Some(0), "..\n\nRan 2 tests in 0.1s\n\nOK\n");
        assert!(verdict.ok);
        assert_eq!(verdict.ran, 2);
        assert!(verdict.failed.is_empty());
        assert!(verdict.problem.is_empty());
    }

    #[test]
    fn a_failure_names_the_failed_test() {
        let text = "FAIL: a (m.C.a)\n----\nRan 2 tests in 0.1s\n\nFAILED (failures=1)\n";
        let verdict = judge(&task(), Some(1), text);
        assert!(!verdict.ok);
        assert_eq!(verdict.failed, ["m.C.a"]);
        assert!(verdict.problem.is_empty());
    }

    #[test]
    fn an_import_failure_is_named_by_its_module() {
        let text = "ERROR: broken (unittest.loader._FailedTest.broken)\nRan 1 test in 0.0s\nFAILED (errors=1)\n";
        assert_eq!(judge(&task(), Some(1), text).failed, ["broken"]);
    }

    #[test]
    fn exit_zero_without_a_summary_or_a_short_count_is_not_a_pass() {
        let verdict = judge(&task(), Some(0), "");
        assert!(!verdict.ok);
        assert!(verdict.problem.contains("Ran N tests"));
        let verdict = judge(&task(), Some(0), "Ran 1 test in 0.1s\n\nOK\n");
        assert!(!verdict.ok);
        assert!(verdict.problem.contains("1 tests, 2 were planned"));
    }

    #[test]
    fn a_nonzero_exit_without_a_failure_header_and_a_timeout_are_problems() {
        assert!(judge(&task(), Some(3), "Traceback\n").problem.contains("exited 3"));
        assert_eq!(judge(&task(), None, "partial").problem, "timed out");
    }

    #[test]
    fn the_default_worker_count_is_at_least_two() {
        assert!(default_jobs() >= 2);
        assert!(granted_cpus() >= 1);
    }
}
