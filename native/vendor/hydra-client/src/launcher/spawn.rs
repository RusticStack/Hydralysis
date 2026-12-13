/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
//! Spawning the daemon outside the caller's job (D65): detached; in a job, breakaway, then WMI,
//! then a one-shot scheduled task; when all fail it stays in the job and says so.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::environ::{Environ, list2cmdline, show};
use super::launch::{CREATE_NO_WINDOW, JVM_OPTION_VARS};
use super::pyjson::{Dict, PyValue, loads, repr_str};
use super::sys;

const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

/// The routes after the plain spawn, tried in this order when the caller is in a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Route {
    /// `CREATE_BREAKAWAY_FROM_JOB`.
    Breakaway,
    /// `Win32_Process.Create`: the WMI provider host creates the process.
    Wmi,
    /// A one-shot scheduled task of the current user.
    Task,
}

/// `SPAWN_ROUTES`. A test removes routes to prove that the job, not luck, decides.
pub const SPAWN_ROUTES: [Route; 3] = [Route::Breakaway, Route::Wmi, Route::Task];

/// How long the task route waits for a JVM that never shows an endpoint.
const TASK_WAIT: Duration = Duration::from_secs(600);

/// One spawn route failed; the sequence goes on to the next.
#[derive(Debug)]
struct SpawnError(String);

impl From<std::io::Error> for SpawnError {
    fn from(e: std::io::Error) -> Self {
        Self(format!("OSError: {e}"))
    }
}

/// The started process, whichever way it was created.
#[derive(Debug)]
pub(crate) enum Proc {
    /// A child of this process.
    Child(Child),
    /// A process this one did not create (the task route).
    Pid { pid: u32, returncode: Option<i64> },
    /// The WMI route's `cmd.exe`, whose child is the JVM.
    Wrapped {
        wrapper: u32,
        jvm: Option<u32>,
        returncode: Option<i64>,
    },
}

impl Proc {
    /// The JVM's pid: for the WMI route, as soon as the wrapper has a JVM child.
    pub(crate) fn pid(&mut self) -> u32 {
        match self {
            Self::Child(c) => c.id(),
            Self::Pid { pid, .. } => *pid,
            Self::Wrapped { wrapper, jvm, .. } => {
                if jvm.is_none() {
                    *jvm = sys::children_of(*wrapper)
                        .into_iter()
                        .find_map(|(p, name)| {
                            let name = name.to_lowercase();
                            (name == "java.exe" || name == "hydra-front.exe").then_some(p)
                        });
                }
                jvm.unwrap_or(*wrapper)
            }
        }
    }

    /// `Popen.poll()`: the exit code once it ended.
    pub(crate) fn poll(&mut self) -> Option<i64> {
        match self {
            Self::Child(c) => c
                .try_wait()
                .ok()
                .flatten()
                .map(|s| s.code().map_or(-1, i64::from)),
            Self::Pid { pid, returncode }
            | Self::Wrapped {
                wrapper: pid,
                returncode,
                ..
            } => {
                if returncode.is_none() {
                    *returncode = sys::exit_code(*pid);
                }
                *returncode
            }
        }
    }
}

/// `spawn_daemon`'s outcome, the `launch` object of a session.
#[derive(Debug, Clone, Default)]
pub struct SpawnOutcome {
    /// Whether the caller is in a job.
    pub caller_in_job: bool,
    /// Whether that job kills its processes when closed; unknown outside a job.
    pub caller_kill_on_close: Option<bool>,
    /// That job's limit flags, as hex text.
    pub caller_limit_flags: Option<String>,
    /// `detached`, `breakaway`, `wmi`, `task` or `stayed`.
    pub spawn: Option<&'static str>,
    /// `independent` or `bound_to_harness`.
    pub survival: Option<&'static str>,
    /// Structured warnings: `daemon_dies_with_harness`.
    pub warnings: Vec<PyValue>,
    /// Every route tried: `{route, ok, ms, error?}`.
    pub attempts: Vec<PyValue>,
    /// The scheduled task's name, on the task route.
    pub task_name: Option<String>,
}

impl SpawnOutcome {
    /// The public object, in the order Python builds it.
    #[must_use]
    pub fn to_dict(&self) -> Dict {
        let mut d = Dict::new();
        d.insert("caller_in_job", self.caller_in_job);
        d.insert("caller_kill_on_close", self.caller_kill_on_close);
        d.insert("caller_limit_flags", self.caller_limit_flags.clone());
        d.insert("spawn", self.spawn);
        d.insert("survival", self.survival);
        d.insert("warnings", self.warnings.clone());
        d.insert("attempts", self.attempts.clone());
        if let Some(name) = &self.task_name {
            d.insert("task_name", name.as_str());
        }
        d
    }

    fn attempt<T>(
        &mut self,
        route: &str,
        run: impl FnOnce() -> Result<T, SpawnError>,
    ) -> Option<T> {
        let began = Instant::now();
        let res = run();
        let mut one = Dict::new();
        one.insert("route", route);
        one.insert("ok", res.is_ok());
        one.insert("ms", millis(began.elapsed()));
        let value = match res {
            Ok(v) => Some(v),
            Err(SpawnError(message)) => {
                one.insert("error", message);
                None
            }
        };
        self.attempts.push(one.into());
        value
    }

    fn failed(&mut self, route: &str, ms: u64, error: String) {
        let mut one = Dict::new();
        one.insert("route", route);
        one.insert("ok", false);
        one.insert("ms", ms);
        one.insert("error", error);
        self.attempts.push(one.into());
    }

    fn settle(&mut self, spawn: &'static str, survival: &'static str) {
        self.spawn = Some(spawn);
        self.survival = Some(survival);
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// `_cmd_quote`: always quoted, `CreateProcess` rules (backslashes before the closing quote are
/// doubled). Quoting every argument keeps the `cmd.exe` metacharacters literal; `%` (`cmd` expands
/// it even inside quotes), `"`, CR, LF and NUL are refused.
fn cmd_quote(arg: &str) -> Result<String, SpawnError> {
    if arg.contains(['%', '"', '\r', '\n', '\0']) {
        return Err(SpawnError(format!(
            "argument not representable on a cmd.exe line: {}",
            repr_str(arg)
        )));
    }
    let trailing = arg.len() - arg.trim_end_matches('\\').len();
    Ok(format!("\"{arg}{}\"", "\\".repeat(trailing)))
}

/// `cmd_line`: `cmd.exe /d /v:off /s /c "set "K=V"&& "java" "arg" ... >> "log" 2>&1"`, for the
/// routes that carry no environment and no handles.
fn cmd_line(
    argv: &[String],
    set_env: &[(String, String)],
    log_path: &Path,
) -> Result<String, SpawnError> {
    let mut sets = String::new();
    for (k, v) in set_env {
        let _ = write!(sets, "set {}&& ", cmd_quote(&format!("{k}={v}"))?);
    }
    let quoted: Result<Vec<String>, SpawnError> = argv.iter().map(|a| cmd_quote(a)).collect();
    Ok(format!(
        "cmd.exe /d /v:off /s /c \"{sets}{} >> {} 2>&1\"",
        quoted?.join(" "),
        cmd_quote(&show(log_path))?
    ))
}

/// The spawn helpers' own channels, set on the helper's environment only; never caller
/// configuration and never carried to the daemon (`env_to_carry`).
const SPAWN_HELPER_VARS: [&str; 4] = [
    "HYDRA_WMI_CMD",
    "HYDRA_WMI_CWD",
    "HYDRA_TASK_ARGS",
    "HYDRA_TASK_CWD",
];

/// `env_to_carry`: the variables worth putting on the command line of an environment-free route:
/// `ENVVARS`, the JVM option variables and the launcher's own `HYDRA_*` variables
/// (`HYDRA_CPU_PROFILE`, the `HYDRA_TEST_*` hooks), which the daemon and its native library read
/// from the real environment; a caller in a job used to lose them on the WMI and task routes.
#[must_use]
pub(crate) fn env_to_carry(
    launch_env: &Environ,
    props_envvars: &[(String, String)],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = props_envvars.to_vec();
    for k in JVM_OPTION_VARS {
        if let Some(v) = launch_env.non_empty(k) {
            match out.iter_mut().find(|(n, _)| n == k) {
                Some(slot) => v.clone_into(&mut slot.1),
                None => out.push((k.to_owned(), v.to_owned())),
            }
        }
    }
    for (k, v) in launch_env.iter() {
        if k.starts_with("HYDRA_") && !SPAWN_HELPER_VARS.contains(&k) {
            match out.iter_mut().find(|(n, _)| n == k) {
                Some(slot) => v.to_owned().clone_into(&mut slot.1),
                None => out.push((k.to_owned(), v.to_owned())),
            }
        }
    }
    out
}

/// A helper's output, or why it failed. Stdout and stderr are drained while it runs.
fn run_captured(cmd: &mut Command, timeout: Duration, what: &str) -> Result<Captured, SpawnError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| SpawnError(format!("{what}: {e}")))?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.read_to_end(&mut out);
            }
            String::from_utf8_lossy(&out).into_owned()
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| -> Box<dyn Read + Send> { Box::new(p) }),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| -> Box<dyn Read + Send> { Box::new(p) }),
    );
    let end = Instant::now() + timeout;
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SpawnError(format!(
                    "{what}: timed out after {} seconds",
                    timeout.as_secs()
                )));
            }
            Err(e) => return Err(SpawnError(format!("{what}: {e}"))),
        }
    };
    Ok(Captured {
        code,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

struct Captured {
    code: i32,
    stdout: String,
    stderr: String,
}

/// `powershell.exe` under the machine's own execution policy.
fn powershell(script: &str, env: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd
}

/// The first 300 characters of a helper's complaint.
fn complaint(c: &Captured) -> String {
    let text = if c.stderr.is_empty() {
        &c.stdout
    } else {
        &c.stderr
    };
    text.trim().chars().take(300).collect()
}

/// `Win32_Process.Create` through `Invoke-CimMethod`. The command line travels in an environment
/// variable of the helper process only, never through the process it creates.
fn spawn_wmi(command_line: &str, cwd: &str) -> Result<u32, SpawnError> {
    let script = "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create \
                  -Arguments @{CommandLine=$env:HYDRA_WMI_CMD; CurrentDirectory=$env:HYDRA_WMI_CWD}; \
                  [pscustomobject]@{pid=$r.ProcessId; rv=$r.ReturnValue} | ConvertTo-Json -Compress";
    let c = run_captured(
        &mut powershell(
            script,
            &[("HYDRA_WMI_CMD", command_line), ("HYDRA_WMI_CWD", cwd)],
        ),
        Duration::from_secs(30),
        "powershell",
    )?;
    let reply = c
        .stdout
        .trim()
        .lines()
        .last()
        .and_then(|line| loads(line).ok())
        .ok_or_else(|| SpawnError(format!("wmi: no result (rc {}): {}", c.code, complaint(&c))))?;
    let dict = reply.as_dict().cloned().unwrap_or_default();
    let rv = dict.get("rv").cloned().unwrap_or_default();
    let pid = dict.get("pid").and_then(|p| p.py_int().ok()).unwrap_or(0);
    if rv != PyValue::Int(0) || pid == 0 {
        return Err(SpawnError(format!(
            "wmi: Win32_Process.Create ReturnValue {}",
            rv.repr()
        )));
    }
    u32::try_from(pid).map_err(|_| SpawnError(format!("wmi: pid {pid}")))
}

/// A task name no other launcher has: pid, clock and a counter.
fn task_name() -> String {
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!(
        "HydraDaemon-{:05x}{nanos:05x}{n:x}",
        std::process::id() & 0xfffff
    )
}

/// Registers a one-shot, no-trigger, per-user task, starts it and returns its name.
fn spawn_task(args_after_cmd: &str, cwd: &str) -> Result<String, SpawnError> {
    let name = task_name();
    let script = format!(
        "$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $env:HYDRA_TASK_ARGS \
         -WorkingDirectory $env:HYDRA_TASK_CWD; \
         $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries \
         -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) \
         -MultipleInstances Parallel; \
         $p = New-ScheduledTaskPrincipal -UserId \
         ([Security.Principal.WindowsIdentity]::GetCurrent().Name) \
         -LogonType Interactive -RunLevel Limited; \
         Register-ScheduledTask -TaskName '{name}' -Action $a -Settings $s -Principal $p \
         -Force | Out-Null; Start-ScheduledTask -TaskName '{name}'; 'ok'"
    );
    let c = run_captured(
        &mut powershell(
            &script,
            &[("HYDRA_TASK_ARGS", args_after_cmd), ("HYDRA_TASK_CWD", cwd)],
        ),
        Duration::from_secs(60),
        "task",
    )?;
    if c.code != 0 || !c.stdout.contains("ok") {
        unregister_task(&name, Stop::No);
        return Err(SpawnError(format!(
            "task: rc {}: {}",
            c.code,
            complaint(&c)
        )));
    }
    Ok(name)
}

/// The task's `State`, or `unknown` when `PowerShell` does not answer.
fn task_state(name: &str) -> String {
    let script = format!(
        "Get-ScheduledTask -TaskName '{name}' -ErrorAction SilentlyContinue | \
         ForEach-Object {{ [string]$_.State }}; 'end'"
    );
    let Ok(c) = run_captured(
        &mut powershell(&script, &[]),
        Duration::from_secs(60),
        "task state",
    ) else {
        return "unknown".to_owned();
    };
    let lines: Vec<&str> = c
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if c.code != 0 || lines.last() != Some(&"end") {
        return "unknown".to_owned();
    }
    lines
        .len()
        .checked_sub(2)
        .map_or_else(|| "gone".to_owned(), |i| lines[i].to_owned())
}

/// Whether removing a task also ends what it started: the failure path only, since it would end a
/// healthy daemon too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// Remove the entry only.
    No,
    /// Stop it, then remove it.
    Yes,
}

/// Removes the task entry.
pub(crate) fn unregister_task(name: &str, stop: Stop) {
    let first = if stop == Stop::Yes {
        format!("Stop-ScheduledTask -TaskName '{name}' -ErrorAction SilentlyContinue; ")
    } else {
        String::new()
    };
    let script = format!(
        "{first}Unregister-ScheduledTask -TaskName '{name}' -Confirm:$false \
         -ErrorAction SilentlyContinue"
    );
    let _ = run_captured(
        &mut powershell(&script, &[]),
        Duration::from_secs(60),
        "task",
    );
}

/// What [`spawn_daemon`] starts.
#[derive(Debug)]
pub(crate) struct SpawnRequest<'a> {
    /// The JVM command line for the direct routes.
    pub(crate) argv: &'a [String],
    /// The JVM's environment for the direct routes.
    pub(crate) env: &'a Environ,
    /// The same command line for the routes that carry no environment.
    pub(crate) argv_envfree: &'a [String],
    /// The variables those routes set on their command line.
    pub(crate) set_env: &'a [(String, String)],
    /// The daemon's log.
    pub(crate) log_path: &'a Path,
    /// The working directory of the routes that need one.
    pub(crate) cwd: &'a str,
    /// The routes that may be tried.
    pub(crate) routes: &'a [Route],
}

/// Starts the JVM on a direct route: `CreateProcess` with the same command line text as
/// `subprocess.Popen`, its stdout and stderr appended to the log. The log handle closes again
/// before any other route runs: a log this process still holds makes the wrapper's redirect fail.
fn direct(req: &SpawnRequest<'_>, flags: u32) -> std::io::Result<Child> {
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(req.log_path)?;
    let err = log.try_clone()?;
    let mut cmd = Command::new(&req.argv[0]);
    cmd.raw_arg(list2cmdline(&req.argv[1..]))
        .env_clear()
        .envs(req.env.iter())
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(err)
        .creation_flags(flags);
    cmd.spawn()
}

/// `spawn_daemon`: the D65 launch sequence. `wait_endpoint` returns the daemon's pid once its
/// endpoint file shows up; only the task route needs it, as it has no process to hand back.
///
/// # Errors
/// When even the final direct spawn fails.
pub(crate) fn spawn_daemon(
    req: &SpawnRequest<'_>,
    wait_endpoint: &dyn Fn() -> Option<u32>,
) -> std::io::Result<(Proc, SpawnOutcome)> {
    let job = sys::caller_job();
    let mut out = SpawnOutcome {
        caller_in_job: job.in_job,
        caller_kill_on_close: job.kill_on_close(),
        caller_limit_flags: job.limit_flags.map(|f| format!("{f:#x}")),
        ..SpawnOutcome::default()
    };
    let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    if job.in_job {
        if req.routes.contains(&Route::Breakaway)
            && let Some(child) = out.attempt("breakaway", || {
                direct(req, base | CREATE_BREAKAWAY_FROM_JOB).map_err(SpawnError::from)
            })
        {
            out.settle("breakaway", "independent");
            return Ok((Proc::Child(child), out));
        }
        if req.routes.contains(&Route::Wmi) {
            match cmd_line(req.argv_envfree, req.set_env, req.log_path) {
                Err(SpawnError(e)) => out.failed("wmi", 0, e),
                Ok(line) => {
                    if let Some(pid) = out.attempt("wmi", || spawn_wmi(&line, req.cwd)) {
                        out.settle("wmi", "independent");
                        let proc = Proc::Wrapped {
                            wrapper: pid,
                            jvm: None,
                            returncode: None,
                        };
                        return Ok((proc, out));
                    }
                }
            }
        }
        if req.routes.contains(&Route::Task)
            && let Some(found) = task_route(req, wait_endpoint, &mut out)
        {
            return Ok((found, out));
        }
    } else if let Some(child) =
        out.attempt("detached", || direct(req, base).map_err(SpawnError::from))
    {
        out.settle("detached", "independent");
        return Ok((Proc::Child(child), out));
    }
    // stay in the job (or: not in a job but the detached spawn failed)
    let child = direct(req, base)?;
    out.settle("stayed", "bound_to_harness");
    if job.in_job {
        let mut warning = Dict::new();
        warning.insert("code", "daemon_dies_with_harness");
        warning.insert(
            "message",
            "the daemon runs in the job of the harness that started it (breakaway denied, WMI and \
             scheduled task unavailable) and ends with it",
        );
        out.warnings.push(warning.into());
    }
    Ok((Proc::Child(child), out))
}

/// The task route: it counts only once the JVM's endpoint shows up. The route has failed when the
/// task's command has ended without an endpoint, not after a fixed time: a JVM that starts slowly
/// is still the task's, and giving up on it would leave that daemon running.
fn task_route(
    req: &SpawnRequest<'_>,
    wait_endpoint: &dyn Fn() -> Option<u32>,
    out: &mut SpawnOutcome,
) -> Option<Proc> {
    let line = match cmd_line(req.argv_envfree, req.set_env, req.log_path) {
        Ok(line) => line,
        Err(SpawnError(e)) => {
            out.failed("task", 0, e);
            return None;
        }
    };
    let after_cmd = line.strip_prefix("cmd.exe ").unwrap_or(&line).to_owned();
    let name = out.attempt("task", || spawn_task(&after_cmd, req.cwd))?;
    let began = Instant::now();
    let mut state = "Running".to_owned();
    let mut jvm;
    loop {
        jvm = wait_endpoint();
        if jvm.is_some() || !matches!(state.as_str(), "Running" | "Queued" | "unknown") {
            break;
        }
        if began.elapsed() >= TASK_WAIT {
            "no endpoint".clone_into(&mut state);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        state = task_state(&name);
    }
    if jvm.is_none() {
        jvm = wait_endpoint(); // written just as the task ended
    }
    let Some(pid) = jvm else {
        unregister_task(&name, Stop::Yes);
        out.failed(
            "task",
            millis(began.elapsed()),
            format!("the task ended ({state}) without an endpoint; task stopped and removed"),
        );
        return None;
    };
    out.settle("task", "independent");
    out.task_name = Some(name);
    Some(Proc::Pid {
        pid,
        returncode: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_quote_keeps_metacharacters_and_doubles_trailing_backslashes() {
        assert_eq!(cmd_quote(r"a&b|c").unwrap(), r#""a&b|c""#);
        assert_eq!(cmd_quote(r"C:\x\").unwrap(), r#""C:\x\\""#);
        for bad in ["a%b", "a\"b", "a\nb", "a\rb", "a\0b"] {
            assert!(cmd_quote(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cmd_line_is_the_python_shape() {
        let line = cmd_line(
            &["C:\\j\\java.exe".to_owned(), "-Xmx1g".to_owned()],
            &[("A".to_owned(), "1".to_owned())],
            Path::new("C:\\l.log"),
        )
        .unwrap();
        assert_eq!(
            line,
            r#"cmd.exe /d /v:off /s /c "set "A=1"&& "C:\j\java.exe" "-Xmx1g" >> "C:\l.log" 2>&1""#
        );
    }

    #[test]
    fn env_to_carry_adds_the_jvm_option_variables_and_hydra() {
        let env = Environ::from_pairs([
            ("JAVA_TOOL_OPTIONS", "-Da=1"),
            ("OTHER", "x"),
            ("HYDRA_CPU_PROFILE", "generic"),
            ("HYDRA_WMI_CMD", "helper"),
        ]);
        let carried = env_to_carry(&env, &[("K".to_owned(), "V".to_owned())]);
        assert_eq!(
            carried,
            [
                ("K".to_owned(), "V".to_owned()),
                ("JAVA_TOOL_OPTIONS".to_owned(), "-Da=1".to_owned()),
                ("HYDRA_CPU_PROFILE".to_owned(), "generic".to_owned())
            ]
        );
    }
}
