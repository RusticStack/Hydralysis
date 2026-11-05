//! Launch and supervise the `hydra-etw` consumer for a trace session and report what it could not cover, ported from
//! `hydralysis.trace_etw`.
//!
//! The consumer writes its own segment (`etw.seg`) and health (`etw.health.json`) beside the agent's. Not being elevated is not
//! an error of the session: it is missing coverage, recorded as the limitation `etw-not-elevated`.

use crate::pyvalue::{head, truthy_opt};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The exit code of a consumer that was refused the session (not elevated).
const EXIT_REFUSED: u32 = 3;
/// The limitation of a consumer that is not elevated.
pub const LIMITATION_NOT_ELEVATED: &str = "etw-not-elevated";
/// How long `start` waits for the consumer to report `active`.
const START_WAIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);

/// `HYDRA_ETW` first, then PATH.
pub fn find_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("HYDRA_ETW").filter(|path| !path.is_empty()).map(PathBuf::from)
        && path.is_file()
    {
        return Some(path);
    }
    which("hydra-etw")
}

/// `shutil.which`: the current folder then PATH on Windows, with each `PATHEXT` extension.
fn which(name: &str) -> Option<PathBuf> {
    let mut folders: Vec<PathBuf> = Vec::new();
    if cfg!(windows) {
        folders.extend(std::env::current_dir());
    }
    folders.extend(std::env::split_paths(&std::env::var_os("PATH")?));
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned()).split(';').map(str::to_owned).collect()
    } else {
        vec![String::new()]
    };
    folders
        .iter()
        .find_map(|folder| extensions.iter().map(|extension| folder.join(format!("{name}{extension}"))).find(|path| path.is_file()))
}

/// The `hydra-etw` consumer of one session.
#[derive(Debug)]
pub struct EtwConsumer {
    pub dir: PathBuf,
    pub session_id: String,
    pub pids: Vec<u32>,
    pub key_file: PathBuf,
    /// The segment generation; 1 by default.
    pub generation: u32,
    /// The tool; [`find_binary`] by default, `None` when there is none.
    pub binary: Option<PathBuf>,
    /// The ETW providers to enable; `None` for the tool's default.
    pub providers: Option<Vec<String>>,
    pub stop_file: PathBuf,
    process: Option<Child>,
}

impl EtwConsumer {
    /// A consumer for SESSION_ID of PIDS, writing into TRACE_DIR. Nothing starts until [`Self::start`].
    pub fn new(trace_dir: &Path, session_id: &str, pids: &[u32], key_file: &Path) -> Self {
        Self {
            dir: trace_dir.to_path_buf(),
            session_id: session_id.to_owned(),
            pids: pids.to_vec(),
            key_file: key_file.to_path_buf(),
            generation: 1,
            binary: find_binary(),
            providers: None,
            stop_file: trace_dir.join("etw.stop"),
            process: None,
        }
    }

    /// `<session>/etw/<generation>`.
    pub fn segment_id(&self) -> String {
        format!("{}/etw/{}", self.session_id, self.generation)
    }

    /// Start the consumer. The result says whether it is running or why not (never an error for a missing tool).
    ///
    /// # Errors
    /// The folder cannot be made or the tool cannot be started, as the Python raises `OSError` here.
    pub fn start(&mut self) -> std::io::Result<Value> {
        let Some(binary) = self.binary.clone() else {
            return Ok(json!({"state": "unavailable", "limitation": "etw-binary-missing"}));
        };
        std::fs::create_dir_all(&self.dir)?;
        match std::fs::remove_file(&self.stop_file) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut command = Command::new(binary);
        command
            .arg("--dir")
            .arg(&self.dir)
            .arg("--session")
            .arg(&self.session_id)
            .arg("--key-file")
            .arg(&self.key_file)
            .arg("--gen")
            .arg(self.generation.to_string())
            .arg("--stop-file")
            .arg(&self.stop_file);
        for pid in &self.pids {
            command.arg("--pid").arg(pid.to_string());
        }
        if let Some(providers) = self.providers.as_ref().filter(|providers| !providers.is_empty()) {
            command.arg("--providers").arg(providers.join(","));
        }
        hy_query::proc::configure(&mut command);
        self.process = Some(command.stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?);
        let deadline = Instant::now() + START_WAIT;
        while Instant::now() < deadline {
            if let Some(code) = self.exit_code()? {
                return Ok(self.exited(code));
            }
            let health = self.health();
            if health.get("state").is_some_and(|state| state == "active") {
                return Ok(json!({"state": "running", "health": health}));
            }
            std::thread::sleep(POLL);
        }
        Ok(json!({"state": "starting"}))
    }

    fn exit_code(&mut self) -> std::io::Result<Option<u32>> {
        let Some(process) = self.process.as_mut() else {
            return Ok(None);
        };
        // A Windows exit code is unsigned, as Python shows it.
        Ok(process.try_wait()?.map(|status| status.code().unwrap_or(-1) as u32))
    }

    fn exited(&mut self, code: u32) -> Value {
        if code == EXIT_REFUSED {
            return json!({"state": "refused", "limitation": LIMITATION_NOT_ELEVATED});
        }
        let mut bytes = Vec::new();
        if let Some(mut stderr) = self.process.as_mut().and_then(|process| process.stderr.take()) {
            let _ = stderr.read_to_end(&mut bytes);
        }
        json!({"state": "failed", "exit": code, "stderr": head(&String::from_utf8_lossy(&bytes), 500)})
    }

    /// `etw.health.json`, or an empty object when it cannot be read.
    pub fn health(&self) -> Value {
        let text = std::fs::read_to_string(self.dir.join("etw.health.json"));
        text.ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_else(|| json!({}))
    }

    /// Ask the consumer to stop (the stop file is a signal, not a record), and kill it after TIMEOUT.
    ///
    /// # Errors
    /// The stop file cannot be written or the process cannot be waited for.
    pub fn stop(&mut self, timeout: Duration) -> std::io::Result<Value> {
        if self.process.is_none() {
            return Ok(json!({"state": "not-started"}));
        }
        let mut code = self.exit_code()?;
        if code.is_none() {
            std::fs::OpenOptions::new().create(true).append(true).open(&self.stop_file)?;
            let deadline = Instant::now() + timeout;
            while code.is_none() {
                if Instant::now() >= deadline {
                    if let Some(process) = self.process.as_mut() {
                        process.kill()?;
                        process.wait()?;
                    }
                    return Ok(json!({"state": "killed", "limitation": "etw-consumer-killed"}));
                }
                std::thread::sleep(POLL);
                code = self.exit_code()?;
            }
        }
        match code {
            Some(0) | None => {
                if let Some(process) = self.process.as_mut() {
                    process.stderr.take();
                }
                Ok(json!({"state": "stopped", "health": self.health()}))
            }
            Some(code) => Ok(self.exited(code)),
        }
    }

    /// What the source could and could not see, for the session's health claims.
    pub fn coverage(&self) -> Value {
        let health = self.health();
        let mut limits: Vec<String> = Vec::new();
        if let Some(limitation) = health.get("limitation").filter(|value| crate::pyvalue::truthy(value)) {
            limits.push(crate::pyvalue::str_of(limitation));
        }
        let producer = |key: &str| truthy_opt(health.get("producer").and_then(|section| section.get(key)));
        let transport = |key: &str| truthy_opt(health.get("transport").and_then(|section| section.get(key)));
        if producer("events_lost") || producer("buffers_lost") || producer("real_time_buffers_lost") {
            limits.push("etw-events-lost".to_owned());
        }
        if transport("queue_dropped") {
            limits.push("etw-queue-dropped".to_owned());
        }
        if transport("partial_decode") {
            limits.push("etw-partial-decode".to_owned());
        }
        if producer("provider_enable_failures") {
            limits.push("etw-provider-not-enabled".to_owned());
        }
        limits.sort();
        limits.dedup();
        let state_good = health.get("state").is_some_and(|state| state == "active" || state == "stopped");
        json!({"complete": limits.is_empty() && state_good, "limitations": limits, "health": health})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("hy-etw-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A stand-in for `hydra-etw`: a batch file that runs SCRIPT.
    fn tool(folder: &Path, script: &str) -> PathBuf {
        let path = folder.join("fake-etw.cmd");
        std::fs::write(&path, format!("@echo off\r\n{script}\r\n")).unwrap();
        path
    }

    fn consumer(folder: &Path, binary: Option<PathBuf>) -> EtwConsumer {
        let mut consumer = EtwConsumer::new(folder, "s", &[1], &folder.join("scope.key"));
        consumer.binary = binary;
        consumer
    }

    // test_trace_extras.EtwSupervisor.test_missing_binary_is_unavailable_not_an_error
    #[test]
    fn test_missing_binary_is_unavailable_not_an_error() {
        let folder = Folder::new("missing");
        let mut etw = consumer(&folder.0, None);
        assert_eq!(etw.start().unwrap(), json!({"state": "unavailable", "limitation": "etw-binary-missing"}));
        assert_eq!(etw.stop(Duration::from_secs(1)).unwrap(), json!({"state": "not-started"}));
    }

    // test_trace_extras.EtwSupervisor.test_not_elevated_is_recorded_as_missing_coverage (a stand-in tool: `verify_segment` of
    // its segment is the Python test's, with the real tool)
    #[test]
    fn test_not_elevated_is_recorded_as_missing_coverage() {
        let folder = Folder::new("refused");
        let health = folder.0.join("etw.health.json");
        std::fs::write(&health, r#"{"state": "refused", "limitation": "etw-not-elevated"}"#).unwrap();
        let mut etw = consumer(&folder.0, Some(tool(&folder.0, "exit /b 3")));
        assert_eq!(etw.segment_id(), "s/etw/1");
        assert_eq!(etw.start().unwrap(), json!({"state": "refused", "limitation": "etw-not-elevated"}));
        let coverage = etw.coverage();
        assert_eq!(coverage["limitations"], json!(["etw-not-elevated"]));
        assert_eq!(coverage["complete"], false);
    }

    // test_trace_extras.EtwSupervisor.test_elevated_session_records_and_verifies (a stand-in tool)
    #[test]
    fn test_elevated_session_records_and_verifies() {
        let folder = Folder::new("running");
        let dir = folder.0.display();
        let script = format!(
            "echo {{\"state\": \"active\"}} > \"{dir}\\etw.health.json\"\r\n:loop\r\nif exist \"{dir}\\etw.stop\" goto done\r\nping -n 1 127.0.0.1 > nul\r\ngoto loop\r\n:done\r\necho {{\"state\": \"stopped\"}} > \"{dir}\\etw.health.json\"\r\nexit /b 0"
        );
        let mut etw = consumer(&folder.0, Some(tool(&folder.0, &script)));
        let started = etw.start().unwrap();
        assert_eq!(started["state"], "running", "{started}");
        assert_eq!(etw.coverage()["complete"], true);
        let stopped = etw.stop(Duration::from_secs(30)).unwrap();
        assert_eq!(stopped, json!({"state": "stopped", "health": {"state": "stopped"}}));
    }

    #[test]
    fn a_failed_tool_reports_its_exit_and_stderr() {
        let folder = Folder::new("failed");
        let mut etw = consumer(&folder.0, Some(tool(&folder.0, "echo boom 1>&2\r\nexit /b 2")));
        let started = etw.start().unwrap();
        assert_eq!(started["state"], "failed");
        assert_eq!(started["exit"], 2);
        assert!(started["stderr"].as_str().unwrap().contains("boom"), "{started}");
    }

    #[test]
    fn a_consumer_that_does_not_stop_is_killed() {
        let folder = Folder::new("killed");
        let dir = folder.0.display();
        let script =
            format!("echo {{\"state\": \"active\"}} > \"{dir}\\etw.health.json\"\r\n:loop\r\nping -n 1 127.0.0.1 > nul\r\ngoto loop");
        let mut etw = consumer(&folder.0, Some(tool(&folder.0, &script)));
        assert_eq!(etw.start().unwrap()["state"], "running");
        let pid = etw.process.as_ref().unwrap().id();
        assert_eq!(etw.stop(Duration::from_millis(100)).unwrap(), json!({"state": "killed", "limitation": "etw-consumer-killed"}));
        let _ = hy_query::proc::terminate_tree(pid);
    }

    #[test]
    fn coverage_names_each_loss_once_and_sorted() {
        let folder = Folder::new("coverage");
        let etw = consumer(&folder.0, None);
        assert_eq!(etw.health(), json!({}));
        assert_eq!(etw.coverage(), json!({"complete": false, "limitations": [], "health": {}}));
        let health = json!({"state": "active", "limitation": "etw-queue-dropped",
                            "producer": {"events_lost": 1, "buffers_lost": 0, "provider_enable_failures": 2},
                            "transport": {"queue_dropped": 3, "partial_decode": 1}});
        std::fs::write(folder.0.join("etw.health.json"), health.to_string()).unwrap();
        let coverage = etw.coverage();
        assert_eq!(
            coverage["limitations"],
            json!(["etw-events-lost", "etw-partial-decode", "etw-provider-not-enabled", "etw-queue-dropped"])
        );
        assert_eq!(coverage["complete"], false);
        std::fs::write(folder.0.join("etw.health.json"), r#"{"state": "stopped", "producer": {"events_lost": 0}}"#).unwrap();
        assert_eq!(etw.coverage()["complete"], true);
        std::fs::write(folder.0.join("etw.health.json"), "not json").unwrap();
        assert_eq!(etw.health(), json!({}));
    }
}
