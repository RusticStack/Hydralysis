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
//! The AOT cache: a training run over a private session's pipes, and the shared store's upkeep.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Map, Value, json};

use super::config::{load_config, state_dir};
use super::environ::{Environ, Machine, list2cmdline, show};
use super::error::LaunchError;
use super::install::Install;
use super::launch::{AotUse, Launch};
use super::pyjson::{Dict, PyValue, loads};
use crate::error::{Error, Result, SessionError};

/// Newest caches kept in the shared store.
pub const AOT_STORE_KEEP: usize = 8;
/// Older unused caches are removed.
pub const AOT_STORE_MAX_AGE: Duration = Duration::from_hours(14 * 24);
/// An abandoned training run's temp file.
const AOT_BUILDING_MAX_AGE: Duration = Duration::from_hours(24);
/// How long the JVM may take to assemble the cache after `shutdown`.
const ASSEMBLY_LIMIT: Duration = Duration::from_mins(30);

/// What a training run exercises.
#[derive(Debug, Clone, Default)]
pub struct AotOptions {
    /// The install.
    pub ghidra: Option<String>,
    /// The state dir.
    pub state: Option<String>,
    /// A project to exercise (opened read-only).
    pub project: Option<String>,
    /// The program in it to open (default: the first).
    pub program: Option<String>,
    /// Write the cache to the shared store instead of `<state>/aot`.
    pub shared: bool,
    /// Configuration overrides.
    pub overrides: Dict,
}

/// The session pipes of a training run: requests answered in order, events and JVM noise skipped.
struct Pipe<R: BufRead> {
    stdin: ChildStdin,
    stdout: R,
    next: u64,
}

impl<R: BufRead> Pipe<R> {
    fn call(&mut self, cmd: &str, fields: Value) -> Result<Value> {
        self.next += 1;
        let mut request = Map::new();
        request.insert("id".to_owned(), Value::from(self.next));
        request.insert("cmd".to_owned(), Value::String(cmd.to_owned()));
        if let Value::Object(more) = fields {
            request.extend(more);
        }
        let mut line = Value::Object(request).to_string();
        line.push('\n');
        self.stdin.write_all(line.as_bytes())?;
        self.stdin.flush()?;
        loop {
            let mut reply = String::new();
            if self.stdout.read_line(&mut reply)? == 0 {
                return Err(Error::closed());
            }
            if !reply.trim_start().starts_with('{') {
                continue;
            }
            let value: Value = serde_json::from_str(&reply)?;
            if value.get("id").and_then(Value::as_u64) != Some(self.next) {
                continue;
            }
            if value.get("ok").and_then(Value::as_bool) == Some(true) {
                return Ok(value.get("result").cloned().unwrap_or(Value::Null));
            }
            let error = value.get("error").cloned().unwrap_or(Value::Null);
            return Err(Error::Session(SessionError::from_error_object(&error)));
        }
    }
}

/// `_first_event`: the first protocol line. What the JVM prints before the session claims stdout
/// goes to the error log.
fn first_event<R: BufRead>(stdout: &mut R, errlog: &mut std::fs::File) -> std::io::Result<Value> {
    loop {
        let mut line = String::new();
        if stdout.read_line(&mut line)? == 0 {
            return Ok(json!({"event": "fatal"}));
        }
        if line.trim_start().starts_with('{') {
            return serde_json::from_str(&line).map_err(std::io::Error::other);
        }
        let _ = errlog.write_all(line.as_bytes());
        let _ = errlog.flush();
    }
}

fn unique_tag() -> String {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos:012x}", std::process::id())
}

/// `build_aot`: a training run that starts a private session with `-XX:AOTCacheOutput`, exercises
/// start-up, a project, a program and the decompiler, and exits, which writes the cache.
///
/// # Errors
/// A session that does not start, or a JVM that writes no cache.
#[expect(
    clippy::too_many_lines,
    reason = "one training run from start to install, in the order of Python's"
)]
pub fn build_aot(
    options: &AotOptions,
    environ: &Environ,
    log: &mut dyn FnMut(&str),
) -> Result<PathBuf> {
    let st = state_dir(options.state.as_deref(), environ);
    std::fs::create_dir_all(&st)?;
    let mut overrides = options.overrides.clone();
    overrides.insert("mode", "fast");
    let cfg = load_config(&st, &overrides, environ)?;
    let install = Install::locate(options.ghidra.as_deref(), environ)?;
    let launch = Launch::new(install, cfg, &st, None, environ, Machine::probe())?;
    let probe = launch.command(&[], AotUse::Off)?;
    let key = probe
        .info
        .get("aotKey")
        .map_or_else(String::new, PyValue::py_str);
    let dirs = launch.aot_dirs();
    if options.shared && dirs.len() < 2 {
        return Err(LaunchError::plain(
            "aot --shared: aotDir is none, so there is no shared AOT store",
        )
        .into());
    }
    let store = if options.shared {
        dirs[dirs.len() - 1].clone()
    } else {
        st.join("aot")
    };
    let out = store.join(format!("{key}.aot"));
    std::fs::create_dir_all(&store)?;
    // Two training runs at once must not write (or rename) one another's output file.
    let tmp = store.join(format!("{key}.{}.building", unique_tag()));
    let command = launch.command(&[], AotUse::Train(&tmp))?;
    let began = Instant::now();
    let errlog_path = out.with_extension("log");
    let mut errlog = std::fs::File::create(&errlog_path)?;
    let mut child = Command::new(&command.argv[0])
        .raw_arg(list2cmdline(&command.argv[1..]))
        .env_clear()
        .envs(launch.env.iter())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(errlog.try_clone()?)
        .spawn()?;
    let stdin = child.stdin.take().ok_or_else(Error::closed)?;
    let stdout = child.stdout.take().ok_or_else(Error::closed)?;
    let mut stdout = BufReader::new(stdout);
    let first = first_event(&mut stdout, &mut errlog)?;
    if first.get("event").and_then(Value::as_str) != Some("ready") {
        let _ = child.kill();
        let _ = child.wait();
        return Err(LaunchError::plain(format!(
            "training session did not start; see {}",
            show(&errlog_path)
        ))
        .into());
    }
    let mut session = Pipe {
        stdin,
        stdout,
        next: 0,
    };
    session.call("status", json!({}))?;
    if let Some(project) = &options.project {
        session.call("open_project", json!({"path": project}))?;
        let listing = session.call("list", json!({"programsOnly": true, "limit": 50}))?;
        let target = options.program.clone().or_else(|| {
            listing
                .get("entries")?
                .get(0)?
                .get("path")?
                .as_str()
                .map(str::to_owned)
        });
        if let Some(target) = target {
            session.call("open_program", json!({"path": target}))?;
            let functions = session.call("functions", json!({"limit": 5}))?;
            let list = functions.get("functions").and_then(Value::as_array);
            for f in list.into_iter().flatten().take(3) {
                if let Some(address) = f.get("address") {
                    // a function that does not decompile trains as well as one that does
                    let _ = session.call("decompile", json!({"address": address}));
                }
            }
        }
        session.call("close_project", json!({"discard": true}))?;
    }
    session.call("shutdown", json!({}))?;
    // The JVM now forks the cache assembly, which writes to the same stdout: keep draining it, or
    // the assembly blocks on a full pipe.
    let Pipe { stdin, stdout, .. } = session;
    drop(stdin);
    let drain = std::thread::spawn(move || {
        let mut sink = Vec::new();
        let mut reader = stdout;
        let _ = reader.read_to_end(&mut sink);
    });
    let end = Instant::now() + ASSEMBLY_LIMIT;
    let exit = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() > end {
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = drain.join();
    if !tmp.is_file() {
        return Err(LaunchError::plain(format!(
            "the JVM wrote no AOT cache (exit {}); see {}",
            exit.code().unwrap_or(-1),
            show(&errlog_path)
        ))
        .into());
    }
    let installed = install_aot(&tmp, &out, log);
    let _ = std::fs::remove_file(&tmp);
    installed?;
    let size = std::fs::metadata(&out).map_or(0, |m| m.len());
    log(&format!(
        "AOT cache {} ({} MiB) in {:.1} s",
        show(&out),
        size >> 20,
        began.elapsed().as_secs_f64()
    ));
    if options.shared {
        let keep = HashSet::from([out
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()]);
        prune_aot_store(&store, &keep, log, SystemTime::now());
    }
    Ok(out)
}

/// `install_aot`: moves a new cache into place. On Windows the rename fails while a running daemon
/// has the old file mapped; the same key means the same JDK, install, class path and options, so
/// the cache already there serves as well and is kept.
///
/// # Errors
/// Any other failure, or a refused rename with no cache there.
pub fn install_aot(tmp: &Path, out: &Path, log: &mut dyn FnMut(&str)) -> std::io::Result<()> {
    match std::fs::rename(tmp, out) {
        Err(e) if super::config::is_permission_error(&e) && out.is_file() => {
            log(&format!(
                "AOT cache {} is in use by a running JVM; kept it (same key, same inputs)",
                show(out)
            ));
            Ok(())
        }
        other => other,
    }
}

/// `prune_aot_store`: removes stale caches from the shared store. Keeps `keep` (stems) and, of the
/// others, the [`AOT_STORE_KEEP`] newest that were written or used within [`AOT_STORE_MAX_AGE`]. A
/// cache still mapped by a running JVM cannot be removed on Windows and stays until a later prune.
pub fn prune_aot_store<S: std::hash::BuildHasher>(
    store: &Path,
    keep: &HashSet<String, S>,
    log: &mut dyn FnMut(&str),
    now: SystemTime,
) -> Vec<PathBuf> {
    let ends = |p: &Path, x: &str| p.extension().is_some_and(|e| e.eq_ignore_ascii_case(x));
    let entries: Vec<PathBuf> = std::fs::read_dir(store)
        .map(|d| {
            d.filter_map(std::result::Result::ok)
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    let mut caches: Vec<(SystemTime, PathBuf)> = entries
        .iter()
        .filter(|p| ends(p, "aot"))
        .filter_map(|p| {
            let st = std::fs::metadata(p).ok()?;
            let written = st.modified().ok()?;
            let used = st.accessed().unwrap_or(written);
            Some((written.max(used), p.clone()))
        })
        .collect();
    caches.sort_by(|a, b| b.cmp(a));
    let mut removed = Vec::new();
    for (i, (t, f)) in caches.iter().enumerate() {
        let stem = f
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let recent = now.duration_since(*t).unwrap_or(Duration::ZERO) < AOT_STORE_MAX_AGE;
        if keep.contains(&stem) || (i < AOT_STORE_KEEP && recent) {
            continue;
        }
        if std::fs::remove_file(f).is_ok() {
            removed.push(f.clone());
            let _ = std::fs::remove_file(f.with_extension("log"));
        }
    }
    for f in entries.iter().filter(|p| ends(p, "building")) {
        let old = std::fs::metadata(f)
            .and_then(|m| m.modified())
            .is_ok_and(|t| now.duration_since(t).unwrap_or(Duration::ZERO) > AOT_BUILDING_MAX_AGE);
        if old && std::fs::remove_file(f).is_ok() {
            removed.push(f.clone());
        }
    }
    if !removed.is_empty() {
        log(&format!(
            "AOT store {}: removed {} stale file(s)",
            show(store),
            removed.len()
        ));
    }
    removed
}

/// `_value`: JSON when it parses, else the text itself.
#[must_use]
pub fn cli_value(text: &str) -> PyValue {
    loads(text).unwrap_or_else(|_| PyValue::from(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::FileTimes;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hydra-aot-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn file_at(path: &Path, age: Duration, now: SystemTime) {
        let t = now.checked_sub(age).expect("in range");
        let f = std::fs::File::create(path).expect("create");
        f.set_times(FileTimes::new().set_accessed(t).set_modified(t))
            .expect("times");
    }

    #[test]
    fn test_prune_keeps_current_and_recent_removes_old_and_excess() {
        let store = scratch("prune");
        let now = SystemTime::now() + Duration::from_secs(3600);
        let day = 86_400;
        let cur = store.join("cur.aot");
        file_at(&cur, Duration::from_secs(90 * day), now);
        let old = store.join("old.aot");
        file_at(&old, Duration::from_secs(30 * day), now);
        std::fs::write(store.join("old.log"), b"").unwrap();
        let recent: Vec<PathBuf> = (0..AOT_STORE_KEEP + 2)
            .map(|i| {
                let f = store.join(format!("r{i}.aot"));
                file_at(
                    &f,
                    Duration::from_secs(u64::try_from(i).unwrap() * 60 + 60),
                    now,
                );
                f
            })
            .collect();
        let building = store.join("x.123-abc.building");
        file_at(&building, Duration::from_secs(2 * day), now);
        let keep = HashSet::from(["cur".to_owned()]);
        let removed = prune_aot_store(&store, &keep, &mut |_| {}, now);
        assert!(cur.exists());
        assert!(!old.exists());
        assert!(!store.join("old.log").exists());
        assert!(!building.exists());
        let exists: Vec<bool> = recent.iter().map(|f| f.exists()).collect();
        let mut want = vec![true; AOT_STORE_KEEP];
        want.extend([false, false]);
        assert_eq!(exists, want);
        assert_eq!(removed.len(), 4);
    }

    #[test]
    fn test_cache_in_use_is_kept_and_new_one_dropped() {
        let store = scratch("inuse");
        let out = store.join("k.aot");
        std::fs::write(&out, b"old").unwrap();
        let tmp = store.join("k.1-x.building");
        std::fs::write(&tmp, b"new").unwrap();
        // Windows refuses to replace a file that is open without delete sharing: a mapped cache.
        let held = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&out)
                .unwrap()
        };
        install_aot(&tmp, &out, &mut |_| {}).expect("kept");
        drop(held);
        assert_eq!(std::fs::read(&out).unwrap(), b"old");
    }

    #[test]
    fn test_permission_error_without_a_cache_is_raised() {
        let store = scratch("denied");
        let tmp = store.join("k.1-x.building");
        std::fs::write(&tmp, b"new").unwrap();
        let held = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&tmp)
                .unwrap()
        };
        let got = install_aot(&tmp, &store.join("k.aot"), &mut |_| {});
        drop(held);
        assert!(got.is_err());
    }
}
