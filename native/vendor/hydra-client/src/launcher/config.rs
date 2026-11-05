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
//! The state dir and configuration: `DEFAULTS`, `ENV_MAP`, `load_config`, `engine_flags`,
//! `write_shared`.
//!
//! The configuration stays a dynamic object, as in Python: `config.json` may say `"maxHeap": 16`
//! or `"gcThreads": "4"`, the JVM command line must come out the same for those, and `config`
//! prints the object as it stands. The accessors below are the `cfg.get(...)` of the Python.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::environ::{Environ, pure, resolve, show};
use super::error::LaunchError;
use super::pyjson::{Dict, PyValue, loads, repr_str};

/// The default instance name.
pub const DEFAULT_INSTANCE: &str = "default";

/// How long [`write_shared`] keeps retrying a rename that another writer or a reader blocks.
const SHARED_WRITE_DEADLINE: Duration = Duration::from_secs(10);

/// `state_dir(explicit)`.
#[must_use]
pub fn state_dir(explicit: Option<&str>, environ: &Environ) -> PathBuf {
    if let Some(dir) = explicit.filter(|d| !d.is_empty()) {
        return resolve(&pure(dir));
    }
    if let Some(dir) = environ.non_empty("GHIDRA_SESSION_HOME") {
        return resolve(&pure(dir));
    }
    user_state_dir(environ)
}

/// `user_state_dir()`: `%LOCALAPPDATA%\GhidraSession`.
#[must_use]
pub fn user_state_dir(environ: &Environ) -> PathBuf {
    let base = environ
        .non_empty("LOCALAPPDATA")
        .map_or_else(|| environ.home().join("AppData").join("Local"), pure);
    base.join("GhidraSession")
}

/// `user_state_root()`: where the registry lives, independent of the daemon's own state dir.
#[must_use]
pub fn user_state_root(environ: &Environ) -> PathBuf {
    state_dir(None, environ)
}

/// Python's `PermissionError` on Windows: `std`'s `PermissionDenied` is only the first of these.
pub(super) fn is_permission_error(e: &std::io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    e.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(
            e.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
}

/// What [`write_shared`] does when another process keeps the target open (`same_ok`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IfBusy {
    /// Keep trying until the deadline.
    Retry,
    /// The target already holds this text: that is success.
    SameIsFine,
}

/// `write_shared`: writes `text` to `path` atomically when other threads or processes may write
/// the same file at the same time. The text goes through Python's text mode, so `\n` is `\r\n` on
/// disk and the two launchers write the same bytes. On Windows the rename fails while another
/// writer's rename or a reader holds `path`: with `same_ok` a `path` that already holds `text` is
/// accepted; otherwise the rename is retried for ten seconds. The temporary file never outlives
/// the call.
///
/// # Errors
/// The I/O error of the write, or of the last rename.
pub fn write_shared(path: &Path, text: &str, busy: IfBusy) -> std::io::Result<()> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let unique = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp = path.with_file_name(format!(
        "{name}.{}-{nanos:08x}{unique:04x}.tmp",
        std::process::id()
    ));
    let end = Instant::now() + SHARED_WRITE_DEADLINE;
    let mut delay = Duration::from_millis(2);
    let result = (|| {
        std::fs::write(&tmp, text.replace('\n', "\r\n"))?;
        loop {
            match std::fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) if is_permission_error(&e) => {
                    if busy == IfBusy::SameIsFine
                        && std::fs::read_to_string(path)
                            .is_ok_and(|have| have.replace("\r\n", "\n") == text)
                    {
                        return Ok(());
                    }
                    if Instant::now() >= end {
                        return Err(e);
                    }
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(Duration::from_millis(50));
                }
                Err(e) => return Err(e),
            }
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// `ensure_state`: creates the state dir, which inherits the per-user ACL of its parent.
///
/// # Errors
/// When it cannot be created.
pub fn ensure_state(state: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(state)
}

/// `heap_bytes`: `-Xmx` text (`16g`, `512m`, `2048k`, a byte count) in bytes.
#[must_use]
pub fn heap_bytes(text: &str) -> Option<i128> {
    let t = text.trim().to_lowercase();
    let unit = |c: char| match c {
        'k' => Some(1i128 << 10),
        'm' => Some(1i128 << 20),
        'g' => Some(1i128 << 30),
        't' => Some(1i128 << 40),
        _ => None,
    };
    match t.chars().last().and_then(unit) {
        Some(scale) => t[..t.len() - 1].parse::<i128>().ok().map(|n| n * scale),
        None => t.parse().ok(),
    }
}

/// The configuration of one state dir, in `DEFAULTS` order.
#[derive(Debug, Clone, PartialEq)]
pub struct Config(pub Dict);

/// `DEFAULTS`.
#[must_use]
pub fn defaults() -> Dict {
    let mut d = Dict::new();
    d.insert("java", PyValue::Null);
    d.insert("maxHeap", PyValue::Null);
    d.insert("minHeap", "64m");
    d.insert("gc", "g1");
    d.insert("gcTimeRatio", 4);
    d.insert("jitThreads", -1);
    d.insert("jitTier4Scale", 4);
    d.insert("gcThreads", 0);
    d.insert("vmargs", PyValue::List(Vec::new()));
    d.insert("tmpdir", PyValue::Null);
    d.insert("mode", "fast");
    d.insert("aot", "auto");
    d.insert("aotDir", PyValue::Null);
    d.insert("classCache", true);
    d.insert("classCacheDir", PyValue::Null);
    d.insert("jitOneShot", true);
    d.insert("idleTimeout", 0);
    d.insert("keepWarm", 3600);
    d.insert("maxQuick", 0);
    d.insert("maxLong", 0);
    d.insert("maxImports", 0);
    d.insert("scriptPath", PyValue::List(Vec::new()));
    d.insert("log", PyValue::Null);
    d.insert("upgradeCache", true);
    d.insert("upgradeCacheDir", PyValue::Null);
    d.insert("forkCopyLimitMb", 2048);
    d.insert("engine", Dict::new());
    d.insert("singleton", "warn");
    d.insert("heapCheck", true);
    d.insert("settingsDir", "auto");
    d
}

/// How one `GHIDRA_SESSION_*` variable converts.
#[derive(Clone, Copy)]
enum EnvType {
    Text,
    Int,
    Flag,
}

/// `ENV_MAP`, in its order.
const ENV_MAP: [(&str, &str, EnvType); 20] = [
    ("GHIDRA_SESSION_JAVA_HOME", "java", EnvType::Text),
    ("GHIDRA_SESSION_MAXMEM", "maxHeap", EnvType::Text),
    ("GHIDRA_SESSION_GC", "gc", EnvType::Text),
    ("GHIDRA_SESSION_JIT_THREADS", "jitThreads", EnvType::Int),
    (
        "GHIDRA_SESSION_JIT_TIER4_SCALE",
        "jitTier4Scale",
        EnvType::Int,
    ),
    ("GHIDRA_SESSION_GC_THREADS", "gcThreads", EnvType::Int),
    ("GHIDRA_SESSION_TMPDIR", "tmpdir", EnvType::Text),
    ("GHIDRA_SESSION_MODE", "mode", EnvType::Text),
    ("GHIDRA_SESSION_AOT", "aot", EnvType::Text),
    ("GHIDRA_SESSION_AOT_DIR", "aotDir", EnvType::Text),
    ("GHIDRA_SESSION_IDLE_TIMEOUT", "idleTimeout", EnvType::Int),
    ("GHIDRA_SESSION_KEEP_WARM", "keepWarm", EnvType::Int),
    (
        "GHIDRA_SESSION_UPGRADE_CACHE",
        "upgradeCache",
        EnvType::Flag,
    ),
    (
        "GHIDRA_SESSION_UPGRADE_CACHE_DIR",
        "upgradeCacheDir",
        EnvType::Text,
    ),
    (
        "GHIDRA_SESSION_FORK_COPY_LIMIT_MB",
        "forkCopyLimitMb",
        EnvType::Int,
    ),
    ("GHIDRA_SESSION_SINGLETON", "singleton", EnvType::Text),
    ("GHIDRA_SESSION_SETTINGS_DIR", "settingsDir", EnvType::Text),
    (
        "GHIDRA_SESSION_CLASS_CACHE_DIR",
        "classCacheDir",
        EnvType::Text,
    ),
    ("GHIDRA_SESSION_JIT_ONE_SHOT", "jitOneShot", EnvType::Flag),
    ("GHIDRA_SESSION_HEAP_CHECK", "heapCheck", EnvType::Flag),
];

fn engine_key_ok(key: &str) -> bool {
    let mut chars = key.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && key.chars().count() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// `engine_flags`: the JVM arguments of an `engine` object, `-set key=value` once per entry in the
/// object's order. A value is a string, a number or a boolean; anything else, a key that is not an
/// identifier, or a value with a control character is refused, so nothing reaches the JVM that the
/// engine would have to guess about.
///
/// # Errors
/// The refusal, with Python's wording.
pub fn engine_flags(engine: &PyValue) -> Result<Vec<String>, LaunchError> {
    let items = match engine {
        PyValue::Null => return Ok(Vec::new()),
        PyValue::Dict(d) => d,
        other => {
            return Err(LaunchError::plain(format!(
                "engine must be an object of key: value settings, not {}",
                other.repr()
            )));
        }
    };
    let mut out = Vec::new();
    for (k, v) in items {
        if !engine_key_ok(k) {
            return Err(LaunchError::plain(format!(
                "engine: bad key {} (letters, digits, . _ -, starting with a letter)",
                repr_str(k)
            )));
        }
        let text = match v {
            PyValue::Bool(true) => "true".to_owned(),
            PyValue::Bool(false) => "false".to_owned(),
            PyValue::Int(n) => n.to_string(),
            PyValue::Float(f) if f.is_finite() => v.repr(),
            PyValue::Str(s) if !s.chars().any(|c| u32::from(c) < 32 || u32::from(c) == 127) => {
                s.clone()
            }
            other => {
                return Err(LaunchError::plain(format!(
                    "engine.{k}: {} is not a string, number or boolean",
                    other.repr()
                )));
            }
        };
        out.push("-set".to_owned());
        out.push(format!("{k}={text}"));
    }
    Ok(out)
}

/// `load_config`: built-in defaults, `<state>/config.json`, the environment, `overrides`.
///
/// # Errors
/// A refused file, value or override, with Python's wording. The JSON parser's own message is
/// `serde_json`'s; see `PORTING.md`.
pub fn load_config(
    state: &Path,
    overrides: &Dict,
    environ: &Environ,
) -> Result<Config, LaunchError> {
    let mut cfg = defaults();
    let file = state.join("config.json");
    if file.is_file() {
        let named = |message: String| LaunchError::plain(format!("{}: {message}", show(&file)));
        let text = std::fs::read(&file).map_err(|e| named(e.to_string()))?;
        let text = String::from_utf8(text).map_err(|e| named(e.to_string()))?;
        let data = loads(&text).map_err(|e| named(e.to_string()))?;
        let PyValue::Dict(data) = data else {
            return Err(named("not an object".to_owned()));
        };
        let known = defaults();
        let mut unknown: Vec<&str> = data.keys().filter(|k| known.get(k).is_none()).collect();
        if !unknown.is_empty() {
            unknown.sort_unstable();
            let mut all: Vec<&str> = known.keys().collect();
            all.sort_unstable();
            let list = |names: &[&str]| {
                let parts: Vec<String> = names.iter().map(|n| repr_str(n)).collect();
                format!("[{}]", parts.join(", "))
            };
            return Err(named(format!(
                "unknown keys {}; known: {}",
                list(&unknown),
                list(&all)
            )));
        }
        for (k, v) in &data {
            cfg.insert(k.clone(), v.clone());
        }
        if let Some(engine) = cfg.get("engine") {
            engine_flags(engine).map_err(|e| named(e.message))?;
        }
    }
    for (var, key, kind) in ENV_MAP {
        if let Some(value) = environ.non_empty(var) {
            let converted = match kind {
                EnvType::Text => PyValue::from(value),
                EnvType::Int => PyValue::from(value)
                    .py_int()
                    .map(PyValue::from)
                    .map_err(|e| LaunchError::plain(format!("{var}: {e}")))?,
                EnvType::Flag => PyValue::Bool(!matches!(
                    value.trim().to_lowercase().as_str(),
                    "0" | "false" | "off" | "no"
                )),
            };
            cfg.insert(key, converted);
        }
    }
    if let Some(extra) = environ.non_empty("GHIDRA_SESSION_VMARGS") {
        let mut list = match cfg.get("vmargs") {
            Some(PyValue::List(l)) => l.clone(),
            _ => Vec::new(),
        };
        list.extend(extra.split_whitespace().map(PyValue::from));
        cfg.insert("vmargs", list);
    }
    for (k, v) in overrides {
        if matches!(v, PyValue::Null) {
            continue;
        }
        if k == "engine" {
            engine_flags(v)?;
            let mut merged = match cfg.get("engine") {
                Some(PyValue::Dict(d)) => d.clone(),
                _ => Dict::new(),
            };
            if let PyValue::Dict(new) = v {
                for (nk, nv) in new {
                    merged.insert(nk.clone(), nv.clone());
                }
            }
            cfg.insert("engine", merged);
        } else {
            cfg.insert(k.clone(), v.clone());
        }
    }
    let choice = |key: &str, allowed: &[&str], words: &str| -> Result<(), LaunchError> {
        let value = cfg.get(key).unwrap_or(&PyValue::Null);
        if value.as_str().is_some_and(|s| allowed.contains(&s)) {
            Ok(())
        } else {
            Err(LaunchError::plain(format!(
                "{key} must be {words}, not {}",
                value.repr()
            )))
        }
    };
    choice("mode", &["fast", "standard"], "fast or standard")?;
    choice(
        "gc",
        &["g1", "zgc", "parallel", "default"],
        "g1, zgc, parallel or default",
    )?;
    choice("singleton", &["warn", "per-install"], "warn or per-install")?;
    Ok(Config(cfg))
}

impl Config {
    /// `cfg.get(key)`; `None` is `null`.
    #[must_use]
    pub fn get(&self, key: &str) -> &PyValue {
        self.0.get(key).unwrap_or(&PyValue::Null)
    }

    /// `cfg.get(key)` as text, when set and truthy (`cfg.get(key) or ...`).
    #[must_use]
    pub fn text_or_none(&self, key: &str) -> Option<String> {
        let v = self.get(key);
        v.truthy().then(|| v.py_str())
    }

    /// `int(cfg.get(key) or default)`.
    ///
    /// # Errors
    /// When the value is not a number (Python raises `ValueError` or `TypeError` here).
    pub fn int_or(&self, key: &str, default: i64) -> Result<i64, LaunchError> {
        let v = self.get(key);
        if !v.truthy() {
            return Ok(default);
        }
        v.py_int()
            .map_err(|e| LaunchError::plain(format!("{key}: {e}")))
    }

    /// `cfg.get(key, default)` as a truth value: a missing key is its default, and every key
    /// exists once loaded.
    #[must_use]
    pub fn flag(&self, key: &str) -> bool {
        self.get(key).truthy()
    }

    /// A list of strings (`cfg.get("vmargs") or []`).
    #[must_use]
    pub fn strings(&self, key: &str) -> Vec<String> {
        match self.get(key) {
            PyValue::List(l) => l.iter().map(PyValue::py_str).collect(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hydra-cfg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn t_engine_config_flags_and_validation() {
        assert_eq!(
            engine_flags(&PyValue::Dict(Dict::new())).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(engine_flags(&PyValue::Null).unwrap(), Vec::<String>::new());
        let good = loads(r#"{"maintSlots": 2, "requireExpect": true, "ratio": 0.5, "name": "a b=c", "off": false}"#).unwrap();
        assert_eq!(
            engine_flags(&good).unwrap(),
            [
                "-set",
                "maintSlots=2",
                "-set",
                "requireExpect=true",
                "-set",
                "ratio=0.5",
                "-set",
                "name=a b=c",
                "-set",
                "off=false"
            ]
        );
        for bad in [
            r#"{"a": null}"#,
            r#"{"a": [1]}"#,
            r#"{"a": {"b": 1}}"#,
            r#"{"1a": 1}"#,
            r#"{"a b": 1}"#,
            r#"{"a=b": 1}"#,
            r#"{"a": "x\ny"}"#,
            "[1]",
            r#""x""#,
        ] {
            assert!(engine_flags(&loads(bad).unwrap()).is_err(), "{bad}");
        }
        assert!(
            engine_flags(&PyValue::Dict({
                let mut d = Dict::new();
                d.insert("a", f64::NAN);
                d
            }))
            .is_err()
        );
    }

    #[test]
    fn t_engine_config_merges_key_by_key_and_names_the_file() {
        let st = scratch("engine");
        let env = Environ::default();
        let none = Dict::new();
        let engine = |c: &Config| c.get("engine").dumps(None);
        assert_eq!(engine(&load_config(&st, &none, &env).unwrap()), "{}");
        std::fs::write(
            st.join("config.json"),
            r#"{"engine": {"maintSlots": 2, "keep": 1}}"#,
        )
        .unwrap();
        assert_eq!(
            engine(&load_config(&st, &none, &env).unwrap()),
            r#"{"maintSlots": 2, "keep": 1}"#
        );
        let mut over = Dict::new();
        over.insert(
            "engine",
            loads(r#"{"maintSlots": 4, "extra": "x"}"#).unwrap(),
        );
        assert_eq!(
            engine(&load_config(&st, &over, &env).unwrap()),
            r#"{"maintSlots": 4, "keep": 1, "extra": "x"}"#
        );
        let mut null_over = Dict::new();
        null_over.insert("engine", PyValue::Null);
        assert_eq!(
            engine(&load_config(&st, &null_over, &env).unwrap()),
            r#"{"maintSlots": 2, "keep": 1}"#
        );
        for text in [
            r#"{"engine": [1]}"#,
            r#"{"engine": {"a": null}}"#,
            r#"{"engine": {"bad key": 1}}"#,
        ] {
            std::fs::write(st.join("config.json"), text).unwrap();
            let e = load_config(&st, &none, &env).unwrap_err();
            assert!(e.message.contains("config.json"), "{e}");
        }
        std::fs::write(st.join("config.json"), r#"{"engines": {}}"#).unwrap();
        let e = load_config(&st, &none, &env).unwrap_err();
        assert!(e.message.contains("unknown keys"), "{e}");
    }

    #[test]
    fn test_tier_scale_from_the_environment() {
        let st = scratch("tier");
        let env = Environ::from_pairs([("GHIDRA_SESSION_JIT_TIER4_SCALE", "1")]);
        let cfg = load_config(&st, &Dict::new(), &env).unwrap();
        assert_eq!(cfg.get("jitTier4Scale"), &PyValue::Int(1));
    }

    #[test]
    fn a_target_held_without_sharing_is_retried_until_it_is_let_go() {
        use std::os::windows::fs::OpenOptionsExt;
        let st = scratch("held");
        let target = st.join("held.args");
        std::fs::write(&target, "old").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&target)
            .unwrap();
        let writer = {
            let target = target.clone();
            std::thread::spawn(move || write_shared(&target, "new\n", IfBusy::Retry))
        };
        std::thread::sleep(Duration::from_millis(100));
        drop(held);
        writer.join().expect("writer").expect("write");
        assert_eq!(std::fs::read(&target).unwrap(), b"new\r\n");
    }

    #[test]
    fn t_concurrent_classpath_write_shared_file() {
        let st = scratch("shared");
        let target = st.join("classpath.args");
        let threads: Vec<_> = (0..24)
            .map(|_| {
                let target = target.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        write_shared(&target, "same\n", IfBusy::SameIsFine).expect("write");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("writer");
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"same\r\n");
        let left: Vec<_> = std::fs::read_dir(&st)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(left.is_empty(), "temporary files left behind: {left:?}");
    }

    #[test]
    fn heap_text() {
        assert_eq!(heap_bytes("16g"), Some(16 << 30));
        assert_eq!(heap_bytes(" 512M "), Some(512 << 20));
        assert_eq!(heap_bytes("1024"), Some(1024));
        assert_eq!(heap_bytes("x"), None);
        assert_eq!(heap_bytes(""), None);
    }
}
