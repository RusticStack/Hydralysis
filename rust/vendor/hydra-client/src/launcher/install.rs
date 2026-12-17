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
//! `Install` and `find_jdk`: reading a release layout and choosing a JDK, without starting a JVM.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::environ::{Environ, abspath, path_eq, pure, resolve, show};
use super::error::{LaunchCode, LaunchError};
use super::pyjson::{Dict, PyValue};

/// `_read_properties`: a Java-style `key=value` file, keeping repeated keys in order. An unreadable
/// file is an error; bytes that are not UTF-8 are replaced.
fn read_properties(path: &Path) -> std::io::Result<Vec<(String, String)>> {
    let bytes = std::fs::read(path)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    Ok(out)
}

/// `Install.launch_properties()`.
#[derive(Debug, Clone, Default)]
pub struct LaunchProperties {
    /// `VMARGS` and `VMARGS_WINDOWS`, in file order.
    pub vmargs: Vec<String>,
    /// `ENVVARS` and `ENVVARS_WINDOWS`, in the order first set.
    pub envvars: Vec<(String, String)>,
    /// `JAVA_HOME_OVERRIDE`.
    pub java_home_override: String,
}

/// A Ghidra installation (a release layout: `<dir>/Ghidra/application.properties`).
#[derive(Debug, Clone)]
pub struct Install {
    /// The install, resolved.
    pub dir: PathBuf,
    /// `<dir>/Ghidra`.
    pub app_root: PathBuf,
    /// `application.version`, or `?`.
    pub version: String,
    /// `application.release.name`.
    pub release: String,
    /// `application.name`.
    pub name: String,
    /// `application.java.min`, default 21.
    pub java_min: i64,
    /// `application.java.max`.
    pub java_max: Option<i64>,
    /// `<dir>/support`.
    pub support: PathBuf,
    /// `Utility.jar`, first on the class path.
    pub utility_jar: PathBuf,
    /// The `HeadlessSession` module.
    pub module_dir: PathBuf,
}

fn bad_install(message: String, dir: &Path, missing: &str) -> LaunchError {
    let mut details = Dict::new();
    details.insert("path", show(dir));
    details.insert("missing", missing);
    LaunchError::coded(message, LaunchCode::BadInstall, details)
}

/// The module types in class path order (`GhidraLauncher`'s).
const TYPE_PRIORITY: [&str; 8] = [
    "Framework",
    "Configurations",
    "Features",
    "Debug",
    "Processors",
    "GPL",
    "Extensions",
    "Test",
];

/// Subdirectories of `dir` in `sorted(Path)` order: by name without case on Windows.
fn sorted_dirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    out.sort_by_key(|p| file_name(p).to_lowercase());
    out
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// `dir.glob("*.jar")` sorted by name; the glob ignores case on Windows, the sort does not.
fn jars(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| file_name(p).to_lowercase().ends_with(".jar"))
        .collect();
    out.sort_by_key(|p| file_name(p));
    out
}

/// Parses a Java version from properties text, as `int(...)` would.
fn java_number(install: &Path, key: &str, text: &str) -> Result<i64, LaunchError> {
    text.trim()
        .parse()
        .map_err(|_| bad_install(format!("{key} is not a number: {text}"), install, key))
}

static INSTALLS: OnceLock<Mutex<HashMap<PathBuf, Arc<Install>>>> = OnceLock::new();

impl Install {
    /// Reads the install at `path`.
    ///
    /// # Errors
    /// `bad_install` when it is not a built install with the `HeadlessSession` module.
    pub fn new(path: &Path) -> Result<Self, LaunchError> {
        let dir = resolve(path);
        let app_root = dir.join("Ghidra");
        let props_file = app_root.join("application.properties");
        if !props_file.is_file() {
            return Err(bad_install(
                format!(
                    "not a Ghidra installation (no Ghidra/application.properties): {}",
                    dir.display()
                ),
                &dir,
                "Ghidra/application.properties",
            ));
        }
        let mut props = BTreeMap::new();
        for (k, v) in read_properties(&props_file).map_err(|e| {
            bad_install(
                format!("{}: {e}", props_file.display()),
                &dir,
                "Ghidra/application.properties",
            )
        })? {
            props.insert(k, v);
        }
        let prop = |k: &str| props.get(k).map(String::as_str);
        let java_min = match prop("application.java.min").filter(|v| !v.is_empty()) {
            Some(v) => java_number(&dir, "application.java.min", v)?,
            None => 21,
        };
        let java_max = match prop("application.java.max").filter(|v| !v.is_empty()) {
            Some(v) => Some(java_number(&dir, "application.java.max", v)?),
            None => None,
        };
        let utility_jar = app_root
            .join("Framework")
            .join("Utility")
            .join("lib")
            .join("Utility.jar");
        if !utility_jar.is_file() {
            return Err(bad_install(
                format!(
                    "{} is missing: only built (release) installs can be launched",
                    utility_jar.display()
                ),
                &dir,
                &show(&utility_jar),
            ));
        }
        let module_dir = app_root.join("Features").join("HeadlessSession");
        let session_jar = module_dir.join("lib").join("HeadlessSession.jar");
        if !session_jar.is_file() {
            return Err(bad_install(
                format!(
                    "this install has no HeadlessSession module: {}",
                    module_dir.display()
                ),
                &dir,
                &show(&session_jar),
            ));
        }
        Ok(Self {
            support: dir.join("support"),
            version: prop("application.version").unwrap_or("?").to_owned(),
            release: prop("application.release.name").unwrap_or("").to_owned(),
            name: prop("application.name").unwrap_or("Ghidra").to_owned(),
            java_min,
            java_max,
            utility_jar,
            module_dir,
            app_root,
            dir,
        })
    }

    /// `Install.locate`: `explicit`, else the install around this executable, else
    /// `GHIDRA_INSTALL_DIR`. An explicit install is read once per path.
    ///
    /// # Errors
    /// `bad_install` as [`Install::new`], or when none can be found.
    pub fn locate(explicit: Option<&str>, environ: &Environ) -> Result<Arc<Self>, LaunchError> {
        if let Some(path) = explicit.filter(|p| !p.is_empty()) {
            let key = abspath(Path::new(path));
            let cache = INSTALLS.get_or_init(Mutex::default);
            if let Some(hit) = cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&key)
            {
                return Ok(Arc::clone(hit));
            }
            let install = Arc::new(Self::new(&pure(path))?);
            cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key, Arc::clone(&install));
            return Ok(install);
        }
        if let Ok(exe) = std::env::current_exe() {
            let here = resolve(&exe);
            if let Some(parent) = here
                .ancestors()
                .skip(1)
                .find(|p| p.join("Ghidra").join("application.properties").is_file())
            {
                return Self::new(parent).map(Arc::new);
            }
        }
        if let Some(dir) = environ.non_empty("GHIDRA_INSTALL_DIR") {
            return Self::new(&pure(dir)).map(Arc::new);
        }
        let mut details = Dict::new();
        details.insert("suggest", "pass --ghidra <dir> or set GHIDRA_INSTALL_DIR");
        Err(LaunchError::coded(
            "no Ghidra install: pass --ghidra <dir> or set GHIDRA_INSTALL_DIR",
            LaunchCode::BadInstall,
            details,
        ))
    }

    /// `support/launch.properties`.
    #[must_use]
    pub fn launch_properties(&self) -> LaunchProperties {
        let mut out = LaunchProperties::default();
        let Ok(lines) = read_properties(&self.support.join("launch.properties")) else {
            return out;
        };
        for (k, v) in lines {
            match k.as_str() {
                "VMARGS" | "VMARGS_WINDOWS" => {
                    if !v.is_empty() {
                        out.vmargs.push(v);
                    }
                }
                "ENVVARS" | "ENVVARS_WINDOWS" => {
                    if let Some((ek, ev)) = v.split_once('=') {
                        match out.envvars.iter_mut().find(|(n, _)| n == ek) {
                            Some(slot) => ev.clone_into(&mut slot.1),
                            None => out.envvars.push((ek.to_owned(), ev.to_owned())),
                        }
                    }
                }
                "JAVA_HOME_OVERRIDE" => out.java_home_override = v,
                _ => {}
            }
        }
        out
    }

    /// Ghidra's per-user settings dir (rules from the comments of `launch.properties`).
    #[must_use]
    pub fn settings_dir(&self, vmargs: &[String], environ: &Environ) -> PathBuf {
        let app = self.name.to_lowercase().replace(' ', "");
        let leaf = format!(
            "{app}_{}_{}",
            self.version,
            self.release.replace(' ', "").to_uppercase()
        );
        for a in vmargs {
            if let Some(dir) = a.strip_prefix("-Dapplication.settingsdir=") {
                return pure(dir).join(&app).join(&leaf);
            }
        }
        if let Some(xdg) = environ.non_empty("XDG_CONFIG_HOME") {
            return pure(xdg).join(&app).join(&leaf);
        }
        let base = environ.get("APPDATA").map_or_else(|| environ.home(), pure);
        base.join(&app).join(&leaf)
    }

    /// The modules in class path order: `(dir, external)`.
    #[must_use]
    pub fn modules(&self, vmargs: &[String], environ: &Environ) -> Vec<(PathBuf, bool)> {
        fn walk(root: &Path, depth: usize, found: &mut Vec<(String, PathBuf, bool)>) {
            if !root.is_dir() || depth == 0 {
                return;
            }
            for sub in sorted_dirs(root) {
                let name = file_name(&sub);
                if name == "build" {
                    continue;
                }
                if sub.join("Module.manifest").is_file() {
                    if !found.iter().any(|(n, ..)| *n == name) {
                        found.push((name, sub, false));
                    }
                } else {
                    walk(&sub, depth - 1, found);
                }
            }
        }
        let mut found = Vec::new();
        walk(&self.dir.join("GPL"), 3, &mut found);
        walk(&self.app_root, 3, &mut found);
        let ext_dirs = [
            self.settings_dir(vmargs, environ).join("Extensions"),
            self.app_root.join("Extensions"),
        ];
        for ext in &ext_dirs {
            for sub in sorted_dirs(ext) {
                if sub.starts_with(&self.app_root)
                    || sub.join("Module.manifest.uninstalled").exists()
                    || !sub.join("Module.manifest").is_file()
                {
                    continue;
                }
                let name = file_name(&sub);
                if !found.iter().any(|(n, ..)| *n == name) {
                    found.push((name, sub, true));
                }
            }
        }
        found.sort_by_cached_key(|(name, dir, external)| {
            let priority = if *external {
                0
            } else {
                let parent = dir.parent().map(file_name).unwrap_or_default();
                TYPE_PRIORITY
                    .iter()
                    .position(|t| *t == parent)
                    .unwrap_or(TYPE_PRIORITY.len())
            };
            (*external, priority, name.clone())
        });
        found.into_iter().map(|(_, d, e)| (d, e)).collect()
    }

    /// The release-mode class path of `GhidraLauncher.buildClasspath`, rebuilt from the layout:
    /// patch dir, every module's `lib` and `libs` jars, fat jars last, `Utility` left out (the
    /// caller passes it first).
    #[must_use]
    pub fn classpath(&self, vmargs: &[String], environ: &Environ) -> Vec<String> {
        let mut cp: Vec<String> = Vec::new();
        let patch = self.app_root.join("patch");
        if patch.is_dir() {
            // GhidraLauncher lists the directory itself for loose class files. A stock install
            // has only a README there, and a JVM AOT cache refuses any non-empty directory on
            // the class path, so the directory is listed only when it holds something loadable.
            let loose = std::fs::read_dir(&patch).is_ok_and(|entries| {
                entries.filter_map(Result::ok).any(|e| {
                    let name = e.file_name().to_string_lossy().to_lowercase();
                    !Path::new(&name)
                        .extension()
                        .is_some_and(|x| x.eq_ignore_ascii_case("jar"))
                        && !name.starts_with("readme")
                })
            });
            if loose {
                cp.push(show(&patch));
            }
            cp.extend(jars(&patch).iter().map(|j| show(j)));
        }
        let mut fat: Vec<String> = Vec::new();
        let utility_root = self.app_root.join("Framework").join("Utility");
        for (module, _external) in self.modules(vmargs, environ) {
            if let Ok(bytes) = std::fs::read(module.join("Module.manifest")) {
                for line in String::from_utf8_lossy(&bytes).lines() {
                    if let Some(rest) = line.trim().strip_prefix("FAT JAR:") {
                        fat.push(rest.trim().to_owned());
                    }
                }
            }
            if path_eq(&resolve(&module), &resolve(&utility_root)) {
                continue;
            }
            for lib in ["lib", "libs"] {
                cp.extend(jars(&module.join(lib)).iter().map(|j| show(j)));
            }
        }
        let is_fat = |p: &String| fat.iter().any(|f| *f == file_name(Path::new(p)));
        let (fat_jars, mut normal): (Vec<String>, Vec<String>) = cp.into_iter().partition(is_fat);
        normal.extend(fat_jars);
        normal
    }
}

/// `_jdk_version`: (major, full) from the JDK's `release` file, without starting a JVM.
fn jdk_version(home: &Path) -> Option<(i64, String)> {
    let release = home.join("release");
    if !release.is_file() {
        return None;
    }
    for (k, v) in read_properties(&release).ok()? {
        if k == "JAVA_VERSION" {
            let full = v.trim_matches('"').to_owned();
            let mut parts = full.split('.');
            let first = parts.next().unwrap_or("");
            let major = if first == "1" {
                parts.next()?.parse().ok()?
            } else {
                let digits: String = first.chars().take_while(char::is_ascii_digit).collect();
                digits.parse().ok()?
            };
            return Some((major, full));
        }
    }
    None
}

/// `shutil.which("java")`: the working directory, then `PATH`, with `PATHEXT`.
fn which_java(environ: &Environ) -> Option<PathBuf> {
    let pathext = environ
        .get("PATHEXT")
        .unwrap_or(".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WS;.MSC");
    let mut dirs = vec![PathBuf::from(".")];
    if let Some(path) = environ.get("PATH") {
        dirs.extend(path.split(';').filter(|d| !d.is_empty()).map(PathBuf::from));
    }
    dirs.iter().find_map(|dir| {
        pathext
            .split(';')
            .filter(|x| !x.is_empty())
            .map(|ext| dir.join(format!("java{ext}")))
            .find(|f| f.is_file())
    })
}

/// A chosen JDK.
#[derive(Debug, Clone)]
pub struct Jdk {
    /// Its home.
    pub home: PathBuf,
    /// Its full version.
    pub version: String,
}

/// `find_jdk`: a JDK home that satisfies the install's Java range. Order: explicit, then
/// `GHIDRA_SESSION_JAVA_HOME`, `JAVA_HOME_OVERRIDE`, `JAVA_HOME`, the JDK Ghidra's own launcher
/// saved for this version, and `java` on `PATH`.
///
/// # Errors
/// `jdk_too_old` when only JDKs outside the range were found, else `no_jdk`.
pub fn find_jdk(
    install: &Install,
    explicit: Option<&str>,
    props: &LaunchProperties,
    environ: &Environ,
) -> Result<Jdk, LaunchError> {
    let mut candidates: Vec<(&str, String)> = Vec::new();
    let mut push = |source, value: Option<&str>| {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            candidates.push((source, v.to_owned()));
        }
    };
    push("explicit", explicit);
    push(
        "GHIDRA_SESSION_JAVA_HOME",
        environ.get("GHIDRA_SESSION_JAVA_HOME"),
    );
    push("JAVA_HOME_OVERRIDE", Some(&props.java_home_override));
    push("JAVA_HOME", environ.get("JAVA_HOME"));
    let save = install
        .settings_dir(&props.vmargs, environ)
        .join("java_home.save");
    if save.is_file() {
        let saved = std::fs::read_to_string(&save).unwrap_or_default();
        push("java_home.save", Some(saved.trim()));
    }
    if let Some(java) = which_java(environ) {
        let real = resolve(&java);
        let home = real.parent().and_then(Path::parent).map(show);
        push("PATH", home.as_deref());
    }
    let mut tried: Vec<String> = Vec::new();
    let mut wrong: Vec<PyValue> = Vec::new();
    for (source, candidate) in &candidates {
        let mut home = pure(candidate);
        if home.is_file() {
            let real = resolve(&home);
            if let Some(h) = real.parent().and_then(Path::parent) {
                home = h.to_path_buf();
            }
        }
        let Some((major, full)) =
            jdk_version(&home).filter(|_| home.join("bin").join("java.exe").is_file())
        else {
            tried.push(format!("{source}={candidate} (not a JDK)"));
            continue;
        };
        let too_new = install.java_max.is_some_and(|max| major > max);
        if major < install.java_min || too_new {
            let range = install
                .java_max
                .map_or_else(|| "+".to_owned(), |m| format!("-{m}"));
            tried.push(format!(
                "{source}={candidate} (Java {full}; Ghidra {} needs {}{range})",
                install.version, install.java_min
            ));
            let mut one = Dict::new();
            one.insert("source", *source);
            one.insert("home", show(&home));
            one.insert("version", full);
            wrong.push(one.into());
            continue;
        }
        if !home.join("bin").join("javac.exe").is_file() {
            tried.push(format!("{source}={candidate} (a JRE; Ghidra needs a JDK)"));
            continue;
        }
        return Ok(Jdk {
            home,
            version: full,
        });
    }
    let mut details = Dict::new();
    details.insert("javaMin", install.java_min);
    details.insert("javaMax", install.java_max);
    details.insert(
        "tried",
        tried
            .iter()
            .map(|t| PyValue::from(t.as_str()))
            .collect::<Vec<_>>(),
    );
    details.insert("suggest", "set GHIDRA_SESSION_JAVA_HOME or pass --java");
    let code = if wrong.is_empty() {
        LaunchCode::NoJdk
    } else {
        details.insert("found", wrong);
        LaunchCode::JdkTooOld
    };
    let listed = if tried.is_empty() {
        "nothing (no JAVA_HOME, no java on PATH)".to_owned()
    } else {
        tried.join("; ")
    };
    Err(LaunchError::coded(
        format!(
            "no suitable JDK found; set GHIDRA_SESSION_JAVA_HOME or pass --java. Tried: {listed}"
        ),
        code,
        details,
    ))
}
