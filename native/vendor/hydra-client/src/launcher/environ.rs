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
//! The process environment and the machine as values, the paths as `pathlib` spells them, and the
//! command line as `subprocess` spells it. The launcher takes these as inputs so that a test can
//! give it any environment or CPU count; Python's tests patch module globals for the same.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::sys;

/// A snapshot of environment variables; names compare without case, as on Windows.
#[derive(Debug, Clone, Default)]
pub struct Environ {
    vars: BTreeMap<String, String>,
}

impl Environ {
    /// This process's environment.
    #[must_use]
    pub fn from_process() -> Self {
        let mut out = Self::default();
        for (k, v) in std::env::vars_os() {
            out.set(&k.to_string_lossy(), &v.to_string_lossy());
        }
        out
    }

    /// An environment holding exactly `pairs`.
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut out = Self::default();
        for (k, v) in pairs {
            out.set(k, v);
        }
        out
    }

    /// The value of `name`, set or empty.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.vars
            .get(&name.to_ascii_uppercase())
            .map(String::as_str)
    }

    /// The value of `name` unless it is unset or empty (Python's `if os.environ.get(name)`).
    #[must_use]
    pub fn non_empty(&self, name: &str) -> Option<&str> {
        self.get(name).filter(|v| !v.is_empty())
    }

    /// Sets `name`.
    pub fn set(&mut self, name: &str, value: &str) {
        self.vars
            .insert(name.to_ascii_uppercase(), value.to_owned());
    }

    /// Removes `name`.
    pub fn remove(&mut self, name: &str) {
        self.vars.remove(&name.to_ascii_uppercase());
    }

    /// All variables.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.vars.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// `Path.home()`.
    #[must_use]
    pub fn home(&self) -> PathBuf {
        if let Some(h) = self.non_empty("USERPROFILE") {
            return pure(h);
        }
        let drive = self.get("HOMEDRIVE").unwrap_or("");
        pure(&format!("{drive}{}", self.get("HOMEPATH").unwrap_or("")))
    }

    /// `getpass.getuser()`, as far as the environment knows it.
    #[must_use]
    pub fn user(&self) -> String {
        ["LOGNAME", "USER", "LNAME", "USERNAME"]
            .iter()
            .find_map(|k| self.non_empty(k))
            .unwrap_or("user")
            .to_owned()
    }

    /// `tempfile.gettempdir()`, without its writability probe.
    #[must_use]
    pub fn temp_dir(&self) -> PathBuf {
        ["TMPDIR", "TEMP", "TMP"]
            .iter()
            .find_map(|k| self.non_empty(k))
            .map_or_else(std::env::temp_dir, |d| abspath(Path::new(d)))
    }
}

/// What the launcher asks of the machine; tests set it to any profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    /// `granted_cpus()`: the CPUs this process may run on.
    pub cpus: usize,
    /// `physical_memory_bytes()`.
    pub physical: Option<u64>,
    /// `available_memory_bytes()`.
    pub available: Option<u64>,
}

impl Machine {
    /// This machine, now.
    #[must_use]
    pub fn probe() -> Self {
        let memory = sys::memory_status();
        Self {
            cpus: sys::affinity_cpus().unwrap_or_else(sys::machine_cpus),
            physical: memory.map(|m| m.0),
            available: memory.map(|m| m.1),
        }
    }

    /// `default_max_heap()`: a quarter of physical memory, between 2 GiB and 31 GiB.
    #[must_use]
    pub fn default_max_heap(&self) -> String {
        match self.physical {
            None | Some(0) => "4g".to_owned(),
            Some(mem) => format!("{}g", (mem / (4 << 30)).clamp(2, 31)),
        }
    }
}

/// `Path(text)` on Windows: separators become `\`, repeated ones and `.` segments go, and a
/// trailing separator goes; `..` stays. Nothing is touched on disk.
#[must_use]
pub fn pure(text: &str) -> PathBuf {
    let slashed = text.replace('/', "\\");
    let (anchor, rest) = split_anchor(&slashed);
    let parts: Vec<&str> = rest
        .split('\\')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let joined = format!("{anchor}{}", parts.join("\\"));
    PathBuf::from(if joined.is_empty() { "." } else { &joined })
}

/// The drive and root of a path: `C:\`, `C:`, `\`, `\\server\share\`, or nothing.
fn split_anchor(text: &str) -> (String, &str) {
    if let Some(unc) = text.strip_prefix("\\\\") {
        let mut pieces = unc.splitn(3, '\\');
        let server = pieces.next().unwrap_or("");
        if let Some(share) = pieces.next() {
            let rest = pieces.next().unwrap_or("");
            return (format!("\\\\{server}\\{share}\\"), rest);
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        let (drive, rest) = text.split_at(2);
        return match rest.strip_prefix('\\') {
            Some(after) => (format!("{drive}\\"), after),
            None => (drive.to_owned(), rest),
        };
    }
    match text.strip_prefix('\\') {
        Some(after) => ("\\".to_owned(), after),
        None => (String::new(), text),
    }
}

/// `str(path)`.
#[must_use]
pub(super) fn show(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// `os.path.abspath(path)`.
#[must_use]
pub(super) fn abspath(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// `Path(path).resolve()` as Python spells it: links followed, `.`/`..` folded, and a tail that does
/// not exist kept as written. Unlike Rust `canonicalize`, this does not turn a user-spelled Windows
/// 8.3 component into its long name: that spelling is part of the answer Hydralysis compares.
#[must_use]
pub fn resolve(path: &Path) -> PathBuf {
    resolve_links(&normalize_lexically(&abspath(path)), 0)
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::Normal(_) => {
                out.push(component.as_os_str());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
        }
    }
    if out.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        out
    }
}

fn resolve_links(path: &Path, depth: usize) -> PathBuf {
    if depth >= 40 {
        return path.to_path_buf();
    }
    let mut current = PathBuf::new();
    let components: Vec<_> = path.components().collect();
    for (index, component) in components.iter().enumerate() {
        current.push(component.as_os_str());
        let link = std::fs::symlink_metadata(&current)
            .ok()
            .is_some_and(|meta| meta.file_type().is_symlink());
        if !link {
            continue;
        }
        let Ok(target) = std::fs::read_link(&current) else {
            continue;
        };
        let mut base = current.clone();
        base.pop();
        let mut rest = if target.is_absolute() {
            normalize_lexically(&target)
        } else {
            normalize_lexically(&base.join(target))
        };
        for remaining in &components[index + 1..] {
            rest.push(remaining.as_os_str());
        }
        return resolve_links(&rest, depth + 1);
    }
    strip_verbatim(&current)
}

/// `\\?\C:\x` is `C:\x`, `\\?\UNC\s\x` is `\\s\x`.
fn strip_verbatim(path: &Path) -> PathBuf {
    let text = show(path);
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    text.strip_prefix(r"\\?\")
        .map_or_else(|| path.to_path_buf(), PathBuf::from)
}

/// `os.path.normcase(path)`.
#[must_use]
pub(super) fn normcase(text: &str) -> String {
    text.replace('/', "\\").to_lowercase()
}

/// `WindowsPath.__eq__`.
#[must_use]
pub(super) fn path_eq(a: &Path, b: &Path) -> bool {
    normcase(&show(a)) == normcase(&show(b))
}

/// `subprocess.list2cmdline(argv)`: the exact text of the command line a child is given.
#[must_use]
pub fn list2cmdline<S: AsRef<str>>(argv: &[S]) -> String {
    let mut out = String::new();
    for (i, arg) in argv.iter().enumerate() {
        let arg = arg.as_ref();
        if i > 0 {
            out.push(' ');
        }
        let quote = arg.is_empty() || arg.contains([' ', '\t']);
        if quote {
            out.push('"');
        }
        let mut slashes = 0usize;
        for c in arg.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                    out.push('"');
                    slashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n('\\', slashes));
                    slashes = 0;
                    out.push(c);
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', slashes));
        if quote {
            out.extend(std::iter::repeat_n('\\', slashes));
            out.push('"');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_is_pathlib() {
        for (given, want) in [
            ("C:/a//b/./c/", r"C:\a\b\c"),
            (r"C:\a\..\b", r"C:\a\..\b"),
            ("a/b", r"a\b"),
            ("", "."),
            (".", "."),
            (r"\\srv\share\x\", r"\\srv\share\x"),
            ("C:", "C:"),
            ("C:/", r"C:\"),
        ] {
            assert_eq!(pure(given), PathBuf::from(want), "{given}");
        }
    }

    #[test]
    fn resolve_folds_dotdot_without_touching_the_disk() {
        let missing =
            std::env::temp_dir().join(format!("hydra-client-no-such-{}", std::process::id()));
        assert_eq!(
            resolve(&missing.join("one").join("..").join("tail")),
            missing.join("tail")
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_follows_a_symlink_and_keeps_the_tail() {
        let unique = format!(
            "hydra-client-resolve-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let real = root.join("real");
        let link = root.join("link");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(resolve(&link.join("tail")), real.join("tail"));
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn list2cmdline_quotes_like_subprocess() {
        assert_eq!(
            list2cmdline(&["a b", "c", "", r#"d"e"#, r"f\", r"g h\"]),
            r#""a b" c "" d\"e f\ "g h\\""#
        );
    }

    #[test]
    fn names_compare_without_case() {
        let e = Environ::from_pairs([("Path", "x")]);
        assert_eq!(e.get("PATH"), Some("x"));
        assert_eq!(e.non_empty("OTHER"), None);
    }

    #[test]
    fn default_heap_is_a_quarter_between_two_and_thirty_one() {
        let at = |gib: u64| {
            Machine {
                cpus: 1,
                physical: Some(gib << 30),
                available: None,
            }
            .default_max_heap()
        };
        assert_eq!(at(4), "2g");
        assert_eq!(at(64), "16g");
        assert_eq!(at(1024), "31g");
    }
}
