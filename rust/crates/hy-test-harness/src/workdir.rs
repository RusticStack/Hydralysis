//! Test work directories under an explicit root, never the ambient TEMP.
//!
//! Ported from `tests/support.py`. `HYDRALYSIS_TEST_ROOT` selects the root
//! (falling back to `RUSTICRE_TEST_ROOT`, then `<repo>/test-work`). Ghidra
//! refuses dot-prefixed path components, so the default is dot-free on every host.

use std::io;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// The workspace root (`rust/crates/hy-test-harness` has three parent directories).
pub fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).expect("rust/crates/hy-test-harness has three parents").to_path_buf()
}

/// The root folder under which [`WorkDir`] creates per-test directories.
pub fn test_root() -> io::Result<PathBuf> {
    let raw = std::env::var_os("HYDRALYSIS_TEST_ROOT")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("RUSTICRE_TEST_ROOT").filter(|value| !value.is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| repository().join("test-work"));
    let resolved = std::path::absolute(&raw)?;
    std::fs::create_dir_all(&resolved)?;
    Ok(resolved)
}

/// A drop-in temporary directory under [`test_root`], cleaned up on drop.
#[derive(Debug)]
pub struct WorkDir {
    path: PathBuf,
}

impl WorkDir {
    /// Creates `<test_root>/<prefix>-<12 hex chars>`.
    pub fn new(prefix: &str) -> io::Result<Self> {
        let hex = Uuid::new_v4().simple().to_string();
        let path = test_root()?.join(format!("{prefix}-{}", &hex[..12]));
        std::fs::create_dir(&path)?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the directory tree, clearing read-only attributes if necessary.
    pub fn cleanup(&self) {
        if !self.path.exists() {
            return;
        }
        if std::fs::remove_dir_all(&self.path).is_err() {
            make_tree_writable(&self.path);
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

impl AsRef<Path> for WorkDir {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Convenience constructor matching `support.workdir(prefix="t")`.
pub fn workdir(prefix: &str) -> io::Result<WorkDir> {
    WorkDir::new(prefix)
}

fn make_tree_writable(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = std::fs::metadata(&path) {
            clear_readonly(&path, &meta);
            if meta.is_dir() {
                make_tree_writable(&path);
            }
        }
    }
}

#[cfg(unix)]
fn clear_readonly(path: &Path, meta: &std::fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = meta.permissions();
    let mode = perms.mode();
    if mode & 0o200 == 0 {
        perms.set_mode(mode | 0o200);
        let _ = std::fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly(path: &Path, meta: &std::fs::Metadata) {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(path, perms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_contains_workspace_manifest() {
        assert!(repository().join("Cargo.toml").is_file());
    }

    #[test]
    fn workdir_creates_and_cleans_up_dot_free_directory() {
        let created_path = {
            let dir = workdir("harness").expect("workdir creation");
            let path = dir.path().to_path_buf();
            assert!(path.is_dir());
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            assert!(name.starts_with("harness-"));
            assert_eq!(name.len(), "harness-".len() + 12);
            std::fs::write(path.join("probe.txt"), b"ok").expect("write probe");
            path
        };
        assert!(!created_path.exists());
    }
}
