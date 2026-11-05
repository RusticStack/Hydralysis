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
//! `FileLock`: an exclusive lock on one file, held while the object lives, and seen by the other
//! launcher and by the JVM.
//!
//! `File::try_lock` is `LockFileEx` over the whole file on Windows. Python's `msvcrt.locking` locks
//! byte 0 and Java's `FileChannel.tryLock` the whole range: the ranges overlap, so each one sees
//! the others. The OS drops the lock when the holder dies, however it dies.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;
use std::time::{Duration, Instant};

/// How often a waiter tries again (Python's 50 ms).
const POLL: Duration = Duration::from_millis(50);

/// An exclusive lock on one file.
#[derive(Debug)]
pub struct FileLock {
    file: File,
    held: bool,
}

impl FileLock {
    /// Opens (creates) the lock file. No lock is taken yet.
    ///
    /// # Errors
    /// When the file or its folder cannot be created or opened.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        Ok(Self { file, held: false })
    }

    /// Takes the lock if nobody holds it. Any failure counts as "held", as in Python.
    pub fn try_acquire(&mut self) -> bool {
        match self.file.try_lock() {
            Ok(()) => {
                self.held = true;
                true
            }
            Err(TryLockError::WouldBlock | TryLockError::Error(_)) => false,
        }
    }

    /// Waits up to `timeout` seconds for the lock.
    pub fn acquire(&mut self, timeout: f64) -> bool {
        let end = Instant::now() + Duration::try_from_secs_f64(timeout.max(0.0)).unwrap_or(POLL);
        while !self.try_acquire() {
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(POLL);
        }
        true
    }

    /// Lets the lock go.
    pub fn release(&mut self) {
        if self.held {
            let _ = self.file.unlock();
            self.held = false;
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        self.release();
    }
}

/// `_lock_is_held`, `Daemon.jvm_alive`: whether some process holds the lock file. A file that does
/// not exist is held by nobody. This probe takes the lock for an instant, as Python's does.
#[must_use]
pub fn lock_is_held(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    match FileLock::open(path) {
        Ok(mut lock) => !lock.try_acquire(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_handle_in_one_process_sees_the_lock() {
        let dir = std::env::temp_dir().join(format!("hydra-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.lock");
        let mut first = FileLock::open(&path).unwrap();
        assert!(first.try_acquire());
        assert!(lock_is_held(&path));
        let mut second = FileLock::open(&path).unwrap();
        assert!(!second.try_acquire());
        assert!(!second.acquire(0.1));
        first.release();
        assert!(!lock_is_held(&path));
        assert!(second.try_acquire());
    }

    #[test]
    fn a_missing_file_is_not_held_and_is_not_created() {
        let path =
            std::env::temp_dir().join(format!("hydra-lock-none-{}.lock", std::process::id()));
        assert!(!lock_is_held(&path));
        assert!(!path.exists());
    }
}
