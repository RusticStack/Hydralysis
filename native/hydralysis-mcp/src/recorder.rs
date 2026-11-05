//! The runtime recorder, which exists only on Windows. Elsewhere the host still builds and every call that would need it goes to Python.

#[cfg(windows)]
pub use hy_recorder::agent::agent_dll;
#[cfg(windows)]
pub use hy_recorder::runner::token;
#[cfg(windows)]
pub use hy_recorder::{is_32bit_image, worker_main, Runner};

#[cfg(not(windows))]
pub use elsewhere::{agent_dll, is_32bit_image, token, Runner};

#[cfg(not(windows))]
mod elsewhere {
    use serde_json::{Map, Value};
    use std::path::{Path, PathBuf};

    pub struct NotServed {
        pub kind: String,
        pub message: String,
    }

    fn not_served() -> NotServed {
        NotServed {
            kind: "NotNative".to_string(),
            message: "the runtime recorder exists only on Windows".to_string(),
        }
    }

    pub struct Runner;

    impl Runner {
        pub fn new(
            _settings: &Map<String, Value>,
            _worker_exe: PathBuf,
        ) -> Result<Runner, NotServed> {
            Err(not_served())
        }

        #[must_use]
        pub fn with_harness(self, _harness: Option<&str>) -> Runner {
            self
        }

        pub fn call(&self, _action: &str, _args: &Map<String, Value>) -> Result<Value, NotServed> {
            Err(not_served())
        }
    }

    pub fn agent_dll() -> Result<PathBuf, NotServed> {
        Err(not_served())
    }

    pub fn is_32bit_image(_path: &Path) -> Option<bool> {
        None
    }

    pub fn token(_session: &str) -> Option<String> {
        None
    }
}
