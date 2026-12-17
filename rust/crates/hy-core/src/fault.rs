//! Crash-injection hook: inert unless `HYDRALYSIS_TEST_MODE=1` and `HYDRALYSIS_TEST_FAULT=<name>:<action>` are set.
//!
//! Actions: `exit` (end the process at once, as kill -9 would), `raise` (an error), `torn:<n>` (returns n; the call
//! site writes n bytes and then ends the process), `pause:<folder>` (creates `<folder>/reached` and waits at most two
//! minutes for `<folder>/go`: what a test does meanwhile happens at this point of this process).

use crate::error::{Error, Result};

pub fn fault(name: &str) -> Result<Option<usize>> {
    crate::iotrace::mark("point", name);
    let Ok(spec) = std::env::var("HYDRALYSIS_TEST_FAULT") else { return Ok(None) };
    if spec.is_empty() || std::env::var("HYDRALYSIS_TEST_MODE").as_deref() != Ok("1") {
        return Ok(None);
    }
    let (target, action) = spec.split_once(':').unwrap_or((spec.as_str(), ""));
    if target != name {
        return Ok(None);
    }
    if action == "exit" {
        die();
    }
    if action == "raise" {
        return Err(Error::FaultInjected(name.to_string()));
    }
    if let Some(rest) = action.strip_prefix("torn:")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(rest.parse().ok());
    }
    if let Some(folder) = action.strip_prefix("pause:") {
        let folder = std::path::Path::new(folder);
        std::fs::write(folder.join("reached"), b"")?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !folder.join("go").exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        return Ok(None);
    }
    Err(Error::value(format!("HYDRALYSIS_TEST_FAULT action must be exit, raise, torn:<n> or pause:<folder>, got '{action}'")))
}

/// End the process at once, with the exit code of a process ended by kill -9.
pub fn die() -> ! {
    std::process::exit(137)
}
