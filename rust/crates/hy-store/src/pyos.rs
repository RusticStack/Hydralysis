//! `OSError` as Python prints it: `str(exc)` with the class in front, for a file a tool opens or stats.

use crate::config::py_repr;
use serde_json::Value;

/// The class Python gives a Windows error code.
fn class_of(code: i32) -> &'static str {
    match code {
        2 | 3 | 53 | 67 | 161 | 15 => "FileNotFoundError",
        5 | 13 | 32 | 33 => "PermissionError",
        183 | 80 => "FileExistsError",
        267 => "NotADirectoryError",
        _ => "OSError",
    }
}

fn quoted(path: &str) -> String {
    py_repr(&Value::String(path.to_string()))
}

/// The system's words without the trailing period; in the display language only for a code with no English text.
fn words(failure: &std::io::Error) -> String {
    if let Some(text) = failure.raw_os_error().and_then(hy_core::systext::english) {
        return text;
    }
    let full = failure.to_string();
    let cut = full.rfind(" (os error ").map_or(full.as_str(), |at| &full[..at]);
    cut.trim_end_matches(['.', ' ']).to_string()
}

/// A failure of a Win32 call, as `os.stat` raises it: `[WinError n]` and the system's words.
pub fn win_error(failure: &std::io::Error, path: &str) -> String {
    let code = failure.raw_os_error().unwrap_or(0);
    format!("{}: [WinError {code}] {}: {}", class_of(code), words(failure), quoted(path))
}

/// A failure with no file named, as Python's `str(OSError)` reads then: `[WinError n]` and the system's words.
pub fn os_error(failure: &std::io::Error) -> String {
    match failure.raw_os_error() {
        Some(code) => format!("{}: [WinError {code}] {}", class_of(code), words(failure)),
        None => format!("OSError: {failure}"),
    }
}

/// A failure of `open()`, which goes through the C runtime: `[Errno n]` and its words.
pub fn open_error(failure: &std::io::Error, path: &str) -> String {
    let (class, errno, text) = match failure.raw_os_error() {
        Some(2 | 3) => ("FileNotFoundError", 2, "No such file or directory"),
        Some(5 | 32 | 33) => ("PermissionError", 13, "Permission denied"),
        _ => return win_error(failure, path),
    };
    format!("{class}: [Errno {errno}] {text}: {}", quoted(path))
}

/// A leading `~` is the home folder.
pub fn expand_user(text: &str) -> std::path::PathBuf {
    const SEPARATORS: [char; 2] = ['/', '\\'];
    match text.strip_prefix('~').filter(|rest| rest.is_empty() || rest.starts_with(SEPARATORS)) {
        Some(rest) => match std::env::home_dir() {
            Some(home) => home.join(rest.trim_start_matches(SEPARATORS)),
            None => std::path::PathBuf::from(text),
        },
        None => std::path::PathBuf::from(text),
    }
}
