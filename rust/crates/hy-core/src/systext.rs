//! The system's words for a Windows error code, always in English: a reply reads the same on every machine, whatever the
//! display language of Windows.

/// The message of CODE without its trailing period, or `None` when the system has no English text for it.
#[cfg(windows)]
#[must_use]
pub fn english(code: i32) -> Option<String> {
    use windows_sys::Win32::System::Diagnostics::Debug::{FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS, FormatMessageW};
    const EN_US: u32 = 0x0409;
    let mut buffer = [0u16; 1024];
    // SAFETY: the buffer is live and its length is passed with it; inserts are ignored, so no argument list is read.
    let length = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            std::ptr::null(),
            code as u32,
            EN_US,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            std::ptr::null(),
        )
    };
    let text = String::from_utf16_lossy(buffer.get(..length as usize)?);
    let text = text.trim_end().trim_end_matches('.').trim_end();
    (!text.is_empty()).then(|| text.replace("\r\n", " "))
}

#[cfg(not(windows))]
#[must_use]
pub fn english(_code: i32) -> Option<String> {
    None
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn the_words_are_english_whatever_windows_speaks() {
        assert_eq!(super::english(2).as_deref(), Some("The system cannot find the file specified"));
        assert_eq!(super::english(5).as_deref(), Some("Access is denied"));
        assert_eq!(super::english(0x1234_5678), None);
    }
}
