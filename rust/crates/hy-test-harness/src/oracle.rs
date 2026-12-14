//! Sentinel-root substitution for mechanically transcribed case tables: the Python case
//! constructors were executed against the sentinel root `/SR`; at runtime the sentinel and its
//! `/`-joined segments become the run's root joined with the platform separator, exactly as
//! Python's `str(root / name)` produced at recording time.

use std::path::Path;

use serde_json::Value;

/// Substitute the sentinel root the case tables were transcribed with: `/SR` plus its `/`-joined
/// segments becomes the runtime root joined with the platform separator, exactly as Python's
/// `str(root / name)` produced at recording time. The sentinel and its segments are ASCII, so
/// every byte index used here is a char boundary.
pub fn substitute_text(text: &str, root: &Path) -> String {
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    let bytes = text.as_bytes();
    while index < bytes.len() {
        if bytes[index..].starts_with(b"/SR") {
            let after = index + 3;
            let boundary = after == bytes.len() || !matches!(bytes[after], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.');
            if boundary {
                let mut end = after;
                while end < bytes.len() && matches!(bytes[end], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'/') {
                    end += 1;
                }
                while end > after && bytes[end - 1] == b'/' {
                    end -= 1;
                }
                let suffix = &text[after..end];
                let mut path = root.to_path_buf();
                for segment in suffix.split('/').filter(|segment| !segment.is_empty()) {
                    path = path.join(segment);
                }
                out.push_str(&path.to_string_lossy());
                index = end;
                continue;
            }
        }
        out.push_str(&text[index..index + text[index..].chars().next().unwrap().len_utf8()]);
        index += text[index..].chars().next().unwrap().len_utf8();
    }
    out
}

pub fn substitute_value(value: &mut Value, root: &Path) {
    match value {
        Value::String(text) => *text = substitute_text(text, root),
        Value::Array(items) => items.iter_mut().for_each(|item| substitute_value(item, root)),
        Value::Object(map) => map.values_mut().for_each(|item| substitute_value(item, root)),
        _ => {}
    }
}
