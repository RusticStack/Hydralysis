//! What Python's `re.compile` makes of a tool's `pattern`, for the part of the syntax where that is certain.
//!
//! `api._regex` refuses a pattern that does not compile, in `re`'s words, and the `regex` crate reads some patterns another
//! way (`a**` is valid there, `a*+` is possessive only in Python). This walks the pattern as `re._parser` does and answers for
//! plain ASCII with the common operators; everything else is Python's.

use regex::Regex;

/// The reading of one pattern.
#[derive(Debug, PartialEq, Eq)]
pub enum Reading {
    /// Both engines compile it and mean the same.
    Same,
    /// `re.compile` raises this message.
    Refused(String),
    /// Only Python can say: an extension, an exotic escape, or a pattern the `regex` crate rejects.
    PythonOnly,
}

/// What a repeat operator would apply to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    Nothing,
    Anchor,
    Item,
    Repeat,
}

/// A `\x` outside a set: its effect on the next repeat, or the reason it stops the walk.
fn escape(next: u8, position: usize) -> Result<Last, Reading> {
    match next {
        b'd' | b'w' | b's' | b'D' | b'W' | b'S' => Ok(Last::Item),
        b'b' | b'B' => Ok(Last::Anchor),
        b'.' | b'\\' | b'+' | b'*' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'|'
        | b'^' | b'$' | b'/' => Ok(Last::Item),
        // letters that mean something else in `re`: control characters, code points, \A and \Z
        b'a' | b'f' | b'n' | b'r' | b't' | b'v' | b'x' | b'u' | b'U' | b'N' | b'A' | b'Z' => {
            Err(Reading::PythonOnly)
        }
        letter if letter.is_ascii_alphabetic() => Err(Reading::Refused(format!(
            "bad escape \\{} at position {position}",
            letter as char
        ))),
        _ => Err(Reading::PythonOnly),
    }
}

/// The index after the set that opens at HERE.
fn set_end(bytes: &[u8], here: usize) -> Result<usize, Reading> {
    let mut index = here + 1;
    if bytes.get(index) == Some(&b'^') {
        index += 1;
    }
    let (mut first, mut category, mut dash) = (true, false, false);
    loop {
        let Some(&byte) = bytes.get(index) else {
            return Err(Reading::Refused(format!(
                "unterminated character set at position {here}"
            )));
        };
        match byte {
            b']' if !first => break,
            b'\\' => {
                match bytes.get(index + 1).copied() {
                    Some(b'd' | b'w' | b's' | b'D' | b'W' | b'S') => category = true,
                    Some(
                        b'.' | b'\\' | b'+' | b'*' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}'
                        | b'|' | b'^' | b'$' | b'/' | b'-',
                    ) => {}
                    _ => return Err(Reading::PythonOnly),
                }
                index += 1;
            }
            b'-' => dash = true,
            _ => {}
        }
        first = false;
        index += 1;
    }
    // `[\d-a]` is a refused range in Python
    if category && dash {
        return Err(Reading::PythonOnly);
    }
    Ok(index + 1)
}

/// The index after a `{m,n}` repeat at OPEN, or `None` when `re` reads the brace as a literal.
fn braces_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut index = open + 1;
    if bytes.get(index) == Some(&b'}') {
        return None;
    }
    while bytes.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    if bytes.get(index) == Some(&b',') {
        index += 1;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
    }
    (bytes.get(index) == Some(&b'}')).then_some(index + 1)
}

fn walk(bytes: &[u8]) -> Reading {
    let mut groups: Vec<usize> = Vec::new();
    let mut last = Last::Nothing;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let after = match byte {
            b'\\' => match escape(bytes[index + 1], index) {
                Ok(kind) => {
                    last = kind;
                    index += 2;
                    continue;
                }
                Err(reading) => return reading,
            },
            b'[' => match set_end(bytes, index) {
                Ok(end) => {
                    last = Last::Item;
                    index = end;
                    continue;
                }
                Err(reading) => return reading,
            },
            b'(' => {
                groups.push(index);
                last = Last::Nothing;
                index += 1;
                continue;
            }
            b')' => {
                if groups.pop().is_none() {
                    return Reading::Refused(format!("unbalanced parenthesis at position {index}"));
                }
                last = Last::Item;
                index += 1;
                continue;
            }
            b'|' => {
                last = Last::Nothing;
                index += 1;
                continue;
            }
            b'^' | b'$' => {
                last = Last::Anchor;
                index += 1;
                continue;
            }
            b'*' | b'+' | b'?' => index + 1,
            b'{' => match braces_end(bytes, index) {
                Some(end) => end,
                None => {
                    last = Last::Item;
                    index += 1;
                    continue;
                }
            },
            _ => {
                last = Last::Item;
                index += 1;
                continue;
            }
        };
        match last {
            Last::Nothing | Last::Anchor => {
                return Reading::Refused(format!("nothing to repeat at position {index}"))
            }
            Last::Repeat => {
                return Reading::Refused(format!("multiple repeat at position {index}"))
            }
            Last::Item => {}
        }
        last = Last::Repeat;
        index = after;
        match bytes.get(index) {
            Some(b'?') => index += 1,
            Some(b'+') => return Reading::PythonOnly,
            _ => {}
        }
    }
    match groups.last() {
        Some(open) => Reading::Refused(format!(
            "missing ), unterminated subpattern at position {open}"
        )),
        None => Reading::Same,
    }
}

/// How `re.compile(pattern)` and `Regex::new(pattern)` compare.
pub fn read(pattern: &str) -> Reading {
    if !pattern.is_ascii()
        || pattern.contains("(?")
        || pattern.contains("[[")
        || pattern.contains("&&")
        || pattern.contains("~~")
        || pattern.contains("--")
        || pattern.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return Reading::PythonOnly;
    }
    let bytes = pattern.as_bytes();
    let trailing = bytes
        .iter()
        .rev()
        .take_while(|byte| **byte == b'\\')
        .count();
    if trailing % 2 == 1 {
        // the tokenizer reads one token ahead, so this error can come before one found earlier in the text
        let prefix = &bytes[..bytes.len() - 1];
        return if walk(prefix) == Reading::Same {
            Reading::Refused(format!(
                "bad escape (end of pattern) at position {}",
                bytes.len() - 1
            ))
        } else {
            Reading::PythonOnly
        };
    }
    match walk(bytes) {
        Reading::Same if Regex::new(pattern).is_err() => Reading::PythonOnly,
        reading => reading,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(pattern: &str) -> String {
        match read(pattern) {
            Reading::Refused(message) => message,
            other => panic!("{pattern}: {other:?}"),
        }
    }

    #[test]
    fn common_patterns_read_the_same() {
        for pattern in [
            "",
            "Suffix|Wide",
            "^kernel32\\.dll$",
            "[A-Za-z]{4,}",
            "a*?b",
            "(a|b)+c",
            "[]a]",
            "\\bword\\b",
        ] {
            assert_eq!(read(pattern), Reading::Same, "{pattern}");
        }
    }

    #[test]
    fn extensions_and_what_only_python_reads_are_left_to_it() {
        for pattern in [
            "(?i)abc",
            "(a)\\1",
            "[[:alpha:]]",
            "caf\u{e9}",
            "a*+",
            "a++",
            "a{",
            "a{2,1}",
            "[z-a]",
            "[\\d-a]",
            "\\x41",
        ] {
            assert_eq!(read(pattern), Reading::PythonOnly, "{pattern}");
        }
    }

    #[test]
    fn refusals_are_worded_as_re_words_them() {
        assert_eq!(
            refused("a("),
            "missing ), unterminated subpattern at position 1"
        );
        assert_eq!(
            refused("(a(b)"),
            "missing ), unterminated subpattern at position 0"
        );
        assert_eq!(refused("a)"), "unbalanced parenthesis at position 1");
        assert_eq!(refused("["), "unterminated character set at position 0");
        assert_eq!(refused("x[]"), "unterminated character set at position 1");
        assert_eq!(refused("*a"), "nothing to repeat at position 0");
        assert_eq!(refused("a|?"), "nothing to repeat at position 2");
        assert_eq!(refused("^*"), "nothing to repeat at position 1");
        assert_eq!(refused("a**"), "multiple repeat at position 2");
        assert_eq!(refused("a{2}{3}"), "multiple repeat at position 4");
        assert_eq!(refused("a*??"), "multiple repeat at position 3");
        assert_eq!(refused("a\\"), "bad escape (end of pattern) at position 1");
        assert_eq!(refused("\\q"), "bad escape \\q at position 0");
    }
}
