//! The `regex` option of `scan`: the patterns `java.util.regex` and the `regex` crate read the same way.
//!
//! The text is always ASCII (a mnemonic and Ghidra's operand text) and only `find()` is asked, so greediness and group
//! numbers never show. What does show is syntax the engines read differently: a possessive `a*+` is a repeated repeat
//! here, a dangling `^*` is an error there. Anything outside the common subset is declined, and the engine matches it.

use regex::{Regex, RegexBuilder};

use crate::error::{Error, Result};

/// Escapes with one meaning on ASCII text in both engines, besides escaped punctuation.
const CLASS_ESCAPES: &[u8] = b"dDwWsS";
const PUNCTUATION: &[u8] = br"\.+*?()|[]{}^$-";

/// `Pattern.compile(pattern, CASE_INSENSITIVE)`, or `Unsupported` when the two engines could disagree on it.
pub fn compile(pattern: &str) -> Result<Regex> {
    if !common(pattern.as_bytes()) {
        return Err(Error::unsupported("a regex outside the syntax Java and Rust read alike"));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .map_err(|_| Error::unsupported("a regex this plane cannot compile (the engine words that error)"))
}

/// What the previous token was, which decides whether a quantifier may follow.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    /// Nothing a quantifier can repeat: the start, `(`, `|` or an anchor.
    Nothing,
    Atom,
    Quantifier,
    /// A quantifier with its lazy `?`.
    Lazy,
}

fn common(p: &[u8]) -> bool {
    if !p.iter().all(|b| (0x20..0x7f).contains(b)) {
        return false;
    }
    let mut last = Last::Nothing;
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            b'\\' => {
                let Some(&next) = p.get(i + 1) else { return false };
                last = if CLASS_ESCAPES.contains(&next) || PUNCTUATION.contains(&next) {
                    Last::Atom
                } else if next == b'b' || next == b'B' {
                    Last::Nothing
                } else {
                    return false;
                };
                i += 2;
            }
            b'[' => {
                let Some(end) = class_end(p, i + 1) else { return false };
                last = Last::Atom;
                i = end + 1;
            }
            b'(' => {
                if p.get(i + 1) == Some(&b'?') {
                    if p.get(i + 2) != Some(&b':') {
                        return false;
                    }
                    i += 2;
                }
                last = Last::Nothing;
                i += 1;
            }
            b'|' | b'^' | b'$' => {
                last = Last::Nothing;
                i += 1;
            }
            b'?' if last == Last::Quantifier => {
                last = Last::Lazy;
                i += 1;
            }
            b'*' | b'+' | b'?' => {
                if last != Last::Atom {
                    return false;
                }
                last = Last::Quantifier;
                i += 1;
            }
            b'{' => {
                let Some(len) = p[i..].iter().position(|&b| b == b'}') else { return false };
                let body = &p[i + 1..i + len];
                let digits = body.split(|&b| b == b',').collect::<Vec<_>>();
                let number = |d: &[u8]| !d.is_empty() && d.len() <= 3 && d.iter().all(u8::is_ascii_digit);
                let counted = match digits.as_slice() {
                    [n] => number(n),
                    [n, m] => number(n) && (m.is_empty() || number(m)),
                    _ => false,
                };
                if last != Last::Atom || !counted {
                    return false;
                }
                last = Last::Quantifier;
                i += len + 1;
            }
            b'}' | b']' => return false,
            _ => {
                last = Last::Atom;
                i += 1;
            }
        }
    }
    true
}

/// The index of the `]` closing the class whose first byte is at `start`; `None` for a class with set operations, a
/// nested class, a leading `]` or an escape outside the common ones.
fn class_end(p: &[u8], start: usize) -> Option<usize> {
    let first = if p.get(start) == Some(&b'^') { start + 1 } else { start };
    let mut i = first;
    loop {
        match *p.get(i)? {
            b']' => return (i > first).then_some(i),
            b'[' => return None,
            b'\\' => {
                let next = *p.get(i + 1)?;
                if !CLASS_ESCAPES.contains(&next) && !PUNCTUATION.contains(&next) {
                    return None;
                }
                i += 2;
            }
            b @ (b'&' | b'-' | b'~') if p.get(i + 1) == Some(&b) => return None,
            _ => i += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::compile;

    #[test]
    fn the_common_syntax_matches_without_case() {
        assert!(compile("^lea .*0x14").unwrap().is_match("LEA RDX, [0x140001890]"));
        assert!(compile(r"j[a-z]+ 0x|\bret\b").unwrap().is_match("RET "));
        assert!(compile(r"\[r[sb]p \+ 0x[0-9a-f]{1,2}\]").unwrap().is_match("MOV RAX, qword ptr [RSP + 0x8]"));
        assert!(!compile("(?:call|jmp) rax").unwrap().is_match("CALL RBX"));
    }

    #[test]
    fn syntax_the_engines_read_differently_is_declined() {
        for pattern in
            ["a*+", "a++", "a{2}+", "a**", "a???", "^*", "(*a)", "|+", r"\b+", "(?i)a", "(?=a)", "(?<n>a)", r"\h", r"\Qa\E", r"(a)\1"]
        {
            assert!(compile(pattern).is_err(), "{pattern}");
        }
        for pattern in ["[a&&b]", "[a[b]]", "[]a]", "[a--b]", "[a~~b]", "a{,2}", "a{", "a}", "a]", "(a", "\u{e9}", r"a\"] {
            assert!(compile(pattern).is_err(), "{pattern}");
        }
    }
}
