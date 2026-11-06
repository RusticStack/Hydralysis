//! Python's `re` for the patterns a caller sends: `re.compile`'s refusals in its words, and a matcher with its meaning.
//!
//! A pattern is read as `re._parser` reads it and written out in the syntax of the `regex` crate, or of `fancy_regex` when it
//! needs lookaround, backreferences, atomic groups, possessive repeats or conditionals. The reading follows `re` where the two
//! grammars part: a `{` that is no repeat is a literal, `[` `&&` `~~` `--` inside a set are literals, `$` also matches before a
//! final newline, `\Z` is the end of the text, `\b` in a set is a backspace, `{,n}` is `{0,n}`, `\0` and three octal digits are
//! characters. What `re` refuses is refused in `re`'s words, with its character positions.
//!
//! Not modelled, each recorded in the host's `PORTING.md`: `\N{name}` (refused here), the `a` flag (ignored: `\w` stays
//! Unicode), the `look-behind requires fixed-width pattern` refusal (a variable lookbehind compiles here), and the words of an
//! error only the `fancy_regex` compiler finds.

use std::fmt::Write as _;

/// A refusal of `re.compile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReError {
    /// `re.error`: its message, `<what> at position <n>` when it has a position.
    Pattern(String),
    /// `OverflowError`: a repeat count `re` cannot hold.
    Overflow(String),
}

impl std::fmt::Display for ReError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReError::Pattern(message) | ReError::Overflow(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ReError {}

fn at<T>(what: impl std::fmt::Display, position: usize) -> Result<T, ReError> {
    Err(ReError::Pattern(format!("{what} at position {position}")))
}

/// `_sre.MAXREPEAT`: a repeat count from here up is an `OverflowError`.
const MAX_REPEAT: u64 = u32::MAX as u64;

/// Case handling: `re.I` or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Case {
    #[default]
    Sensitive,
    Insensitive,
}

#[derive(Debug, Clone)]
enum Engine {
    Plain(regex::Regex),
    Fancy(Box<fancy_regex::Regex>),
}

/// A compiled pattern.
#[derive(Debug, Clone)]
pub struct PyRegex {
    engine: Engine,
}

/// How long one match may backtrack before it counts as no match (`fancy_regex`'s default is one million steps).
const BACKTRACK_LIMIT: usize = 1_000_000;

impl PyRegex {
    /// `re.compile(pattern, flags)`.
    ///
    /// # Errors
    /// [`ReError`]: what `re.compile` raises, in its words.
    pub fn compile(pattern: &str, case: Case) -> Result<PyRegex, ReError> {
        let reading = translate(pattern)?;
        let insensitive = case == Case::Insensitive;
        if !reading.fancy
            && let Ok(plain) = regex::RegexBuilder::new(&reading.text).case_insensitive(insensitive).build()
        {
            return Ok(PyRegex { engine: Engine::Plain(plain) });
        }
        let fancy = fancy_regex::RegexBuilder::new(&reading.text)
            .case_insensitive(insensitive)
            .backtrack_limit(BACKTRACK_LIMIT)
            .build()
            .map_err(|error| ReError::Pattern(error.to_string()))?;
        Ok(PyRegex { engine: Engine::Fancy(Box::new(fancy)) })
    }

    /// `pattern.search(text) is not None`. A match that runs out of backtracking budget is no match.
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        match &self.engine {
            Engine::Plain(regex) => regex.is_match(text),
            Engine::Fancy(regex) => regex.is_match(text).unwrap_or(false),
        }
    }
}

/// `re.compile(pattern)` succeeds; else its message.
///
/// # Errors
/// [`ReError`]: what `re.compile` raises.
pub fn check(pattern: &str) -> Result<(), ReError> {
    PyRegex::compile(pattern, Case::Sensitive).map(drop)
}

/// The pattern in the target syntax, and whether it needs `fancy_regex`.
struct Reading {
    text: String,
    fancy: bool,
}

/// What a repeat would apply to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    Nothing,
    Anchor,
    Item,
    Repeat,
}

/// One item of a set: a character, or a class such as `\d` (which cannot end a range).
#[derive(Clone, Copy)]
enum Member {
    Char(char),
    Class(char),
}

struct Parser<'p> {
    chars: Vec<char>,
    at: usize,
    out: String,
    fancy: bool,
    /// Groups opened so far (`state.groups - 1`), and which are still open.
    groups: usize,
    open: Vec<Option<usize>>,
    names: Vec<(String, usize)>,
    verbose: bool,
    multiline: bool,
    /// The `a` flag: `\w`, `\d`, `\s` and `\b` are ASCII.
    ascii: bool,
    /// Only global flags have been read so far.
    at_start: bool,
    _pattern: &'p str,
}

fn push_literal(out: &mut String, c: char) {
    if c.is_ascii_punctuation() {
        out.push('\\');
        out.push(c);
    } else if c.is_control() || c.is_whitespace() {
        let _ = write!(out, "\\x{{{:x}}}", u32::from(c));
    } else {
        out.push(c);
    }
}

/// A class under the `a` flag, as a member of a set.
fn ascii_class(class: char) -> &'static str {
    match class {
        'd' => "[:digit:]",
        'D' => "[:^digit:]",
        's' => "[:space:]",
        'S' => "[:^space:]",
        'w' => "[:word:]",
        _ => "[:^word:]",
    }
}

fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|first| first == '_' || first.is_alphabetic()) && chars.all(|c| c == '_' || c.is_alphanumeric())
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.at + offset).copied()
    }

    /// `\x`, `\u`, `\U` at START (the backslash): the character, with the index after it.
    fn hex_escape(&self, start: usize, letter: char, width: usize) -> Result<(char, usize), ReError> {
        let digits: String = self.chars[start + 2..].iter().take(width).take_while(|c| c.is_ascii_hexdigit()).collect();
        if digits.chars().count() < width {
            return at(format!("incomplete escape \\{letter}{digits}"), start);
        }
        let value = u32::from_str_radix(&digits, 16).unwrap_or(u32::MAX);
        let Some(c) = char::from_u32(value) else {
            return at(format!("bad escape \\{letter}{digits}"), start);
        };
        Ok((c, start + 2 + width))
    }

    /// Up to MORE further octal digits after the one at START + 1.
    fn octal(&self, start: usize, more: usize) -> Result<(char, usize), ReError> {
        let mut end = start + 2;
        while end < self.chars.len() && end < start + 2 + more && self.chars[end].is_digit(8) {
            end += 1;
        }
        let text: String = self.chars[start + 1..end].iter().collect();
        let value = u32::from_str_radix(&text, 8).unwrap_or(u32::MAX);
        if value > 0o377 {
            return at(format!("octal escape value \\{text} outside of range 0-0o377"), start);
        }
        Ok((char::from_u32(value).unwrap_or('\0'), end))
    }

    /// `_class_escape`: an escape inside a set.
    fn class_escape(&self, start: usize) -> Result<(Member, usize), ReError> {
        let Some(c) = self.chars.get(start + 1).copied() else {
            return at("bad escape (end of pattern)", start);
        };
        Ok(match c {
            'd' | 'D' | 's' | 'S' | 'w' | 'W' => (Member::Class(c), start + 2),
            'a' => (Member::Char('\x07'), start + 2),
            'b' => (Member::Char('\x08'), start + 2),
            'f' => (Member::Char('\x0c'), start + 2),
            'n' => (Member::Char('\n'), start + 2),
            'r' => (Member::Char('\r'), start + 2),
            't' => (Member::Char('\t'), start + 2),
            'v' => (Member::Char('\x0b'), start + 2),
            'x' => self.hex_escape(start, 'x', 2).map(|(c, end)| (Member::Char(c), end))?,
            'u' => self.hex_escape(start, 'u', 4).map(|(c, end)| (Member::Char(c), end))?,
            'U' => self.hex_escape(start, 'U', 8).map(|(c, end)| (Member::Char(c), end))?,
            'N' => return at("\\N{...} named characters are not supported here", start),
            '0'..='7' => self.octal(start, 2).map(|(c, end)| (Member::Char(c), end))?,
            c if c.is_ascii_alphanumeric() => return at(format!("bad escape \\{c}"), start),
            c => (Member::Char(c), start + 2),
        })
    }

    fn write_member(&mut self, member: Member) {
        match member {
            Member::Char(c) => push_literal(&mut self.out, c),
            Member::Class(c) => {
                if self.ascii {
                    self.out.push_str(ascii_class(c));
                } else {
                    self.out.push('\\');
                    self.out.push(c);
                }
            }
        }
    }

    /// `[...]` at the cursor.
    fn set(&mut self) -> Result<(), ReError> {
        let here = self.at;
        self.at += 1;
        self.out.push('[');
        if self.peek() == Some('^') {
            self.out.push('^');
            self.at += 1;
        }
        let start = self.at;
        loop {
            let Some(this) = self.peek() else {
                return at("unterminated character set", here);
            };
            if this == ']' && self.at != start {
                self.at += 1;
                break;
            }
            let first_at = self.at;
            let (first, after) = if this == '\\' { self.class_escape(self.at)? } else { (Member::Char(this), self.at + 1) };
            self.at = after;
            if self.peek() == Some('-') {
                self.at += 1;
                let Some(that) = self.peek() else {
                    return at("unterminated character set", here);
                };
                if that == ']' {
                    self.write_member(first);
                    push_literal(&mut self.out, '-');
                    self.at += 1;
                    break;
                }
                let second_at = self.at;
                let (second, after) = if that == '\\' { self.class_escape(self.at)? } else { (Member::Char(that), self.at + 1) };
                self.at = after;
                let shown = |from: usize, to: usize| self.chars[from..to].iter().collect::<String>();
                match (first, second) {
                    (Member::Char(lo), Member::Char(hi)) if lo <= hi => {
                        push_literal(&mut self.out, lo);
                        self.out.push('-');
                        push_literal(&mut self.out, hi);
                    }
                    _ => {
                        let text = format!("bad character range {}-{}", shown(first_at, second_at - 1), shown(second_at, after));
                        return at(text, first_at);
                    }
                }
            } else {
                self.write_member(first);
            }
        }
        self.out.push(']');
        Ok(())
    }

    /// An escape outside a set. Returns what a following repeat would apply to.
    fn escape(&mut self) -> Result<Last, ReError> {
        let start = self.at;
        let Some(c) = self.peek_at(1) else {
            return at("bad escape (end of pattern)", start);
        };
        let (last, end) = match c {
            'b' | 'B' if self.ascii => {
                let _ = write!(self.out, "(?-u:\\{c})");
                (Last::Anchor, start + 2)
            }
            'A' | 'b' | 'B' => {
                self.out.push('\\');
                self.out.push(c);
                (Last::Anchor, start + 2)
            }
            'Z' | 'z' => {
                self.out.push_str("\\z");
                (Last::Anchor, start + 2)
            }
            'd' | 'D' | 's' | 'S' | 'w' | 'W' => {
                if self.ascii {
                    let _ = write!(self.out, "[{}]", ascii_class(c));
                } else {
                    self.out.push('\\');
                    self.out.push(c);
                }
                (Last::Item, start + 2)
            }
            '0' => {
                let (c, end) = self.octal(start, 2)?;
                push_literal(&mut self.out, c);
                (Last::Item, end)
            }
            '1'..='9' => return self.group_reference(start),
            _ => {
                // the escapes of a character mean the same outside a set (`\b` is handled above as the anchor it is here)
                let (member, end) = self.class_escape(start)?;
                self.write_member(member);
                (Last::Item, end)
            }
        };
        self.at = end;
        Ok(last)
    }

    /// `\1`.. outside a set: three octal digits are a character, anything else a group number.
    fn group_reference(&mut self, start: usize) -> Result<Last, ReError> {
        let first = self.chars[start + 1];
        let second = self.chars.get(start + 2).copied().filter(char::is_ascii_digit);
        if let Some(second) = second {
            let third = self.chars.get(start + 3).copied();
            if first.is_digit(8) && second.is_digit(8) && third.is_some_and(|c| c.is_digit(8)) {
                let (c, end) = self.octal(start, 2)?;
                push_literal(&mut self.out, c);
                self.at = end;
                return Ok(Last::Item);
            }
        }
        let width = 1 + usize::from(second.is_some());
        let text: String = self.chars[start + 1..start + 1 + width].iter().collect();
        let number: usize = text.parse().unwrap_or(usize::MAX);
        if number > self.groups {
            return at(format!("invalid group reference {number}"), start + 1);
        }
        if self.open.contains(&Some(number)) {
            return at("cannot refer to an open group", start);
        }
        let _ = write!(self.out, "\\k<{number}>");
        self.fancy = true;
        self.at = start + 1 + width;
        Ok(Last::Item)
    }

    /// The text up to the next TERMINATOR from the cursor, which is left after it.
    fn name_until(&mut self, terminator: char, what: &str) -> Result<String, ReError> {
        let begin = self.at;
        let mut name = String::new();
        loop {
            match self.peek() {
                None if name.is_empty() => return at(format!("missing {what}"), self.at),
                None => return at(format!("missing {terminator}, unterminated name"), begin),
                Some(c) if c == terminator => {
                    self.at += 1;
                    break;
                }
                Some(c) => {
                    name.push(c);
                    self.at += 1;
                }
            }
        }
        if name.is_empty() {
            return at(format!("missing {what}"), begin);
        }
        Ok(name)
    }

    fn group_of(&self, name: &str) -> Option<usize> {
        self.names.iter().find(|(known, _)| known == name).map(|(_, number)| *number)
    }

    /// `(` at the cursor. Returns what a following repeat would apply to, or `None` when the group is still open.
    fn open_group(&mut self) -> Result<Option<Last>, ReError> {
        let start = self.at;
        self.at += 1;
        if self.peek() != Some('?') {
            self.groups += 1;
            self.open.push(Some(self.groups));
            self.out.push('(');
            self.at_start = false;
            return Ok(None);
        }
        self.at += 1;
        let Some(kind) = self.peek() else {
            return at("unexpected end of pattern", self.at);
        };
        match kind {
            ':' | '=' | '!' | '>' => {
                self.at += 1;
                self.fancy |= kind != ':';
                self.open.push(None);
                let _ = write!(self.out, "(?{kind}");
            }
            '<' => {
                let next = self.peek_at(1);
                if !matches!(next, Some('=' | '!')) {
                    let shown: String = next.into_iter().collect();
                    return at(format!("unknown extension ?<{shown}"), start + 1);
                }
                self.at += 2;
                self.fancy = true;
                self.open.push(None);
                let _ = write!(self.out, "(?<{}", next.unwrap_or('='));
            }
            '#' => {
                while let Some(c) = self.peek() {
                    self.at += 1;
                    if c == ')' {
                        return Ok(Some(Last::Nothing));
                    }
                }
                return at("missing ), unterminated comment", start);
            }
            'P' => {
                self.at += 1;
                match self.peek() {
                    Some('<') => {
                        self.at += 1;
                        let begin = self.at;
                        let name = self.name_until('>', "group name")?;
                        if !is_identifier(&name) {
                            return at(format!("bad character in group name '{name}'"), begin);
                        }
                        if let Some(previous) = self.group_of(&name) {
                            let text = format!("redefinition of group name '{name}' as group {}; was group {previous}", self.groups + 1);
                            return at(text, begin);
                        }
                        self.groups += 1;
                        self.names.push((name.clone(), self.groups));
                        self.open.push(Some(self.groups));
                        let _ = write!(self.out, "(?P<{name}>");
                    }
                    Some('=') => {
                        self.at += 1;
                        let begin = self.at;
                        let name = self.name_until(')', "group name")?;
                        if !is_identifier(&name) {
                            return at(format!("bad character in group name '{name}'"), begin);
                        }
                        let Some(number) = self.group_of(&name) else {
                            return at(format!("unknown group name '{name}'"), begin);
                        };
                        if self.open.contains(&Some(number)) {
                            return at("cannot refer to an open group", begin);
                        }
                        let _ = write!(self.out, "\\k<{name}>");
                        self.fancy = true;
                        self.at_start = false;
                        return Ok(Some(Last::Item));
                    }
                    Some(other) => return at(format!("unknown extension ?P{other}"), start + 1),
                    None => return at("unexpected end of pattern", self.at),
                }
            }
            '(' => {
                self.at += 1;
                let begin = self.at;
                let condition = self.name_until(')', "group name")?;
                let number = if condition.chars().all(|c| c.is_ascii_digit()) {
                    let number: usize = condition.parse().unwrap_or(usize::MAX);
                    if number == 0 {
                        return at("bad group number", begin);
                    }
                    if number > self.groups {
                        return at(format!("invalid group reference {number}"), begin);
                    }
                    number
                } else {
                    if !is_identifier(&condition) {
                        return at(format!("bad character in group name '{condition}'"), begin);
                    }
                    self.group_of(&condition)
                        .ok_or_else(|| ReError::Pattern(format!("unknown group name '{condition}' at position {begin}")))?
                };
                self.fancy = true;
                self.open.push(None);
                let _ = write!(self.out, "(?({number})");
            }
            c if "aiLmsux-".contains(c) => return self.flags(start),
            other => return at(format!("unknown extension ?{other}"), start + 1),
        }
        self.at_start = false;
        Ok(None)
    }

    /// `(?flags)` or `(?flags-flags:...)` at START.
    fn flags(&mut self, start: usize) -> Result<Option<Last>, ReError> {
        let mut on = String::new();
        let mut off = String::new();
        let mut negative = false;
        loop {
            let Some(c) = self.peek() else {
                return at("missing -, : or )", self.at);
            };
            self.at += 1;
            match c {
                'L' => return at("bad inline flags: cannot use 'L' flag with a str pattern", self.at),
                'a' | 'i' | 'm' | 's' | 'u' | 'x' => {
                    if negative {
                        off.push(c)
                    } else {
                        on.push(c)
                    }
                }
                '-' if !negative => negative = true,
                ')' | ':' => {
                    if c == ')' && negative {
                        return at("missing :", self.at - 1);
                    }
                    if on.contains('a') && on.contains('u') {
                        return at("bad inline flags: flags 'a', 'u' and 'L' are incompatible", self.at - 1);
                    }
                    let ascii = on.contains('a');
                    let keep = |flags: &str| flags.chars().filter(|c| "imsx".contains(*c)).collect::<String>();
                    let (on, off) = (keep(&on), keep(&off));
                    if c == ')' {
                        if !self.at_start {
                            return at("global flags not at the start of the expression", start);
                        }
                        self.verbose |= on.contains('x');
                        self.multiline |= on.contains('m');
                        self.ascii |= ascii;
                        if !on.is_empty() {
                            let _ = write!(self.out, "(?{on})");
                        }
                        return Ok(Some(Last::Nothing));
                    }
                    self.at_start = false;
                    self.open.push(None);
                    let _ = if off.is_empty() { write!(self.out, "(?{on}:") } else { write!(self.out, "(?{on}-{off}:") };
                    return Ok(None);
                }
                _ if c.is_alphabetic() => return at("unknown flag", self.at - 1),
                _ => return at("missing -, : or )", self.at - 1),
            }
        }
    }

    /// `{m,n}` at the cursor: `(min, max)` and the index after it, or `None` when `re` reads the brace as a literal.
    fn braces(&self) -> Result<Option<(String, String, usize)>, ReError> {
        let here = self.at;
        let mut index = here + 1;
        if self.chars.get(index) == Some(&'}') {
            return Ok(None);
        }
        let digits = |from: usize| self.chars[from..].iter().take_while(|c| c.is_ascii_digit()).count();
        let low_width = digits(index);
        let low: String = self.chars[index..index + low_width].iter().collect();
        index += low_width;
        let high = if self.chars.get(index) == Some(&',') {
            index += 1;
            let width = digits(index);
            let high: String = self.chars[index..index + width].iter().collect();
            index += width;
            high
        } else {
            low.clone()
        };
        if self.chars.get(index) != Some(&'}') {
            return Ok(None);
        }
        let count = |text: &str| -> Result<Option<u64>, ReError> {
            if text.is_empty() {
                return Ok(None);
            }
            match text.parse::<u64>() {
                Ok(value) if value < MAX_REPEAT => Ok(Some(value)),
                _ => Err(ReError::Overflow("the repetition number is too large".into())),
            }
        };
        if let (Some(min), Some(max)) = (count(&low)?, count(&high)?)
            && max < min
        {
            return at("min repeat greater than max repeat", here + 1);
        }
        Ok(Some((low, high, index + 1)))
    }

    fn run(mut self) -> Result<Reading, ReError> {
        let mut last = Last::Nothing;
        while let Some(c) = self.peek() {
            if self.verbose {
                if c.is_whitespace() {
                    self.at += 1;
                    continue;
                }
                if c == '#' {
                    while self.peek().is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                    continue;
                }
            }
            let here = self.at;
            let repeat: Option<String> = match c {
                '\\' => {
                    last = self.escape()?;
                    self.at_start = false;
                    continue;
                }
                '[' => {
                    self.set()?;
                    last = Last::Item;
                    self.at_start = false;
                    continue;
                }
                '(' => {
                    if let Some(after) = self.open_group()? {
                        last = after;
                    } else {
                        last = Last::Nothing;
                    }
                    continue;
                }
                ')' => {
                    if self.open.pop().is_none() {
                        return at("unbalanced parenthesis", here);
                    }
                    self.out.push(')');
                    self.at += 1;
                    last = Last::Item;
                    continue;
                }
                '|' => {
                    self.out.push('|');
                    self.at += 1;
                    last = Last::Nothing;
                    self.at_start = false;
                    continue;
                }
                '^' => {
                    self.out.push('^');
                    self.at += 1;
                    last = Last::Anchor;
                    self.at_start = false;
                    continue;
                }
                '$' => {
                    self.out.push_str(if self.multiline { "$" } else { "(?:\\z|(?=\\n\\z))" });
                    self.at += 1;
                    last = Last::Anchor;
                    self.at_start = false;
                    continue;
                }
                '.' => {
                    self.out.push('.');
                    self.at += 1;
                    last = Last::Item;
                    self.at_start = false;
                    continue;
                }
                '*' | '+' | '?' => {
                    self.at += 1;
                    Some(c.to_string())
                }
                '{' => match self.braces()? {
                    Some((low, high, end)) => {
                        self.at = end;
                        let low = if low.is_empty() { "0".to_string() } else { low };
                        Some(format!("{{{low},{high}}}"))
                    }
                    None => {
                        push_literal(&mut self.out, '{');
                        self.at += 1;
                        last = Last::Item;
                        self.at_start = false;
                        continue;
                    }
                },
                other => {
                    push_literal(&mut self.out, other);
                    self.at += 1;
                    last = Last::Item;
                    self.at_start = false;
                    continue;
                }
            };
            match last {
                Last::Nothing | Last::Anchor => return at("nothing to repeat", here),
                Last::Repeat => return at("multiple repeat", here),
                Last::Item => {}
            }
            let Some(operator) = repeat else { continue };
            self.out.push_str(&operator);
            match self.peek() {
                Some('?') => {
                    self.out.push('?');
                    self.at += 1;
                }
                Some('+') => {
                    self.out.push('+');
                    self.fancy = true;
                    self.at += 1;
                }
                _ => {}
            }
            last = Last::Repeat;
        }
        if let Some(position) = self.unclosed() {
            return at("missing ), unterminated subpattern", position);
        }
        Ok(Reading { text: self.out, fancy: self.fancy })
    }

    /// Where the outermost group still open began.
    fn unclosed(&self) -> Option<usize> {
        if self.open.is_empty() {
            return None;
        }
        let mut depth = 0usize;
        let mut first_open: Vec<usize> = Vec::new();
        let mut in_set = false;
        let mut index = 0;
        while index < self.chars.len() {
            match self.chars[index] {
                '\\' => index += 1,
                '[' if !in_set => {
                    in_set = true;
                    if self.chars.get(index + 1) == Some(&'^') {
                        index += 1;
                    }
                    if self.chars.get(index + 1) == Some(&']') {
                        index += 1;
                    }
                }
                ']' if in_set => in_set = false,
                '(' if !in_set => {
                    first_open.push(index);
                    depth += 1;
                }
                ')' if !in_set && depth > 0 => {
                    first_open.pop();
                    depth -= 1;
                }
                _ => {}
            }
            index += 1;
        }
        first_open.last().copied()
    }
}

fn translate(pattern: &str) -> Result<Reading, ReError> {
    let chars: Vec<char> = pattern.chars().collect();
    // The tokenizer reads one token ahead, so a lone backslash at the end is found before an error in the token before it.
    let trailing = chars.iter().rev().take_while(|c| **c == '\\').count();
    if trailing % 2 == 1 {
        let prefix: String = chars[..chars.len() - 1].iter().collect();
        translate(&prefix)?;
        return at("bad escape (end of pattern)", chars.len() - 1);
    }
    Parser {
        chars,
        at: 0,
        out: String::new(),
        fancy: false,
        groups: 0,
        open: Vec::new(),
        names: Vec::new(),
        verbose: false,
        multiline: false,
        ascii: false,
        at_start: true,
        _pattern: pattern,
    }
    .run()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(pattern: &str) -> String {
        match check(pattern) {
            Err(error) => error.to_string(),
            Ok(()) => panic!("{pattern:?} compiled"),
        }
    }

    fn search(pattern: &str, text: &str) -> bool {
        PyRegex::compile(pattern, Case::Sensitive).unwrap_or_else(|e| panic!("{pattern:?}: {e}")).is_match(text)
    }

    #[test]
    fn common_patterns_compile() {
        for pattern in ["", "Suffix|Wide", "^kernel32\\.dll$", "[A-Za-z]{4,}", "a*?b", "(a|b)+c", "[]a]", "\\bword\\b"] {
            assert_eq!(check(pattern), Ok(()), "{pattern}");
        }
    }

    /// Each refusal and its words come from Python 3.15's `re.compile`.
    #[test]
    fn refusals_are_worded_as_re_words_them() {
        let cases = [
            ("a(", "missing ), unterminated subpattern at position 1"),
            ("(a(b)", "missing ), unterminated subpattern at position 0"),
            ("a)", "unbalanced parenthesis at position 1"),
            ("[", "unterminated character set at position 0"),
            ("x[]", "unterminated character set at position 1"),
            ("*a", "nothing to repeat at position 0"),
            ("a|?", "nothing to repeat at position 2"),
            ("^*", "nothing to repeat at position 1"),
            ("a**", "multiple repeat at position 2"),
            ("a{2}{3}", "multiple repeat at position 4"),
            ("a*??", "multiple repeat at position 3"),
            ("a\\", "bad escape (end of pattern) at position 1"),
            ("\\q", "bad escape \\q at position 0"),
            ("(?Q)", "unknown extension ?Q at position 1"),
            ("(?<n>a)", "unknown extension ?<n at position 1"),
            ("[z-a]", "bad character range z-a at position 1"),
            ("[\\d-a]", "bad character range \\d-a at position 1"),
            ("a{2,1}", "min repeat greater than max repeat at position 2"),
            ("(?L)a", "bad inline flags: cannot use 'L' flag with a str pattern at position 3"),
            ("a(?i)b", "global flags not at the start of the expression at position 1"),
            ("(?P=n)", "unknown group name 'n' at position 4"),
            ("\\8", "invalid group reference 8 at position 1"),
            ("(?(1)a|b)", "invalid group reference 1 at position 3"),
            ("(?P<1>a)", "bad character in group name '1' at position 4"),
            ("(a\\1)", "cannot refer to an open group at position 2"),
            ("\\x4", "incomplete escape \\x4 at position 0"),
        ];
        for (pattern, words) in cases {
            assert_eq!(refused(pattern), words, "{pattern:?}");
        }
    }

    #[test]
    fn what_only_re_read_now_compiles_with_its_meaning() {
        assert!(search("(?i)abc", "xABCx"));
        assert!(search("(a)\\1", "aa") && !search("(a)\\1", "ab"));
        assert!(search("(?P<w>b)(?P=w)", "abba"));
        // a set of `[:alph` and then a literal `]`, as `re` reads it
        assert!(search("[[:alpha:]]", ":]") && search("[[:alpha:]]", "[]") && !search("[[:alpha:]]", "b]"));
        assert!(search("caf\u{e9}", "un caf\u{e9}"));
        assert!(search("a*+b", "aab") && !search("^a*+a", "aaa"));
        assert!(search("a{", "a{") && search("x{,2}y", "xxy"));
        assert!(search("\\x41", "A") && search("\\101", "A") && search("\\0", "\0"));
        assert!(search("foo(?=bar)", "foobar") && !search("foo(?!bar)", "foobar"));
        assert!(search("(?<=@)\\w+", "a@b") && !search("(?<!@)b", "@b"));
        assert!(search("(?>ab|a)c", "abc") && !search("^(?>a|ab)c$", "abc"));
        assert!(search("a&&b", "a&&b") && search("[a&&b]", "&"));
        assert!(search("end$", "end\n") && !search("end$", "end\nx"));
        assert!(search("(?m)^b$", "a\nb\nc"));
        assert!(search("(?x) a b # comment", "ab"));
        assert!(search("a\\Z", "a") && !search("a\\Z", "a\n"));
        assert!(search("(a)?(?(1)b|c)", "c"));
        assert!(search("[\\b]", "\u{8}"));
        assert!(search("(?#note)x", "x"));
    }

    #[test]
    fn case_insensitive_matching_is_re_i() {
        let regex = PyRegex::compile("kernel32", Case::Insensitive).expect("compiles");
        assert!(regex.is_match("KERNEL32.dll"));
        let regex = PyRegex::compile("(?<=K)ERNEL", Case::Insensitive).expect("compiles");
        assert!(regex.is_match("kernel"));
    }
}

#[cfg(test)]
mod differential {
    use super::*;

    /// The deliberate differences of the module's header: a named character, a repeated lookaround, a variable lookbehind.
    const KNOWN: [&str; 4] = [r"\N{DIGIT ONE}", r"(?=a)*", r"(?<=a+)b", r"(?<=ab|c)d"];

    /// `HY_PYRE_CASES` names a file of `re.compile` answers (`{"texts": [..], "cases": [{"p", "ok", "e" | "m"}]}`).
    #[test]
    #[ignore = "needs a file of answers from Python's re"]
    fn answers_as_python_re() {
        let path = std::env::var("HY_PYRE_CASES").expect("HY_PYRE_CASES");
        let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("json");
        let texts: Vec<&str> = data["texts"].as_array().expect("texts").iter().filter_map(|t| t.as_str()).collect();
        let mut differ = Vec::new();
        for case in data["cases"].as_array().expect("cases") {
            let pattern = case["p"].as_str().expect("p");
            let mine = PyRegex::compile(pattern, Case::Sensitive);
            let theirs = if case["ok"].as_bool() == Some(true) {
                Ok(case["m"].as_array().expect("m").iter().filter_map(|t| t.as_str().map(str::to_string)).collect::<Vec<_>>())
            } else {
                Err(case["e"].as_str().unwrap_or_default().to_string())
            };
            let mine = mine.map(|regex| texts.iter().filter(|t| regex.is_match(t)).map(|t| (*t).to_string()).collect::<Vec<_>>()).map_err(
                |error| match error {
                    ReError::Pattern(message) => message,
                    ReError::Overflow(message) => format!("OverflowError: {message}"),
                },
            );
            if mine != theirs && !KNOWN.contains(&pattern) {
                differ.push(format!("{pattern:?}: rust {mine:?} python {theirs:?}"));
            }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
    }
}
