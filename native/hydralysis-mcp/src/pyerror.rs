//! The text of the error `json.loads(body.decode("utf-8"))` raises, for a message that does not parse.
//!
//! The valid path never comes here: serde_json parses, and only a failure walks the text the way CPython's `json` scanner
//! does, to word the JSON-RPC parse error the way the Python server does.

const SPACE: [char; 4] = [' ', '\t', '\n', '\r'];

struct Walk {
    text: Vec<char>,
    /// Arrays and objects open around the current position. The walk recurses per level, so it stops at [`MAX_DEPTH`]
    /// instead of overflowing the thread's stack on a message nested deeper than serde_json's own limit.
    depth: std::cell::Cell<usize>,
}

/// Nesting the walk follows. serde_json refuses past 128 levels; CPython's scanner raises `RecursionError` near 1000.
const MAX_DEPTH: usize = 1000;
/// The fault of a message nested past [`MAX_DEPTH`]: not a `JSONDecodeError`, so the caller words serde_json's refusal.
const TOO_DEEP: &str = "nesting too deep";

/// The message and position of a `JSONDecodeError`.
struct Fault(&'static str, usize);

type Scan = Result<usize, Fault>;

impl Walk {
    fn at(&self, index: usize) -> Option<char> {
        self.text.get(index).copied()
    }

    fn skip(&self, mut index: usize) -> usize {
        while self.at(index).is_some_and(|c| SPACE.contains(&c)) {
            index += 1;
        }
        index
    }

    fn literal(&self, index: usize, word: &str) -> Option<usize> {
        let found = word
            .chars()
            .enumerate()
            .all(|(offset, c)| self.at(index + offset) == Some(c));
        found.then_some(index + word.chars().count())
    }

    /// `_match_number`: the end of the number at INDEX, if there is one.
    fn number(&self, index: usize) -> Option<usize> {
        let digit = |at: usize| self.at(at).is_some_and(|c| c.is_ascii_digit());
        let mut end = index;
        if self.at(end) == Some('-') {
            end += 1;
        }
        match self.at(end) {
            Some('0') => end += 1,
            Some('1'..='9') => {
                while digit(end) {
                    end += 1;
                }
            }
            _ => return None,
        }
        if self.at(end) == Some('.') && digit(end + 1) {
            end += 1;
            while digit(end) {
                end += 1;
            }
        }
        if matches!(self.at(end), Some('e' | 'E')) {
            let exponent = if matches!(self.at(end + 1), Some('+' | '-')) {
                end + 2
            } else {
                end + 1
            };
            if digit(exponent) {
                end = exponent;
                while digit(end) {
                    end += 1;
                }
            }
        }
        Some(end)
    }

    fn value(&self, index: usize) -> Scan {
        let expecting = || Fault("Expecting value", index);
        match self.at(index) {
            Some('"') => self.string(index + 1),
            Some('{' | '[') if self.depth.get() >= MAX_DEPTH => Err(Fault(TOO_DEEP, index)),
            Some('{') => self.nested(|walk| walk.object(index + 1)),
            Some('[') => self.nested(|walk| walk.array(index + 1)),
            Some('n') => self.literal(index, "null").ok_or_else(expecting),
            Some('t') => self.literal(index, "true").ok_or_else(expecting),
            Some('f') => self.literal(index, "false").ok_or_else(expecting),
            Some('N') => self.literal(index, "NaN").ok_or_else(expecting),
            Some('I') => self.literal(index, "Infinity").ok_or_else(expecting),
            Some('-') if self.literal(index, "-Infinity").is_some() => Ok(index + 9),
            Some('-' | '0'..='9') => self.number(index).ok_or_else(expecting),
            _ => Err(expecting()),
        }
    }

    fn nested(&self, scan: impl FnOnce(&Self) -> Scan) -> Scan {
        self.depth.set(self.depth.get() + 1);
        let end = scan(self);
        self.depth.set(self.depth.get() - 1);
        end
    }

    /// `scanstring`, from just after the opening quote.
    fn string(&self, start: usize) -> Scan {
        let begin = start - 1;
        let unterminated = Fault("Unterminated string starting at", begin);
        let hex = |from: usize, to: usize, shown: usize| -> Result<u32, Fault> {
            let mut value = 0;
            for at in from..to {
                let digit = self.at(at).and_then(|c| c.to_digit(16));
                value = value * 16 + digit.ok_or(Fault("Invalid \\uXXXX escape", shown))?;
            }
            Ok(value)
        };
        let mut next = start;
        loop {
            let c = loop {
                match self.at(next) {
                    None => return Err(unterminated),
                    Some(c @ ('"' | '\\')) => break c,
                    Some(c) if c <= '\u{1f}' => {
                        return Err(Fault("Invalid control character at", next))
                    }
                    Some(_) => next += 1,
                }
            };
            next += 1;
            if c == '"' {
                return Ok(next);
            }
            let Some(escape) = self.at(next) else {
                return Err(unterminated);
            };
            if escape != 'u' {
                if !matches!(escape, '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') {
                    return Err(Fault("Invalid \\escape", next - 1));
                }
                next += 1;
                continue;
            }
            next += 1;
            let mut end = next + 4;
            if end >= self.text.len() {
                return Err(Fault("Invalid \\uXXXX escape", next - 1));
            }
            let unit = hex(next, end, end - 5)?;
            next = end;
            if (0xD800..0xDC00).contains(&unit)
                && end + 6 < self.text.len()
                && self.at(next) == Some('\\')
                && self.at(next + 1) == Some('u')
            {
                next += 2;
                end += 6;
                hex(next, end, end - 5)?;
                next = end;
            }
        }
    }

    fn object(&self, start: usize) -> Scan {
        const NAME: &str = "Expecting property name enclosed in double quotes";
        let mut end = self.skip(start);
        match self.at(end) {
            Some('}') => return Ok(end + 1),
            Some('"') => {}
            _ => return Err(Fault(NAME, end)),
        }
        loop {
            end = self.string(end + 1)?;
            end = self.skip(end);
            if self.at(end) != Some(':') {
                return Err(Fault("Expecting ':' delimiter", end));
            }
            end = self.value(self.skip(end + 1))?;
            end = self.skip(end);
            match self.at(end) {
                Some('}') => return Ok(end + 1),
                Some(',') => {}
                _ => return Err(Fault("Expecting ',' delimiter", end)),
            }
            let comma = end;
            end = self.skip(end + 1);
            match self.at(end) {
                Some('"') => {}
                Some('}') => {
                    return Err(Fault("Illegal trailing comma before end of object", comma))
                }
                _ => return Err(Fault(NAME, end)),
            }
        }
    }

    fn array(&self, start: usize) -> Scan {
        let mut end = self.skip(start);
        if self.at(end) == Some(']') {
            return Ok(end + 1);
        }
        loop {
            end = self.value(end)?;
            end = self.skip(end);
            match self.at(end) {
                Some(']') => return Ok(end + 1),
                Some(',') => {}
                _ => return Err(Fault("Expecting ',' delimiter", end)),
            }
            let comma = end;
            end = self.skip(end + 1);
            if self.at(end) == Some(']') {
                return Err(Fault("Illegal trailing comma before end of array", comma));
            }
        }
    }

    fn document(&self) -> Result<(), Fault> {
        if self.at(0) == Some('\u{feff}') {
            return Err(Fault("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0));
        }
        let end = self.value(self.skip(0))?;
        let end = self.skip(end);
        if end != self.text.len() {
            return Err(Fault("Extra data", end));
        }
        Ok(())
    }
}

fn decode_error(body: &[u8], failure: std::str::Utf8Error) -> String {
    let start = failure.valid_up_to();
    let length = failure.error_len().unwrap_or(body.len() - start);
    let lead = body[start];
    let reason = if failure.error_len().is_none() {
        "unexpected end of data"
    } else if matches!(lead, 0x80..=0xC1 | 0xF5..=0xFF) {
        "invalid start byte"
    } else {
        "invalid continuation byte"
    };
    if length <= 1 {
        format!("'utf-8' codec can't decode byte {lead:#04x} in position {start}: {reason}")
    } else {
        format!(
            "'utf-8' codec can't decode bytes in position {start}-{}: {reason}",
            start + length - 1
        )
    }
}

/// The exception text for BODY; `None` when Python's reader would have taken it (serde_json alone refused it).
pub fn message(body: &[u8]) -> Option<String> {
    let text = match std::str::from_utf8(body) {
        Ok(text) => text,
        Err(failure) => return Some(decode_error(body, failure)),
    };
    let walk = Walk {
        text: text.chars().collect(),
        depth: std::cell::Cell::new(0),
    };
    let Fault(what, position) = walk.document().err()?;
    if what == TOO_DEEP {
        return None;
    }
    let before = &walk.text[..position.min(walk.text.len())];
    let line = before.iter().filter(|c| **c == '\n').count() + 1;
    let column = match before.iter().rposition(|c| *c == '\n') {
        Some(newline) => position - newline,
        None => position + 1,
    };
    Some(format!(
        "{what}: line {line} column {column} (char {position})"
    ))
}

#[cfg(test)]
mod tests {
    use super::message;

    #[test]
    fn the_texts_of_python_json() {
        for (body, text) in [
            ("", "Expecting value: line 1 column 1 (char 0)"),
            (
                "{nope",
                "Expecting property name enclosed in double quotes: line 1 column 2 (char 1)",
            ),
            (
                "{\"a\" 1}",
                "Expecting ':' delimiter: line 1 column 6 (char 5)",
            ),
            (
                "{\"a\":1 2}",
                "Expecting ',' delimiter: line 1 column 8 (char 7)",
            ),
            (
                "{\"a\":1,}",
                "Illegal trailing comma before end of object: line 1 column 7 (char 6)",
            ),
            (
                "[1,]",
                "Illegal trailing comma before end of array: line 1 column 3 (char 2)",
            ),
            ("{} x", "Extra data: line 1 column 4 (char 3)"),
            (
                "\"abc",
                "Unterminated string starting at: line 1 column 1 (char 0)",
            ),
            ("\"\\q\"", "Invalid \\escape: line 1 column 2 (char 1)"),
        ] {
            assert_eq!(message(body.as_bytes()).as_deref(), Some(text), "{body}");
        }
        assert_eq!(message(b"{}"), None);
        assert_eq!(message(b"NaN"), None);
    }

    #[test]
    fn deep_nesting_is_refused_without_exhausting_the_stack() {
        // Run on a small stack: the walk must stop at its depth limit, not recurse once per bracket.
        let worded = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let deep = "[".repeat(200_000);
                let valid_but_deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
                (message(deep.as_bytes()), message(valid_but_deep.as_bytes()))
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(worded, (None, None));
        // Within the limit the walk still words the fault.
        let shallow = format!("{}x", "[".repeat(200));
        assert_eq!(
            message(shallow.as_bytes()).as_deref(),
            Some("Expecting value: line 1 column 201 (char 200)")
        );
    }

    #[test]
    fn invalid_utf8_is_worded_like_the_codec() {
        assert_eq!(
            message(b"\xff").as_deref(),
            Some("'utf-8' codec can't decode byte 0xff in position 0: invalid start byte")
        );
        assert_eq!(
            message(b"a\xe2\x82").as_deref(),
            Some("'utf-8' codec can't decode bytes in position 1-2: unexpected end of data")
        );
    }
}
