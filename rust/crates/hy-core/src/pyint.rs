//! Python's `int(text)` (base 10) on text: the literal it accepts, Unicode digits and whitespace included.
//!
//! `int()` strips the characters `str.isspace` names, takes one sign, then digits with single underscores between them, and
//! every character with a Unicode decimal value (`unicodedata.decimal`, general category Nd) counts as that digit: `int("٣")`
//! is 3. [`literal`] gives the ASCII spelling of what Python reads, so a caller parses it into the width it needs.

/// The first code point of every run of ten decimal digits (`unicodedata.decimal(c) == 0`), Unicode 17.0 as Python 3.15 has it.
/// Each run is contiguous: `zero + n` is the digit n.
const ZEROS: [u32; 77] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66, 0xDE6, 0xE50, 0xED0, 0xF20, 0x1040, 0x1090,
    0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0,
    0xFF10, 0x104A0, 0x10D30, 0x10D40, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0, 0x11650, 0x116C0, 0x116D0, 0x116DA,
    0x11730, 0x118E0, 0x11950, 0x11BF0, 0x11C50, 0x11D50, 0x11DA0, 0x11DE0, 0x11F50, 0x16130, 0x16A60, 0x16AC0, 0x16B50, 0x16D70, 0x1CCF0,
    0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E5F1, 0x1E950, 0x1FBF0,
];

/// `unicodedata.decimal(c)`: the digit value of a decimal digit of any script.
#[must_use]
pub fn decimal_value(c: char) -> Option<u32> {
    let code = u32::from(c);
    let at = ZEROS.partition_point(|zero| *zero <= code);
    let zero = *ZEROS.get(at.checked_sub(1)?)?;
    (code - zero < 10).then_some(code - zero)
}

/// The characters `str.isdigit` accepts beyond the decimal digits (Numeric_Type=Digit: superscripts, circled digits, ...),
/// as inclusive ranges, Unicode 17.0. `int()` refuses every one of them.
const DIGIT_ONLY: [(u32, u32); 20] = [
    (0xB2, 0xB3),
    (0xB9, 0xB9),
    (0x1369, 0x1371),
    (0x19DA, 0x19DA),
    (0x2070, 0x2070),
    (0x2074, 0x2079),
    (0x2080, 0x2089),
    (0x2460, 0x2468),
    (0x2474, 0x247C),
    (0x2488, 0x2490),
    (0x24EA, 0x24EA),
    (0x24F5, 0x24FD),
    (0x24FF, 0x24FF),
    (0x2776, 0x277E),
    (0x2780, 0x2788),
    (0x278A, 0x2792),
    (0x10A40, 0x10A43),
    (0x10E60, 0x10E68),
    (0x11052, 0x1105A),
    (0x1F100, 0x1F10A),
];

/// `c.isdigit()` in Python: a decimal digit of any script, or one of [`DIGIT_ONLY`].
#[must_use]
pub fn is_digit(c: char) -> bool {
    let code = u32::from(c);
    decimal_value(c).is_some() || DIGIT_ONLY.iter().any(|(low, high)| (*low..=*high).contains(&code))
}

/// `text.isdigit()` in Python (false for the empty text).
#[must_use]
pub fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.chars().all(is_digit)
}

/// `c.isspace()` in Python: the whitespace `str.strip()` and `int()` remove.
#[must_use]
pub fn is_space(c: char) -> bool {
    matches!(
        u32::from(c),
        0x09..=0x0D | 0x1C..=0x20 | 0x85 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
    )
}

/// `text.strip()` in Python.
#[must_use]
pub fn strip(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// What CPython parses a number's text as (`_PyUnicode_TransformDecimalAndSpaceToASCII`): ASCII kept, other whitespace a
/// space, a decimal digit of any script its ASCII digit; at the first other character, `?` and nothing after (the parse
/// then fails). `int()`, `int(text, 0)` and `float()` read this text, skipping only the ASCII whitespace of [`ascii_space`].
#[must_use]
pub fn to_ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if u32::from(c) < 127 {
            out.push(c);
        } else if is_space(c) {
            out.push(' ');
        } else if let Some(digit) = decimal_value(c).and_then(|value| char::from_digit(value, 10)) {
            out.push(digit);
        } else {
            out.push('?');
            break;
        }
    }
    out
}

/// `Py_ISSPACE`: the ASCII whitespace the number parsers skip (not U+001C..U+001F, which `str.isspace` names).
#[must_use]
pub fn ascii_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

/// The literal `int(text)` reads, spelled in ASCII: an optional `-`, then the digits (leading zeros kept, underscores
/// gone). `None` where Python raises `ValueError: invalid literal for int() with base 10`.
#[must_use]
pub fn literal(text: &str) -> Option<String> {
    let ascii = to_ascii(text);
    let body = ascii.trim_matches(ascii_space);
    let (negative, digits) = match body.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, body.strip_prefix('+').unwrap_or(body)),
    };
    let mut out = String::with_capacity(digits.len() + 1);
    if negative {
        out.push('-');
    }
    let mut last_was_digit = false;
    for c in digits.chars() {
        if c == '_' {
            if !last_was_digit {
                return None;
            }
            last_was_digit = false;
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        out.push(c);
        last_was_digit = true;
    }
    last_was_digit.then_some(out)
}

/// `int(text)` as an `i64`: `Err(None)` for an invalid literal, `Err(Some(literal))` for a valid one past 64 bits.
///
/// # Errors
/// As above.
pub fn parse_i64(text: &str) -> Result<i64, Option<String>> {
    let found = literal(text).ok_or(None)?;
    found.parse::<i64>().map_err(|_| Some(found))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_int_literals() {
        assert_eq!(literal("  42\n"), Some("42".into()));
        assert_eq!(literal("+1_000"), Some("1000".into()));
        assert_eq!(literal("-007"), Some("-007".into()));
        assert_eq!(literal("\u{663}"), Some("3".into()));
        assert_eq!(literal("\u{FF11}\u{FF12}"), Some("12".into()));
        assert_eq!(literal("\u{85}5\u{3000}"), Some("5".into()));
        assert_eq!(literal("\u{1C}5"), None);
        assert_eq!(literal("\u{7F}5"), None);
        assert_eq!(to_ascii("0x\u{661}\u{662}"), "0x12");
        assert_eq!(to_ascii("1\u{E9}9"), "1?");
        for bad in ["", "-", "_1", "1_", "1__2", "0x10", "1.0", "+-1", "1 2", "\u{B2}"] {
            assert_eq!(literal(bad), None, "{bad:?}");
        }
        assert_eq!(parse_i64("99999999999999999999"), Err(Some("99999999999999999999".into())));
        assert_eq!(parse_i64("x"), Err(None));
    }

    #[test]
    fn every_run_is_ten_digits() {
        for zero in ZEROS {
            for n in 0..10 {
                assert_eq!(decimal_value(char::from_u32(zero + n).expect("a char")), Some(n));
            }
        }
        assert_eq!(decimal_value('a'), None);
        assert_eq!(decimal_value('\u{65F}'), None);
    }
}
