//! The decompiler pipe framing layer: the 4-byte burst markers of `DecompileProcess` and the
//! hex-letter doubling that keeps string payloads free of zero bytes. This is the raw pipe
//! protocol the host speaks to the decompiler executable; PackedFormat documents travel inside
//! the query/response bursts on top of it.

/// The burst markers, exactly as `DecompileProcess` declares them (4-byte big-endian).
pub mod markers {
    pub const COMMAND_START: [u8; 4] = [0, 0, 1, 2];
    pub const COMMAND_END: [u8; 4] = [0, 0, 1, 3];
    pub const QUERY_RESPONSE_START: [u8; 4] = [0, 0, 1, 8];
    pub const QUERY_RESPONSE_END: [u8; 4] = [0, 0, 1, 9];
    pub const EXCEPTION_START: [u8; 4] = [0, 0, 1, 10];
    pub const EXCEPTION_END: [u8; 4] = [0, 0, 1, 11];
    pub const BYTE_START: [u8; 4] = [0, 0, 1, 12];
    pub const BYTE_END: [u8; 4] = [0, 0, 1, 13];
    pub const STRING_START: [u8; 4] = [0, 0, 1, 14];
    pub const STRING_END: [u8; 4] = [0, 0, 1, 15];
}

/// The wire type codes the host reads while a response streams in (`readResponse` in the Java):
/// a query burst from the decompiler is type 4, the end of the whole response is type 7.
pub const RESPONSE_TYPE_QUERY: u8 = 4;
pub const RESPONSE_TYPE_END: u8 = 7;

/// Hex-letter doubling: every byte becomes two bytes, high nibble then low, each shifted into
/// the letters A-P (`(nibble) + 65`), so the pipe never carries a zero byte.
pub fn hex_doubled(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push((b >> 4) + 65);
        out.push((b & 0xf) + 65);
    }
    out
}

/// The inverse of [`hex_doubled`]; odd input length or non-letter bytes are format errors.
pub fn hex_halved(bytes: &[u8]) -> Result<Vec<u8>, crate::PackedError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(crate::PackedError(
            "hex-letter payload has odd length".into(),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = pair[0].wrapping_sub(65);
        let lo = pair[1].wrapping_sub(65);
        if hi > 15 || lo > 15 {
            return Err(crate::PackedError(
                "hex-letter payload carries a byte outside A-P".into(),
            ));
        }
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// A string payload as it travels on the pipe: string_start, the hex-doubled bytes, string_end.
pub fn string_frame(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2 + 8);
    out.extend_from_slice(&markers::STRING_START);
    out.extend_from_slice(&hex_doubled(text));
    out.extend_from_slice(&markers::STRING_END);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_doubling_roundtrips_and_avoids_zero() {
        for case in [
            &b""[..],
            &[0u8, 1, 255, 0xab][..],
            b"registerProgram".as_slice(),
        ] {
            let doubled = hex_doubled(case);
            assert!(doubled.iter().all(|b| (65..=80).contains(b)));
            assert_eq!(hex_halved(&doubled).unwrap(), case);
        }
    }

    #[test]
    fn hex_doubling_matches_the_java_example() {
        // byte 0x00 -> "AA", byte 0xff -> "PP"
        assert_eq!(hex_doubled(&[0x00, 0xff]), vec![b'A', b'A', b'P', b'P']);
    }

    #[test]
    fn bad_payloads_error() {
        assert!(hex_halved(b"A").is_err());
        assert!(hex_halved(b"AZ").is_err());
    }

    #[test]
    fn string_frame_wraps_with_markers() {
        let frame = string_frame(b"x");
        assert_eq!(&frame[..4], &markers::STRING_START);
        assert_eq!(&frame[frame.len() - 4..], &markers::STRING_END);
    }
}
