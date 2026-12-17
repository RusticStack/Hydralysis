//! The PackedFormat binary document codec: the encoding of `.sla` language specifications and of the
//! decompiler wire protocol, exactly as `marshal.hh` (`PackedEncode`/`PackedDecode`) documents it.
//!
//! Every encoded byte is non-zero. Record headers carry their kind in the top two bits:
//!
//! - `01xiiiii` element start, `10xiiiii` element end, `11xiiiii` attribute start
//! - `x` set extends the id by seven bits in a `1iiiiiii` follow-on byte
//!
//! An attribute header is followed by a type byte `ttttllll` (type in the high nibble, length code in the
//! low). Integers encode big-endian in 7-bit groups, one `1iiiiiii` byte per group, the length code counting
//! the bytes; a zero length code is the value zero with no bytes at all. Strings encode their byte length as
//! such an integer, then the UTF-8 bytes themselves.

use std::fmt;

const HEADER_MASK: u8 = 0xc0;
const ELEMENT_START: u8 = 0x40;
const ELEMENT_END: u8 = 0x80;
const ATTRIBUTE: u8 = 0xc0;
const HEADER_EXTEND: u8 = 0x20;
const ELEMENTID_MASK: u8 = 0x1f;
const RAWDATA_MASK: u8 = 0x7f;
const RAWDATA_MARKER: u8 = 0x80;
const LENGTHCODE_MASK: u8 = 0x0f;

const TYPE_BOOLEAN: u8 = 1;
const TYPE_SIGNED_POSITIVE: u8 = 2;
const TYPE_SIGNED_NEGATIVE: u8 = 3;
const TYPE_UNSIGNED: u8 = 4;
const TYPE_ADDRESSSPACE: u8 = 5;
const TYPE_SPECIALSPACE: u8 = 6;
const TYPE_STRING: u8 = 7;

/// The special-space codes of type 6 attributes (`SPECIALSPACE_*` in the C++).
pub mod special_space {
    pub const STACK: u64 = 0;
    pub const JOIN: u64 = 1;
    pub const FSPEC: u64 = 2;
    pub const IOP: u64 = 3;
    pub const SPACEBASE: u64 = 4;
}

/// A codec failure: truncated input, a zero byte where the format forbids them, or a malformed record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedError(pub String);

impl fmt::Display for PackedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PackedError {}

/// The typed payload of one attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue {
    Bool(bool),
    /// Signed integers encode negated for negatives; the sign is already applied here.
    Signed(i64),
    Unsigned(u64),
    /// A basic address space referenced by its integer index in the space manager.
    SpaceIndex(u64),
    /// A special space (`special_space` codes).
    SpecialSpace(u64),
    String(String),
}

/// A parsed element: id, attributes in stream order, children in stream order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    pub id: u32,
    pub attributes: Vec<(u32, AttrValue)>,
    pub children: Vec<Element>,
}

impl Element {
    /// The first attribute with this id, if any.
    pub fn attribute(&self, id: u32) -> Option<&AttrValue> {
        self.attributes
            .iter()
            .find(|(a, _)| *a == id)
            .map(|(_, v)| v)
    }

    /// The attribute as a string, when it is one.
    pub fn attribute_string(&self, id: u32) -> Option<&str> {
        match self.attribute(id) {
            Some(AttrValue::String(s)) => Some(s),
            _ => None,
        }
    }

    /// The attribute as an unsigned integer, when it is one (signed positives coerce).
    pub fn attribute_integer(&self, id: u32) -> Option<u64> {
        match self.attribute(id) {
            Some(AttrValue::Unsigned(v)) => Some(*v),
            Some(AttrValue::Signed(v)) if *v >= 0 => Some(*v as u64),
            Some(AttrValue::SpaceIndex(v)) => Some(*v),
            _ => None,
        }
    }

    /// Children with this element id.
    pub fn children_named(&self, id: u32) -> impl Iterator<Item = &Element> {
        self.children.iter().filter(move |c| c.id == id)
    }
}

/// A decoder over a complete in-memory document.
pub struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Consumed bytes so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    fn byte(&mut self) -> Result<u8, PackedError> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PackedError("unexpected end of packed stream".into()))?;
        if b == 0 {
            return Err(PackedError(format!(
                "zero byte in packed stream at {}",
                self.pos
            )));
        }
        self.pos += 1;
        Ok(b)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// A record header: the record kind in the top bits plus the (possibly extended) id.
    fn header(&mut self) -> Result<(u8, u32), PackedError> {
        let first = self.byte()?;
        let kind = first & HEADER_MASK;
        let mut id = (first & ELEMENTID_MASK) as u32;
        if first & HEADER_EXTEND != 0 {
            let ext = self.byte()?;
            if ext & RAWDATA_MARKER == 0 {
                return Err(PackedError(
                    "id extension byte misses its marker bit".into(),
                ));
            }
            id = (id << 7) | ((ext & RAWDATA_MASK) as u32);
        }
        Ok((kind, id))
    }

    /// An encoded integer of `len` follow-on bytes, big-endian 7-bit groups.
    fn integer(&mut self, len: usize) -> Result<u64, PackedError> {
        let mut value = 0u64;
        for _ in 0..len {
            let b = self.byte()?;
            if b & RAWDATA_MARKER == 0 {
                return Err(PackedError("integer byte misses its marker bit".into()));
            }
            value = (value << 7) | ((b & RAWDATA_MASK) as u64);
        }
        Ok(value)
    }

    /// Read one attribute's type byte and payload, after its header.
    fn attribute_value(&mut self) -> Result<AttrValue, PackedError> {
        let type_byte = self.byte()?;
        let ty = type_byte >> 4;
        let len = (type_byte & LENGTHCODE_MASK) as usize;
        match ty {
            TYPE_BOOLEAN => Ok(AttrValue::Bool(len != 0)),
            TYPE_SIGNED_POSITIVE => Ok(AttrValue::Signed(self.integer(len)? as i64)),
            TYPE_SIGNED_NEGATIVE => Ok(AttrValue::Signed(-(self.integer(len)? as i64))),
            TYPE_UNSIGNED | TYPE_ADDRESSSPACE => {
                let v = self.integer(len)?;
                Ok(if ty == TYPE_UNSIGNED {
                    AttrValue::Unsigned(v)
                } else {
                    AttrValue::SpaceIndex(v)
                })
            }
            TYPE_SPECIALSPACE => Ok(AttrValue::SpecialSpace(len as u64)),
            TYPE_STRING => {
                let strlen = self.integer(len)? as usize;
                let end = self
                    .pos
                    .checked_add(strlen)
                    .ok_or_else(|| PackedError("string length overflow".into()))?;
                if end > self.bytes.len() {
                    return Err(PackedError("string runs past the end of the stream".into()));
                }
                let raw = &self.bytes[self.pos..end];
                self.pos = end;
                let text = std::str::from_utf8(raw)
                    .map_err(|_| PackedError("string is not valid UTF-8".into()))?;
                Ok(AttrValue::String(text.to_owned()))
            }
            other => Err(PackedError(format!("unknown attribute type code {other}"))),
        }
    }

    /// Parse one complete element (its attributes and nested children). The cursor must sit at an
    /// element-start header; afterwards it sits just past the matching element end.
    pub fn element(&mut self) -> Result<Element, PackedError> {
        let (kind, id) = self.header()?;
        if kind != ELEMENT_START {
            return Err(PackedError(format!(
                "expected an element start, found record kind 0x{kind:02x}"
            )));
        }
        let mut attributes = Vec::new();
        let mut children = Vec::new();
        loop {
            let Some(next) = self.peek() else {
                return Err(PackedError("stream ends inside an element".into()));
            };
            match next & HEADER_MASK {
                ATTRIBUTE => {
                    let (_, aid) = self.header()?;
                    let value = self.attribute_value()?;
                    attributes.push((aid, value));
                }
                ELEMENT_START => {
                    children.push(self.element()?);
                }
                ELEMENT_END => {
                    let (_, end_id) = self.header()?;
                    if end_id != id {
                        return Err(PackedError(format!(
                            "element {id} closed by end record for {end_id}"
                        )));
                    }
                    return Ok(Element {
                        id,
                        attributes,
                        children,
                    });
                }
                other => {
                    return Err(PackedError(format!(
                        "unknown record kind 0x{other:02x} inside element"
                    )));
                }
            }
        }
    }

    /// Every top-level element of the document, in order.
    pub fn document(&mut self) -> Result<Vec<Element>, PackedError> {
        let mut out = Vec::new();
        while self.peek().is_some() {
            out.push(self.element()?);
        }
        Ok(out)
    }
}

/// An encoder accumulating the format into a byte vector.
pub struct Encoder {
    out: Vec<u8>,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    pub fn new() -> Self {
        Self { out: Vec::new() }
    }

    /// The encoded bytes accumulated so far.
    pub fn bytes(&self) -> &[u8] {
        &self.out
    }

    /// Finish and take the encoded bytes.
    pub fn finish(self) -> Vec<u8> {
        self.out
    }

    fn header(&mut self, kind: u8, id: u32) {
        if id < 0x20 {
            self.out.push(kind | id as u8);
        } else {
            // The header carries id bits 7-11, the follow-on byte bits 0-6 (`PackedDecode`: the five
            // header bits shift up by seven and the extension or-s into the low end). Ids beyond 12
            // bits are not used by either protocol consumer.
            let high = ((id >> 7) & 0x1f) as u8;
            let low = (id & 0x7f) as u8;
            self.out.push(kind | HEADER_EXTEND | high);
            self.out.push(RAWDATA_MARKER | low);
        }
    }

    /// Encode `value` as minimal big-endian 7-bit groups appended to the output; the group count.
    fn integer(&mut self, mut value: u64) -> usize {
        if value == 0 {
            return 0;
        }
        let mut groups = [0u8; 10];
        let mut n = 0;
        while value != 0 {
            groups[9 - n] = (value & 0x7f) as u8;
            value >>= 7;
            n += 1;
        }
        for i in 0..n {
            self.out.push(RAWDATA_MARKER | groups[10 - n + i]);
        }
        n
    }

    /// Open an element; each call must be balanced by [`Encoder::close_element`] with the same id.
    pub fn open_element(&mut self, id: u32) {
        self.header(ELEMENT_START, id);
    }

    pub fn close_element(&mut self, id: u32) {
        self.header(ELEMENT_END, id);
    }

    /// Write the attribute typed per its [`AttrValue`]; integer payloads size their length code exactly.
    pub fn attribute(&mut self, id: u32, value: &AttrValue) {
        match value {
            AttrValue::Bool(b) => {
                self.header(ATTRIBUTE, id);
                self.out.push((TYPE_BOOLEAN << 4) | u8::from(*b));
            }
            &AttrValue::Signed(v) if v >= 0 => {
                self.header(ATTRIBUTE, id);
                let mut scratch = Encoder::new();
                let len = scratch.integer(v as u64);
                self.out.push((TYPE_SIGNED_POSITIVE << 4) | (len as u8));
                self.out.extend_from_slice(scratch.bytes());
            }
            &AttrValue::Signed(v) => {
                self.header(ATTRIBUTE, id);
                let mut scratch = Encoder::new();
                let len = scratch.integer((-v) as u64);
                self.out.push((TYPE_SIGNED_NEGATIVE << 4) | (len as u8));
                self.out.extend_from_slice(scratch.bytes());
            }
            &AttrValue::Unsigned(v) => {
                self.header(ATTRIBUTE, id);
                let mut scratch = Encoder::new();
                let len = scratch.integer(v);
                self.out.push((TYPE_UNSIGNED << 4) | (len as u8));
                self.out.extend_from_slice(scratch.bytes());
            }
            &AttrValue::SpaceIndex(v) => {
                self.header(ATTRIBUTE, id);
                let mut scratch = Encoder::new();
                let len = scratch.integer(v);
                self.out.push((TYPE_ADDRESSSPACE << 4) | (len as u8));
                self.out.extend_from_slice(scratch.bytes());
            }
            &AttrValue::SpecialSpace(code) => {
                self.header(ATTRIBUTE, id);
                self.out.push((TYPE_SPECIALSPACE << 4) | (code as u8));
            }
            AttrValue::String(s) => {
                self.header(ATTRIBUTE, id);
                let mut scratch = Encoder::new();
                let len = scratch.integer(s.len() as u64);
                self.out.push((TYPE_STRING << 4) | (len as u8));
                self.out.extend_from_slice(scratch.bytes());
                self.out.extend_from_slice(s.as_bytes());
            }
        }
    }

    /// Convenience: write a complete simple element with attributes and no children.
    pub fn simple_element(&mut self, id: u32, attributes: &[(u32, AttrValue)]) {
        self.open_element(id);
        for (aid, v) in attributes {
            self.attribute(*aid, v);
        }
        self.close_element(id);
    }
}

/// A `.sla` file: `sla` magic, one format-version byte, then zlib-compressed PackedFormat.
/// Returns (format_version, decompressed document bytes).
#[cfg(feature = "sla")]
pub fn decode_sla_file(bytes: &[u8]) -> Result<(u8, Vec<u8>), PackedError> {
    if bytes.len() < 5 || bytes[..3] != *b"sla" {
        return Err(PackedError("not a .sla file (missing magic)".into()));
    }
    let version = bytes[3];
    let inflated = miniz_oxide::inflate::decompress_to_vec_zlib(&bytes[4..])
        .map_err(|e| PackedError(format!("sla zlib stream does not inflate: {e:?}")))?;
    Ok((version, inflated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_roundtrip_big_endian_seven_bit_groups() {
        for value in [0u64, 1, 0x7f, 0x80, 0x4000, 0xffff_ffff, u64::MAX >> 1] {
            let mut enc = Encoder::new();
            enc.attribute(7, &AttrValue::Unsigned(value));
            let bytes = enc.finish();
            let mut dec = Decoder::new(&bytes);
            let (kind, id) = dec.header().unwrap();
            assert_eq!((kind, id), (ATTRIBUTE, 7));
            assert_eq!(dec.attribute_value().unwrap(), AttrValue::Unsigned(value));
        }
    }

    #[test]
    fn element_nesting_and_attributes_roundtrip() {
        let mut enc = Encoder::new();
        enc.open_element(3);
        enc.attribute(1, &AttrValue::String("hello".into()));
        enc.attribute(2, &AttrValue::Signed(-42));
        enc.attribute(3, &AttrValue::Bool(true));
        enc.attribute(4, &AttrValue::SpecialSpace(2));
        enc.open_element(300); // extended id
        enc.close_element(300);
        enc.close_element(3);
        let bytes = enc.finish();
        assert!(bytes.iter().all(|b| *b != 0), "no zero bytes anywhere");

        let mut dec = Decoder::new(&bytes);
        let root = dec.element().unwrap();
        assert_eq!(root.id, 3);
        assert_eq!(root.attribute_string(1), Some("hello"));
        assert_eq!(root.attribute(2), Some(&AttrValue::Signed(-42)));
        assert_eq!(root.attribute(3), Some(&AttrValue::Bool(true)));
        assert_eq!(root.attribute(4), Some(&AttrValue::SpecialSpace(2)));
        assert_eq!(root.children.len(), 1);
        assert_eq!(root.children[0].id, 300);
    }

    #[test]
    fn extended_ids_encode_in_two_bytes() {
        let mut enc = Encoder::new();
        enc.open_element(0x21); // needs the extension byte
        enc.close_element(0x21);
        let bytes = enc.finish();
        assert_eq!(bytes[0], ELEMENT_START | HEADER_EXTEND);
        assert_eq!(bytes[1], RAWDATA_MARKER | 0x21);
        let mut dec = Decoder::new(&bytes);
        assert_eq!(dec.element().unwrap().id, 0x21);
    }

    #[test]
    fn zero_bytes_and_truncation_error_out() {
        assert!(Decoder::new(&[0x40, 0x00]).element().is_err());
        assert!(Decoder::new(&[ELEMENT_START | 1]).element().is_err());
    }
}

pub mod framing;
pub mod ids;
