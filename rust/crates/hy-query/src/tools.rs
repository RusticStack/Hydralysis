//! PE-side tool bodies: the text-producing methods of `hydralysis.pe.Image`.
//!
//! Every function returns the exact string the Python method returns (header line first), or the
//! `ValueError` text as `PeError::Value`.

use std::fmt::Write as _;

use hy_disasm::Decoder;
use hy_pe::{Image, PeError, Result, Section};

use crate::prologue::{find_pattern, parse_expect};

const LIMIT_MSG: &str = "[limit reached; results may be incomplete]";
const CALLERS_EMPTY: &str =
    "next: this matches direct E8/E9 only; for calls through a pointer or import slot use xrefs, or ghidra_query action=xrefs";
const XREFS_EMPTY: &str =
    "next: this scans executable sections only; ghidra_query action=xrefs gives analysed references, including from data";
const STRINGS_EMPTY: &str = "next: regex is case-sensitive ((?i) ignores case); packed or runtime-built text is not in the file; min_length lowers the 4-character floor";
const NO_PDATA_HINT: &str = "; leaf functions have no pdata row: disasm reads it, ghidra_query action=function gives analysed bounds";

/// The last line of a page with more behind it (`pe.py` `truncated_line`).
fn truncated_line(cursor: i64, limit: i64) -> String {
    format!("{LIMIT_MSG} truncated=true next_cursor={}", cursor + limit)
}

/// The rows of one page out of the `cursor + limit + 1` collected, and whether more follow.
fn page(hits: &[String], cursor: i64, limit: i64) -> (&[String], bool) {
    let start = usize::try_from(cursor).unwrap_or(0).min(hits.len());
    let end = usize::try_from(cursor.saturating_add(limit)).unwrap_or(usize::MAX).min(hits.len());
    (&hits[start..end], hits.len() > end)
}

/// `cursor + limit + 1`, the hits a page needs to know whether more follow.
fn wanted(cursor: i64, limit: i64) -> usize {
    usize::try_from(cursor.saturating_add(limit).saturating_add(1)).unwrap_or(usize::MAX)
}

/// The immediate bytes after the displacement of a rip-relative one-byte opcode (`pe.py` `_RIP_OPCODES`).
fn rip_opcode(byte: u8) -> Option<i64> {
    match byte {
        0x01 | 0x03 | 0x09 | 0x0B | 0x21 | 0x23 | 0x29 | 0x2B | 0x31 | 0x33 | 0x38 | 0x39 | 0x3A | 0x3B | 0x63 | 0x84 | 0x85 | 0x87
        | 0x88 | 0x89 | 0x8A | 0x8B | 0x8D | 0xFE | 0xFF => Some(0),
        0x80 | 0x83 | 0xC6 | 0x6B => Some(1),
        0x69 | 0x81 | 0xC7 => Some(4),
        _ => None,
    }
}

/// (instruction start, immediate bytes) of the rip-relative operand whose modrm byte is at MODRM (`pe.py` `_rip_operand`).
fn rip_operand(raw: &[u8], modrm: usize) -> Option<(usize, i64)> {
    let (mut start, immediate) = if modrm >= 2 && raw[modrm - 2] == 0x0F {
        (modrm - 2, 0)
    } else if modrm >= 1 {
        (modrm - 1, rip_opcode(raw[modrm - 1])?)
    } else {
        return None;
    };
    if start > 0 && (0x40..=0x4F).contains(&raw[start - 1]) {
        start -= 1;
    }
    if start > 0 && matches!(raw[start - 1], 0x66 | 0xF2 | 0xF3) {
        start -= 1;
    }
    Some((start, immediate))
}

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(PeError::Value(msg.into()))
}

/// Python `"%#x" % n` (negative values print as `-0x..`).
pub fn hex(n: i128) -> String {
    if n < 0 { format!("-{:#x}", -n) } else { format!("{n:#x}") }
}

fn decoder(img: &Image) -> Result<Decoder> {
    if img.machine != 0x14C && img.machine != 0x8664 {
        return err(format!("instruction decoding supports x86/x64 only; PE machine is {:#x}", img.machine));
    }
    Decoder::new(img.bits).map_err(|e| PeError::Value(e.to_string()))
}

fn join(lines: Vec<String>) -> String {
    lines.join("\n")
}

/// `_rip_note`: annotate a RIP-relative operand with its target and any string there.
fn rip_note(img: &Image, address: u64, size: usize, op_str: &str) -> String {
    let Some((_, after)) = op_str.split_once("rip") else {
        return String::new();
    };
    let disp_text: String = after.split(']').next().unwrap_or("").chars().filter(|c| *c != ' ').collect();
    let (neg, digits) = match disp_text.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, disp_text.strip_prefix('+').unwrap_or(&disp_text)),
    };
    let digits = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")).unwrap_or(digits);
    let Ok(mut disp) = i128::from_str_radix(digits, 16) else {
        return String::new();
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return String::new();
    }
    if neg {
        disp = -disp;
    }
    let dest = i128::from(address) + size as i128 + disp;
    let text = i64::try_from(dest).ok().and_then(|d| img.string_at(d));
    let mut note = format!("  ; -> rva:{}", hex(dest));
    if let Some(t) = text {
        let _ = write!(note, " \"{t}\"");
    }
    note
}

pub fn disasm(img: &Image, rva: i64, count: i64) -> Result<String> {
    let md = decoder(img)?;
    if count <= 0 {
        return err("instruction count must be positive");
    }
    let want = (count.saturating_mul(16)).min(img.available(rva) as i64);
    let blob = img.read_rva(rva, want)?;
    let mut lines = vec![img.header()];
    let insns = md.decode(blob, rva as u64, count as usize).map_err(|e| PeError::Value(e.to_string()))?;
    if insns.is_empty() {
        lines.push(format!("(no instructions at {})", hex(i128::from(rva))));
        lines.push("next: these bytes do not decode; start on an instruction boundary: strings, xrefs, sigscan and fingerprint detail=functions print them".to_string());
    }
    for i in &insns {
        let note = rip_note(img, i.address, i.size, &i.op_str);
        lines.push(format!("rva:{:#010x}: {} {}{}", i.address, i.mnemonic, i.op_str, note));
    }
    if insns.len() as i64 >= count
        && let Some(last) = insns.last()
    {
        lines.push(format!("[count reached; continue at rva:{:#x}]", last.address + last.size as u64));
    }
    Ok(join(lines))
}

pub fn callers(img: &Image, target: i64, limit: i64, cursor: i64) -> Result<String> {
    decoder(img)?;
    let cap = wanted(cursor, limit);
    let mut hits: Vec<String> = Vec::new();
    'outer: for section in img.executable_sections() {
        let raw = img.section_data(section);
        let mut index = 0usize;
        while index < raw.len() {
            let Some(rel_pos) = raw[index..].iter().position(|&b| b == 0xE8 || b == 0xE9) else {
                break;
            };
            index += rel_pos;
            if index + 5 <= raw.len() {
                let rel = i32::from_le_bytes(raw[index + 1..index + 5].try_into().unwrap());
                let site = i64::from(section.virtual_address) + index as i64;
                let dest = site + 5 + i64::from(rel);
                if dest == target {
                    let kind = if raw[index] == 0xE8 { "E8 call candidate" } else { "E9 jump candidate" };
                    hits.push(format!("rva:{} {kind} -> rva:{}", hex(site.into()), hex(dest.into())));
                    if hits.len() >= cap {
                        break 'outer;
                    }
                }
            }
            index += 1;
        }
    }
    let (rows, more) = page(&hits, cursor, limit);
    let mut lines = vec![
        img.header(),
        format!("{} byte candidate(s) -> {}; instruction boundaries unverified; limit {}", rows.len(), hex(target.into()), limit),
    ];
    lines.extend(rows.iter().cloned());
    if more {
        lines.push(truncated_line(cursor, limit));
    } else if hits.is_empty() {
        lines.push(CALLERS_EMPTY.to_string());
    }
    Ok(join(lines))
}

pub fn xrefs(img: &Image, target: i64, limit: i64, cursor: i64) -> Result<String> {
    if img.bits == 32 {
        return xrefs_abs(img, target, limit, cursor);
    }
    let cap = wanted(cursor, limit);
    let mut hits: Vec<String> = Vec::new();
    'outer: for section in img.sections.iter().filter(|s| s.is_executable()) {
        let raw = img.section_data(section);
        let base = i64::from(section.virtual_address);
        for modrm in 0..raw.len().saturating_sub(4) {
            if raw[modrm] & 0xC7 != 0x05 {
                continue;
            }
            let Some((start, immediate)) = rip_operand(raw, modrm) else {
                continue;
            };
            let disp = i32::from_le_bytes(raw[modrm + 1..modrm + 5].try_into().unwrap());
            let dest = base + modrm as i64 + 5 + immediate + i64::from(disp);
            if dest == target {
                hits.push(format!("rva:{} -> rva:{}", hex((base + start as i64).into()), hex(dest.into())));
                if hits.len() >= cap {
                    break 'outer;
                }
            }
        }
    }
    let text = img.string_at(target).unwrap_or_default();
    let (rows, more) = page(&hits, cursor, limit);
    let mut lines = vec![
        img.header(),
        format!(
            "{} RIP-relative byte candidate(s) -> {} {}; instruction boundaries unverified; limit {}",
            rows.len(),
            hex(target.into()),
            text,
            limit
        ),
    ];
    lines.extend(rows.iter().cloned());
    if more {
        lines.push(truncated_line(cursor, limit));
    } else if hits.is_empty() {
        lines.push(XREFS_EMPTY.to_string());
    }
    Ok(join(lines))
}

fn xrefs_abs(img: &Image, target: i64, limit: i64, cursor: i64) -> Result<String> {
    let abs = img.base as i128 + i128::from(target);
    let Ok(abs) = u32::try_from(abs) else {
        return Err(PeError::Overflow(if abs < 0 { "can't convert negative int to unsigned" } else { "int too big to convert" }.into()));
    };
    let needle = abs.to_le_bytes();
    let finder = memchr::memmem::Finder::new(&needle);
    let cap = wanted(cursor, limit);
    let mut hits: Vec<String> = Vec::new();
    for section in img.sections.iter().filter(|s| s.is_executable()) {
        let raw = img.section_data(section);
        let mut start = 0usize;
        while hits.len() < cap {
            let Some(found) = raw.get(start..).and_then(|w| finder.find(w)).map(|f| f + start) else {
                break;
            };
            hits.push(format!("rva:{} -> rva:{}", hex((i64::from(section.virtual_address) + found as i64).into()), hex(target.into())));
            start = found + 1;
        }
    }
    let (rows, more) = page(&hits, cursor, limit);
    let mut lines = vec![
        img.header(),
        format!("{} absolute byte candidate(s) -> {}; instruction boundaries unverified; limit {}", rows.len(), hex(target.into()), limit),
    ];
    lines.extend(rows.iter().cloned());
    if more {
        lines.push(truncated_line(cursor, limit));
    } else if hits.is_empty() {
        lines.push(XREFS_EMPTY.to_string());
    }
    Ok(join(lines))
}

fn printable(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

/// ASCII runs of at least MINIMUM printable bytes (regex `[\x20-\x7e]{N,}`), as `(start, end)`.
fn ascii_runs(raw: &[u8], minimum: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        if printable(raw[i]) {
            let s = i;
            while i < raw.len() && printable(raw[i]) {
                i += 1;
            }
            if i - s >= minimum {
                out.push((s, i));
            }
        } else {
            i += 1;
        }
    }
    out
}

/// UTF-16LE ASCII runs (regex `(?:[\x20-\x7e]\x00){N,}`), unaligned, leftmost non-overlapping.
fn wide_runs(raw: &[u8], minimum: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < raw.len() {
        let mut k = 0;
        while i + 2 * k + 1 < raw.len() && printable(raw[i + 2 * k]) && raw[i + 2 * k + 1] == 0 {
            k += 1;
        }
        if k >= minimum {
            out.push((i, i + 2 * k));
            i += 2 * k;
        } else {
            i += 1;
        }
    }
    out
}

pub fn find_strings(img: &Image, pattern: &str, limit: i64, cursor: i64, min_length: i64) -> Result<String> {
    let regex = crate::pyre::PyRegex::compile(pattern, crate::pyre::Case::Sensitive).map_err(|e| PeError::Value(e.to_string()))?;
    let minimum = usize::try_from(min_length).unwrap_or(4);
    let mut lines = vec![img.header()];
    let mut seen = 0i64;
    // data sections first, so the default page is not filled by byte runs in code that merely look printable
    let mut ordered: Vec<&Section> = img.sections.iter().collect();
    ordered.sort_by_key(|section| section.is_executable());
    for section in ordered {
        let raw = img.section_data(section);
        for encoding in ["ascii", "utf-16le"] {
            let runs = if encoding == "ascii" { ascii_runs(raw, minimum) } else { wide_runs(raw, minimum) };
            for (s, e) in runs {
                let text: String = if encoding == "ascii" {
                    String::from_utf8_lossy(&raw[s..e]).into_owned()
                } else {
                    raw[s..e].iter().step_by(2).map(|&b| b as char).collect()
                };
                if !regex.is_match(&text) {
                    continue;
                }
                seen += 1;
                if seen <= cursor {
                    continue;
                }
                if seen > cursor + limit {
                    lines.push(truncated_line(cursor, limit));
                    return Ok(join(lines));
                }
                let rva = i64::from(section.virtual_address) + s as i64;
                let chars = text.chars().count();
                let clipped = if chars > 512 { format!("{} [text truncated]", text.chars().take(512).collect::<String>()) } else { text };
                lines.push(format!("rva:{rva:#x} {encoding} {clipped}"));
            }
        }
    }
    if seen <= cursor {
        lines.push(if cursor == 0 { "(no match)" } else { "(no more matches)" }.to_string());
        if cursor == 0 {
            lines.push(STRINGS_EMPTY.to_string());
        }
    }
    Ok(join(lines))
}

fn marks(s: &Section) -> String {
    let mut m = String::new();
    if s.characteristics & 0x2000_0000 != 0 {
        m.push('x');
    }
    if s.characteristics & 0x4000_0000 != 0 {
        m.push('r');
    }
    if s.characteristics & 0x8000_0000 != 0 {
        m.push('w');
    }
    m
}

pub fn sections_text(img: &Image) -> String {
    let mut lines = vec![img.header(), format!("bits {}", img.bits)];
    for s in &img.sections {
        lines.push(format!(
            "{:<8} rva={:#x} vsize={:#x} raw={:#x} {}",
            s.name,
            s.virtual_address,
            s.virtual_size,
            s.size_of_raw_data,
            marks(s)
        ));
    }
    join(lines)
}

/// `re.compile(pattern, re.I) if pattern else None`.
fn insensitive(pattern: &str) -> Result<Option<crate::pyre::PyRegex>> {
    if pattern.is_empty() {
        return Ok(None);
    }
    crate::pyre::PyRegex::compile(pattern, crate::pyre::Case::Insensitive).map(Some).map_err(|e| PeError::Value(e.to_string()))
}

pub fn imports_text(img: &Image, limit: i64, pattern: &str, cursor: i64) -> Result<String> {
    let wanted = insensitive(pattern)?;
    let mut lines = vec![img.header()];
    let mut seen = 0i64;
    for imp in img.imports() {
        let label = match &imp.name {
            Some(n) => n.clone(),
            None => format!("ord:{}", imp.ordinal.unwrap_or(0)),
        };
        if let Some(re) = &wanted
            && !re.is_match(&format!("{} {}", imp.dll, label))
        {
            continue;
        }
        seen += 1;
        if seen <= cursor {
            continue;
        }
        if seen > cursor + limit {
            lines.push(truncated_line(cursor, limit));
            return Ok(join(lines));
        }
        lines.push(format!("rva:{:#x} {} {}", imp.slot_rva, imp.dll, label));
    }
    if seen <= cursor {
        lines.push(if pattern.is_empty() { "(no imports)".to_string() } else { format!("(no imports match {pattern})") });
    }
    Ok(join(lines))
}

pub fn exports_text(img: &Image, limit: i64, cursor: i64, pattern: &str) -> Result<String> {
    let wanted = insensitive(pattern)?;
    let mut lines = vec![img.header()];
    let mut seen = 0i64;
    for item in img.exports() {
        let name = item.name.unwrap_or_else(|| format!("ord:{}", item.ordinal));
        if let Some(re) = &wanted
            && !re.is_match(&name)
        {
            continue;
        }
        seen += 1;
        if seen <= cursor {
            continue;
        }
        if seen > cursor + limit {
            lines.push(truncated_line(cursor, limit));
            return Ok(join(lines));
        }
        lines.push(format!("rva:{:#x} {}", item.address, name));
    }
    if seen <= cursor {
        lines.push(if pattern.is_empty() { "(no exports)".to_string() } else { format!("(no exports match {pattern})") });
    }
    Ok(join(lines))
}

/// Every x64 pdata function, in address order: bounds without an engine (`pe.py` `functions_text`).
pub fn functions_text(img: &Image, limit: i64, cursor: i64) -> Result<String> {
    if img.machine != 0x8664 || !img.has_exception_directory() {
        return err("this exe has no exception directory; function bounds need pdata");
    }
    let (dir_rva, dir_size) = img.data_directory(3);
    let blob = img.read_rva(i64::from(dir_rva), i64::from(dir_size))?;
    let count = (blob.len() / 12) as i64;
    let mut lines = vec![img.header(), format!("{count} pdata function(s); leaf functions have no row; limit {limit}")];
    for index in cursor..count.min(cursor + limit) {
        let (begin, end, _) = Image::runtime_function(blob, index as usize);
        lines.push(format!("rva:{begin:#x}-{end:#x} size {:#x}", i128::from(end) - i128::from(begin)));
    }
    if count > cursor + limit {
        lines.push(truncated_line(cursor, limit));
    }
    Ok(join(lines))
}

pub fn sigscan(img: &Image, pattern: &str, limit: i64, cursor: i64) -> Result<String> {
    let expect = parse_expect(pattern)?;
    let cap = wanted(cursor, limit);
    let mut hits: Vec<String> = Vec::new();
    for section in img.executable_sections() {
        let raw = img.section_data(section);
        for offset in find_pattern(raw, &expect, cap - hits.len())? {
            hits.push(format!("rva:{:#x}", i64::from(section.virtual_address) + offset as i64));
            if hits.len() >= cap {
                break;
            }
        }
        if hits.len() >= cap {
            break;
        }
    }
    let (rows, more) = page(&hits, cursor, limit);
    let mut lines = vec![img.header(), format!("{} hit(s) for {}", rows.len(), pattern)];
    lines.extend(rows.iter().cloned());
    if more {
        lines.push(truncated_line(cursor, limit));
    }
    Ok(join(lines))
}

pub fn callees(img: &Image, rva: i64, limit: i64, cursor: i64) -> Result<String> {
    let md = decoder(img)?;
    let bounds = img.function_bounds(rva)?;
    let (begin, end, scope) = match bounds {
        None => (
            rva,
            rva + (0x200usize).min(img.available(rva)) as i64,
            format!(
                "no pdata; linear decode from caller-supplied start {} (unverified), at most 0x200 bytes, stops at int3 padding",
                hex(rva.into())
            ),
        ),
        Some((b, e)) => (i64::from(b), i64::from(e), format!("function {:#x}-{:#x}", b, e)),
    };
    let blob = img.read_rva(begin, (end - begin).max(0))?;
    let cap = wanted(cursor, limit);
    let mut hits: Vec<String> = Vec::new();
    for insn in md.decode(blob, begin as u64, usize::MAX).map_err(|e| PeError::Value(e.to_string()))? {
        if bounds.is_none() && insn.mnemonic == "int3" {
            break;
        }
        if let Some(target) = insn.direct_call {
            hits.push(format!("rva:{:#x} call rva:{}", insn.address, hex(target.into())));
            if hits.len() >= cap {
                break;
            }
        }
    }
    let (rows, more) = page(&hits, cursor, limit);
    let mut lines = vec![
        img.header(),
        scope,
        format!("{} decoded direct call(s); linear decode is not a complete control-flow graph; limit {}", rows.len(), limit),
    ];
    lines.extend(rows.iter().cloned());
    if more {
        lines.push(truncated_line(cursor, limit));
    }
    Ok(join(lines))
}

pub fn function_of(img: &Image, rva: i64) -> Result<String> {
    let found = img.function_bounds(rva)?;
    let mut lines = vec![img.header()];
    let Some((begin, end)) = found else {
        if !img.has_exception_directory() {
            return err("this exe has no exception directory; function bounds need pdata");
        }
        lines.push(format!("no pdata function contains {}{NO_PDATA_HINT}", hex(rva.into())));
        return Ok(join(lines));
    };
    let first = img.read_rva(i64::from(begin), i64::from((end - begin).min(32)))?;
    lines.push(format!("function {:#x}-{:#x} size {:#x}", begin, end, end - begin));
    lines.push(format!("prologue {}", crate::prologue::format_bytes(first)));
    Ok(join(lines))
}

/// A section of a combined answer without the repeated image header and the next-step line of the single tool.
fn body(text: &str) -> String {
    text.lines().filter(|l| !l.starts_with('#') && !l.starts_with("next: ")).collect::<Vec<_>>().join("\n")
}

pub fn inspect(img: &Image, rva: i64) -> Result<String> {
    let first = if img.function_bounds(rva)?.is_some() {
        function_of(img, rva)?
    } else {
        format!(
            "{}\nno pdata function contains rva:{}; use ghidra_query action=function for analysed bounds",
            img.header(),
            hex(rva.into())
        )
    };
    Ok(join(vec![
        first,
        body(&disasm(img, rva, 16)?),
        "--- call candidates ---".to_string(),
        body(&callers(img, rva, 12, 0)?),
        "--- data references ---".to_string(),
        body(&xrefs(img, rva, 12, 0)?),
    ]))
}
