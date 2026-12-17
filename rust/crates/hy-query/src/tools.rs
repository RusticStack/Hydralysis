//! PE-side tool bodies. Every function returns the recorded text byte for byte (image header line first), or a refusal as
//! `PeError::Value`.

use std::fmt::Write as _;
use std::ops::Range;

use hy_disasm::Decoder;
use hy_pe::{Image, PeError, Result, Section};
use rayon::prelude::*;

use crate::prologue::{find_pattern, parse_expect};

const LIMIT_MSG: &str = "[limit reached; results may be incomplete]";
const CALLERS_EMPTY: &str =
    "next: this matches direct E8/E9 only; for calls through a pointer or import slot use xrefs, or ghidra_query action=xrefs";
const XREFS_EMPTY: &str =
    "next: this scans executable sections only; ghidra_query action=xrefs gives analysed references, including from data";
const STRINGS_EMPTY: &str = "next: regex is case-sensitive ((?i) ignores case); packed or runtime-built text is not in the file; min_length lowers the 4-character floor";
const NO_PDATA_HINT: &str = "; leaf functions have no pdata row: disasm reads it, ghidra_query action=function gives analysed bounds";

/// The last line of a page with more behind it.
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

/// What one job of a scan covers; looking for strings takes several times as long per byte.
const CHUNK: usize = 1 << 20;
const STRINGS_CHUNK: usize = 64 << 10;
/// The most chunks read at once: their hits are held until the ones before them are counted.
const MOST_CHUNKS: usize = 256;

/// The hits of one listing in file order: the rows of the page (one more when there are any behind it), and how many were seen.
struct Found<T> {
    cursor: usize,
    wanted: usize,
    seen: usize,
    rows: Vec<T>,
    /// How many chunks the next step of a scan reads at once.
    chunks: usize,
}

impl<T: Send> Found<T> {
    fn new(cursor: i64, limit: i64) -> Self {
        Found { cursor: usize::try_from(cursor).unwrap_or(0), wanted: wanted(cursor, limit), seen: 0, rows: Vec::new(), chunks: 1 }
    }

    fn full(&self) -> bool {
        self.seen >= self.wanted
    }

    fn add(&mut self, part: Vec<T>) {
        let part_len = part.len().min(self.wanted - self.seen);
        self.rows.extend(part.into_iter().take(part_len).skip(self.cursor.saturating_sub(self.seen)));
        self.seen += part_len;
    }

    /// Adds the hits that start in `0..len`. FIND gives those that start in a range, in order, at most as many as it is told;
    /// it may read past the range, and must not depend on where the range starts. The first chunk of the listing is read alone,
    /// then more and more at once: a page that fills early reads little past its last hit, and a small file wakes no thread.
    fn scan(&mut self, len: usize, chunk: usize, find: impl Fn(Range<usize>, usize) -> Vec<T> + Sync) {
        let mut from = 0;
        while from < len && !self.full() {
            let most = self.wanted - self.seen;
            let to = from.saturating_add(chunk.saturating_mul(self.chunks)).min(len);
            if to - from <= chunk {
                self.add(find(from..to, most));
            } else {
                let starts: Vec<usize> = (from..to).step_by(chunk).collect();
                let parts: Vec<Vec<T>> = starts.into_par_iter().map(|start| find(start..(start + chunk).min(to), most)).collect();
                for part in parts {
                    self.add(part);
                }
            }
            from = to;
            self.chunks = (self.chunks * 4).min(MOST_CHUNKS);
        }
    }

    /// The rows of the page, and whether more follow.
    fn page(&self, limit: i64) -> (&[T], bool) {
        (&self.rows[..self.rows.len().min(usize::try_from(limit).unwrap_or(0))], self.full())
    }
}

/// The image header beside WORK's answer. The header digests the whole file, so on a large one the two run at once.
fn with_header<T: Send>(img: &Image, work: impl FnOnce() -> T + Send) -> (String, T) {
    if img.data().len() <= 2 << 20 { (img.header(), work()) } else { rayon::join(|| img.header(), work) }
}

/// The immediate bytes after the displacement of a rip-relative one-byte opcode.
fn rip_opcode(byte: u8) -> Option<i64> {
    match byte {
        0x01 | 0x03 | 0x09 | 0x0B | 0x21 | 0x23 | 0x29 | 0x2B | 0x31 | 0x33 | 0x38 | 0x39 | 0x3A | 0x3B | 0x63 | 0x84 | 0x85 | 0x87
        | 0x88 | 0x89 | 0x8A | 0x8B | 0x8D | 0xFE | 0xFF => Some(0),
        0x80 | 0x83 | 0xC6 | 0x6B => Some(1),
        0x69 | 0x81 | 0xC7 => Some(4),
        _ => None,
    }
}

/// (instruction start, immediate bytes) of the rip-relative operand whose modrm byte is at MODRM.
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

/// Annotate a RIP-relative operand with its target and any string there.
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
    let rows = disasm_text(img, rva, count)?;
    Ok(format!("{}\n{rows}", img.header()))
}

fn disasm_text(img: &Image, rva: i64, count: i64) -> Result<String> {
    let md = decoder(img)?;
    if count <= 0 {
        return err("instruction count must be positive");
    }
    let want = (count.saturating_mul(16)).min(img.available(rva) as i64);
    let blob = img.read_rva(rva, want)?;
    let mut lines = Vec::new();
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

/// The blocks of RANGE that hold every position whose next four bytes are a displacement to the target. GOAL is that
/// displacement if its own first byte were at 0 of RAW; one up to 4 lower has an immediate behind it. The four alignments are
/// each compared as a plain array, which the compiler turns into vector code; the caller checks each position of a block.
fn blocks_reaching(raw: &[u8], range: Range<usize>, goal: u32) -> impl Iterator<Item = Range<usize>> {
    const BLOCK: usize = 2048;
    range.clone().step_by(BLOCK).map(move |start| start..(start + BLOCK).min(range.end)).filter(move |block| {
        (0..4).any(|phase| {
            let first = block.start + 1 + phase;
            let words = raw.get(first..block.end + 4).unwrap_or_default().as_chunks::<4>().0;
            let goal = goal.wrapping_sub(first as u32);
            words
                .iter()
                .zip(0u32..)
                .fold(false, |hit, (word, index)| hit | (goal.wrapping_sub(4 * index).wrapping_sub(u32::from_le_bytes(*word)) <= 4))
        })
    })
}

/// (site, whether it is an E8 call) of each E8/E9 whose target is TARGET.
fn find_callers(img: &Image, target: i64, limit: i64, cursor: i64) -> Found<(i64, bool)> {
    let mut found = Found::new(cursor, limit);
    for section in img.executable_sections() {
        let raw = img.section_data(section);
        let base = i64::from(section.virtual_address);
        let goal = (target as u32).wrapping_sub(section.virtual_address).wrapping_sub(4);
        found.scan(raw.len().saturating_sub(4), CHUNK, |range, most| {
            blocks_reaching(raw, range, goal)
                .flatten()
                .map(|index| (base + index as i64, &raw[index..index + 5]))
                .filter(|(_, at)| at[0] & 0xFE == 0xE8)
                .filter(|(site, at)| site + 5 + i64::from(i32::from_le_bytes([at[1], at[2], at[3], at[4]])) == target)
                .map(|(site, at)| (site, at[0] == 0xE8))
                .take(most)
                .collect()
        });
    }
    found
}

pub fn callers(img: &Image, target: i64, limit: i64, cursor: i64) -> Result<String> {
    decoder(img)?;
    let (header, found) = with_header(img, || find_callers(img, target, limit, cursor));
    Ok(format!("{header}\n{}", callers_text(&found, target, limit, cursor)))
}

fn callers_text(found: &Found<(i64, bool)>, target: i64, limit: i64, cursor: i64) -> String {
    let (rows, more) = found.page(limit);
    let mut lines =
        vec![format!("{} byte candidate(s) -> {}; instruction boundaries unverified; limit {}", rows.len(), hex(target.into()), limit)];
    lines.extend(rows.iter().map(|&(site, call)| {
        let kind = if call { "E8 call candidate" } else { "E9 jump candidate" };
        format!("rva:{} {kind} -> rva:{}", hex(site.into()), hex(target.into()))
    }));
    if more {
        lines.push(truncated_line(cursor, limit));
    } else if found.seen == 0 {
        lines.push(CALLERS_EMPTY.to_string());
    }
    join(lines)
}

/// The instruction starts of the operands that name TARGET: rip-relative ones, or NEEDLE in a 32-bit image.
fn find_xrefs(img: &Image, target: i64, needle: Option<[u8; 4]>, limit: i64, cursor: i64) -> Found<i64> {
    let finder = needle.as_ref().map(memchr::memmem::Finder::new);
    let mut found = Found::new(cursor, limit);
    for section in img.sections.iter().filter(|s| s.is_executable()) {
        let raw = img.section_data(section);
        let base = i64::from(section.virtual_address);
        if let Some(finder) = &finder {
            found.scan(raw.len().saturating_sub(3), CHUNK, |range, most| {
                let (mut hits, mut start) = (Vec::new(), range.start);
                while hits.len() < most
                    && let Some(at) = finder.find(&raw[start..range.end + 3])
                {
                    hits.push(base + (start + at) as i64);
                    start += at + 1;
                }
                hits
            });
        } else {
            let goal = (target as u32).wrapping_sub(section.virtual_address).wrapping_sub(4);
            found.scan(raw.len().saturating_sub(4), CHUNK, |range, most| {
                blocks_reaching(raw, range, goal)
                    .flatten()
                    .filter(|&modrm| raw[modrm] & 0xC7 == 0x05)
                    .filter_map(|modrm| {
                        let at = &raw[modrm..modrm + 5];
                        // what an immediate would have to be: most displacements end here
                        let rest =
                            target.wrapping_sub(base + modrm as i64 + 5 + i64::from(i32::from_le_bytes([at[1], at[2], at[3], at[4]])));
                        if !matches!(rest, 0 | 1 | 4) {
                            return None;
                        }
                        rip_operand(raw, modrm).filter(|&(_, immediate)| immediate == rest).map(|(start, _)| base + start as i64)
                    })
                    .take(most)
                    .collect()
            });
        }
    }
    found
}

/// The VA of TARGET as the code of a 32-bit image holds it; a 64-bit one has none.
fn needle_of(img: &Image, target: i64) -> Result<Option<[u8; 4]>> {
    if img.bits != 32 {
        return Ok(None);
    }
    let abs = img.base as i128 + i128::from(target);
    match u32::try_from(abs) {
        Ok(abs) => Ok(Some(abs.to_le_bytes())),
        Err(_) => Err(PeError::Overflow(if abs < 0 { "can't convert negative int to unsigned" } else { "int too big to convert" }.into())),
    }
}

pub fn xrefs(img: &Image, target: i64, limit: i64, cursor: i64) -> Result<String> {
    let needle = needle_of(img, target)?;
    let (header, found) = with_header(img, || find_xrefs(img, target, needle, limit, cursor));
    Ok(format!("{header}\n{}", xrefs_text(img, &found, target, limit, cursor)))
}

fn xrefs_text(img: &Image, found: &Found<i64>, target: i64, limit: i64, cursor: i64) -> String {
    let (rows, more) = found.page(limit);
    let shown = hex(target.into());
    let mut lines = vec![if img.bits == 32 {
        format!("{} absolute byte candidate(s) -> {shown}; instruction boundaries unverified; limit {limit}", rows.len())
    } else {
        let text = img.string_at(target).unwrap_or_default();
        format!("{} RIP-relative byte candidate(s) -> {shown} {text}; instruction boundaries unverified; limit {limit}", rows.len())
    }];
    lines.extend(rows.iter().map(|&start| format!("rva:{} -> rva:{shown}", hex(start.into()))));
    if more {
        lines.push(truncated_line(cursor, limit));
    } else if found.seen == 0 {
        lines.push(XREFS_EMPTY.to_string());
    }
    join(lines)
}

fn printable(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

/// ASCII runs of at least MINIMUM printable bytes (regex `[\x20-\x7e]{N,}`) that start in RANGE: KEEP gets `(start, end)` of
/// each, until it answers false.
fn ascii_runs(raw: &[u8], minimum: usize, range: Range<usize>, mut keep: impl FnMut(usize, usize) -> bool) {
    let minimum = minimum.clamp(1, raw.len() + 1);
    let mut from = range.start;
    if from > 0 && printable(raw[from - 1]) {
        // the rest of a run that started before the range
        from += raw[from..range.end].iter().take_while(|&&b| printable(b)).count();
    }
    // Every run from `from` on holds its byte `minimum - 1`, so only that one is read until it is printable.
    while from < range.end && from + minimum <= raw.len() {
        let probe = from + minimum - 1;
        let unprintable = raw[from..=probe].iter().rposition(|&b| !printable(b));
        if let Some(at) = unprintable {
            from += at + 1;
            continue;
        }
        let end = probe + raw[probe..].iter().take_while(|&&b| printable(b)).count();
        if !keep(from, end) {
            return;
        }
        from = end + 1;
    }
}

/// UTF-16LE ASCII runs (regex `(?:[\x20-\x7e]\x00){N,}`), unaligned, leftmost non-overlapping, that start in RANGE; KEEP as in
/// [`ascii_runs`]. Two pairs cannot overlap (a byte is printable or 0), so a run is every pair that follows another.
fn wide_runs(raw: &[u8], minimum: usize, range: Range<usize>, mut keep: impl FnMut(usize, usize) -> bool) {
    let minimum = minimum.clamp(1, raw.len() + 1);
    let pair = |at: usize| raw.get(at + 1) == Some(&0) && printable(raw[at]);
    let mut from = range.start;
    // A run of N pairs from `from` on holds the two bytes at `from + 2 * N - 2`, either as a pair or as the halves of two.
    while from < range.end {
        let probe = from + 2 * minimum - 2;
        if probe + 1 >= raw.len() {
            return;
        }
        let mut start = if pair(probe) {
            probe
        } else if probe > 0 && pair(probe - 1) && printable(raw[probe + 1]) {
            probe - 1
        } else {
            from = probe + 1;
            continue;
        };
        let mut end = start + 2;
        while start >= range.start + 2 && pair(start - 2) {
            start -= 2;
        }
        while pair(end) {
            end += 2;
        }
        let whole = start >= range.start && !(start >= 2 && pair(start - 2));
        if whole && start < range.end && end - start >= 2 * minimum && !keep(start, end) {
            return;
        }
        from = end;
    }
}

/// A string in the file: where it starts and ends in its section's raw bytes.
struct Text<'a> {
    section: &'a Section,
    wide: bool,
    start: usize,
    end: usize,
}

/// The characters of the run START..END; a wide one is put together in BUFFER.
fn run_text<'a>(raw: &'a [u8], wide: bool, start: usize, end: usize, buffer: &'a mut String) -> &'a str {
    if !wide {
        return std::str::from_utf8(&raw[start..end]).unwrap_or_default();
    }
    buffer.clear();
    buffer.extend(raw[start..end].iter().step_by(2).map(|&b| b as char));
    buffer
}

pub fn find_strings(img: &Image, pattern: &str, limit: i64, cursor: i64, min_length: i64) -> Result<String> {
    let regex = crate::pyre::PyRegex::compile(pattern, crate::pyre::Case::Sensitive).map_err(|e| PeError::Value(e.to_string()))?;
    let minimum = usize::try_from(min_length).unwrap_or(4);
    // data sections first, so the default page is not filled by byte runs in code that merely look printable
    let mut ordered: Vec<&Section> = img.sections.iter().collect();
    ordered.sort_by_key(|section| section.is_executable());
    let (header, found) = with_header(img, || {
        let mut found = Found::new(cursor, limit);
        for section in ordered {
            let raw = img.section_data(section);
            for wide in [false, true] {
                found.scan(raw.len(), STRINGS_CHUNK, |range, most| {
                    // a clone has its own scratch memory, where threads that share one wait for each other
                    let regex = regex.clone();
                    let (mut hits, mut buffer) = (Vec::new(), String::new());
                    let keep = |start, end| {
                        if regex.is_match(run_text(raw, wide, start, end, &mut buffer)) {
                            hits.push(Text { section, wide, start, end });
                        }
                        hits.len() < most
                    };
                    if wide {
                        wide_runs(raw, minimum, range, keep)
                    } else {
                        ascii_runs(raw, minimum, range, keep)
                    }
                    hits
                });
            }
        }
        found
    });
    let (rows, more) = found.page(limit);
    let mut lines = vec![header];
    let mut buffer = String::new();
    for row in rows {
        let rva = i64::from(row.section.virtual_address) + row.start as i64;
        let encoding = if row.wide { "utf-16le" } else { "ascii" };
        let text = run_text(img.section_data(row.section), row.wide, row.start, row.end, &mut buffer);
        // one byte is one character here
        let (clipped, mark) = if text.len() > 512 { (&text[..512], " [text truncated]") } else { (text, "") };
        lines.push(format!("rva:{rva:#x} {encoding} {clipped}{mark}"));
    }
    if more {
        lines.push(truncated_line(cursor, limit));
    } else if rows.is_empty() {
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

/// Every x64 pdata function, in address order: bounds without an engine.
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
    let (header, found) = with_header(img, || {
        let mut found = Found::new(cursor, limit);
        for section in img.executable_sections() {
            let raw = img.section_data(section);
            found.scan((raw.len() + 1).saturating_sub(expect.len()), CHUNK, |range, most| {
                // its one refusal, a pattern with no concrete byte, is `parse_expect`'s too
                let hits = find_pattern(&raw[range.start..range.end + expect.len() - 1], &expect, most).unwrap_or_default();
                hits.into_iter().map(|offset| i64::from(section.virtual_address) + (range.start + offset) as i64).collect()
            });
        }
        found
    });
    let (rows, more) = found.page(limit);
    let mut lines = vec![header, format!("{} hit(s) for {}", rows.len(), pattern)];
    lines.extend(rows.iter().map(|rva| format!("rva:{rva:#x}")));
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
    let rows = function_text(img, rva)?;
    Ok(format!("{}\n{rows}", img.header()))
}

fn function_text(img: &Image, rva: i64) -> Result<String> {
    let Some((begin, end)) = img.function_bounds(rva)? else {
        if !img.has_exception_directory() {
            return err("this exe has no exception directory; function bounds need pdata");
        }
        return Ok(format!("no pdata function contains {}{NO_PDATA_HINT}", hex(rva.into())));
    };
    let first = img.read_rva(i64::from(begin), i64::from((end - begin).min(32)))?;
    Ok(format!("function {:#x}-{:#x} size {:#x}\nprologue {}", begin, end, end - begin, crate::prologue::format_bytes(first)))
}

/// A section of a combined answer without the repeated image header and the next-step line of the single tool.
fn body(header: &str, text: &str) -> String {
    let kept = |l: &&str| !l.starts_with('#') && !l.starts_with("next: ");
    header.lines().filter(kept).chain(text.lines().filter(kept)).collect::<Vec<_>>().join("\n")
}

pub fn inspect(img: &Image, rva: i64) -> Result<String> {
    let first = if img.function_bounds(rva)?.is_some() {
        function_text(img, rva)?
    } else {
        format!("no pdata function contains rva:{}; use ghidra_query action=function for analysed bounds", hex(rva.into()))
    };
    let code = disasm_text(img, rva, 16)?;
    let needle = needle_of(img, rva)?;
    let (header, (calls, references)) = with_header(img, || (find_callers(img, rva, 12, 0), find_xrefs(img, rva, needle, 12, 0)));
    Ok(join(vec![
        format!("{header}\n{first}"),
        body(&header, &code),
        "--- call candidates ---".to_string(),
        body(&header, &callers_text(&calls, rva, 12, 0)),
        "--- data references ---".to_string(),
        body(&header, &xrefs_text(img, &references, rva, 12, 0)),
    ]))
}

#[cfg(test)]
mod scan_tests {
    use super::*;

    /// Bytes drawn from ALPHABET by a fixed generator.
    fn drawn(len: usize, alphabet: &[u8], mut state: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                alphabet[(state >> 33) as usize % alphabet.len()]
            })
            .collect()
    }

    /// The regex `[\x20-\x7e]{N,}` read off byte by byte.
    fn plain_ascii(raw: &[u8], minimum: usize) -> Vec<(usize, usize)> {
        let (mut out, mut i) = (Vec::new(), 0);
        while i < raw.len() {
            let end = i + raw[i..].iter().take_while(|&&b| printable(b)).count();
            if end - i >= minimum {
                out.push((i, end));
            }
            i = end + 1;
        }
        out
    }

    /// The regex `(?:[\x20-\x7e]\x00){N,}` tried at every byte.
    fn plain_wide(raw: &[u8], minimum: usize) -> Vec<(usize, usize)> {
        let (mut out, mut i) = (Vec::new(), 0);
        while i < raw.len() {
            let pairs = raw[i..].as_chunks().0.iter().take_while(|[first, second]| printable(*first) && *second == 0).count();
            if pairs >= minimum {
                out.push((i, i + 2 * pairs));
                i += 2 * pairs;
            } else {
                i += 1;
            }
        }
        out
    }

    fn all<T: Send>(len: usize, chunk: usize, find: impl Fn(Range<usize>, usize) -> Vec<T> + Sync) -> Vec<T> {
        let mut found = Found::new(0, i64::MAX / 2);
        found.scan(len, chunk, find);
        assert_eq!(found.seen, found.rows.len());
        found.rows
    }

    #[test]
    fn runs_are_those_of_the_plain_loops_wherever_the_chunks_end() {
        let alphabets: [&[u8]; 5] = [b"a", b"a\0", b"aaaaaaa\0", b"ab\0\0\x01", b" ~\x1f\x7f\0\xff"];
        for (seed, alphabet) in alphabets.into_iter().enumerate() {
            for len in [0, 1, 2, 3, 7, 8, 9, 64, 257] {
                let mut raw = drawn(len, alphabet, seed as u64 + len as u64);
                for spread in [false, true] {
                    if spread {
                        raw = raw.iter().flat_map(|&b| if b == 0xff { vec![b] } else { vec![b, 0] }).collect();
                    }
                    for minimum in [1, 2, 3, 4, 5, 9, 4096] {
                        for chunk in [1, 2, 3, 5, 8, 64, 4096] {
                            let runs = |wide: bool| {
                                all(raw.len(), chunk, |range, most| {
                                    let mut hits = Vec::new();
                                    let keep = |start, end| {
                                        hits.push((start, end));
                                        hits.len() < most
                                    };
                                    if wide {
                                        wide_runs(&raw, minimum, range, keep)
                                    } else {
                                        ascii_runs(&raw, minimum, range, keep)
                                    }
                                    hits
                                })
                            };
                            assert_eq!(runs(false), plain_ascii(&raw, minimum), "ascii {minimum} {chunk} {raw:?}");
                            assert_eq!(runs(true), plain_wide(&raw, minimum), "wide {minimum} {chunk} {raw:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_page_is_the_same_cut_of_the_hits_whatever_the_chunk() {
        let hits: Vec<usize> = (0..500).filter(|at| at % 3 == 0 || (200..230).contains(at)).collect();
        for chunk in [1, 7, 64, 1000] {
            for cursor in [0, 1, 5, 100, hits.len() - 1, hits.len(), hits.len() + 9, usize::MAX / 4] {
                for limit in [1, 2, 10, 400] {
                    let mut found = Found::new(cursor as i64, limit as i64);
                    for half in [0..250, 250..500] {
                        found.scan(250, chunk, |range, most| {
                            let range = range.start + half.start..range.end + half.start;
                            hits.iter().copied().filter(|at| range.contains(at)).take(most).collect()
                        });
                    }
                    let start = cursor.min(hits.len());
                    let end = (cursor + limit).min(hits.len());
                    assert_eq!(found.page(limit as i64), (&hits[start..end], hits.len() > cursor + limit), "{chunk} {cursor} {limit}");
                    assert_eq!(found.seen, hits.len().min(cursor + limit + 1));
                }
            }
        }
    }

    /// An image of one executable section holding CODE at RVA 0x1000, with the given optional header magic.
    fn image(code: &[u8], magic: u16) -> Image {
        let mut d = vec![0u8; 0x200];
        let mut put = |at: usize, bytes: &[u8]| d[at..at + bytes.len()].copy_from_slice(bytes);
        let size = (code.len() as u32).to_le_bytes();
        put(0, b"MZ");
        put(0x3C, &0x40u32.to_le_bytes());
        put(0x40, b"PE\0\0");
        put(0x44, &if magic == 0x20B { 0x8664u16 } else { 0x14C }.to_le_bytes());
        put(0x46, &1u16.to_le_bytes());
        put(0x54, &240u16.to_le_bytes());
        put(0x58, &magic.to_le_bytes());
        let table = 0x58 + 240;
        put(table, b".text");
        put(table + 8, &size);
        put(table + 12, &0x1000u32.to_le_bytes());
        put(table + 16, &size);
        put(table + 20, &0x200u32.to_le_bytes());
        put(table + 36, &0x6000_0020u32.to_le_bytes());
        d.extend_from_slice(code);
        Image::from_vec("made.exe", d).unwrap()
    }

    fn rows(text: &str) -> Vec<&str> {
        text.lines().filter(|line| line.starts_with("rva:")).collect()
    }

    #[test]
    fn hits_across_chunk_ends_and_at_the_last_byte_are_found_once_in_order() {
        const TARGET: i64 = 0x1234;
        let len = 21 * CHUNK + 11;
        let ends = [0, CHUNK, 2 * CHUNK, 5 * CHUNK, 8 * CHUNK, 21 * CHUNK, len];
        let sites = |width: usize| -> Vec<usize> {
            let mut sites: Vec<usize> =
                ends.iter().flat_map(|&end| (0..3).map(move |n| (end + n * width).saturating_sub(width + 2))).collect();
            sites.push(len - width);
            sites.retain(|site| site + width <= len);
            sites.sort_unstable();
            sites.dedup_by(|next, kept| *next < *kept + width);
            sites
        };
        // pages of 4 put together are the whole listing
        let check = |expected: &[String], page: &dyn Fn(i64, i64) -> String| {
            assert_eq!(rows(&page(200, 0)), expected);
            for cursor in (0..expected.len()).step_by(4) {
                let text = page(4, cursor as i64);
                assert_eq!(rows(&text), expected[cursor..(cursor + 4).min(expected.len())]);
                assert_eq!(text.contains("truncated=true"), cursor + 4 < expected.len());
            }
        };

        let mut code = vec![0xCC; len];
        let calls = sites(5);
        for (n, &at) in calls.iter().enumerate() {
            code[at] = if n % 2 == 0 { 0xE8 } else { 0xE9 };
            code[at + 1..at + 5].copy_from_slice(&((TARGET - (0x1000 + at as i64 + 5)) as i32).to_le_bytes());
        }
        let expected: Vec<String> = calls
            .iter()
            .enumerate()
            .map(|(n, at)| format!("rva:{:#x} {} candidate -> rva:0x1234", 0x1000 + at, if n % 2 == 0 { "E8 call" } else { "E9 jump" }))
            .collect();
        let made = image(&code, 0x20B);
        check(&expected, &|limit, cursor| callers(&made, TARGET, limit, cursor).unwrap());

        // cmp byte ptr [rip + disp], imm8: the immediate moves the target by one
        let mut code = vec![0xCC; len];
        let operands = sites(7);
        for &at in &operands {
            code[at..at + 2].copy_from_slice(&[0x80, 0x3D]);
            code[at + 2..at + 6].copy_from_slice(&((TARGET - (0x1000 + at as i64 + 7)) as i32).to_le_bytes());
        }
        let expected: Vec<String> = operands.iter().map(|at| format!("rva:{:#x} -> rva:0x1234", 0x1000 + at)).collect();
        let made = image(&code, 0x20B);
        check(&expected, &|limit, cursor| xrefs(&made, TARGET, limit, cursor).unwrap());

        let mut code = vec![0xCC; len];
        let places = sites(4);
        for &at in &places {
            code[at..at + 4].copy_from_slice(&(TARGET as u32).to_le_bytes());
        }
        let expected: Vec<String> = places.iter().map(|at| format!("rva:{:#x} -> rva:0x1234", 0x1000 + at)).collect();
        let made = image(&code, 0x10B);
        check(&expected, &|limit, cursor| xrefs(&made, TARGET, limit, cursor).unwrap());
        let expected: Vec<String> = places.iter().map(|at| format!("rva:{:#x}", 0x1000 + at)).collect();
        check(&expected, &|limit, cursor| sigscan(&made, "34 ?? 00 00", limit, cursor).unwrap());

        let mut code = vec![0; len];
        for &at in &places {
            code[at..at + 4].copy_from_slice(b"text");
        }
        // neighbours make one string, and one ends at the last byte
        let expected: Vec<String> = plain_ascii(&code, 4)
            .into_iter()
            .map(|(start, end)| format!("rva:{:#x} ascii {}", 0x1000 + start, "text".repeat((end - start) / 4)))
            .collect();
        let made = image(&code, 0x20B);
        check(&expected, &|limit, cursor| find_strings(&made, "^(text)+$", limit, cursor, 4).unwrap());
    }

    /// The header's digest waits on rayon, so a thread that waits there can take up another of these calls.
    #[test]
    fn calls_on_one_image_from_every_thread_answer_alike() {
        let code = drawn(5 * CHUNK, &[0, 1, 0xE8, 0x0D], 9);
        for _ in 0..4 {
            let made = image(&code, 0x20B);
            let replies: Vec<String> = (0..64).into_par_iter().map(|_| callers(&made, 0x1234, 30, 0).unwrap()).collect();
            assert!(replies.iter().all(|reply| *reply == replies[0]));
        }
    }

    #[test]
    fn a_displacement_is_in_a_given_block_at_every_position() {
        let noise = drawn(4300, &[0, 5, 0x3D, 0xE8, 0xFF, 0x10], 3);
        for target in [0u32, 0x1234, 0x9000_0000, u32::MAX] {
            let goal = target.wrapping_sub(0x1000).wrapping_sub(4);
            for at in 0..noise.len() - 4 {
                let mut raw = noise.clone();
                let immediate = [0, 1, 4][at % 3];
                let displacement = target.wrapping_sub(0x1000 + at as u32 + 5 + immediate);
                raw[at + 1..at + 5].copy_from_slice(&displacement.to_le_bytes());
                for range in [0..raw.len() - 4, at..raw.len() - 4, at..at + 1, at.saturating_sub(5)..at + 1] {
                    let given: Vec<Range<usize>> = blocks_reaching(&raw, range.clone(), goal).collect();
                    assert!(given.iter().any(|block| block.contains(&at)), "{target:#x} {at} {range:?}");
                    assert!(given.iter().all(|block| range.start <= block.start && block.end <= range.end));
                }
            }
        }
    }

    #[test]
    fn sections_shorter_than_one_hit_have_none() {
        for len in 0..5 {
            for magic in [0x10B, 0x20B] {
                let made = image(&vec![0; len], magic);
                assert!(rows(&callers(&made, 0, 10, 0).unwrap()).is_empty());
                assert_eq!(rows(&xrefs(&made, 0, 10, 0).unwrap()).len(), usize::from(magic == 0x10B && len == 4));
                assert!(rows(&sigscan(&made, "00 00 00 00 00", 10, 0).unwrap()).is_empty());
                assert!(rows(&find_strings(&made, "", 10, 0, 1).unwrap()).is_empty());
            }
        }
    }
}
