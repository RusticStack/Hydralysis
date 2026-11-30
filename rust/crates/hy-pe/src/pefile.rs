//! pefile's own reading of an image (2024.8.26, `fast_load`), for callers that must answer exactly as the Python reader.
//!
//! [`Image::open_checked`] gives the `PEFormatError` text pefile raises for a file it refuses, and [`Unsure`] for an image
//! this crate does not model exactly (a header or section table pefile adjusts, an import or version resource read in a
//! way only pefile knows): a caller that needs the exact answer then asks the reference. The walks here are ports of
//! `parse_import_directory`, `parse_imports`, `get_import_table`, `parse_export_directory`, `parse_resources_directory`
//! (RT_VERSION only) and `parse_version_information`, without the warnings pefile collects.

use crate::{Export, Image, Import, Section, u16_at, u32_at, u64_at};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// The image needs the reference reader; the text says why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsure(pub &'static str);

/// Why [`Image::open_checked`] gave no image.
#[derive(Debug)]
pub enum OpenError {
    /// pefile raises `PEFormatError` with this value (`str()` of it is its `repr`).
    Format(&'static str),
    /// `Image` raises `ValueError` with this text.
    Value(String),
    Unsure(Unsure),
    Io(std::io::Error),
}

type Checked<T> = Result<T, Unsure>;

/// pefile's `PEFormatError` from a data read outside every section and outside the file.
struct OutOfImage;

/// One symbol of a table: its index in the table, its name and its ordinal.
type ImportItem = (u64, Option<Vec<u8>>, Option<u16>);

/// How one import table's walk stopped short.
enum ImportStop {
    /// pefile's `PEFormatError`, which drops this table.
    Format,
    /// A short read pefile fails on outside its own error type.
    Unsure,
}

const MAX_IMPORT_SYMBOLS: u32 = 0x2000;
/// Bytes the version-resource walk may fetch for one image: a real resource is a few KiB.
const VERSION_READ_BUDGET: u64 = 16 << 20;
const MAX_NAME: u64 = 0x200;
const MAX_SECTIONS_MODELLED: usize = 96;
/// pefile's defaults for `max_symbol_exports` and `max_repeated_symbol`.
const MAX_SYMBOL_EXPORTS: usize = 0x2000;
const MAX_REPEATED_SYMBOL: u32 = 120;

/// The PEFormatError of `__parse__` up to the optional header, for the file bytes.
fn format_error(d: &[u8]) -> Option<&'static str> {
    if d.len() < 64 {
        return Some("Unable to read the DOS Header, possibly a truncated file.");
    }
    if &d[..2] == b"ZM" {
        return Some("Probably a ZM Executable (not a PE file).");
    }
    if &d[..2] != b"MZ" {
        return Some("DOS Header magic not found.");
    }
    let lfanew = u32_at(d, 0x3C)? as usize;
    if lfanew > d.len() {
        return Some("Invalid e_lfanew value, probably not a PE file");
    }
    let signature = u32_at(d, lfanew).unwrap_or(0);
    if signature == 0 {
        return Some("NT Headers not found.");
    }
    match signature & 0xFFFF {
        0x454E => return Some("Invalid NT Headers signature. Probably a NE file"),
        0x454C => return Some("Invalid NT Headers signature. Probably a LE file"),
        0x584C => return Some("Invalid NT Headers signature. Probably a LX file"),
        0x5A56 => return Some("Invalid NT Headers signature. Probably a TE file"),
        _ => {}
    }
    if signature != 0x0000_4550 {
        return Some("Invalid NT Headers signature.");
    }
    if d.len() - (lfanew + 4) < 20 {
        return Some("File Header missing");
    }
    let optional = lfanew + 24;
    if d.len().saturating_sub(optional) < 69 {
        return Some("No Optional Header found, invalid PE32 or PE32+ file.");
    }
    None
}

/// Where `Image::parse` found the headers.
#[derive(Clone, Copy)]
pub(crate) struct Headers {
    pub(crate) lfanew: usize,
    pub(crate) optional: usize,
    pub(crate) optional_size: usize,
    pub(crate) magic: u16,
    pub(crate) count: usize,
    pub(crate) table: usize,
}

/// What the header says beyond what the tools read, and whether pefile reads this table the way [`Section`] holds it.
#[derive(Debug)]
pub(crate) struct Layout {
    plain: Checked<()>,
    /// `len(pe.header)`.
    header_len: usize,
}

impl Layout {
    pub(crate) fn read(d: &[u8], headers: Headers) -> Layout {
        let Headers { count, table, .. } = headers;
        let end_of_table = table.saturating_add(count.saturating_mul(40));
        let raws: Vec<u32> = (0..count).filter_map(|i| u32_at(d, table + 40 * i + 20)).filter(|raw| *raw > 0).collect();
        let lowest = raws.iter().map(|raw| (*raw & !0x1FF) as usize).min();
        let header_len = match lowest {
            Some(low) if low != 0 && low >= end_of_table => low,
            _ => end_of_table,
        }
        .min(d.len());
        Layout { plain: Self::plain(d, headers), header_len }
    }

    fn plain(d: &[u8], headers: Headers) -> Checked<()> {
        let Headers { lfanew, optional, optional_size, magic, count, table } = headers;
        if lfanew < 0x40 {
            return Err(Unsure("NT headers overlap the DOS header"));
        }
        let expected = match magic {
            0x10B => 224,
            0x20B => 240,
            _ => return Err(Unsure("unknown optional header magic")),
        };
        if optional_size != expected {
            return Err(Unsure("unusual optional header size"));
        }
        let rvas_at = if magic == 0x20B { optional + 108 } else { optional + 92 };
        if u32_at(d, rvas_at) != Some(16) {
            return Err(Unsure("unusual number of data directories"));
        }
        if count > MAX_SECTIONS_MODELLED {
            return Err(Unsure("more sections than modelled"));
        }
        let section_alignment = u32_at(d, optional + 32).ok_or(Unsure("truncated optional header"))?;
        let file_alignment = u32_at(d, optional + 36).ok_or(Unsure("truncated optional header"))?;
        if section_alignment < 0x1000 || file_alignment < 0x200 {
            return Err(Unsure("low alignment: pefile adjusts the section offsets"));
        }
        let mut previous = None;
        for index in 0..count {
            let raw = d.get(table + 40 * index..table + 40 * (index + 1)).ok_or(Unsure("truncated section table"))?;
            if raw.iter().all(|byte| *byte == 0) {
                return Err(Unsure("null section entry: pefile stops there"));
            }
            let mut name = &raw[..8];
            while let [rest @ .., 0] = name {
                name = rest;
            }
            if std::str::from_utf8(name).is_err() {
                return Err(Unsure("section name is not UTF-8"));
            }
            let field = |at: usize| u32_at(raw, at).unwrap_or(0);
            let (vsize, va, raw_size, raw_ptr) = (field(8), field(12), field(16), field(20));
            if raw_ptr & 0x1FF != 0 || va & 0xFFF != 0 {
                return Err(Unsure("unaligned section: pefile adjusts its offsets"));
            }
            if previous.is_some_and(|last| last >= va) {
                return Err(Unsure("sections out of order: pefile sorts them"));
            }
            previous = Some(va);
            let errors = [
                u64::from(raw_size) + u64::from(raw_ptr) > d.len() as u64,
                raw_ptr as usize > d.len(),
                vsize > 0x1000_0000,
                va > 0x1000_0000,
                raw_ptr % file_alignment != 0,
            ];
            if errors.iter().filter(|bad| **bad).count() >= 3 {
                return Err(Unsure("pefile drops a section it distrusts"));
            }
        }
        Ok(())
    }
}

fn valid_function_name(name: &[u8], relaxed: bool) -> bool {
    let extra: &[u8] = if relaxed { b"!\"#$%&'()*+,-./:<>?[\\]^_`{|}~@" } else { b"._?@$()<>" };
    name.iter().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

fn valid_dos_filename(name: &[u8]) -> bool {
    name.iter().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(c))
}

/// `AddressSet`: the spread of the values seen and whether a value repeats.
#[derive(Default)]
struct Spread {
    seen: HashSet<u64>,
    low: Option<u64>,
    high: Option<u64>,
}

impl Spread {
    fn add(&mut self, value: u64) {
        self.seen.insert(value);
        self.low = Some(self.low.map_or(value, |low| low.min(value)));
        self.high = Some(self.high.map_or(value, |high| high.max(value)));
    }

    fn diff(&self) -> u64 {
        match (self.low, self.high) {
            (Some(low), Some(high)) => high - low,
            _ => 0,
        }
    }
}

/// `get_import_table`'s verdict: `None` is its `return None` (unreadable), an empty list its bogus-table `return []`.
type ThunkTable = Option<Vec<u64>>;

impl Image {
    /// Open PATH the way `hydralysis.pe.Image(path)` does, with its errors, or say that only the reference knows.
    pub fn open_checked(path: impl AsRef<Path>) -> Result<Image, OpenError> {
        let path = path.as_ref();
        let length = std::fs::metadata(path).map_err(OpenError::Io)?.len();
        if length == 0 {
            // an empty file cannot be mapped; pefile refuses it like any short file
            return Err(OpenError::Format("Unable to read the DOS Header, possibly a truncated file."));
        }
        let image = match Image::open(path) {
            Ok(image) => image,
            Err(crate::PeError::Io(error)) => return Err(OpenError::Io(error)),
            Err(failure) => {
                let data = std::fs::read(path).map_err(OpenError::Io)?;
                return Err(match (format_error(&data), failure) {
                    (Some(text), _) => OpenError::Format(text),
                    (None, crate::PeError::Value(message)) => OpenError::Value(message),
                    _ => OpenError::Unsure(Unsure("a truncated header pefile pads")),
                });
            }
        };
        if let Some(text) = format_error(image.data()) {
            return Err(OpenError::Format(text));
        }
        image.pefile_exact().map_err(OpenError::Unsure)?;
        Ok(image)
    }

    /// Whether every reading of this image is pefile's: the layout, and the version, import and export walks.
    pub fn pefile_exact(&self) -> Checked<()> {
        self.layout.plain?;
        self.pefile_version()?;
        self.pefile_imports()?;
        self.pefile_exports()?;
        Ok(())
    }

    /// FileVersion, else ProductVersion, of the version resource: `pe._file_version`, or the lenient reading of an image
    /// [`Image::pefile_version`] does not model.
    pub(crate) fn version_text(&self) -> Option<String> {
        match self.pefile_version() {
            Ok(version) => version,
            Err(_) => self.file_version(),
        }
    }

    fn section_of(&self, rva: u64) -> Option<&Section> {
        for (index, section) in self.sections.iter().enumerate() {
            let start = u64::from(section.virtual_address);
            let short_file = (self.data().len() as i64) - i64::from(section.pointer_to_raw_data) < i64::from(section.size_of_raw_data);
            let mut size =
                if short_file { u64::from(section.virtual_size) } else { u64::from(section.virtual_size.max(section.size_of_raw_data)) };
            if let Some(next) = self.sections.get(index + 1)
                && next.virtual_address > section.virtual_address
                && start + size > u64::from(next.virtual_address)
            {
                size = u64::from(next.virtual_address) - start;
            }
            if start <= rva && rva < start + size {
                return Some(section);
            }
        }
        None
    }

    fn slice(&self, start: u64, end: u64) -> &[u8] {
        let length = self.data().len() as u64;
        let (start, end) = (start.min(length), end.min(length));
        if start >= end { &[] } else { &self.data()[start as usize..end as usize] }
    }

    /// `pe.get_data(rva, length)`.
    fn get_data(&self, rva: u64, length: u64) -> Result<&[u8], OutOfImage> {
        let Some(section) = self.section_of(rva) else {
            if rva < self.layout.header_len as u64 {
                return Ok(self.slice(rva, rva.saturating_add(length).min(self.layout.header_len as u64)));
            }
            if rva < self.data().len() as u64 {
                return Ok(self.slice(rva, rva.saturating_add(length)));
            }
            return Err(OutOfImage);
        };
        let offset = rva - u64::from(section.virtual_address) + u64::from(section.pointer_to_raw_data);
        let limit = u64::from(section.pointer_to_raw_data) + u64::from(section.size_of_raw_data);
        Ok(self.slice(offset, offset.saturating_add(length).min(limit)))
    }

    /// `pe.get_offset_from_rva(rva)`.
    fn offset_of(&self, rva: u64) -> Result<u64, OutOfImage> {
        match self.section_of(rva) {
            Some(section) => Ok(rva - u64::from(section.virtual_address) + u64::from(section.pointer_to_raw_data)),
            None if rva < self.data().len() as u64 => Ok(rva),
            None => Err(OutOfImage),
        }
    }

    /// `pe.get_string_at_rva(rva, max_length)`.
    fn string_of(&self, rva: u64, max_length: u64) -> &[u8] {
        let raw = match self.section_of(rva) {
            Some(section) => {
                let offset = rva - u64::from(section.virtual_address) + u64::from(section.pointer_to_raw_data);
                let limit = u64::from(section.pointer_to_raw_data) + u64::from(section.size_of_raw_data);
                self.slice(offset, offset.saturating_add(max_length).min(limit))
            }
            None => self.slice(rva, rva.saturating_add(max_length)),
        };
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        &raw[..end]
    }

    /// `pe.get_import_table(rva, max_length)`.
    fn thunk_table(&self, start: u64, max_length: i128, total: &mut u32) -> ThunkTable {
        let (size, ordinal_flag): (u64, u64) = if self.bits == 64 { (8, 1 << 63) } else { (4, 1 << 31) };
        let mut table = Vec::new();
        let mut rva = start;
        let mut repeated = 0u32;
        let (mut small, mut large) = (Spread::default(), Spread::default());
        while rva != 0 {
            if i128::from(rva) >= i128::from(start) + max_length {
                break;
            }
            if *total > MAX_IMPORT_SYMBOLS {
                break;
            }
            *total += 1;
            if repeated >= 15 {
                return Some(Vec::new());
            }
            if small.diff() > 128 << 20 || large.diff() > 128 << 20 {
                return Some(Vec::new());
            }
            let raw = match self.get_data(rva, size) {
                Ok(raw) if raw.len() as u64 == size => raw,
                _ => return None,
            };
            let entry = if size == 8 { u64_at(raw, 0).unwrap_or(0) } else { u64::from(u32_at(raw, 0).unwrap_or(0)) };
            if entry >= start && entry <= rva {
                break;
            }
            if entry != 0 {
                if entry & ordinal_flag != 0 {
                    if entry & 0x7FFF_FFFF > 0xFFFF {
                        return Some(Vec::new());
                    }
                } else {
                    let set = if entry >= 1 << 32 { &mut large } else { &mut small };
                    if set.seen.contains(&entry) {
                        repeated += 1;
                    }
                    set.add(entry);
                }
            }
            if entry == 0 {
                break;
            }
            rva += size;
            table.push(entry);
        }
        Some(table)
    }

    /// `pe.parse_imports`.
    fn import_items(&self, original: u64, first: u64, max_length: i128, total: &mut u32) -> Result<Vec<ImportItem>, ImportStop> {
        let ilt = self.thunk_table(original, max_length, total).unwrap_or_default();
        let iat = self.thunk_table(first, max_length, total).unwrap_or_default();
        if ilt.is_empty() && iat.is_empty() {
            return Ok(Vec::new());
        }
        let table = if ilt.is_empty() { &iat } else { &ilt };
        let ordinal_flag: u64 = if self.bits == 64 { 1 << 63 } else { 1 << 31 };
        let mut items = Vec::new();
        let mut invalid = 0usize;
        for (index, entry) in table.iter().enumerate() {
            let (mut ordinal, mut name) = (None, None);
            if *entry != 0 {
                if entry & ordinal_flag != 0 {
                    ordinal = Some((entry & 0xFFFF) as u16);
                } else if let Ok(hint) = self.get_data(entry & 0x7FFF_FFFF, 2) {
                    if hint.len() < 2 {
                        return Err(ImportStop::Unsure);
                    }
                    let text = self.string_of(entry.wrapping_add(2), MAX_NAME);
                    // get_offset_from_rva raising leaves imp_name set: only the data read decides
                    name = Some(if valid_function_name(text, false) { text.to_vec() } else { b"*invalid*".to_vec() });
                }
            }
            if ordinal.is_none() && name.is_none() {
                return Err(ImportStop::Format);
            }
            if name.as_deref() == Some(b"*invalid*".as_slice()) {
                if invalid > 1000 && invalid == index {
                    return Err(ImportStop::Format);
                }
                invalid += 1;
                continue;
            }
            if ordinal.unwrap_or(0) != 0 || name.as_ref().is_some_and(|text| !text.is_empty()) {
                items.push((index as u64, name, ordinal));
            }
        }
        Ok(items)
    }

    /// `pe.parse_import_directory`, flattened the way `Image.imports_text` reads it.
    pub fn pefile_imports(&self) -> Checked<Vec<Import>> {
        self.layout.plain?;
        let mut out = Vec::new();
        let (directory, _) = self.data_directory(1);
        if directory == 0 {
            return Ok(out);
        }
        let pointer: u64 = if self.bits == 64 { 8 } else { 4 };
        let mut rva = u64::from(directory);
        let mut errors = 0;
        let mut total = 0u32;
        while let Ok(raw) = self.get_data(rva, 20) {
            if raw.len() < 20 || raw.iter().all(|byte| *byte == 0) {
                break;
            }
            let field = |at: usize| u64::from(u32_at(raw, at).unwrap_or(0));
            let (original, name_rva, first) = (field(0), field(12), field(16));
            let file_offset = self.offset_of(rva).map_err(|_| Unsure("import descriptor outside the file"))?;
            rva += 20;
            let mut max_length = self.data().len() as i128 - i128::from(file_offset);
            if rva > original || rva > first {
                max_length = (i128::from(rva) - i128::from(original)).max(i128::from(rva) - i128::from(first));
            }
            let items = match self.import_items(original, first, max_length, &mut total) {
                Ok(items) => items,
                Err(ImportStop::Format) => Vec::new(),
                Err(ImportStop::Unsure) => return Err(Unsure("an import hint cut off at the end of the file")),
            };
            if errors > 5 {
                break;
            }
            if items.is_empty() {
                errors += 1;
                continue;
            }
            let text = self.string_of(name_rva, MAX_NAME);
            let dll: &[u8] = if valid_dos_filename(text) { text } else { b"*invalid*" };
            if dll.is_empty() {
                continue;
            }
            let dll = String::from_utf8_lossy(dll).into_owned();
            for (index, name, ordinal) in items {
                let name = match name {
                    Some(text) if !text.is_empty() => Some(String::from_utf8_lossy(&text).into_owned()),
                    Some(_) => None,
                    None => ordinal.and_then(|value| crate::ordlookup::lookup(&dll, value)),
                };
                out.push(Import { dll: dll.clone(), name, ordinal, slot_rva: first + index * pointer });
            }
        }
        Ok(out)
    }

    /// `pe.parse_export_directory`, as the symbols `Image.exports_text` lists; an empty list stands for "(no exports)".
    pub fn pefile_exports(&self) -> Checked<Vec<Export>> {
        self.layout.plain?;
        let (rva, size) = self.data_directory(0);
        if rva == 0 {
            return Ok(Vec::new());
        }
        let (rva, size) = (u64::from(rva), u64::from(size));
        let (Ok(raw), Ok(_)) = (self.get_data(rva, 40), self.offset_of(rva)) else {
            return Ok(Vec::new());
        };
        if raw.len() < 40 {
            return Ok(Vec::new());
        }
        let field = |at: usize| u64::from(u32_at(raw, at).unwrap_or(0));
        let (base, functions, names, at_functions, at_names, at_ordinals) =
            (field(16), field(20), field(24), field(28), field(32), field(36));
        let until_eof = |at: u64| self.offset_of(at).map(|offset| self.data().len() as i128 - i128::from(offset));
        let table = |at: u64, wanted: u64| -> Result<&[u8], OutOfImage> {
            let room = until_eof(at)?;
            let length = room.min(i128::from(wanted) * 4).max(0) as u64;
            self.get_data(at, length)
        };
        let (Ok(name_table), Ok(ordinal_table), Ok(function_table)) =
            (table(at_names, names), table(at_ordinals, names), table(at_functions, functions))
        else {
            return Ok(Vec::new());
        };
        let boundary = |at: u64| -> i128 {
            match self.section_of(at) {
                Some(section) => {
                    let start = section.pointer_to_raw_data & !0x1FF;
                    let stop = u64::from(section.pointer_to_raw_data) + u64::from(section.size_of_raw_data);
                    let held = self.slice(u64::from(start), stop).len();
                    i128::from(section.virtual_address) + held as i128 - i128::from(at)
                }
                None => self.data().len() as i128,
            }
        };
        let rounds = |count: u64, room: i128| -> u64 { i128::from(count).min(room / 4).max(0) as u64 };
        let mut exports = Vec::new();
        let mut counts: HashMap<(Vec<u8>, u64), u32> = HashMap::new();
        for index in 0..rounds(names, boundary(at_names)) {
            let Some(ordinal) = u16_at(ordinal_table, index as usize * 2) else {
                return Ok(Vec::new());
            };
            if u64::from(ordinal) * 4 >= function_table.len() as u64 {
                return Ok(Vec::new());
            }
            let Some(address) = u32_at(function_table, ordinal as usize * 4).map(u64::from) else {
                continue;
            };
            if address == 0 {
                continue;
            }
            if address >= rva && address < rva + size && self.offset_of(address).is_err() {
                continue;
            }
            // a missing name is not a valid function name
            let Some(name_rva) = u32_at(name_table, index as usize * 4).map(u64::from) else {
                break;
            };
            let name = self.string_of(name_rva, MAX_NAME);
            if !valid_function_name(name, true) {
                break;
            }
            if self.offset_of(name_rva).is_err() {
                return Err(Unsure("export name outside the file"));
            }
            let key = (name.to_vec(), address);
            let seen = counts.entry(key).or_insert(0);
            *seen += 1;
            if *seen > 10 {
                break;
            }
            if counts.len() > MAX_SYMBOL_EXPORTS {
                break;
            }
            if self.offset_of(at_ordinals + 2 * index).is_err() || self.offset_of(at_functions + 4 * u64::from(ordinal)).is_err() {
                return Err(Unsure("export tables outside the file"));
            }
            exports.push(Export {
                ordinal: (base + u64::from(ordinal)) as u32,
                address: address as u32,
                name: (!name.is_empty()).then(|| String::from_utf8_lossy(name).into_owned()),
            });
        }
        let named: HashSet<u64> = exports.iter().map(|item| u64::from(item.ordinal)).collect();
        let mut addresses: HashMap<u64, u32> = HashMap::new();
        for index in 0..rounds(functions, boundary(at_functions)) {
            if named.contains(&(index + base)) {
                continue;
            }
            let Some(address) = u32_at(function_table, index as usize * 4).map(u64::from) else {
                return Err(Unsure("export address table shorter than it says"));
            };
            if address == 0 {
                continue;
            }
            let seen = addresses.entry(address).or_insert(0);
            *seen += 1;
            if *seen > MAX_REPEATED_SYMBOL || addresses.len() > MAX_SYMBOL_EXPORTS {
                break;
            }
            exports.push(Export { ordinal: (base + index) as u32, address: address as u32, name: None });
        }
        Ok(exports)
    }

    /// `pe._file_version`: `Ok(None)` for no version text.
    pub fn pefile_version(&self) -> Checked<Option<String>> {
        self.layout.plain?;
        let (directory, _) = self.data_directory(2);
        if directory == 0 {
            return Ok(None);
        }
        let mut versions: Vec<(String, String)> = Vec::new();
        let budget = Cell::new(VERSION_READ_BUDGET);
        for resource in self.version_resources(u64::from(directory), &budget)? {
            for (key, value) in resource {
                let lower = key.to_lowercase();
                if lower == "fileversion" || lower == "productversion" {
                    match versions.iter_mut().find(|(name, _)| *name == lower) {
                        Some(slot) => slot.1 = value,
                        None => versions.push((lower, value)),
                    }
                }
            }
        }
        let pick = |wanted: &str| versions.iter().find(|(key, _)| key == wanted).map(|(_, value)| value.clone());
        Ok(pick("fileversion").or_else(|| pick("productversion")))
    }

    fn resource_directory(&self, rva: u64) -> Checked<Vec<(u32, u32)>> {
        const WHY: Unsure = Unsure("a resource directory pefile reads differently");
        let header = self.get_data(rva, 16).map_err(|_| WHY)?;
        if header.len() < 16 {
            return Err(WHY);
        }
        let total = u64::from(u16_at(header, 12).ok_or(WHY)?) + u64::from(u16_at(header, 14).ok_or(WHY)?);
        let mut entries = Vec::new();
        for index in 0..total {
            let raw = self.get_data(rva + 16 + 8 * index, 8).map_err(|_| WHY)?;
            if raw.len() < 8 {
                return Err(WHY);
            }
            entries.push((u32_at(raw, 0).ok_or(WHY)?, u32_at(raw, 4).ok_or(WHY)?));
        }
        Ok(entries)
    }

    /// For each RT_VERSION data entry, its string-table entries in table order.
    fn version_resources(&self, base: u64, budget: &Cell<u64>) -> Checked<Vec<Vec<(String, String)>>> {
        const WHY: Unsure = Unsure("a version resource pefile reads differently");
        let root = self.resource_directory(base)?;
        let mut found = root.iter().filter(|(name, _)| name & 0xFFFF == 16);
        let Some(&(name, offset)) = found.next() else {
            return Ok(Vec::new());
        };
        if found.next().is_some() || name & 0x8000_0000 != 0 || offset & 0x8000_0000 == 0 {
            return Err(WHY);
        }
        let ids = self.resource_directory(base + u64::from(offset & 0x7FFF_FFFF))?;
        let Some(&(_, lang_offset)) = ids.first() else {
            return Err(WHY);
        };
        if lang_offset & 0x8000_0000 == 0 {
            return Err(WHY);
        }
        let mut out = Vec::new();
        for (_, data_offset) in self.resource_directory(base + u64::from(lang_offset & 0x7FFF_FFFF))? {
            if data_offset & 0x8000_0000 != 0 {
                return Err(WHY);
            }
            let entry = self.get_data(base + u64::from(data_offset), 16).map_err(|_| WHY)?;
            if entry.len() < 16 {
                return Err(WHY);
            }
            out.push(self.version_information(u64::from(u32_at(entry, 0).ok_or(WHY)?), u64::from(u32_at(entry, 4).ok_or(WHY)?), budget)?);
        }
        Ok(out)
    }

    /// `pe.get_string_u_at_rva`: the characters up to the first aligned UTF-16 NUL, as UTF-8 bytes.
    ///
    /// Every byte fetched is charged to `budget`; when it runs out the answer is [`Unsure`] (the lenient reading takes over). A
    /// crafted resource can otherwise make thousands of entries each scan 128 KiB, for every one of 131070 language entries.
    fn wide_string(&self, rva: u64, max_length: u64, budget: &Cell<u64>) -> Checked<Vec<u8>> {
        const WHY: Unsure = Unsure("a version string pefile reads differently");
        const SPENT: Unsure = Unsure("a version resource larger than any real one");
        let charge = |bytes: usize| -> Checked<()> {
            let left = budget.get().checked_sub(bytes as u64).ok_or(SPENT)?;
            budget.set(left);
            Ok(())
        };
        if max_length == 0 {
            return Ok(Vec::new());
        }
        self.get_data(rva, 2).map_err(|_| WHY)?;
        let max_bytes = (max_length << 1) as usize;
        let mut requested = max_bytes.min(256);
        let mut data = self.get_data(rva, requested as u64).map_err(|_| WHY)?.to_vec();
        charge(data.len())?;
        let mut from = 0usize;
        let characters;
        loop {
            let found = data.get(from..).and_then(|rest| rest.windows(2).position(|pair| pair == [0, 0])).map(|at| at + from);
            match found {
                None => {
                    if data.len() < requested || data.len() == max_bytes {
                        characters = data.len() >> 1;
                        break;
                    }
                    let more = self.get_data(rva + data.len() as u64, (max_bytes - data.len()) as u64).map_err(|_| WHY)?;
                    charge(more.len())?;
                    data.extend_from_slice(more);
                    from = requested;
                    requested = max_bytes;
                }
                Some(at) if at % 2 == 0 => {
                    characters = at >> 1;
                    break;
                }
                Some(at) => from = at + 1,
            }
        }
        // pefile maps every UTF-16 code unit to one character; a surrogate needs its own error handler
        let mut text = Vec::with_capacity(characters);
        for index in 0..characters {
            let unit = u16_at(&data, index * 2).ok_or(WHY)?;
            let ch = char::from_u32(u32::from(unit)).ok_or(WHY)?;
            let mut buffer = [0u8; 4];
            text.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
        }
        Ok(text)
    }

    /// `pe.parse_version_information`, down to the string-table entries.
    fn version_information(&self, to_data: u64, size: u64, budget: &Cell<u64>) -> Checked<Vec<(String, String)>> {
        const WHY: Unsure = Unsure("a version resource pefile reads differently");
        if !to_data.is_multiple_of(4) {
            return Err(WHY);
        }
        let align = |offset: i64| -> i64 { ((offset + to_data as i64 + 3) & !3) - (to_data as i64 & !3) };
        let section = self.section_of(to_data).ok_or(WHY)?;
        let start = to_data - u64::from(section.virtual_address) + u64::from(section.pointer_to_raw_data);
        let raw = self.slice(start, start.saturating_add(size));
        let header = |at: i64| -> Option<(u16, u16, u16)> {
            let at = usize::try_from(at).ok()?;
            Some((u16_at(raw, at)?, u16_at(raw, at + 2)?, u16_at(raw, at + 4)?))
        };
        let Some((info_length, _, _)) = header(0) else {
            return Ok(Vec::new());
        };
        let section_end = u64::from(section.virtual_address) + u64::from(section.size_of_raw_data.max(section.virtual_size));
        let key_at = to_data + 6;
        if key_at >= section_end {
            return Err(WHY);
        }
        let name = self.wide_string(key_at, (section_end - key_at) >> 1, budget)?;
        if name != b"VS_VERSION_INFO" {
            return Ok(Vec::new());
        }
        let fixed = align(6 + 2 * (name.len() as i64 + 1));
        if usize::try_from(fixed).ok().and_then(|at| raw.get(at..)).is_none_or(|rest| rest.len() < 52) {
            return Ok(Vec::new());
        }
        let mut offset = align(fixed + 52);
        let mut entries: Vec<(String, String)> = Vec::new();
        loop {
            let Some((length, value_length, kind)) = header(offset) else {
                return Ok(Vec::new());
            };
            let key = self.wide_string(to_data + offset as u64 + 6, 1 << 16, budget)?;
            if key.starts_with(b"StringFileInfo") && (kind == 0 || kind == 1) && value_length == 0 {
                let mut table = align(offset + 6 + 2 * (key.len() as i64 + 1));
                while let Some((table_length, _, _)) = header(table) {
                    let language = self.wide_string(to_data + table as u64 + 6, 1 << 16, budget)?;
                    let mut entry = align(table + 6 + 2 * (language.len() as i64 + 1));
                    while entry < table + i64::from(table_length) {
                        let Some((string_length, string_value_length, _)) = header(entry) else {
                            break;
                        };
                        let name = self.wide_string(to_data + entry as u64 + 6, 1 << 16, budget)?;
                        let value_at = align(2 * (name.len() as i64 + 1) + entry + 6);
                        let value = self.wide_string(to_data + value_at as u64, u64::from(string_value_length), budget)?;
                        entry = if string_length == 0 { table + i64::from(table_length) } else { align(i64::from(string_length) + entry) };
                        let name = String::from_utf8(name).map_err(|_| WHY)?;
                        let value = String::from_utf8(value).map_err(|_| WHY)?;
                        match entries.iter_mut().find(|(known, _)| *known == name) {
                            Some(slot) => slot.1 = value,
                            None => entries.push((name, value)),
                        }
                    }
                    let next = align(i64::from(table_length) + table);
                    if next == table {
                        break;
                    }
                    table = next;
                    if table >= i64::from(length) {
                        break;
                    }
                }
            }
            offset = align(i64::from(length) + offset);
            if length == 0 || offset >= i64::from(info_length) {
                break;
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_errors_are_the_pefile_texts() {
        assert_eq!(format_error(b"MZ"), Some("Unable to read the DOS Header, possibly a truncated file."));
        let mut d = vec![0u8; 64];
        d[..2].copy_from_slice(b"ZM");
        assert_eq!(format_error(&d), Some("Probably a ZM Executable (not a PE file)."));
        d[..2].copy_from_slice(b"XX");
        assert_eq!(format_error(&d), Some("DOS Header magic not found."));
        d[..2].copy_from_slice(b"MZ");
        d[0x3C] = 0xFF;
        assert_eq!(format_error(&d), Some("Invalid e_lfanew value, probably not a PE file"));
        d[0x3C] = 0x40;
        assert_eq!(format_error(&d), Some("NT Headers not found."));
        d.extend_from_slice(b"NE\0\0");
        assert_eq!(format_error(&d), Some("Invalid NT Headers signature. Probably a NE file"));
        d[64..66].copy_from_slice(b"XY");
        assert_eq!(format_error(&d), Some("Invalid NT Headers signature."));
        d[64..68].copy_from_slice(b"PE\0\0");
        assert_eq!(format_error(&d), Some("File Header missing"));
    }

    #[test]
    fn name_rules_follow_pefile() {
        assert!(valid_dos_filename(b"KERNEL32.dll"));
        assert!(valid_dos_filename(b"a:b\\c/d"));
        assert!(!valid_dos_filename(b"a b"));
        assert!(valid_function_name(b"Sleep@4", false));
        assert!(!valid_function_name(b"a-b", false));
        assert!(valid_function_name(b"a-b", true));
    }
}
