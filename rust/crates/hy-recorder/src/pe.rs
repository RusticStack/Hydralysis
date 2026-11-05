//! What the worker asks of a module's file on disk: the bytes a probe overwrites, a call inside them, the export table, and a
//! live detour's jump (`runtime_worker` and `runtime_exports`).

use crate::error::{Result, RunnerError};
use hy_pe::Image;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

/// Bytes a probe overwrites at its site (a 5-byte jump, rounded up to whole instructions).
pub const PROBE_SPAN: usize = 8;

const IMAGE_FILE_MACHINE_I386: u16 = 0x14C;

/// Whether the file is a 32-bit x86 PE. None when it cannot be read or is not a PE: the spawn itself reports those.
pub fn is_32bit_image(path: &Path) -> Option<bool> {
    let mut head = Vec::with_capacity(4096);
    std::fs::File::open(path).ok()?.take(4096).read_to_end(&mut head).ok()?;
    if head.get(..2)? != b"MZ" || head.len() < 64 {
        return None;
    }
    let at = u32::from_le_bytes(head.get(60..64)?.try_into().ok()?) as usize;
    if head.get(at..at.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let machine = u16::from_le_bytes(head.get(at + 4..at + 6)?.try_into().ok()?);
    Some(machine == IMAGE_FILE_MACHINE_I386)
}

type ImageKey = (PathBuf, u64, Option<SystemTime>);

/// A parsed module file, kept while the file is unchanged (a game exe is tens of MB).
#[derive(Default)]
pub struct Images {
    last: Mutex<Option<(ImageKey, Arc<Image>)>>,
}

impl Images {
    fn image(&self, path: &Path) -> Result<Arc<Image>> {
        let stat = std::fs::metadata(path).map_err(|e| RunnerError::os(&e))?;
        let key = (path.to_path_buf(), stat.len(), stat.modified().ok());
        let mut last = self.last.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((held, image)) = last.as_ref()
            && *held == key
        {
            return Ok(Arc::clone(image));
        }
        let image = Arc::new(Image::open(path).map_err(|e| RunnerError::value(e.to_string()))?);
        *last = Some((key, Arc::clone(&image)));
        Ok(image)
    }

    /// `file_bytes`: what the module's file holds at an RVA as the loader leaves it at `load_base` (base relocations applied).
    pub fn loaded_bytes(&self, path: &Path, rva: u64, size: usize, load_base: u64) -> Result<Vec<u8>> {
        self.image(path)?.loaded_bytes(rva as i64, size as i64, load_base).map_err(|e| RunnerError::value(e.to_string()))
    }

    /// `file_bytes` with no load base: the bytes the module's file itself holds at an RVA.
    pub fn read_rva(&self, path: &Path, rva: u64, size: usize) -> Result<Vec<u8>> {
        let image = self.image(path)?;
        let bytes = image.read_rva(rva as i64, size as i64).map_err(|e| RunnerError::value(e.to_string()))?;
        Ok(bytes.to_vec())
    }

    /// `_inside_function`: the site is in a pdata function, past its start. A module file that cannot be read gives no evidence.
    pub fn inside_function(&self, path: &Path, rva: u64) -> bool {
        let Ok(image) = self.image(path) else {
            return false;
        };
        matches!(image.function_bounds(rva as i64), Ok(Some((begin, _))) if u64::from(begin) != rva)
    }

    /// `_call_in_span`: a call instruction inside the bytes a probe would overwrite, or None. A module file that cannot be
    /// decoded gives no evidence either way.
    pub fn call_in_span(&self, path: &Path, rva: u64) -> Option<String> {
        let image = self.image(path).ok()?;
        let decoder = hy_disasm::Decoder::new(image.bits).ok()?;
        let code = image.read_rva(rva as i64, (PROBE_SPAN + 15) as i64).ok()?;
        for instruction in decoder.decode(code, rva, 64).ok()? {
            if instruction.address >= rva + 5 {
                break;
            }
            if instruction.mnemonic.starts_with("call") {
                return Some(format!("{} {} at rva {:#x}", instruction.mnemonic, instruction.op_str, instruction.address));
            }
        }
        None
    }

    /// `export_table`: every export of the module file.
    pub fn exports(&self, path: &Path) -> Result<Vec<Export>> {
        Ok(export_table(&*self.image(path)?))
    }
}

/// One row of a module's export table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub name: Option<String>,
    pub ordinal: u32,
    pub rva: u32,
    pub forwarder: Option<String>,
}

fn c_string(image: &Image, rva: u32) -> Option<String> {
    let offset = image.rva_to_offset(i64::from(rva))?;
    let tail = image.data().get(offset..)?;
    let end = tail.iter().position(|b| *b == 0)?;
    Some(tail[..end].iter().map(|b| char::from(*b)).collect())
}

fn u32_at(image: &Image, rva: u32) -> Option<u32> {
    let offset = image.rva_to_offset(i64::from(rva))?;
    Some(u32::from_le_bytes(image.data().get(offset..offset + 4)?.try_into().ok()?))
}

fn u16_at(image: &Image, rva: u32) -> Option<u16> {
    let offset = image.rva_to_offset(i64::from(rva))?;
    Some(u16::from_le_bytes(image.data().get(offset..offset + 2)?.try_into().ok()?))
}

fn export_table(image: &Image) -> Vec<Export> {
    let (directory, size) = image.data_directory(0);
    if directory == 0 {
        return Vec::new();
    }
    let read = || -> Option<Vec<Export>> {
        let base = u32_at(image, directory + 16)?;
        let functions = u32_at(image, directory + 20)?;
        let names = u32_at(image, directory + 24)?;
        let (table, name_table, ordinals) =
            (u32_at(image, directory + 28)?, u32_at(image, directory + 32)?, u32_at(image, directory + 36)?);
        let mut named = std::collections::HashMap::new();
        for i in 0..names {
            let index = u32::from(u16_at(image, ordinals.checked_add(i.checked_mul(2)?)?)?);
            let text = c_string(image, u32_at(image, name_table.checked_add(i.checked_mul(4)?)?)?)?;
            named.insert(index, text);
        }
        let mut rows = Vec::new();
        for i in 0..functions {
            let rva = u32_at(image, table.checked_add(i.checked_mul(4)?)?)?;
            if rva == 0 {
                continue;
            }
            let forwarder = (directory..directory.saturating_add(size)).contains(&rva).then(|| c_string(image, rva)).flatten();
            rows.push(Export { name: named.get(&i).cloned(), ordinal: base + i, rva, forwarder });
        }
        Some(rows)
    };
    read().unwrap_or_default()
}

/// `resolve_export`: the one export called `name` (or `#<ordinal>`), refusing an absent, ambiguous or forwarded one.
pub fn resolve_export(table: &[Export], name: &str) -> Result<Export> {
    if !(1..=256).contains(&name.len()) || !name.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(RunnerError::value("export must be an export name (printable ASCII, at most 256) or #<ordinal>"));
    }
    let matches: Vec<&Export> = if let Some(digits) = name.strip_prefix('#') {
        if !(1..=5).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RunnerError::value("an export ordinal is written #<number>"));
        }
        let ordinal: u32 = digits.parse().map_err(|_| RunnerError::value("an export ordinal is written #<number>"))?;
        table.iter().filter(|row| row.ordinal == ordinal).collect()
    } else {
        table.iter().filter(|row| row.name.as_deref() == Some(name)).collect()
    };
    let [row] = matches[..] else {
        if matches.is_empty() {
            let mut named: Vec<&str> = table.iter().filter_map(|row| row.name.as_deref()).collect();
            named.sort_unstable();
            let wanted = name.to_lowercase();
            let close: Vec<&str> = named.into_iter().filter(|item| item.to_lowercase().contains(&wanted)).take(8).collect();
            let similar = if close.is_empty() { String::new() } else { format!("; similar: {}", close.join(", ")) };
            return Err(RunnerError::value(format!("the module's export table has no export {name} ({} exports{similar})", table.len())));
        }
        return Err(RunnerError::value(format!(
            "export {name} is listed {} times in the module's export table; use its ordinal",
            matches.len()
        )));
    };
    if let Some(forwarder) = &row.forwarder {
        return Err(RunnerError::value(format!(
            "export {name} is a forward to {forwarder}, not code in this module; hook it in the module that defines it"
        )));
    }
    Ok(row.clone())
}

/// A jump a hooking library writes over a function's first bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detour {
    pub kind: &'static str,
    pub length: u32,
    pub target: u64,
}

/// `decode_detour`.
pub fn decode_detour(data: &[u8], address: u64) -> Option<Detour> {
    let u64_at = |at: usize| Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?));
    if data.len() >= 5 && data[0] == 0xE9 {
        let delta = i32::from_le_bytes(data[1..5].try_into().ok()?);
        return Some(Detour { kind: "jmp rel32", length: 5, target: address.wrapping_add(5).wrapping_add_signed(i64::from(delta)) });
    }
    if data.len() >= 14 && data[..6] == [0xff, 0x25, 0, 0, 0, 0] {
        return Some(Detour { kind: "jmp [rip+0] abs64", length: 14, target: u64_at(6)? });
    }
    if data.len() >= 12 && data[..2] == [0x48, 0xb8] && data[10..12] == [0xff, 0xe0] {
        return Some(Detour { kind: "mov rax, imm64; jmp rax", length: 12, target: u64_at(2)? });
    }
    if data.len() >= 13 && data[..2] == [0x49, 0xbb] && data[10..13] == [0x41, 0xff, 0xe3] {
        return Some(Detour { kind: "mov r11, imm64; jmp r11", length: 13, target: u64_at(2)? });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: Option<&str>, ordinal: u32, forwarder: Option<&str>) -> Export {
        Export { name: name.map(str::to_owned), ordinal, rva: 0x1000 + ordinal, forwarder: forwarder.map(str::to_owned) }
    }

    #[test]
    fn exports_resolve_by_name_and_ordinal_and_refuse_the_rest() {
        let table = [row(Some("Alpha"), 1, None), row(Some("AlphaEx"), 2, None), row(Some("Fwd"), 3, Some("x.y")), row(None, 4, None)];
        assert_eq!(resolve_export(&table, "Alpha").unwrap().ordinal, 1);
        assert_eq!(resolve_export(&table, "#4").unwrap().ordinal, 4);
        assert_eq!(
            resolve_export(&table, "alpha").unwrap_err().message,
            "the module's export table has no export alpha (4 exports; similar: Alpha, AlphaEx)"
        );
        assert_eq!(resolve_export(&table, "#x").unwrap_err().message, "an export ordinal is written #<number>");
        assert_eq!(
            resolve_export(&table, "Fwd").unwrap_err().message,
            "export Fwd is a forward to x.y, not code in this module; hook it in the module that defines it"
        );
        assert_eq!(
            resolve_export(&table, "a b").unwrap_err().message,
            "export must be an export name (printable ASCII, at most 256) or #<ordinal>"
        );
        let twice = [row(Some("A"), 1, None), row(Some("A"), 2, None)];
        assert_eq!(
            resolve_export(&twice, "A").unwrap_err().message,
            "export A is listed 2 times in the module's export table; use its ordinal"
        );
    }

    #[test]
    fn detours_decode_as_the_worker_does() {
        let rel = decode_detour(&[0xE9, 0x10, 0, 0, 0], 0x1000).unwrap();
        assert_eq!((rel.kind, rel.target), ("jmp rel32", 0x1015));
        let back = decode_detour(&[0xE9, 0xFB, 0xFF, 0xFF, 0xFF], 0x1000).unwrap();
        assert_eq!(back.target, 0x1000);
        let mut abs = vec![0xff, 0x25, 0, 0, 0, 0];
        abs.extend_from_slice(&0x1122u64.to_le_bytes());
        assert_eq!(decode_detour(&abs, 0).unwrap().target, 0x1122);
        assert_eq!(decode_detour(&[0x48, 0x89, 0x5c, 0x24, 0x08], 0), None);
    }

    #[test]
    fn a_file_says_its_machine() {
        let dir = std::env::temp_dir().join(format!("hy-recorder-pe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.bin");
        let mut head = vec![0u8; 256];
        head[0] = b'M';
        head[1] = b'Z';
        head[60] = 128;
        head[128..132].copy_from_slice(b"PE\0\0");
        head[132..134].copy_from_slice(&0x14Cu16.to_le_bytes());
        std::fs::write(&path, &head).unwrap();
        assert_eq!(is_32bit_image(&path), Some(true));
        head[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        std::fs::write(&path, &head).unwrap();
        assert_eq!(is_32bit_image(&path), Some(false));
        std::fs::write(&path, b"junk").unwrap();
        assert_eq!(is_32bit_image(&path), None);
        assert_eq!(is_32bit_image(&dir.join("missing")), None);
    }
}
