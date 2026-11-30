//! Import / export directory parsing (the pefile subset the tools print).

use crate::{Image, clamp, u16_at, u32_at, u64_at};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub dll: String,
    /// `Some(name)`, or `None` for an import by ordinal.
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    /// RVA of the IAT slot (`FirstThunk + idx * pointer size`).
    pub slot_rva: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub ordinal: u32,
    pub address: u32,
    pub name: Option<String>,
}

const MAX_NAME: usize = 0x200;
/// Thunks the lenient import walk reads over all descriptors together. pefile caps the symbols it reads (`MAX_IMPORT_SYMBOLS`); the
/// lenient walk had no cap, so descriptors sharing one long thunk table multiplied into billions of entries and the allocation
/// aborted the process. Far above any real import table.
const LENIENT_MAX_THUNKS: u32 = 0x10000;

fn valid_function_name(s: &[u8], relaxed: bool) -> bool {
    let extra: &[u8] = if relaxed { b"!\"#$%&'()*+,-./:<>?[\\]^_`{|}~@" } else { b"._?@$()<>" };
    s.iter().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

fn valid_dos_filename(s: &[u8]) -> bool {
    s.iter().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]\\/ ".contains(c))
}

impl Image {
    /// Imports in directory order. Descriptors without usable entries are skipped like pefile does.
    pub fn imports(&self) -> Vec<Import> {
        self.pefile_imports().unwrap_or_else(|_| self.imports_lenient())
    }

    fn imports_lenient(&self) -> Vec<Import> {
        let (dir_rva, _size) = self.data_directory(1);
        let mut out = Vec::new();
        if dir_rva == 0 {
            return out;
        }
        let d = self.data();
        let ptr = if self.bits == 64 { 8usize } else { 4 };
        let ord_flag: u64 = if self.bits == 64 { 1 << 63 } else { 1 << 31 };
        let mut rva = u64::from(dir_rva);
        let mut errors = 0;
        let mut budget = LENIENT_MAX_THUNKS;
        while let Some(off) = self.map_rva_loose(rva) {
            if budget == 0 {
                break;
            }
            let Some(desc) = d.get(off..off + 20) else {
                break;
            };
            if desc.iter().all(|&b| b == 0) {
                break;
            }
            let g = |i: usize| u32::from_le_bytes(desc[i..i + 4].try_into().unwrap());
            let (oft, name_rva, ft) = (g(0), g(12), g(16));
            rva += 20;
            let mut cursor = u64::from(if oft != 0 { oft } else { ft });
            let mut entries: Vec<(Option<String>, Option<u16>, u64)> = Vec::new();
            let mut idx = 0u64;
            while cursor != 0 && budget > 0 {
                budget -= 1;
                let Some(toff) = self.map_rva_loose(cursor) else {
                    break;
                };
                let thunk = if ptr == 8 { u64_at(d, toff) } else { u32_at(d, toff).map(u64::from) };
                let Some(thunk) = thunk else { break };
                if thunk == 0 {
                    break;
                }
                let slot = u64::from(ft) + idx * ptr as u64;
                idx += 1;
                cursor += ptr as u64;
                if thunk & ord_flag != 0 {
                    if thunk & 0x7FFF_FFFF > 0xFFFF {
                        entries.clear();
                        break;
                    }
                    entries.push((None, Some((thunk & 0xFFFF) as u16), slot));
                } else {
                    let hint_name = thunk & if ptr == 8 { 0x7FFF_FFFF_FFFF_FFFF } else { 0x7FFF_FFFF };
                    if self.map_rva_loose(hint_name).and_then(|o| u16_at(d, o)).is_none() {
                        break;
                    }
                    let name = self.c_bytes_at(hint_name + 2, MAX_NAME).unwrap_or(b"");
                    if !valid_function_name(name, false) {
                        continue;
                    }
                    entries.push((Some(String::from_utf8_lossy(name).into_owned()), None, slot));
                }
            }
            if entries.is_empty() {
                errors += 1;
                if errors > 5 {
                    break;
                }
                continue;
            }
            let mut dll = self.c_bytes_at(u64::from(name_rva), MAX_NAME).unwrap_or(b"").to_vec();
            if !valid_dos_filename(&dll) {
                dll = b"*invalid*".to_vec();
            }
            if dll.is_empty() {
                continue;
            }
            let dll = String::from_utf8_lossy(&dll).into_owned();
            for (mut name, ordinal, slot_rva) in entries {
                if name.is_none()
                    && let Some(o) = ordinal
                {
                    name = crate::ordlookup::lookup(&dll, o);
                }
                out.push(Import { dll: dll.clone(), name, ordinal, slot_rva });
            }
        }
        out
    }

    /// Exports: named entries in name-table order, then unnamed ordinals (pefile order).
    pub fn exports(&self) -> Vec<Export> {
        self.pefile_exports().unwrap_or_else(|_| self.exports_lenient())
    }

    fn exports_lenient(&self) -> Vec<Export> {
        let (rva, _size) = self.data_directory(0);
        let mut out = Vec::new();
        if rva == 0 {
            return out;
        }
        let d = self.data();
        let Some(off) = self.map_rva_loose(u64::from(rva)) else {
            return out;
        };
        let Some(h) = d.get(off..off + 40) else {
            return out;
        };
        let g = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
        let (base, nfunc, nnames, aof, aon, aoo) = (g(16), g(20), g(24), g(28), g(32), g(36));
        let slice = |r: u32, count: u32, width: usize| -> Option<&[u8]> {
            let o = self.map_rva_loose(u64::from(r))?;
            Some(clamp(d, o, (count as usize).saturating_mul(width)))
        };
        let (Some(names), Some(ords), Some(funcs)) = (slice(aon, nnames, 4), slice(aoo, nnames, 2), slice(aof, nfunc, 4)) else {
            return out;
        };
        let mut named = std::collections::HashSet::new();
        for i in 0..nnames as usize {
            let Some(ordinal) = u16_at(ords, i * 2) else {
                break;
            };
            if (ordinal as usize) * 4 >= funcs.len() {
                return Vec::new();
            }
            let address = u32_at(funcs, ordinal as usize * 4).unwrap_or(0);
            if address == 0 {
                continue;
            }
            let Some(name_rva) = u32_at(names, i * 4) else {
                continue;
            };
            let name = self.c_bytes_at(u64::from(name_rva), MAX_NAME).unwrap_or(b"");
            if !valid_function_name(name, true) {
                break;
            }
            named.insert(base.wrapping_add(u32::from(ordinal)));
            out.push(Export {
                ordinal: base.wrapping_add(u32::from(ordinal)),
                address,
                name: Some(String::from_utf8_lossy(name).into_owned()),
            });
        }
        for idx in 0..nfunc {
            if named.contains(&base.wrapping_add(idx)) {
                continue;
            }
            let Some(address) = u32_at(funcs, idx as usize * 4) else {
                break;
            };
            if address == 0 {
                continue;
            }
            out.push(Export { ordinal: base.wrapping_add(idx), address, name: None });
        }
        out
    }
}

#[cfg(test)]
mod lenient_tests {
    use super::*;

    fn put(d: &mut [u8], at: usize, bytes: &[u8]) {
        d[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A 32-bit image whose `descriptors` import descriptors all share one table of `thunks` ordinal imports.
    fn shared_thunk_table(descriptors: usize, thunks: usize) -> Image {
        let (dir, names, table) = (0x1000usize, 0x1000 + 20 * (descriptors + 1), 0x1000 + 20 * (descriptors + 1) + 0x10);
        let end = table + 4 * (thunks + 1);
        let mut d = vec![0u8; 0x200 + end - 0x1000];
        put(&mut d, 0, b"MZ");
        put(&mut d, 0x3C, &0x80u32.to_le_bytes());
        put(&mut d, 0x80, b"PE\0\0");
        put(&mut d, 0x84, &0x14Cu16.to_le_bytes());
        put(&mut d, 0x86, &1u16.to_le_bytes());
        put(&mut d, 0x84 + 16, &224u16.to_le_bytes());
        let opt = 0x98;
        put(&mut d, opt, &0x10Bu16.to_le_bytes());
        put(&mut d, opt + 28, &0x400000u32.to_le_bytes());
        put(&mut d, opt + 32, &0x1000u32.to_le_bytes());
        put(&mut d, opt + 36, &0x200u32.to_le_bytes());
        put(&mut d, opt + 56, &((end + 0xFFF) as u32 & !0xFFF).to_le_bytes());
        put(&mut d, opt + 60, &0x200u32.to_le_bytes());
        put(&mut d, opt + 92, &16u32.to_le_bytes());
        put(&mut d, opt + 96 + 8, &(dir as u32).to_le_bytes());
        put(&mut d, opt + 96 + 8 + 4, &(20 * descriptors as u32).to_le_bytes());
        let section = opt + 224;
        put(&mut d, section, b".idata");
        for (field, value) in [(8, (end - 0x1000) as u32), (12, 0x1000), (16, (end - 0x1000) as u32), (20, 0x200)] {
            put(&mut d, section + field, &value.to_le_bytes());
        }
        let file = |rva: usize| rva - 0x1000 + 0x200;
        for i in 0..descriptors {
            let at = file(dir + 20 * i);
            put(&mut d, at, &(table as u32).to_le_bytes());
            put(&mut d, at + 12, &(names as u32).to_le_bytes());
            put(&mut d, at + 16, &(table as u32).to_le_bytes());
        }
        put(&mut d, file(names), b"a.dll\0");
        for i in 0..thunks {
            put(&mut d, file(table + 4 * i), &(0x8000_0001u32).to_le_bytes());
        }
        Image::from_vec("shared.exe", d).expect("a parsable image")
    }

    #[test]
    fn the_lenient_walk_reads_a_bounded_number_of_thunks() {
        // 400 descriptors over one table of 20000 thunks: 8M imports without a budget.
        let imports = shared_thunk_table(400, 20_000).imports_lenient();
        assert!(imports.len() <= LENIENT_MAX_THUNKS as usize, "{} imports", imports.len());
        assert!(!imports.is_empty());
        // A small table is read whole.
        assert_eq!(shared_thunk_table(3, 10).imports_lenient().len(), 30);
    }
}
