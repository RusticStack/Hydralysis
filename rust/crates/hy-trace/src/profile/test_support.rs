//! A synthetic PE32 for the profile tests, the twin of `image` in `tests/test_pe.py` with a real export directory in place
//! of the Python test's injected `export_rva`.

/// The bytes of a PE32 whose 0x20-byte `.text` at RVA 0x1000 holds TEXT, with `.data` at 0x2000 and, when EXPORTS is not
/// empty, an `.edata` at 0x3000 naming them.
pub fn pe_bytes(text: &[u8], exports: &[(&str, u32)]) -> Vec<u8> {
    let sections: u16 = if exports.is_empty() { 2 } else { 3 };
    let mut data = vec![0u8; 0x240];
    data[..2].copy_from_slice(b"MZ");
    put32(&mut data, 0x3C, 0x80);
    data[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut data, 0x84, 0x14C);
    put16(&mut data, 0x86, sections);
    put16(&mut data, 0x94, 224);
    put16(&mut data, 0x96, 0x102);
    let opt = 0x98;
    put16(&mut data, opt, 0x10B);
    put32(&mut data, opt + 16, 0x1000);
    put32(&mut data, opt + 28, 0x40_0000);
    put32(&mut data, opt + 32, 0x1000);
    put32(&mut data, opt + 36, 0x200);
    put32(&mut data, opt + 56, 0x4000);
    put32(&mut data, opt + 60, 0x200);
    put32(&mut data, opt + 92, 16);
    section(&mut data, opt + 224, b".text", 0x100, 0x1000, 0x20, 0x200, 0x6000_0020);
    section(&mut data, opt + 264, b".data", 0x20, 0x2000, 0x20, 0x220, 0xC000_0040);
    let mut body = text.to_vec();
    body.resize(0x20, 0x90);
    data[0x200..0x220].copy_from_slice(&body);
    for chunk in data[0x220..0x240].chunks_mut(4) {
        chunk.copy_from_slice(b"DATA");
    }
    if !exports.is_empty() {
        let table = export_table(exports);
        // on a file-alignment boundary: pefile rounds a raw pointer down to one
        section(&mut data, opt + 304, b".edata", table.len() as u32, 0x3000, table.len() as u32, 0x400, 0x4000_0040);
        put32(&mut data, opt + 96, 0x3000);
        put32(&mut data, opt + 100, table.len() as u32);
        data.resize(0x400, 0);
        data.extend(table);
    }
    data
}

/// An export directory at RVA 0x3000, names sorted as the format requires.
fn export_table(exports: &[(&str, u32)]) -> Vec<u8> {
    const RVA: u32 = 0x3000;
    let count = exports.len() as u32;
    let mut sorted: Vec<(&str, u32)> = exports.to_vec();
    sorted.sort();
    let functions = 40u32;
    let names = functions + 4 * count;
    let ordinals = names + 4 * count;
    let dll_name = ordinals + 2 * count;
    let mut strings = b"main.exe\0".to_vec();
    let mut name_rvas = Vec::new();
    for (name, _) in &sorted {
        name_rvas.push(RVA + dll_name + strings.len() as u32);
        strings.extend(name.as_bytes());
        strings.push(0);
    }
    let mut table = vec![0u8; dll_name as usize];
    put32(&mut table, 12, RVA + dll_name);
    put32(&mut table, 16, 1);
    put32(&mut table, 20, count);
    put32(&mut table, 24, count);
    put32(&mut table, 28, RVA + functions);
    put32(&mut table, 32, RVA + names);
    put32(&mut table, 36, RVA + ordinals);
    for (index, (_, address)) in sorted.iter().enumerate() {
        put32(&mut table, functions as usize + 4 * index, *address);
        put32(&mut table, names as usize + 4 * index, name_rvas[index]);
        put16(&mut table, ordinals as usize + 2 * index, index as u16);
    }
    table.extend(strings);
    table
}

#[expect(clippy::too_many_arguments, reason = "one row of the section table")]
fn section(data: &mut [u8], at: usize, name: &[u8], virtual_size: u32, rva: u32, raw_size: u32, raw_offset: u32, flags: u32) {
    data[at..at + name.len()].copy_from_slice(name);
    put32(data, at + 8, virtual_size);
    put32(data, at + 12, rva);
    put32(data, at + 16, raw_size);
    put32(data, at + 20, raw_offset);
    put32(data, at + 36, flags);
}

fn put16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
