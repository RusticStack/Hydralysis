//! Byte-identical port of the PE32+ fixture builder in `tests/test_mcp_native.py`
//! (`build_pe` / `version_resource`): a small strictly-aligned executable with code,
//! strings, pdata, imports and an optional version resource. The frozen recordings
//! name these files by SHA-256, so the bytes must be exactly Python's.

use std::path::Path;

fn utf16(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    out.extend_from_slice(&[0, 0]);
    out
}

fn pad4(blob: &[u8]) -> Vec<u8> {
    let mut out = blob.to_vec();
    let padding = (4 - blob.len() % 4) % 4;
    out.extend(std::iter::repeat_n(0, padding));
    out
}

fn block(key: &str, value: &[u8], children: &[u8], kind: u16, value_length: u16) -> Vec<u8> {
    let mut head = Vec::new();
    head.extend_from_slice(&0u16.to_le_bytes());
    head.extend_from_slice(&value_length.to_le_bytes());
    head.extend_from_slice(&kind.to_le_bytes());
    head.extend_from_slice(&utf16(key));
    let head = pad4(&head);
    let mut joined = head;
    joined.extend_from_slice(value);
    let mut body = pad4(&joined);
    body.extend_from_slice(children);
    let mut out = Vec::new();
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&body[2..]);
    out
}

/// The version resource blob, ported from `version_resource`.
pub fn version_resource(version: &str, copyright_text: &str) -> Vec<u8> {
    let string = |key: &str, value: &str| pad4(&block(key, &utf16(value), b"", 1, (value.chars().count() + 1) as u16));
    let mut strings = string("FileVersion", version);
    strings.extend_from_slice(&string("LegalCopyright", copyright_text));
    let table = pad4(&block("040904B0", b"", &strings, 1, 0));
    let info = pad4(&block("StringFileInfo", b"", &table, 1, 0));
    let mut fixed = Vec::new();
    for word in [0xFEEF04BDu32, 0x10000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] {
        fixed.extend_from_slice(&word.to_le_bytes());
    }
    block("VS_VERSION_INFO", &fixed, &info, 0, fixed.len() as u16)
}

fn put(bytes: &mut [u8], offset: usize, data: &[u8]) {
    bytes[offset..offset + data.len()].copy_from_slice(data);
}

fn pack_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn pack_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn pack_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Builds the fixture PE bytes, ported from `build_pe`. With `version` the file
/// carries the version resource Python writes for `(c) café Corp`.
pub fn build_pe_bytes(version: Option<&str>) -> Vec<u8> {
    let mut text = vec![0u8; 0x200];
    put(&mut text, 0, &[0x48, 0x89, 0x5c, 0x24, 0x08]); // mov [rsp+8], rbx
    text[5] = 0xe8;
    pack_u32(&mut text, 6, (0x1100i32 - (0x1005 + 5)) as u32); // call 0x1100
    put(&mut text, 10, &[0x48, 0x8d, 0x05]);
    pack_u32(&mut text, 13, (0x2000i32 - (0x100A + 7)) as u32); // lea rax, [rip+...] -> 0x2000
    text[17] = 0xC3;
    put(&mut text, 0x100, &[0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0xc3]);

    let mut rdata = vec![0u8; 0x200];
    put(&mut rdata, 0, b"Hello Native Host\0");
    let mut wide: Vec<u8> = "Wide String Value".encode_utf16().flat_map(u16::to_le_bytes).collect();
    wide.extend_from_slice(&[0, 0]);
    put(&mut rdata, 0x40, &wide);

    let mut pdata = vec![0u8; 0x200];
    for (index, value) in [0x1000u32, 0x1020, 0x2100, 0x1100, 0x1110, 0x2100].iter().enumerate() {
        pack_u32(&mut pdata, 4 * index, *value);
    }

    let mut idata = vec![0u8; 0x200];
    for (index, value) in [0x4040u32, 0, 0, 0x40C0, 0x4060].iter().enumerate() {
        pack_u32(&mut idata, 4 * index, *value);
    }
    pack_u64(&mut idata, 0x40, 0x4080);
    pack_u64(&mut idata, 0x48, 0x40A0);
    pack_u64(&mut idata, 0x60, 0x4080);
    pack_u64(&mut idata, 0x68, 0x40A0);
    pack_u16(&mut idata, 0x80, 1);
    put(&mut idata, 0x82, b"ExitProcess\0");
    pack_u16(&mut idata, 0xA0, 2);
    put(&mut idata, 0xA2, b"GetLastError\0");
    put(&mut idata, 0xC0, b"KERNEL32.dll\0");

    let mut sections: Vec<(&[u8], u32, Vec<u8>, u32)> = vec![
        (b".text", 0x1000, text, 0x60000020),
        (b".rdata", 0x2000, rdata, 0x40000040),
        (b".pdata", 0x3000, pdata, 0x40000040),
        (b".idata", 0x4000, idata, 0xC0000040),
    ];
    let mut resource_dir = (0u32, 0u32);
    if let Some(version) = version {
        let blob = version_resource(version, "(c) caf\u{e9} Corp");
        let mut rsrc = vec![0u8; 0x400];
        // <IIHHHH at 0: two u32 then four u16; the last u16 (id entry count) is 1
        pack_u16(&mut rsrc, 14, 1);
        pack_u32(&mut rsrc, 16, 16);
        pack_u32(&mut rsrc, 20, 0x80000018); // type 16 -> dir at 0x18
        pack_u16(&mut rsrc, 0x18 + 14, 1);
        pack_u32(&mut rsrc, 0x28, 1);
        pack_u32(&mut rsrc, 0x28 + 4, 0x80000030); // id 1 -> dir at 0x30
        pack_u16(&mut rsrc, 0x30 + 14, 1);
        pack_u32(&mut rsrc, 0x40, 0x409);
        pack_u32(&mut rsrc, 0x44, 0x48); // lang -> data entry at 0x48
        pack_u32(&mut rsrc, 0x48, 0x5000 + 0x60);
        pack_u32(&mut rsrc, 0x4C, blob.len() as u32);
        put(&mut rsrc, 0x60, &blob);
        sections.push((b".rsrc", 0x5000, rsrc, 0x40000040));
        resource_dir = (0x5000, 0x400);
    }

    let mut header = vec![0u8; 0x400];
    put(&mut header, 0, b"MZ");
    pack_u32(&mut header, 0x3C, 0x80);
    put(&mut header, 0x80, b"PE\0\0");
    // COFF header: machine 0x8664, sections, timestamp 0x5F5E1000, opt size 240, characteristics 0x22
    pack_u16(&mut header, 0x84, 0x8664);
    pack_u16(&mut header, 0x86, sections.len() as u16);
    pack_u32(&mut header, 0x88, 0x5F5E1000);
    pack_u16(&mut header, 0x94, 240);
    pack_u16(&mut header, 0x96, 0x22);
    let optional = 0x98;
    pack_u16(&mut header, optional, 0x20B);
    header[optional + 2] = 14;
    pack_u32(&mut header, optional + 4, 0x200);
    pack_u32(&mut header, optional + 8, 0x600);
    pack_u32(&mut header, optional + 16, 0x1000);
    pack_u32(&mut header, optional + 20, 0x1000);
    pack_u64(&mut header, optional + 24, 0x140000000);
    pack_u32(&mut header, optional + 32, 0x1000);
    pack_u32(&mut header, optional + 36, 0x200);
    for (index, value) in [6u16, 0, 0, 0, 6, 0].iter().enumerate() {
        pack_u16(&mut header, optional + 40 + 2 * index, *value);
    }
    pack_u32(&mut header, optional + 56, 0x6000);
    pack_u32(&mut header, optional + 60, 0x400);
    pack_u32(&mut header, optional + 68, 3);
    pack_u32(&mut header, optional + 108, 16);
    let directories = optional + 112;
    pack_u32(&mut header, directories + 8, 0x4000);
    pack_u32(&mut header, directories + 12, 0x28); // import
    pack_u32(&mut header, directories + 16, resource_dir.0);
    pack_u32(&mut header, directories + 20, resource_dir.1); // resource
    pack_u32(&mut header, directories + 24, 0x3000);
    pack_u32(&mut header, directories + 28, 0x18); // exception

    let table = optional + 240;
    let mut data = header;
    let mut offset = 0x400u32;
    for (index, (name, rva, content, flags)) in sections.iter().enumerate() {
        let entry = table + 40 * index;
        let mut padded_name = [0u8; 8];
        padded_name[..name.len()].copy_from_slice(name);
        put(&mut data, entry, &padded_name);
        pack_u32(&mut data, entry + 8, content.len() as u32);
        pack_u32(&mut data, entry + 12, *rva);
        pack_u32(&mut data, entry + 16, content.len() as u32);
        pack_u32(&mut data, entry + 20, offset);
        pack_u32(&mut data, entry + 36, *flags);
        data.extend_from_slice(content);
        offset += content.len() as u32;
    }
    data
}

/// Writes the fixture PE to `path`, as `build_pe` does.
pub fn build_pe(path: &Path, version: Option<&str>) -> std::io::Result<()> {
    std::fs::write(path, build_pe_bytes(version))
}

/// The mutant executables of `Workspace.mutants` in `tests/test_mcp_differential.py`:
/// malformed and corner-case PEs the tools must refuse or read the way Python did.
/// Returns (name, bytes) pairs in the same construction order.
#[allow(clippy::vec_init_then_push)] // the pushes mirror the Python construction order line by line
pub fn mutants(plain: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    fn patched(plain: &[u8], edits: &[(usize, &[u8])]) -> Vec<u8> {
        let mut blob = plain.to_vec();
        for (offset, raw) in edits {
            blob[*offset..*offset + raw.len()].copy_from_slice(raw);
        }
        blob
    }

    let table = 0x98 + 240;
    let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();
    out.push(("empty.exe", Vec::new()));
    out.push(("short.exe", b"MZ".to_vec()));
    out.push(("short.exe", b"MZ".to_vec()));
    out.push(("zm.exe", [b"ZM".as_slice(), &[0u8; 62]].concat()));
    out.push(("magic.exe", [b"XX".as_slice(), &[0u8; 62]].concat()));
    let mut lfanew = b"MZ".to_vec();
    lfanew.extend_from_slice(&[0u8; 58]);
    lfanew.extend_from_slice(&0xFFFFu32.to_le_bytes());
    out.push(("lfanew.exe", lfanew));
    let stub = |mark: &[u8], tail: usize| {
        let mut blob = b"MZ".to_vec();
        blob.extend_from_slice(&[0u8; 58]);
        blob.extend_from_slice(&0x40u32.to_le_bytes());
        blob.extend_from_slice(mark);
        blob.extend(std::iter::repeat_n(0u8, tail));
        blob
    };
    out.push(("nosig.exe", stub(b"", 0)));
    for (kind, mark) in [("ne", b"NE\0\0"), ("le", b"LE\0\0"), ("lx", b"LX\0\0"), ("te", b"VZ\0\0"), ("xx", b"XY\0\0")] {
        out.push((
            match kind {
                "ne" => "ne.exe",
                "le" => "le.exe",
                "lx" => "lx.exe",
                "te" => "te.exe",
                _ => "xx.exe",
            },
            stub(mark, 32),
        ));
    }
    out.push(("nofile.exe", stub(b"PE\0\0", 0)));
    out.push(("noopt.exe", stub(b"PE\0\0", 20)));
    out.push(("nosections.exe", patched(plain, &[(0x86, &0u16.to_le_bytes())])));
    // layouts pefile reads in its own way: the host must give the same answer, by whichever route
    out.push(("unsorted.exe", patched(plain, &[(table + 12, &0x3000u32.to_le_bytes()), (table + 92, &0x1000u32.to_le_bytes())])));
    out.push(("lowalign.exe", patched(plain, &[(0x98 + 32, &[0x200u32.to_le_bytes(), 0x10u32.to_le_bytes()].concat())])));
    out.push(("nullsection.exe", patched(plain, &[(table + 40, &[0u8; 40])])));
    out.push(("badname.exe", patched(plain, &[(table, b"\xff\xfe.txt\0\0")])));
    out.push(("smallbase.exe", patched(plain, &[(0x98 + 24, &0x1000u64.to_le_bytes())])));
    out.push(("oddptr.exe", patched(plain, &[(table + 20, &0x401u32.to_le_bytes())])));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn sha256(data: &[u8]) -> String {
        Sha256::digest(data).iter().map(|byte| format!("{byte:02x}")).collect()
    }

    // Reference digests produced by the Python original (tests/test_mcp_native.py) on
    // any platform: the construction is pure bytes. `versioned` is the exact hash the
    // frozen recordings print in the fingerprint header of plain.exe built with 1.2.3.4.
    #[test]
    fn plain_matches_python_byte_for_byte() {
        let data = build_pe_bytes(None);
        assert_eq!(data.len(), 3072);
        assert_eq!(sha256(&data), "c8591e40194d15839cb46aaaee2259f21257249827adb9b2d78f1ab8065ee9f8");
    }

    #[test]
    fn versioned_matches_python_byte_for_byte() {
        let data = build_pe_bytes(Some("1.2.3.4"));
        assert_eq!(data.len(), 4096);
        assert_eq!(sha256(&data), "b4143f4c39e180b2d8145dda49a24ca95f03a2474fb27ace1db2669261e48a43");
    }

    #[test]
    fn version_resource_matches_python_byte_for_byte() {
        let blob = version_resource("1.2.3.4", "(c) caf\u{e9} Corp");
        assert_eq!(blob.len(), 264);
        assert_eq!(sha256(&blob), "ac4367ebd47425f5cfb4b740ec90af8789909468ca9ac1fca83d5fe16af3dc81");
    }

    // Reference digests of every mutant, produced by Workspace.mutants of the Python original.
    #[test]
    fn mutants_match_python_byte_for_byte() {
        let expected: &[(&str, usize, &str)] = &[
            ("badname.exe", 4096, "d96c54969da8821e7c8d09dbafc9b75df2af76a7cff03b273abf701a27f97dde"),
            ("empty.exe", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ("le.exe", 100, "0265a6b991691794bfcd5370f05d31e62734c4710d88edac9e3aaa4a945a52d1"),
            ("lfanew.exe", 64, "59ab33639d4bff39d66d4b71377e8e59267128d7fdde9b6f1557e88766252d10"),
            ("lowalign.exe", 4096, "7881b005b483eca1ca0e853461711befb2126370947e2a44f5c83bb972835a41"),
            ("lx.exe", 100, "385b8b54fb9467893bf1e51e6e0accfcc35aad91ad0e03ca573fa6f624ea6b2a"),
            ("magic.exe", 64, "0b93945fd1b3d80a6ef59d5a1b91053d40480ec808a5771854bb52ba989d60d4"),
            ("ne.exe", 100, "e37641b19ed7b52972657d693b9b26a63d7b8301af4138e37dbf4e5e693239bd"),
            ("nofile.exe", 68, "a62041514d88e5f81ab7810f0a637eda55e0e552e84636fef50665fea71cf31d"),
            ("noopt.exe", 88, "55a71028a1279df85fb9011e6e00a63e01b08a4fbb08a8811e70abf934c1f790"),
            ("nosections.exe", 4096, "f16da75a5cd961bab6481a7ad890dc8a031717fa5c6e75440247d829470ff140"),
            ("nosig.exe", 64, "7ce4f68e5fe57b02ef5b4db04087439c3ec77b492711e460aabbd47a25da618d"),
            ("nullsection.exe", 4096, "61038175651886ee49ca551b71abb7b11596263af7d0d00187ee06428cbb974d"),
            ("oddptr.exe", 4096, "04bbdaeb6d15618d4cbba54912daa45d6a3011377f548b180d7b7704b07a0825"),
            ("short.exe", 2, "9b8db510ef42b8ed54a3712636fda55a4f8cfcd5493e20b74ab00cd4f3979f2d"),
            ("smallbase.exe", 4096, "742f247e545c33e3fb17ee9076b45a35a43dbe02a9c2d3d2d98e766dfa61b292"),
            ("te.exe", 100, "550bc7413e96c6a97694bd1616dcdc126fae854823fb6ea5e29ae1fe236dd88d"),
            ("unsorted.exe", 4096, "da842f5b51ec90a78f7c4e96969f743abe8cb46abae464998cb31770ba7a7d78"),
            ("xx.exe", 100, "eecc56b52d7483a41e39687f378f74817c0cb007a410a99a89c783e86f750fcd"),
            ("zm.exe", 64, "41102ba23467f9f50f85f028f9ef8d54586a7ddfd132ec6e9f2db8bd32780656"),
        ];
        // Workspace.mutants runs on the versioned 1.2.3.4 plain.exe bytes, not the versionless build.
        let plain = build_pe_bytes(Some("1.2.3.4"));
        let built: std::collections::BTreeMap<&str, Vec<u8>> = mutants(&plain).into_iter().collect();
        assert_eq!(built.len(), expected.len());
        for (name, len, hash) in expected {
            let blob = &built[name];
            assert_eq!(blob.len(), *len, "{name}");
            assert_eq!(sha256(blob), *hash, "{name}");
        }
    }
}
