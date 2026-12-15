//! `tests/test_mcp_native.py`'s `Host` and PE builder: the native host on pipes, replies read by a
//! thread so a test can wait with a timeout, plus the handcrafted PE32+ the suites build.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use serde_json::{Value, json};

/// The native host on pipes: `HYDRALYSIS_MCP_ENV_TTL_S=0`, the checkout as the working folder (a
/// relative path in a request resolves there, as when Python's answers were recorded).
pub struct Host {
    process: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Option<Vec<u8>>>,
    pub counter: u64,
}

impl Host {
    pub fn new(extra_env: &[(String, String)]) -> Option<Self> {
        let exe = crate::host::exe_path()?;
        let mut command = Command::new(exe);
        command
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .env("HYDRALYSIS_MCP_ENV_TTL_S", "0")
            .current_dir(crate::testlib::repository());
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let mut process = command.spawn().unwrap();
        let stdin = process.stdin.take().unwrap();
        let stdout = process.stdout.take().unwrap();
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = sender.send(None);
                        return;
                    }
                    Ok(_) => {
                        let _ = sender.send(Some(buf.clone()));
                    }
                }
            }
        });
        Some(Self { process, stdin: Some(stdin), lines, counter: 0 })
    }

    /// The server process id, for the process-snapshot assertions (`children_of`).
    pub fn pid(&self) -> u32 {
        self.process.id()
    }

    pub fn send(&mut self, message: &[u8]) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(message).unwrap();
        stdin.flush().unwrap();
    }

    pub fn send_json(&mut self, message: &Value) {
        let mut raw = crate::pyjson::py_dumps(message).into_bytes();
        raw.push(b'\n');
        self.send(&raw);
    }

    pub fn line(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.lines.recv_timeout(timeout).ok().flatten()
    }

    pub fn request(&mut self, method: &str, params: Option<Value>, timeout: Duration) -> Option<Vec<u8>> {
        self.counter += 1;
        let mut message = json!({"jsonrpc": "2.0", "id": self.counter, "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        self.send_json(&message);
        self.line(timeout)
    }

    pub fn call(&mut self, tool: &str, arguments: Option<Value>) -> Value {
        let mut params = json!({"name": tool});
        if let Some(arguments) = arguments {
            params["arguments"] = arguments;
        }
        let line = self
            .request("tools/call", Some(params), Duration::from_secs(60))
            .unwrap_or_else(|| panic!("no reply to the {tool} call within 60s"));
        serde_json::from_slice::<Value>(&line).unwrap()["result"].clone()
    }

    /// The process killed and reaped, its stdin dropped, as python's `process.kill(); wait(); close()` of the doomed host.
    pub fn kill(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        drop(self.stdin.take());
    }

    pub fn close(&mut self) {
        drop(self.stdin.take());
        // python: wait 30s, kill if still running
        let started = std::time::Instant::now();
        loop {
            match self.process.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if started.elapsed() < Duration::from_secs(30) => std::thread::sleep(Duration::from_millis(50)),
                _ => {
                    let _ = self.process.kill();
                    let _ = self.process.wait();
                    return;
                }
            }
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if self.process.try_wait().ok().flatten().is_none() {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

// ---- a small PE32+ with code, strings, pdata, imports and (optionally) a version resource ----

fn utf16(text: &str) -> Vec<u8> {
    let mut out: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    out.extend([0, 0]);
    out
}

fn pad4(mut blob: Vec<u8>) -> Vec<u8> {
    while !blob.len().is_multiple_of(4) {
        blob.push(0);
    }
    blob
}

fn block(key: &str, value: &[u8], children: &[u8], kind: u16, value_length: u16) -> Vec<u8> {
    let mut head = Vec::new();
    head.extend(0u16.to_le_bytes());
    head.extend(value_length.to_le_bytes());
    head.extend(kind.to_le_bytes());
    head.extend(utf16(key));
    let head = pad4(head);
    let mut body = head;
    body.extend(value);
    let body = pad4(body);
    let mut body = body;
    body.extend(children);
    let total = body.len() as u16;
    let mut out = Vec::new();
    out.extend(total.to_le_bytes());
    out.extend(&body[2..]);
    out
}

pub fn version_resource(version: &str, copyright_text: &str) -> Vec<u8> {
    let string = |key: &str, value: &str| pad4(block(key, &utf16(value), b"", 1, (value.chars().count() + 1) as u16));
    let mut children = string("FileVersion", version);
    children.extend(string("LegalCopyright", copyright_text));
    let table = block("040904B0", b"", &children, 1, 0);
    let info = block("StringFileInfo", b"", &pad4(table), 1, 0);
    let mut fixed = Vec::new();
    for word in [0xFEEF04BDu32, 0x10000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] {
        fixed.extend(word.to_le_bytes());
    }
    block("VS_VERSION_INFO", &fixed, &pad4(info), 0, fixed.len() as u16)
}

/// A strictly aligned PE32+ whose .text calls 0x1100, loads a string and returns; imports from
/// KERNEL32. Byte-transcribed from the python builder.
pub fn build_pe(path: &std::path::Path, version: Option<&str>) {
    let mut text = vec![0u8; 0x200];
    text[0..5].copy_from_slice(&[0x48, 0x89, 0x5c, 0x24, 0x08]);
    text[5] = 0xe8;
    text[6..10].copy_from_slice(&((0x1100i32 - (0x1005 + 5)).to_le_bytes()));
    text[10] = 0x48;
    text[11] = 0x8d;
    text[12] = 0x05;
    text[13..17].copy_from_slice(&((0x2000i32 - (0x100A + 7)).to_le_bytes()));
    text[17] = 0xC3;
    text[0x100..0x107].copy_from_slice(&[0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0xc3]);
    let mut rdata = vec![0u8; 0x200];
    rdata[0..18].copy_from_slice(b"Hello Native Host\0");
    let mut wide: Vec<u8> = "Wide String Value".encode_utf16().flat_map(u16::to_le_bytes).collect();
    wide.extend([0, 0]);
    rdata[0x40..0x40 + wide.len()].copy_from_slice(&wide);
    let mut pdata = vec![0u8; 0x200];
    for (index, word) in [0x1000u32, 0x1020, 0x2100, 0x1100, 0x1110, 0x2100].into_iter().enumerate() {
        pdata[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    let mut idata = vec![0u8; 0x200];
    for (index, word) in [0x4040u32, 0, 0, 0x40C0, 0x4060].into_iter().enumerate() {
        idata[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    for (index, word) in [0x4080u64, 0x40A0].into_iter().enumerate() {
        idata[0x40 + index * 8..0x40 + index * 8 + 8].copy_from_slice(&word.to_le_bytes());
        idata[0x60 + index * 8..0x60 + index * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    let mut entry = 1u16.to_le_bytes().to_vec();
    entry.extend(b"ExitProcess\0");
    idata[0x80..0x80 + entry.len()].copy_from_slice(&entry);
    let mut entry = 2u16.to_le_bytes().to_vec();
    entry.extend(b"GetLastError\0");
    idata[0xA0..0xA0 + entry.len()].copy_from_slice(&entry);
    idata[0xC0..0xC0 + 13].copy_from_slice(b"KERNEL32.dll\0");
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
        // the resource tree, transcribed field for field
        rsrc[12..14].copy_from_slice(&0u16.to_le_bytes());
        rsrc[14..16].copy_from_slice(&1u16.to_le_bytes());
        rsrc[16..20].copy_from_slice(&16u32.to_le_bytes());
        rsrc[20..24].copy_from_slice(&0x80000018u32.to_le_bytes());
        rsrc[0x18 + 12..0x18 + 14].copy_from_slice(&0u16.to_le_bytes());
        rsrc[0x18 + 14..0x18 + 16].copy_from_slice(&1u16.to_le_bytes());
        rsrc[0x28..0x2c].copy_from_slice(&1u32.to_le_bytes());
        rsrc[0x2c..0x30].copy_from_slice(&0x80000030u32.to_le_bytes());
        rsrc[0x30 + 12..0x30 + 14].copy_from_slice(&0u16.to_le_bytes());
        rsrc[0x30 + 14..0x30 + 16].copy_from_slice(&1u16.to_le_bytes());
        rsrc[0x40..0x44].copy_from_slice(&0x409u32.to_le_bytes());
        rsrc[0x44..0x48].copy_from_slice(&0x48u32.to_le_bytes());
        rsrc[0x48..0x4c].copy_from_slice(&(0x5000u32 + 0x60).to_le_bytes());
        rsrc[0x4c..0x50].copy_from_slice(&(blob.len() as u32).to_le_bytes());
        rsrc[0x60..0x60 + blob.len()].copy_from_slice(&blob);
        resource_dir = (0x5000, 0x400);
        sections.push((b".rsrc", 0x5000, rsrc, 0x40000040));
    }
    let mut header = vec![0u8; 0x400];
    header[0..2].copy_from_slice(b"MZ");
    header[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    header[0x80..0x84].copy_from_slice(b"PE\0\0");
    header[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    header[0x86..0x88].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    header[0x88..0x8c].copy_from_slice(&0x5F5E1000u32.to_le_bytes());
    header[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    header[0x96..0x98].copy_from_slice(&0x22u16.to_le_bytes());
    let optional = 0x98;
    header[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    header[optional + 2] = 14;
    for (offset, word) in [(4, 0x200u32), (8, 0x600), (12, 0), (16, 0x1000), (20, 0x1000)] {
        header[optional + offset..optional + offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    header[optional + 24..optional + 32].copy_from_slice(&0x140000000u64.to_le_bytes());
    header[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    header[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
    for (offset, word) in [(40, 6u16), (42, 0), (44, 0), (46, 0), (48, 6), (50, 0)] {
        header[optional + offset..optional + offset + 2].copy_from_slice(&word.to_le_bytes());
    }
    for (offset, word) in [(56, 0x6000u32), (60, 0x400), (64, 0), (68, 3)] {
        header[optional + offset..optional + offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    header[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    let directories = optional + 112;
    header[directories + 8..directories + 12].copy_from_slice(&0x4000u32.to_le_bytes());
    header[directories + 12..directories + 16].copy_from_slice(&0x28u32.to_le_bytes());
    header[directories + 16..directories + 20].copy_from_slice(&resource_dir.0.to_le_bytes());
    header[directories + 20..directories + 24].copy_from_slice(&resource_dir.1.to_le_bytes());
    header[directories + 24..directories + 28].copy_from_slice(&0x3000u32.to_le_bytes());
    header[directories + 28..directories + 32].copy_from_slice(&0x18u32.to_le_bytes());
    let table = optional + 240;
    let mut data = header;
    let mut offset = 0x400u32;
    for (index, (name, rva, content, flags)) in sections.iter().enumerate() {
        let at = table + 40 * index;
        let mut padded = [0u8; 8];
        padded[..name.len()].copy_from_slice(name);
        data[at..at + 8].copy_from_slice(&padded);
        data[at + 8..at + 12].copy_from_slice(&(content.len() as u32).to_le_bytes());
        data[at + 12..at + 16].copy_from_slice(&rva.to_le_bytes());
        data[at + 16..at + 20].copy_from_slice(&(content.len() as u32).to_le_bytes());
        data[at + 20..at + 24].copy_from_slice(&offset.to_le_bytes());
        data[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
        data.extend(content.iter());
        offset += content.len() as u32;
    }
    std::fs::write(path, &data).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The builder reproduces python's bytes exactly: hashes pinned from the python builder itself.
    /// The versioned hash b4143f4c… is the same exe the frozen workspace recordings carry.
    #[test]
    fn the_built_pe_matches_the_python_bytes() {
        let scratch = crate::testlib::scratch();
        let plain = scratch.path().join("plain.exe");
        build_pe(&plain, None);
        let bytes = std::fs::read(&plain).unwrap();
        assert_eq!(bytes.len(), 3072);
        assert_eq!(sha256_hex(&bytes), "c8591e40194d15839cb46aaaee2259f21257249827adb9b2d78f1ab8065ee9f8");

        let versioned = scratch.path().join("versioned.exe");
        build_pe(&versioned, Some("1.2.3.4"));
        let bytes = std::fs::read(&versioned).unwrap();
        assert_eq!(bytes.len(), 4096);
        assert_eq!(sha256_hex(&bytes), "b4143f4c39e180b2d8145dda49a24ca95f03a2474fb27ace1db2669261e48a43");
    }
}
