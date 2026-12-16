//! The `scan` lane: decoded instruction rows with Ghidra-style text over the stored listing.
//!
//! Bytes and extents come from the program database; the text is rendered from capstone's
//! semantic operand detail in Ghidra's exact conventions (uppercase registers and mnemonics,
//! lowercase size annotations, `ptr`, hex immediates, resolved rip-relative addresses).
use capstone::Capstone;
use capstone::arch::x86::{ArchMode, X86OperandType};
use capstone::arch::{ArchOperand, BuildsCapstone};
use ghidra_progdb::Address;
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::error::{Error, Result};
use crate::program::address_text;

/// Render one operand in Ghidra's default representation.
fn render_operand(cs: &Capstone, op: &capstone::arch::x86::X86Operand, insn_addr: u64, insn_len: usize, mnemonic: &str) -> String {
    match op.op_type {
        X86OperandType::Reg(reg) => cs.reg_name(reg).unwrap_or_default().to_uppercase(),
        X86OperandType::Imm(v) => {
            if v < 0 {
                format!("-0x{:x}", v.unsigned_abs())
            } else {
                format!("0x{v:x}")
            }
        }
        X86OperandType::Mem(mem) => {
            let mut inner = String::new();
            let base = cs.reg_name(mem.base()).unwrap_or_default().to_uppercase();
            let index = cs.reg_name(mem.index()).unwrap_or_default().to_uppercase();
            let rip_relative = base == "RIP" || base == "EIP";
            if rip_relative {
                // Ghidra prints the resolved absolute address.
                let target = (insn_addr + insn_len as u64).wrapping_add(mem.disp() as u64);
                inner = format!("0x{target:x}");
            } else {
                let disp_text = |d: i64, first: bool| -> String {
                    if d < 0 {
                        if first { format!("-0x{:x}", d.unsigned_abs()) } else { format!(" + -0x{:x}", d.unsigned_abs()) }
                    } else if first {
                        format!("0x{d:x}")
                    } else {
                        format!(" + 0x{d:x}")
                    }
                };
                if !base.is_empty() {
                    inner.push_str(&base);
                    if !index.is_empty() {
                        inner.push_str(" + ");
                        inner.push_str(&index);
                        inner.push_str(&format!("*0x{:x}", mem.scale()));
                    }
                    if mem.disp() != 0 {
                        inner.push_str(&disp_text(mem.disp(), false));
                    }
                } else if !index.is_empty() {
                    if mem.disp() != 0 {
                        inner.push_str(&disp_text(mem.disp(), true));
                        inner.push_str(" + ");
                    }
                    inner.push_str(&index);
                    inner.push_str(&format!("*0x{:x}", mem.scale()));
                } else {
                    inner.push_str(&disp_text(mem.disp(), true));
                }
            }
            let size = match op.size {
                1 => "byte",
                2 => "word",
                4 => "dword",
                6 => "fword",
                8 => "qword",
                10 => "tbyte",
                16 => "xmmword",
                32 => "ymmword",
                64 => "zmmword",
                _ => "",
            };
            if size.is_empty() || mnemonic == "LEA" {
                format!("[{inner}]")
            } else {
                let seg = cs.reg_name(mem.segment()).unwrap_or_default().to_uppercase();
                if seg.is_empty() { format!("{size} ptr [{inner}]") } else { format!("{size} ptr {seg}:[{inner}]") }
            }
        }
        _ => String::new(),
    }
}

/// The options of a `scan`: which of the decoded instructions are rows, and where the walk ends.
#[derive(Default)]
pub struct Filter {
    /// The last address an instruction may start at.
    pub end: Option<u64>,
    /// Lower-case text the mnemonic contains.
    pub mnemonic: String,
    /// Lower-case text the operands contain.
    pub operand: String,
    /// Searched in `MNEMONIC operands`.
    pub regex: Option<Regex>,
}

impl Filter {
    /// The filter of a request's `options`; `end` is already an address.
    ///
    /// # Errors
    ///
    /// `Unsupported` for a regex Java might read differently.
    pub fn new(end: Option<u64>, mnemonic: &str, operand: &str, regex: &str) -> Result<Self> {
        let regex = if regex.is_empty() { None } else { Some(crate::javare::compile(regex)?) };
        Ok(Self { end, mnemonic: mnemonic.to_lowercase(), operand: operand.to_lowercase(), regex })
    }

    fn accepts(&self, mnemonic: &str, operands: &str) -> bool {
        mnemonic.to_lowercase().contains(&self.mnemonic)
            && operands.to_lowercase().contains(&self.operand)
            && self.regex.as_ref().is_none_or(|regex| regex.is_match(&format!("{mnemonic} {operands}")))
    }
}

/// Answer the `scan` action: decoded instructions forward of an address.
pub fn scan_answer(
    program: &crate::program::StaticProgram,
    address: u64,
    limit: usize,
    filter: &Filter,
    out: &mut Map<String, Value>,
) -> Result<()> {
    let default_space = program.default_space().to_owned();
    let start = address;
    if filter.end.is_some_and(|end| end < start) {
        return Err(Error::unsupported("scan end precedes its start (the engine words that error)"));
    }
    let rows = program.db().instructions().map_err(|e| Error::failed(format!("instructions: {e}")))?;
    let mut starts: Vec<u64> = rows
        .iter()
        .filter_map(|r| match r.address {
            Address::Space { ref space, offset } if *space == default_space && offset >= start => Some(offset),
            _ => None,
        })
        .collect();
    starts.sort_unstable();

    let cs = Capstone::new().x86().mode(ArchMode::Mode64).detail(true).build().map_err(|e| Error::failed(format!("capstone: {e}")))?;
    let mut rows_out: Vec<Value> = Vec::new();
    let mut scanned: u64 = 0;
    let mut next: Option<u64> = None;
    let mut idx = 0usize;
    let mut past_end = false;
    while idx < starts.len() && scanned < 2000 && rows_out.len() < limit {
        let addr = starts[idx];
        if filter.end.is_some_and(|end| addr > end) {
            past_end = true;
            break;
        }
        idx += 1;
        let probe = program.read_bytes(addr, 15).map_err(|e| Error::failed(format!("bytes at {addr:x}: {e}")))?;
        let Some(len) = crate::x86len::instruction_len(&probe) else {
            return Err(Error::unsupported("an instruction form the length decoder declines"));
        };
        let bytes = &probe[..len];
        scanned += 1;
        next = Some(addr + len as u64);

        let decoded = cs.disasm_all(bytes, addr).map_err(|e| Error::failed(format!("capstone decode: {e}")))?;
        let Some(insn) = decoded.iter().next() else {
            return Err(Error::unsupported("capstone declines an instruction the listing holds"));
        };
        let detail = cs.insn_detail(insn).map_err(|e| Error::failed(format!("capstone detail: {e}")))?;
        let arch = detail.arch_detail();
        let raw0 = insn.mnemonic().unwrap_or("").to_uppercase();
        let mut raw_mnemonic = raw0.clone();
        for prefix in ["LOCK ", "REPNE ", "REPE ", "REP "] {
            if let Some(rest) = raw0.strip_prefix(prefix) {
                let tag = prefix.trim_end();
                raw_mnemonic = format!("{}.{}", rest.split_whitespace().next().unwrap_or(""), tag);
                break;
            }
        }
        let mnemonic = match raw_mnemonic.as_str() {
            "JE" => "JZ".to_string(),
            "JNE" => "JNZ".to_string(),
            "JB" => "JC".to_string(),
            "JAE" => "JNC".to_string(),
            "CMOVE" => "CMOVZ".to_string(),
            "CMOVNE" => "CMOVNZ".to_string(),
            "JPE" => "JP".to_string(),
            "JPO" => "JNP".to_string(),
            "MOVABS" => "MOV".to_string(),
            "SETE" => "SETZ".to_string(),
            "SETNE" => "SETNZ".to_string(),
            "SETB" => "SETC".to_string(),
            "SETAE" => "SETNC".to_string(),
            "CMOVAE" => "CMOVNC".to_string(),
            "CMOVB" => "CMOVC".to_string(),
            other => other.to_string(),
        };

        let mut parts: Vec<String> = Vec::new();
        for op in arch.operands() {
            if let ArchOperand::X86Operand(xop) = op {
                parts.push(render_operand(&cs, &xop, addr, len, &mnemonic));
            }
        }
        let base_mnemonic = mnemonic.split('.').next().unwrap_or("");
        if matches!(
            base_mnemonic,
            "MOVSB"
                | "MOVSW"
                | "MOVSD"
                | "MOVSQ"
                | "STOSB"
                | "STOSW"
                | "STOSD"
                | "STOSQ"
                | "LODSB"
                | "LODSW"
                | "LODSD"
                | "LODSQ"
                | "SCASB"
                | "SCASW"
                | "SCASD"
                | "SCASQ"
                | "CMPSB"
                | "CMPSW"
                | "CMPSD"
                | "CMPSQ"
        ) {
            let mut regs: Vec<String> = Vec::new();
            for op in arch.operands() {
                if let ArchOperand::X86Operand(xop) = op
                    && let X86OperandType::Mem(mem) = xop.op_type
                {
                    let reg = cs.reg_name(mem.base()).unwrap_or_default().to_uppercase();
                    if matches!(reg.as_str(), "RSI" | "RDI" | "ESI" | "EDI" | "SI" | "DI") {
                        regs.push(reg);
                    }
                }
            }
            if !regs.is_empty() {
                parts = regs;
            }
        }
        if matches!(base_mnemonic, "BT" | "BTC" | "BTR" | "BTS") {
            for p in parts.iter_mut() {
                for size in ["byte ptr ", "word ptr ", "dword ptr ", "qword ptr "] {
                    if p.starts_with(size) {
                        *p = p[size.len()..].to_string();
                        break;
                    }
                }
            }
        }
        if mnemonic == "NOP" && !parts.is_empty() {
            let count66 = bytes.iter().take_while(|b| **b == 0x66).count();
            let has66 = count66 == 1;
            for p in parts.iter_mut() {
                if has66 {
                    if p.starts_with("dword ptr") {
                        *p = p.replacen("dword ptr", "word ptr", 1);
                    }
                } else if p.starts_with("word ptr") {
                    *p = p.replacen("word ptr", "dword ptr", 1);
                }
            }
        }
        let operands = parts.join(", ");
        if !filter.accepts(&mnemonic, &operands) {
            continue;
        }
        let instruction = if parts.is_empty() { mnemonic.clone() } else { format!("{} {}", mnemonic, parts.join(",")) };
        let byte_text = bytes.iter().take(32).map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
        rows_out.push(json!({
            "address": format!("0x{}", address_text(addr)),
            "mnemonic": mnemonic,
            "operands": operands,
            "bytes": byte_text,
            "bytes_truncated": bytes.len() > 32,
            "instruction": instruction,
        }));
    }
    out.insert("instructions".into(), Value::Array(rows_out));
    out.insert("scanned".into(), json!(scanned));
    let more = !past_end && idx < starts.len() && next.is_none_or(|next| filter.end.is_none_or(|end| next <= end));
    out.insert("truncated".into(), json!(more));
    if more && let Some(n) = next {
        out.insert("next_cursor".into(), json!(format!("0x{}", address_text(n))));
    }
    out.insert("provenance".into(), json!("decoded instructions in saved Ghidra listing; mnemonic/operand are literal substrings, regex (case-insensitive) is matched against 'MNEMONIC operands'; no new disassembly"));
    Ok(())
}
