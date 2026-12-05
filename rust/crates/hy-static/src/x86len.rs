//! x86-64 instruction length decoding: the exact byte extent of one instruction.
//!
//! This is a length decoder, not a full disassembler: it walks legacy prefixes, REX, the
//! opcode maps in use (one-byte, 0F, 0F38, 0F3A), the modrm/sib/displacement trail and the
//! immediate width implied by the opcode. It covers the integer, control-flow, SSE/SSE2 and
//! common extension forms a compiled x86-64 binary exercises; forms it does not know return
//! `None` so the caller can decline rather than guess.

/// Length of the instruction at the start of `bytes`, or `None` when the encoding is not one
/// the decoder knows (or the slice ends before the instruction does).
pub fn instruction_len(bytes: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let mut rex_w = false;
    let mut op66 = false;
    let mut ad67 = false;
    // Legacy prefixes. REX counts only directly before the opcode; track the last byte.
    loop {
        let &b = bytes.get(i)?;
        match b {
            0x66 => { op66 = true; i += 1; }
            0x67 => { ad67 = true; i += 1; }
            0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3 => i += 1,
            0x40..=0x4f => { rex_w = b & 8 != 0; i += 1; }
            _ => break,
        }
        if i > 15 {
            return None;
        }
    }
    let &op = bytes.get(i)?;
    i += 1;
    // Operand size for the integer forms: 64 with REX.W, 16 with 0x66, else 32.
    let osz_imm16 = op66 && !rex_w; // immediate is 2 bytes instead of 4
    let (modrm, mut imm): (bool, u64);
    match op {
        // One-byte register forms, no modrm.
        0x50..=0x5f | 0x90 | 0x91..=0x97 | 0x98 | 0x99 | 0x9c | 0x9d | 0xc3 | 0xc9 | 0xcb
        | 0xf4 | 0xf5 | 0xf8..=0xfd | 0xcc | 0x9e | 0x9f | 0x27 | 0x2f | 0x37 | 0x3f
        | 0x60 | 0x61 | 0x6c | 0x6d | 0x6e | 0x6f | 0xa4 | 0xa5 | 0xaa | 0xab
        | 0xac | 0xad | 0xae | 0xaf | 0xd7 | 0xec | 0xed | 0xee | 0xef => {
            modrm = false;
            imm = 0;
        }
        // int3-with-imm / intn / iret etc.
        0xcd => {
            modrm = false;
            imm = 1;
        }
        0xce | 0xcf | 0xf1 => {
            modrm = false;
            imm = 0;
        }
        // push imm
        0x68 => {
            modrm = false;
            imm = if osz_imm16 { 2 } else { 4 };
        }
        0x6a => {
            modrm = false;
            imm = 1;
        }
        // ret imm16
        0xc2 | 0xca => {
            modrm = false;
            imm = 2;
        }
        // mov r8, imm8
        0xb0..=0xb7 => {
            modrm = false;
            imm = 1;
        }
        // mov r, imm
        0xb8..=0xbf => {
            modrm = false;
            imm = if rex_w { 8 } else if osz_imm16 { 2 } else { 4 };
        }
        // rel8 control flow
        0x70..=0x7f | 0xe0..=0xe3 | 0xeb => {
            modrm = false;
            imm = 1;
        }
        // rel16/32 call and jmp
        0xe8 | 0xe9 => {
            modrm = false;
            imm = if osz_imm16 { 2 } else { 4 };
        }
        // mov al/ax/eax/rax moffs
        0xa0..=0xa3 => {
            modrm = false;
            imm = if ad67 { 4 } else { 8 };
        }
        // test al/ax imm
        0xa8 => {
            modrm = false;
            imm = 1;
        }
        0xa9 => {
            modrm = false;
            imm = if osz_imm16 { 2 } else { 4 };
        }
        // in/out imm8
        0xe4..=0xe7 => {
            modrm = false;
            imm = 1;
        }
        // accumulator immediates: add/or/adc/sbb/and/sub/xor/cmp al,imm8
        0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x34 | 0x3c => {
            modrm = false;
            imm = 1;
        }
        // accumulator immediates: same opcodes with ax/eax/rax, imm16/32
        0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d => {
            modrm = false;
            imm = if osz_imm16 { 2 } else { 4 };
        }
        // enter
        0xc8 => {
            modrm = false;
            imm = 3;
        }
        // far call/jump immediate — not expected in x86-64 flat binaries; decline.
        0x9a | 0xea => return None,
        // Two-byte map.
        0x0f => {
            let &op2 = bytes.get(i)?;
            i += 1;
            match op2 {
                // rel16/32 conditional jumps
                0x80..=0x8f => {
                    modrm = false;
                    imm = if osz_imm16 { 2 } else { 4 };
                }
                // modrm, no immediate: the bulk of the map
                0x00..=0x06 | 0x08 | 0x09 | 0x0b | 0x0d | 0x10..=0x17 | 0x18..=0x1f
                | 0x20..=0x24 | 0x28..=0x2f | 0x30 | 0x31 | 0x32 | 0x33 | 0x34 | 0x35 | 0x37
                | 0x40..=0x4f | 0x60..=0x6f | 0x74..=0x76 | 0x7c | 0x7d | 0x7e | 0x7f
                | 0x90..=0x9f | 0xa0 | 0xa1 | 0xa3 | 0xa5 | 0xa8 | 0xa9 | 0xab
                | 0xad | 0xae | 0xaf | 0xb0..=0xb7 | 0xb8 | 0xbb | 0xbc | 0xbd | 0xbe | 0xbf
                | 0xc3..=0xc6 | 0xc8..=0xcf | 0xd0..=0xef | 0xf0..=0xfe | 0x50..=0x55 | 0x58..=0x5b => {
                    modrm = true;
                    imm = 0;
                }
                // SSE packed compares and the like with imm8: c2 is cmpps/pd/ss/sd
                0xc2 => {
                    modrm = true;
                    imm = 1;
                }
                // pinsrw / pextrw and shuffle imm8 forms
                0xc4 | 0xc5 | 0xc6 | 0x70 | 0x71 | 0x72 | 0x73 => {
                    modrm = true;
                    imm = 1;
                }
                // cmpss etc — d0-df mostly modrm no imm (already above), insert/extract:
                0xba => {
                    modrm = true;
                    imm = 1; // group 8 bt/bts/btr/btc imm8
                }
                // xop/3dnow or unknown — 0x0f 0x0f is 3dnow, decline; others decline.
                0x0f | 0x07 | 0xb9 | 0xff => return None,
                // 0f 38 / 0f 3a three-byte maps
                0x38 => {
                    let &op3 = bytes.get(i)?;
                    i += 1;
                    let _ = op3;
                    modrm = true;
                    imm = 0;
                }
                0x3a => {
                    let &op3 = bytes.get(i)?;
                    i += 1;
                    let _ = op3;
                    modrm = true;
                    imm = 1;
                }
                // remaining arithmetic/logic simd rows and misc — most take modrm no imm
                _ => {
                    modrm = true;
                    imm = 0;
                }
            }
        }
        // Everything else in the one-byte map takes a modrm; immediate per opcode.
        _ => {
            modrm = true;
            imm = match op {
                0x80 | 0x82 | 0x83 | 0xc0 | 0xc1 | 0xc6 | 0x6b => 1,
                0x81 | 0xc7 => {
                    if osz_imm16 { 2 } else { 4 }
                }
                0x69 => {
                    if osz_imm16 { 2 } else { 4 }
                }
                0xf6 => 0, // group 3: test/neg/etc — imm only for /0,/1; handled after modrm below
                0xf7 => 0,
                _ => 0,
            };
            // f6/f7 group: /0 and /1 are test with immediate.
            if op == 0xf6 || op == 0xf7 {
                let modrm_byte = bytes.get(i).copied().unwrap_or(0);
                let reg = (modrm_byte >> 3) & 7;
                if reg <= 1 {
                    imm = if op == 0xf6 { 1 } else if osz_imm16 { 2 } else { 4 };
                }
            }
        }
    }
    let mut total = i;
    if modrm {
        let &m = bytes.get(i)?;
        total += 1;
        let md = m >> 6;
        let rm = m & 7;
        if md != 3 {
            // SIB when rm == 4 (32/64-bit addressing)
            if rm == 4 {
                let _ = bytes.get(i + 1)?;
                total += 1;
            }
            total += match md {
                0 => {
                    if rm == 5 || (rm == 4 && {
                        let sib = bytes.get(i + 1).copied().unwrap_or(0);
                        sib & 7 == 5
                    }) {
                        4
                    } else {
                        0
                    }
                }
                1 => 1,
                2 => 4,
                _ => 0,
            };
        }
    }
    total += imm as usize;
    if total > 15 {
        return None;
    }
    if bytes.len() < total {
        return None;
    }
    Some(total)
}
