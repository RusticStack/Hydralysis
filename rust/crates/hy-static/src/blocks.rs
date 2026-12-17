//! `blocks` rows: Ghidra's BasicBlockModel over the stored program listing.
//!
//! The model partitions the function body at control-flow boundaries, exactly as
//! `SimpleBlockModel`/`BasicBlockModel` do over the live listing: an instruction starts a block
//! when nothing falls through to it, when the instruction above it ends a block, or when it
//! carries a symbol. Instruction flow classes come from a bare x86-64 opcode classification of
//! the stored bytes — the static plane has no sleigh — adjusted by the stored flow overrides;
//! anything the classification cannot answer exactly is declined to the engine.

use serde_json::{Map, Value, json};

use crate::error::{Error, Result};
use crate::program::{Window, address_text};

/// Instruction flow classes needed for the block model, mirroring Ghidra's `RefType` flow kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Falls through to the next instruction, no control flow of its own.
    Fallthrough,
    ConditionalJump,
    UnconditionalJump,
    UnconditionalCall,
    ConditionalCall,
    ComputedJump,
    ComputedCall,
    /// A call whose target never returns, or a tail call (`CALL_RETURN` override): `CALL_TERMINATOR`.
    CallTerminator,
    ComputedCallTerminator,
    ConditionalTerminator,
    ConditionalComputedJump,
    ConditionalComputedCall,
    ConditionalCallTerminator,
    #[expect(dead_code)]
    JumpTerminator,
    /// ret and friends: execution does not continue.
    Terminator,
    /// Bytes the classifier does not know: the plane declines.
    Unknown,
}

impl Flow {
    /// `RefType.isJump`.
    fn is_jump(self) -> bool {
        matches!(
            self,
            Flow::ConditionalJump | Flow::UnconditionalJump | Flow::ComputedJump | Flow::ConditionalComputedJump | Flow::JumpTerminator
        )
    }
    /// `RefType.isCall`.
    fn is_call(self) -> bool {
        matches!(
            self,
            Flow::UnconditionalCall
                | Flow::ConditionalCall
                | Flow::ComputedCall
                | Flow::CallTerminator
                | Flow::ComputedCallTerminator
                | Flow::ConditionalCallTerminator
                | Flow::ConditionalComputedCall
        )
    }
    /// `RefType.isTerminal`.
    fn is_terminal(self) -> bool {
        matches!(
            self,
            Flow::Terminator
                | Flow::CallTerminator
                | Flow::ComputedCallTerminator
                | Flow::ConditionalTerminator
                | Flow::ConditionalCallTerminator
                | Flow::JumpTerminator
        )
    }
    /// `RefType.isComputed`.
    fn is_computed(self) -> bool {
        matches!(
            self,
            Flow::ComputedJump
                | Flow::ComputedCall
                | Flow::ComputedCallTerminator
                | Flow::ConditionalComputedJump
                | Flow::ConditionalComputedCall
        )
    }
    /// `RefType.isConditional`.
    fn is_conditional(self) -> bool {
        matches!(
            self,
            Flow::ConditionalJump
                | Flow::ConditionalCall
                | Flow::ConditionalTerminator
                | Flow::ConditionalComputedJump
                | Flow::ConditionalComputedCall
                | Flow::ConditionalCallTerminator
        )
    }
    /// Whether execution can continue at the next instruction (`hasFallthrough`).
    fn falls_through(self) -> bool {
        matches!(
            self,
            Flow::Fallthrough
                | Flow::ConditionalJump
                | Flow::UnconditionalCall
                | Flow::ConditionalCall
                | Flow::ComputedCall
                | Flow::ConditionalComputedCall
                | Flow::ConditionalTerminator
        )
    }
    /// The `RefType` constant name for the instruction's own flow, when it is a control-flow kind.
    fn ref_type_name(self) -> Option<&'static str> {
        match self {
            Flow::Fallthrough | Flow::Unknown => None,
            Flow::ConditionalJump => Some("CONDITIONAL_JUMP"),
            Flow::UnconditionalJump => Some("UNCONDITIONAL_JUMP"),
            Flow::UnconditionalCall => Some("UNCONDITIONAL_CALL"),
            Flow::ConditionalCall => Some("CONDITIONAL_CALL"),
            Flow::ComputedJump => Some("COMPUTED_JUMP"),
            Flow::ComputedCall => Some("COMPUTED_CALL"),
            Flow::CallTerminator => Some("CALL_TERMINATOR"),
            Flow::ComputedCallTerminator => Some("COMPUTED_CALL_TERMINATOR"),
            Flow::ConditionalTerminator => Some("CONDITIONAL_TERMINATOR"),
            Flow::ConditionalComputedJump => Some("CONDITIONAL_COMPUTED_JUMP"),
            Flow::ConditionalComputedCall => Some("CONDITIONAL_COMPUTED_CALL"),
            Flow::ConditionalCallTerminator => Some("CONDITIONAL_CALL_TERMINATOR"),
            Flow::JumpTerminator => Some("JUMP_TERMINATOR"),
            Flow::Terminator => Some("TERMINATOR"),
        }
    }
}

/// Classify the control-flow nature of one x86-64 instruction from its stored bytes.
///
/// Only opcode-level parsing: prefixes are scanned, REX must precede the opcode, the two-byte
/// maps are entered through 0x0F. Operand sizes never matter; the modrm reg digit only for the
/// 0xFF group. Anything unusual (xbegin, int, sysenter, far transfers) is `Unknown` so the
/// caller declines rather than risk a wrong partition.
pub fn classify_x86(bytes: &[u8]) -> Flow {
    let mut i = 0usize;
    // Legacy prefixes; a REX byte is only a prefix immediately before the opcode, but for flow
    // classification the opcodes involved never change class, so scanning both kinds together is
    // exact for the control-flow opcodes.
    while i < bytes.len() {
        match bytes[i] {
            0x66 | 0x67 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3 => i += 1,
            0x40..=0x4f => i += 1,
            _ => break,
        }
    }
    let Some(&op) = bytes.get(i) else { return Flow::Unknown };
    match op {
        0xc3 | 0xc2 | 0xcb | 0xca | 0xcf => Flow::Terminator,
        0xe8 => Flow::UnconditionalCall,
        0xe9 | 0xeb => Flow::UnconditionalJump,
        0x70..=0x7f => Flow::ConditionalJump,
        0xe0..=0xe3 => Flow::ConditionalJump,
        0x9a | 0xea => Flow::Unknown, // far call/jump: model encoding differs
        // The x86 sleigh expands the software interrupts to a computed call through the
        // vector: INT3/INT1 append `return [0:1]` making them computed call terminators,
        // while INT imm/INTO keep plain computed-call flow (they fall through).
        0xcc | 0xf1 => Flow::ComputedCallTerminator,
        0xcd | 0xce => Flow::ComputedCall,
        0xf4 => Flow::Unknown,
        0x0f => match bytes.get(i + 1) {
            Some(0x80..=0x8f) => Flow::ConditionalJump,
            _ => Flow::Fallthrough,
        },
        0xff => {
            // Group 5: modrm reg digit selects call/jmp/push.
            let Some(&modrm) = bytes.get(i + 1) else { return Flow::Unknown };
            match (modrm >> 3) & 7 {
                2 | 3 => Flow::ComputedCall,
                4 | 5 => Flow::ComputedJump,
                _ => Flow::Fallthrough,
            }
        }
        _ => Flow::Fallthrough,
    }
}

/// The flow-override ordinal stored in instruction flags bits 1-3.
fn flow_override(flags: u8) -> u8 {
    (flags >> 1) & 7
}

/// `FlowOverride.getModifiedFlowType` exactly: the matrix of override kind against the
/// original (prototype) flow class. Overrides apply only when the original is a jump, a
/// terminal or a call.
fn apply_override(flow: Flow, flags: u8) -> Flow {
    let ov = flow_override(flags);
    if ov == 0 || !(flow.is_jump() || flow.is_terminal() || flow.is_call()) {
        return flow;
    }
    match ov {
        // BRANCH
        1 => {
            if flow.is_jump() {
                flow
            } else if flow.is_conditional() {
                if flow.is_terminal() { Flow::ConditionalComputedJump } else { Flow::ConditionalJump }
            } else if flow.is_computed() || flow.is_terminal() {
                Flow::ComputedJump
            } else {
                Flow::UnconditionalJump
            }
        }
        // CALL
        2 => {
            if flow.is_call() {
                flow
            } else if flow.is_conditional() {
                if flow.is_terminal() && (flow.is_call() || flow.is_jump()) {
                    Flow::ConditionalCallTerminator
                } else if flow.is_terminal() {
                    Flow::ConditionalComputedCall
                } else {
                    Flow::ConditionalCall
                }
            } else if flow.is_computed() {
                if flow.is_terminal() && (flow.is_call() || flow.is_jump()) { Flow::ComputedCallTerminator } else { Flow::ComputedCall }
            } else if flow.is_terminal() && (flow.is_call() || flow.is_jump()) {
                Flow::CallTerminator
            } else if flow.is_terminal() {
                Flow::ComputedCall
            } else {
                Flow::UnconditionalCall
            }
        }
        // CALL_RETURN
        3 => {
            if flow.is_conditional() {
                if flow.is_computed() {
                    Flow::ConditionalComputedCall
                } else if flow.is_terminal() {
                    Flow::ComputedCallTerminator
                } else {
                    flow
                }
            } else if flow.is_computed() || flow.is_terminal() {
                Flow::ComputedCallTerminator
            } else {
                Flow::CallTerminator
            }
        }
        // RETURN
        4 => {
            if flow.is_conditional() {
                Flow::ConditionalTerminator
            } else {
                Flow::Terminator
            }
        }
        _ => flow,
    }
}

struct Insn {
    addr: u64,
    flow: Flow,
    end: u64, // inclusive last byte
}

/// One partitioned block.
struct Block {
    start: u64,
    end: u64,  // inclusive
    last: u64, // address of last instruction
}

pub fn blocks_answer(program: &crate::program::StaticProgram, address: u64, limit: usize, out: &mut Map<String, Value>) -> Result<()> {
    let bodies = program.bodies()?;
    let body = bodies
        .functions
        .iter()
        .find(|f| f.entry.is_some_and(|entry| entry == address || f.contains(address)))
        .ok_or_else(|| Error::unsupported("no function contains this address"))?;
    if body.ranges.is_empty() {
        return Err(Error::unsupported("function body is empty"));
    }

    let code = program.code()?;
    let mut body_rows: Vec<(u64, u8)> = body.ranges.iter().flat_map(|&(min, max)| code.within(min, max)).collect();
    body_rows.sort_unstable();
    body_rows.dedup();
    if body_rows.is_empty() {
        return Err(Error::unsupported("no instruction rows inside the function body"));
    }

    let mut insns: Vec<Insn> = Vec::new();
    let mut memory = Window::new(program);
    for &(addr, flags) in body_rows.iter() {
        // Length comes from decoding the instruction itself: the distance to the next row is
        // wrong wherever dead bytes or padding follow (the next row can be far away).
        let probe = memory.read(addr, 15).map_err(|e| Error::failed(format!("bytes at {addr:x}: {e}")))?;
        let Some(len) = crate::x86len::instruction_len(probe) else {
            return Err(Error::unsupported("an instruction form the length decoder declines"));
        };
        let bytes = &probe[..len];
        let end = addr + len as u64 - 1;
        let flow = apply_override(classify_x86(bytes), flags);
        insns.push(Insn { addr, flow, end });
    }

    if insns.iter().any(|i| i.flow == Flow::Unknown) {
        return Err(Error::unsupported("an instruction form the classifier declines"));
    }

    // Noreturn upgrade: a call whose reference target is a function marked `NoReturn` flows as
    // CALL_TERMINATOR — it neither falls through nor continues the block. The flag is stored on
    // the function row, externals included.
    let refs = program.flow_refs()?;
    let no_return: std::collections::BTreeSet<u64> = bodies.functions.iter().filter(|f| f.no_return).filter_map(|f| f.entry).collect();
    for insn in &mut insns {
        // 3 is UNCONDITIONAL_CALL
        if insn.flow == Flow::UnconditionalCall
            && refs.from(insn.addr).iter().any(|r| r.ref_type == 3 && r.in_default_space() && no_return.contains(&r.to))
        {
            insn.flow = Flow::ComputedCallTerminator;
        }
    }

    let labelled = program.labelled()?;
    // Data rows that cannot be read count as none.
    let data = program.data_rows().ok();
    let starts_data = |address: u64| data.as_ref().is_some_and(|rows| rows.starts_at(address));

    // The indirection expansion for one target address: references from the data primitive at
    // exactly that address, filtered like SimpleDestReferenceIterator.followIndirection.
    // External targets are skipped: the one-argument BasicBlockModel constructor leaves includeExternals false. A reference into
    // defined data is skipped, never queued.
    let expand_indirection = |target: u64, computed: &'static str| -> Vec<(String, &'static str)> {
        refs.from(target)
            .iter()
            .filter(|r| r.in_default_space() && (code.starts_at(r.to) || !starts_data(r.to)))
            .map(|r| (refs.target_text(r), computed))
            .collect()
    };

    // Partition: start at the entry of each body range, then wherever the previous instruction
    // does not fall through or ends the block, or the instruction carries a symbol or is the
    // target of any reference (`SymbolTable.hasSymbol`).
    let mut blocks: Vec<Block> = Vec::new();
    let mut cur_start: Option<u64> = None;
    let has_end_flow = |addr: u64, flow: Flow| {
        if flow.is_jump() || flow.is_terminal() {
            return true;
        }
        // Any jump/terminal-typed reference from this instruction ends the block too.
        refs.from(addr).iter().any(|r| matches!(r.ref_type, 1 | 2 | 5 | 6 | 7 | 10 | 11 | 12 | 14 | 15 | 17))
    };
    for (idx, insn) in insns.iter().enumerate() {
        let starts = match cur_start {
            None => true,
            Some(_) => {
                let prev = &insns[idx - 1];
                let contiguous = prev.end + 1 == insn.addr;
                !contiguous
                    || !prev.flow.falls_through()
                    || has_end_flow(prev.addr, prev.flow)
                    || labelled.binary_search(&insn.addr).is_ok()
                    || refs.is_target(insn.addr)
            }
        };
        if starts && let Some(s) = cur_start.replace(insn.addr) {
            let prev = &insns[idx - 1];
            blocks.push(Block { start: s, end: prev.end, last: prev.addr });
        }
    }
    if let Some(s) = cur_start {
        let last = insns.last().unwrap();
        blocks.push(Block { start: s, end: last.end, last: last.addr });
    }

    let mut rows_out = Vec::new();
    for (bi, block) in blocks.iter().enumerate() {
        if rows_out.len() >= limit {
            break;
        }
        let last = insns.iter().find(|i| i.addr == block.last).unwrap();
        // Block flow: the last instruction's flow, or the first flow reference type when the
        // instruction itself merely falls through (SimpleBlockModel.getFlowType).
        let mut flow_name: Option<&'static str> = last.flow.ref_type_name();
        if flow_name.is_none() {
            let first = refs.from(last.addr).iter().find(|r| (0..=15).contains(&r.ref_type));
            flow_name = first.map(|r| ghidra_progdb::ref_type_name(r.ref_type));
        }
        let flow_name = flow_name.unwrap_or("FALL_THROUGH");

        // Destinations: flow references within the block in address order, expanding
        // indirections through their data primitive exactly like SimpleDestReferenceIterator,
        // then the fall-through edge.
        let mut dests: Vec<(String, &'static str)> = Vec::new();
        for insn in insns.iter().filter(|i| i.addr >= block.start && i.addr <= block.end) {
            for r in refs.from(insn.addr) {
                if r.ref_type == 9 {
                    // INDIRECTION: expand through the primitive at the target when the
                    // target is not itself an instruction; queue the raw reference when
                    // the expansion yields nothing.
                    let computed: &'static str = if insn.flow.is_call() { "COMPUTED_CALL" } else { "COMPUTED_JUMP" };
                    let expanded = if code.starts_at(r.to) { Vec::new() } else { expand_indirection(r.to, computed) };
                    if expanded.is_empty() {
                        dests.push((refs.target_text(r), "INDIRECTION"));
                    } else {
                        dests.extend(expanded);
                    }
                } else if (1..=15).contains(&r.ref_type) {
                    dests.push((refs.target_text(r), ghidra_progdb::ref_type_name(r.ref_type)));
                }
            }
        }
        // Computed block with no queued destinations: examine every reference of the last
        // instruction for indirection expansion.
        if dests.is_empty() && last.flow.is_computed() {
            let computed: &'static str = if last.flow.is_call() { "COMPUTED_CALL" } else { "COMPUTED_JUMP" };
            for r in refs.from(last.addr) {
                dests.extend(expand_indirection(r.to, computed));
            }
        }
        // Fall-through edge: the next block start when the last instruction falls through.
        if last.flow.falls_through()
            && let Some(next) = blocks.get(bi + 1)
            && last.end + 1 == next.start
        {
            dests.push((format!("0x{}", address_text(next.start)), "FALL_THROUGH"));
        }
        let edges_truncated = dests.len() > 16;
        let dests: Vec<Value> = dests.into_iter().take(16).map(|(to, fl)| json!({"address": to, "flow": fl})).collect();
        rows_out.push(json!({
            "address": format!("0x{}", address_text(block.start)),
            "min": format!("0x{}", address_text(block.start)),
            "max": format!("0x{}", address_text(block.end)),
            "flow": flow_name,
            "destinations": dests,
            "edges_truncated": edges_truncated,
        }));
    }
    out.insert("blocks".into(), Value::Array(rows_out));
    out.insert("truncated".into(), json!(blocks.len() > limit));
    out.insert("provenance".into(), json!("Ghidra BasicBlockModel on saved program listing"));
    Ok(())
}
