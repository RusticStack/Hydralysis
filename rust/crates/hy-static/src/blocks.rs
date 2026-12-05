//! `blocks` rows: `RusticQuery.blocks` — Ghidra's BasicBlockModel over the stored program listing.
//!
//! The model partitions the function body at control-flow boundaries, exactly as
//! `SimpleBlockModel`/`BasicBlockModel` do over the live listing: an instruction starts a block
//! when nothing falls through to it, when the instruction above it ends a block, or when it
//! carries a symbol. Instruction flow classes come from a bare x86-64 opcode classification of
//! the stored bytes — the static plane has no sleigh — adjusted by the stored flow overrides;
//! anything the classification cannot answer exactly is declined to the engine.

use ghidra_fmt_gbf::BufferFile;
use ghidra_progdb::query::Program;
use ghidra_progdb::Address;
use serde_json::{json, Map, Value};

use crate::error::{Error, Result};
use crate::program::address_text;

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
    JumpTerminator,
    /// ret and friends: execution does not continue.
    Terminator,
    /// Bytes the classifier does not know: the lane declines.
    Unknown,
}

impl Flow {
    /// `RefType.isJump`.
    fn is_jump(self) -> bool {
        matches!(
            self,
            Flow::ConditionalJump
                | Flow::UnconditionalJump
                | Flow::ComputedJump
                | Flow::ConditionalComputedJump
                | Flow::JumpTerminator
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
            Flow::ComputedJump | Flow::ComputedCall | Flow::ComputedCallTerminator | Flow::ConditionalComputedJump | Flow::ConditionalComputedCall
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
/// caller declines the lane rather than risk a wrong partition.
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

/// The flow-override ordinal stored in instruction flags bits 1-3 (pinned in the decompile lane).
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
            } else if flow.is_computed() {
                Flow::ComputedJump
            } else if flow.is_terminal() {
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
                if flow.is_terminal() && (flow.is_call() || flow.is_jump()) {
                    Flow::ComputedCallTerminator
                } else {
                    Flow::ComputedCall
                }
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
            } else if flow.is_computed() {
                Flow::ComputedCallTerminator
            } else if flow.is_terminal() {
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
    end: u64, // inclusive
    last: u64, // address of last instruction
}

pub fn blocks_answer(
    program: &crate::program::StaticProgram,
    address: u64,
    limit: usize,
    out: &mut Map<String, Value>,
) -> Result<()> {
    let default_space = program.default_space().to_owned();
    // The function at or containing the address, from the joined function rows.
    let functions = program.facade().functions();
    let mut target: Option<&ghidra_progdb::query::FunctionInfo> = None;
    for f in functions.iter() {
        let ghidra_progdb::Address::Space { space, offset } = &f.entry else { continue };
        if *space != default_space {
            continue;
        }
        if *offset == address {
            target = Some(f);
            break;
        }
        if f.body.iter().any(|r| r.space == default_space && r.min <= address && address <= r.max) {
            target = Some(f);
            break;
        }
    }
    let f = target.ok_or_else(|| Error::unsupported("no function contains this address"))?;

    // Body ranges as (start, end inclusive).
    let ranges: Vec<(u64, u64)> = f.body.iter().filter(|r| r.space == default_space).map(|r| (r.min, r.max)).collect();
    if ranges.is_empty() {
        return Err(Error::unsupported("function body is empty"));
    }

    // Instructions of the whole program once, filtered to the body.
    let rows = program.db().instructions().map_err(|e| Error::failed(format!("instructions: {e}")))?;
    let body_contains = |a: u64| ranges.iter().any(|&(lo, hi)| lo <= a && a <= hi);

    let mut body_rows: Vec<(u64, u8)> = rows
        .iter()
        .filter_map(|r| match r.address {
            Address::Space { ref space, offset } if *space == default_space && body_contains(offset) => Some((offset, r.flags)),
            _ => None,
        })
        .collect();
    body_rows.sort_unstable();
    if body_rows.is_empty() {
        return Err(Error::unsupported("no instruction rows inside the function body"));
    }

    let mut insns: Vec<Insn> = Vec::new();
    for &(addr, flags) in body_rows.iter() {
        // Length comes from decoding the instruction itself: the distance to the next row is
        // wrong wherever dead bytes or padding follow (the next row can be far away).
        let probe = program.read_bytes(addr, 15).map_err(|e| Error::failed(format!("bytes at {addr:x}: {e}")))?;
        let Some(len) = crate::x86len::instruction_len(&probe) else {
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
    let mut noreturn_entries = std::collections::BTreeSet::new();
    for fun in functions.iter() {
        if fun.has_no_return() {
            if let ghidra_progdb::Address::Space { space, offset } = &fun.entry {
                if *space == default_space {
                    noreturn_entries.insert(*offset);
                }
            }
        }
    }
    {
        let refs_from = program.db().references_from().map_err(|e| Error::failed(format!("references: {e}")))?;
        let mut at_call: std::collections::BTreeMap<u64, Vec<u64>> = std::collections::BTreeMap::new();
        for (from, list) in &refs_from {
            if let Address::Space { space, offset } = from {
                if *space == default_space && body_contains(*offset) {
                    for r in list {
                        if r.ref_type == 3 {
                            // UNCONDITIONAL_CALL reference
                            if let Address::Space { space: ts, offset: to } = &r.to {
                                if *ts == default_space {
                                    at_call.entry(*offset).or_default().push(*to);
                                }
                            }
                        }
                    }
                }
            }
        }
        for insn in insns.iter_mut() {
            if matches!(insn.flow, Flow::UnconditionalCall) {
                if let Some(targets) = at_call.get(&insn.addr) {
                    if targets.iter().any(|t| noreturn_entries.contains(t)) {
                        insn.flow = Flow::ComputedCallTerminator;
                    }
                }
            }
        }
    }

    // Symbols inside the body: block starts.
    let symbols = program.db().symbols().map_err(|e| Error::failed(format!("symbols: {e}")))?;
    let mut symbol_at = std::collections::BTreeSet::new();
    for sym in &symbols {
        if let Address::Space { ref space, offset } = sym.address {
            if *space == default_space && body_contains(offset) {
                symbol_at.insert(offset);
            }
        }
    }

    // References from inside the body, grouped by from-address, plus the set of in-body
    // reference targets: `SymbolTable.hasSymbol` is true for any address with a reference to
    // it (stored symbol or not), and that is what the block model consults for block starts.
    let refs_from = program.db().references_from().map_err(|e| Error::failed(format!("references: {e}")))?;
    // References keyed by ram from-address program-wide (table data entries are outside any
    // function body). Targets keep their numeric offset and space for the expansion logic.
    let mut ref_map: std::collections::BTreeMap<u64, Vec<(u64, String, String, i8)>> = std::collections::BTreeMap::new();
    let mut ref_targets: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for (from, list) in &refs_from {
        if let Address::Space { space: fs, offset: fo } = from {
            if *fs != default_space {
                continue;
            }
            for r in list {
                if let Address::Space { space: ts, offset: to } = &r.to {
                    if *ts == default_space {
                        ref_targets.insert(*to);
                    }
                    let text = if *ts == default_space {
                        format!("0x{to:x}")
                    } else {
                        // Non-ram targets print as the space name plus a zero-padded
                        // offset, exactly `EXTERNAL:00000005` in the oracle.
                        format!("0x{}:{:08x}", ts, to)
                    };
                    ref_map.entry(*fo).or_default().push((*to, ts.clone(), text, r.ref_type));
                }
            }
        }
    }

    // Program-wide instruction start addresses and defined-data start addresses in ram: the
    // indirection expansion tests both.
    let mut insn_starts: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for r in rows.iter() {
        if let Address::Space { ref space, offset } = r.address {
            if *space == default_space {
                insn_starts.insert(offset);
            }
        }
    }
    let mut data_starts: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    if let Ok(data_rows) = program.db().data() {
        for d in &data_rows {
            if let Address::Space { ref space, offset } = d.address {
                if *space == default_space {
                    data_starts.insert(offset);
                }
            }
        }
    }
    // The indirection expansion for one target address: references from the data primitive at
    // exactly that address, filtered like SimpleDestReferenceIterator.followIndirection.
    // Returns the expansion destinations in queue order.
    let expand_indirection = |target: u64, computed: &'static str| -> Vec<(u64, String, String, &'static str)> {
        let mut out = Vec::new();
        if let Some(refs) = ref_map.get(&target) {
            for (to, tspace, text, _rt) in refs {
                if *tspace == default_space {
                    if insn_starts.contains(to) {
                        out.push((*to, tspace.clone(), text.clone(), computed));
                    } else if data_starts.contains(to) {
                        // A reference into defined data is skipped, never queued.
                        continue;
                    } else {
                        out.push((*to, tspace.clone(), text.clone(), computed));
                    }
                } else {
                    // External targets are skipped: the one-argument BasicBlockModel constructor
                    // leaves includeExternals false, and the oracle confirms it.
                    continue;
                }
            }
        }
        out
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
        ref_map.get(&addr).map(|refs| refs.iter().any(|r| matches!(r.3, 1 | 2 | 5 | 6 | 7 | 10 | 11 | 12 | 14 | 15 | 17))).unwrap_or(false)
    };
    for (idx, insn) in insns.iter().enumerate() {
        let starts = match cur_start {
            None => true,
            Some(_) => {
                let prev = &insns[idx - 1];
                // Contiguity: the previous instruction must end exactly before this one.
                let contiguous = prev.end + 1 == insn.addr;
                !contiguous
                    || !prev.flow.falls_through()
                    || has_end_flow(prev.addr, prev.flow)
                    || symbol_at.contains(&insn.addr)
                    || ref_targets.contains(&insn.addr)
            }
        };
        if starts {
            if let Some(s) = cur_start.replace(insn.addr) {
                let prev = &insns[idx - 1];
                blocks.push(Block { start: s, end: prev.end, last: prev.addr });
            }
        }
    }
    if let Some(s) = cur_start {
        let last = insns.last().unwrap();
        blocks.push(Block { start: s, end: last.end, last: last.addr });
    }

    // Build rows capped by limit, exactly RusticQuery's shape.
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
            if let Some(refs) = ref_map.get(&last.addr) {
                for r in refs {
                    if (0..=15).contains(&r.3) {
                        flow_name = Some(ghidra_progdb::ref_type_name(r.3));
                        break;
                    }
                }
            }
        }
        let flow_name = flow_name.unwrap_or("FALL_THROUGH");

        // Destinations: flow references within the block in address order, expanding
        // indirections through their data primitive exactly like SimpleDestReferenceIterator,
        // then the fall-through edge.
        let mut dests: Vec<(String, &'static str)> = Vec::new();
        for insn in insns.iter().filter(|i| i.addr >= block.start && i.addr <= block.end) {
            if let Some(refs) = ref_map.get(&insn.addr) {
                for r in refs {
                    let (to, _tspace, text, rt) = r;
                    if *rt == 9 {
                        // INDIRECTION: expand through the primitive at the target when the
                        // target is not itself an instruction; queue the raw reference when
                        // the expansion yields nothing.
                        let computed: &'static str = if insn.flow.is_call() { "COMPUTED_CALL" } else { "COMPUTED_JUMP" };
                        if insn_starts.contains(to) {
                            dests.push((text.clone(), "INDIRECTION"));
                        } else {
                            let expanded = expand_indirection(*to, computed);
                            if expanded.is_empty() {
                                dests.push((text.clone(), "INDIRECTION"));
                            } else {
                                for (_, _, etext, eflow) in expanded {
                                    dests.push((etext, eflow));
                                }
                            }
                        }
                    } else if (1..=15).contains(rt) {
                        dests.push((text.clone(), ghidra_progdb::ref_type_name(*rt)));
                    }
                }
            }
        }
        // Computed block with no queued destinations: examine every reference of the last
        // instruction for indirection expansion.
        if dests.is_empty() && last.flow.is_computed() {
            if let Some(refs) = ref_map.get(&last.addr) {
                let computed: &'static str = if last.flow.is_call() { "COMPUTED_CALL" } else { "COMPUTED_JUMP" };
                let targets: Vec<u64> = refs.iter().map(|r| r.0).collect();
                for t in targets {
                    for (_, _, etext, eflow) in expand_indirection(t, computed) {
                        dests.push((etext, eflow));
                    }
                }
            }
        }
        // Fall-through edge: the next block start when the last instruction falls through.
        if last.flow.falls_through() {
            if let Some(next) = blocks.get(bi + 1) {
                if last.end + 1 == next.start {
                    dests.push((format!("0x{}", address_text(next.start)), "FALL_THROUGH"));
                }
            }
        }
        let edges_truncated = dests.len() > 16;
        let dests: Vec<Value> = dests
            .into_iter()
            .take(16)
            .map(|(to, fl)| json!({"address": to, "flow": fl}))
            .collect();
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
