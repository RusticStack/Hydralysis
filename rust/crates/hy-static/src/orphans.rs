//! `orphans`: decoded instructions in the saved listing that no function contains, grouped into contiguous runs as the
//! engine groups them.
use ghidra_progdb::Address;
use serde_json::{Map, Value, json};

use crate::error::{Error, Result};
use crate::program::{Window, address_text};

/// Answer the `orphans` action for the whole program.
pub fn orphans_answer(
    program: &crate::program::StaticProgram,
    limit: usize,
    cursor: u64,
    referenced_only: bool,
    out: &mut Map<String, Value>,
) -> Result<()> {
    let default_space = program.default_space().to_owned();
    if default_space != "ram" {
        return Err(Error::unsupported("orphans lane is verified for the flat ram space only"));
    }

    let bodies = program.bodies()?;
    let ranges = &bodies.ranges;
    let contained = |a: u64| {
        ranges.partition_point(|&(_, hi)| hi < a).checked_sub(0).is_some_and(|_| {
            let idx = ranges.partition_point(|&(_, hi)| hi < a);
            idx < ranges.len() && ranges[idx].0 <= a && a <= ranges[idx].1
        })
    };

    let code = program.code()?;
    let starts = &code.starts()[code.starts().partition_point(|&at| at < cursor)..];
    let mut memory = Window::new(program);

    let function_name_at = |a: u64| -> Option<String> {
        let idx = ranges.partition_point(|&(_, hi)| hi < a);
        if idx < ranges.len() && ranges[idx].0 <= a && a <= ranges[idx].1 {
            // Find the function whose body range this is; entries are unique per function.
            let f = bodies.functions.iter().find(|f| f.contains(a))?;
            // Default-named functions print as FUN_<entry>.
            return Some(match f.name.as_deref() {
                Some(n) if !n.is_empty() => n.to_string(),
                _ => f.offset.map(|offset| format!("FUN_{offset:x}")).unwrap_or_default(),
            });
        }
        None
    };

    let image_base = program.info().image_base;
    let mut rows_out: Vec<Value> = Vec::new();
    let mut scanned: u64 = 0;
    let mut runs: u64 = 0;
    let mut idx = 0usize;
    let mut next_cursor: Option<u64> = None;
    while idx < starts.len() && rows_out.len() < limit {
        let addr = starts[idx];
        scanned += 1;
        idx += 1;
        if contained(addr) {
            continue;
        }
        // A run start: extend through contiguous uncontained instructions, cap 4096.
        let start = addr;
        let probe = memory.read(addr, 15).map_err(|e| Error::failed(format!("bytes at {addr:x}: {e}")))?;
        let Some(len) = crate::x86len::instruction_len(probe) else {
            return Err(Error::unsupported("an instruction form the length decoder declines"));
        };
        let mut end = addr + len as u64 - 1;
        let mut count: u64 = 1;
        while idx < starts.len() && count < 4096 {
            let naddr = starts[idx];
            if naddr != end + 1 || contained(naddr) {
                break;
            }
            let probe = memory.read(naddr, 15).map_err(|e| Error::failed(format!("bytes at {naddr:x}: {e}")))?;
            let Some(nlen) = crate::x86len::instruction_len(probe) else {
                return Err(Error::unsupported("an instruction form the length decoder declines"));
            };
            end = naddr + nlen as u64 - 1;
            count += 1;
            scanned += 1;
            idx += 1;
        }
        next_cursor = Some(end + 1);
        runs += 1;

        // Inbound references to the run start, in stored order (`getReferencesTo`), which is not address order.
        let mut refs_out: Vec<Value> = Vec::new();
        let mut called = false;
        let mut data = false;
        let list = program.db().references_to_at(&program.space_address(start)).map_err(Error::from)?;
        let total = list.len();
        for r in &list {
            let rt = r.ref_type;
            called |= matches!(rt, 3 | 4 | 8 | 10 | 13 | 14 | 15 | 16 | 18);
            data |= rt >= 100;
            if refs_out.len() < 8 {
                let mut row = json!({"from": format!("0x{}", crate::data::ghidra_address_text(&r.from)), "type": r.ref_type_name()});
                if let Address::Space { space, offset } = &r.from
                    && *space == default_space
                    && let Some(name) = function_name_at(*offset)
                {
                    row["function"] = json!(name);
                }
                refs_out.push(row);
            }
        }
        if referenced_only && total == 0 {
            continue;
        }

        let head_len = ((end - start + 1).min(16)) as usize;
        let head = memory.read(start, head_len).map_err(|e| Error::failed(format!("head bytes: {e}")))?;
        let entry_bytes = head.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
        rows_out.push(json!({
            "start": format!("0x{}", address_text(start)),
            "rva": format!("0x{:x}", start.wrapping_sub(image_base)),
            "end": format!("0x{}", address_text(end)),
            "instructions": count,
            "entry_bytes": entry_bytes,
            "references_to_start": total,
            "references": refs_out,
            "called": called,
            "data_referenced": data,
        }));
    }
    out.insert("orphans".into(), Value::Array(rows_out));
    out.insert("runs_seen".into(), json!(runs));
    out.insert("instructions_scanned".into(), json!(scanned));
    let more = idx < starts.len();
    out.insert("truncated".into(), json!(more));
    if more && let Some(n) = next_cursor {
        out.insert("next_cursor".into(), json!(format!("0x{}", address_text(n))));
    }
    out.insert("coverage".into(), json!("decoded instructions in the saved listing that no function contains; bytes the analysis never decoded are not listed. A run is evidence for function_create (exact entry bytes and ranges), not a proof of a function."));
    Ok(())
}
