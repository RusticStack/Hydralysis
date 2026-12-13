//! The `orphans` lane: decoded instructions in the saved listing that no function contains,
//! grouped into contiguous runs exactly as `RusticQuery.orphans` produces them.
use ghidra_progdb::Address;
use serde_json::{Map, Value, json};

use crate::error::{Error, Result};

/// Answer the `orphans` action for the whole program.
pub fn orphans_answer(program: &crate::program::StaticProgram, limit: usize, cursor: &str, out: &mut Map<String, Value>) -> Result<()> {
    let default_space = program.default_space().to_owned();
    if default_space != "ram" {
        return Err(Error::unsupported("orphans lane is verified for the flat ram space only"));
    }
    let cursor_addr = if cursor.is_empty() {
        0
    } else {
        u64::from_str_radix(cursor.trim_start_matches("0x"), 16).map_err(|e| Error::failed(format!("cursor: {e}")))?
    };

    // Function bodies as sorted non-overlapping ranges for containment tests.
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for f in program.facade().functions().iter() {
        for r in f.body.iter() {
            if r.space == default_space {
                ranges.push((r.min, r.max));
            }
        }
    }
    ranges.sort_unstable();
    let contained = |a: u64| {
        ranges.partition_point(|&(_, hi)| hi < a).checked_sub(0).map_or(false, |_| {
            let idx = ranges.partition_point(|&(_, hi)| hi < a);
            idx < ranges.len() && ranges[idx].0 <= a && a <= ranges[idx].1
        })
    };

    // All instruction rows in ram, sorted.
    let rows = program.db().instructions().map_err(|e| Error::failed(format!("instructions: {e}")))?;
    let mut starts: Vec<(u64, u8)> = rows
        .iter()
        .filter_map(|r| match r.address {
            Address::Space { ref space, offset } if *space == default_space && offset >= cursor_addr => Some((offset, r.flags)),
            _ => None,
        })
        .collect();
    starts.sort_unstable();

    // References inverted: target -> list of (from, type) for the inbound scans.
    let refs_from = program.db().references_from().map_err(|e| Error::failed(format!("references: {e}")))?;
    let mut inbound: std::collections::BTreeMap<u64, Vec<(u64, i8)>> = std::collections::BTreeMap::new();
    for (from, list) in &refs_from {
        if let Address::Space { space: fs, offset: fo } = from {
            if *fs != default_space {
                continue;
            }
            for r in list {
                if let Address::Space { space: ts, offset: to } = &r.to {
                    if *ts == default_space {
                        inbound.entry(*to).or_default().push((*fo, r.ref_type));
                    }
                }
            }
        }
    }
    // Function lookup for inbound reference rows.
    let function_name_at = |a: u64| -> Option<String> {
        let idx = ranges.partition_point(|&(_, hi)| hi < a);
        if idx < ranges.len() && ranges[idx].0 <= a && a <= ranges[idx].1 {
            // Find the function whose body range this is; entries are unique per function.
            for f in program.facade().functions().iter() {
                if f.body.iter().any(|r| r.space == default_space && r.min <= a && a <= r.max) {
                    // Default-named functions print as FUN_<entry>, exactly as the oracle does.
                    return Some(match f.name.as_deref() {
                        Some(n) if !n.is_empty() => n.to_string(),
                        _ => match f.entry {
                            ghidra_progdb::Address::Space { offset, .. } => format!("FUN_{offset:x}"),
                            _ => String::new(),
                        },
                    });
                }
            }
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
        let (addr, _) = starts[idx];
        scanned += 1;
        idx += 1;
        if contained(addr) {
            continue;
        }
        // A run start: extend through contiguous uncontained instructions, cap 4096.
        let start = addr;
        let probe = program.read_bytes(addr, 15).map_err(|e| Error::failed(format!("bytes at {addr:x}: {e}")))?;
        let Some(len) = crate::x86len::instruction_len(&probe) else {
            return Err(Error::unsupported("an instruction form the length decoder declines"));
        };
        let mut end = addr + len as u64 - 1;
        let mut count: u64 = 1;
        while idx < starts.len() && count < 4096 {
            let (naddr, _) = starts[idx];
            if naddr != end + 1 || contained(naddr) {
                break;
            }
            let probe = program.read_bytes(naddr, 15).map_err(|e| Error::failed(format!("bytes at {naddr:x}: {e}")))?;
            let Some(nlen) = crate::x86len::instruction_len(&probe) else {
                return Err(Error::unsupported("an instruction form the length decoder declines"));
            };
            end = naddr + nlen as u64 - 1;
            count += 1;
            scanned += 1;
            idx += 1;
        }
        next_cursor = Some(end + 1);
        runs += 1;

        // Inbound references to the run start.
        let mut refs_out: Vec<Value> = Vec::new();
        let mut called = false;
        let mut data = false;
        let mut total = 0usize;
        if let Some(list) = inbound.get(&start) {
            for &(fo, rt) in list {
                total += 1;
                called |= matches!(rt, 3 | 4 | 8 | 10 | 13 | 14 | 15 | 16 | 18);
                data |= rt >= 100;
                if refs_out.len() < 8 {
                    let mut row = json!({"from": format!("0x{fo:x}"), "type": ghidra_progdb::ref_type_name(rt)});
                    if let Some(name) = function_name_at(fo) {
                        row["function"] = json!(name);
                    }
                    refs_out.push(row);
                }
            }
        }

        // Entry bytes: up to 16, uppercase space-separated hex.
        let head_len = ((end - start + 1).min(16)) as usize;
        let head = program.read_bytes(start, head_len).map_err(|e| Error::failed(format!("head bytes: {e}")))?;
        let entry_bytes = head.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
        rows_out.push(json!({
            "start": format!("0x{start:x}"),
            "rva": format!("0x{:x}", start.wrapping_sub(image_base)),
            "end": format!("0x{end:x}"),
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
    if more {
        if let Some(n) = next_cursor {
            out.insert("next_cursor".into(), json!(format!("0x{n:x}")));
        }
    }
    out.insert("coverage".into(), json!("decoded instructions in the saved listing that no function contains; bytes the analysis never decoded are not listed. A run is evidence for function_create (exact entry bytes and ranges), not a proof of a function."));
    Ok(())
}
