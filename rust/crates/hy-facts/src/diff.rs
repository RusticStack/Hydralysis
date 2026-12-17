//! Cross-engine disagreement reporting.
//!
//! The diff reports observed gaps and observed differences only. It never resolves a disagreement by choosing one engine.

use crate::error::Result;
use crate::key::EngineSource;
use crate::store::{FactStore, FunctionFact, NameFact, VtableFact, XrefFact, XrefKind};
use crate::types_ir::FieldDef;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub struct DiffRequest {
    pub rvas: Vec<u32>,
    pub type_names: Vec<String>,
    pub engines: (EngineSource, EngineSource),
}

impl Default for DiffRequest {
    fn default() -> DiffRequest {
        DiffRequest { rvas: Vec::new(), type_names: Vec::new(), engines: (EngineSource::Hydra, EngineSource::Ida) }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Coverage {
    pub requested_rvas: usize,
    pub rvas_with_facts: usize,
    pub rvas_without_facts: usize,
    pub agreed_rvas: usize,
    pub type_names_checked: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub schema: String,
    pub sha256: String,
    pub engines: [String; 2],
    pub coverage: Coverage,
    pub disagreements_count: usize,
    pub items: Vec<DiffItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<String>,
    pub status: String,
    pub disagreements: Vec<Disagreement>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BoundarySide {
    pub start_rva: String,
    pub end_rva: String,
    pub size: u32,
    pub chunks: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct CallerSide {
    pub count: usize,
    pub direct: Vec<String>,
    pub indirect: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Disagreement {
    FunctionBoundary {
        rva: String,
        hydra: Option<BoundarySide>,
        ida: Option<BoundarySide>,
    },
    PrologueBytes {
        rva: String,
        hydra: Option<String>,
        ida: Option<String>,
    },
    FunctionName {
        rva: String,
        hydra: Vec<String>,
        ida: Vec<String>,
    },
    CallerCount {
        rva: String,
        hydra_count: usize,
        ida_count: usize,
        ida_indirect_only_count: usize,
        only_in_hydra: Vec<String>,
        only_in_ida: Vec<String>,
    },
    VtableSlot {
        vtable_rva: String,
        class_name: String,
        slot_index: u32,
        hydra_fn_rva: Option<String>,
        ida_fn_rva: Option<String>,
        shifted_to_slot: Option<u32>,
    },
    VtableSlotCount {
        vtable_rva: String,
        class_name: String,
        hydra_count: u32,
        ida_count: u32,
    },
    StructFieldOffset {
        type_name: String,
        field_name: String,
        hydra: Option<FieldDef>,
        ida: Option<FieldDef>,
    },
    MissingInEngine {
        dimension: String,
        rva: Option<String>,
        present_in: String,
        missing_in: String,
    },
}

fn hex_rva(rva: u32) -> String {
    format!("rva:0x{rva:x}")
}

fn boundary(function: &FunctionFact) -> BoundarySide {
    BoundarySide {
        start_rva: hex_rva(function.rva),
        end_rva: hex_rva(function.end_rva),
        size: function.size,
        chunks: serde_json::to_value(&function.chunks).unwrap_or(serde_json::Value::Null),
    }
}

/// The bytes a function covers, as sorted ranges with touching ones joined: the engines cut and order them differently.
fn covered(function: &FunctionFact) -> Vec<(u32, u32)> {
    let mut ranges: Vec<(u32, u32)> = function.chunks.iter().map(|chunk| (chunk.start_rva, chunk.end_rva)).collect();
    if ranges.is_empty() {
        ranges.push((function.rva, function.end_rva));
    }
    ranges.sort_unstable();
    let mut joined: Vec<(u32, u32)> = Vec::new();
    for (start, end) in ranges {
        match joined.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
            _ => joined.push((start, end)),
        }
    }
    joined
}

fn prologue_normalized(text: &str) -> String {
    text.bytes().filter(|byte| !byte.is_ascii_whitespace()).map(|byte| (byte as char).to_ascii_lowercase()).collect()
}

/// The prologue bytes both engines can have seen: one of them stops at the end of a short function, the other does not.
fn same_prologue(left: &FunctionFact, right: &FunctionFact) -> bool {
    let (a, b) = (prologue_normalized(&left.prologue_hex), prologue_normalized(&right.prologue_hex));
    let shorter = 2 * left.size.min(right.size) as usize;
    let cut = |text: &str| text.get(..shorter.min(text.len())).unwrap_or(text).to_owned();
    cut(&a) == cut(&b)
}

/// A name the engine made up from the address (`FUN_140001000`, `sub_140001000`), which says nothing about the function.
fn placeholder(name: &str) -> bool {
    let name = name.strip_prefix("thunk_").or_else(|| name.strip_prefix("j_")).unwrap_or(name);
    ["FUN_", "sub_", "nullsub_", "loc_", "LAB_", "unknown_libname_"]
        .iter()
        .filter_map(|prefix| name.strip_prefix(prefix))
        .any(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'_'))
}

fn given_names(names: &[NameFact]) -> BTreeSet<&str> {
    names.iter().map(|fact| fact.name.as_str()).filter(|name| !placeholder(name)).collect()
}

fn caller_side(xrefs: &[XrefFact]) -> CallerSide {
    let direct = xrefs
        .iter()
        .filter(|xref| matches!(xref.kind, XrefKind::Call | XrefKind::Jump) && !xref.is_indirect)
        .map(|xref| hex_rva(xref.from_rva))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let indirect = xrefs
        .iter()
        .filter(|xref| matches!(xref.kind, XrefKind::Call | XrefKind::Jump) && xref.is_indirect)
        .map(|xref| hex_rva(xref.from_rva))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let count = direct.len() + indirect.len();
    CallerSide { count, direct, indirect }
}

fn vtable_map(fact: Option<VtableFact>) -> BTreeMap<u32, VtableFact> {
    let mut out = BTreeMap::new();
    if let Some(fact) = fact {
        out.insert(fact.vtable_rva, fact);
    }
    out
}

fn add_vtables(into: &mut BTreeMap<u32, VtableFact>, facts: Vec<VtableFact>) {
    for fact in facts {
        into.insert(fact.vtable_rva, fact);
    }
}

fn compare_vtables(rva: u32, hydra: &VtableFact, ida: &VtableFact, out: &mut Vec<Disagreement>) {
    if hydra.slot_count != ida.slot_count {
        out.push(Disagreement::VtableSlotCount {
            vtable_rva: hex_rva(hydra.vtable_rva),
            class_name: if hydra.class_name.is_empty() { ida.class_name.clone() } else { hydra.class_name.clone() },
            hydra_count: hydra.slot_count,
            ida_count: ida.slot_count,
        });
    }
    let hydra_slots: BTreeMap<u32, _> = hydra.slots.iter().map(|slot| (slot.slot_index, slot)).collect();
    let ida_slots: BTreeMap<u32, _> = ida.slots.iter().map(|slot| (slot.slot_index, slot)).collect();
    let indexes = hydra_slots.keys().chain(ida_slots.keys()).copied().collect::<BTreeSet<_>>();
    for index in indexes {
        let left = hydra_slots.get(&index);
        let right = ida_slots.get(&index);
        if left == right {
            continue;
        }
        if let (Some(left), Some(right)) = (left, right)
            && left.fn_rva == right.fn_rva
        {
            continue;
        }
        let shifted = match (left, right) {
            (Some(left), None) => ida.slots.iter().find(|slot| slot.fn_rva == left.fn_rva).map(|slot| slot.slot_index),
            (None, Some(right)) => hydra.slots.iter().find(|slot| slot.fn_rva == right.fn_rva).map(|slot| slot.slot_index),
            _ => None,
        };
        out.push(Disagreement::VtableSlot {
            vtable_rva: hex_rva(hydra.vtable_rva),
            class_name: if hydra.class_name.is_empty() { ida.class_name.clone() } else { hydra.class_name.clone() },
            slot_index: index,
            hydra_fn_rva: left.map(|slot| hex_rva(slot.fn_rva)),
            ida_fn_rva: right.map(|slot| hex_rva(slot.fn_rva)),
            shifted_to_slot: shifted,
        });
    }
    let _ = rva;
}

fn compare_type(name: &str, hydra: Option<&FieldDef>, ida: Option<&FieldDef>, out: &mut Vec<Disagreement>, field_name: String) {
    if hydra != ida {
        out.push(Disagreement::StructFieldOffset { type_name: name.to_owned(), field_name, hydra: hydra.cloned(), ida: ida.cloned() });
    }
}

pub fn diff_rvas(store: &FactStore, request: &DiffRequest) -> Result<DiffReport> {
    let (left_engine, right_engine) = request.engines;
    if left_engine == right_engine {
        return Err(crate::error::FactError::value("diff needs two different source engines"));
    }
    let mut items = Vec::new();
    let mut total = 0usize;
    let mut rvas_with_facts = 0usize;
    let mut agreed_rvas = 0usize;

    // Read at the first RVA that asks for them, then kept: a pass decodes every stored vtable.
    let (mut left_pointing, mut right_pointing) = (None, None);
    for &rva in &request.rvas {
        let mut disagreements = Vec::new();
        let mut saw_fact = false;
        let left_function = store.function_at(rva, left_engine)?;
        let right_function = store.function_at(rva, right_engine)?;
        saw_fact |= left_function.is_some() || right_function.is_some();
        match (&left_function, &right_function) {
            (Some(left), Some(right)) => {
                if covered(left) != covered(right) {
                    disagreements.push(Disagreement::FunctionBoundary {
                        rva: hex_rva(rva),
                        hydra: Some(boundary(left)),
                        ida: Some(boundary(right)),
                    });
                }
                if !same_prologue(left, right) {
                    disagreements.push(Disagreement::PrologueBytes {
                        rva: hex_rva(rva),
                        hydra: Some(left.prologue_hex.clone()),
                        ida: Some(right.prologue_hex.clone()),
                    });
                }
            }
            (Some(_), None) => disagreements.push(Disagreement::MissingInEngine {
                dimension: "function_boundary".into(),
                rva: Some(hex_rva(rva)),
                present_in: left_engine.to_string(),
                missing_in: right_engine.to_string(),
            }),
            (None, Some(_)) => disagreements.push(Disagreement::MissingInEngine {
                dimension: "function_boundary".into(),
                rva: Some(hex_rva(rva)),
                present_in: right_engine.to_string(),
                missing_in: left_engine.to_string(),
            }),
            (None, None) => {}
        }

        let left_names = store.names_at(rva, left_engine)?;
        let right_names = store.names_at(rva, right_engine)?;
        saw_fact |= !left_names.is_empty() || !right_names.is_empty();
        let left_text = left_names.iter().map(|name| format!("{}:{}", name.name_source.as_str(), name.name)).collect::<BTreeSet<_>>();
        let right_text = right_names.iter().map(|name| format!("{}:{}", name.name_source.as_str(), name.name)).collect::<BTreeSet<_>>();
        if given_names(&left_names) != given_names(&right_names) {
            disagreements.push(Disagreement::FunctionName {
                rva: hex_rva(rva),
                hydra: left_text.into_iter().collect(),
                ida: right_text.into_iter().collect(),
            });
        }

        let left_xrefs = store.xrefs_to(rva, left_engine)?;
        let right_xrefs = store.xrefs_to(rva, right_engine)?;
        saw_fact |= !left_xrefs.is_empty() || !right_xrefs.is_empty();
        let left_callers = caller_side(&left_xrefs);
        let right_callers = caller_side(&right_xrefs);
        let hydra_set = left_callers.direct.iter().chain(left_callers.indirect.iter()).cloned().collect::<BTreeSet<_>>();
        let ida_set = right_callers.direct.iter().chain(right_callers.indirect.iter()).cloned().collect::<BTreeSet<_>>();
        if hydra_set.is_empty() != ida_set.is_empty() {
            // an engine that was never asked for the callers stores none, so "no callers" is a gap here, not a count
            let (present_in, missing_in) = if ida_set.is_empty() { (left_engine, right_engine) } else { (right_engine, left_engine) };
            disagreements.push(Disagreement::MissingInEngine {
                dimension: "callers".into(),
                rva: Some(hex_rva(rva)),
                present_in: present_in.to_string(),
                missing_in: missing_in.to_string(),
            });
        } else if hydra_set != ida_set {
            disagreements.push(Disagreement::CallerCount {
                rva: hex_rva(rva),
                hydra_count: left_callers.count,
                ida_count: right_callers.count,
                ida_indirect_only_count: right_callers.indirect.len(),
                only_in_hydra: hydra_set.difference(&ida_set).cloned().collect(),
                only_in_ida: ida_set.difference(&hydra_set).cloned().collect(),
            });
        }

        let mut left_vtables = vtable_map(store.vtable_at(rva, left_engine)?);
        let pointing = match &left_pointing {
            Some(known) => known,
            None => left_pointing.insert(store.vtables_pointing_at(&request.rvas, left_engine)?),
        };
        add_vtables(&mut left_vtables, pointing.pointing_at(rva)?);
        let mut right_vtables = vtable_map(store.vtable_at(rva, right_engine)?);
        let pointing = match &right_pointing {
            Some(known) => known,
            None => right_pointing.insert(store.vtables_pointing_at(&request.rvas, right_engine)?),
        };
        add_vtables(&mut right_vtables, pointing.pointing_at(rva)?);
        saw_fact |= !left_vtables.is_empty() || !right_vtables.is_empty();
        for vtable_rva in left_vtables.keys().chain(right_vtables.keys()).copied().collect::<BTreeSet<_>>() {
            match (left_vtables.get(&vtable_rva), right_vtables.get(&vtable_rva)) {
                (Some(left), Some(right)) => compare_vtables(rva, left, right, &mut disagreements),
                (Some(_), None) => disagreements.push(Disagreement::MissingInEngine {
                    dimension: "vtable".into(),
                    rva: Some(hex_rva(vtable_rva)),
                    present_in: left_engine.to_string(),
                    missing_in: right_engine.to_string(),
                }),
                (None, Some(_)) => disagreements.push(Disagreement::MissingInEngine {
                    dimension: "vtable".into(),
                    rva: Some(hex_rva(vtable_rva)),
                    present_in: right_engine.to_string(),
                    missing_in: left_engine.to_string(),
                }),
                (None, None) => {}
            }
        }

        if saw_fact {
            rvas_with_facts += 1;
        }
        if disagreements.is_empty() {
            if saw_fact {
                agreed_rvas += 1;
            }
        } else {
            total += disagreements.len();
            items.push(DiffItem { rva: Some(hex_rva(rva)), status: "disagree".into(), disagreements });
        }
    }

    for name in &request.type_names {
        let left = store.type_named(name, left_engine)?;
        let right = store.type_named(name, right_engine)?;
        let mut disagreements = Vec::new();
        match (&left, &right) {
            (Some(left), Some(right)) => {
                let left_fields: BTreeMap<String, &FieldDef> =
                    left.definition.fields.iter().map(|field| (field.name.clone(), field)).collect();
                let right_fields: BTreeMap<String, &FieldDef> =
                    right.definition.fields.iter().map(|field| (field.name.clone(), field)).collect();
                for field_name in left_fields.keys().chain(right_fields.keys()).cloned().collect::<BTreeSet<_>>() {
                    compare_type(
                        name,
                        left_fields.get(&field_name).copied(),
                        right_fields.get(&field_name).copied(),
                        &mut disagreements,
                        field_name,
                    );
                }
            }
            (Some(_), None) => disagreements.push(Disagreement::MissingInEngine {
                dimension: "type".into(),
                rva: None,
                present_in: left_engine.to_string(),
                missing_in: right_engine.to_string(),
            }),
            (None, Some(_)) => disagreements.push(Disagreement::MissingInEngine {
                dimension: "type".into(),
                rva: None,
                present_in: right_engine.to_string(),
                missing_in: left_engine.to_string(),
            }),
            (None, None) => {}
        }
        if !disagreements.is_empty() {
            total += disagreements.len();
            items.push(DiffItem { rva: None, status: "disagree".into(), disagreements });
        }
    }

    Ok(DiffReport {
        schema: "hydralysis.facts.diff/1".into(),
        sha256: store.fingerprint().sha256.clone(),
        engines: [left_engine.to_string(), right_engine.to_string()],
        coverage: Coverage {
            requested_rvas: request.rvas.len(),
            rvas_with_facts,
            rvas_without_facts: request.rvas.len() - rvas_with_facts,
            agreed_rvas,
            type_names_checked: request.type_names.len(),
        },
        disagreements_count: total,
        items,
    })
}
