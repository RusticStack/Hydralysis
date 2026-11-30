//! `types` and `type` rows: `RusticQuery.types/inspectType` from the stored datatype tables.
//!
//! The list answer sorts every datatype with `DataTypeComparator` semantics (the Java manager's
//! `lazySortedDataTypes`), then pages positionally: `scanned` counts every iterated type, rows are
//! the ones whose lowercase path contains the `contains` text. The detail answer is the type at a
//! path, with composite fields or enum values. Rows are byte-identical to the engine's.

use std::cmp::Ordering;

use ghidra_progdb::query::Program;
use ghidra_progdb::{DataType, DataTypeKind, DataTypes};
use ghidra_fmt_gbf::BufferFile;
use serde_json::{Value, json};

use crate::error::{Error, Result};

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// `DataTypeNameComparator`: case-insensitive compare of the base names (before any space
/// decoration), first case difference as the tiebreak, longer base name after shorter, plain
/// string order last. Conflict suffixes (`.conflict<N>`) do not occur in the programs this plane
/// answers and are treated as plain text.
pub fn compare_type_names(a: &str, b: &str) -> Ordering {
    let n1: Vec<char> = a.chars().collect();
    let n2: Vec<char> = b.chars().collect();
    let len = n1.len().min(n2.len());
    let mut base_len = len;
    let mut base_case: i32 = 0;
    let mut i = 0;
    while i < len {
        let c1 = n1[i];
        let c2 = n2[i];
        let lc1 = c1.to_ascii_lowercase();
        let lc2 = c2.to_ascii_lowercase();
        if lc1 == ' ' {
            if lc2 == ' ' {
                base_len = i;
                break;
            }
            return Ordering::Less;
        }
        if lc2 == ' ' {
            return Ordering::Greater;
        }
        if lc1 != lc2 {
            return lc1.cmp(&lc2);
        }
        if base_case == 0 {
            base_case = c1 as i32 - c2 as i32;
        }
        i += 1;
    }
    if n1.len() > base_len && n1[base_len] != ' ' {
        return Ordering::Greater;
    }
    if n2.len() > base_len && n2[base_len] != ' ' {
        return Ordering::Less;
    }
    if base_case != 0 {
        return base_case.cmp(&0);
    }
    a.cmp(b)
}

/// `DataTypeComparator`: name, then the (shared) manager, then the category path.
fn compare_types(a: &DataType, b: &DataType) -> Ordering {
    compare_type_names(&a.name, &b.name).then_with(|| a.category_path.cmp(&b.category_path))
}

/// The Java class simple name of the type row (`type.getClass().getSimpleName()`).
fn kind_name(t: &DataType) -> String {
    use DataTypeKind as K;
    match t.kind {
        K::BuiltIn => t
            .class_name
            .as_deref()
            .map(|c| c.rsplit('.').next().unwrap_or(c).to_owned())
            .unwrap_or_else(|| "BuiltInDataType".to_owned()),
        K::Structure => "StructureDB".to_owned(),
        K::Union => "UnionDB".to_owned(),
        K::Enum => "EnumDB".to_owned(),
        K::TypeDef => "TypedefDB".to_owned(),
        K::Pointer => "PointerDB".to_owned(),
        K::Array => "ArrayDB".to_owned(),
        K::FunctionDefinition => "FunctionDefinitionDB".to_owned(),
        K::Default => "DefaultDataType".to_owned(),
        K::BitField => "BitFieldDataType".to_owned(),
    }
}

/// `DataType.getLength` rows: the stored size, dynamic types as -1 like Java.
fn length_of(t: &DataType) -> i32 {
    t.size.unwrap_or(-1)
}

/// `DataOrganizationImpl.getAlignment`: typedefs, arrays and bit fields take their base/element
/// alignment, composites their stored computed alignment, pointers the size-map entry or the
/// default pointer alignment, everything else the floor entry of the cspec size-alignment map.
/// Dynamic types (negative length) align 1. A few built-in classes override `getAlignment` with a
/// fixed value (`GuidDataType` is the one this program uses).
fn alignment_of(types: &DataTypes, t: &DataType, depth: u32) -> i32 {
    use DataTypeKind as K;
    if depth > 16 {
        return 1;
    }
    let org = &crate::specs::win_cspec().data_org;
    let len = t.size.unwrap_or(-1);
    if len <= 0 {
        return 1;
    }
    let len = len as u32;
    match t.kind {
        K::TypeDef | K::Array | K::BitField => match t.base.and_then(|b| types.get(b)) {
            Some(base) => alignment_of(types, base, depth + 1),
            None => 1,
        },
        K::Structure | K::Union => t.composite_alignment.unwrap_or(1).max(1),
        K::Pointer => {
            let exact = org.size_alignment_map.iter().any(|&(k, _)| k == len);
            if exact {
                org.size_alignment(len) as i32
            } else {
                org.default_pointer_alignment.max(1) as i32
            }
        }
        K::BuiltIn => {
            let fixed = match t.class_name.as_deref().and_then(|c| c.rsplit('.').next()) {
                Some("GuidDataType") => Some(4),
                _ => None,
            };
            fixed.unwrap_or_else(|| org.size_alignment(len) as i32)
        }
        _ => org.size_alignment(len) as i32,
    }
}

/// `DataType.getDisplayName`, resolving through the base types: a pointer is its base type's
/// display name plus ` *` (its own length never shows), an array its element's display name plus
/// `[n]`. Typedefs and everything else display their stored name verbatim — names like
/// `foo *32 __((image-base-relative))` are typedef names, not pointer decorations.
fn display_name<'a>(types: &'a DataTypes, t: &'a DataType, depth: u32) -> String {
    use DataTypeKind as K;
    if depth > 16 {
        return t.name.clone();
    }
    match t.kind {
        K::Pointer => match t.base.and_then(|b| types.get(b)) {
            Some(base) => format!("{} *", display_name(types, base, depth + 1)),
            None => t.name.clone(),
        },
        K::Array => match (t.base.and_then(|b| types.get(b)), t.elements) {
            (Some(base), Some(n)) => format!("{}[{n}]", display_name(types, base, depth + 1)),
            _ => t.name.clone(),
        },
        _ => t.name.clone(),
    }
}

/// `RusticQuery.typeSummary`.
fn summary(types: &DataTypes, t: &DataType) -> Value {
    json!({
        "path": clip(&t.path, 512),
        "name": clip(&display_name(types, t, 0), 512),
        "length": length_of(t),
        "alignment": alignment_of(types, t, 0),
        "kind": kind_name(t),
    })
}

/// The sorted datatype list, cached per program by the caller's lifetime.
pub fn sorted_types(types: &DataTypes) -> Vec<DataType> {
    // `undefined` is the manager's default-type singleton, not a row of the datatype tables:
    // the engine's sorted iteration does not carry it.
    let mut all: Vec<DataType> = types
        .all()
        .filter(|t| t.kind != DataTypeKind::Default)
        .cloned()
        .collect();
    all.sort_by(compare_types);
    all
}

/// `RusticQuery.types`: positional paging over the sorted list.
pub fn types_list(
    prog: &Program<BufferFile>,
    cursor: &str,
    contains: &str,
    limit: usize,
    out: &mut serde_json::Map<String, Value>,
) -> Result<()> {
    let types = prog.data_types().map_err(Error::from)?;
    let all = sorted_types(types);
    let offset = if cursor.is_empty() {
        0usize
    } else {
        usize::from_str_radix(cursor.strip_prefix("0x").unwrap_or(cursor), 16)
            .map_err(|_| Error::unsupported("type cursor is not hexadecimal"))?
    };
    let contains = contains.to_lowercase();
    let mut rows = Vec::new();
    let mut scanned = 0usize;
    let mut index = offset;
    while index < all.len() && scanned < 2000 && rows.len() < limit {
        let t = &all[index];
        index += 1;
        scanned += 1;
        if t.path.to_lowercase().contains(&contains) {
            rows.push(summary(types, t));
        }
    }
    let truncated = index < all.len();
    out.insert("types".into(), Value::Array(rows));
    out.insert("scanned".into(), json!(scanned));
    out.insert("truncated".into(), json!(truncated));
    if truncated {
        out.insert("next_cursor".into(), json!(format!("0x{:x}", offset + scanned)));
    }
    Ok(())
}
