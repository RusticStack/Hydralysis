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

/// `RusticQuery.inspectType` for a path-resolved type: the summary plus the kind-specific rows
/// (composite fields, enum values, pointer/array/typedef targets). The address-based lookup
/// (defined data containing) and `DataTypeParser`-only names are declined.
pub fn type_detail(
    prog: &Program<BufferFile>,
    path: &str,
    limit: usize,
    out: &mut serde_json::Map<String, Value>,
) -> Result<()> {
    if path.is_empty() {
        return Err(Error::unsupported("type by containing address needs the engine"));
    }
    let types = prog.data_types().map_err(Error::from)?;
    let t = types
        .all()
        .find(|t| t.path == path)
        .ok_or_else(|| Error::unsupported(format!("unknown type: {path}")))?;
    let t = t.clone();
    let mut row = summary(types, &t);
    let row = row.as_object_mut().expect("summary is an object");
    use DataTypeKind as K;
    match t.kind {
        K::Structure | K::Union => {
            let components = types.components(t.id);
            let mut fields = Vec::new();
            for c in components.iter().take(limit) {
                let mut field = match types.get(c.datatype_id) {
                    Some(ct) => summary(types, ct),
                    None => json!({"path": "unknown", "name": "unknown", "length": -1, "alignment": 1, "kind": "unknown"}),
                };
                let bitfield = types
                    .get(c.datatype_id)
                    .map(|ct| ct.kind == K::BitField)
                    .unwrap_or(false);
                let field = field.as_object_mut().expect("summary is an object");
                field.insert("offset".into(), json!(c.offset));
                field.insert("length".into(), json!(c.length));
                field.insert("field".into(), json!(clip(c.name.as_deref().unwrap_or(""), 512)));
                field.insert("bitfield".into(), json!(bitfield));
                field.insert("comment".into(), json!(clip(c.comment.as_deref().unwrap_or(""), 1024)));
                fields.push(Value::Object(field.clone()));
            }
            row.insert("fields".into(), Value::Array(fields));
            row.insert("truncated".into(), json!(components.len() > limit));
            row.insert("defined_components".into(), json!(components.len()));
        }
        K::Enum => {
            let values = types.enum_values(t.id);
            let mut rows = Vec::new();
            for v in values.iter().take(limit) {
                rows.push(json!({"name": clip(&v.name, 512), "value": v.value.to_string()}));
            }
            row.insert("values".into(), Value::Array(rows));
            row.insert("truncated".into(), json!(values.len() > limit));
        }
        K::Pointer => {
            let pointee = t
                .base
                .filter(|b| *b >= 0)
                .and_then(|b| types.get(b))
                .map(|b| b.path.clone())
                .unwrap_or_else(|| "unknown".to_owned());
            row.insert("pointee".into(), json!(pointee));
        }
        K::Array => {
            let element = t.base.and_then(|b| types.get(b)).map(|b| b.path.clone());
            if let Some(path) = element {
                row.insert("element_type".into(), json!(path));
            }
            if let Some(n) = t.elements {
                row.insert("elements".into(), json!(n));
            }
        }
        K::TypeDef => {
            // TypedefDB.getBaseDataType resolves through intermediate typedefs to the
            // underlying type.
            let mut base = t.base.and_then(|b| types.get(b));
            for _ in 0..16 {
                match base {
                    Some(b) if b.kind == K::TypeDef => base = b.base.and_then(|x| types.get(x)),
                    _ => break,
                }
            }
            if let Some(path) = base.map(|b| b.path.clone()) {
                row.insert("base_type".into(), json!(path));
            }
        }
        K::BuiltIn => {
            // IBO32DataType is a TypeDef subclass in Java (base the pointer32 built-in);
            // progdb stores it as a plain built-in, so the target is class-driven here.
            if t.class_name.as_deref().and_then(|c| c.rsplit('.').next()) == Some("IBO32DataType") {
                row.insert("base_type".into(), json!("/pointer32"));
            }
        }
        _ => {}
    }
    row.insert(
        "authority".into(),
        json!("saved analysis or explicitly cited user overlay; original source layout is not established"),
    );
    out.insert("type".into(), Value::Object(row.clone()));
    out.insert("overlay_state".into(), json!(""));
    Ok(())
}
