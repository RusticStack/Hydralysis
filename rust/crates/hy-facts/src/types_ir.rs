//! Canonical type and vtable definitions shared by Hydra and IDA.
//!
//! Offsets and sizes are bytes. `bit_offset` and `bit_width` are present only for bitfields, preserving what a byte-oriented
//! struct comparison would otherwise erase.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDef {
    pub offset: u32,
    pub size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_offset: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_width: Option<u8>,
    pub field_type: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeKind {
    Struct,
    Union,
    Enum,
    Typedef,
    Prototype,
    Vtable,
}

impl TypeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TypeKind::Struct => "struct",
            TypeKind::Union => "union",
            TypeKind::Enum => "enum",
            TypeKind::Typedef => "typedef",
            TypeKind::Prototype => "prototype",
            TypeKind::Vtable => "vtable",
        }
    }

    pub fn parse(text: &str) -> Option<TypeKind> {
        match text {
            "struct" => Some(TypeKind::Struct),
            "union" => Some(TypeKind::Union),
            "enum" => Some(TypeKind::Enum),
            "typedef" => Some(TypeKind::Typedef),
            "prototype" => Some(TypeKind::Prototype),
            "vtable" => Some(TypeKind::Vtable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeDef {
    pub name: String,
    pub kind: TypeKind,
    pub size: u32,
    pub alignment: u32,
    #[serde(default)]
    pub fields: Vec<FieldDef>,
    /// Enum members, prototype parameter/return information, or typedef target data that does not fit `fields`.
    #[serde(default)]
    pub extra: serde_json::Value,
}

fn c_type_name(text: &str) -> String {
    text.trim().trim_start_matches('/').replace('\\', "/")
}

fn identifier(text: &str) -> bool {
    let mut chars = text.chars();
    matches!(chars.next(), Some(first) if first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

/// Render a canonical local type as a small C declaration when the IR is sufficient. Complex prototypes, typedefs and
/// vtables need their source declaration in `extra["declaration"]`; no incomplete type is invented.
pub fn declaration(definition: &TypeDef) -> Option<String> {
    if let Some(declaration) =
        definition.extra.get("declaration").and_then(serde_json::Value::as_str).filter(|text| !text.trim().is_empty())
    {
        return Some(declaration.trim().to_owned());
    }
    if !identifier(&definition.name) {
        return None;
    }
    match definition.kind {
        TypeKind::Struct | TypeKind::Union => {
            let keyword = definition.kind.as_str();
            let mut out = format!("{keyword} {} {{\n", definition.name);
            for field in &definition.fields {
                let field_type = c_type_name(&field.field_type);
                if field_type.is_empty() || !identifier(&field.name) {
                    return None;
                }
                out.push_str("  ");
                out.push_str(&field_type);
                out.push(' ');
                out.push_str(&field.name);
                if let Some(width) = field.bit_width {
                    out.push_str(" : ");
                    out.push_str(&width.to_string());
                }
                out.push_str(";\n");
            }
            out.push_str("};");
            Some(out)
        }
        TypeKind::Enum => {
            let values = definition.extra.get("values").or_else(|| definition.extra.get("members"))?.as_array()?;
            let mut members = Vec::new();
            for value in values {
                let name = value.get("name").and_then(serde_json::Value::as_str)?;
                if !identifier(name) {
                    return None;
                }
                let number = value.get("value").and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))?;
                members.push(format!("  {name} = {number}"));
            }
            Some(format!("enum {} {{\n{}\n}};", definition.name, members.join(",\n")))
        }
        TypeKind::Typedef => {
            let target = definition
                .extra
                .get("base_type")
                .or_else(|| definition.extra.get("target"))
                .or_else(|| definition.extra.get("type"))
                .and_then(serde_json::Value::as_str)?;
            Some(format!("typedef {} {};", c_type_name(target), definition.name))
        }
        TypeKind::Prototype | TypeKind::Vtable => None,
    }
}

/// The C name IDA knows for a primitive type that Ghidra or IDA wrote, for its size; `None` for anything else.
fn primitive(text: &str) -> Option<(&'static str, u32)> {
    Some(match text.trim() {
        "char" => ("char", 1),
        "uchar" | "unsigned char" | "byte" | "undefined1" | "_BYTE" | "unsigned __int8" | "uint8_t" => ("unsigned __int8", 1),
        "__int8" | "int8_t" | "sbyte" => ("__int8", 1),
        "bool" | "_BOOL1" => ("bool", 1),
        "short" | "__int16" | "int16_t" => ("__int16", 2),
        "ushort" | "unsigned short" | "word" | "undefined2" | "_WORD" | "unsigned __int16" | "uint16_t" | "wchar_t" | "wchar16" => {
            ("unsigned __int16", 2)
        }
        "int" | "long" | "__int32" | "int32_t" => ("__int32", 4),
        "uint" | "unsigned int" | "ulong" | "unsigned long" | "dword" | "undefined4" | "_DWORD" | "unsigned __int32" | "uint32_t" => {
            ("unsigned __int32", 4)
        }
        "float" => ("float", 4),
        "longlong" | "long long" | "__int64" | "int64_t" => ("__int64", 8),
        "ulonglong" | "unsigned long long" | "qword" | "undefined8" | "_QWORD" | "unsigned __int64" | "uint64_t" => ("unsigned __int64", 8),
        "double" => ("double", 8),
        _ => return None,
    })
}

/// A pointer as IDA (`T *`) or Ghidra (`pointer`, `pointer64`) writes it.
fn pointer(text: &str) -> bool {
    let text = text.trim();
    text.ends_with('*') || text == "pointer" || text.strip_prefix("pointer").is_some_and(|bits| bits.parse::<u8>().is_ok())
}

/// The fields of a struct in offset order, one per storage unit: the bitfields that share one go as that unit.
fn units(definition: &TypeDef) -> Vec<&FieldDef> {
    let mut fields: Vec<&FieldDef> = definition.fields.iter().filter(|field| field.size > 0).collect();
    fields.sort_by_key(|field| field.offset);
    fields.dedup_by_key(|field| field.offset);
    fields
}

/// A struct or union as a C declaration IDA parses into exactly its layout: packed, with each field at its offset, the gaps
/// filled, and the size made up. A field type IDA may not know is written as that many bytes, so no offset depends on a type
/// the other engine would have to resolve.
pub fn packed_declaration(definition: &TypeDef, pointer_size: u32) -> Option<String> {
    if !identifier(&definition.name) || !matches!(definition.kind, TypeKind::Struct | TypeKind::Union) {
        return None;
    }
    let union = definition.kind == TypeKind::Union;
    let mut body = String::new();
    let mut at = 0u32;
    for (index, field) in units(definition).into_iter().enumerate() {
        if field.offset < at && !union {
            return None;
        }
        if field.offset > at && !union {
            body.push_str(&format!("  unsigned __int8 gap_{at:x}[{}];\n", field.offset - at));
        }
        let name = if identifier(&field.name) { field.name.clone() } else { format!("field_{index}_{:x}", field.offset) };
        let wanted = field.field_type.trim();
        let line = match primitive(wanted) {
            Some((c, size)) if size == field.size && field.bit_width.is_none() => format!("{c} {name};"),
            _ if pointer(wanted) && field.size == pointer_size && field.bit_width.is_none() => format!("void *{name};"),
            _ => format!("unsigned __int8 {name}[{}];", field.size),
        };
        body.push_str(&format!("  {line}\n"));
        at = if union { at.max(field.size) } else { field.offset + field.size };
    }
    if definition.size > at && !union {
        body.push_str(&format!("  unsigned __int8 gap_{at:x}[{}];\n", definition.size - at));
    }
    let keyword = definition.kind.as_str();
    Some(format!("#pragma pack(push, 1)\n{keyword} {} {{\n{body}}};\n#pragma pack(pop)", definition.name))
}

/// The fields of a struct as Hydra's `type_edit kind=struct` takes them, at their offsets. TYPED names a primitive by its Ghidra
/// name and a pointer as `pointer`; otherwise, and for anything else, a field is that many undefined bytes, so that the layout
/// never depends on a type Ghidra would have to resolve.
pub fn ghidra_fields(definition: &TypeDef, pointer_size: u32, typed: bool) -> Vec<serde_json::Value> {
    units(definition)
        .into_iter()
        .enumerate()
        .map(|(index, field)| {
            let name = if identifier(&field.name) { field.name.clone() } else { format!("field_{index}_{:x}", field.offset) };
            let whole = field.bit_width.is_none();
            let named = match primitive(&field.field_type) {
                Some((c, size)) if typed && whole && size == field.size => Some(match c {
                    "unsigned __int8" => "byte",
                    "__int8" => "sbyte",
                    "__int16" => "short",
                    "unsigned __int16" => "ushort",
                    "__int32" => "int",
                    "unsigned __int32" => "uint",
                    "__int64" => "longlong",
                    "unsigned __int64" => "ulonglong",
                    other => other,
                }),
                _ if typed && whole && pointer(&field.field_type) && field.size == pointer_size => Some("pointer"),
                _ => None,
            };
            match named {
                Some(ghidra) => serde_json::json!({"offset": field.offset, "type": ghidra, "name": name}),
                None if matches!(field.size, 1 | 2 | 4 | 8) => {
                    serde_json::json!({"offset": field.offset, "type": format!("undefined{}", field.size), "name": name})
                }
                None => serde_json::json!({"offset": field.offset, "type": format!("undefined1[{}]", field.size), "name": name, "length": field.size}),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(offset: u32, size: u32, field_type: &str, name: &str) -> FieldDef {
        FieldDef { offset, size, bit_offset: None, bit_width: None, field_type: field_type.into(), name: name.into() }
    }

    #[test]
    fn a_struct_goes_to_ida_with_every_field_at_its_offset() {
        let definition = TypeDef {
            name: "Player".into(),
            kind: TypeKind::Struct,
            size: 0x20,
            alignment: 8,
            fields: vec![
                field(0, 4, "int", "health"),
                field(8, 8, "Weapon *", "weapon"),
                field(0x10, 12, "char[12]", "tag"),
                field(0x1c, 2, "ushort", "flags"),
            ],
            extra: serde_json::json!({}),
        };
        assert_eq!(
            packed_declaration(&definition, 8).unwrap(),
            "#pragma pack(push, 1)\nstruct Player {\n  __int32 health;\n  unsigned __int8 gap_4[4];\n  void *weapon;\n  \
             unsigned __int8 tag[12];\n  unsigned __int16 flags;\n  unsigned __int8 gap_1e[2];\n};\n#pragma pack(pop)"
        );
        assert_eq!(
            ghidra_fields(&definition, 8, true),
            vec![
                serde_json::json!({"offset": 0, "type": "int", "name": "health"}),
                serde_json::json!({"offset": 8, "type": "pointer", "name": "weapon"}),
                serde_json::json!({"offset": 0x10, "type": "undefined1[12]", "name": "tag", "length": 12}),
                serde_json::json!({"offset": 0x1c, "type": "ushort", "name": "flags"}),
            ]
        );
        let blind: Vec<String> = ghidra_fields(&definition, 8, false).iter().map(|row| row["type"].as_str().unwrap().to_owned()).collect();
        assert_eq!(blind, ["undefined4", "undefined8", "undefined1[12]", "undefined2"]);
        let overlapping = TypeDef { fields: vec![field(0, 8, "int", "a"), field(4, 4, "int", "b")], ..definition };
        assert_eq!(packed_declaration(&overlapping, 8), None);
    }

    #[test]
    fn struct_and_explicit_declarations_render_without_inventing_complex_types() {
        let structure = TypeDef {
            name: "Widget".into(),
            kind: TypeKind::Struct,
            size: 8,
            alignment: 4,
            fields: vec![
                FieldDef { offset: 0, size: 4, bit_offset: None, bit_width: None, field_type: "int".into(), name: "count".into() },
                FieldDef {
                    offset: 4,
                    size: 4,
                    bit_offset: Some(1),
                    bit_width: Some(3),
                    field_type: "unsigned int".into(),
                    name: "flags".into(),
                },
            ],
            extra: serde_json::json!({}),
        };
        assert_eq!(declaration(&structure).unwrap(), "struct Widget {\n  int count;\n  unsigned int flags : 3;\n};");
        let mut prototype =
            TypeDef { name: "cb".into(), kind: TypeKind::Prototype, size: 0, alignment: 0, fields: vec![], extra: serde_json::json!({}) };
        assert_eq!(declaration(&prototype), None);
        prototype.extra = serde_json::json!({"declaration": "void cb(int x);"});
        assert_eq!(declaration(&prototype).unwrap(), "void cb(int x);");
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtableSlot {
    pub slot_index: u32,
    pub fn_rva: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fn_name: Option<String>,
}
