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

#[cfg(test)]
mod tests {
    use super::*;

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VtableDef {
    pub vtable_rva: u32,
    pub class_name: String,
    pub slots: Vec<VtableSlot>,
}
