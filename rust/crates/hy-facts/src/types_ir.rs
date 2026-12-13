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
