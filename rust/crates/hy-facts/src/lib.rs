//! Shared build-keyed facts for Hydra and IDA.

pub mod changelog;
pub mod decompile;
pub mod diff;
pub mod error;
pub mod key;
pub mod schema;
pub mod store;
pub mod sync;
pub mod types_ir;

pub use changelog::{ChangeEntry, ChangeKind, ChangeLog};
pub use decompile::{BothDecompile, decompile_both};
pub use error::{FactError, Result};
pub use key::{BuildFingerprint, EngineSource, NameSource};
pub use store::{CodeChunk, DecompileFact, FactStore, FunctionFact, NameFact, TypeFact, VtableFact, XrefFact, XrefKind};
pub use sync::apply_change;
pub use types_ir::{FieldDef, TypeDef, TypeKind, VtableSlot, declaration, ghidra_fields, packed_declaration};
