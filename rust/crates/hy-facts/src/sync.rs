//! Application of changelog entries to one engine's side of the fact store.
//!
//! The applier is deliberately small: process placement, cursor persistence and the engine write that makes the change real are
//! orchestration concerns. Given that the destination engine accepted a change, this module records exactly that fact.

use crate::changelog::{ChangeEntry, ChangeKind};
use crate::error::{FactError, Result};
use crate::key::EngineSource;
use crate::store::{FactStore, NameFact, TypeFact};
use crate::types_ir::TypeDef;

/// Whether ENTRY changed DESTINATION's side of STORE.
pub fn apply_change(store: &mut FactStore, entry: &ChangeEntry, destination: EngineSource) -> Result<bool> {
    if entry.sha256 != store.fingerprint().sha256 {
        return Err(FactError::value(format!(
            "change {} names build {} but this store holds {}",
            entry.id,
            entry.sha256,
            store.fingerprint().sha256
        )));
    }
    if destination == entry.origin {
        return Ok(false);
    }
    match entry.kind {
        ChangeKind::Rename => {
            let rva = entry.rva.ok_or_else(|| FactError::value(format!("rename change {} has no RVA", entry.id)))?;
            let name = entry
                .after
                .clone()
                .filter(|name| !name.is_empty())
                .ok_or_else(|| FactError::value(format!("rename change {} has no new name", entry.id)))?;
            store.upsert_name(&NameFact {
                sha256: entry.sha256.clone(),
                rva,
                source_engine: destination,
                name_source: entry.name_source.unwrap_or(crate::key::NameSource::UserLabel),
                name,
                demangled: None,
            })?;
            Ok(true)
        }
        ChangeKind::TypeDef => {
            let definition: TypeDef = serde_json::from_value(entry.payload.clone())
                .map_err(|error| FactError::value(format!("type_def change {} has an invalid type payload: {error}", entry.id)))?;
            store.upsert_type(&TypeFact { sha256: entry.sha256.clone(), source_engine: destination, definition })?;
            Ok(true)
        }
        ChangeKind::Comment | ChangeKind::EvidenceNote => Ok(false),
    }
}
