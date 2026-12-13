//! Combined decompiler output.

use crate::error::Result;
use crate::key::EngineSource;
use crate::store::{DecompileFact, FactStore};
use serde::Serialize;

fn hex_rva(rva: u32) -> String {
    format!("rva:{rva:#x}")
}

#[derive(Debug, Clone, Serialize)]
pub struct BothDecompile {
    pub schema: String,
    pub rva: String,
    pub hydra: Option<DecompileFact>,
    pub ida: Option<DecompileFact>,
}

/// Both engines' pseudocode for one function, each explicitly labelled. An engine with no stored decompile is `null`; it is
/// not substituted with, or normalized against, the other engine's output.
pub fn decompile_both(store: &FactStore, rva: u32) -> Result<BothDecompile> {
    Ok(BothDecompile {
        schema: "hydralysis.facts.decompile/1".into(),
        rva: hex_rva(rva),
        hydra: store.decompile_at(rva, EngineSource::Hydra)?,
        ida: store.decompile_at(rva, EngineSource::Ida)?,
    })
}
