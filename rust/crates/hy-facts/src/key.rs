//! Build and fact identity. Facts are keyed by RVA; a VA is only an input representation converted with the build's image base.

use crate::error::{FactError, Result};
use serde::{Deserialize, Serialize};

pub fn sha256_ok(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn check_sha256(text: &str) -> Result<()> {
    if sha256_ok(text) { Ok(()) } else { Err(FactError::value("binary sha256 must be 64 lowercase hexadecimal digits")) }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildFingerprint {
    pub sha256: String,
    pub pe_timestamp: u32,
    pub pe_size: u64,
    pub image_base: u64,
    pub bits: u32,
}

impl BuildFingerprint {
    pub fn validate(&self) -> Result<()> {
        check_sha256(&self.sha256)?;
        if self.bits != 32 && self.bits != 64 {
            return Err(FactError::value("build bits must be 32 or 64"));
        }
        if self.pe_size == 0 {
            return Err(FactError::value("build size must be nonzero"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineSource {
    Hydra,
    Ida,
    PeStatic,
    User,
}

impl EngineSource {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineSource::Hydra => "hydra",
            EngineSource::Ida => "ida",
            EngineSource::PeStatic => "pe_static",
            EngineSource::User => "user",
        }
    }

    pub fn parse(text: &str) -> Result<EngineSource> {
        match text {
            "hydra" => Ok(EngineSource::Hydra),
            "ida" => Ok(EngineSource::Ida),
            "pe_static" => Ok(EngineSource::PeStatic),
            "user" => Ok(EngineSource::User),
            _ => Err(FactError::value(format!("unknown source engine {text:?}"))),
        }
    }
}

impl std::fmt::Display for EngineSource {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    MsvcRtti,
    EngineReflection,
    Import,
    Export,
    UserLabel,
    Auto,
}

impl NameSource {
    pub fn as_str(self) -> &'static str {
        match self {
            NameSource::MsvcRtti => "msvc_rtti",
            NameSource::EngineReflection => "engine_reflection",
            NameSource::Import => "import",
            NameSource::Export => "export",
            NameSource::UserLabel => "user_label",
            NameSource::Auto => "auto",
        }
    }

    pub fn parse(text: &str) -> Result<NameSource> {
        match text {
            "msvc_rtti" => Ok(NameSource::MsvcRtti),
            "engine_reflection" => Ok(NameSource::EngineReflection),
            "import" => Ok(NameSource::Import),
            "export" => Ok(NameSource::Export),
            "user_label" => Ok(NameSource::UserLabel),
            "auto" => Ok(NameSource::Auto),
            _ => Err(FactError::value(format!("unknown name source {text:?}"))),
        }
    }
}
