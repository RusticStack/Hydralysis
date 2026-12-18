//! The engine side of the Hydralysis views, commits and working copies.

// `hy_query::session::EngineError` is the engine's whole refusal, and every engine call of this crate returns it.
#![allow(clippy::result_large_err)]

pub mod address_maps;
pub mod candidate;
pub mod commit;
pub mod copies;
pub mod crossbuild;
pub mod factdiff;
pub mod facts;
pub mod host;
pub mod idasync;
pub mod jobs;
pub mod link;
pub mod proof;
pub mod query;
pub mod run;
pub mod targets;
