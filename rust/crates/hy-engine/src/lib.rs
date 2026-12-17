//! Hydralysis engine discovery, pin checks and tool-surface shaping.
//!
//! Inputs whose recorded Python behaviour is not modelled exactly end in [`failure::Failure::Fallback`].

pub mod address_map;
pub mod api;
pub mod environment;
pub mod failure;
pub mod hydra;
pub mod integrity;
pub mod pytext;
pub mod stops;

pub use failure::{Failure, Kind, Raise, Res};
