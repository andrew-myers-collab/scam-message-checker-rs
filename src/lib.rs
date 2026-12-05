//! scamcheck: list warning signs in one message, on this computer only.
//! No network, no storage. The only file the tool can write is the report (`check --out`).

pub mod cli;
pub mod engine;
pub mod json;
pub mod rules;
pub mod wrap;

pub use engine::{analyze, band_for, Checker, Finding, Report, LIMIT, NOTE};
