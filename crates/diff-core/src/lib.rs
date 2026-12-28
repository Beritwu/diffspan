//! Core DiffSpan comparison kernel.
//!
//! This crate is the deterministic, fail-closed comparison engine. It does
//! not walk directories, parse Office packages, or mutate a workspace.
//!
//! * [`model`] — the versioned request/result contract shared by all
//!   callers and adapters.
//! * [`bytes`] — exact byte verification and located byte ranges.
//! * [`text`] — unified text rules (case, whitespace, line endings, regex
//!   replacements), original-byte mapping, alignment and cancellation.
//!   Text decoding accepts strict UTF-8, UTF-16 with BOM, and GB18030.
//! * [`csv`] / [`compound_csv`] — keyed table comparison with exact decimal
//!   tolerance, original cell spans and type fallback recording.
//!
//! [`engine::compare_pair`] orchestrates the layers for a request. Every
//! comparison result is read-only: `applicable` is always `false`.
//! Incomplete coverage, cancellation, and decode failures stay `unknown`;
//! they are never promoted to `same` or `equivalent`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bytes;
pub mod compound_csv;
pub mod csv;
pub mod engine;
pub mod manifest_delta;
pub mod measure;
pub mod model;
pub mod text;

pub use ca_diff::Cancel;
pub use engine::{compare_pair, CompareInputs};
pub use model::*;
