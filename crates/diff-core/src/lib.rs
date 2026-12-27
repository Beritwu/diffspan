//! Diff Engine core: a headless, read-only comparison kernel.
//!
//! The crate is organised in three layers:
//!
//! * [`model`] — the versioned request/result contract shared by all
//!   callers and adapters.
//! * [`bytes`] — exact byte verification and located byte ranges.
//! * [`text`] — unified text rules (case, whitespace, line endings, regex
//!   replacements), original-byte mapping, alignment and cancellation.
//! * [`csv`] — keyed table comparison over `ca-table`, exact decimal
//!   tolerance, original cell spans and type fallback recording.
//!
//! [`engine::compare_pair`] orchestrates the layers for a request. Every
//! result is read-only: `applicable` is always `false`.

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
