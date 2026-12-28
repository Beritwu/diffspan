//! Core DiffSpan transactional writeback primitives.
//!
//! Three-way merge preview, unified patch preview, plan approval, preflight,
//! single-file commit, reconcile, and undo. Hosts must bind an approval to a
//! plan digest before any commit. Interrupted commits are inspectable; undo
//! restores the recorded before-image through the same verified executor.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod approval;
pub mod commit;
pub mod merge;
pub mod patch;
pub mod preflight;
pub mod reconcile;
pub mod undo;
