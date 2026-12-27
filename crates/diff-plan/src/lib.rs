//! Three-way merge, unified patch preview, plan approval, and preflight checks (`diff-plan`).
//!
//! Default `diff-sdk` does not re-export write interfaces.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod approval;
pub mod commit;
pub mod merge;
pub mod patch;
pub mod preflight;
pub mod reconcile;
pub mod undo;
