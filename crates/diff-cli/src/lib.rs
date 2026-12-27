//! Public helpers for DiffSpan CLIs.
//!
//! [`quick`] implements the positional `diffspan <left> <right>` comparer.
//! [`vault_cli`] implements `diffspan vault`, `diffspan --open`, and
//! `diffspan run`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod quick;
pub mod vault_cli;
