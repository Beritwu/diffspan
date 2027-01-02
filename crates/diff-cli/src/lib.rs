//! Public helpers for DiffSpan CLIs.
//!
//! [`quick`] implements the positional `diffspan <left> <right>` comparer and
//! the `diffspan compare` subcommand, both routed through [`quick::run_args`].
//! [`vault_cli`] implements `diffspan vault`, `diffspan --open`, and
//! `diffspan run`.
//! [`storage_cli`] implements read-only `diffspan storage` and
//! `diffspan clean --preview`.
//! [`ops_cli`] implements the 10 additional single-binary subcommands
//! (`batch`, `merge`, `drafts`, `dup`, `quarantine`, `search`, `watch`,
//! `backup`, `restore`, and `outbound`).
//! [`gateway`] implements the loopback-only localhost gateway runtime behind
//! `diffspan ui` and `diffspan serve`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod gateway;
pub mod ops_cli;
pub mod quick;
pub mod storage_cli;
pub mod vault_cli;
