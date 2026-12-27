//! Execution report types reused from Compare All (MIT, commit
//! `dd40c384d61f7c7149802d8b5d3d99503ce771e5`, `ca-fs/src/ops/exec.rs`).
//!
//! These types describe the outcome of a planned batch of filesystem steps:
//! how each step ended, per-step details, and aggregate counters for the
//! whole batch.

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// How one step ended.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "outcome",
    rename_all = "snake_case",
    rename_all_fields = "snake_case"
)]
pub enum StepOutcome {
    /// The step did what it said it would.
    Done,
    /// The step was not attempted, or was abandoned before it changed
    /// anything.
    Skipped {
        /// Why the step was passed over.
        reason: String,
    },
    /// The step failed and left its target as it found it.
    Failed {
        /// Text of the underlying error.
        message: String,
    },
    /// A move wrote its destination and could not then remove its source, so
    /// the item now exists in both places.
    CopiedSourceRemains {
        /// Source that could not be removed.
        source: PathBuf,
        /// Destination that was written.
        target: PathBuf,
        /// Text of the error that stopped the removal.
        message: String,
    },
    /// The cancel flag was set before or during the step.
    Cancelled,
}

#[allow(dead_code)]
impl StepOutcome {
    /// True only for a step that completed.
    #[must_use]
    pub fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }

    /// Build a `Skipped` outcome from a reason string.
    fn skipped(reason: impl Into<String>) -> Self {
        Self::Skipped {
            reason: reason.into(),
        }
    }

    /// Build a `Failed` outcome from an I/O error.
    fn failed(error: &io::Error) -> Self {
        Self::Failed {
            message: error.to_string(),
        }
    }
}

/// Result of one step.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepResult {
    /// Position of the step in the plan.
    pub index: usize,
    /// How the step ended.
    pub outcome: StepOutcome,
    /// Where the replaced file was saved, when one was replaced and a backup
    /// was asked for. The name is settled here, not while planning.
    pub backup: Option<PathBuf>,
}

/// What a whole batch did.
#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct ExecutionReport {
    /// One entry per step the batch reached.
    pub results: Vec<StepResult>,
    /// Bytes written by completed copies and moves.
    pub bytes_copied: u64,
    /// True when the cancel flag stopped the batch.
    pub cancelled: bool,
    /// True when the error policy stopped the batch.
    pub aborted: bool,
}

#[allow(dead_code)]
impl ExecutionReport {
    /// Steps that completed.
    #[must_use]
    pub fn completed(&self) -> usize {
        self.results
            .iter()
            .filter(|result| result.outcome.is_done())
            .count()
    }

    /// Steps that failed, with their messages.
    #[must_use]
    pub fn failures(&self) -> Vec<(usize, String)> {
        self.results
            .iter()
            .filter_map(|result| match &result.outcome {
                StepOutcome::Failed { message } => Some((result.index, message.clone())),
                _ => None,
            })
            .collect()
    }

    /// True when every step the batch reached completed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.cancelled
            && !self.aborted
            && self.results.iter().all(|result| result.outcome.is_done())
    }
}
