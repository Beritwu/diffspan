//! Observable step-state reconciliation and inverse-plan eligibility.
//!
//! This module is the read-only audit side of the plan pipeline. It answers
//! two questions without ever mutating anything on disk:
//!
//! 1. Given an execution log of planned steps and a set of observed path
//!    snapshots, what is the observable state of each step? [`derive_step_states`]
//!    is a pure, deterministic derivation: it never guesses which actor mutated
//!    a path, never marks a partially completed run as complete, and never
//!    enables automatic retries.
//! 2. Is a committed change eligible for an inverse (undo) plan? [`compute_inverse_plan`]
//!    checks prior-approval reuse, target lock state, before-image presence and
//!    integrity, and live-disk drift, then builds a fixed-scope inverse
//!    [`ChangePlan`] through [`crate::approval::build_change_plan`] only when
//!    every check passes.
//!
//! Nothing in this module writes to the disk: every result reports
//! `writes_performed = 0`, and the only I/O performed is reading the live
//! target bytes for the post-commit drift check.

use crate::approval::{build_change_plan, ChangePlan, PlanTargetEntry};
use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The kind of action one execution-log step performed against a target path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepActionKind {
    /// The step overwrote an existing file with new payload bytes.
    OverwriteFile,
    /// The step renamed a source path to the step's target path.
    SyntheticRename {
        /// Repository-relative path the content was renamed from.
        from_path: String,
    },
    /// The step created a file that did not exist before.
    SyntheticCreate,
    /// The step deleted the file at the step's target path.
    SyntheticDelete,
}

/// One durable step recorded in an execution log.
///
/// The log records what the executing side claimed: the expected revisions on
/// both sides of the patch and whether the commit and verification steps were
/// reported. Reconciliation never trusts these claims alone; it cross-checks
/// them against observed snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionLogStep {
    /// Zero-based position of this step in the execution sequence.
    pub step_index: usize,
    /// Repository-relative target path of the step.
    pub target_path: String,
    /// The action this step performed.
    pub action: StepActionKind,
    /// Whether the log reports the commit as completed.
    pub reported_committed: bool,
    /// Whether the log reports post-commit verification as completed.
    pub reported_verified: bool,
    /// Expected content revision before the step, when the step recorded one.
    pub expected_before_rev: Option<ContentRevision>,
    /// Expected content revision of the target after the step completed.
    pub expected_after_rev: ContentRevision,
}

/// One observed snapshot of a single path on disk.
///
/// Snapshots are produced by an external observer (for example a crash
/// recovery probe); this module only consumes them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedPathSnapshot {
    /// Repository-relative path the snapshot describes.
    pub path: String,
    /// Whether the path could be inspected at all.
    pub readable: bool,
    /// Whether the path exists on disk.
    pub present: bool,
    /// Content revision of the live bytes, when the path was readable and
    /// present.
    pub live_rev: Option<ContentRevision>,
    /// Error description from the observer when the path was not readable.
    pub read_error: Option<String>,
}

/// The observable, reconciled state of one execution-log step.
///
/// Every variant exists so recovery tooling can react programmatically to the
/// exact observable state without parsing strings or guessing at actors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedStepState {
    /// The log records neither a commit nor a verification report: the step
    /// has no observable application evidence yet.
    NotYetApplied,
    /// The commit is reported but verification is not, and the live bytes
    /// match the expected post-step revision: applied, awaiting a receipt.
    AppliedPendingReceipt,
    /// The commit and verification are reported and the live bytes match the
    /// expected post-step revision: fully applied and verified.
    VerifiedApplied,
    /// The commit is reported but an undo of the step was interrupted: the
    /// live state is not deterministically reconstructable from the log.
    UndoInterrupted,
    /// A later step in the sequence interrupted before completing, so this
    /// step's outcome is ambiguous.
    PartialMidSequence,
    /// A rename step where both the source and target paths are present on
    /// disk: which side holds the authoritative content is ambiguous.
    DualPathBothPresentAmbiguous,
    /// A rename step where both the source and target paths are absent on
    /// disk: the content may be lost or moved elsewhere.
    DualPathBothMissing,
    /// The expected before and after revisions are identical: the step was a
    /// content no-op.
    IdenticalBeforeAfterNoOp,
    /// A side of the step (the target or the rename source) was unreadable,
    /// so its state is unknown.
    UnreadableSideUnknown,
    /// The step lies beyond the checked-through boundary and was not
    /// examined: its state is unknown.
    UncheckedTailUnknown,
}

/// The reconciled summary of one execution-log step.
///
/// [`StepStateSummary::safe_auto_retry`] is always `false`: reconciliation is
/// observation-only, it never infers which actor mutated a path, and it never
/// triggers or authorizes an automatic retry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepStateSummary {
    /// Zero-based position of the step in the execution sequence.
    pub step_index: usize,
    /// Repository-relative target path of the step.
    pub target_path: String,
    /// The derived observable state.
    pub state: ObservedStepState,
    /// Whether the step may be automatically retried. Always `false`.
    pub safe_auto_retry: bool,
    /// Human-readable detail backing the derived state.
    pub detail: String,
}

/// The full report of one reconciliation pass.
///
/// [`StepReconcileReport::complete`] is only `true` when every step reached a
/// terminal, verified state; a run with any ambiguous, unknown or pending
/// step is never reported as complete overall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReconcileReport {
    /// One summary per execution-log step, in log order.
    pub summaries: Vec<StepStateSummary>,
    /// Whether the entire sequence is observably complete.
    pub complete: bool,
}

/// Typed rejection reasons of [`compute_inverse_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InversePlanRejection {
    /// The live disk bytes no longer hash to the expected committed revision:
    /// something edited the target after the commit.
    PostCommitExternalEdit,
    /// The target is locked or busy, so an inverse could not be applied
    /// safely.
    TargetLockedOrBusy,
    /// No before-image bytes were recorded for the committed step.
    MissingBeforeImage,
    /// The recorded before-image bytes do not hash to the expected before
    /// revision: the before-image is corrupt.
    CorruptBeforeImage,
    /// The caller attempted to reuse the prior approval; approvals are
    /// single-use and an inverse always needs a fresh approval.
    PriorApprovalNotReusable,
    /// A structural condition blocks reversibility, carrying the reason.
    ReversibilityBlocked(String),
}

/// One eligibility request for an inverse (undo) plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InversePlanRequest {
    /// Stable identifier for the inverse plan to be produced.
    pub inverse_plan_id: String,
    /// Identifier of the original plan whose commit should be undone.
    pub original_plan_id: String,
    /// Identifier of the approval that authorized the original commit.
    pub original_approval_id: String,
    /// Whether the caller is attempting to reuse the prior approval for the
    /// inverse instead of requesting a fresh one.
    pub attempted_reuse_prior_approval: bool,
    /// Target scope (repository or directory identity) the inverse is bound to.
    pub target_scope: String,
    /// Repository-relative target path within the scope.
    pub rel_path: String,
    /// Content revision the target is expected to have after the original
    /// commit; the live disk bytes must hash to this before the inverse is
    /// allowed.
    pub expected_committed_after_rev: ContentRevision,
    /// Absolute path of the live target file on disk, read only.
    pub live_target_path: PathBuf,
    /// Whether the target is currently locked or busy.
    pub target_locked: bool,
    /// Recorded before-image bytes of the target, when available.
    pub before_image_bytes: Option<Vec<u8>>,
    /// Content revision the target had before the original commit; the
    /// before-image bytes must hash to this.
    pub expected_before_rev: ContentRevision,
    /// Version label of the rule set used for the inverse plan.
    pub rule_version: String,
    /// Content revision of the rule set used for the inverse plan.
    pub rule_digest: ContentRevision,
    /// Exclusive upper bound of the inverse plan's validity, as seconds since
    /// the Unix epoch.
    pub expires_at_epoch_secs: u64,
}

/// The full outcome of one [`compute_inverse_plan`] run.
///
/// [`InversePlanOutcome::requires_fresh_approval`] is always `true` and
/// [`InversePlanOutcome::writes_performed`] is always `0`: building an inverse
/// plan never mutates the disk and never inherits a prior approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InversePlanOutcome {
    /// Whether every eligibility check passed and an inverse plan was built.
    pub reversible: bool,
    /// The built inverse plan, when eligible.
    pub inverse_plan: Option<ChangePlan>,
    /// The exact rejection, when not eligible.
    pub rejection: Option<InversePlanRejection>,
    /// Whether a fresh approval is required before the inverse may commit.
    /// Always `true`.
    pub requires_fresh_approval: bool,
    /// Number of disk writes performed. Always `0`.
    pub writes_performed: usize,
}

/// Derive the observable state of every execution-log step.
///
/// The derivation is pure and deterministic: repeated calls with the same
/// inputs always return identical output, one summary per step, in log order.
/// For each step:
///
/// - steps beyond `checked_through_step` (or the whole log when it is `None`)
///   yield [`ObservedStepState::UncheckedTailUnknown`];
/// - an unreadable target side (or rename source side) yields
///   [`ObservedStepState::UnreadableSideUnknown`];
/// - a synthetic rename is checked structurally before any no-op shortcut: both
///   paths present yields [`ObservedStepState::DualPathBothPresentAmbiguous`],
///   both absent yields [`ObservedStepState::DualPathBothMissing`], and a still
///   present source with an absent target yields
///   [`ObservedStepState::NotYetApplied`] when neither commit nor verification
///   is reported (otherwise [`ObservedStepState::PartialMidSequence`]); only a
///   present target with an absent source may proceed;
/// - an identical expected before/after revision yields
///   [`ObservedStepState::IdenticalBeforeAfterNoOp`] only after the structural,
///   readability and live-snapshot checks agree: a present delete target, a
///   create with an absent target, or a contradicting live snapshot never
///   reports a content no-op;
/// - a synthetic delete whose target is absent yields an applied state
///   (verified when the log also reports verification, pending receipt
///   otherwise);
/// - an unreported step yields [`ObservedStepState::NotYetApplied`];
/// - a committed-but-unverified step whose live bytes match the expected
///   revision yields [`ObservedStepState::AppliedPendingReceipt`];
/// - a fully reported step whose live bytes match yields
///   [`ObservedStepState::VerifiedApplied`];
/// - anything else is ambiguous and yields
///   [`ObservedStepState::PartialMidSequence`].
///
/// No step is ever marked safe for automatic retry. Feed the summaries to
/// [`build_step_reconcile_report`] for the overall completeness verdict; a
/// run with any ambiguous, unknown or pending step is never complete.
pub fn derive_step_states(
    steps: &[ExecutionLogStep],
    snapshots: &[ObservedPathSnapshot],
    checked_through_step: Option<usize>,
) -> Vec<StepStateSummary> {
    let mut summaries = Vec::with_capacity(steps.len());
    for step in steps {
        let beyond_checked = match checked_through_step {
            Some(limit) => step.step_index > limit,
            None => false,
        };
        let (state, detail) = derive_one(step, snapshots, beyond_checked);
        summaries.push(StepStateSummary {
            step_index: step.step_index,
            target_path: step.target_path.clone(),
            state,
            safe_auto_retry: false,
            detail,
        });
    }
    summaries
}

/// Combine per-step summaries into the overall [`StepReconcileReport`].
///
/// [`StepReconcileReport::complete`] is `true` only when every summary is
/// [`ObservedStepState::VerifiedApplied`] or
/// [`ObservedStepState::IdenticalBeforeAfterNoOp`]; an empty summary list is
/// vacuously complete.
pub fn build_step_reconcile_report(summaries: &[StepStateSummary]) -> StepReconcileReport {
    let complete = summaries.iter().all(|s| {
        s.state == ObservedStepState::VerifiedApplied
            || s.state == ObservedStepState::IdenticalBeforeAfterNoOp
    });
    StepReconcileReport {
        summaries: summaries.to_vec(),
        complete,
    }
}

/// Derive the state of one step against the snapshot table.
fn derive_one(
    step: &ExecutionLogStep,
    snapshots: &[ObservedPathSnapshot],
    beyond_checked: bool,
) -> (ObservedStepState, String) {
    if beyond_checked {
        return (
            ObservedStepState::UncheckedTailUnknown,
            "step lies beyond the checked-through boundary; state unknown".to_string(),
        );
    }
    let target = find_snapshot(snapshots, &step.target_path);
    if let Some(snapshot) = target.filter(|snapshot| !snapshot.readable) {
        return (
            ObservedStepState::UnreadableSideUnknown,
            format!(
                "target side '{}' is unreadable: {}",
                step.target_path,
                snapshot.read_error.as_deref().unwrap_or("no error detail")
            ),
        );
    }
    let rename_source: Option<(&str, Option<&ObservedPathSnapshot>)> = match &step.action {
        StepActionKind::SyntheticRename { from_path } => {
            let source = find_snapshot(snapshots, from_path);
            if let Some(snapshot) = source.filter(|snapshot| !snapshot.readable) {
                return (
                    ObservedStepState::UnreadableSideUnknown,
                    format!(
                        "rename source side '{}' is unreadable: {}",
                        from_path,
                        snapshot.read_error.as_deref().unwrap_or("no error detail")
                    ),
                );
            }
            Some((from_path.as_str(), source))
        }
        _ => None,
    };
    if let Some((from_path, source)) = rename_source {
        let target_present = target.map(|snapshot| snapshot.present).unwrap_or(false);
        let source_present = source.map(|snapshot| snapshot.present).unwrap_or(false);
        if target_present && source_present {
            return (
                ObservedStepState::DualPathBothPresentAmbiguous,
                format!(
                    "rename step: both '{}' and '{}' are present; authoritative content is ambiguous",
                    from_path, step.target_path
                ),
            );
        }
        if !target_present && !source_present {
            return (
                ObservedStepState::DualPathBothMissing,
                format!(
                    "rename step: neither '{}' nor '{}' is present; content may be lost",
                    from_path, step.target_path
                ),
            );
        }
        if source_present && !target_present {
            if !step.reported_committed && !step.reported_verified {
                return (
                    ObservedStepState::NotYetApplied,
                    format!(
                        "rename step: source '{}' is still present and target '{}' is absent; no commit or verification reported",
                        from_path, step.target_path
                    ),
                );
            }
            return (
                ObservedStepState::PartialMidSequence,
                format!(
                    "rename step: source '{}' is still present and target '{}' is absent; the rename has not landed",
                    from_path, step.target_path
                ),
            );
        }
    }

    let noop_allowed = match &step.action {
        StepActionKind::SyntheticRename { .. } => match target {
            Some(snapshot) => !snapshot
                .live_rev
                .as_ref()
                .is_some_and(|rev| rev != &step.expected_after_rev),
            None => false,
        },
        StepActionKind::SyntheticDelete => false,
        StepActionKind::SyntheticCreate => match target {
            Some(snapshot) => {
                snapshot.present
                    && !snapshot
                        .live_rev
                        .as_ref()
                        .is_some_and(|rev| rev != &step.expected_after_rev)
            }
            None => false,
        },
        StepActionKind::OverwriteFile => match target {
            Some(snapshot) => {
                snapshot.present
                    && !snapshot
                        .live_rev
                        .as_ref()
                        .is_some_and(|rev| rev != &step.expected_after_rev)
            }
            None => true,
        },
    };
    if noop_allowed
        && step
            .expected_before_rev
            .as_ref()
            .is_some_and(|before| before == &step.expected_after_rev)
    {
        return (
            ObservedStepState::IdenticalBeforeAfterNoOp,
            "expected before and after revisions are identical; the step was a content no-op"
                .to_string(),
        );
    }
    if !step.reported_committed && !step.reported_verified {
        return (
            ObservedStepState::NotYetApplied,
            "no commit or verification reported for this step".to_string(),
        );
    }
    if let StepActionKind::SyntheticDelete = step.action {
        // A delete step leaves no file behind; an absent target is the
        // expected applied state, distinguishable only by the receipts.
        let target_absent = target.map(|s| !s.present).unwrap_or(true);
        if target_absent {
            if step.reported_verified {
                return (
                    ObservedStepState::VerifiedApplied,
                    "delete reported verified and the target is absent from disk".to_string(),
                );
            }
            return (
                ObservedStepState::AppliedPendingReceipt,
                "delete applied (target absent) but verification is not reported yet".to_string(),
            );
        }
        // The target is still present after a reported delete: either the
        // delete never landed or something recreated it. Never guess which;
        // leave the state ambiguous for manual review.
        return (
            ObservedStepState::PartialMidSequence,
            "delete reported but the target is still present on disk; delete outcome is ambiguous"
                .to_string(),
        );
    }
    let live_matches = target
        .and_then(|s| s.live_rev.as_ref())
        .map(|rev| rev == &step.expected_after_rev)
        .unwrap_or(false);
    if step.reported_committed && step.reported_verified && live_matches {
        return (
            ObservedStepState::VerifiedApplied,
            "commit and verification reported and live bytes match the expected revision"
                .to_string(),
        );
    }
    if step.reported_committed && !step.reported_verified && live_matches {
        return (
            ObservedStepState::AppliedPendingReceipt,
            "commit reported, verification missing, but live bytes match the expected revision"
                .to_string(),
        );
    }
    if !step.reported_committed && step.reported_verified {
        return (
            ObservedStepState::UndoInterrupted,
            "verification reported without a commit; an interrupted undo may have removed the applied bytes"
                .to_string(),
        );
    }
    (
        ObservedStepState::PartialMidSequence,
        "step outcome does not match any deterministic observable state; ambiguous, manual review required"
            .to_string(),
    )
}

/// Find the snapshot describing `path`, if any.
fn find_snapshot<'a>(
    snapshots: &'a [ObservedPathSnapshot],
    path: &str,
) -> Option<&'a ObservedPathSnapshot> {
    snapshots.iter().find(|s| s.path == path)
}

/// Compute whether a committed change is eligible for an inverse plan, and
/// build the inverse when it is.
///
/// Checks, fail-closed and in order:
///
/// 1. [`InversePlanRequest::attempted_reuse_prior_approval`] yields
///    [`InversePlanRejection::PriorApprovalNotReusable`]: approvals are
///    single-use and an inverse always requires a fresh approval.
/// 2. [`InversePlanRequest::target_locked`] yields
///    [`InversePlanRejection::TargetLockedOrBusy`].
/// 3. A missing [`InversePlanRequest::before_image_bytes`] yields
///    [`InversePlanRejection::MissingBeforeImage`].
/// 4. Before-image bytes that do not hash to
///    [`InversePlanRequest::expected_before_rev`] yield
///    [`InversePlanRejection::CorruptBeforeImage`].
/// 5. Live disk bytes that do not hash to
///    [`InversePlanRequest::expected_committed_after_rev`] yield
///    [`InversePlanRejection::PostCommitExternalEdit`]. An unreadable target
///    yields [`InversePlanRejection::ReversibilityBlocked`].
///
/// On a clean match, the function builds a fixed-scope inverse
/// [`ChangePlan`] through [`crate::approval::build_change_plan`] with the
/// source and target revisions swapped (source =
/// `expected_committed_after_rev`, target = `expected_before_rev`). The plan's
/// patch-bytes digest is the content revision of the before-image bytes and
/// its net byte delta is `before_len - after_len`. The disk is never written:
/// the only I/O performed is the read-only check of the live target bytes.
pub fn compute_inverse_plan(request: &InversePlanRequest) -> InversePlanOutcome {
    let base = InversePlanOutcome {
        reversible: false,
        inverse_plan: None,
        rejection: None,
        requires_fresh_approval: true,
        writes_performed: 0,
    };
    if request.attempted_reuse_prior_approval {
        return InversePlanOutcome {
            rejection: Some(InversePlanRejection::PriorApprovalNotReusable),
            ..base
        };
    }
    if request.target_locked {
        return InversePlanOutcome {
            rejection: Some(InversePlanRejection::TargetLockedOrBusy),
            ..base
        };
    }
    let before = match request.before_image_bytes.as_ref() {
        Some(bytes) => bytes.clone(),
        None => {
            return InversePlanOutcome {
                rejection: Some(InversePlanRejection::MissingBeforeImage),
                ..base
            };
        }
    };
    if ContentRevision::of_bytes(&before) != request.expected_before_rev {
        return InversePlanOutcome {
            rejection: Some(InversePlanRejection::CorruptBeforeImage),
            ..base
        };
    }
    let live = match std::fs::read(&request.live_target_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return InversePlanOutcome {
                rejection: Some(InversePlanRejection::ReversibilityBlocked(format!(
                    "live target '{}' is unreadable: {}",
                    request.live_target_path.display(),
                    err
                ))),
                ..base
            };
        }
    };
    if ContentRevision::of_bytes(&live) != request.expected_committed_after_rev {
        return InversePlanOutcome {
            rejection: Some(InversePlanRejection::PostCommitExternalEdit),
            ..base
        };
    }
    let after_len = i64::try_from(live.len()).unwrap_or(i64::MAX);
    let before_len = i64::try_from(before.len()).unwrap_or(i64::MAX);
    let target = PlanTargetEntry {
        rel_path: request.rel_path.clone(),
        expected_source_revision: request.expected_committed_after_rev.clone(),
        expected_target_revision: request.expected_before_rev.clone(),
        patch_bytes_digest: ContentRevision::of_bytes(&before),
        net_byte_delta: before_len - after_len,
    };
    let plan = build_change_plan(
        &request.inverse_plan_id,
        &request.target_scope,
        &request.rule_version,
        request.rule_digest.clone(),
        vec![target],
        Vec::new(),
        request.expires_at_epoch_secs,
    );
    InversePlanOutcome {
        reversible: true,
        inverse_plan: Some(plan),
        rejection: None,
        requires_fresh_approval: true,
        writes_performed: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(bytes: &[u8]) -> ContentRevision {
        ContentRevision::of_bytes(bytes)
    }

    fn snapshot(
        path: &str,
        readable: bool,
        present: bool,
        live_rev: Option<ContentRevision>,
    ) -> ObservedPathSnapshot {
        ObservedPathSnapshot {
            path: path.to_string(),
            readable,
            present,
            live_rev,
            read_error: if readable {
                None
            } else {
                Some("permission denied".to_string())
            },
        }
    }

    fn step(
        index: usize,
        target: &str,
        action: StepActionKind,
        before: Option<ContentRevision>,
        after: ContentRevision,
    ) -> ExecutionLogStep {
        ExecutionLogStep {
            step_index: index,
            target_path: target.to_string(),
            action,
            reported_committed: true,
            reported_verified: true,
            expected_before_rev: before,
            expected_after_rev: after,
        }
    }

    #[test]
    fn pending_rename_with_identical_content_is_not_a_noop() {
        let same = rev(b"same-bytes");
        let rename_step = step(
            0,
            "new.txt",
            StepActionKind::SyntheticRename {
                from_path: "old.txt".to_string(),
            },
            Some(same.clone()),
            same.clone(),
        );
        let source_only = vec![snapshot("old.txt", true, true, Some(same))];

        let summaries = derive_step_states(std::slice::from_ref(&rename_step), &source_only, None);
        assert_eq!(summaries[0].state, ObservedStepState::PartialMidSequence);
        assert!(!build_step_reconcile_report(&summaries).complete);

        let unreported = ExecutionLogStep {
            reported_committed: false,
            reported_verified: false,
            ..rename_step
        };
        let summaries = derive_step_states(&[unreported], &source_only, None);
        assert_eq!(summaries[0].state, ObservedStepState::NotYetApplied);
        assert!(!build_step_reconcile_report(&summaries).complete);
    }

    #[test]
    fn unreadable_target_with_identical_content_is_not_a_noop() {
        let same = rev(b"same-bytes");
        let overwrite = step(
            0,
            "file.txt",
            StepActionKind::OverwriteFile,
            Some(same.clone()),
            same,
        );
        let unreadable = vec![ObservedPathSnapshot {
            path: "file.txt".to_string(),
            readable: false,
            present: false,
            live_rev: None,
            read_error: Some("permission denied".to_string()),
        }];
        let summaries = derive_step_states(&[overwrite], &unreadable, None);
        assert_eq!(summaries[0].state, ObservedStepState::UnreadableSideUnknown);
        assert!(!build_step_reconcile_report(&summaries).complete);
    }

    #[test]
    fn identical_content_rename_checks_both_paths_and_source_readability() {
        let same = rev(b"same-bytes");
        let rename_step = step(
            0,
            "new.txt",
            StepActionKind::SyntheticRename {
                from_path: "old.txt".to_string(),
            },
            Some(same.clone()),
            same.clone(),
        );

        let both = vec![
            snapshot("old.txt", true, true, Some(same.clone())),
            snapshot("new.txt", true, true, Some(same.clone())),
        ];
        assert_eq!(
            derive_step_states(std::slice::from_ref(&rename_step), &both, None)[0].state,
            ObservedStepState::DualPathBothPresentAmbiguous
        );

        let neither: Vec<ObservedPathSnapshot> = Vec::new();
        assert_eq!(
            derive_step_states(std::slice::from_ref(&rename_step), &neither, None)[0].state,
            ObservedStepState::DualPathBothMissing
        );

        let unreadable_source = vec![
            snapshot("old.txt", false, true, None),
            snapshot("new.txt", true, false, None),
        ];
        assert_eq!(
            derive_step_states(std::slice::from_ref(&rename_step), &unreadable_source, None,)[0]
                .state,
            ObservedStepState::UnreadableSideUnknown
        );

        // Only target present and source absent may resolve to a content no-op.
        let landed = vec![snapshot("new.txt", true, true, Some(same))];
        assert_eq!(
            derive_step_states(&[rename_step], &landed, None)[0].state,
            ObservedStepState::IdenticalBeforeAfterNoOp
        );
    }

    #[test]
    fn identical_content_delete_create_and_overwrite_respect_live_state() {
        let same = rev(b"same-bytes");
        let absent: Vec<ObservedPathSnapshot> = Vec::new();

        let delete_present = vec![snapshot("gone.txt", true, true, Some(same.clone()))];
        let delete_step = step(
            0,
            "gone.txt",
            StepActionKind::SyntheticDelete,
            Some(same.clone()),
            same.clone(),
        );
        let delete_summaries =
            derive_step_states(std::slice::from_ref(&delete_step), &delete_present, None);
        assert_ne!(
            delete_summaries[0].state,
            ObservedStepState::IdenticalBeforeAfterNoOp
        );
        assert!(!build_step_reconcile_report(&delete_summaries).complete);

        assert_eq!(
            derive_step_states(&[delete_step], &absent, None)[0].state,
            ObservedStepState::VerifiedApplied
        );

        let create_absent = step(
            1,
            "new.txt",
            StepActionKind::SyntheticCreate,
            Some(same.clone()),
            same.clone(),
        );
        assert_ne!(
            derive_step_states(std::slice::from_ref(&create_absent), &absent, None)[0].state,
            ObservedStepState::IdenticalBeforeAfterNoOp
        );

        let created = vec![snapshot("new.txt", true, true, Some(same.clone()))];
        assert_eq!(
            derive_step_states(&[create_absent], &created, None)[0].state,
            ObservedStepState::IdenticalBeforeAfterNoOp
        );

        let overwrite = step(
            2,
            "file.txt",
            StepActionKind::OverwriteFile,
            Some(same.clone()),
            same,
        );
        let drifted = vec![snapshot("file.txt", true, true, Some(rev(b"drifted")))];
        assert_ne!(
            derive_step_states(std::slice::from_ref(&overwrite), &drifted, None)[0].state,
            ObservedStepState::IdenticalBeforeAfterNoOp
        );
        // No snapshot and identical before/after preserves the existing
        // OverwriteFile no-op compatibility contract.
        assert_eq!(
            derive_step_states(&[overwrite], &absent, None)[0].state,
            ObservedStepState::IdenticalBeforeAfterNoOp
        );
    }
}
