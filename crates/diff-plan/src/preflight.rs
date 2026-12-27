//! Read-only strong preflight verification before a planned commit.
//!
//! [`verify_preflight`] is the last gate before the commit executor may
//! write: it re-verifies the plan-approval binding and then checks every
//! planned target against the live disk state without ever trusting file
//! length or modification time. Only the exact [`ContentRevision`] of the
//! bytes actually read from disk proves that a same-length rewrite did not
//! happen.
//!
//! This module is strictly read-only: it never creates, writes, deletes or
//! renames anything, and [`PreflightOutcome::disk_mutated`] is therefore
//! always `false`.

use crate::approval::{validate_plan_approval, ApprovalBindingError, ChangePlan, PlanApproval};
use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path};

/// Typed rejection reasons of [`verify_preflight`].
///
/// Binding failures are reported through [`PreflightFailureReason::Binding`];
/// every disk-side failure has its own variant so callers can react without
/// string inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreflightFailureReason {
    /// The plan-approval binding failed validation.
    Binding(ApprovalBindingError),
    /// A planned target path is absolute or contains a parent-directory
    /// component, so it points outside the scope root.
    OutsideScopeRoot,
    /// A planned target path or one of its intermediate components is a
    /// symlink, or the canonicalized target escapes the canonical scope
    /// root through a junction or alias.
    SymlinkOrAliasNotAllowed,
    /// The planned target does not exist on disk.
    MissingTarget,
    /// The planned target could not be read from disk.
    TargetReadError,
    /// The live bytes of the planned target hash to a different
    /// [`ContentRevision`] than [`crate::approval::PlanTargetEntry::expected_source_revision`].
    /// This catches same-length rewrites that length and modification time
    /// alone would not reveal.
    ContentRevisionDrift,
    /// The planned target exists but is not a regular file.
    NotRegularFile,
    /// The plan carries no targets at all, so there is nothing to commit.
    EmptyTargets,
}

/// The result of checking one planned target against the live disk state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightTargetCheck {
    /// Repository-relative path of the target exactly as listed in the plan.
    pub rel_path: String,
    /// Canonicalized path the target resolved to, when canonicalization
    /// succeeded.
    pub canonical_path: String,
    /// Content revision of the bytes actually read from disk, when the read
    /// succeeded. `None` when the target is missing, unreadable, or not a
    /// regular file.
    pub observed_revision: Option<ContentRevision>,
    /// Content revision the plan expects the target to have.
    pub expected_revision: ContentRevision,
    /// Whether this target passed every check.
    pub verified: bool,
    /// The exact rejection reason, set when [`PreflightTargetCheck::verified`]
    /// is `false`.
    pub rejection: Option<PreflightFailureReason>,
}

/// The full result of a preflight run.
///
/// [`PreflightOutcome::ready_to_commit`] is `true` only when the binding
/// validated and every planned target passed all disk checks.
/// [`PreflightOutcome::disk_mutated`] is always `false`: preflight never
/// writes to the disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightOutcome {
    /// Whether the commit executor may proceed.
    pub ready_to_commit: bool,
    /// One check per planned target, in plan order. Empty when the run was
    /// rejected before disk inspection began.
    pub checks: Vec<PreflightTargetCheck>,
    /// The rejection that stopped the run, set when
    /// [`PreflightOutcome::ready_to_commit`] is `false`.
    pub rejection: Option<PreflightFailureReason>,
    /// Always `false`: preflight never writes or touches the disk.
    pub disk_mutated: bool,
}

/// Verify the plan-approval binding and every planned target against the
/// live disk state.
///
/// The plan-approval binding is validated first through
/// [`validate_plan_approval`]; on failure the run stops immediately with
/// [`PreflightFailureReason::Binding`] and an empty `checks` list. Otherwise
/// the scope root is canonicalized and each target is checked: relative path
/// without parent-directory components, no symlink on any intermediate
/// component, regular file, canonical path inside the canonical root, and an
/// exact [`ContentRevision`] match between the bytes read from disk and
/// [`crate::approval::PlanTargetEntry::expected_source_revision`].
///
/// This function performs only reads (`symlink_metadata`, `canonicalize`,
/// `read`); it never mutates the disk.
pub fn verify_preflight(
    scope_root: &Path,
    plan: &ChangePlan,
    approval: &PlanApproval,
    active_scope: &str,
    active_rule_digest: &ContentRevision,
    now_epoch_secs: u64,
) -> PreflightOutcome {
    if let Err(error) = validate_plan_approval(
        plan,
        approval,
        active_scope,
        active_rule_digest,
        now_epoch_secs,
    ) {
        return PreflightOutcome {
            ready_to_commit: false,
            checks: Vec::new(),
            rejection: Some(PreflightFailureReason::Binding(error)),
            disk_mutated: false,
        };
    }
    if plan.targets.is_empty() {
        return PreflightOutcome {
            ready_to_commit: false,
            checks: Vec::new(),
            rejection: Some(PreflightFailureReason::EmptyTargets),
            disk_mutated: false,
        };
    }
    let Ok(canonical_root) = scope_root.canonicalize() else {
        return PreflightOutcome {
            ready_to_commit: false,
            checks: Vec::new(),
            rejection: Some(PreflightFailureReason::OutsideScopeRoot),
            disk_mutated: false,
        };
    };

    let mut checks = Vec::with_capacity(plan.targets.len());
    for target in &plan.targets {
        let check = check_target(&canonical_root, target);
        checks.push(check);
    }
    let rejection = checks
        .iter()
        .find(|check| !check.verified)
        .and_then(|check| check.rejection.clone());
    let ready_to_commit = rejection.is_none();
    PreflightOutcome {
        ready_to_commit,
        checks,
        rejection,
        disk_mutated: false,
    }
}

/// Check one planned target against the canonical scope root.
///
/// Every failure short-circuits into the returned [`PreflightTargetCheck`]
/// with the matching [`PreflightFailureReason`]. Only successful reads
/// populate [`PreflightTargetCheck::observed_revision`].
fn check_target(
    canonical_root: &Path,
    target: &crate::approval::PlanTargetEntry,
) -> PreflightTargetCheck {
    let rel = Path::new(&target.rel_path);
    if rel.is_absolute() {
        return failed_target_check(target, PreflightFailureReason::OutsideScopeRoot);
    }
    for component in rel.components() {
        if matches!(component, Component::ParentDir) {
            return failed_target_check(target, PreflightFailureReason::OutsideScopeRoot);
        }
    }

    let joined = canonical_root.join(rel);

    // Walk every intermediate component from the scope root down: a symlink
    // anywhere on the chain (including the final target itself) is rejected.
    let mut walked = canonical_root.to_path_buf();
    if std::fs::symlink_metadata(canonical_root).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return failed_target_check(target, PreflightFailureReason::SymlinkOrAliasNotAllowed);
    }
    for component in rel.components() {
        if let Component::Normal(name) = component {
            walked.push(name);
            match std::fs::symlink_metadata(&walked) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return failed_target_check(
                            target,
                            PreflightFailureReason::SymlinkOrAliasNotAllowed,
                        );
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return failed_target_check(target, PreflightFailureReason::MissingTarget);
                }
                Err(_) => {
                    return failed_target_check(target, PreflightFailureReason::TargetReadError);
                }
            }
        }
    }

    let Ok(meta) = std::fs::metadata(&joined) else {
        return failed_target_check(target, PreflightFailureReason::MissingTarget);
    };
    if !meta.is_file() {
        return failed_target_check(target, PreflightFailureReason::NotRegularFile);
    }

    let Ok(canonical_path) = joined.canonicalize() else {
        return failed_target_check(target, PreflightFailureReason::TargetReadError);
    };
    if !canonical_path.starts_with(canonical_root) {
        return failed_target_check(target, PreflightFailureReason::OutsideScopeRoot);
    }

    let bytes = match std::fs::read(&joined) {
        Ok(bytes) => bytes,
        Err(_) => {
            return failed_target_check(target, PreflightFailureReason::TargetReadError);
        }
    };
    let observed_revision = ContentRevision::of_bytes(&bytes);
    if observed_revision != target.expected_source_revision {
        return PreflightTargetCheck {
            rel_path: target.rel_path.clone(),
            canonical_path: canonical_path.to_string_lossy().into_owned(),
            observed_revision: Some(observed_revision),
            expected_revision: target.expected_source_revision.clone(),
            verified: false,
            rejection: Some(PreflightFailureReason::ContentRevisionDrift),
        };
    }

    PreflightTargetCheck {
        rel_path: target.rel_path.clone(),
        canonical_path: canonical_path.to_string_lossy().into_owned(),
        observed_revision: Some(observed_revision),
        expected_revision: target.expected_source_revision.clone(),
        verified: true,
        rejection: None,
    }
}

/// Build a failed [`PreflightTargetCheck`] carrying only the rejection.
fn failed_target_check(
    target: &crate::approval::PlanTargetEntry,
    rejection: PreflightFailureReason,
) -> PreflightTargetCheck {
    PreflightTargetCheck {
        rel_path: target.rel_path.clone(),
        canonical_path: String::new(),
        observed_revision: None,
        expected_revision: target.expected_source_revision.clone(),
        verified: false,
        rejection: Some(rejection),
    }
}
