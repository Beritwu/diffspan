//! Atomic single-file commit executor with staged writes and crash recovery.
//!
//! [`commit_single_file`] is the write side of the plan pipeline: after
//! [`crate::preflight::verify_preflight`] has confirmed the plan-approval
//! binding and the live disk state, it stages the exact payload bytes into a
//! sibling temporary file, atomically renames it over the target, and then
//! independently re-reads the target from disk to verify the observed
//! [`ContentRevision`] before reporting success. Every constraint (cancellation,
//! locked simulation, available space, read-only permission) is checked before
//! any mutation happens, so a rejected commit never touches the target.
//!
//! [`inspect_interrupted_commit`] classifies what an interrupted commit left
//! behind by hashing the live bytes of the target and the staging temp file on
//! disk. It never trusts the journal alone: a forged `VerifiedReadback` line
//! over mismatching disk bytes is always reported as
//! [`RecoveryVerdict::NeedsManualReview`], and a committed-but-unverified
//! target is never re-applied.

use crate::approval::{ChangePlan, PlanApproval};
use crate::preflight::{verify_preflight, PreflightFailureReason};
use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Suffix appended to the target file name for the staging temp file.
const STAGE_SUFFIX: &str = ".diffspan.stage.tmp";

/// One durable step recorded in the commit journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitStep {
    /// Preflight verification ran against the live disk state.
    Preflight,
    /// Payload bytes were staged into the sibling temp file.
    Staged,
    /// The staged file was atomically renamed over the target.
    Replaced,
    /// The target was re-read from disk and its digest verified.
    VerifiedReadback,
    /// The commit failed; the entry records why in its detail field.
    Failed,
}

/// One journal entry describing a single commit step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitJournalEntry {
    /// The step this entry records.
    pub step: CommitStep,
    /// Repository-relative path of the target file involved.
    pub rel_path: String,
    /// Human-readable detail about this step (rejection reason, digest info).
    pub detail: String,
    /// Content revision of the bytes involved in this step, when known.
    pub digest: Option<ContentRevision>,
}

/// Caller-supplied conditions checked before any mutation happens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitConstraints {
    /// When `true`, the commit is refused with
    /// [`CommitRejection::CancelledBeforeCommit`].
    pub cancelled: bool,
    /// When `true`, the commit is refused with
    /// [`CommitRejection::TargetLockedOrBusy`], simulating a busy target.
    pub simulated_locked: bool,
    /// When `Some(n)`, the commit is refused with
    /// [`CommitRejection::InsufficientSpace`] if `n` is smaller than the
    /// payload length, simulating or checking a space quota.
    pub available_bytes: Option<u64>,
    /// When `true`, a target whose filesystem permissions report read-only is
    /// refused with [`CommitRejection::ReadOnlyTarget`] before the atomic
    /// replace, on every platform.
    pub read_only_target_check: bool,
}

/// Typed rejection reasons of [`commit_single_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitRejection {
    /// Preflight verification rejected the commit for the given reason.
    PreflightFailed(PreflightFailureReason),
    /// The caller flagged cancellation before the commit started.
    CancelledBeforeCommit,
    /// The target is locked or busy (real or simulated).
    TargetLockedOrBusy,
    /// The simulated or checked available space is below the payload length.
    InsufficientSpace,
    /// The target is read-only and
    /// [`CommitConstraints::read_only_target_check`] is enabled.
    ReadOnlyTarget,
    /// The plan carries zero or more than one target, which this executor
    /// does not support.
    MultipleTargetsUnsupportedForSingleFile,
    /// The payload bytes do not hash to the plan's expected target revision.
    PayloadDigestMismatch,
    /// The readback of the target after rename does not hash to the expected
    /// target revision.
    ReadbackDigestMismatch,
    /// An I/O error occurred carrying the error description.
    IoError(String),
}

/// The full result of one [`commit_single_file`] run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleFileCommitReport {
    /// Whether the target was replaced and the replacement was verified.
    pub committed: bool,
    /// Whether the post-rename readback digest matched the expected revision.
    pub verified: bool,
    /// Content revision of the bytes observed on disk after the rename, when
    /// the readback ran.
    pub observed_digest: Option<ContentRevision>,
    /// The content revision the plan expects the target to have.
    pub expected_digest: ContentRevision,
    /// The exact rejection that stopped the commit, when it did not succeed.
    pub rejection: Option<CommitRejection>,
    /// The journal of steps recorded during this run, in order.
    pub journal: Vec<CommitJournalEntry>,
}

/// The verdict of [`inspect_interrupted_commit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryVerdict {
    /// The target still holds the original source bytes and no replacement
    /// happened; re-applying the commit is safe.
    Uncommitted,
    /// The target already holds the expected bytes but the readback step never
    /// completed; verify and record instead of re-applying.
    CommittedPendingVerify,
    /// The target holds the expected bytes and the readback was verified;
    /// nothing more is needed.
    VerifiedComplete,
    /// The disk state matches neither source nor target revision (concurrent
    /// edit, missing file, corrupt bytes, or a forged journal line); preserve
    /// evidence and never clobber.
    NeedsManualReview,
}

/// The classification of an interrupted commit produced by
/// [`inspect_interrupted_commit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    /// The verdict for this interruption point.
    pub verdict: RecoveryVerdict,
    /// Content revision of the live target bytes, when the target could be
    /// read; `None` when the target is missing or unreadable.
    pub target_digest: Option<ContentRevision>,
    /// Whether the staging temp file still exists on disk.
    pub stage_temp_present: bool,
    /// Whether re-running the commit is safe. `true` only for
    /// [`RecoveryVerdict::Uncommitted`]; a committed target is never
    /// re-applied.
    pub safe_to_retry_commit: bool,
    /// Human-readable explanation of the verdict.
    pub reason: String,
}

/// Build the path of the staging temp file for `target_path`.
fn stage_path_for(target_path: &Path) -> PathBuf {
    let file_name = target_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = target_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    parent.join(format!("{file_name}{STAGE_SUFFIX}"))
}

/// Return `true` when `rel_path` is absolute or contains a component that
/// could escape the scope root (`..`, root or Windows drive prefix).
fn lexical_path_escapes(rel_path: &str) -> bool {
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return true;
    }
    rel.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

/// Resolve and validate the target and sibling staging paths inside
/// `scope_root`, failing closed on symlinks, aliases and path escapes.
///
/// `scope_root` itself must not be a symlink and must canonicalize; `rel_path`
/// must be relative with no parent-directory component; every component below
/// the canonical root must be free of symlinks; and the target's parent
/// directory must canonicalize inside the canonical root.
fn resolve_commit_paths(
    scope_root: &Path,
    rel_path: &str,
) -> Result<(PathBuf, PathBuf), PreflightFailureReason> {
    let root_meta =
        fs::symlink_metadata(scope_root).map_err(|_| PreflightFailureReason::OutsideScopeRoot)?;
    if root_meta.file_type().is_symlink() {
        return Err(PreflightFailureReason::SymlinkOrAliasNotAllowed);
    }
    let canonical_root = scope_root
        .canonicalize()
        .map_err(|_| PreflightFailureReason::OutsideScopeRoot)?;
    if lexical_path_escapes(rel_path) {
        return Err(PreflightFailureReason::OutsideScopeRoot);
    }

    let rel = Path::new(rel_path);
    let target_path = canonical_root.join(rel);
    let parent = target_path
        .parent()
        .ok_or(PreflightFailureReason::OutsideScopeRoot)?;

    let mut walked = canonical_root.clone();
    for component in rel.components() {
        if let Component::Normal(name) = component {
            walked.push(name);
            match fs::symlink_metadata(&walked) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(PreflightFailureReason::SymlinkOrAliasNotAllowed);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(PreflightFailureReason::MissingTarget);
                }
                Err(_) => return Err(PreflightFailureReason::TargetReadError),
            }
        }
    }

    let canonical_parent = parent
        .canonicalize()
        .map_err(|_| PreflightFailureReason::TargetReadError)?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(PreflightFailureReason::OutsideScopeRoot);
    }

    let stage_path = stage_path_for(&target_path);
    Ok((target_path, stage_path))
}

/// Verify that the recovery target path is lexically contained, symlink-free
/// below `scope_root`, exists as a regular file, and resolves inside the
/// canonical scope root. Returns a human-readable reason on failure.
fn inspect_target_path(
    scope_root: &Path,
    rel_path: &str,
    target_path: &Path,
) -> Result<(), String> {
    if lexical_path_escapes(rel_path) {
        return Err(format!(
            "target path '{rel_path}' is absolute or contains a parent-directory component"
        ));
    }
    let root_meta = fs::symlink_metadata(scope_root)
        .map_err(|error| format!("scope root is not inspectable: {error}"))?;
    if root_meta.file_type().is_symlink() {
        return Err("scope root is a symlink".to_string());
    }
    let canonical_root = scope_root
        .canonicalize()
        .map_err(|error| format!("scope root cannot be canonicalized: {error}"))?;

    let rel = Path::new(rel_path);
    let mut walked = canonical_root.clone();
    for component in rel.components() {
        if let Component::Normal(name) = component {
            walked.push(name);
            match fs::symlink_metadata(&walked) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!(
                        "target path '{rel_path}' contains a symlink at {}",
                        walked.display()
                    ));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err("target is missing or unreadable on disk".to_string());
                }
                Err(error) => {
                    return Err(format!(
                        "target path '{rel_path}' cannot be inspected: {error}"
                    ));
                }
            }
        }
    }

    let target_meta = fs::symlink_metadata(target_path)
        .map_err(|_| "target is missing or unreadable on disk".to_string())?;
    if target_meta.file_type().is_symlink() {
        return Err(format!("target path '{rel_path}' is a symlink"));
    }
    if !target_meta.is_file() {
        return Err(format!("target path '{rel_path}' is not a regular file"));
    }
    let canonical_target = target_path
        .canonicalize()
        .map_err(|error| format!("target path '{rel_path}' cannot be canonicalized: {error}"))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(format!(
            "target path '{rel_path}' resolves outside the scope root"
        ));
    }
    Ok(())
}

/// Append a journal entry.
fn record(
    journal: &mut Vec<CommitJournalEntry>,
    step: CommitStep,
    rel_path: &str,
    detail: impl Into<String>,
    digest: Option<ContentRevision>,
) {
    journal.push(CommitJournalEntry {
        step,
        rel_path: rel_path.to_string(),
        detail: detail.into(),
        digest,
    });
}

/// Commit exactly one planned target file, fail-closed, with staged atomic
/// replace and post-rename readback verification.
///
/// Order of operations: the plan must carry exactly one target
/// ([`CommitRejection::MultipleTargetsUnsupportedForSingleFile`] otherwise);
/// [`verify_preflight`] must report [`crate::preflight::PreflightOutcome::ready_to_commit`];
/// the payload bytes must hash to the target's
/// [`crate::approval::PlanTargetEntry::expected_target_revision`]; and every
/// [`CommitConstraints`] check must pass — all of these before any mutation.
/// The bytes are then staged into `<file name>{STAGE_SUFFIX}` in the target's
/// own directory, atomically renamed over the target, and the target is
/// re-read from disk to verify the observed digest. Any failure after staging
/// removes the temp file so no debris is left behind.
#[allow(clippy::too_many_arguments)]
pub fn commit_single_file(
    scope_root: &Path,
    plan: &ChangePlan,
    approval: &PlanApproval,
    active_scope: &str,
    active_rule_digest: &ContentRevision,
    now_epoch_secs: u64,
    new_bytes: &[u8],
    constraints: &CommitConstraints,
) -> SingleFileCommitReport {
    if plan.targets.len() != 1 {
        let rel_path = plan
            .targets
            .first()
            .map(|target| target.rel_path.as_str())
            .unwrap_or("");
        let mut journal = Vec::new();
        record(
            &mut journal,
            CommitStep::Failed,
            rel_path,
            format!(
                "plan carries {} targets, executor supports exactly one",
                plan.targets.len()
            ),
            None,
        );
        return SingleFileCommitReport {
            committed: false,
            verified: false,
            observed_digest: None,
            expected_digest: ContentRevision::of_bytes(new_bytes),
            rejection: Some(CommitRejection::MultipleTargetsUnsupportedForSingleFile),
            journal,
        };
    }
    let target = &plan.targets[0];
    let rel_path = target.rel_path.as_str();
    let expected_digest = target.expected_target_revision.clone();

    let mut journal = Vec::new();
    let outcome = verify_preflight(
        scope_root,
        plan,
        approval,
        active_scope,
        active_rule_digest,
        now_epoch_secs,
    );
    record(
        &mut journal,
        CommitStep::Preflight,
        rel_path,
        if outcome.ready_to_commit {
            "preflight passed".to_string()
        } else {
            format!(
                "preflight rejected: {:?}",
                outcome
                    .rejection
                    .as_ref()
                    .unwrap_or(&PreflightFailureReason::EmptyTargets)
            )
        },
        None,
    );
    if !outcome.ready_to_commit {
        let reason = outcome
            .rejection
            .clone()
            .unwrap_or(PreflightFailureReason::EmptyTargets);
        record(
            &mut journal,
            CommitStep::Failed,
            rel_path,
            "commit refused before any write".to_string(),
            None,
        );
        return SingleFileCommitReport {
            committed: false,
            verified: false,
            observed_digest: None,
            expected_digest: expected_digest.clone(),
            rejection: Some(CommitRejection::PreflightFailed(reason)),
            journal,
        };
    }

    let payload_digest = ContentRevision::of_bytes(new_bytes);
    if payload_digest != target.expected_target_revision {
        let detail = format!(
            "payload digest {payload_digest} does not match expected target revision {}",
            target.expected_target_revision.0
        );
        record(
            &mut journal,
            CommitStep::Failed,
            rel_path,
            detail,
            Some(payload_digest),
        );
        return SingleFileCommitReport {
            committed: false,
            verified: false,
            observed_digest: None,
            expected_digest: expected_digest.clone(),
            rejection: Some(CommitRejection::PayloadDigestMismatch),
            journal,
        };
    }

    let (target_path, stage_path) = match resolve_commit_paths(scope_root, rel_path) {
        Ok(paths) => paths,
        Err(reason) => {
            record(
                &mut journal,
                CommitStep::Failed,
                rel_path,
                format!("path validation rejected commit: {reason:?}"),
                None,
            );
            return SingleFileCommitReport {
                committed: false,
                verified: false,
                observed_digest: None,
                expected_digest: expected_digest.clone(),
                rejection: Some(CommitRejection::PreflightFailed(reason)),
                journal,
            };
        }
    };

    if constraints.cancelled {
        record(
            &mut journal,
            CommitStep::Failed,
            rel_path,
            "cancelled before commit".to_string(),
            None,
        );
        return SingleFileCommitReport {
            committed: false,
            verified: false,
            observed_digest: None,
            expected_digest: expected_digest.clone(),
            rejection: Some(CommitRejection::CancelledBeforeCommit),
            journal,
        };
    }
    if constraints.simulated_locked {
        record(
            &mut journal,
            CommitStep::Failed,
            rel_path,
            "target locked or busy".to_string(),
            None,
        );
        return SingleFileCommitReport {
            committed: false,
            verified: false,
            observed_digest: None,
            expected_digest: expected_digest.clone(),
            rejection: Some(CommitRejection::TargetLockedOrBusy),
            journal,
        };
    }
    if let Some(available) = constraints.available_bytes {
        let needed = new_bytes.len() as u64;
        if available < needed {
            record(
                &mut journal,
                CommitStep::Failed,
                rel_path,
                format!("insufficient space: {available} available, {needed} needed"),
                None,
            );
            return SingleFileCommitReport {
                committed: false,
                verified: false,
                observed_digest: None,
                expected_digest: expected_digest.clone(),
                rejection: Some(CommitRejection::InsufficientSpace),
                journal,
            };
        }
    }
    if constraints.read_only_target_check {
        let readonly = fs::metadata(&target_path)
            .map(|meta| meta.permissions().readonly())
            .unwrap_or(false);
        if readonly {
            record(
                &mut journal,
                CommitStep::Failed,
                rel_path,
                "target is read-only".to_string(),
                None,
            );
            return SingleFileCommitReport {
                committed: false,
                verified: false,
                observed_digest: None,
                expected_digest: expected_digest.clone(),
                rejection: Some(CommitRejection::ReadOnlyTarget),
                journal,
            };
        }
    }

    match fs::symlink_metadata(&stage_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            record(
                &mut journal,
                CommitStep::Failed,
                rel_path,
                format!(
                    "staging path {} is a symlink; refusing to follow it",
                    stage_path.display()
                ),
                None,
            );
            return SingleFileCommitReport {
                committed: false,
                verified: false,
                observed_digest: None,
                expected_digest: expected_digest.clone(),
                rejection: Some(CommitRejection::PreflightFailed(
                    PreflightFailureReason::SymlinkOrAliasNotAllowed,
                )),
                journal,
            };
        }
        Ok(meta) if meta.is_file() => {
            if let Err(error) = fs::remove_file(&stage_path) {
                record(
                    &mut journal,
                    CommitStep::Failed,
                    rel_path,
                    format!("failed to remove stale staging temp file: {error}"),
                    None,
                );
                return SingleFileCommitReport {
                    committed: false,
                    verified: false,
                    observed_digest: None,
                    expected_digest: expected_digest.clone(),
                    rejection: Some(CommitRejection::IoError(error.to_string())),
                    journal,
                };
            }
        }
        Ok(_) => {
            let detail = format!(
                "staging path {} exists and is not a regular file",
                stage_path.display()
            );
            record(
                &mut journal,
                CommitStep::Failed,
                rel_path,
                detail.clone(),
                None,
            );
            return SingleFileCommitReport {
                committed: false,
                verified: false,
                observed_digest: None,
                expected_digest: expected_digest.clone(),
                rejection: Some(CommitRejection::IoError(detail)),
                journal,
            };
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            record(
                &mut journal,
                CommitStep::Failed,
                rel_path,
                format!("failed to inspect staging path: {error}"),
                None,
            );
            return SingleFileCommitReport {
                committed: false,
                verified: false,
                observed_digest: None,
                expected_digest: expected_digest.clone(),
                rejection: Some(CommitRejection::IoError(error.to_string())),
                journal,
            };
        }
    }

    let staged = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage_path)?;
        file.write_all(new_bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = staged {
        let _ = fs::remove_file(&stage_path);
        record(
            &mut journal,
            CommitStep::Failed,
            rel_path,
            format!("staging failed: {error}"),
            None,
        );
        return SingleFileCommitReport {
            committed: false,
            verified: false,
            observed_digest: None,
            expected_digest: expected_digest.clone(),
            rejection: Some(CommitRejection::IoError(error.to_string())),
            journal,
        };
    }
    record(
        &mut journal,
        CommitStep::Staged,
        rel_path,
        format!("staged payload to {}", stage_path.display()),
        Some(payload_digest.clone()),
    );

    if fs::symlink_metadata(&target_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        let _ = fs::remove_file(&stage_path);
        record(
            &mut journal,
            CommitStep::Failed,
            rel_path,
            "target became a symlink before rename; refusing to follow it".to_string(),
            None,
        );
        return SingleFileCommitReport {
            committed: false,
            verified: false,
            observed_digest: None,
            expected_digest: expected_digest.clone(),
            rejection: Some(CommitRejection::PreflightFailed(
                PreflightFailureReason::SymlinkOrAliasNotAllowed,
            )),
            journal,
        };
    }

    if let Err(error) = fs::rename(&stage_path, &target_path) {
        let _ = fs::remove_file(&stage_path);
        record(
            &mut journal,
            CommitStep::Failed,
            rel_path,
            format!("rename over target failed: {error}"),
            Some(payload_digest.clone()),
        );
        return SingleFileCommitReport {
            committed: false,
            verified: false,
            observed_digest: None,
            expected_digest: expected_digest.clone(),
            rejection: Some(CommitRejection::IoError(error.to_string())),
            journal,
        };
    }
    record(
        &mut journal,
        CommitStep::Replaced,
        rel_path,
        "staged file atomically renamed over target".to_string(),
        Some(payload_digest.clone()),
    );

    #[cfg(unix)]
    if let Some(dir) = target_path
        .parent()
        .and_then(|parent| fs::File::open(parent).ok())
    {
        let _ = dir.sync_all();
    }

    finish_after_replace(&target_path, rel_path, &expected_digest, &mut journal)
}

/// Classify the post-rename readback and build the final commit report.
///
/// A successful rename has already replaced the target on disk, so
/// `committed` is `true` for every outcome; only verification and the
/// rejection differ. A digest mismatch reports
/// [`CommitRejection::ReadbackDigestMismatch`]; a failed read reports
/// [`CommitRejection::IoError`] with [`SingleFileCommitReport::observed_digest`]
/// left `None`.
fn finish_after_replace(
    target_path: &Path,
    rel_path: &str,
    expected_digest: &ContentRevision,
    journal: &mut Vec<CommitJournalEntry>,
) -> SingleFileCommitReport {
    match fs::read(target_path) {
        Ok(bytes) => {
            let observed = ContentRevision::of_bytes(&bytes);
            if &observed == expected_digest {
                record(
                    journal,
                    CommitStep::VerifiedReadback,
                    rel_path,
                    "readback digest matches expected target revision".to_string(),
                    Some(observed.clone()),
                );
                SingleFileCommitReport {
                    committed: true,
                    verified: true,
                    observed_digest: Some(observed),
                    expected_digest: expected_digest.clone(),
                    rejection: None,
                    journal: std::mem::take(journal),
                }
            } else {
                record(
                    journal,
                    CommitStep::Failed,
                    rel_path,
                    format!(
                        "target was replaced, but readback digest {} does not match expected {}",
                        observed.0, expected_digest.0
                    ),
                    Some(observed.clone()),
                );
                SingleFileCommitReport {
                    committed: true,
                    verified: false,
                    observed_digest: Some(observed),
                    expected_digest: expected_digest.clone(),
                    rejection: Some(CommitRejection::ReadbackDigestMismatch),
                    journal: std::mem::take(journal),
                }
            }
        }
        Err(error) => {
            record(
                journal,
                CommitStep::Failed,
                rel_path,
                format!("target was replaced, but readback failed: {error}"),
                None,
            );
            SingleFileCommitReport {
                committed: true,
                verified: false,
                observed_digest: None,
                expected_digest: expected_digest.clone(),
                rejection: Some(CommitRejection::IoError(error.to_string())),
                journal: std::mem::take(journal),
            }
        }
    }
}

/// Classify the disk state left behind by an interrupted commit.
///
/// The journal is only a hint: the verdict is derived from the live bytes of
/// the target and the presence of the staging temp file, hashed with
/// [`ContentRevision::of_bytes`]. The target must match
/// `expected_source_revision` with no successful `Replaced` step for
/// [`RecoveryVerdict::Uncommitted`]; it must match `expected_target_revision`
/// for [`RecoveryVerdict::CommittedPendingVerify`] (journal stopped after
/// `Replaced`) or [`RecoveryVerdict::VerifiedComplete`] (journal carries
/// `VerifiedReadback`). Anything else — a concurrent edit, a missing file, a
/// forged `VerifiedReadback` line over mismatching bytes — is
/// [`RecoveryVerdict::NeedsManualReview`], and no verdict other than
/// [`RecoveryVerdict::Uncommitted`] ever reports `safe_to_retry_commit`.
pub fn inspect_interrupted_commit(
    scope_root: &Path,
    target_rel: &str,
    expected_source_revision: &ContentRevision,
    expected_target_revision: &ContentRevision,
    journal: &[CommitJournalEntry],
) -> RecoveryReport {
    let target_path = scope_root.join(target_rel);
    let stage_path = stage_path_for(&target_path);
    let stage_meta = fs::symlink_metadata(&stage_path);
    let stage_is_symlink = stage_meta
        .as_ref()
        .is_ok_and(|meta| meta.file_type().is_symlink());
    let stage_temp_present = stage_meta.is_ok();

    let target_inspection = inspect_target_path(scope_root, target_rel, &target_path);
    let target_digest = match &target_inspection {
        Ok(()) => fs::read(&target_path)
            .ok()
            .map(|bytes| ContentRevision::of_bytes(&bytes)),
        Err(_) => None,
    };
    let journal_claimed_replaced = journal
        .iter()
        .any(|entry| matches!(entry.step, CommitStep::Replaced));
    let journal_claimed_verified = journal
        .iter()
        .any(|entry| matches!(entry.step, CommitStep::VerifiedReadback));

    let verdict = if stage_is_symlink {
        RecoveryVerdict::NeedsManualReview
    } else {
        match &target_digest {
            Some(digest) if digest == expected_source_revision && !journal_claimed_replaced => {
                RecoveryVerdict::Uncommitted
            }
            Some(digest) if digest == expected_target_revision && !journal_claimed_verified => {
                RecoveryVerdict::CommittedPendingVerify
            }
            Some(digest) if digest == expected_target_revision && journal_claimed_verified => {
                RecoveryVerdict::VerifiedComplete
            }
            _ => RecoveryVerdict::NeedsManualReview,
        }
    };

    let reason = match verdict {
        RecoveryVerdict::Uncommitted => format!(
            "target still holds the original source revision {}; safe to re-apply the commit",
            expected_source_revision.0
        ),
        RecoveryVerdict::CommittedPendingVerify => format!(
            "target already holds the expected revision {} but the readback was never recorded; \
             verify and record instead of re-applying",
            expected_target_revision.0
        ),
        RecoveryVerdict::VerifiedComplete => format!(
            "target holds the expected revision {} and the readback was verified",
            expected_target_revision.0
        ),
        RecoveryVerdict::NeedsManualReview => {
            if stage_is_symlink {
                "staging temp path is a symlink; manual review required".to_string()
            } else {
                match &target_digest {
                    Some(digest) => format!(
                        "target revision {digest} matches neither source {} nor target {}; the bytes were \
                         changed outside this commit or the journal is forged",
                        expected_source_revision.0, expected_target_revision.0
                    ),
                    None => match &target_inspection {
                        Err(error) => error.clone(),
                        Ok(()) => "target is missing or unreadable on disk".to_string(),
                    },
                }
            }
        }
    };

    RecoveryReport {
        verdict,
        target_digest,
        stage_temp_present,
        safe_to_retry_commit: verdict == RecoveryVerdict::Uncommitted,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::{build_change_plan, issue_host_approval, PlanTargetEntry};
    use std::time::{SystemTime, UNIX_EPOCH};

    const SOURCE_BYTES: &[u8] = b"alpha\nbeta\n";
    const NEW_BYTES: &[u8] = b"alpha\nbeta\ngamma\n";
    const NOW: u64 = 2_000_000_000;

    fn rule_digest() -> ContentRevision {
        ContentRevision::of_bytes(b"commit-unit-rule")
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system time after unix epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "diff-plan-commit-unit-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn default_constraints() -> CommitConstraints {
        CommitConstraints {
            cancelled: false,
            simulated_locked: false,
            available_bytes: None,
            read_only_target_check: false,
        }
    }

    fn fixture(rel_path: &str) -> (ChangePlan, PlanApproval) {
        let target = PlanTargetEntry {
            rel_path: rel_path.to_string(),
            expected_source_revision: ContentRevision::of_bytes(SOURCE_BYTES),
            expected_target_revision: ContentRevision::of_bytes(NEW_BYTES),
            patch_bytes_digest: ContentRevision::of_bytes(b"unit-patch"),
            net_byte_delta: NEW_BYTES.len() as i64 - SOURCE_BYTES.len() as i64,
        };
        let plan = build_change_plan(
            "unit-plan",
            "unit-scope",
            "rule-v1",
            rule_digest(),
            vec![target],
            Vec::new(),
            4_000_000_000,
        );
        let approval = issue_host_approval("unit-approval", &plan, "unit-signer", 1_000)
            .expect("fixture plan must be approvable");
        (plan, approval)
    }

    #[cfg(unix)]
    fn symlink_file(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn symlink_file(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_file(target, link)
    }

    #[cfg(not(any(unix, windows)))]
    fn symlink_file(_target: &Path, _link: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks are not supported on this platform",
        ))
    }

    #[cfg(unix)]
    fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_dir(target, link)
    }

    #[cfg(not(any(unix, windows)))]
    fn symlink_dir(_target: &Path, _link: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks are not supported on this platform",
        ))
    }

    #[test]
    fn normal_commit_syncs_and_verifies_readback() {
        let dir = TempDir::new("happy");
        let scope = dir.path();
        fs::create_dir_all(scope.join("docs")).expect("create docs");
        fs::write(scope.join("docs/readme.txt"), SOURCE_BYTES).expect("seed target");
        let (plan, approval) = fixture("docs/readme.txt");
        let report = commit_single_file(
            scope,
            &plan,
            &approval,
            "unit-scope",
            &rule_digest(),
            NOW,
            NEW_BYTES,
            &default_constraints(),
        );
        assert!(report.committed && report.verified);
        assert_eq!(report.rejection, None);
        assert_eq!(
            fs::read(scope.join("docs/readme.txt")).expect("read target"),
            NEW_BYTES
        );
        let steps: Vec<CommitStep> = report
            .journal
            .iter()
            .map(|entry| entry.step.clone())
            .collect();
        assert_eq!(
            steps,
            vec![
                CommitStep::Preflight,
                CommitStep::Staged,
                CommitStep::Replaced,
                CommitStep::VerifiedReadback,
            ]
        );
    }

    #[test]
    fn symlink_stage_path_is_rejected_and_outside_file_untouched() {
        let dir = TempDir::new("stage-symlink");
        let scope = dir.path().join("scope");
        fs::create_dir_all(scope.join("docs")).expect("create docs");
        fs::write(scope.join("docs/readme.txt"), SOURCE_BYTES).expect("seed target");
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"outside-secret").expect("seed outside file");
        let stage = scope.join("docs/readme.txt.diffspan.stage.tmp");
        if symlink_file(&outside, &stage).is_err() {
            return;
        }

        let (plan, approval) = fixture("docs/readme.txt");
        let report = commit_single_file(
            &scope,
            &plan,
            &approval,
            "unit-scope",
            &rule_digest(),
            NOW,
            NEW_BYTES,
            &default_constraints(),
        );
        assert!(!report.committed);
        assert!(!report.verified);
        assert_eq!(
            report.rejection,
            Some(CommitRejection::PreflightFailed(
                PreflightFailureReason::SymlinkOrAliasNotAllowed
            ))
        );
        assert_eq!(
            fs::read(&outside).expect("read outside file"),
            &b"outside-secret"[..],
            "the symlink target outside the scope must stay byte-identical"
        );
        assert_eq!(
            fs::read(scope.join("docs/readme.txt")).expect("read target"),
            SOURCE_BYTES
        );
        assert!(
            fs::symlink_metadata(&stage).is_ok_and(|meta| meta.file_type().is_symlink()),
            "the planted symlink must be left alone, never followed"
        );
        let _ = fs::remove_file(&stage);
    }

    #[test]
    fn symlink_target_and_directory_are_rejected() {
        let dir = TempDir::new("target-symlink");
        let scope = dir.path().join("scope");
        fs::create_dir_all(scope.join("docs")).expect("create docs");
        fs::write(scope.join("docs/readme.txt"), SOURCE_BYTES).expect("seed target");

        let target_link = scope.join("docs/link.txt");
        if symlink_file(&scope.join("docs/readme.txt"), &target_link).is_ok() {
            assert_eq!(
                resolve_commit_paths(&scope, "docs/link.txt"),
                Err(PreflightFailureReason::SymlinkOrAliasNotAllowed)
            );
            let (plan, approval) = fixture("docs/link.txt");
            let report = commit_single_file(
                &scope,
                &plan,
                &approval,
                "unit-scope",
                &rule_digest(),
                NOW,
                NEW_BYTES,
                &default_constraints(),
            );
            assert!(!report.committed && !report.verified);
            assert_eq!(
                report.rejection,
                Some(CommitRejection::PreflightFailed(
                    PreflightFailureReason::SymlinkOrAliasNotAllowed
                ))
            );
            assert_eq!(
                fs::read(scope.join("docs/readme.txt")).expect("read target"),
                SOURCE_BYTES
            );
            let _ = fs::remove_file(&target_link);
        }

        let outside_dir = dir.path().join("outside-dir");
        fs::create_dir_all(&outside_dir).expect("create outside dir");
        fs::write(outside_dir.join("file.txt"), SOURCE_BYTES).expect("seed outside file");
        let dir_link = scope.join("linked-dir");
        if symlink_dir(&outside_dir, &dir_link).is_ok() {
            assert_eq!(
                resolve_commit_paths(&scope, "linked-dir/file.txt"),
                Err(PreflightFailureReason::SymlinkOrAliasNotAllowed)
            );
            let (plan, approval) = fixture("linked-dir/file.txt");
            let report = commit_single_file(
                &scope,
                &plan,
                &approval,
                "unit-scope",
                &rule_digest(),
                NOW,
                NEW_BYTES,
                &default_constraints(),
            );
            assert!(!report.committed && !report.verified);
            assert_eq!(
                report.rejection,
                Some(CommitRejection::PreflightFailed(
                    PreflightFailureReason::SymlinkOrAliasNotAllowed
                ))
            );
            assert_eq!(
                fs::read(outside_dir.join("file.txt")).expect("read outside file"),
                SOURCE_BYTES
            );
            #[cfg(unix)]
            let _ = fs::remove_file(&dir_link);
            #[cfg(windows)]
            let _ = fs::remove_dir(&dir_link);
        }

        assert_eq!(
            resolve_commit_paths(&scope, "../outside.txt"),
            Err(PreflightFailureReason::OutsideScopeRoot)
        );
    }

    #[test]
    fn post_rename_readback_mismatch_reports_committed_but_unverified() {
        let dir = TempDir::new("readback-mismatch");
        let target = dir.path().join("target.txt");
        fs::write(&target, b"unexpected").expect("write wrong bytes");
        let expected = ContentRevision::of_bytes(NEW_BYTES);
        let mut journal = Vec::new();
        record(
            &mut journal,
            CommitStep::Replaced,
            "docs/readme.txt",
            "staged file atomically renamed over target",
            None,
        );
        let report = finish_after_replace(&target, "docs/readme.txt", &expected, &mut journal);
        assert!(
            report.committed,
            "the rename already replaced the target on disk"
        );
        assert!(!report.verified);
        assert_eq!(
            report.observed_digest,
            Some(ContentRevision::of_bytes(b"unexpected"))
        );
        assert_eq!(report.expected_digest, expected);
        assert_eq!(
            report.rejection,
            Some(CommitRejection::ReadbackDigestMismatch)
        );
    }

    #[test]
    fn post_rename_readback_error_reports_committed_and_io_error() {
        let dir = TempDir::new("readback-missing");
        let target = dir.path().join("gone.txt");
        let expected = ContentRevision::of_bytes(NEW_BYTES);
        let mut journal = Vec::new();
        record(
            &mut journal,
            CommitStep::Replaced,
            "docs/readme.txt",
            "staged file atomically renamed over target",
            None,
        );
        let report = finish_after_replace(&target, "docs/readme.txt", &expected, &mut journal);
        assert!(report.committed);
        assert!(!report.verified);
        assert_eq!(report.observed_digest, None);
        assert!(matches!(
            report.rejection,
            Some(CommitRejection::IoError(_))
        ));
    }

    #[test]
    fn recovery_rejects_symlink_target_and_symlink_stage() {
        let source_revision = ContentRevision::of_bytes(SOURCE_BYTES);
        let target_revision = ContentRevision::of_bytes(NEW_BYTES);
        let journal = vec![
            CommitJournalEntry {
                step: CommitStep::Replaced,
                rel_path: "docs/readme.txt".to_string(),
                detail: "recovery fixture".to_string(),
                digest: Some(target_revision.clone()),
            },
            CommitJournalEntry {
                step: CommitStep::VerifiedReadback,
                rel_path: "docs/readme.txt".to_string(),
                detail: "recovery fixture".to_string(),
                digest: Some(target_revision.clone()),
            },
        ];

        // Target is a symlink pointing outside the scope at matching bytes.
        let dir = TempDir::new("recovery-target-symlink");
        let scope = dir.path().join("scope");
        fs::create_dir_all(scope.join("docs")).expect("create docs");
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, NEW_BYTES).expect("seed outside file");
        let target_link = scope.join("docs/readme.txt");
        if symlink_file(&outside, &target_link).is_ok() {
            let report = inspect_interrupted_commit(
                &scope,
                "docs/readme.txt",
                &source_revision,
                &target_revision,
                &journal,
            );
            assert_eq!(report.verdict, RecoveryVerdict::NeedsManualReview);
            assert_eq!(report.target_digest, None);
            assert!(!report.safe_to_retry_commit);
            let _ = fs::remove_file(&target_link);
        }

        // Target is regular and verified, but the staging path is a symlink.
        let dir = TempDir::new("recovery-stage-symlink");
        let scope = dir.path().join("scope");
        fs::create_dir_all(scope.join("docs")).expect("create docs");
        fs::write(scope.join("docs/readme.txt"), NEW_BYTES).expect("seed target");
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"outside").expect("seed outside file");
        let stage_link = scope.join("docs/readme.txt.diffspan.stage.tmp");
        if symlink_file(&outside, &stage_link).is_ok() {
            let report = inspect_interrupted_commit(
                &scope,
                "docs/readme.txt",
                &source_revision,
                &target_revision,
                &journal,
            );
            assert_eq!(report.verdict, RecoveryVerdict::NeedsManualReview);
            assert!(report.stage_temp_present);
            assert!(!report.safe_to_retry_commit);
            let _ = fs::remove_file(&stage_link);
        }

        // A relative path escaping the scope root is never hashed as valid.
        assert!(
            inspect_target_path(&scope, "../outside.txt", &scope.join("../outside.txt")).is_err()
        );
    }
}
