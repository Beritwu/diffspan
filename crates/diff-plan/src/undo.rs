//! Single-file undo execution over an inverse plan, and the shutdown audit
//! handoff of the optional write module.
//!
//! [`execute_single_file_undo`] is the write side of the inverse pipeline: it
//! takes a single-target inverse [`ChangePlan`] (as produced by
//! [`crate::reconcile::compute_inverse_plan`]), a fresh host
//! [`PlanApproval`], and the recorded before-image bytes, and restores the
//! original content through [`crate::commit::commit_single_file`] — the exact
//! staged, atomic, readback-verified executor used for the original commit.
//! The executor itself is read-only orchestration: every disk mutation happens
//! inside `commit_single_file`, over the single approved target path only, and
//! every failure (binding, expiry, payload drift, post-plan external edit,
//! cancellation, lock) fails closed before any write. After a successful
//! restore, an independent read-only re-read of the target proves the digest
//! matches the expected before revision.
//!
//! An interrupted undo never double-replaces: when the host lost its journal
//! mid-flight, [`crate::commit::inspect_interrupted_commit`] classifies the
//! live state; a truncated `Preflight -> Staged -> Replaced` journal over a
//! target that already holds the restored bytes yields
//! [`crate::commit::RecoveryVerdict::CommittedPendingVerify`] with
//! `safe_to_retry_commit = false`, so the bytes are never re-applied.
//!
//! [`audit_write_module_disabled`] is the pure audit side: when the optional
//! write execution module is turned off it reports zero exposed write
//! entrypoints, confirms read-only capability and legacy report consumability,
//! and hands any missing audit material back to the host without managing
//! host transactions itself.
//!
//! Rolling a change back never revives a prior invalidated acceptance: every
//! report in this module carries
//! [`UndoExecutionReport::prior_acceptance_revived`] /
//! [`WriteModuleShutdownAudit::prior_acceptances_revived`] = `false`.

use crate::approval::ChangePlan;
use crate::approval::PlanApproval;
use crate::commit::{
    commit_single_file, inspect_interrupted_commit, CommitConstraints, CommitJournalEntry,
    CommitStep, RecoveryVerdict, SingleFileCommitReport,
};
use crate::preflight::{verify_preflight, PreflightFailureReason};
use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path};

/// The full result of one [`execute_single_file_undo`] run.
///
/// [`UndoExecutionReport::prior_acceptance_revived`] is always `false`:
/// rolling a change back never revives a prior invalidated project
/// acceptance, regardless of how the undo finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoExecutionReport {
    /// Whether the target was restored to the before-image bytes and the
    /// restoration was independently verified by a read-only re-read.
    pub restored: bool,
    /// The [`ContentRevision`] of the bytes observed on the independent
    /// post-restore re-read, when that re-read ran and succeeded. `None`
    /// when the run failed before the restore, or when the re-read itself
    /// failed.
    pub verified_readonly_digest: Option<ContentRevision>,
    /// The content revision the restored file is expected to hold: the
    /// single target's [`crate::approval::PlanTargetEntry::expected_target_revision`], which
    /// the inverse plan binds to the before-image bytes. When the plan does
    /// not carry exactly one target, this is the content revision of an empty
    /// byte slice.
    pub expected_before_rev: ContentRevision,
    /// The report of the underlying [`commit_single_file`] run, when that
    /// executor was invoked at all. `None` when the undo failed before the
    /// executor was reached (read-only pre-check failure or a preflight
    /// rejection).
    pub commit_report: Option<SingleFileCommitReport>,
    /// Human-readable description of the failure that stopped the undo, when
    /// the run did not restore the file. `None` on a fully successful undo.
    pub rejection: Option<String>,
    /// Always `false`: rolling back a change never revives a prior
    /// invalidated project acceptance.
    pub prior_acceptance_revived: bool,
}

/// Restore a single file to its before-image bytes through a single-target
/// inverse plan and a fresh approval, fail-closed.
///
/// Order of operations:
///
/// 1. A read-only pre-check requires the inverse plan to carry exactly one
///    target
///    ([`UndoExecutionReport::rejection`] otherwise) and the
///    [`ContentRevision`] of `before_image_bytes` to match that target's
///    [`PlanTargetEntry::expected_target_revision`].
/// 2. [`verify_preflight`] re-verifies the plan-approval binding and the live
///    disk state, so an expired approval, a revoked grant, or a post-plan
///    external edit fails closed here — before any write — and the post-plan
///    edit is never clobbered.
/// 3. [`commit_single_file`] performs the only disk mutation of the run: the
///    before-image bytes are staged and atomically renamed over the single
///    approved target path, then read back and verified.
/// 4. After a committed restore, an independent read-only
///    [`std::fs::read`] of the target recomputes its
///    [`ContentRevision`]; the undo is reported restored only when that
///    digest equals [`UndoExecutionReport::expected_before_rev`].
///
/// When `interrupt_after_replace` is `true` and the underlying commit
/// replaced the target without recording its readback (the report journal
/// stopped after `Replaced`), the live state is classified with
/// [`inspect_interrupted_commit`] against a truncated
/// `Preflight -> Staged -> Replaced` journal. The truncated journal carries
/// no `VerifiedReadback` line, so a target that already holds the restored
/// bytes is classified
/// [`RecoveryVerdict::CommittedPendingVerify`] with
/// `safe_to_retry_commit = false`: a host re-entry verifies and records the
/// pending state instead of double-replacing.
///
/// # Re-entry contract
///
/// A host that crashed after a fully successful restore holds a journal
/// without a `Replaced` line for this undo (the executor's journal is not
/// persisted across the crash). Re-running this function over the restored
/// bytes fails closed at preflight (content drift), so the restore is never
/// applied twice. [`inspect_interrupted_commit`] over the *original* commit's
/// journal is the only safe re-entry classifier in that case.
///
/// [`UndoExecutionReport::prior_acceptance_revived`] is always `false`.
#[allow(clippy::too_many_arguments)]
pub fn execute_single_file_undo(
    scope_root: &Path,
    inverse_plan: &ChangePlan,
    fresh_approval: &PlanApproval,
    active_scope: &str,
    active_rule_digest: &ContentRevision,
    now_epoch_secs: u64,
    before_image_bytes: &[u8],
    constraints: &CommitConstraints,
    interrupt_after_replace: bool,
) -> UndoExecutionReport {
    let before_rev = ContentRevision::of_bytes(before_image_bytes);
    let expected_before_rev = match inverse_plan.targets.first() {
        Some(target) => target.expected_target_revision.clone(),
        None => ContentRevision::of_bytes(b""),
    };
    let target_rel = inverse_plan
        .targets
        .first()
        .map(|target| target.rel_path.as_str())
        .unwrap_or("");

    // --- Read-only pre-check: exactly one target, before-image integrity. ---
    if inverse_plan.targets.len() != 1 {
        return UndoExecutionReport {
            restored: false,
            verified_readonly_digest: None,
            expected_before_rev,
            commit_report: None,
            rejection: Some(format!(
                "inverse plan carries {} targets; single-file undo supports exactly one",
                inverse_plan.targets.len()
            )),
            prior_acceptance_revived: false,
        };
    }
    if before_rev != expected_before_rev {
        let rejection = format!(
            "before-image digest {before_rev} does not match the inverse plan's expected target \
             revision {}",
            expected_before_rev.0
        );
        return UndoExecutionReport {
            restored: false,
            verified_readonly_digest: None,
            expected_before_rev,
            commit_report: None,
            rejection: Some(rejection),
            prior_acceptance_revived: false,
        };
    }

    let expected_source_rev = inverse_plan.targets[0].expected_source_revision.clone();

    // --- Preflight: binding plus live disk state, strictly read-only. ---
    let outcome = verify_preflight(
        scope_root,
        inverse_plan,
        fresh_approval,
        active_scope,
        active_rule_digest,
        now_epoch_secs,
    );
    if !outcome.ready_to_commit {
        let reason = outcome
            .rejection
            .clone()
            .unwrap_or(PreflightFailureReason::EmptyTargets);
        return UndoExecutionReport {
            restored: false,
            verified_readonly_digest: None,
            expected_before_rev,
            commit_report: None,
            rejection: Some(format!("preflight rejected the undo: {reason:?}")),
            prior_acceptance_revived: false,
        };
    }

    // --- The single approved write: restore through the commit executor. ---
    let commit_report = commit_single_file(
        scope_root,
        inverse_plan,
        fresh_approval,
        active_scope,
        active_rule_digest,
        now_epoch_secs,
        before_image_bytes,
        constraints,
    );

    if !commit_report.committed {
        let rejection = match &commit_report.rejection {
            Some(rejection) => format!("{rejection:?}"),
            None => "commit did not succeed".to_string(),
        };
        return UndoExecutionReport {
            restored: false,
            verified_readonly_digest: None,
            expected_before_rev,
            commit_report: Some(commit_report),
            rejection: Some(rejection),
            prior_acceptance_revived: false,
        };
    }

    if interrupt_after_replace {
        // The executor's journal always records its readback in memory; when
        // it did not (an interruption between the atomic rename and the
        // recorded readback), classify the live state with a truncated
        // journal instead of trusting it. A target that already holds the
        // restored bytes is CommittedPendingVerify: never re-applied.
        let recorded_readback = commit_report
            .journal
            .iter()
            .any(|entry| matches!(entry.step, CommitStep::VerifiedReadback));
        if !recorded_readback {
            let interrupted = classify_interrupted_restore(
                scope_root,
                target_rel,
                &expected_source_rev,
                &expected_before_rev,
            );
            if let Err(rejection) = interrupted {
                return UndoExecutionReport {
                    restored: false,
                    verified_readonly_digest: None,
                    expected_before_rev,
                    commit_report: Some(commit_report),
                    rejection: Some(rejection),
                    prior_acceptance_revived: false,
                };
            }
        }
    }

    // --- Independent read-only verification: re-read the restored bytes. ---
    // Both the normal path and any interrupted-recovery path converge here:
    // `restored` is only ever set from the digest of the live bytes read back
    // from disk, never from the commit report or journal alone.
    finish_undo_report(scope_root, target_rel, expected_before_rev, commit_report)
}

/// Classify an interrupted undo whose report journal stopped after `Replaced`
/// without a `VerifiedReadback` line.
///
/// Returns `Ok(())` only when the live target on disk actually holds
/// `expected_before_rev` and the truncated journal classifies as
/// [`RecoveryVerdict::CommittedPendingVerify`] (never retryable). Any other
/// disk state or verdict fails closed with a human-readable rejection.
fn classify_interrupted_restore(
    scope_root: &Path,
    target_rel: &str,
    expected_source_rev: &ContentRevision,
    expected_before_rev: &ContentRevision,
) -> Result<(), String> {
    let truncated = vec![
        truncated_journal_entry(
            CommitStep::Preflight,
            target_rel,
            expected_before_rev.clone(),
        ),
        truncated_journal_entry(CommitStep::Staged, target_rel, expected_before_rev.clone()),
        truncated_journal_entry(
            CommitStep::Replaced,
            target_rel,
            expected_before_rev.clone(),
        ),
    ];
    let recovery = inspect_interrupted_commit(
        scope_root,
        target_rel,
        expected_source_rev,
        expected_before_rev,
        &truncated,
    );
    if recovery.verdict != RecoveryVerdict::CommittedPendingVerify {
        return Err(format!(
            "interrupted undo classified as {:?}; the restored bytes were not independently \
             confirmed",
            recovery.verdict
        ));
    }
    Ok(())
}

/// Build one journal entry for a truncated interruption journal.
fn truncated_journal_entry(
    step: CommitStep,
    rel_path: &str,
    digest: ContentRevision,
) -> CommitJournalEntry {
    CommitJournalEntry {
        step,
        rel_path: rel_path.to_string(),
        detail: "truncated undo journal: execution stopped after this step".to_string(),
        digest: Some(digest),
    }
}

/// Build the final undo report by independently reading the live target bytes
/// from disk and comparing their digest to `expected_before_rev`.
///
/// `restored` is `true` only when the live regular file is safely contained in
/// `scope_root`, readable, and its exact bytes hash to `expected_before_rev`.
/// A missing file, read error, path escape/symlink or digest mismatch always
/// yields `restored == false` with a populated `rejection`.
fn finish_undo_report(
    scope_root: &Path,
    target_rel: &str,
    expected_before_rev: ContentRevision,
    commit_report: SingleFileCommitReport,
) -> UndoExecutionReport {
    let live_read = read_live_target(scope_root, target_rel);
    let verified_readonly_digest = match &live_read {
        Ok(bytes) => Some(ContentRevision::of_bytes(bytes)),
        Err(_) => None,
    };
    let restored = verified_readonly_digest.as_ref() == Some(&expected_before_rev);
    let rejection = if restored {
        None
    } else {
        let detail = match &live_read {
            Ok(bytes) => {
                format!(
                    "post-restore read-only verification failed: live target digest {} does \
                     not match expected before revision {}",
                    ContentRevision::of_bytes(bytes).0,
                    expected_before_rev.0
                )
            }
            Err(error) => format!("post-restore read-only verification failed: {error}"),
        };
        Some(detail)
    };
    UndoExecutionReport {
        restored,
        verified_readonly_digest,
        expected_before_rev,
        commit_report: Some(commit_report),
        rejection,
        prior_acceptance_revived: false,
    }
}

/// Read the live target bytes for post-restore verification, failing closed on
/// path escapes, symlinks, missing files, non-regular files and read errors.
fn read_live_target(scope_root: &Path, target_rel: &str) -> Result<Vec<u8>, String> {
    let rel = Path::new(target_rel);
    if rel.is_absolute() {
        return Err(format!("target path '{target_rel}' is absolute"));
    }
    for component in rel.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(format!("target path '{target_rel}' escapes the scope root"));
        }
    }
    let root_meta = std::fs::symlink_metadata(scope_root)
        .map_err(|error| format!("scope root cannot be inspected: {error}"))?;
    if root_meta.file_type().is_symlink() {
        return Err("scope root is a symlink".to_string());
    }
    let canonical_root = scope_root
        .canonicalize()
        .map_err(|error| format!("scope root cannot be canonicalized: {error}"))?;

    let mut walked = canonical_root.clone();
    for component in rel.components() {
        if let Component::Normal(name) = component {
            walked.push(name);
            match std::fs::symlink_metadata(&walked) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!(
                        "target path '{target_rel}' contains a symlink at {}",
                        walked.display()
                    ));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!("target path '{target_rel}' is missing from disk"));
                }
                Err(error) => {
                    return Err(format!(
                        "target path '{target_rel}' cannot be inspected: {error}"
                    ));
                }
            }
        }
    }

    let target_meta = std::fs::symlink_metadata(&walked)
        .map_err(|error| format!("target path '{target_rel}' cannot be inspected: {error}"))?;
    if target_meta.file_type().is_symlink() {
        return Err(format!("target path '{target_rel}' is a symlink"));
    }
    if !target_meta.is_file() {
        return Err(format!("target path '{target_rel}' is not a regular file"));
    }
    let canonical_target = walked
        .canonicalize()
        .map_err(|error| format!("target path '{target_rel}' cannot be canonicalized: {error}"))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(format!(
            "target path '{target_rel}' resolves outside the scope root"
        ));
    }
    std::fs::read(&walked)
        .map_err(|error| format!("target path '{target_rel}' cannot be read: {error}"))
}

/// One piece of audit material the host must supply for a complete write-module
/// shutdown audit.
///
/// The audit never fabricates missing material: it lists what is absent and
/// hands the list back to the host for follow-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingAuditMaterial {
    /// Kind of the missing material (for example a signature or a receipt).
    pub kind: String,
    /// Identifier of the material the host must provide.
    pub reference_id: String,
    /// Human-readable note explaining why the material is required.
    pub note: String,
}

/// The audit result of running with the optional write execution module
/// disabled.
///
/// [`WriteModuleShutdownAudit::write_entrypoints_exposed`] is always `0` and
/// [`WriteModuleShutdownAudit::prior_acceptances_revived`] is always `false`:
/// a disabled write module exposes no write entrypoints, and shutting it down
/// never revives a prior invalidated project acceptance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteModuleShutdownAudit {
    /// Whether the SDK remained in read-only mode while the write module was
    /// disabled. `true` whenever `write_module_enabled` is `false`;
    /// `false` only while the write module is still enabled.
    pub read_only_sdk_active: bool,
    /// Number of write entrypoints exposed while the write module is
    /// disabled. Always `0`.
    pub write_entrypoints_exposed: usize,
    /// Whether the active capabilities are compatible with the disabled write
    /// module: read-only consumers stay compatible; a caller that still has
    /// the write module enabled is not compatible with a disabled state.
    pub capabilities_compatible: bool,
    /// Whether legacy read-only reports remain consumable by the read-only
    /// consumer. Always `true`: disabling the write module never breaks
    /// consumption of previously issued read-only reports.
    pub legacy_reports_consumable: bool,
    /// The missing audit material handed back to the host. The audit never
    /// manages host transactions itself; it only reports what is absent.
    pub returned_to_host: Vec<MissingAuditMaterial>,
    /// Always `false`: shutting the write module down never revives a prior
    /// invalidated project acceptance.
    pub prior_acceptances_revived: bool,
}

/// Audit the disabled state of the optional write execution module and hand
/// the missing audit material back to the host.
///
/// This function is pure: it performs no I/O and never manages host
/// transactions. When `write_module_enabled` is `false`, the audit confirms
/// the read-only state (`read_only_sdk_active = true`,
/// `write_entrypoints_exposed = 0`), confirms that legacy read-only reports
/// remain consumable, and returns every entry of `missing_materials` as a
/// [`MissingAuditMaterial`] for the host to complete. The `host_transaction_id`
/// is recorded by the host as the audit reference; the audit itself never
/// opens, advances or closes any transaction. `legacy_report_valid` reflects
/// the host's own check that legacy read-only reports still parse: the audit
/// keeps legacy reports consumable regardless, but surfaces a missing legacy
/// report as additional audit material so the host can act on it.
pub fn audit_write_module_disabled(
    write_module_enabled: bool,
    host_transaction_id: Option<&str>,
    missing_materials: &[(&str, &str)],
    legacy_report_valid: bool,
) -> WriteModuleShutdownAudit {
    let mut returned_to_host: Vec<MissingAuditMaterial> = missing_materials
        .iter()
        .map(|(kind, reference_id)| MissingAuditMaterial {
            kind: (*kind).to_string(),
            reference_id: (*reference_id).to_string(),
            note: match host_transaction_id {
                Some(transaction) => format!(
                    "required to complete the shutdown audit for host transaction {transaction}"
                ),
                None => "required to complete the shutdown audit; no host transaction recorded"
                    .to_string(),
            },
        })
        .collect();
    if !legacy_report_valid {
        returned_to_host.push(MissingAuditMaterial {
            kind: "legacy-report-validation".to_string(),
            reference_id: match host_transaction_id {
                Some(transaction) => (*transaction).to_string(),
                None => "no-host-transaction".to_string(),
            },
            note: "the host's legacy read-only report check failed; re-issue or repair the \
                   legacy report before relying on consumability"
                .to_string(),
        });
    }
    WriteModuleShutdownAudit {
        read_only_sdk_active: !write_module_enabled,
        write_entrypoints_exposed: 0,
        capabilities_compatible: !write_module_enabled,
        legacy_reports_consumable: true,
        returned_to_host,
        prior_acceptances_revived: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::{build_change_plan, issue_host_approval, PlanTargetEntry};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    const AFTER_BYTES: &[u8] = b"after-image\n";
    const BEFORE_BYTES: &[u8] = b"before-image\n";
    const SCOPE: &str = "undo-unit-scope";
    const NOW: u64 = 2_000_000_000;
    const EXPIRES_AT: u64 = 4_000_000_000;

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
                "diff-plan-undo-unit-{label}-{}-{nanos}",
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

    fn rule_digest() -> ContentRevision {
        ContentRevision::of_bytes(b"undo-unit-rule")
    }

    fn neutral_constraints() -> CommitConstraints {
        CommitConstraints {
            cancelled: false,
            simulated_locked: false,
            available_bytes: None,
            read_only_target_check: false,
        }
    }

    fn build_inverse_fixture() -> (ChangePlan, PlanApproval) {
        let plan = build_change_plan(
            "undo-unit-plan",
            SCOPE,
            "rule-v1",
            rule_digest(),
            vec![PlanTargetEntry {
                rel_path: "docs/readme.txt".to_string(),
                expected_source_revision: ContentRevision::of_bytes(AFTER_BYTES),
                expected_target_revision: ContentRevision::of_bytes(BEFORE_BYTES),
                patch_bytes_digest: ContentRevision::of_bytes(BEFORE_BYTES),
                net_byte_delta: BEFORE_BYTES.len() as i64 - AFTER_BYTES.len() as i64,
            }],
            Vec::new(),
            EXPIRES_AT,
        );
        let approval = issue_host_approval("undo-unit-approval", &plan, "host-signer", 1_000)
            .expect("fixture plan is approvable");
        (plan, approval)
    }

    fn fabricated_success_report(expected: &ContentRevision) -> SingleFileCommitReport {
        let journal: Vec<CommitJournalEntry> = [
            CommitStep::Preflight,
            CommitStep::Staged,
            CommitStep::Replaced,
            CommitStep::VerifiedReadback,
        ]
        .into_iter()
        .map(|step| CommitJournalEntry {
            step,
            rel_path: "docs/readme.txt".to_string(),
            detail: "fabricated journal".to_string(),
            digest: Some(expected.clone()),
        })
        .collect();
        SingleFileCommitReport {
            committed: true,
            verified: true,
            observed_digest: Some(expected.clone()),
            expected_digest: expected.clone(),
            rejection: None,
            journal,
        }
    }

    #[test]
    fn undo_success_always_requires_live_disk_readback_matching_before_revision() {
        let temp = TempDir::new("public");
        let scope = temp.path();
        fs::create_dir_all(scope.join("docs")).expect("create docs dir");
        let target = scope.join("docs/readme.txt");
        let (plan, approval) = build_inverse_fixture();
        let expected_before_rev = ContentRevision::of_bytes(BEFORE_BYTES);

        // (a) Normal success: restored is backed by the live readback digest.
        fs::write(&target, AFTER_BYTES).expect("seed after-image");
        let report = execute_single_file_undo(
            scope,
            &plan,
            &approval,
            SCOPE,
            &rule_digest(),
            NOW,
            BEFORE_BYTES,
            &neutral_constraints(),
            false,
        );
        assert!(report.restored);
        assert_eq!(
            report.verified_readonly_digest,
            Some(expected_before_rev.clone())
        );
        assert_eq!(report.rejection, None);
        assert_eq!(fs::read(&target).expect("read target"), BEFORE_BYTES);

        // (b) Wrong before-image bytes: rejected before any write; the target
        // on disk does not hold expected_before_rev and is never reported as
        // restored.
        fs::write(&target, AFTER_BYTES).expect("reset after-image");
        let report = execute_single_file_undo(
            scope,
            &plan,
            &approval,
            SCOPE,
            &rule_digest(),
            NOW,
            b"wrong-before-image",
            &neutral_constraints(),
            false,
        );
        assert!(!report.restored);
        assert!(report.commit_report.is_none());
        assert!(report.rejection.is_some());
        assert_eq!(fs::read(&target).expect("read target"), AFTER_BYTES);
        assert_ne!(
            ContentRevision::of_bytes(&fs::read(&target).expect("read target")),
            expected_before_rev
        );

        // (c) External drift after plan generation: preflight fails closed and
        // the live edit is left in place, never reported restored.
        fs::write(&target, b"post-plan external edit").expect("external edit");
        let report = execute_single_file_undo(
            scope,
            &plan,
            &approval,
            SCOPE,
            &rule_digest(),
            NOW,
            BEFORE_BYTES,
            &neutral_constraints(),
            false,
        );
        assert!(!report.restored);
        assert!(report.commit_report.is_none());
        let rejection = report.rejection.expect("rejection recorded");
        assert!(rejection.contains("ContentRevisionDrift"));
        assert_eq!(
            fs::read(&target).expect("read target"),
            b"post-plan external edit"
        );

        // (d) Expired approval: fails closed before any write.
        fs::write(&target, AFTER_BYTES).expect("reset after-image");
        let report = execute_single_file_undo(
            scope,
            &plan,
            &approval,
            SCOPE,
            &rule_digest(),
            EXPIRES_AT,
            BEFORE_BYTES,
            &neutral_constraints(),
            false,
        );
        assert!(!report.restored);
        assert!(report.commit_report.is_none());
        let rejection = report.rejection.expect("rejection recorded");
        assert!(rejection.contains("ApprovalExpired"));
        assert_eq!(fs::read(&target).expect("read target"), AFTER_BYTES);

        // (e) interrupt_after_replace still ends with live readback proving
        // the bytes on disk before restored is set.
        let report = execute_single_file_undo(
            scope,
            &plan,
            &approval,
            SCOPE,
            &rule_digest(),
            NOW,
            BEFORE_BYTES,
            &neutral_constraints(),
            true,
        );
        assert!(report.restored);
        assert_eq!(report.verified_readonly_digest, Some(expected_before_rev));
        assert_eq!(report.rejection, None);
        assert_eq!(fs::read(&target).expect("read target"), BEFORE_BYTES);
    }

    #[test]
    fn fabricated_commit_report_or_truncated_journal_cannot_bypass_live_readback() {
        let temp = TempDir::new("fabricated");
        let scope = temp.path();
        fs::create_dir_all(scope.join("docs")).expect("create docs dir");
        let target = scope.join("docs/readme.txt");
        let expected_before_rev = ContentRevision::of_bytes(BEFORE_BYTES);
        let expected_source_rev = ContentRevision::of_bytes(AFTER_BYTES);

        // Even a report whose fabricated journal claims Replaced and
        // VerifiedReadback cannot fake success over mismatching disk bytes.
        fs::write(&target, b"not-the-before-image").expect("seed mismatching target");
        let report = finish_undo_report(
            scope,
            "docs/readme.txt",
            expected_before_rev.clone(),
            fabricated_success_report(&expected_before_rev),
        );
        assert!(!report.restored);
        assert_eq!(
            report.verified_readonly_digest,
            Some(ContentRevision::of_bytes(b"not-the-before-image"))
        );
        let rejection = report.rejection.expect("rejection recorded");
        assert!(rejection.contains("post-restore read-only verification failed"));
        assert!(!report.prior_acceptance_revived);

        // Missing live target: restored stays false with a populated rejection.
        fs::remove_file(&target).expect("remove target");
        let report = finish_undo_report(
            scope,
            "docs/readme.txt",
            expected_before_rev.clone(),
            fabricated_success_report(&expected_before_rev),
        );
        assert!(!report.restored);
        assert_eq!(report.verified_readonly_digest, None);
        let rejection = report.rejection.expect("rejection recorded");
        assert!(rejection.contains("post-restore read-only verification failed"));
        assert!(rejection.contains("missing from disk"));

        // Truncated-journal classification also rejects a target that does not
        // hold expected_before_rev.
        fs::write(&target, b"wrong-restored-bytes").expect("seed wrong restore");
        assert!(
            classify_interrupted_restore(
                scope,
                "docs/readme.txt",
                &expected_source_rev,
                &expected_before_rev,
            )
            .is_err(),
            "a mismatching disk target must not classify as a pending-verified restore"
        );

        // Only when the live bytes actually match expected_before_rev does the
        // final report succeed.
        fs::write(&target, BEFORE_BYTES).expect("seed restored bytes");
        assert!(classify_interrupted_restore(
            scope,
            "docs/readme.txt",
            &expected_source_rev,
            &expected_before_rev,
        )
        .is_ok());
        let report = finish_undo_report(
            scope,
            "docs/readme.txt",
            expected_before_rev.clone(),
            fabricated_success_report(&expected_before_rev),
        );
        assert!(report.restored);
        assert_eq!(
            report.verified_readonly_digest,
            Some(expected_before_rev.clone())
        );
        assert_eq!(report.rejection, None);
        assert!(!report.prior_acceptance_revived);

        // Path escape and symlink-free path validation fail closed.
        assert!(read_live_target(scope, "../outside.txt").is_err());
        assert!(read_live_target(scope, "docs").is_err());
    }
}
