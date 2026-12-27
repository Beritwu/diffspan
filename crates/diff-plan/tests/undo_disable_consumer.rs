//! Consumer coverage for the single-file undo executor and the disabled
//! write-module shutdown audit of `diff-plan::undo`.
//!
//! The tests drive the real cross-module path
//! `approval -> preflight -> commit -> undo` over real files in a unique
//! `std::env::temp_dir()` subdirectory: an original change is committed
//! through the real commit executor, an inverse plan is computed through the
//! real reconcile eligibility surface, and the undo restores the before-image
//! bytes through the same atomic executor. Every failure path (expired
//! approval, post-plan external edit, interrupted undo) must fail closed
//! without double-replacing, without clobbering external edits, and without
//! ever reviving a prior invalidated acceptance. The disabled-write audit is
//! verified as a pure handoff: zero exposed write entrypoints, consumable
//! legacy reports, and the missing-material list returned to the host.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_plan::approval::{
    build_change_plan, issue_host_approval, ChangePlan, PlanApproval, PlanTargetEntry,
};
use diff_plan::commit::{
    commit_single_file, inspect_interrupted_commit, CommitConstraints, CommitJournalEntry,
    CommitStep, RecoveryVerdict,
};
use diff_plan::reconcile::{compute_inverse_plan, InversePlanRequest};
use diff_plan::undo::{audit_write_module_disabled, execute_single_file_undo};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Original bytes of the target file, before the original change.
const BEFORE_BYTES: &[u8] = b"original before-image\n";
/// Bytes the original change committed over the target.
const AFTER_BYTES: &[u8] = b"committed after-image payload\n";
/// Bytes of the neighbor file that must never be touched by an undo.
const NEIGHBOR_BYTES: &[u8] = b"neighbor content must survive\n";
/// Bytes written by a test after plan generation to simulate a post-plan
/// external edit.
const EXTERNAL_EDIT_BYTES: &[u8] = b"post-plan external edit\n";

/// Content revision of the fixture rule set.
fn rule_digest() -> ContentRevision {
    ContentRevision::of_bytes(b"undo-rule-fixture")
}

/// Fixed validation clock strictly inside the fixture validity window.
const NOW: u64 = 2_000_000_000;
/// A clock at or past the fixture expiry, used to fail the binding closed.
const EXPIRED_NOW: u64 = 4_000_000_000;
/// Exclusive upper bound of the fixture plan and approval validity windows.
const EXPIRES_AT: u64 = 4_000_000_000;

/// A deterministic, dependency-free temporary subdirectory for the tests.
///
/// The name embeds the process id and nanosecond clock so concurrent runs
/// never collide; dropping the guard removes the directory.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diff-plan-undo-{label}-{}-{nanos}",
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

/// Build the single-target inverse plan that restores `BEFORE_BYTES` over a
/// file whose live bytes hash to `after_bytes`.
///
/// The plan mirrors the shape `compute_inverse_plan` produces: source
/// revision = committed after revision, target revision = before revision,
/// patch-bytes digest = before-image digest.
fn inverse_plan(after_bytes: &[u8]) -> ChangePlan {
    build_change_plan(
        "undo-plan-fixture",
        "undo-scope-fixture",
        "rule-v1",
        rule_digest(),
        vec![PlanTargetEntry {
            rel_path: "docs/readme.txt".to_string(),
            expected_source_revision: ContentRevision::of_bytes(after_bytes),
            expected_target_revision: ContentRevision::of_bytes(BEFORE_BYTES),
            patch_bytes_digest: ContentRevision::of_bytes(BEFORE_BYTES),
            net_byte_delta: BEFORE_BYTES.len() as i64 - after_bytes.len() as i64,
        }],
        Vec::new(),
        EXPIRES_AT,
    )
}

/// Issue the fresh host approval bound to `plan`.
fn fresh_approval(plan: &ChangePlan) -> PlanApproval {
    issue_host_approval("undo-approval-fixture", plan, "host-signer-fixture", 1_000)
        .expect("fixture plan is approvable")
}

/// Neutral constraints: nothing cancelled, nothing locked, unlimited space,
/// no read-only pre-check.
fn default_constraints() -> CommitConstraints {
    CommitConstraints {
        cancelled: false,
        simulated_locked: false,
        available_bytes: None,
        read_only_target_check: false,
    }
}

/// Build an inverse-plan eligibility request for the live fixture whose
/// current bytes hash to `after_bytes`.
fn inverse_request(temp: &TempDir, after_bytes: &[u8]) -> InversePlanRequest {
    InversePlanRequest {
        inverse_plan_id: "undo-plan-fixture".to_string(),
        original_plan_id: "original-plan-fixture".to_string(),
        original_approval_id: "original-approval-fixture".to_string(),
        attempted_reuse_prior_approval: false,
        target_scope: "undo-scope-fixture".to_string(),
        rel_path: "docs/readme.txt".to_string(),
        expected_committed_after_rev: ContentRevision::of_bytes(after_bytes),
        live_target_path: temp.path().join("docs/readme.txt"),
        target_locked: false,
        before_image_bytes: Some(BEFORE_BYTES.to_vec()),
        expected_before_rev: ContentRevision::of_bytes(BEFORE_BYTES),
        rule_version: "rule-v1".to_string(),
        rule_digest: rule_digest(),
        expires_at_epoch_secs: EXPIRES_AT,
    }
}

/// Consumer scenario: a clean commit, a real inverse plan computed through
/// the reconcile eligibility surface, and a fresh-approval undo that restores
/// the before-image bytes once, verified by an independent read-only digest,
/// with the neighbor untouched and no acceptance revival. The disabled-write
/// audit handoff is verified in the same scenario.
#[test]
fn consumer_undoes_single_file_with_fresh_approval_and_verifies_readonly_digest() {
    let dir = TempDir::new("clean-undo");
    let scope = dir.path();
    fs::create_dir_all(scope.join("docs")).expect("create docs dir");
    fs::write(scope.join("docs/readme.txt"), BEFORE_BYTES).expect("seed target");
    fs::write(scope.join("docs/neighbor.txt"), NEIGHBOR_BYTES).expect("seed neighbor");
    let target = scope.join("docs/readme.txt");
    let neighbor = scope.join("docs/neighbor.txt");

    // --- Original change committed through the real executor. ---
    let original_plan = build_change_plan(
        "original-plan-fixture",
        "undo-scope-fixture",
        "rule-v1",
        rule_digest(),
        vec![PlanTargetEntry {
            rel_path: "docs/readme.txt".to_string(),
            expected_source_revision: ContentRevision::of_bytes(BEFORE_BYTES),
            expected_target_revision: ContentRevision::of_bytes(AFTER_BYTES),
            patch_bytes_digest: ContentRevision::of_bytes(AFTER_BYTES),
            net_byte_delta: AFTER_BYTES.len() as i64 - BEFORE_BYTES.len() as i64,
        }],
        Vec::new(),
        EXPIRES_AT,
    );
    let original_approval = issue_host_approval(
        "original-approval-fixture",
        &original_plan,
        "host-signer-fixture",
        1_000,
    )
    .expect("original plan is approvable");
    let commit = commit_single_file(
        scope,
        &original_plan,
        &original_approval,
        "undo-scope-fixture",
        &rule_digest(),
        NOW,
        AFTER_BYTES,
        &default_constraints(),
    );
    assert!(
        commit.committed && commit.verified,
        "original commit must succeed"
    );
    assert_eq!(fs::read(&target).expect("read target"), AFTER_BYTES);

    // --- Inverse plan through the real eligibility surface. ---
    let outcome = compute_inverse_plan(&inverse_request(&dir, AFTER_BYTES));
    assert!(outcome.reversible, "clean fixture must be reversible");
    assert!(outcome.requires_fresh_approval);
    let plan = outcome.inverse_plan.expect("inverse plan present");
    assert_eq!(
        plan.targets[0].expected_target_revision,
        ContentRevision::of_bytes(BEFORE_BYTES)
    );

    // --- Undo with a fresh approval: restore once, verify read-only. ---
    let approval = fresh_approval(&plan);
    let report = execute_single_file_undo(
        scope,
        &plan,
        &approval,
        "undo-scope-fixture",
        &rule_digest(),
        NOW,
        BEFORE_BYTES,
        &default_constraints(),
        false,
    );
    assert!(report.restored, "clean undo must restore the file");
    assert_eq!(report.rejection, None);
    assert!(!report.prior_acceptance_revived);
    let expected_before_rev = ContentRevision::of_bytes(BEFORE_BYTES);
    assert_eq!(report.expected_before_rev, expected_before_rev);
    // The independent read-only digest must match the before revision.
    assert_eq!(report.verified_readonly_digest, Some(expected_before_rev));
    let commit_report = report.commit_report.expect("commit report present");
    assert!(commit_report.committed && commit_report.verified);
    // Exactly one replacement happened: the journal records the single
    // happy-path sequence over the target path.
    let steps: Vec<CommitStep> = commit_report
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
        ],
        "the undo must perform exactly one replace with readback"
    );

    // The target holds the restored bytes; the neighbor is untouched.
    assert_eq!(fs::read(&target).expect("re-read target"), BEFORE_BYTES);
    assert_eq!(
        fs::read(&neighbor).expect("re-read neighbor"),
        NEIGHBOR_BYTES,
        "the undo must never touch the neighbor file"
    );
    assert!(
        !scope.join("docs/readme.txt.diffspan.stage.tmp").exists(),
        "a successful undo must not leave staging debris"
    );

    // --- Disabled-write audit handoff. ---
    let missing = [
        ("shutdown-signature", "host-signature-0001"),
        ("final-receipt", "receipt-0002"),
    ];
    let audit = audit_write_module_disabled(false, Some("txn-0001"), &missing, true);
    assert_eq!(
        audit.write_entrypoints_exposed, 0,
        "a disabled write module exposes no write entrypoints"
    );
    assert!(audit.read_only_sdk_active);
    assert!(audit.capabilities_compatible);
    assert!(
        audit.legacy_reports_consumable,
        "legacy read-only reports stay consumable when the write module is off"
    );
    assert_eq!(
        audit.returned_to_host.len(),
        missing.len(),
        "every missing material is handed back to the host"
    );
    assert_eq!(audit.returned_to_host[0].kind, "shutdown-signature");
    assert_eq!(
        audit.returned_to_host[0].reference_id,
        "host-signature-0001"
    );
    assert!(audit.returned_to_host[0].note.contains("txn-0001"));
    assert!(!audit.prior_acceptances_revived);
}

/// Failure scenario: an expired approval fails closed before any write; a
/// post-plan external edit fails preflight without being clobbered; and a
/// simulated undo interruption never allows a second double-replace
/// (`inspect_interrupted_commit` over the truncated journal reports
/// `CommittedPendingVerify` and refuses re-application). No path ever
/// revives a prior acceptance.
#[test]
fn expired_approval_post_plan_edit_and_undo_interrupt_never_double_replace_or_revive() {
    // --- Expired approval fails closed, bytes untouched. ---
    let dir = TempDir::new("expired-approval");
    let scope = dir.path();
    fs::create_dir_all(scope.join("docs")).expect("create docs dir");
    fs::write(scope.join("docs/readme.txt"), AFTER_BYTES).expect("seed target");
    let target = scope.join("docs/readme.txt");
    let plan = inverse_plan(AFTER_BYTES);
    let approval = fresh_approval(&plan);
    let report = execute_single_file_undo(
        scope,
        &plan,
        &approval,
        "undo-scope-fixture",
        &rule_digest(),
        EXPIRED_NOW,
        BEFORE_BYTES,
        &default_constraints(),
        false,
    );
    assert!(!report.restored, "an expired approval must fail closed");
    assert!(
        report.commit_report.is_none(),
        "no executor run after preflight failure"
    );
    let rejection = report.rejection.expect("rejection recorded");
    assert!(
        rejection.contains("ApprovalExpired"),
        "the rejection must name the expired binding, got: {rejection}"
    );
    assert_eq!(
        fs::read(&target).expect("read target"),
        AFTER_BYTES,
        "a failed binding must never touch the target"
    );
    assert!(!report.prior_acceptance_revived);

    // --- Post-plan external edit fails preflight, edit never clobbered. ---
    let dir = TempDir::new("post-plan-edit");
    let scope = dir.path();
    fs::create_dir_all(scope.join("docs")).expect("create docs dir");
    fs::write(scope.join("docs/readme.txt"), AFTER_BYTES).expect("seed target");
    let target = scope.join("docs/readme.txt");
    let plan = inverse_plan(AFTER_BYTES);
    let approval = fresh_approval(&plan);
    // Something else rewrites the target after the plan was generated.
    fs::write(&target, EXTERNAL_EDIT_BYTES).expect("external edit");
    let report = execute_single_file_undo(
        scope,
        &plan,
        &approval,
        "undo-scope-fixture",
        &rule_digest(),
        NOW,
        BEFORE_BYTES,
        &default_constraints(),
        false,
    );
    assert!(!report.restored);
    assert!(report.commit_report.is_none());
    let rejection = report.rejection.expect("rejection recorded");
    assert!(
        rejection.contains("ContentRevisionDrift"),
        "the rejection must name the content drift, got: {rejection}"
    );
    assert_eq!(
        fs::read(&target).expect("read target"),
        EXTERNAL_EDIT_BYTES,
        "preflight must never clobber a post-plan external edit"
    );
    assert!(!report.prior_acceptance_revived);

    // --- Simulated interruption: restore landed, journal truncated. ---
    let dir = TempDir::new("interrupted-undo");
    let scope = dir.path();
    fs::create_dir_all(scope.join("docs")).expect("create docs dir");
    fs::write(scope.join("docs/readme.txt"), AFTER_BYTES).expect("seed target");
    let target = scope.join("docs/readme.txt");
    let plan = inverse_plan(AFTER_BYTES);
    let _approval = fresh_approval(&plan);
    // The restore physically landed (atomic rename happened) but the
    // process died before the readback could be recorded.
    fs::write(&target, BEFORE_BYTES).expect("apply restore payload");
    let truncated = vec![
        truncated_entry(CommitStep::Preflight),
        truncated_entry(CommitStep::Staged),
        truncated_entry(CommitStep::Replaced),
    ];
    let recovery = inspect_interrupted_commit(
        scope,
        "docs/readme.txt",
        &ContentRevision::of_bytes(BEFORE_BYTES),
        &ContentRevision::of_bytes(BEFORE_BYTES),
        &truncated,
    );
    assert_eq!(
        recovery.verdict,
        RecoveryVerdict::CommittedPendingVerify,
        "a landed restore with a truncated journal is pending verify, never retryable"
    );
    assert!(
        !recovery.safe_to_retry_commit,
        "a committed restore must never be re-applied"
    );
    assert_eq!(
        recovery.target_digest,
        Some(ContentRevision::of_bytes(BEFORE_BYTES)),
        "the classifier must observe the restored bytes, not re-write them"
    );
    assert_eq!(
        fs::read(&target).expect("read target"),
        BEFORE_BYTES,
        "classification must leave the restored bytes in place, never double-replace"
    );
}

/// Build one journal entry of a truncated undo journal.
fn truncated_entry(step: CommitStep) -> CommitJournalEntry {
    CommitJournalEntry {
        step,
        rel_path: "docs/readme.txt".to_string(),
        detail: "truncated undo journal fixture".to_string(),
        digest: None,
    }
}
