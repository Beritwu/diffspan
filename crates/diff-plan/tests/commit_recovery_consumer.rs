//! Consumer tests for the single-file commit executor and the interruption
//! recovery classifier.
//!
//! These tests drive the real cross-module path
//! `approval -> preflight -> commit` against real files in a unique
//! `std::env::temp_dir()` subdirectory: plans are built deterministically,
//! host approvals are issued through the real binding helper, and
//! [`diff_plan::commit::commit_single_file`] mutates live disk state. The
//! contract under test is fail-closed behavior before the rename and
//! evidence-preserving classification after an interruption: every
//! constraint rejection leaves the original bytes and the neighbor file
//! untouched with no temp-file debris, and the recovery classifier never
//! re-applies a committed target nor clobbers a concurrent external edit,
//! even when the journal carries a forged `VerifiedReadback` line.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_plan::approval::{
    build_change_plan, issue_host_approval, ChangePlan, PlanApproval, PlanTargetEntry,
};
use diff_plan::commit::{
    commit_single_file, inspect_interrupted_commit, CommitConstraints, CommitJournalEntry,
    CommitRejection, CommitStep, RecoveryVerdict, SingleFileCommitReport,
};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Original bytes of the primary target file.
const SOURCE_BYTES: &[u8] = b"alpha\nbeta\n";
/// New payload bytes that replace the target on a successful commit.
const NEW_BYTES: &[u8] = b"alpha\nbeta\ngamma\n";
/// Bytes of the neighbor file that must never be touched by a commit.
const NEIGHBOR_BYTES: &[u8] = b"neighbor\n";
/// Bytes written by a test after a commit to simulate a concurrent external
/// edit.
const EXTERNAL_EDIT_BYTES: &[u8] = b"external edit after commit\n";

/// Content revision of the fixture rule set.
fn rule_digest() -> ContentRevision {
    ContentRevision::of_bytes(b"commit-rule-fixture")
}

/// Fixed validation clock strictly inside the fixture validity window.
const NOW: u64 = 2_000_000_000;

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
            "diff-plan-commit-{label}-{}-{nanos}",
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

/// Toggle the read-only attribute of `path` on every platform.
///
/// On Unix this clears/sets the write bits; on Windows it flips the
/// read-only file attribute through the std permissions API.
#[cfg_attr(not(any(unix, windows)), allow(unused_variables))]
fn set_readonly(path: &Path, readonly: bool) -> std::io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    #[cfg(unix)]
    {
        let mode = permissions.mode();
        permissions.set_mode(if readonly {
            mode & !0o222
        } else {
            mode | 0o644
        });
    }
    #[cfg(windows)]
    permissions.set_readonly(readonly);
    fs::set_permissions(path, permissions)
}

/// Build one canonical target entry: source digest over `source`, expected
/// target digest over `new_bytes`.
fn target_entry(rel_path: &str, source: &[u8], new_bytes: &[u8]) -> PlanTargetEntry {
    PlanTargetEntry {
        rel_path: rel_path.to_string(),
        expected_source_revision: ContentRevision::of_bytes(source),
        expected_target_revision: ContentRevision::of_bytes(new_bytes),
        patch_bytes_digest: ContentRevision::of_bytes(format!("patch-for:{rel_path}").as_bytes()),
        net_byte_delta: new_bytes.len() as i64 - source.len() as i64,
    }
}

/// Build the single-target fixture plan over `docs/readme.txt`.
fn fixture_plan() -> ChangePlan {
    build_change_plan(
        "commit-plan-fixture",
        "commit-scope-fixture",
        "rule-v1",
        rule_digest(),
        vec![target_entry("docs/readme.txt", SOURCE_BYTES, NEW_BYTES)],
        Vec::new(),
        4_000_000_000,
    )
}

/// Issue the fixture approval for `plan`.
fn fixture_approval(plan: &ChangePlan) -> PlanApproval {
    issue_host_approval(
        "commit-approval-fixture",
        plan,
        "host-signer-fixture",
        1_000,
    )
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

/// Seed `scope_root` with the target holding `SOURCE_BYTES` and a neighbor
/// file holding `NEIGHBOR_BYTES`.
fn seed_scope(scope_root: &Path) {
    fs::create_dir_all(scope_root.join("docs")).expect("create docs dir");
    fs::write(scope_root.join("docs/readme.txt"), SOURCE_BYTES).expect("write target");
    fs::write(scope_root.join("docs/neighbor.txt"), NEIGHBOR_BYTES).expect("write neighbor");
}

/// The journal of a successful run must record exactly the four happy-path
/// steps, in order, over the target's relative path.
fn assert_happy_journal(report: &SingleFileCommitReport) {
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
        ],
        "journal must record the four happy-path steps in order"
    );
    assert!(
        report
            .journal
            .iter()
            .all(|entry| entry.rel_path == "docs/readme.txt"),
        "every journal entry must name the committed target"
    );
}

/// Positive path plus every pre-rename constraint rejection.
///
/// A valid single-file plan commits atomically: the target digest equals the
/// plan's expected target revision, the neighbor file is untouched, no
/// `.stage.tmp` debris remains, and the journal records
/// `Preflight -> Staged -> Replaced -> VerifiedReadback`. Each constraint
/// violation (cancellation, locked target, insufficient space, read-only
/// target) fails closed before any mutation: `committed` and `verified` stay
/// `false`, the exact typed rejection is reported, and the original target
/// bytes survive.
#[test]
fn consumer_commits_single_file_stages_in_dir_and_rejects_cancel_busy_space_readonly() {
    // --- Happy path: real commit over real disk state. ---
    let dir = TempDir::new("happy");
    let scope = dir.path();
    seed_scope(scope);
    let plan = fixture_plan();
    let approval = fixture_approval(&plan);
    let report = commit_single_file(
        scope,
        &plan,
        &approval,
        "commit-scope-fixture",
        &rule_digest(),
        NOW,
        NEW_BYTES,
        &default_constraints(),
    );
    assert!(report.committed, "valid commit must succeed");
    assert!(report.verified, "valid commit must verify readback");
    assert_eq!(report.rejection, None);
    assert_eq!(
        report.observed_digest,
        Some(ContentRevision::of_bytes(NEW_BYTES))
    );
    assert_eq!(report.expected_digest, ContentRevision::of_bytes(NEW_BYTES));
    assert_happy_journal(&report);
    assert_eq!(
        fs::read(scope.join("docs/readme.txt")).expect("read committed target"),
        NEW_BYTES,
        "target must hold the committed payload bytes"
    );
    assert_eq!(
        fs::read(scope.join("docs/neighbor.txt")).expect("read neighbor"),
        NEIGHBOR_BYTES,
        "commit must never touch the neighbor file"
    );
    assert!(
        !scope.join("docs/readme.txt.diffspan.stage.tmp").exists(),
        "successful commit must not leave staging debris"
    );

    // --- Rejection: cancelled before commit. ---
    let dir = TempDir::new("cancelled");
    let scope = dir.path();
    seed_scope(scope);
    let plan = fixture_plan();
    let approval = fixture_approval(&plan);
    let report = commit_single_file(
        scope,
        &plan,
        &approval,
        "commit-scope-fixture",
        &rule_digest(),
        NOW,
        NEW_BYTES,
        &CommitConstraints {
            cancelled: true,
            ..default_constraints()
        },
    );
    assert!(!report.committed && !report.verified);
    assert_eq!(
        report.rejection,
        Some(CommitRejection::CancelledBeforeCommit)
    );
    assert_eq!(
        fs::read(scope.join("docs/readme.txt")).expect("read target"),
        SOURCE_BYTES,
        "cancelled commit must preserve original bytes"
    );
    assert!(
        !scope.join("docs/readme.txt.diffspan.stage.tmp").exists(),
        "cancelled commit must not stage anything"
    );

    // --- Rejection: simulated locked target. ---
    let dir = TempDir::new("locked");
    let scope = dir.path();
    seed_scope(scope);
    let plan = fixture_plan();
    let approval = fixture_approval(&plan);
    let report = commit_single_file(
        scope,
        &plan,
        &approval,
        "commit-scope-fixture",
        &rule_digest(),
        NOW,
        NEW_BYTES,
        &CommitConstraints {
            simulated_locked: true,
            ..default_constraints()
        },
    );
    assert!(!report.committed && !report.verified);
    assert_eq!(report.rejection, Some(CommitRejection::TargetLockedOrBusy));
    assert_eq!(
        fs::read(scope.join("docs/readme.txt")).expect("read target"),
        SOURCE_BYTES
    );

    // --- Rejection: insufficient simulated space. ---
    let dir = TempDir::new("space");
    let scope = dir.path();
    seed_scope(scope);
    let plan = fixture_plan();
    let approval = fixture_approval(&plan);
    let report = commit_single_file(
        scope,
        &plan,
        &approval,
        "commit-scope-fixture",
        &rule_digest(),
        NOW,
        NEW_BYTES,
        &CommitConstraints {
            available_bytes: Some(1),
            ..default_constraints()
        },
    );
    assert!(!report.committed && !report.verified);
    assert_eq!(report.rejection, Some(CommitRejection::InsufficientSpace));
    assert_eq!(
        fs::read(scope.join("docs/readme.txt")).expect("read target"),
        SOURCE_BYTES
    );

    // --- Rejection: read-only target with the check enabled. ---
    let dir = TempDir::new("readonly");
    let scope = dir.path();
    seed_scope(scope);
    let target = scope.join("docs/readme.txt");
    set_readonly(&target, true).expect("set read-only attribute");
    let plan = fixture_plan();
    let approval = fixture_approval(&plan);
    let report = commit_single_file(
        scope,
        &plan,
        &approval,
        "commit-scope-fixture",
        &rule_digest(),
        NOW,
        NEW_BYTES,
        &CommitConstraints {
            read_only_target_check: true,
            ..default_constraints()
        },
    );
    assert!(!report.committed && !report.verified);
    assert_eq!(report.rejection, Some(CommitRejection::ReadOnlyTarget));
    assert_eq!(fs::read(&target).expect("read target"), SOURCE_BYTES);
    // Clear the read-only attribute so cleanup can remove the directory.
    set_readonly(&target, false).expect("clear read-only attribute");
}

/// Recovery classification at every interruption point, driven by real disk
/// state with forged journals.
///
/// Covers: interruption at staging (temp left behind, original bytes intact
/// -> `Uncommitted`, retryable), post-replace before readback
/// (`CommittedPendingVerify`, never re-applied), verified completion
/// (`VerifiedComplete`, and a re-run over the already-committed target is
/// refused by preflight instead of double-applying), an external edit after
/// commit (`NeedsManualReview`, external bytes untouched), and a forged
/// `VerifiedReadback` journal line over mismatching disk bytes
/// (`NeedsManualReview` — the classifier never trusts the journal alone).
#[test]
fn recovery_classifies_all_interrupt_points_without_double_apply_or_clobber() {
    let source_revision = ContentRevision::of_bytes(SOURCE_BYTES);
    let target_revision = ContentRevision::of_bytes(NEW_BYTES);

    let journal_entry = |step: CommitStep, digest: Option<ContentRevision>| CommitJournalEntry {
        step,
        rel_path: "docs/readme.txt".to_string(),
        detail: "recovery fixture".to_string(),
        digest,
    };

    // --- Interruption at staging: temp debris, original bytes intact. ---
    let dir = TempDir::new("recovery-staged");
    let scope = dir.path();
    seed_scope(scope);
    let stage = scope.join("docs/readme.txt.diffspan.stage.tmp");
    fs::write(&stage, NEW_BYTES).expect("write staging debris");
    let report = inspect_interrupted_commit(
        scope,
        "docs/readme.txt",
        &source_revision,
        &target_revision,
        &[
            journal_entry(CommitStep::Preflight, None),
            journal_entry(CommitStep::Staged, Some(target_revision.clone())),
        ],
    );
    assert_eq!(report.verdict, RecoveryVerdict::Uncommitted);
    assert_eq!(report.target_digest, Some(source_revision.clone()));
    assert!(report.stage_temp_present);
    assert!(
        report.safe_to_retry_commit,
        "uncommitted state must be safely retryable"
    );

    // --- Post-replace, before readback: committed but unverified. ---
    let dir = TempDir::new("recovery-pending");
    let scope = dir.path();
    seed_scope(scope);
    fs::write(scope.join("docs/readme.txt"), NEW_BYTES).expect("apply payload");
    let report = inspect_interrupted_commit(
        scope,
        "docs/readme.txt",
        &source_revision,
        &target_revision,
        &[
            journal_entry(CommitStep::Preflight, None),
            journal_entry(CommitStep::Staged, Some(target_revision.clone())),
            journal_entry(CommitStep::Replaced, Some(target_revision.clone())),
        ],
    );
    assert_eq!(report.verdict, RecoveryVerdict::CommittedPendingVerify);
    assert_eq!(report.target_digest, Some(target_revision.clone()));
    assert!(!report.stage_temp_present);
    assert!(
        !report.safe_to_retry_commit,
        "a committed target must never be re-applied"
    );

    // --- Verified complete: journal and disk agree. ---
    let dir = TempDir::new("recovery-verified");
    let scope = dir.path();
    seed_scope(scope);
    fs::write(scope.join("docs/readme.txt"), NEW_BYTES).expect("apply payload");
    let report = inspect_interrupted_commit(
        scope,
        "docs/readme.txt",
        &source_revision,
        &target_revision,
        &[
            journal_entry(CommitStep::Preflight, None),
            journal_entry(CommitStep::Staged, Some(target_revision.clone())),
            journal_entry(CommitStep::Replaced, Some(target_revision.clone())),
            journal_entry(CommitStep::VerifiedReadback, Some(target_revision.clone())),
        ],
    );
    assert_eq!(report.verdict, RecoveryVerdict::VerifiedComplete);
    assert!(!report.safe_to_retry_commit);

    // Re-running the real commit over the already-committed target must be
    // refused (idempotent): preflight sees content drift, nothing is applied.
    let plan = fixture_plan();
    let approval = fixture_approval(&plan);
    let rerun = commit_single_file(
        scope,
        &plan,
        &approval,
        "commit-scope-fixture",
        &rule_digest(),
        NOW,
        NEW_BYTES,
        &default_constraints(),
    );
    assert!(
        !rerun.committed && !rerun.verified,
        "re-running over a committed target must fail closed"
    );
    assert_eq!(
        fs::read(scope.join("docs/readme.txt")).expect("read target"),
        NEW_BYTES,
        "the committed bytes must survive the refused re-run"
    );

    // --- External edit after commit: never clobbered. ---
    let dir = TempDir::new("recovery-external");
    let scope = dir.path();
    seed_scope(scope);
    fs::write(scope.join("docs/readme.txt"), NEW_BYTES).expect("apply payload");
    fs::write(scope.join("docs/readme.txt"), EXTERNAL_EDIT_BYTES).expect("external edit");
    let report = inspect_interrupted_commit(
        scope,
        "docs/readme.txt",
        &source_revision,
        &target_revision,
        &[
            journal_entry(CommitStep::Preflight, None),
            journal_entry(CommitStep::Staged, Some(target_revision.clone())),
            journal_entry(CommitStep::Replaced, Some(target_revision.clone())),
            journal_entry(CommitStep::VerifiedReadback, Some(target_revision.clone())),
        ],
    );
    assert_eq!(report.verdict, RecoveryVerdict::NeedsManualReview);
    assert_eq!(
        report.target_digest,
        Some(ContentRevision::of_bytes(EXTERNAL_EDIT_BYTES))
    );
    assert!(!report.safe_to_retry_commit);
    assert_eq!(
        fs::read(scope.join("docs/readme.txt")).expect("read target"),
        EXTERNAL_EDIT_BYTES,
        "classification must never clobber a subsequent external edit"
    );

    // --- Forged journal: VerifiedReadback claimed over mismatching bytes. ---
    let dir = TempDir::new("recovery-forged");
    let scope = dir.path();
    seed_scope(scope);
    fs::write(scope.join("docs/readme.txt"), EXTERNAL_EDIT_BYTES).expect("foreign bytes");
    let report = inspect_interrupted_commit(
        scope,
        "docs/readme.txt",
        &source_revision,
        &target_revision,
        &[
            journal_entry(CommitStep::Preflight, None),
            journal_entry(CommitStep::Staged, Some(target_revision.clone())),
            journal_entry(CommitStep::Replaced, Some(target_revision.clone())),
            journal_entry(CommitStep::VerifiedReadback, Some(target_revision.clone())),
        ],
    );
    assert_eq!(
        report.verdict,
        RecoveryVerdict::NeedsManualReview,
        "a forged VerifiedReadback line must not override live disk bytes"
    );
    assert!(!report.safe_to_retry_commit);
    assert_eq!(
        fs::read(scope.join("docs/readme.txt")).expect("read target"),
        EXTERNAL_EDIT_BYTES
    );

    // --- Missing target: no target digest, manual review. ---
    let dir = TempDir::new("recovery-missing");
    let scope = dir.path();
    seed_scope(scope);
    fs::remove_file(scope.join("docs/readme.txt")).expect("remove target");
    let report = inspect_interrupted_commit(
        scope,
        "docs/readme.txt",
        &source_revision,
        &target_revision,
        &[journal_entry(CommitStep::Preflight, None)],
    );
    assert_eq!(report.verdict, RecoveryVerdict::NeedsManualReview);
    assert_eq!(report.target_digest, None);
    assert!(!report.safe_to_retry_commit);
}
