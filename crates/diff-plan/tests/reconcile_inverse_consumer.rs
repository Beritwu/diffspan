//! Consumer coverage for the observable step-state reconciliation and the
//! inverse-plan eligibility surface of `diff-plan::reconcile`.
//!
//! The tests exercise the real cross-module call path:
//! `diff-plan/src/reconcile.rs -> diff-plan/src/approval.rs -> diff-core`,
//! building inverse plans through the shared [`build_change_plan`] used by the
//! commit pipeline, and verifying against an on-disk temp fixture that the
//! read-only guarantee holds (disk bytes untouched, `writes_performed == 0`).
//!
//! Scenarios: `consumer_derives_observable_step_states_and_builds_clean_inverse_plan`
//! and `post_edit_locked_missing_or_corrupt_before_image_and_reused_approval_fail_closed`.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_plan::approval::recompute_plan_digest;
use diff_plan::reconcile::{
    build_step_reconcile_report, compute_inverse_plan, derive_step_states, ExecutionLogStep,
    InversePlanRejection, InversePlanRequest, ObservedPathSnapshot, ObservedStepState,
    StepActionKind,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A deterministic, dependency-free temporary directory. The name embeds the
/// process id and nanosecond clock so concurrent runs never collide; dropping
/// the guard removes the directory.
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
            "diff-plan-reconcile-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Write `content` to `path` and return the byte snapshot plus mtime used to
/// prove the read-only guarantee afterwards.
fn seed_fixture(path: &Path, content: &str) -> (Vec<u8>, std::time::SystemTime) {
    fs::write(path, content).expect("write fixture");
    let bytes = fs::read(path).expect("read fixture");
    let mtime = fs::metadata(path)
        .expect("stat fixture")
        .modified()
        .expect("mtime fixture");
    (bytes, mtime)
}

/// Assert the file at `path` is byte-identical to `before` with an unchanged
/// mtime, proving nothing mutated it.
fn assert_untouched(path: &Path, before: &[u8], mtime: std::time::SystemTime) {
    let after = fs::read(path).expect("re-read fixture");
    assert_eq!(after, before, "fixture bytes changed unexpectedly");
    let mtime_after = fs::metadata(path)
        .expect("stat fixture again")
        .modified()
        .expect("mtime fixture again");
    assert_eq!(mtime_after, mtime, "fixture mtime changed unexpectedly");
}

/// A minimal execution-log step used as the base for scenario overrides.
fn base_step(index: usize, target: &str, action: StepActionKind) -> ExecutionLogStep {
    ExecutionLogStep {
        step_index: index,
        target_path: target.to_string(),
        action,
        reported_committed: true,
        reported_verified: true,
        expected_before_rev: Some(ContentRevision::of_bytes(b"before")),
        expected_after_rev: ContentRevision::of_bytes(b"after"),
    }
}

/// Build a full inverse-plan request against a live fixture at `after_bytes`.
fn request_for(temp: &TempDir, after_bytes: &[u8]) -> InversePlanRequest {
    InversePlanRequest {
        inverse_plan_id: "inverse-0001".to_string(),
        original_plan_id: "plan-0001".to_string(),
        original_approval_id: "approval-0001".to_string(),
        attempted_reuse_prior_approval: false,
        target_scope: "repo://consumer-scope".to_string(),
        rel_path: "notes.txt".to_string(),
        expected_committed_after_rev: ContentRevision::of_bytes(after_bytes),
        live_target_path: temp.file("notes.txt"),
        target_locked: false,
        before_image_bytes: Some(b"before".to_vec()),
        expected_before_rev: ContentRevision::of_bytes(b"before"),
        rule_version: "rules-v1".to_string(),
        rule_digest: ContentRevision::of_bytes(b"rules-v1-bytes"),
        expires_at_epoch_secs: 4_000_000_000,
    }
}

/// Consumer scenario: derive every observable step state deterministically,
/// then build a clean inverse plan from a live disk fixture without touching
/// the disk.
#[test]
fn consumer_derives_observable_step_states_and_builds_clean_inverse_plan() {
    // --- Step-state derivation -------------------------------------------
    let rev = |s: &'static [u8]| ContentRevision::of_bytes(s);

    let steps = vec![
        // 0: plain overwrite, fully reported, live bytes match -> verified.
        base_step(0, "a.txt", StepActionKind::OverwriteFile),
        // 1: committed but not verified, live bytes match -> pending receipt.
        ExecutionLogStep {
            reported_verified: false,
            ..base_step(1, "b.txt", StepActionKind::OverwriteFile)
        },
        // 2: undo interrupted: verification reported without a commit.
        ExecutionLogStep {
            reported_committed: false,
            ..base_step(2, "c.txt", StepActionKind::OverwriteFile)
        },
        // 3: step-2 interrupt: committed, live bytes already moved on -> ambiguous.
        ExecutionLogStep {
            expected_after_rev: rev(b"after-3"),
            ..base_step(3, "d.txt", StepActionKind::OverwriteFile)
        },
        // 4: rename with both paths present -> ambiguous dual-path.
        ExecutionLogStep {
            action: StepActionKind::SyntheticRename {
                from_path: "src4.txt".to_string(),
            },
            ..base_step(4, "dst4.txt", StepActionKind::OverwriteFile)
        },
        // 5: rename with both paths absent -> missing content.
        ExecutionLogStep {
            action: StepActionKind::SyntheticRename {
                from_path: "src5.txt".to_string(),
            },
            ..base_step(5, "dst5.txt", StepActionKind::OverwriteFile)
        },
        // 6: rename applied cleanly, source gone, target live -> verified.
        ExecutionLogStep {
            action: StepActionKind::SyntheticRename {
                from_path: "src6.txt".to_string(),
            },
            ..base_step(6, "dst6.txt", StepActionKind::OverwriteFile)
        },
        // 7: synthetic create applied -> verified.
        ExecutionLogStep {
            action: StepActionKind::SyntheticCreate,
            ..base_step(7, "new7.txt", StepActionKind::OverwriteFile)
        },
        // 8: synthetic delete applied: target absent -> pending receipt.
        ExecutionLogStep {
            action: StepActionKind::SyntheticDelete,
            reported_verified: false,
            ..base_step(8, "gone8.txt", StepActionKind::OverwriteFile)
        },
        // 9: identical before/after -> content no-op.
        ExecutionLogStep {
            expected_before_rev: Some(rev(b"noop")),
            expected_after_rev: rev(b"noop"),
            ..base_step(9, "noop9.txt", StepActionKind::OverwriteFile)
        },
        // 10: target side unreadable -> unknown.
        base_step(10, "locked10.txt", StepActionKind::OverwriteFile),
        // 11: nothing reported yet -> not applied.
        ExecutionLogStep {
            reported_committed: false,
            reported_verified: false,
            ..base_step(11, "fresh11.txt", StepActionKind::OverwriteFile)
        },
        // 12: beyond the checked-through boundary -> unchecked tail.
        base_step(12, "tail12.txt", StepActionKind::OverwriteFile),
    ];

    let snapshots = vec![
        ObservedPathSnapshot {
            path: "a.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"after")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "b.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"after")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "c.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"before")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "d.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"drifted")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "src4.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"before")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "dst4.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"after")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "dst6.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"after")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "new7.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"after")),
            read_error: None,
        },
        // gone8.txt intentionally absent from the snapshot table.
        ObservedPathSnapshot {
            path: "locked10.txt".to_string(),
            readable: false,
            present: false,
            live_rev: None,
            read_error: Some("permission denied".to_string()),
        },
        ObservedPathSnapshot {
            path: "fresh11.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"before")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "tail12.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"after")),
            read_error: None,
        },
    ];

    let summaries = derive_step_states(&steps, &snapshots, Some(11));
    let states: Vec<ObservedStepState> = summaries.iter().map(|s| s.state).collect();
    assert_eq!(
        states,
        vec![
            ObservedStepState::VerifiedApplied,              // 0
            ObservedStepState::AppliedPendingReceipt,        // 1
            ObservedStepState::UndoInterrupted,              // 2
            ObservedStepState::PartialMidSequence,           // 3
            ObservedStepState::DualPathBothPresentAmbiguous, // 4
            ObservedStepState::DualPathBothMissing,          // 5
            ObservedStepState::VerifiedApplied,              // 6
            ObservedStepState::VerifiedApplied,              // 7
            ObservedStepState::AppliedPendingReceipt,        // 8 (delete: absent target)
            ObservedStepState::IdenticalBeforeAfterNoOp,     // 9
            ObservedStepState::UnreadableSideUnknown,        // 10
            ObservedStepState::NotYetApplied,                // 11
            ObservedStepState::UncheckedTailUnknown,         // 12
        ],
        "step-state derivation diverged from the observable contract"
    );

    // Partial completion is never reported as complete overall.
    let report = build_step_reconcile_report(&summaries);
    assert!(
        !report.complete,
        "a run with pending, ambiguous or unchecked steps must never be complete"
    );

    // Determinism: repeated calls return identical output.
    let again = derive_step_states(&steps, &snapshots, Some(11));
    assert_eq!(
        summaries, again,
        "derivation is not deterministic across calls"
    );

    // Reconciliation never authorizes an automatic retry, in any state.
    assert!(
        summaries.iter().all(|s| !s.safe_auto_retry),
        "safe_auto_retry must always be false"
    );

    // A clean tail (nothing unchecked) with every step verified or a no-op is
    // the only shape reported complete overall.
    let clean_steps = vec![
        base_step(0, "a.txt", StepActionKind::OverwriteFile),
        ExecutionLogStep {
            expected_before_rev: Some(rev(b"noop")),
            expected_after_rev: rev(b"noop"),
            ..base_step(1, "noop9.txt", StepActionKind::OverwriteFile)
        },
    ];
    let clean_snapshots = vec![
        ObservedPathSnapshot {
            path: "a.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"after")),
            read_error: None,
        },
        ObservedPathSnapshot {
            path: "noop9.txt".to_string(),
            readable: true,
            present: true,
            live_rev: Some(rev(b"noop")),
            read_error: None,
        },
    ];
    let clean_summaries = derive_step_states(&clean_steps, &clean_snapshots, None);
    let clean_report = build_step_reconcile_report(&clean_summaries);
    assert!(
        clean_report.complete,
        "an all-verified (or no-op) run must be complete overall"
    );
    assert!(
        clean_summaries.iter().all(|s| !s.safe_auto_retry),
        "safe_auto_retry must always be false"
    );

    // --- Clean inverse plan from a live fixture ---------------------------
    let temp = TempDir::new("clean-inverse");
    let (live_before, mtime_before) = seed_fixture(&temp.file("notes.txt"), "after");
    let mut request = request_for(&temp, &live_before);
    request.before_image_bytes = Some(b"before".to_vec());
    request.expected_before_rev = ContentRevision::of_bytes(b"before");

    let outcome = compute_inverse_plan(&request);
    assert!(outcome.reversible, "clean fixture must be reversible");
    assert!(outcome.rejection.is_none());
    assert!(
        outcome.requires_fresh_approval,
        "an inverse always requires a fresh approval"
    );
    assert_eq!(
        outcome.writes_performed, 0,
        "building an inverse plan must never write"
    );
    let plan = outcome.inverse_plan.expect("inverse plan present");
    assert_eq!(plan.plan_id, request.inverse_plan_id);
    assert_eq!(plan.target_scope, request.target_scope);
    assert_eq!(plan.rule_digest, request.rule_digest);
    assert_eq!(plan.targets.len(), 1);
    let target = &plan.targets[0];
    // The inverse swaps source and target relative to the original commit.
    assert_eq!(
        target.expected_source_revision,
        request.expected_committed_after_rev
    );
    assert_eq!(target.expected_target_revision, request.expected_before_rev);
    assert_eq!(
        target.patch_bytes_digest,
        ContentRevision::of_bytes(b"before")
    );
    assert_eq!(target.net_byte_delta, 1); // "before" (6 bytes) - "after" (5 bytes) = +1
                                          // The built plan is self-consistent: the digest recomputed from its own
                                          // fields matches the stored digest (approval.rs contract).
    assert_eq!(plan.plan_digest, recompute_plan_digest(&plan));
    assert!(plan.conflicts.is_empty());
    assert!(!plan.revoked);

    // The read-only guarantee: fixture bytes and mtime are untouched.
    assert_untouched(&temp.file("notes.txt"), &live_before, mtime_before);
}

/// Failure scenario: every rejection path fails closed with no plan, no
/// writes, and untouched disk bytes.
#[test]
fn post_edit_locked_missing_or_corrupt_before_image_and_reused_approval_fail_closed() {
    let temp = TempDir::new("rejections");
    let (live_bytes, mtime) = seed_fixture(&temp.file("notes.txt"), "after");

    // Base request: everything valid except what each scenario overrides.
    let base = || request_for(&temp, &live_bytes);

    let scenarios: Vec<(&str, InversePlanRequest, InversePlanRejection)> = vec![
        (
            "post-commit external edit",
            {
                let mut req = base();
                // Something else rewrote the target after the commit.
                req.expected_committed_after_rev = ContentRevision::of_bytes(b"someone-else");
                req
            },
            InversePlanRejection::PostCommitExternalEdit,
        ),
        (
            "target locked",
            {
                let mut req = base();
                req.target_locked = true;
                req
            },
            InversePlanRejection::TargetLockedOrBusy,
        ),
        (
            "missing before image",
            {
                let mut req = base();
                req.before_image_bytes = None;
                req
            },
            InversePlanRejection::MissingBeforeImage,
        ),
        (
            "corrupt before image",
            {
                let mut req = base();
                req.before_image_bytes = Some(b"tampered".to_vec());
                req
            },
            InversePlanRejection::CorruptBeforeImage,
        ),
        (
            "prior approval reuse",
            {
                let mut req = base();
                req.attempted_reuse_prior_approval = true;
                req
            },
            InversePlanRejection::PriorApprovalNotReusable,
        ),
    ];

    for (label, request, expected) in scenarios {
        let outcome = compute_inverse_plan(&request);
        assert!(
            !outcome.reversible,
            "[{label}] must fail closed, got reversible = true"
        );
        assert!(
            outcome.inverse_plan.is_none(),
            "[{label}] must not produce a plan"
        );
        assert_eq!(
            outcome.rejection.as_ref(),
            Some(&expected),
            "[{label}] produced the wrong rejection"
        );
        assert!(
            outcome.requires_fresh_approval,
            "[{label}] must still require a fresh approval"
        );
        assert_eq!(
            outcome.writes_performed, 0,
            "[{label}] must never write to the disk"
        );
    }

    // The disk was never touched by any rejection path.
    assert_untouched(&temp.file("notes.txt"), &live_bytes, mtime);
}
