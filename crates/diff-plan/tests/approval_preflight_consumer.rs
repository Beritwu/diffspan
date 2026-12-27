//! Integration tests for the plan-approval and preflight consumer surface.
//!
//! These tests exercise the real cross-module call path
//! `diff-plan/src/approval.rs -> diff-plan/src/preflight.rs` against real
//! files in a unique `std::env::temp_dir()` subdirectory: plans are built
//! deterministically, host approvals are issued through the real binding
//! helper, and `verify_preflight` is run against live disk state. The
//! contract under test is fail-closed behavior: every mutated plan, swapped
//! binding, expired window, revoked approval, same-length rewrite on disk
//! and path escape is rejected, and the disk never changes
//! (`disk_mutated == false` and input bytes identical after every check).
//!
//! Scenarios: `consumer_binds_plan_approval_and_preflight_passes_valid_target`
//! and
//! `swapped_target_patch_mutation_same_len_rewrite_symlink_and_revoked_approval_fail_closed`.

#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_plan::approval::{
    build_change_plan, issue_host_approval, recompute_plan_digest, validate_plan_approval,
    ApprovalBindingError, ChangePlan, PlanApproval, PlanTargetEntry,
};
use diff_plan::preflight::{verify_preflight, PreflightFailureReason};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink as symlink_file;
#[cfg(windows)]
use std::os::windows::fs::symlink_file;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Fixture content for the primary target file.
const VALID_CONTENT: &[u8] = b"alpha\nbeta\n";

/// Fixture content for the secondary target file.
const SECOND_CONTENT: &[u8] = b"fn main() {}\n";

/// Content revision of the fixture rule set.
fn rule_digest() -> ContentRevision {
    ContentRevision::of_bytes(b"rule-fixture")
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
            "diff-plan-approval-preflight-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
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

/// Build one canonical target entry for `rel_path` carrying the exact
/// content revision of `bytes` and a deterministic patch bytes digest.
fn target_entry(rel_path: &str, bytes: &[u8]) -> PlanTargetEntry {
    PlanTargetEntry {
        rel_path: rel_path.to_string(),
        expected_source_revision: ContentRevision::of_bytes(bytes),
        expected_target_revision: ContentRevision::of_bytes(b"patched\n"),
        patch_bytes_digest: ContentRevision::of_bytes(format!("patch-for:{rel_path}").as_bytes()),
        net_byte_delta: 0,
    }
}

/// Build the deterministic fixture plan over the two fixture targets.
fn fixture_plan() -> ChangePlan {
    build_change_plan(
        "plan-fixture",
        "scope-fixture",
        "rule-v1",
        rule_digest(),
        vec![
            target_entry("docs_readme.txt", VALID_CONTENT),
            target_entry("src_main.rs", SECOND_CONTENT),
        ],
        Vec::new(),
        4_000_000_000,
    )
}

/// Issue the fixture approval for `plan` at the fixture issue time.
fn fixture_approval(plan: &ChangePlan) -> PlanApproval {
    issue_host_approval("approval-fixture", plan, "host-signer-fixture", 1_000)
        .expect("fixture plan is approvable")
}

/// Assert that validating `plan` against `approval` fails with `expected`.
fn assert_binding_rejected(
    plan: &ChangePlan,
    approval: &PlanApproval,
    active_scope: &str,
    active_rule: &ContentRevision,
    now: u64,
    expected: ApprovalBindingError,
) {
    let error = validate_plan_approval(plan, approval, active_scope, active_rule, now)
        .expect_err("expected binding rejection");
    assert_eq!(error, expected);
}

/// Assert that preflight fails with the exact rejection reason, never
/// mutates the disk, and leaves `path` holding exactly `expected_bytes`.
fn assert_preflight_rejected(
    scope_root: &Path,
    plan: &ChangePlan,
    approval: &PlanApproval,
    expected: PreflightFailureReason,
    path: &Path,
    expected_bytes: &[u8],
) {
    let outcome = verify_preflight(
        scope_root,
        plan,
        approval,
        "scope-fixture",
        &rule_digest(),
        NOW,
    );
    assert!(!outcome.ready_to_commit, "expected fail-closed rejection");
    assert!(!outcome.disk_mutated, "preflight must never mutate disk");
    assert_eq!(outcome.rejection, Some(expected));
    assert_eq!(
        fs::read(path).expect("input file still readable"),
        expected_bytes,
        "preflight rejection must leave the input bytes untouched"
    );
}

/// Positive path: a deterministically built plan binds to a host approval,
/// `verify_preflight` passes against real target files, and the disk is
/// provably untouched.
#[test]
fn consumer_binds_plan_approval_and_preflight_passes_valid_target() {
    let temp = TempDir::new("pass");
    let scope_root = temp.path().to_path_buf();
    fs::write(temp.file("docs_readme.txt"), VALID_CONTENT).expect("write fixture file");
    fs::write(temp.file("src_main.rs"), SECOND_CONTENT).expect("write fixture file");

    // Building the same logical plan twice must yield identical structs and
    // identical serializations.
    let plan1 = fixture_plan();
    let plan2 = fixture_plan();
    assert_eq!(plan1, plan2, "repeat preview output must be identical");
    assert_eq!(
        serde_json::to_string(&plan1).expect("serialize plan"),
        serde_json::to_string(&plan2).expect("serialize plan"),
        "repeat preview output must be byte-identical"
    );
    assert_eq!(plan1.plan_digest, recompute_plan_digest(&plan1));

    // Bind a host approval and validate it.
    let approval = fixture_approval(&plan1);
    validate_plan_approval(&plan1, &approval, "scope-fixture", &rule_digest(), NOW)
        .expect("valid binding must pass");

    let digest_before = ContentRevision::of_bytes(
        &fs::read(temp.file("docs_readme.txt")).expect("read before preflight"),
    );

    let outcome = verify_preflight(
        &scope_root,
        &plan1,
        &approval,
        "scope-fixture",
        &rule_digest(),
        NOW,
    );
    assert!(outcome.ready_to_commit, "preflight must pass: {outcome:?}");
    assert!(!outcome.disk_mutated, "preflight must never mutate disk");
    assert_eq!(outcome.rejection, None);
    assert_eq!(outcome.checks.len(), 2);
    for check in &outcome.checks {
        assert!(check.verified, "target check must pass: {check:?}");
        assert_eq!(check.rejection, None);
    }

    let digest_after = ContentRevision::of_bytes(
        &fs::read(temp.file("docs_readme.txt")).expect("read after preflight"),
    );
    assert_eq!(
        digest_before, digest_after,
        "disk file digest must be unchanged by preflight"
    );
}

/// Negative path: every swapped binding, mutated plan, expired window,
/// revoked approval, same-length rewrite on disk and path escape fails
/// closed, with `disk_mutated == false` and unchanged input bytes after
/// each check.
#[test]
fn swapped_target_patch_mutation_same_len_rewrite_symlink_and_revoked_approval_fail_closed() {
    let temp = TempDir::new("fail");
    let scope_root = temp.path().to_path_buf();
    fs::write(temp.file("docs_readme.txt"), VALID_CONTENT).expect("write fixture file");
    fs::write(temp.file("src_main.rs"), SECOND_CONTENT).expect("write fixture file");

    let plan = fixture_plan();
    let approval = fixture_approval(&plan);

    // (a) Same path and same net byte delta (+0), but the patch bytes digest
    // changed: the stored plan digest no longer matches the recomputed one,
    // so the original approval is rejected.
    let mut mutated_plan = plan.clone();
    mutated_plan.targets[0].patch_bytes_digest =
        ContentRevision::of_bytes(b"different-patch-bytes");
    assert_binding_rejected(
        &mutated_plan,
        &approval,
        "scope-fixture",
        &rule_digest(),
        NOW,
        ApprovalBindingError::PlanDigestMismatch,
    );
    assert_preflight_rejected(
        &scope_root,
        &mutated_plan,
        &approval,
        PreflightFailureReason::Binding(ApprovalBindingError::PlanDigestMismatch),
        &temp.file("docs_readme.txt"),
        VALID_CONTENT,
    );

    // (b) Swapped rule digest on the active side.
    assert_binding_rejected(
        &plan,
        &approval,
        "scope-fixture",
        &ContentRevision::of_bytes(b"swapped-rule"),
        NOW,
        ApprovalBindingError::RuleDigestMismatch,
    );
    let swapped_rule_outcome = verify_preflight(
        &scope_root,
        &plan,
        &approval,
        "scope-fixture",
        &ContentRevision::of_bytes(b"swapped-rule"),
        NOW,
    );
    assert!(!swapped_rule_outcome.ready_to_commit);
    assert!(!swapped_rule_outcome.disk_mutated);
    assert_eq!(
        swapped_rule_outcome.rejection,
        Some(PreflightFailureReason::Binding(
            ApprovalBindingError::RuleDigestMismatch
        ))
    );
    assert_eq!(
        fs::read(temp.file("docs_readme.txt")).expect("input file still readable"),
        VALID_CONTENT
    );

    // (c) Swapped target scope on the active side, a mutated plan scope, and
    // a mutated target rel_path.
    assert_binding_rejected(
        &plan,
        &approval,
        "swapped-scope",
        &rule_digest(),
        NOW,
        ApprovalBindingError::TargetScopeMismatch,
    );
    let mut scope_mutated = plan.clone();
    scope_mutated.target_scope = "swapped-scope".to_string();
    assert_binding_rejected(
        &scope_mutated,
        &approval,
        "swapped-scope",
        &rule_digest(),
        NOW,
        ApprovalBindingError::PlanDigestMismatch,
    );
    let mut path_mutated = plan.clone();
    path_mutated.targets[0].rel_path = "docs/swapped.txt".to_string();
    assert_binding_rejected(
        &path_mutated,
        &approval,
        "scope-fixture",
        &rule_digest(),
        NOW,
        ApprovalBindingError::PlanDigestMismatch,
    );
    assert_preflight_rejected(
        &scope_root,
        &path_mutated,
        &approval,
        PreflightFailureReason::Binding(ApprovalBindingError::PlanDigestMismatch),
        &temp.file("docs_readme.txt"),
        VALID_CONTENT,
    );

    // (d) Expired timestamps and revoked approval / plan.
    let expired_plan = build_change_plan(
        plan.plan_id.as_str(),
        plan.target_scope.as_str(),
        plan.rule_version.as_str(),
        plan.rule_digest.clone(),
        plan.targets.clone(),
        Vec::new(),
        1_500,
    );
    let expired_approval = fixture_approval(&expired_plan);
    assert_binding_rejected(
        &expired_plan,
        &expired_approval,
        "scope-fixture",
        &rule_digest(),
        1_500,
        ApprovalBindingError::ApprovalExpired,
    );

    let mut revoked_approval = approval.clone();
    revoked_approval.revoked = true;
    assert_binding_rejected(
        &plan,
        &revoked_approval,
        "scope-fixture",
        &rule_digest(),
        NOW,
        ApprovalBindingError::ApprovalRevoked,
    );

    let mut revoked_plan = plan.clone();
    revoked_plan.revoked = true;
    assert_binding_rejected(
        &revoked_plan,
        &approval,
        "scope-fixture",
        &rule_digest(),
        NOW,
        ApprovalBindingError::PlanRevoked,
    );
    assert_preflight_rejected(
        &scope_root,
        &revoked_plan,
        &approval,
        PreflightFailureReason::Binding(ApprovalBindingError::PlanRevoked),
        &temp.file("docs_readme.txt"),
        VALID_CONTENT,
    );

    // (e) Same-length rewrite on disk: "hello" -> "world" keeps the length
    // and, with the original mtime restored below, even the modification
    // time, while the content revision diverges.
    let rewrite_dir = TempDir::new("rewrite");
    let rewrite_root = rewrite_dir.path().to_path_buf();
    let rewrite_file = rewrite_dir.file("greeting.txt");
    fs::write(&rewrite_file, b"hello").expect("write original bytes");
    let original = fs::metadata(&rewrite_file).expect("stat original");
    let rewrite_plan = build_change_plan(
        "plan-rewrite",
        "scope-rewrite",
        "rule-v1",
        ContentRevision::of_bytes(b"rule-rewrite"),
        vec![target_entry("greeting.txt", b"hello")],
        Vec::new(),
        4_000_000_000,
    );
    let rewrite_approval =
        issue_host_approval("approval-rewrite", &rewrite_plan, "host-signer", 1_000)
            .expect("rewrite plan is approvable");
    fs::write(&rewrite_file, b"world").expect("rewrite with same length");
    if let (Ok(accessed), Ok(modified)) = (original.accessed(), original.modified()) {
        let _ = fs::File::open(&rewrite_file).and_then(|file| {
            file.set_times(
                fs::FileTimes::new()
                    .set_accessed(accessed)
                    .set_modified(modified),
            )
        });
    }
    let outcome = verify_preflight(
        &rewrite_root,
        &rewrite_plan,
        &rewrite_approval,
        "scope-rewrite",
        &ContentRevision::of_bytes(b"rule-rewrite"),
        2_000_000_000,
    );
    assert!(
        !outcome.ready_to_commit,
        "same-length rewrite must fail closed"
    );
    assert!(!outcome.disk_mutated);
    assert_eq!(
        outcome.rejection,
        Some(PreflightFailureReason::ContentRevisionDrift)
    );
    assert_eq!(
        fs::read(&rewrite_file).expect("read rewritten file"),
        b"world"
    );

    // (f) Path escape: "../outside.txt" is rejected unconditionally; a
    // symlink escape is rejected when the OS allows creating one, and
    // gracefully skipped on Windows without the symlink privilege.
    let escape = build_change_plan(
        plan.plan_id.as_str(),
        plan.target_scope.as_str(),
        plan.rule_version.as_str(),
        plan.rule_digest.clone(),
        vec![target_entry("../outside.txt", VALID_CONTENT)],
        Vec::new(),
        plan.expires_at_epoch_secs,
    );
    let escape_approval = fixture_approval(&escape);
    assert_preflight_rejected(
        &scope_root,
        &escape,
        &escape_approval,
        PreflightFailureReason::OutsideScopeRoot,
        &temp.file("docs_readme.txt"),
        VALID_CONTENT,
    );

    let symlink_path = temp.file("link_readme.txt");
    if symlink_file(temp.file("docs_readme.txt"), &symlink_path).is_ok() {
        let symlink_plan = build_change_plan(
            plan.plan_id.as_str(),
            plan.target_scope.as_str(),
            plan.rule_version.as_str(),
            plan.rule_digest.clone(),
            vec![target_entry("link_readme.txt", VALID_CONTENT)],
            Vec::new(),
            plan.expires_at_epoch_secs,
        );
        let symlink_approval = fixture_approval(&symlink_plan);
        assert_preflight_rejected(
            &scope_root,
            &symlink_plan,
            &symlink_approval,
            PreflightFailureReason::SymlinkOrAliasNotAllowed,
            &temp.file("docs_readme.txt"),
            VALID_CONTENT,
        );
    } else {
        // Windows without the symlink privilege: the OS refused to create
        // the link, so the symlink branch is gracefully skipped. The
        // unconditional ".." traversal check above still ran.
    }
}
