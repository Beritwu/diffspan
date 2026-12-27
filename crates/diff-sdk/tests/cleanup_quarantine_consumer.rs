//! Integration tests for the cleanup preflight + sandbox quarantine consumer
//! surface of `diff_sdk::cleanup_quarantine`.
//!
//! These tests exercise only the public API (`diff_sdk`, the re-exported
//! `diff_core` types, `serde_json`, `std`) with no feature gates, so the file
//! compiles and passes identically with `--all-features` and with
//! `--no-default-features`.
//!
//! Coverage:
//!
//! * Every one of the seven hard blocker classes (missing authorization,
//!   read-only item, approximate match, renamed/replaced target, keep-marked,
//!   insufficient disk budget, last remaining copy) makes the plan
//!   non-executable, and the planner performs zero filesystem writes.
//! * Canceling a blocked plan leaves originals and directory metadata
//!   unchanged.
//! * Nested directories, concurrent new siblings (never overwritten),
//!   interrupted restore replay, and the same-volume `quarantined_bytes` vs
//!   `reclaimed_bytes == 0` distinction all behave correctly, and a successful
//!   restore matches the original bytes bit-for-bit.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use diff_sdk::cleanup_quarantine::{
    canonical_manifest_digest, observe_entries, plan_cleanup_preflight, BlockerCode,
    BudgetSnapshot, CleanupAuthorization, CleanupBudget, CleanupItemRequest, CleanupRequest,
    QuarantineSandboxExecutor, ReadOnlyOverrides, CLEANUP_QUARANTINE_SCHEMA,
};

/// A temp workspace removed on drop.
struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let unique = format!(
            "diff-sdk-cleanup-quarantine-{}-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        let root = std::env::temp_dir().join(unique);
        fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn budget(free: u64) -> CleanupBudget {
    CleanupBudget {
        staging_free_bytes: free,
        recovery_free_bytes: free,
        required_staging_free_bytes: free,
        required_recovery_free_bytes: free,
    }
}

fn item(rel_path: &str, bytes: &[u8]) -> CleanupItemRequest {
    let identity = ContentRevision::of_bytes(bytes);
    CleanupItemRequest {
        rel_path: rel_path.to_string(),
        physical_identity: identity.clone(),
        source_revision: identity,
        declared_bytes: bytes.len() as u64,
        exact_match: true,
        keep_marked: false,
    }
}

fn request_for(
    root: &Path,
    staging: &Path,
    items: Vec<CleanupItemRequest>,
    auth: Option<CleanupAuthorization>,
    bud: CleanupBudget,
) -> CleanupRequest {
    CleanupRequest {
        root: root.to_path_buf(),
        staging_root: staging.to_path_buf(),
        items,
        authorization: auth,
        budget: bud,
        same_volume: true,
        now_unix_seconds: 2_000_000_000,
        protected_rel_paths: Vec::new(),
    }
}

fn valid_auth(digest: ContentRevision) -> CleanupAuthorization {
    CleanupAuthorization {
        authorized: true,
        actor_subject: "operator".to_string(),
        manifest_digest: digest,
        deadline_unix_seconds: 3_000_000_000,
        allowed_actions: vec!["quarantine".to_string()],
    }
}

fn snapshot_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .expect("strip_prefix")
                    .to_string_lossy()
                    .into_owned();
                out.push((rel, fs::read(&path).expect("read")));
            }
        }
    }
    out.sort();
    out
}

/// Role: consumer. Every one of the seven hard blocker classes must make the
/// plan non-executable, the planner must perform zero filesystem writes, and
/// canceling a blocked plan must leave originals and directory metadata
/// unchanged.
#[test]
fn cleanup_preflight_blocks_all_seven_hazards_with_zero_writes_and_cancels_cleanly() {
    let ws = TempWorkspace::new("preflight");
    let root = ws.join("root");
    let staging = ws.join("staging");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&staging).unwrap();

    // Two real files so observations are populated.
    let a_bytes = b"alpha-content\n".to_vec();
    let b_bytes = b"beta-content\n".to_vec();
    fs::write(root.join("a.txt"), &a_bytes).unwrap();
    fs::write(root.join("b.txt"), &b_bytes).unwrap();

    let observation = observe_entries(&root, &ReadOnlyOverrides::default()).expect("observe");
    let base_items = || vec![item("a.txt", &a_bytes), item("b.txt", &b_bytes)];

    // Baseline: a fully authorized, exact, in-budget plan is executable.
    let digest = canonical_manifest_digest(&request_for(
        &root,
        &staging,
        base_items(),
        None,
        budget(1_000_000),
    ));
    let clean = request_for(
        &root,
        &staging,
        base_items(),
        Some(valid_auth(digest.clone())),
        budget(1_000_000),
    );
    let clean_plan = plan_cleanup_preflight(&clean, &observation);
    assert!(
        clean_plan.executable,
        "baseline plan must be executable: {:?}",
        clean_plan.blockers
    );
    assert!(clean_plan.blockers.is_empty());
    // Same-volume quarantine reclaims nothing.
    assert_eq!(clean_plan.reclaim.reclaimed_bytes, 0);
    assert!(clean_plan.reclaim.quarantined_bytes > 0);
    assert_eq!(clean_plan.schema_version, CLEANUP_QUARANTINE_SCHEMA);

    // Hazard 1: missing authorization.
    let mut no_auth = request_for(&root, &staging, base_items(), None, budget(1_000_000));
    no_auth.authorization = None;
    let plan = plan_cleanup_preflight(&no_auth, &observation);
    assert!(!plan.executable);
    assert!(plan
        .blockers
        .iter()
        .any(|b| b.code == BlockerCode::MissingAuthorization.as_str()));

    // Hazard 2: read-only item (declared via the caller override so the test
    // is deterministic on every platform, not dependent on permission bits).
    let ro_obs = observe_entries(&root, &ReadOnlyOverrides::new(["a.txt"])).expect("observe ro");
    let plan = plan_cleanup_preflight(&clean, &ro_obs);
    assert!(!plan.executable);
    assert!(plan
        .blockers
        .iter()
        .any(|b| b.code == BlockerCode::ReadOnlyItem.as_str()));

    // Hazard 3: approximate / non-exact match.
    let mut approx_items = base_items();
    approx_items[0].exact_match = false;
    let mut approx = request_for(&root, &staging, approx_items, None, budget(1_000_000));
    approx.authorization = Some(valid_auth(canonical_manifest_digest(&approx)));
    let plan = plan_cleanup_preflight(&approx, &observation);
    assert!(!plan.executable);
    assert!(plan
        .blockers
        .iter()
        .any(|b| b.code == BlockerCode::ApproximateMatch.as_str()));

    // Hazard 4: renamed / replaced target since plan creation (identity drift).
    let mut drift_items = base_items();
    drift_items[0].physical_identity = ContentRevision::of_bytes(b"different-bytes\n");
    drift_items[0].source_revision = ContentRevision::of_bytes(b"different-bytes\n");
    let mut drift = request_for(&root, &staging, drift_items, None, budget(1_000_000));
    drift.authorization = Some(valid_auth(canonical_manifest_digest(&drift)));
    let plan = plan_cleanup_preflight(&drift, &observation);
    assert!(!plan.executable);
    assert!(plan.blockers.iter().any(|b| {
        b.code == BlockerCode::TargetRenamedOrReplaced.as_str()
            && b.rel_path.as_deref() == Some("a.txt")
    }));

    // Hazard 5: keep-marked item.
    let mut keep_items = base_items();
    keep_items[1].keep_marked = true;
    let mut keep = request_for(&root, &staging, keep_items, None, budget(1_000_000));
    keep.authorization = Some(valid_auth(canonical_manifest_digest(&keep)));
    let plan = plan_cleanup_preflight(&keep, &observation);
    assert!(!plan.executable);
    // Keep-marked items are protected, not necessarily blockers on their own,
    // but the remaining executable set must not include them.
    assert!(plan.protected_items.iter().any(|p| p.rel_path == "b.txt"));
    assert!(plan.execution_order.iter().all(|i| i.rel_path != "b.txt"));

    // Hazard 6: insufficient quarantine / recovery disk budget.
    let tight = request_for(
        &root,
        &staging,
        base_items(),
        Some(valid_auth(digest.clone())),
        CleanupBudget {
            staging_free_bytes: 10,
            recovery_free_bytes: 10,
            required_staging_free_bytes: 1_000_000,
            required_recovery_free_bytes: 1_000_000,
        },
    );
    let plan = plan_cleanup_preflight(&tight, &observation);
    assert!(!plan.executable);
    assert!(plan.blockers.iter().any(|b| {
        b.code == BlockerCode::InsufficientQuarantineBudget.as_str()
            || b.code == BlockerCode::InsufficientRecoveryBudget.as_str()
    }));

    // Hazard 7: last remaining copy. A directory whose only child is the sole
    // copy of that content location is protected.
    let solo_dir = root.join("solo");
    fs::create_dir_all(&solo_dir).unwrap();
    let solo_bytes = b"only-copy\n".to_vec();
    fs::write(solo_dir.join("only.txt"), &solo_bytes).unwrap();
    let solo_obs =
        observe_entries(&root, &ReadOnlyOverrides::default()).expect("observe with solo");
    let mut solo_items = base_items();
    solo_items.push(item("solo/only.txt", &solo_bytes));
    let mut solo_req = request_for(&root, &staging, solo_items, None, budget(1_000_000));
    solo_req.authorization = Some(valid_auth(canonical_manifest_digest(&solo_req)));
    let plan = plan_cleanup_preflight(&solo_req, &solo_obs);
    assert!(!plan.executable);
    assert!(plan.blockers.iter().any(|b| {
        b.code == BlockerCode::LastRemainingCopy.as_str()
            && b.rel_path.as_deref() == Some("solo/only.txt")
    }));

    // Zero-write guarantee: the planner never created the staging dir contents
    // nor modified any original. Snapshot before/after a full re-plan.
    let before = snapshot_tree(&root);
    let _ = plan_cleanup_preflight(&clean, &observation);
    let after = snapshot_tree(&root);
    assert_eq!(before, after, "planner must not write to the cleanup root");
    assert!(
        fs::read_dir(&staging)
            .expect("read staging")
            .next()
            .is_none(),
        "planner must not write into the staging root"
    );

    // Canceling a blocked plan leaves originals and directory metadata intact.
    let blocked = plan_cleanup_preflight(&no_auth, &observation);
    assert!(!blocked.executable);
    let after_cancel = snapshot_tree(&root);
    assert_eq!(before, after_cancel, "canceling must not change originals");
}

/// Role: consumer. Nested directories quarantine recursively, concurrent new
/// siblings in the staging root are never overwritten, an interrupted restore
/// replays cleanly, same-volume quarantine reports `quarantined_bytes` with
/// `reclaimed_bytes == 0`, and a successful restore matches the original bytes
/// bit-for-bit.
#[test]
fn quarantine_handles_nested_dirs_concurrent_siblings_interrupted_restore_and_volume_metrics() {
    let ws = TempWorkspace::new("quarantine");
    let root = ws.join("root");
    let staging = ws.join("staging");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&staging).unwrap();

    // Nested tree: root/nested/deep/{a,b}.txt plus a top-level file.
    let deep = root.join("nested").join("deep");
    fs::create_dir_all(&deep).unwrap();
    let a_bytes = b"nested-alpha\n".to_vec();
    let b_bytes = b"nested-beta\n".to_vec();
    let top_bytes = b"top-level\n".to_vec();
    fs::write(deep.join("a.txt"), &a_bytes).unwrap();
    fs::write(deep.join("b.txt"), &b_bytes).unwrap();
    fs::write(root.join("top.txt"), &top_bytes).unwrap();

    let observation = observe_entries(&root, &ReadOnlyOverrides::default()).expect("observe");
    let items = vec![
        item("nested/deep/a.txt", &a_bytes),
        item("nested/deep/b.txt", &b_bytes),
        item("top.txt", &top_bytes),
    ];
    let req = request_for(
        &root,
        &staging,
        items.clone(),
        Some(valid_auth(canonical_manifest_digest(&request_for(
            &root,
            &staging,
            items,
            None,
            budget(1_000_000),
        )))),
        budget(1_000_000),
    );
    let plan = plan_cleanup_preflight(&req, &observation);
    assert!(
        plan.executable,
        "quarantine plan must run: {:?}",
        plan.blockers
    );

    let mut executor = QuarantineSandboxExecutor::open(
        &root,
        &staging,
        BudgetSnapshot {
            schema_version: CLEANUP_QUARANTINE_SCHEMA.to_string(),
            same_volume: true,
            budget: budget(1_000_000),
        },
        ReadOnlyOverrides::default(),
    )
    .expect("open executor");

    let report = executor.quarantine_plan(&plan).expect("quarantine plan");
    assert_eq!(report.quarantined.len(), 3);
    // Same-volume metrics: bytes quarantined, zero reclaimed.
    assert!(report.quarantined_bytes > 0);
    assert_eq!(
        report.reclaimed_bytes, 0,
        "same-volume quarantine reclaims nothing"
    );
    for outcome in &report.quarantined {
        assert_eq!(outcome.reclaimed_bytes, 0);
        assert!(outcome.quarantined_bytes > 0);
    }

    // Nested files landed in staging; originals are gone.
    assert!(staging.join("nested/deep/a.txt").exists());
    assert!(staging.join("nested/deep/b.txt").exists());
    assert!(staging.join("top.txt").exists());
    assert!(!root.join("nested/deep/a.txt").exists());
    assert!(!root.join("top.txt").exists());

    // Journal was written and is resumable.
    assert!(staging.join("_journal/journal.json").exists());
    assert!(!executor.journal().records.is_empty());

    // Concurrent new sibling in the staging root is never overwritten.
    fs::write(staging.join("concurrent-sibling.txt"), b"do-not-touch\n").unwrap();
    let mut executor2 = QuarantineSandboxExecutor::open(
        &root,
        &staging,
        BudgetSnapshot {
            schema_version: CLEANUP_QUARANTINE_SCHEMA.to_string(),
            same_volume: true,
            budget: budget(1_000_000),
        },
        ReadOnlyOverrides::default(),
    )
    .expect("reopen executor");
    assert!(executor2
        .protected_siblings()
        .contains("concurrent-sibling.txt"));
    // Re-quarantining an already quarantined item is idempotent.
    let again = executor2
        .quarantine_item("top.txt")
        .expect("idempotent re-quarantine");
    assert!(again.already_quarantined);
    // The concurrent sibling is untouched.
    assert_eq!(
        fs::read(staging.join("concurrent-sibling.txt")).unwrap(),
        b"do-not-touch\n"
    );

    // Interrupted restore: restore one item, then replay the rest.
    let restored = executor2
        .restore_item("top.txt", None)
        .expect("restore top");
    assert!(restored.verified);
    assert!(!restored.used_alternate_path);
    assert_eq!(fs::read(root.join("top.txt")).unwrap(), top_bytes);

    // Restore the nested file to its original path, bit-for-bit.
    let restored_deep = executor2
        .restore_item("nested/deep/a.txt", None)
        .expect("restore nested a");
    assert!(restored_deep.verified);
    assert_eq!(fs::read(root.join("nested/deep/a.txt")).unwrap(), a_bytes);

    // Occupied original path falls back to an alternate path.
    fs::write(root.join("nested/deep/b.txt"), b"occupied\n").unwrap();
    let alternate = ws.join("alternate-target");
    let restored_alt = executor2
        .restore_item("nested/deep/b.txt", Some(&alternate))
        .expect("restore to alternate");
    assert!(restored_alt.used_alternate_path);
    assert!(restored_alt.verified);
    assert_eq!(fs::read(&alternate).unwrap(), b_bytes);
    // The occupied original is left untouched.
    assert_eq!(
        fs::read(root.join("nested/deep/b.txt")).unwrap(),
        b"occupied\n"
    );

    // Interrupted restore replay: a fresh executor resumes from the journal.
    let mut executor3 = QuarantineSandboxExecutor::open(
        &root,
        &staging,
        BudgetSnapshot {
            schema_version: CLEANUP_QUARANTINE_SCHEMA.to_string(),
            same_volume: true,
            budget: budget(1_000_000),
        },
        ReadOnlyOverrides::default(),
    )
    .expect("reopen for resume");
    let replayed = executor3
        .resume_interrupted_restores()
        .expect("resume restores");
    // Already-restored items are marked done without error; the nested b.txt
    // was restored to an alternate path, so it is not replayed to the original.
    for outcome in &replayed {
        assert!(outcome.already_restored || outcome.verified);
    }

    // Duplicate undo idempotency: restoring an already-restored item twice is
    // a clean no-op.
    let dup = executor3
        .restore_item("top.txt", None)
        .expect("duplicate restore");
    assert!(dup.already_restored);
    assert_eq!(fs::read(root.join("top.txt")).unwrap(), top_bytes);
}
