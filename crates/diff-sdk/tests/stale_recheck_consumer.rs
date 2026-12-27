//! Consumer coverage for the `stale_recheck` lane (private recheck).
//!
//! Two scenarios, both written strictly from the consumer side (only the
//! public `stale_recheck` surface is used; no crate-internal items):
//!
//! 1. [`classifier_avoids_false_contradictions_and_locates_overlapping_conflicts`]:
//!    an archived old reference, a distinct-project pair, an explicit
//!    exception clause, same-name parameters in disjoint modules, and abutting
//!    validity windows (`[t1, t2)` vs `[t2, t3)`) are all classified as
//!    NON-contradictions; only the aligned overlapping pair with conflicting
//!    values is an `ClaimClassification::ActiveContradiction`, and it
//!    carries exact dual-side locators.
//! 2. [`recheck_queue_intersects_dedups_merges_and_revokes_fixed_config_only`]:
//!    incoming changes intersect the prior-reviewed config + test objects;
//!    re-delivered branch-merge events are deduplicated (never double
//!    counted); a clean fix of the config revokes ONLY the config item while
//!    the test item stays `RecheckStatus::NeedsRecheck`; a deleted source
//!    moves to `RecheckStatus::UnknownDeletedSource` instead of being
//!    dropped; and the report exposes no acceptance-PASS or file-rewrite
//!    surface.

use diff_sdk::stale_recheck::{
    classify_historical_claims, reconcile_recheck_queue, ChangeDelta, ChangeKind,
    ClaimClassification, MaterialClaim, RecheckQueue, RecheckStatus, ReviewedObject,
    ValidityWindow, STALE_RECHECK_SCHEMA_VERSION,
};

/// Build one claim with every optional context field set explicitly.
#[allow(clippy::too_many_arguments)]
fn claim(
    claim_id: &str,
    topic: &str,
    value: &str,
    window: Option<ValidityWindow>,
    project: Option<&str>,
    scope: Option<&str>,
    archived: bool,
    exception_clause: bool,
    locator: &str,
) -> MaterialClaim {
    MaterialClaim {
        claim_id: claim_id.to_string(),
        topic: topic.to_string(),
        value: value.to_string(),
        validity: window,
        project: project.map(str::to_string),
        branch: None,
        scope: scope.map(str::to_string),
        archived,
        exception_clause,
        locator: locator.to_string(),
    }
}

#[test]
fn classifier_avoids_false_contradictions_and_locates_overlapping_conflicts() {
    let claims = vec![
        // Archived old reference: an old value kept for history only.
        claim(
            "old-ref",
            "retention_days",
            "30",
            Some(ValidityWindow::new(Some(0), Some(100))),
            Some("project-a"),
            None,
            true,
            false,
            "policy.md#L12",
        ),
        // Distinct project: same topic and value, different project.
        claim(
            "proj-a",
            "retention_days",
            "90",
            Some(ValidityWindow::new(Some(200), Some(300))),
            Some("project-a"),
            None,
            false,
            false,
            "policy-a.md#L4",
        ),
        claim(
            "proj-b",
            "retention_days",
            "30",
            Some(ValidityWindow::new(Some(200), Some(300))),
            Some("project-b"),
            None,
            false,
            false,
            "policy-b.md#L4",
        ),
        // Explicit exception clause carving its scope out.
        claim(
            "base-rule",
            "retention_days",
            "90",
            Some(ValidityWindow::new(Some(400), Some(500))),
            Some("project-a"),
            None,
            false,
            false,
            "policy.md#L20",
        ),
        claim(
            "exception",
            "retention_days",
            "7",
            Some(ValidityWindow::new(Some(400), Some(500))),
            Some("project-a"),
            None,
            false,
            true,
            "policy.md#L21",
        ),
        // Same-name parameter in disjoint modules.
        claim(
            "timeout-ingest",
            "timeout_ms",
            "5000",
            None,
            Some("project-a"),
            Some("module:ingest"),
            false,
            false,
            "config/ingest.toml#L2",
        ),
        claim(
            "timeout-render",
            "timeout_ms",
            "15000",
            None,
            Some("project-a"),
            Some("module:render"),
            false,
            false,
            "config/render.toml#L2",
        ),
        // Abutting validity windows: [1000, 2000) vs [2000, 3000).
        claim(
            "window-one",
            "batch_size",
            "128",
            Some(ValidityWindow::new(Some(1000), Some(2000))),
            Some("project-a"),
            None,
            false,
            false,
            "policy.md#L30",
        ),
        claim(
            "window-two",
            "batch_size",
            "256",
            Some(ValidityWindow::new(Some(2000), Some(3000))),
            Some("project-a"),
            None,
            false,
            false,
            "policy.md#L31",
        ),
        // The one genuine contradiction: aligned scope/topic/project,
        // overlapping windows [5000, 6000) and [5500, 7000), conflicting
        // values 30 vs 90.
        claim(
            "active-a",
            "retention_days",
            "30",
            Some(ValidityWindow::new(Some(5000), Some(6000))),
            Some("project-a"),
            None,
            false,
            false,
            "policy.md#L40",
        ),
        claim(
            "active-b",
            "retention_days",
            "90",
            Some(ValidityWindow::new(Some(5500), Some(7000))),
            Some("project-a"),
            None,
            false,
            false,
            "policy.md#L41",
        ),
    ];

    let report = classify_historical_claims(&claims);
    assert_eq!(report.schema_version, STALE_RECHECK_SCHEMA_VERSION);

    let pair = |left: &str, right: &str| {
        report
            .pairs
            .iter()
            .find(|pair| pair.left_claim_id == left && pair.right_claim_id == right)
            .unwrap_or_else(|| panic!("pair {left}/{right} missing"))
    };

    // Archived old reference: never a contradiction.
    assert_eq!(
        pair("old-ref", "proj-a").classification,
        ClaimClassification::OldReference
    );
    // Distinct projects: never a contradiction.
    assert_eq!(
        pair("proj-a", "proj-b").classification,
        ClaimClassification::DifferentProject
    );
    // Explicit exception clause: never a contradiction.
    assert_eq!(
        pair("base-rule", "exception").classification,
        ClaimClassification::ExceptionClause
    );
    // Same-name params in disjoint modules: never a contradiction.
    assert_eq!(
        pair("timeout-ingest", "timeout-render").classification,
        ClaimClassification::SameNameScopedParam
    );
    // Abutting windows [1000, 2000) vs [2000, 3000): disjoint, not a
    // contradiction.
    assert_eq!(
        pair("window-one", "window-two").classification,
        ClaimClassification::DisjointValidity
    );

    // The one real contradiction: exact dual-side locators attached.
    assert_eq!(report.contradiction_count, 1);
    let conflict = pair("active-a", "active-b");
    assert_eq!(
        conflict.classification,
        ClaimClassification::ActiveContradiction
    );
    assert_eq!(conflict.left_locator, "policy.md#L40");
    assert_eq!(conflict.right_locator, "policy.md#L41");
    assert!(!conflict.reason.is_empty());
    assert!(!report.has_pending_confirmations);
}

#[test]
fn recheck_queue_intersects_dedups_merges_and_revokes_fixed_config_only() {
    // Prior review accepted config and test fixture together.
    let reviewed = vec![
        ReviewedObject::new("config", "rev-config-1", "review-1"),
        ReviewedObject::new("test_fixture", "rev-test-1", "review-1"),
        ReviewedObject::new("legacy_source", "rev-legacy-1", "review-1"),
    ];

    // Incoming deltas: a branch merge touches both artifacts (re-delivered
    // once with the same event ids), then the config is fixed cleanly while
    // the test stays stale, and finally the legacy source is deleted.
    let deltas = vec![
        ChangeDelta {
            event_id: "evt-1".to_string(),
            object_id: "config".to_string(),
            kind: ChangeKind::Modified,
            revision: Some("rev-config-2".to_string()),
            source_branch: Some("feature/retention".to_string()),
            is_merge: true,
            fixed_clean: false,
            batch_id: Some("batch-1".to_string()),
        },
        ChangeDelta {
            event_id: "evt-2".to_string(),
            object_id: "test_fixture".to_string(),
            kind: ChangeKind::Modified,
            revision: Some("rev-test-2".to_string()),
            source_branch: Some("feature/retention".to_string()),
            is_merge: true,
            fixed_clean: false,
            batch_id: Some("batch-1".to_string()),
        },
        // Re-delivery of the same merge events: must be deduplicated.
        ChangeDelta {
            event_id: "evt-1".to_string(),
            object_id: "config".to_string(),
            kind: ChangeKind::Modified,
            revision: Some("rev-config-2".to_string()),
            source_branch: Some("feature/retention".to_string()),
            is_merge: true,
            fixed_clean: false,
            batch_id: Some("batch-1".to_string()),
        },
        ChangeDelta {
            event_id: "evt-2".to_string(),
            object_id: "test_fixture".to_string(),
            kind: ChangeKind::Modified,
            revision: Some("rev-test-2".to_string()),
            source_branch: Some("feature/retention".to_string()),
            is_merge: true,
            fixed_clean: false,
            batch_id: Some("batch-1".to_string()),
        },
        // Config fixed cleanly; the test artifact remains stale.
        ChangeDelta {
            event_id: "evt-fix-config".to_string(),
            object_id: "config".to_string(),
            kind: ChangeKind::Modified,
            revision: Some("rev-config-3".to_string()),
            source_branch: None,
            is_merge: false,
            fixed_clean: true,
            batch_id: Some("batch-2".to_string()),
        },
        // Legacy source deleted: must surface, never be dropped.
        ChangeDelta {
            event_id: "evt-del".to_string(),
            object_id: "legacy_source".to_string(),
            kind: ChangeKind::Deleted,
            revision: None,
            source_branch: None,
            is_merge: false,
            fixed_clean: false,
            batch_id: Some("batch-2".to_string()),
        },
    ];

    let queue = RecheckQueue::new();
    let report = reconcile_recheck_queue(&queue, &reviewed, &deltas);
    assert_eq!(report.schema_version, STALE_RECHECK_SCHEMA_VERSION);

    // Merge re-deliveries were deduplicated, never double counted.
    assert_eq!(report.deduplicated_deltas, 2);

    // The config item was revoked AFTER FIX ...
    let config = report.queue.items.get("config").expect("config item kept");
    assert_eq!(config.status, RecheckStatus::RevokedAfterFix);
    assert_eq!(report.revoked_after_fix, vec!["config".to_string()]);
    assert!(
        config
            .why_recheck
            .iter()
            .any(|why| why.contains("fixed cleanly")),
        "explicit why_recheck reason required: {:?}",
        config.why_recheck
    );

    // ... while the associated test item STAYS NeedsRecheck (only the fixed
    // config is revoked).
    let test = report
        .queue
        .items
        .get("test_fixture")
        .expect("test item kept");
    assert_eq!(test.status, RecheckStatus::NeedsRecheck);
    assert!(!report
        .revoked_after_fix
        .contains(&"test_fixture".to_string()));
    assert!(
        test.why_recheck
            .iter()
            .any(|why| why.contains("feature/retention")),
        "merge reason recorded: {:?}",
        test.why_recheck
    );

    // The deleted source is kept visible as unknown, never dropped.
    let legacy = report
        .queue
        .items
        .get("legacy_source")
        .expect("deleted item kept visible");
    assert_eq!(legacy.status, RecheckStatus::UnknownDeletedSource);
    assert_eq!(report.deleted_sources, vec!["legacy_source".to_string()]);

    // Outstanding accounting: only the test fixture still needs recheck.
    assert!(report.queue.has_outstanding());
    assert_eq!(report.queue.outstanding_count(), 1);

    // The report surface carries NO acceptance-PASS decision and NO
    // auto-rewrite field: serialization exposes exactly the reconciled
    // queue, the dedup count, the revoked list and the deleted list.
    let json = serde_json::to_value(&report).expect("report serializes");
    let object = json.as_object().expect("report is an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "deduplicated_deltas",
            "deleted_sources",
            "queue",
            "revoked_after_fix",
            "schema_version",
        ],
        "no acceptance-pass or rewrite surface may exist"
    );

    // Every item keeps an explicit non-empty why_recheck trail.
    for item in report.queue.items.values() {
        assert!(
            !item.why_recheck.is_empty(),
            "item {} lost its reasons",
            item.object_id
        );
    }

    // Dedup is per-object and event-id scoped: an unreviewed object never
    // creates a recheck item.
    let unreviewed = vec![ChangeDelta::modified("evt-x", "not_reviewed", "rev-x")];
    let ignored = reconcile_recheck_queue(&RecheckQueue::new(), &reviewed, &unreviewed);
    assert!(!ignored.queue.items.contains_key("not_reviewed"));
    assert_eq!(ignored.queue.items.len(), 3);
    // Sanity: the queue input itself is untouched (read-only reconciliation).
    assert!(queue.items.is_empty());

    // Cross-call continuity: reconciling the SAME merge events again against
    // the returned queue deduplicates them instead of re-flagging the items
    // (the seen_event_ids records survive across calls).
    let again = reconcile_recheck_queue(&report.queue, &reviewed, &deltas);
    assert_eq!(again.deduplicated_deltas, deltas.len());
    let config_again = again.queue.items.get("config").expect("config kept");
    assert_eq!(config_again.status, RecheckStatus::RevokedAfterFix);
    let test_again = again.queue.items.get("test_fixture").expect("test kept");
    assert_eq!(test_again.status, RecheckStatus::NeedsRecheck);
    assert_eq!(again.queue.outstanding_count(), 1);
}
