//! Consumer-side coverage for the layered lineage graph and the multi-
//! dimensional deduped history query (`lineage_history`, private lane).
//!
//! These tests exercise the public API only. Because the crate root wiring
//! (`lib.rs` `pub mod lineage_history;`) is owned by the integration node and
//! is out of scope for this isolated copy, the module is compiled directly
//! from its source file here so the consumer contract is verified without
//! touching any other file.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use diff_core::ContentRevision;
use diff_sdk::lineage_history::{
    build_lineage_graph, query_change_history, AccessOutcome, ChangeKind, ExplicitParentRef,
    HistoryEventRecord, HistoryKindCounts, HistoryQueryFilter, LineageEvidenceLayer, LineageGap,
    LineageGraph, LineageObservation, LineageRelation, OriginVerdict, ReviewStatus,
    SourceJumpLocator, TimeWindow, THREE_MONTH_SPAN_MS,
};

/// Deterministic digest for a fixture object id.
fn rev(id: &str) -> ContentRevision {
    ContentRevision(format!("blake3:fixture-{id}"))
}

/// Build one lineage observation without explicit parents.
fn obs(
    observation_id: &str,
    object_id: &str,
    path: &str,
    revision: &str,
    observed_at_ms: i64,
) -> LineageObservation {
    LineageObservation {
        observation_id: observation_id.to_string(),
        object_id: object_id.to_string(),
        logical_path: path.to_string(),
        revision: rev(revision),
        observed_at_ms,
        explicit_parents: vec![],
    }
}

/// Build one history event record with authorized access and no locators.
fn event(
    event_id: &str,
    kind: ChangeKind,
    observed_at_ms: i64,
    old_value: Option<&str>,
    new_value: Option<&str>,
    access: AccessOutcome,
) -> HistoryEventRecord {
    HistoryEventRecord {
        event_id: event_id.to_string(),
        scope_id: "scope-a".to_string(),
        logical_path: "policy/retention.txt".to_string(),
        field_name: Some("retention_days".to_string()),
        kind,
        old_value: old_value.map(str::to_string),
        new_value: new_value.map(str::to_string),
        rule_version: "rules/1".to_string(),
        review_status: ReviewStatus::Reviewed,
        observed_at_ms,
        access,
        locators: vec![],
    }
}

/// Positive scenario 1 (lineage): forked copies keep independent branches,
/// a same-name recreated file is refused, and a missing intermediate link
/// blocks origin inference with an explicit gap.
#[test]
fn lineage_separates_diverged_copies_and_blocks_guessed_origin() {
    // Three distinct objects that were byte-identical at fork time, plus one
    // that was renamed into place (a move, same object id).
    let observations = vec![
        // Object copy-a: original location.
        obs("a1", "copy-a", "docs/limits.txt", "copy", 100),
        // Object copy-b: forked copy at its own path.
        obs("b1", "copy-b", "docs/copy-b/limits.txt", "copy", 110),
        // Object copy-c: second forked copy.
        obs("c1", "copy-c", "docs/copy-c/limits.txt", "copy", 120),
        // Object move-obj: same object observed at a new path (a move).
        obs("m1", "move-obj", "old/moved.txt", "move-rev", 90),
        obs("m2", "move-obj", "new/moved.txt", "move-rev", 200),
        // Both copies later diverge into independent rewrites.
        obs("a2", "copy-a", "docs/limits.txt", "rewrite-a", 300),
        obs("b2", "copy-b", "docs/copy-b/limits.txt", "rewrite-b", 310),
        obs("c2", "copy-c", "docs/copy-c/limits.txt", "rewrite-c", 320),
        // The move's continuation: a same-object rewrite at the new path.
        obs("m3", "move-obj", "new/moved.txt", "moved-rewrite", 400),
    ];
    let graph = build_lineage_graph(&observations);

    // --- Diverged copies retain independent branches ---
    // The three identical copies (a1, b1, c1) are linked pairwise at the
    // Copy layer; because each endpoint later diverged into its own rewrite,
    // every such edge is upgraded to Fork evidence.
    let fork_edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| matches!(edge.relation, LineageRelation::Copy | LineageRelation::Fork))
        .collect();
    assert_eq!(
        fork_edges.len(),
        3,
        "three identical copies -> three copy pairs"
    );
    assert!(
        fork_edges
            .iter()
            .all(|edge| edge.relation == LineageRelation::Fork),
        "diverged copy pairs must upgrade to Fork edges"
    );
    // Branch a's rewrite chain: a1 -> a2 stays inside object copy-a.
    let a2_parents = graph.causal_parents("a2");
    assert_eq!(a2_parents, vec!["a1".to_string()]);
    // Fork edges never bleed into causal ancestry: b's ancestors are only b's
    // own chain, never a's or c's.
    let b2_ancestors = graph.causal_ancestors("b2");
    assert_eq!(b2_ancestors, vec!["b1".to_string()]);
    assert!(!b2_ancestors.contains(&"a1".to_string()));
    assert!(!b2_ancestors.contains(&"c1".to_string()));
    let c2_ancestors = graph.causal_ancestors("c2");
    assert_eq!(c2_ancestors, vec!["c1".to_string()]);
    // Branches are independent: no node in one branch is an ancestor of a
    // node in another branch.
    for (branch_root, other_root) in [("a1", "b1"), ("b1", "c1"), ("a1", "c1")] {
        assert!(
            !graph
                .causal_ancestors(branch_root)
                .contains(&other_root.to_string()),
            "branch {branch_root} must not conflate with {other_root}"
        );
    }

    // --- Moves are preserved ---
    // The same object at a new path is a Move edge on the stable-identity
    // layer, and its later edit is a Rewrite at the new path.
    let move_edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| edge.relation == LineageRelation::Move)
        .collect();
    assert_eq!(move_edges.len(), 1);
    assert_eq!(move_edges[0].source_node_id, "m1");
    assert_eq!(move_edges[0].target_node_id, "m2");
    assert_eq!(
        move_edges[0].layer,
        LineageEvidenceLayer::StableObjectIdentity
    );
    assert_eq!(graph.causal_parents("m3"), vec!["m2".to_string()]);

    // --- Same-name recreated file is NOT stitched to old history ---
    let recreated = build_lineage_graph(&[
        obs("old-1", "old-obj", "docs/limits.txt", "old-rev", 100),
        obs("new-1", "new-obj", "docs/limits.txt", "new-rev", 500),
    ]);
    let reuse_gaps: Vec<_> = recreated
        .gaps
        .iter()
        .filter(|gap| matches!(gap, LineageGap::ReusedPathDifferentObject { .. }))
        .collect();
    assert_eq!(
        reuse_gaps.len(),
        1,
        "path reuse by a distinct object must be a refusal gap"
    );
    // No edge whatsoever connects the two objects' nodes.
    assert!(recreated.edges.is_empty());
    // The recreated file's ancestry stops at itself: no guessed history.
    assert!(recreated.causal_parents("new-1").is_empty());
    assert!(recreated.causal_ancestors("new-1").is_empty());

    // --- Missing intermediate link blocks origin inference ---
    let gapped = build_lineage_graph(&[
        obs("root", "root-obj", "docs/root.txt", "root-rev", 100),
        LineageObservation {
            observation_id: "child".to_string(),
            object_id: "child-obj".to_string(),
            logical_path: "docs/child.txt".to_string(),
            revision: rev("child-rev"),
            observed_at_ms: 200,
            explicit_parents: vec![ExplicitParentRef {
                object_id: "missing-parent".to_string(),
                revision: rev("never-observed"),
            }],
        },
        LineageObservation {
            observation_id: "grandchild".to_string(),
            object_id: "child-obj".to_string(),
            logical_path: "docs/child.txt".to_string(),
            revision: rev("child-rev-2"),
            observed_at_ms: 300,
            explicit_parents: vec![],
        },
    ]);
    assert!(
        gapped.gaps.iter().any(|gap| matches!(
            gap,
            LineageGap::MissingIntermediateRevision { child_node_id, missing_object_id, .. }
                if child_node_id == "child" && missing_object_id == "missing-parent"
        )),
        "the unresolvable explicit parent must produce an explicit gap"
    );
    // Origin of the gapped node itself: unknown.
    assert_eq!(
        gapped.origin_verdict("child"),
        OriginVerdict::UnknownDueToMissingIntermediate
    );
    // Origin of its descendant: unknown too — the missing link sits in the
    // causal ancestry, so no ultimate origin may be inferred.
    assert_eq!(
        gapped.origin_verdict("grandchild"),
        OriginVerdict::UnknownDueToMissingIntermediate
    );
    // An unbroken chain, by contrast, traces to its first observed revision.
    assert_eq!(gapped.origin_verdict("root"), OriginVerdict::Traced);

    // Serialization roundtrip keeps the verdicts and gaps machine-readable.
    let json = serde_json::to_string(&gapped).expect("serialize graph");
    let back: LineageGraph = serde_json::from_str(&json).expect("deserialize graph");
    assert_eq!(back, gapped);
}

/// Positive scenario 2 (history): value lifecycle replay with duplicate
/// deliveries, exact counts, half-open window boundaries, and separated
/// missing-original vs unauthorized gaps.
#[test]
fn history_query_handles_value_lifecycle_half_open_window_and_dedup() {
    let base = 1_700_000_000_000i64;
    // The lifecycle: added 30 -> modified 90 -> deleted -> reintroduced 90.
    // The "delete" event also carries a missing-original access outcome, and
    // a separate event demonstrates the unauthorized gap kind.
    let records = vec![
        event(
            "e-add",
            ChangeKind::Added,
            base,
            None,
            Some("30"),
            AccessOutcome::Authorized,
        ),
        event(
            "e-mod",
            ChangeKind::Modified,
            base + 1000,
            Some("30"),
            Some("90"),
            AccessOutcome::Authorized,
        ),
        event(
            "e-del",
            ChangeKind::Deleted,
            base + 2000,
            Some("90"),
            None,
            AccessOutcome::MissingOriginal,
        ),
        event(
            "e-unauth",
            ChangeKind::Modified,
            base + 2500,
            None,
            Some("120"),
            AccessOutcome::Unauthorized,
        ),
        event(
            "e-reintro",
            ChangeKind::Reintroduced,
            base + 3000,
            None,
            Some("90"),
            AccessOutcome::Authorized,
        ),
        // Duplicate deliveries of already-seen ids (replays).
        event(
            "e-add",
            ChangeKind::Added,
            base,
            None,
            Some("30"),
            AccessOutcome::Authorized,
        ),
        event(
            "e-mod",
            ChangeKind::Modified,
            base + 1000,
            Some("30"),
            Some("90"),
            AccessOutcome::Authorized,
        ),
    ];

    // --- Full replay over the whole sequence: exact counts + dedup ---
    let result = query_change_history(&records, &HistoryQueryFilter::default());
    assert_eq!(result.counts.added, 1);
    assert_eq!(result.counts.modified, 2);
    assert_eq!(result.counts.deleted, 1);
    assert_eq!(result.counts.reintroduced, 1);
    assert_eq!(
        result.counts,
        HistoryKindCounts {
            added: 1,
            modified: 2,
            deleted: 1,
            reintroduced: 1,
        }
    );
    // Two duplicate deliveries suppressed; five distinct events survive in
    // first-appearance sequence order.
    assert_eq!(result.suppressed_duplicate_deliveries, 2);
    assert_eq!(result.events.len(), 5);
    assert_eq!(
        result
            .events
            .iter()
            .map(|e| e.event_id.as_str())
            .collect::<Vec<_>>(),
        vec!["e-add", "e-mod", "e-del", "e-unauth", "e-reintro"]
    );
    // First appearance of the reintroduced value is still 90, and the
    // value-change query for 30 -> 90 matches exactly the modification.
    let change_only = query_change_history(
        &records,
        &HistoryQueryFilter {
            old_value: Some("30".to_string()),
            new_value: Some("90".to_string()),
            ..HistoryQueryFilter::default()
        },
    );
    assert_eq!(change_only.events.len(), 1);
    assert_eq!(change_only.events[0].event_id, "e-mod");

    // --- Half-open window: start inclusive, end exclusive ---
    // Window [base, base + 3000): includes add/modify/delete/unauth events
    // and the event exactly at the start; excludes the event exactly at the
    // end (base + 3000).
    let window = TimeWindow::half_open(base, base + 3000);
    let in_window = query_change_history(
        &records,
        &HistoryQueryFilter {
            window: Some(window),
            ..HistoryQueryFilter::default()
        },
    );
    assert_eq!(in_window.events.len(), 4);
    assert!(in_window
        .events
        .iter()
        .all(|e| e.observed_at_ms >= base && e.observed_at_ms < base + 3000));
    // Boundary inclusion proof: the event at exactly `base` is in.
    assert!(in_window.events.iter().any(|e| e.event_id == "e-add"));
    // Boundary exclusion proof: the event at exactly `base + 3000` is out.
    assert!(!in_window.events.iter().any(|e| e.event_id == "e-reintro"));

    // The relative three-month window is also half-open with the same rules.
    let relative = TimeWindow::three_month_ending_at(base + THREE_MONTH_SPAN_MS);
    assert_eq!(relative.start_inclusive_ms, base);
    assert!(relative.contains(base));
    assert!(!relative.contains(base + THREE_MONTH_SPAN_MS));

    // --- Missing-original vs unauthorized are distinct gap kinds ---
    assert_eq!(result.missing_original_count, 1);
    assert_eq!(result.unauthorized_count, 1);
    let missing_events: Vec<_> = result
        .events
        .iter()
        .filter(|e| e.access == AccessOutcome::MissingOriginal)
        .collect();
    assert_eq!(missing_events.len(), 1);
    assert_eq!(missing_events[0].event_id, "e-del");
    let unauthorized_events: Vec<_> = result
        .events
        .iter()
        .filter(|e| e.access == AccessOutcome::Unauthorized)
        .collect();
    assert_eq!(unauthorized_events.len(), 1);
    assert_eq!(unauthorized_events[0].event_id, "e-unauth");

    // --- Locators survive the query verbatim ---
    let mut with_locators = event(
        "e-located",
        ChangeKind::Modified,
        base + 4000,
        Some("30"),
        Some("90"),
        AccessOutcome::Authorized,
    );
    with_locators.locators = vec![SourceJumpLocator {
        object_id: "policy-object".to_string(),
        revision_id: rev("after-rev"),
        byte_start: 64,
        byte_end: 96,
        line: Some(3),
    }];
    let located = query_change_history(&[with_locators.clone()], &HistoryQueryFilter::default());
    assert_eq!(located.events, vec![with_locators.clone()]);
    assert_eq!(located.events[0].locators[0].byte_start, 64);
    assert_eq!(located.events[0].locators[0].byte_end, 96);
    assert_eq!(located.events[0].locators[0].line, Some(3));

    // --- Scope, field, rule-version and review filters compose with AND ---
    let scoped = query_change_history(
        &records,
        &HistoryQueryFilter {
            scope_id: Some("scope-b".to_string()),
            ..HistoryQueryFilter::default()
        },
    );
    assert!(scoped.events.is_empty());
    let field_filtered = query_change_history(
        &records,
        &HistoryQueryFilter {
            field_name: Some("other_field".to_string()),
            ..HistoryQueryFilter::default()
        },
    );
    assert!(field_filtered.events.is_empty());
    let reviewed_only = query_change_history(
        &records,
        &HistoryQueryFilter {
            review_status: Some(ReviewStatus::Rejected),
            ..HistoryQueryFilter::default()
        },
    );
    assert!(reviewed_only.events.is_empty());
}
