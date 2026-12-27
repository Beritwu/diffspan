//! Consumer coverage for the `multi_hop_impact` lane (private multi-hop).
//!
//! Two scenarios, both written from the consumer side (only the public
//! `multi_hop_impact` surface is used):
//!
//! 1. [`multi_hop_expands_bridge_and_never_fabricates_broken_cycles_or_zero_budget`]:
//!    a 1-hop expansion reaches the policy bridge; a 2-hop expansion reaches
//!    the unmodified downstream config and test files. A broken bridge, a
//!    revoked hop permission, a cyclic `(object, revision)` graph and a zero
//!    budget (hops or reads) never fabricate a complete path.
//! 2. [`impact_reread_finds_both_old_values_excluding_refund_and_comparing_single_vs_multi_hop`]:
//!    without passing answer filenames, the seed `retention 30 -> 90` change
//!    is expanded alongside an unmodified config and test fixture that still
//!    hold the old `30`, plus an unrelated `"refund 30 days"` document. Both
//!    old retention hits verify, the refund clause is excluded as a false
//!    positive, single-hop misses the 2-hop config/test while multi-hop
//!    catches them, and an empty hit set never concludes no-impact.

use std::collections::BTreeMap;

use diff_sdk::multi_hop_impact::{
    compare_impact_methods, expand_impact_paths, verify_impact_with_reread, BridgeEdge,
    ImpactBudget, ImpactCandidate, ImpactHitStatus, ImpactObject, ImpactReviewRequest,
    ImpactStopReason, ImpactVerifyBudget,
};

/// The policy document under change: the retention clause moves 30 -> 90
/// days. Both texts share identical word-bounded term spans so the seed's
/// before-side spans locate the same phrases on both sides; the change span
/// `11..25` marks the changed clause `retention_days = 30` inside the before
/// text.
const POLICY_BEFORE: &str = "policy retention_days = 30\n";
const POLICY_AFTER: &str = "policy retention_days = 90\n";

/// Build the standard graph: policy seed -> config (1 hop) -> test (2 hops),
/// plus an unrelated refund document hanging off the config.
fn retention_graph() -> (BTreeMap<String, ImpactObject>, Vec<BridgeEdge>) {
    let mut objects = BTreeMap::new();
    objects.insert(
        "policy".to_string(),
        ImpactObject {
            object_id: "policy".to_string(),
            bytes: Some(POLICY_BEFORE.as_bytes().to_vec()),
            before: Some(POLICY_BEFORE.to_string()),
            after: Some(POLICY_AFTER.to_string()),
            change_span: Some(diff_sdk::ByteSpan::new(11, 25)),
            read_authorized: true,
        },
    );
    // Unmodified downstream config reached through the policy bridge; it
    // still carries the old value 30.
    objects.insert(
        "config".to_string(),
        ImpactObject {
            object_id: "config".to_string(),
            bytes: Some(b"retention_days = 30\n".to_vec()),
            before: None,
            after: None,
            change_span: None,
            read_authorized: true,
        },
    );
    // Unmodified downstream test fixture reached two hops from the seed; it
    // also still carries the old value 30.
    objects.insert(
        "test_fixture".to_string(),
        ImpactObject {
            object_id: "test_fixture".to_string(),
            bytes: Some(b"assert retention_days == 30\n".to_vec()),
            before: None,
            after: None,
            change_span: None,
            read_authorized: true,
        },
    );
    // Unrelated business clause that shares the token `30` with the seed's
    // change but is a different rule entirely.
    objects.insert(
        "refund_policy".to_string(),
        ImpactObject {
            object_id: "refund_policy".to_string(),
            bytes: Some(b"refund 30 days\n".to_vec()),
            before: None,
            after: None,
            change_span: None,
            read_authorized: true,
        },
    );
    let edges = vec![
        BridgeEdge::new("policy", "config", "retention"),
        BridgeEdge::new("config", "test_fixture", "retention"),
        BridgeEdge::new("config", "refund_policy", "refund"),
    ];
    (objects, edges)
}

/// Build a review request over the standard graph with a full budget.
fn full_request() -> ImpactReviewRequest {
    let (objects, edges) = retention_graph();
    ImpactReviewRequest {
        schema_version: diff_sdk::multi_hop_impact::IMPACT_SCHEMA_VERSION.to_string(),
        seed: "policy".to_string(),
        objects,
        edges,
        budget: ImpactBudget::new(4, 8, 16, 5_000),
    }
}

#[test]
fn multi_hop_expands_bridge_and_never_fabricates_broken_cycles_or_zero_budget() {
    // 1-hop expansion: the seed reaches the policy bridge and its direct
    // neighbor, but nothing beyond.
    let (objects, edges) = retention_graph();
    let seed = objects.get("policy").expect("seed").clone();
    let one_hop = expand_impact_paths(&seed, &objects, &edges, ImpactBudget::new(1, 8, 16, 5_000));
    assert!(one_hop.nodes.contains_key("config"));
    assert!(!one_hop.nodes.contains_key("test_fixture"));
    assert!(one_hop.paths.iter().all(|path| path.depth <= 1));
    assert_eq!(one_hop.stop_reason, ImpactStopReason::BudgetExhausted);

    // 2-hop expansion: the unmodified downstream config AND test files are
    // reached; both paths are complete and recorded.
    let two_hop = expand_impact_paths(&seed, &objects, &edges, ImpactBudget::new(2, 8, 16, 5_000));
    assert!(two_hop.nodes.contains_key("config"));
    assert!(two_hop.nodes.contains_key("test_fixture"));
    let test_path = two_hop
        .paths
        .iter()
        .find(|path| path.nodes.last().is_some_and(|id| id == "test_fixture"))
        .expect("test fixture path recorded");
    assert_eq!(test_path.nodes, vec!["policy", "config", "test_fixture"]);
    assert_eq!(test_path.depth, 2);
    assert_eq!(two_hop.stop_reason, ImpactStopReason::Complete);

    // Broken bridge: the target object is missing entirely. The expansion
    // stops with BridgeBroken and records no path to the missing object.
    let mut broken_objects = objects.clone();
    broken_objects.remove("test_fixture");
    let broken = expand_impact_paths(
        &seed,
        &broken_objects,
        &edges,
        ImpactBudget::new(4, 8, 16, 5_000),
    );
    assert_eq!(broken.stop_reason, ImpactStopReason::BridgeBroken);
    assert!(!broken.nodes.contains_key("test_fixture"));
    assert!(broken
        .paths
        .iter()
        .all(|path| path.nodes.last().is_some_and(|id| id != "test_fixture")));

    // Revoked hop permission: authorization is denied for the config target,
    // checked BEFORE any dereference; no node or path is fabricated.
    let mut revoked_objects = objects.clone();
    if let Some(config) = revoked_objects.get_mut("config") {
        config.read_authorized = false;
    }
    let revoked = expand_impact_paths(
        &seed,
        &revoked_objects,
        &edges,
        ImpactBudget::new(4, 8, 16, 5_000),
    );
    assert_eq!(revoked.stop_reason, ImpactStopReason::Unauthorized);
    assert!(!revoked.nodes.contains_key("config"));
    assert!(!revoked.nodes.contains_key("test_fixture"));
    assert!(revoked.paths.iter().all(|path| path.nodes.len() == 1));

    // Cyclic graph: config -> test_fixture -> config revisits the same
    // (object, revision) pair, so the cycle is detected and no infinite
    // looping or duplicate path occurs.
    let mut cyclic_edges = edges.clone();
    cyclic_edges.push(BridgeEdge::new("test_fixture", "config", "retention"));
    let cyclic = expand_impact_paths(
        &seed,
        &objects,
        &cyclic_edges,
        ImpactBudget::new(8, 8, 64, 5_000),
    );
    assert_eq!(cyclic.stop_reason, ImpactStopReason::CycleDetected);
    let config_paths = cyclic
        .paths
        .iter()
        .filter(|path| path.nodes.last().is_some_and(|id| id == "config"))
        .count();
    assert_eq!(config_paths, 1, "cycle must not duplicate paths");
    let test_paths = cyclic
        .paths
        .iter()
        .filter(|path| path.nodes.last().is_some_and(|id| id == "test_fixture"))
        .count();
    assert_eq!(test_paths, 1, "cycle must not duplicate paths");

    // Zero hop budget: only the seed is recorded; no bridge path is
    // fabricated.
    let zero_hops =
        expand_impact_paths(&seed, &objects, &edges, ImpactBudget::new(0, 8, 16, 5_000));
    assert_eq!(zero_hops.stop_reason, ImpactStopReason::BudgetExhausted);
    assert_eq!(zero_hops.nodes.len(), 1);
    assert!(zero_hops.paths.iter().all(|path| path.depth == 0));
    assert!(!zero_hops.nodes.contains_key("config"));

    // Zero read budget: the expansion stops before any bridge read; again no
    // complete path is fabricated.
    let zero_reads =
        expand_impact_paths(&seed, &objects, &edges, ImpactBudget::new(4, 8, 0, 5_000));
    assert_eq!(zero_reads.stop_reason, ImpactStopReason::BudgetExhausted);
    assert!(!zero_reads.nodes.contains_key("config"));
    assert!(zero_reads
        .paths
        .iter()
        .all(|path| path.nodes.last().is_some_and(|id| id == "policy")));
}

#[test]
fn impact_reread_finds_both_old_values_excluding_refund_and_comparing_single_vs_multi_hop() {
    // Candidate set derived from the graph alone (object ids discovered by
    // expansion); no answer filenames are passed anywhere.
    let graph = full_request();
    let candidates = vec![
        ImpactCandidate {
            object_id: "policy".to_string(),
            read_authorized: true,
            expected_revision: None,
        },
        ImpactCandidate {
            object_id: "config".to_string(),
            read_authorized: true,
            expected_revision: None,
        },
        ImpactCandidate {
            object_id: "test_fixture".to_string(),
            read_authorized: true,
            expected_revision: None,
        },
        ImpactCandidate {
            object_id: "refund_policy".to_string(),
            read_authorized: true,
            expected_revision: None,
        },
    ];

    let report = verify_impact_with_reread(&graph, &candidates, ImpactVerifyBudget::new(16, 5_000));

    // The seed change re-verified with the SDK: located changes exist.
    assert!(report.coverage_complete);

    // Both unmodified old-value holders (config + test fixture) verify.
    let config = report
        .hits
        .iter()
        .find(|hit| hit.object_id == "config")
        .expect("config hit");
    assert_eq!(config.status, ImpactHitStatus::VerifiedHit);
    assert_eq!(config.excerpt, "30");
    assert_eq!(config.match_reason, "seed_term_found_in_reread");
    // Per-hop locations: policy -> config.
    assert_eq!(config.locations.len(), 2);
    assert_eq!(config.locations[0].object_id, "policy");
    assert_eq!(config.locations[1].object_id, "config");

    let test_fixture = report
        .hits
        .iter()
        .find(|hit| hit.object_id == "test_fixture")
        .expect("test fixture hit");
    assert_eq!(test_fixture.status, ImpactHitStatus::VerifiedHit);
    assert_eq!(test_fixture.excerpt, "30");
    // Per-hop locations: policy -> config -> test_fixture.
    assert_eq!(test_fixture.locations.len(), 3);
    assert_eq!(test_fixture.locations[2].object_id, "test_fixture");

    // The unrelated "refund 30 days" clause shares the token `30` with the
    // seed change but is a different business rule: it is excluded as a
    // false positive, never counted as impact.
    let refund = report
        .hits
        .iter()
        .find(|hit| hit.object_id == "refund_policy")
        .expect("refund hit");
    assert_eq!(
        refund.status,
        ImpactHitStatus::ExcludedFalsePositive,
        "refund clause must never verify as retention impact"
    );
    assert_eq!(
        refund.exclusion.as_ref().map(|e| e.reason.as_str()),
        Some("matched_only_original_change_spans")
    );
    assert_eq!(report.verified_count, 3);

    // Single-hop versus multi-hop over the same graph: single-hop misses the
    // 2-hop config/test values, multi-hop catches them.
    let (single, multi) = compare_impact_methods(&graph, &candidates);
    assert_eq!(single.method, "single_hop");
    assert_eq!(multi.method, "no_model_multi_hop");
    assert!(
        multi.recall > single.recall,
        "multi-hop must recall more than single-hop: single={} multi={}",
        single.recall,
        multi.recall
    );
    assert!(
        single.missed_items.contains(&"test_fixture".to_string()),
        "single-hop must miss the 2-hop test fixture: {:?}",
        single.missed_items
    );
    assert!(
        multi.missed_items.is_empty(),
        "multi-hop must not miss anything single-hop found: {:?}",
        multi.missed_items
    );
    assert_eq!(single.false_positives, 0);
    assert_eq!(multi.false_positives, 0);

    // An empty (or unverified) hit set NEVER concludes no-impact: when the
    // only candidate carries no term at all, coverage stays incomplete and
    // no_impact_asserted stays false.
    let mut empty_objects = retention_graph().0;
    empty_objects.insert(
        "unrelated".to_string(),
        ImpactObject {
            object_id: "unrelated".to_string(),
            bytes: Some(b"nothing relevant here\n".to_vec()),
            before: None,
            after: None,
            change_span: None,
            read_authorized: true,
        },
    );
    let empty_graph = ImpactReviewRequest {
        objects: empty_objects,
        ..full_request()
    };
    let empty_report = verify_impact_with_reread(
        &empty_graph,
        &[ImpactCandidate {
            object_id: "unrelated".to_string(),
            read_authorized: true,
            expected_revision: None,
        }],
        ImpactVerifyBudget::new(16, 5_000),
    );
    assert_eq!(empty_report.hits.len(), 1);
    assert_eq!(
        empty_report.hits[0].status,
        ImpactHitStatus::IncompleteOrEmpty
    );
    assert_eq!(empty_report.verified_count, 0);
    assert!(!empty_report.no_impact_asserted);

    // And with an explicitly empty candidate list, no-impact is likewise
    // never asserted.
    let none_report = verify_impact_with_reread(&graph, &[], ImpactVerifyBudget::new(16, 5_000));
    assert_eq!(none_report.verified_count, 0);
    assert!(!none_report.no_impact_asserted);
}
