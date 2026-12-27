//! Consumer coverage for the `rerank_bench` lane (private retrieval/rerank).
//!
//! Two scenarios, both written from the consumer side using only the public
//! `rerank_bench` surface and `diff_sdk::ContentRevision`:
//!
//! 1. [`reranker_surfaces_distinct_evidence_and_falls_back_deterministically`]:
//!    a 100-candidate pool holds 90 near-duplicate copies of one config fact
//!    plus 10 distinct evidence items spanning 3 evidence kinds (config,
//!    test, manifest — one cluster is itself the 90-copy near-duplicate
//!    family). The diversity reranker's top-10 must include every distinct
//!    evidence kind instead of 10 config copies; a missing scorer, a
//!    declining scorer (missing weights / error) and an elapsed deadline must
//!    each fall back to the identical deterministic order; and every rerank
//!    run must leave the candidates' ground-truth diff fact digests (verified
//!    kernel revisions from `ContentRevision::of_bytes`) unchanged.
//! 2. [`benchmark_recomputes_metrics_per_tier_without_extrapolation`]:
//!    Recall@10 / Precision@10 are recomputed per executed tier from the
//!    tier's own retrieval run, duplicate-family pressure and
//!    empty-ground-truth isolation are reported separately, must-hit misses
//!    are named, and unexecuted tiers stay explicit `TierStatus::NotExecuted`
//!    with `extrapolated = false` — a 100k tier is never filled from a 1k
//!    run.

use std::collections::BTreeSet;

use diff_sdk::rerank_bench::{
    compute_precision_at_k, compute_recall_at_k, rerank_authorized_candidates,
    run_retrieval_benchmark, BenchSample, BenchScaleTier, BenchmarkRequest, EvidenceScorer,
    RerankCandidate, RerankMode, RerankOutcome, RerankReason, RerankRequest, TierStatus,
};
use diff_sdk::ContentRevision;

/// Evidence-kind cluster labels used across both scenarios.
const KIND_CONFIG: &str = "config";
const KIND_TEST: &str = "test";
const KIND_MANIFEST: &str = "manifest";

/// The 90 near-duplicate copies share one canonical config body so their
/// content fingerprints cluster together.
const CONFIG_BODY: &str =
    "retention_days = 30\nquota_bytes = 1024\ncompression = gzip\nsharding = by-tenant\n";

/// Assert two scores are equal within a tight tolerance (keeps every float
/// comparison epsilon-based instead of exact).
fn assert_score_close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 1e-12,
        "expected {expected}, got {actual}"
    );
}

/// Build one candidate with a ground-truth diff fact digest computed from
/// its own content bytes via the verified kernel revision type.
fn candidate(id: &str, kind: &str, content: &[u8], authorized: bool) -> RerankCandidate {
    RerankCandidate {
        id: id.to_string(),
        diff_fact_digest: ContentRevision::of_bytes(content).0,
        scope_id: "scope-retrieval".to_string(),
        evidence_kind: kind.to_string(),
        content: content.to_vec(),
        authorized,
    }
}

/// A scorer that declines every candidate (missing weights / internal error),
/// forcing the deterministic reranker fallback.
struct DecliningScorer;

impl EvidenceScorer for DecliningScorer {
    fn score(&self, _candidate: &RerankCandidate, _deadline_elapsed: bool) -> Option<f64> {
        None
    }
}

/// A deterministic scorer that ranks the exact config body above everything
/// else, so a successful scorer run is clearly distinguishable from any
/// fallback run.
struct ConfigBodyScorer;

impl EvidenceScorer for ConfigBodyScorer {
    fn score(&self, candidate: &RerankCandidate, _deadline_elapsed: bool) -> Option<f64> {
        let is_config_copy = candidate.content.starts_with(CONFIG_BODY.as_bytes());
        Some(if is_config_copy { 1.0 } else { 0.0 })
    }
}

/// The 100-candidate pool: 90 near-duplicate config copies plus 10 distinct
/// evidence items spanning 3 kinds. One candidate is unauthorized and must
/// be blocked before any reranking.
fn pool() -> Vec<RerankCandidate> {
    let mut candidates = Vec::new();
    // 90 near-duplicate copies of the same config evidence.
    for index in 0..90 {
        let body = format!("{CONFIG_BODY}copy_serial = {index}\n");
        candidates.push(candidate(
            &format!("config-copy-{index:03}"),
            KIND_CONFIG,
            body.as_bytes(),
            true,
        ));
    }
    // 10 distinct evidence items: 3 config, 3 test, 4 manifest.
    let distinct: [(&str, &str, &str); 10] = [
        (
            "distinct-cfg-a",
            KIND_CONFIG,
            "retention_days = 90\ncompression = zstd\n",
        ),
        (
            "distinct-cfg-b",
            KIND_CONFIG,
            "quota_bytes = 4096\nsharding = by-region\n",
        ),
        (
            "distinct-cfg-c",
            KIND_CONFIG,
            "compression = brotli\nledger = off\n",
        ),
        (
            "distinct-test-a",
            KIND_TEST,
            "fn test_retention_window() { assert!(30 == 30) }\n",
        ),
        (
            "distinct-test-b",
            KIND_TEST,
            "fn test_quota_math() { assert_eq!(1024, 1024) }\n",
        ),
        (
            "distinct-test-c",
            KIND_TEST,
            "fn test_shard_routing() { let _ = by_tenant; }\n",
        ),
        (
            "distinct-man-a",
            KIND_MANIFEST,
            "{\"name\": \"delta\", \"version\": \"2.1.0\"}\n",
        ),
        (
            "distinct-man-b",
            KIND_MANIFEST,
            "{\"name\": \"omega\", \"version\": \"0.9.3\"}\n",
        ),
        (
            "distinct-man-c",
            KIND_MANIFEST,
            "{\"name\": \"sigma\", \"version\": \"5.0.1\"}\n",
        ),
        (
            "distinct-man-d",
            KIND_MANIFEST,
            "{\"name\": \"kappa\", \"version\": \"1.4.7\"}\n",
        ),
    ];
    for (id, kind, body) in distinct {
        candidates.push(candidate(id, kind, body.as_bytes(), true));
    }
    // One unauthorized candidate that must never reach the ranked output.
    candidates.push(candidate(
        "unauthorized-sealed",
        KIND_MANIFEST,
        b"sealed evidence outside the authorized scope\n",
        false,
    ));
    candidates
}

/// Snapshot the ground-truth digests keyed by candidate id, so any rerank
/// run can be compared against it byte-for-byte.
fn digest_map(candidates: &[RerankCandidate]) -> BTreeSet<(String, String)> {
    candidates
        .iter()
        .map(|item| (item.id.clone(), item.diff_fact_digest.clone()))
        .collect()
}

#[test]
fn reranker_surfaces_distinct_evidence_and_falls_back_deterministically() {
    let candidates = pool();
    let before = digest_map(&candidates);
    assert_eq!(before.len(), 101, "pool must hold 101 distinct candidates");

    // --- Diversity mode: distinct evidence kinds surface in the top 10. ---
    let diversity = rerank_authorized_candidates(&RerankRequest {
        candidates: candidates.clone(),
        mode: RerankMode::DiversityDedup,
        top_k: 10,
        scorer: None,
        deadline_elapsed: false,
    });
    assert_eq!(diversity.unauthorized_blocked, 1);
    assert_eq!(diversity.authorized_count, 100);
    assert_eq!(diversity.ranked.len(), 10);
    assert!(diversity.ground_truth_preserved);

    // The top-10 is not 10 near-duplicate config copies: it includes at
    // least one test and one manifest item.
    let ranked_kinds: BTreeSet<&str> = diversity
        .ranked
        .iter()
        .map(|scored| {
            candidates
                .iter()
                .find(|item| item.id == scored.id)
                .expect("ranked id exists in pool")
                .evidence_kind
                .as_str()
        })
        .collect();
    assert!(
        ranked_kinds.contains(KIND_TEST) && ranked_kinds.contains(KIND_MANIFEST),
        "diversity top-10 collapsed into one kind: {ranked_kinds:?}"
    );
    // The first three ranks come from three distinct evidence kinds (the
    // interleave takes one representative per kind per round), and the
    // 90-copy near-duplicate cluster cannot occupy all ten slots: it holds
    // 93 of 99 authorized candidates (~94%), so a proportional
    // (non-diversified) ranking would give it ~9-10 slots, while the
    // interleave caps it at 8 here (1 manifest + 1 test + 8 config).
    let first_three_kinds: BTreeSet<&str> = diversity
        .ranked
        .iter()
        .take(3)
        .map(|scored| {
            candidates
                .iter()
                .find(|item| item.id == scored.id)
                .expect("ranked id exists in pool")
                .evidence_kind
                .as_str()
        })
        .collect();
    assert_eq!(
        first_three_kinds.len(),
        3,
        "interleave must surface three distinct kinds in the first three ranks"
    );
    let config_copies_in_top = diversity
        .ranked
        .iter()
        .filter(|scored| scored.id.starts_with("config-copy-"))
        .count();
    assert!(
        config_copies_in_top <= 8,
        "near-duplicate cluster flooded the top-10: {config_copies_in_top} copies"
    );
    // No ranked item may be the unauthorized candidate.
    assert!(!diversity
        .ranked
        .iter()
        .any(|scored| scored.id == "unauthorized-sealed"));
    for scored in &diversity.ranked {
        assert_eq!(
            scored.reason,
            RerankReason::DiversityDownRanked,
            "diversity ranks must carry the diversity reason"
        );
    }

    // --- Deterministic fallback: missing scorer, declining scorer and an
    // --- elapsed deadline all produce the identical baseline order.
    let baseline = rerank_authorized_candidates(&RerankRequest {
        candidates: candidates.clone(),
        mode: RerankMode::LocalPluggedScorer,
        top_k: 10,
        scorer: None,
        deadline_elapsed: false,
    });
    let declined = rerank_authorized_candidates(&RerankRequest {
        candidates: candidates.clone(),
        mode: RerankMode::LocalPluggedScorer,
        top_k: 10,
        scorer: Some(&DecliningScorer),
        deadline_elapsed: false,
    });
    let timed_out = rerank_authorized_candidates(&RerankRequest {
        candidates: candidates.clone(),
        mode: RerankMode::OptionalScorer,
        top_k: 10,
        scorer: Some(&DecliningScorer),
        deadline_elapsed: true,
    });
    for outcome in [&baseline, &declined, &timed_out] {
        assert!(outcome.fallback_applied, "every degraded run falls back");
        assert!(outcome.ground_truth_preserved);
        let ids: Vec<&str> = outcome.ranked.iter().map(|item| item.id.as_str()).collect();
        let mut expected = ids.clone();
        expected.sort_unstable();
        assert_eq!(ids, expected, "fallback order is id-ascending");
        for scored in &outcome.ranked {
            assert_score_close(scored.score, 0.0);
            assert_eq!(scored.reason, RerankReason::BaselineOrder);
        }
    }
    assert_eq!(baseline.ranked, declined.ranked);
    assert_eq!(declined.ranked, timed_out.ranked);
    assert!(timed_out.timeout_simulated);
    assert!(!baseline.timeout_simulated);
    assert!(!declined.timeout_simulated);

    // --- A working scorer still runs (no fallback) and ranks by its own
    // --- score: the config-body copies outrank everything else.
    let scored = rerank_authorized_candidates(&RerankRequest {
        candidates: candidates.clone(),
        mode: RerankMode::OptionalScorer,
        top_k: 10,
        scorer: Some(&ConfigBodyScorer),
        deadline_elapsed: false,
    });
    assert!(!scored.fallback_applied);
    assert!(scored.ground_truth_preserved);
    assert_eq!(scored.ranked.len(), 10);
    for scored_item in &scored.ranked {
        assert_eq!(scored_item.reason, RerankReason::ScorerScored);
        assert_score_close(scored_item.score, 1.0);
        assert!(scored_item.id.starts_with("config-copy-"));
    }

    // --- Ground truth: no rerank run ever edits a diff fact digest. ---
    let all_outcomes: [RerankOutcome; 4] = [diversity, baseline, declined, scored];
    for outcome in &all_outcomes {
        assert!(outcome.ground_truth_preserved);
        for scored_item in &outcome.ranked {
            let expected_digest = candidates
                .iter()
                .find(|item| item.id == scored_item.id)
                .expect("ranked id exists in pool")
                .diff_fact_digest
                .clone();
            assert_eq!(
                scored_item.diff_fact_digest, expected_digest,
                "rerank edited the ground-truth digest of {}",
                scored_item.id
            );
        }
    }
    // The candidate pool itself (and therefore every ground-truth digest) is
    // untouched by the whole run.
    assert_eq!(digest_map(&candidates), before);

    // top_k == 0 yields empty ranks while still reporting the pre-filter.
    let zero = rerank_authorized_candidates(&RerankRequest {
        candidates: candidates.clone(),
        mode: RerankMode::DiversityDedup,
        top_k: 0,
        scorer: None,
        deadline_elapsed: false,
    });
    assert!(zero.ranked.is_empty());
    assert_eq!(zero.unauthorized_blocked, 1);
    assert_eq!(zero.authorized_count, 100);
}

/// A deterministic per-query retrieval function for the benchmark scenario.
///
/// * `q-good` retrieves 4 ground-truth ids plus 6 in-sample repeats of the
///   first id (duplicate family pressure); its must-hit sample hits.
/// * `q-miss` retrieves ids that match no ground truth; its must-hit sample
///   misses.
/// * `q-empty` retrieves one id but has no ground truth at all (empty GT),
///   so it is isolated from the recall average.
fn benchmark_retrieval(query: &str) -> Vec<String> {
    let id = |name: &str| format!("ret-{name}");
    match query {
        "q-good" => {
            let mut retrieved = vec![id("good-1"), id("good-2"), id("good-3"), id("good-4")];
            for _ in 0..6 {
                retrieved.push(id("good-1"));
            }
            retrieved
        }
        "q-miss" => vec![id("miss-x"), id("miss-y"), id("miss-z")],
        "q-empty" => vec![id("empty-x")],
        _ => Vec::new(),
    }
}

#[test]
fn benchmark_recomputes_metrics_per_tier_without_extrapolation() {
    let id = |name: &str| format!("ret-{name}");
    let samples = vec![
        BenchSample {
            id: "s-good".to_string(),
            query: "q-good".to_string(),
            ground_truth_ids: vec![id("good-1"), id("good-2"), id("good-3")],
            must_hit: true,
        },
        BenchSample {
            id: "s-miss".to_string(),
            query: "q-miss".to_string(),
            ground_truth_ids: vec![id("hit-never"), id("hit-also-never")],
            must_hit: true,
        },
        BenchSample {
            id: "s-empty".to_string(),
            query: "q-empty".to_string(),
            ground_truth_ids: Vec::new(),
            must_hit: false,
        },
    ];

    // --- Metric helpers behave per contract on degenerate inputs. ---
    assert!(compute_recall_at_k(&[], &[id("x")], 10).is_none());
    assert!(compute_precision_at_k(&[id("x")], &[], 10).is_none());
    assert_score_close(
        compute_recall_at_k(&[id("g1"), id("g2")], &[id("g1"), id("z")], 10).unwrap(),
        0.5,
    );
    assert_score_close(
        compute_precision_at_k(&[id("g1")], &[id("g1"), id("z")], 10).unwrap(),
        0.5,
    );

    // --- Execute only the 1k tier; 10k and 100k stay explicit. ---
    let results = run_retrieval_benchmark(&BenchmarkRequest {
        samples: samples.clone(),
        executed_tiers: vec![BenchScaleTier::Tier1k],
        retrieval: &benchmark_retrieval,
        disk_bytes_per_query: 4096,
        peak_memory_bytes: 8192,
        model_calls: 3,
        p95_latency_ms: 12.5,
    });

    assert_eq!(results.len(), 3);
    assert_eq!(results[0].tier, BenchScaleTier::Tier1k);
    assert_eq!(results[1].tier, BenchScaleTier::Tier10k);
    assert_eq!(results[2].tier, BenchScaleTier::Tier100k);

    // Unexecuted tiers stay explicit: no metrics, never extrapolated.
    for result in &results[1..] {
        assert_eq!(result.status, TierStatus::NotExecuted);
        assert!(result.metrics.is_none());
        assert!(
            !result.extrapolated,
            "unexecuted {:?} must never extrapolate",
            result.tier
        );
    }

    // Executed tier: metrics recomputed from its own run.
    let tier1k = &results[0];
    assert_eq!(tier1k.status, TierStatus::Executed);
    assert!(!tier1k.extrapolated);
    let metrics = tier1k.metrics.as_ref().expect("executed tier has metrics");

    // Recall@10: q-good = 3/3, q-miss = 0/2; q-empty excluded entirely.
    assert_score_close(metrics.recall_at_10.expect("recall present"), 0.5);
    assert_eq!(metrics.empty_ground_truth_count, 1);

    // Precision@10 over non-empty windows: q-good = 9/10 (good-1 x7, good-2,
    // good-3 hit GT; good-4 is outside GT), q-miss = 0/3, q-empty = 0/1.
    assert_score_close(
        metrics.precision_at_10.expect("precision present"),
        (9.0 / 10.0 + 0.0 + 0.0) / 3.0,
    );

    // Duplicate family ratio: q-good contributes 6 repeat slots of its 10,
    // q-miss contributes 3 slots and q-empty 1 slot with no repeats, so
    // 6 of 14 total top-10 slots are duplicates.
    assert_score_close(metrics.duplicate_family_ratio, 6.0 / 14.0);

    // Must-hit validation: s-good hits, s-miss misses.
    assert_eq!(metrics.must_hit_missed, vec!["s-miss".to_string()]);

    // Bookkeeping fields are recorded verbatim for this tier's run.
    assert_eq!(metrics.peak_memory_bytes, 8192);
    assert_eq!(metrics.disk_bytes, 4096 * 3);
    assert_eq!(metrics.model_calls, 3);
    assert_score_close(metrics.p95_latency_ms, 12.5);

    // --- Per-tier recomputation: executing more tiers changes nothing for
    // --- the already-executed one and still never extrapolates.
    let all_tiers = run_retrieval_benchmark(&BenchmarkRequest {
        samples: samples.clone(),
        executed_tiers: vec![
            BenchScaleTier::Tier1k,
            BenchScaleTier::Tier10k,
            BenchScaleTier::Tier100k,
        ],
        retrieval: &benchmark_retrieval,
        disk_bytes_per_query: 4096,
        peak_memory_bytes: 8192,
        model_calls: 3,
        p95_latency_ms: 12.5,
    });
    assert_eq!(all_tiers[0], *tier1k, "re-running does not change tier 1k");
    for result in &all_tiers {
        assert_eq!(result.status, TierStatus::Executed);
        assert!(
            !result.extrapolated,
            "no tier may be extrapolated, including {:?}",
            result.tier
        );
        let tier_metrics = result.metrics.as_ref().expect("executed metrics");
        assert_eq!(
            tier_metrics.must_hit_missed,
            vec!["s-miss".to_string()],
            "each tier validates must-hit from its own run"
        );
    }
}
