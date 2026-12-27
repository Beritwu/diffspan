//! Swappable evidence reranker, real retrieval pipeline wiring, and
//! multi-scale on-disk retrieval benchmark for the private retrieval/rerank
//! lane.
//!
//! Three coordinated surfaces live here:
//!
//! * **Swappable evidence reranker** ([`RerankMode`], [`EvidenceScorer`],
//!   [`rerank_authorized_candidates`]): re-ranks pre-filtered authorized
//!   candidates by evidence quality. Unauthorized candidates are blocked
//!   **before** any scoring, indexing or ranking, so they never reach the
//!   scorer and never leak through counts other than
//!   [`RerankOutcome::unauthorized_blocked`]. Ranking order is strictly
//!   separated from ground-truth diff facts: [`RerankOutcome`] never edits a
//!   candidate's [`RerankCandidate::diff_fact_digest`] and always reports
//!   [`RerankOutcome::ground_truth_preserved`] `true`. When the local scorer
//!   is missing, errors, reports a timeout (`timeout_simulated` or an elapsed
//!   deadline) or carries no weights, the reranker falls back deterministically
//!   to a fixed order and sets [`RerankOutcome::fallback_applied`] `true`.
//!   [`RerankMode::DiversityDedup`] and [`RerankMode::DiversityMmr`] down-rank
//!   near-duplicate evidence clusters so distinct evidence kinds/families
//!   surface in the top-K.
//! * **Real retrieval-to-rerank pipeline** ([`run_real_pipeline_rerank`],
//!   [`LinearFeatureWeights`], [`verify_exact_diff_verdict`]): extracts
//!   [`searchable_segments::extract_searchable_segments`], builds and queries
//!   a [`bm25_index::Bm25Index`], collects [`candidate_retrieval::search_candidates`]
//!   signals, and applies [`RerankMode::None`], [`RerankMode::Sag2Heuristic`],
//!   [`RerankMode::DiversityMmr`], or [`RerankMode::LocalLinearFeatureRerank`]
//!   with automatic BM25 deterministic fallback and exact [`crate::compare`]
//!   verdict verification.
//! * **Multi-scale retrieval benchmark** ([`BenchScaleTier`], [`BenchSample`],
//!   [`compute_recall_at_k`], [`compute_precision_at_k`],
//!   [`run_retrieval_benchmark`], [`run_real_disk_benchmark`]): measures
//!   Recall@10, Precision@10, duplicate-family ratio, wall-clock `p95_latency_ms`,
//!   measured working-set memory and real on-disk index/corpus sizes per
//!   explicit scale tier (`1_000`, `10_000`, `100_000`). Queries with empty
//!   ground truth are reported separately in
//!   [`BenchVariantMetrics::empty_ground_truth_count`] and never inflate
//!   recall. Tiers that were not executed stay [`TierStatus::NotExecuted`]
//!   with `extrapolated: false` — the benchmark never extrapolates a larger
//!   tier from a smaller run.
//!
//! This module is read-only toward source corpora: [`run_real_disk_benchmark`]
//! writes synthetic benchmark files only under the caller-supplied benchmark
//! root directory.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

use diff_core::{CompareMode, CompareRequest, ContentRevision, ProfileRef, SourceInput};
use serde::{Deserialize, Serialize};

use crate::bm25_index::{Bm25Index, IndexConfig, SearchOutcome};
use crate::candidate_retrieval::{
    search_candidates, CandidateCorpusFile, CandidateMatch, CandidateSearchEntry,
    CandidateSearchQuery,
};
use crate::compare;
use crate::searchable_segments::{extract_searchable_segments, SegmentInput};
use crate::types::{ByteInput, CompareInput, CompareOutcome, SdkRequest};

/// Version recorded by the pure BM25 + candidate-retrieval baseline.
const BM25_BASELINE_SCORER_VERSION: &str = "bm25-retrieval-baseline-v1";
/// Version recorded when a linear/plugged scorer falls back to BM25 baseline.
const BM25_FALLBACK_SCORER_VERSION: &str = "bm25-fallback-v1";
/// Version recorded by the SAG2 structural + density + affinity heuristic.
const SAG2_HEURISTIC_SCORER_VERSION: &str = "sag2-heuristic-v1";
/// Version recorded by the Maximal Marginal Relevance diversity reranker.
const DIVERSITY_MMR_SCORER_VERSION: &str = "diversity-mmr-v1";
/// Default MMR trade-off parameter balancing relevance (`lambda`) vs novelty.
const DEFAULT_MMR_LAMBDA: f64 = 0.55;

/// Reranking strategy for [`rerank_authorized_candidates`] and
/// [`run_real_pipeline_rerank`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RerankMode {
    /// No model: deterministic baseline order (candidate id ascending), with
    /// every candidate at score `0.0`.
    NoModelBaseline,
    /// Pure retrieval baseline: uses [`Bm25Index`] and
    /// [`candidate_retrieval::search_candidates`] without additional neural or
    /// heuristic reranking.
    None,
    /// Diversity deduplication: candidates are grouped by evidence kind and
    /// interleaved one representative per kind per round, so near-duplicate
    /// clusters are down-ranked and distinct evidence kinds surface in the
    /// top-K.
    DiversityDedup,
    /// SAG2 heuristic reranker combining structural clues, authorized
    /// evidence density, and path affinity on top of BM25 retrieval signals.
    Sag2Heuristic,
    /// Maximal Marginal Relevance (MMR) deduplication: iteratively balances
    /// base relevance against pairwise shingle/clone-family similarity so
    /// distinct evidence families surface ahead of near-duplicate clones.
    DiversityMmr,
    /// Local plugged scorer: the supplied [`EvidenceScorer`] ranks every
    /// authorized candidate; a missing scorer, a scorer error or an elapsed
    /// deadline falls back deterministically.
    LocalPluggedScorer,
    /// Optional scorer: same semantics as [`RerankMode::LocalPluggedScorer`];
    /// `None` is an accepted scorer and triggers the deterministic fallback.
    OptionalScorer,
    /// Local swappable linear feature reranker: combines normalized BM25,
    /// shingle containment, token Jaccard, structural clues, path affinity,
    /// and evidence density weights; falls back deterministically to the BM25
    /// baseline when weights are missing/invalid or the deadline has elapsed.
    LocalLinearFeatureRerank,
}

/// One evidence candidate eligible for reranking.
///
/// [`diff_fact_digest`](RerankCandidate::diff_fact_digest) carries the
/// ground-truth diff fact digest. Reranking only reorders candidates; it
/// never edits this field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerankCandidate {
    /// Stable candidate identifier (deterministic tie-break key).
    pub id: String,
    /// Ground-truth diff fact digest. Never edited by reranking; callers may
    /// compare it across runs to prove ground-truth preservation.
    pub diff_fact_digest: String,
    /// Authorization scope the candidate belongs to.
    pub scope_id: String,
    /// Evidence kind used by [`RerankMode::DiversityDedup`] to group
    /// near-duplicate clusters (for example `config`, `test`, `manifest`).
    pub evidence_kind: String,
    /// Evidence content bytes (opaque to the reranker; passed to scorers).
    pub content: Vec<u8>,
    /// Whether this candidate is authorized for the query. Unauthorized
    /// candidates are blocked before any reranking.
    pub authorized: bool,
}

/// Why one candidate was ranked where it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RerankReason {
    /// The candidate was ranked by the pluggable scorer's score.
    ScorerScored,
    /// The candidate kept the deterministic baseline order (score `0.0`, id
    /// ascending).
    BaselineOrder,
    /// The candidate kept the pure offline BM25 + candidate-retrieval
    /// baseline order (either in [`RerankMode::None`] or after deterministic
    /// fallback).
    Bm25BaselineOrder,
    /// The candidate was placed by the diversity deduplication interleave
    /// (near-duplicate clusters down-ranked).
    DiversityDownRanked,
    /// The candidate was scored by [`RerankMode::Sag2Heuristic`].
    Sag2HeuristicScored,
    /// The candidate was selected by [`RerankMode::DiversityMmr`] after
    /// balancing relevance and clone-family novelty.
    DiversityMmrSelected,
    /// The candidate was scored by [`RerankMode::LocalLinearFeatureRerank`].
    LinearFeatureScored,
    /// The candidate was blocked as unauthorized before any reranking.
    UnauthorizedBlocked,
}

/// One candidate after reranking, in ranked order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoredCandidate {
    /// Candidate identifier (equals the input [`RerankCandidate::id`]).
    pub id: String,
    /// Ground-truth diff fact digest, copied verbatim from the input
    /// candidate and never edited by reranking.
    pub diff_fact_digest: String,
    /// Ranking score (higher is better). `0.0` in baseline fallback order.
    pub score: f64,
    /// Why this candidate sits at its rank.
    pub reason: RerankReason,
}

/// Outcome of [`rerank_authorized_candidates`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RerankOutcome {
    /// Ranked candidates (score descending, candidate id ascending on ties),
    /// truncated to `top_k`. Empty when `top_k == 0`.
    pub ranked: Vec<ScoredCandidate>,
    /// Number of candidates blocked before any scoring because they are
    /// unauthorized. The only count that ever mentions them.
    pub unauthorized_blocked: usize,
    /// Number of candidates that passed the authorization pre-filter and
    /// entered ranking.
    pub authorized_count: usize,
    /// `true` when the local scorer was missing, errored or timed out and the
    /// deterministic fallback order was applied instead.
    pub fallback_applied: bool,
    /// `true` when the scorer's deadline had already elapsed at call time
    /// (simulated or real timeout signal).
    pub timeout_simulated: bool,
    /// Always `true`: reranking only reorders candidates and never edits
    /// ground-truth diff facts.
    pub ground_truth_preserved: bool,
}

/// Pluggable evidence scorer for [`RerankMode::LocalPluggedScorer`] and
/// [`RerankMode::OptionalScorer`].
///
/// A scorer that returns `None` for any candidate (missing weights, internal
/// error, elapsed deadline) triggers the deterministic reranker fallback; the
/// reranker never panics on scorer output.
pub trait EvidenceScorer {
    /// Score one authorized candidate.
    ///
    /// Return `Some(score)` (higher is better) to rank the candidate, or
    /// `None` to signal that scoring is unavailable — the reranker then
    /// applies its deterministic fallback and reports
    /// [`RerankOutcome::fallback_applied`] `true`.
    fn score(&self, candidate: &RerankCandidate, deadline_elapsed: bool) -> Option<f64>;

    /// Number of model calls this scorer performed. Deterministic scorers
    /// return `0`; the value is only reported, never enforced.
    fn model_calls_performed(&self) -> usize {
        0
    }
}

/// Reranking request for [`rerank_authorized_candidates`].
///
/// Holds the scorer by reference (like the verification lane's lookup
/// closures) so the request stays constructible in callers without an owned
/// scorer box.
pub struct RerankRequest<'a> {
    /// Candidates offered for reranking. Unauthorized candidates are blocked
    /// before any scoring, indexing or ranking.
    pub candidates: Vec<RerankCandidate>,
    /// Reranking strategy to apply.
    pub mode: RerankMode,
    /// Maximum number of ranked candidates to return. `0` yields empty
    /// [`RerankOutcome::ranked`] while still reporting the pre-filter counts.
    pub top_k: usize,
    /// Pluggable scorer. `None` is accepted in every mode and triggers the
    /// deterministic fallback in scorer modes.
    pub scorer: Option<&'a dyn EvidenceScorer>,
    /// Whether the scorer's time budget had already elapsed when the call
    /// starts (simulated timeout signal). When `true`, scorer modes apply the
    /// deterministic fallback without consulting the scorer.
    pub deadline_elapsed: bool,
}

impl std::fmt::Debug for RerankRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RerankRequest")
            .field("candidates", &self.candidates)
            .field("mode", &self.mode)
            .field("top_k", &self.top_k)
            .field("has_scorer", &self.scorer.is_some())
            .field("deadline_elapsed", &self.deadline_elapsed)
            .finish()
    }
}

/// Local swappable feature weights for [`RerankMode::LocalLinearFeatureRerank`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinearFeatureWeights {
    /// Human-readable version identifier of this weight set.
    pub scorer_version: String,
    /// Weight on normalized BM25 score.
    pub bm25_weight: f64,
    /// Weight on shingle containment from [`candidate_retrieval`].
    pub shingle_containment_weight: f64,
    /// Weight on token Jaccard from [`candidate_retrieval`].
    pub token_jaccard_weight: f64,
    /// Weight on SAG2 structural clues score.
    pub structural_clue_weight: f64,
    /// Weight on query-to-path affinity score.
    pub path_affinity_weight: f64,
    /// Weight on authorized evidence density score.
    pub evidence_density_weight: f64,
    /// Additive bonus when an exact fingerprint match fires.
    pub exact_fingerprint_bonus: f64,
}

impl Default for LinearFeatureWeights {
    fn default() -> Self {
        Self {
            scorer_version: "linear-feature-v1".to_string(),
            bm25_weight: 0.45,
            shingle_containment_weight: 0.15,
            token_jaccard_weight: 0.10,
            structural_clue_weight: 0.15,
            path_affinity_weight: 0.10,
            evidence_density_weight: 0.15,
            exact_fingerprint_bonus: 0.25,
        }
    }
}

impl LinearFeatureWeights {
    /// Returns `true` when every numeric weight is finite.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.scorer_version.trim().is_empty()
            && self.bm25_weight.is_finite()
            && self.shingle_containment_weight.is_finite()
            && self.token_jaccard_weight.is_finite()
            && self.structural_clue_weight.is_finite()
            && self.path_affinity_weight.is_finite()
            && self.evidence_density_weight.is_finite()
            && self.exact_fingerprint_bonus.is_finite()
    }
}

/// One real document entering the [`run_real_pipeline_rerank`] pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineDocument {
    /// Stable document identifier.
    pub doc_id: String,
    /// Authorization scope owning this document.
    pub scope_id: String,
    /// Relative object path used for root checks, `secret/` masking, and
    /// path-affinity scoring.
    pub object_path: String,
    /// Logical evidence kind (e.g. `config`, `test`, `manifest`, `source`).
    pub evidence_kind: String,
    /// Raw document bytes.
    pub bytes: Vec<u8>,
}

/// Request envelope for [`run_real_pipeline_rerank`].
#[derive(Debug, Clone, PartialEq)]
pub struct RealPipelineRerankRequest<'a> {
    /// Query text evaluated against [`Bm25Index`] and [`candidate_retrieval`].
    pub query: String,
    /// Scopes authorized to view fragments and documents.
    pub authorized_scopes: Vec<String>,
    /// Path prefixes authorized for [`candidate_retrieval`].
    pub authorized_roots: Vec<String>,
    /// Candidate corpus documents (unauthorized items are blocked before any
    /// indexing or scoring).
    pub documents: Vec<PipelineDocument>,
    /// Optional `(label, bytes)` baseline pair used to verify that reranking
    /// never alters exact [`crate::compare`] diff verdicts or digests.
    pub reference_left: Option<(String, Vec<u8>)>,
    /// Reranking mode to execute.
    pub mode: RerankMode,
    /// Maximum ranked documents to return (`0` yields an empty list).
    pub top_k: usize,
    /// MMR relevance/diversity trade-off in `[0.0, 1.0]` used by
    /// [`RerankMode::DiversityMmr`].
    pub mmr_lambda: f64,
    /// Optional local linear feature weights for
    /// [`RerankMode::LocalLinearFeatureRerank`]. `None` triggers deterministic
    /// fallback to BM25 baseline.
    pub linear_weights: Option<&'a LinearFeatureWeights>,
    /// Timeout signal. When `true`, weight/plugged scorer modes fall back
    /// deterministically to the BM25 baseline without consulting weights.
    pub deadline_elapsed: bool,
}

/// Detailed per-candidate explanation and ground-truth diff provenance emitted
/// by [`run_real_pipeline_rerank`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelineCandidateSummary {
    /// Candidate document identifier.
    pub doc_id: String,
    /// Object path inside its authorized scope.
    pub object_path: String,
    /// Authorization scope recorded for this result.
    pub scope_id: String,
    /// Evidence kind label.
    pub evidence_kind: String,
    /// Canonical clone-family signature derived from normalized content
    /// shingles and kind so near-duplicate families can be tracked cleanly.
    pub clone_family: String,
    /// Ground-truth digest (`ContentRevision::of_bytes(&doc.bytes)`).
    pub diff_fact_digest: String,
    /// Exact [`crate::compare`] verdict summary against `reference_left` when
    /// supplied (`None` when `reference_left` is omitted).
    pub exact_diff_verdict: Option<String>,
    /// Raw BM25 score from [`Bm25Index`].
    pub bm25_score: f64,
    /// Raw candidate recall score from [`candidate_retrieval`].
    pub retrieval_score: f64,
    /// SAG2 structural clue sub-score.
    pub sag2_structural_score: f64,
    /// Authorized evidence density sub-score.
    pub evidence_density_score: f64,
    /// Query-to-path affinity sub-score.
    pub path_affinity_score: f64,
    /// Similarity penalty applied during [`RerankMode::DiversityMmr`].
    pub diversity_penalty: f64,
    /// Final reranking score used for ordering.
    pub rerank_score: f64,
    /// Scorer version that produced `rerank_score`.
    pub scorer_version: String,
    /// Authorization scope confirmed before scoring.
    pub authorized_scope: String,
    /// Human-readable scoring rationale.
    pub rationale: String,
    /// Reason enum describing why this candidate sits at its rank.
    pub reason: RerankReason,
}

/// Outcome of [`run_real_pipeline_rerank`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealPipelineRerankOutcome {
    /// Ranked candidate summaries truncated to `top_k`.
    pub ranked: Vec<PipelineCandidateSummary>,
    /// Count of documents excluded before indexing/scoring due to scope,
    /// root, or `secret/` restrictions.
    pub unauthorized_blocked: usize,
    /// Count of authorized non-gapped segments extracted via
    /// [`extract_searchable_segments`].
    pub authorized_segment_count: usize,
    /// Total hits returned by [`Bm25Index::search`] before top-K truncation.
    pub bm25_hit_count: usize,
    /// Number of recalled candidates from [`search_candidates`].
    pub candidate_recall_count: usize,
    /// `true` when timeout or missing/invalid weights triggered BM25 fallback.
    pub fallback_applied: bool,
    /// Mirrors whether a timeout was active at call time.
    pub timeout_simulated: bool,
    /// Always `true`: ground-truth diff verdicts and digests are untouched.
    pub ground_truth_preserved: bool,
    /// Scorer version string recorded for this run.
    pub scorer_version: String,
    /// Sorted list of authorized scopes actually queried.
    pub authorized_scopes_used: Vec<String>,
    /// Number of distinct clone families present in `ranked`.
    pub distinct_families_in_top_k: usize,
    /// Fraction of `ranked` slots occupied by repeats of a previously seen
    /// clone family.
    pub duplicate_family_ratio: f64,
}

/// Compare `left_bytes` and `right_bytes` through [`crate::compare`] in
/// [`CompareMode::Exact`], returning `(diff_fact_digest, verdict_summary)`.
///
/// Rerankers call this only to attach immutable ground-truth provenance and
/// never modify the returned digest or verdict.
#[must_use]
pub fn verify_exact_diff_verdict(
    left_label: &str,
    left_bytes: &[u8],
    right_label: &str,
    right_bytes: &[u8],
) -> (String, String) {
    let left_revision = ContentRevision::of_bytes(left_bytes);
    let right_revision = ContentRevision::of_bytes(right_bytes);
    let digest = right_revision.0.clone();
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            format!("rerank-verify-{right_label}"),
            left_label,
            CompareMode::Exact,
            SourceInput::new(left_label).with_revision(left_revision),
            SourceInput::new(right_label).with_revision(right_revision),
        )
        .with_profile(ProfileRef::new("bytes/exact", "1")),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left_bytes),
            right: ByteInput::bytes(right_bytes),
        },
    };
    let response = compare(&request);
    let verdict = match &response.outcome {
        CompareOutcome::Pair { result } => {
            let bytes_verdict = serde_json::to_string(&result.bytes.verdict)
                .unwrap_or_else(|_| "\"unknown\"".to_string());
            let semantic_verdict = serde_json::to_string(&result.semantic.verdict)
                .unwrap_or_else(|_| "\"unknown\"".to_string());
            format!(
                "bytes:{};semantic:{}",
                bytes_verdict.trim_matches('"'),
                semantic_verdict.trim_matches('"')
            )
        }
        CompareOutcome::Error { error } => format!("error:{}", error.message),
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => "directory".to_string(),
    };
    (digest, verdict)
}

/// Append one normalized ASCII identifier token, dropping single-character
/// runs (matching the original tokenizer's minimum length of two).
fn push_ascii_norm_token(current: &mut String, out: &mut Vec<String>) {
    if current.len() >= 2 {
        out.push(std::mem::take(current));
    } else {
        current.clear();
    }
}

/// Append normalized tokens for one contiguous CJK run: the whole run plus
/// `2..=4`-character sliding windows for longer runs. Runs of one or two
/// characters emit individual characters (plus the bigram for a two-char run)
/// so short Chinese words match cleanly.
fn push_cjk_norm_tokens(run: &mut Vec<char>, out: &mut Vec<String>) {
    if run.is_empty() {
        return;
    }
    let len = run.len();
    if len <= 2 {
        for ch in run.iter() {
            out.push(ch.to_string());
        }
        if len == 2 {
            out.push(run.iter().collect());
        }
    } else {
        out.push(run.iter().collect());
        for width in 2..=4 {
            if width <= len {
                for window in run.windows(width) {
                    out.push(window.iter().collect());
                }
            }
        }
    }
    run.clear();
}

/// Extract deterministic normalized ASCII identifier and CJK tokens from
/// UTF-8 text.
fn extract_norm_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut cjk_run: Vec<char> = Vec::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            push_cjk_norm_tokens(&mut cjk_run, &mut out);
            current.push(ch.to_ascii_lowercase());
        } else if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            push_ascii_norm_token(&mut current, &mut out);
            cjk_run.push(ch);
        } else {
            push_ascii_norm_token(&mut current, &mut out);
            push_cjk_norm_tokens(&mut cjk_run, &mut out);
        }
    }
    push_ascii_norm_token(&mut current, &mut out);
    push_cjk_norm_tokens(&mut cjk_run, &mut out);
    out
}

/// Build deterministic 4-byte FNV-1a shingle fingerprints over normalized text
/// (whitespace collapsed) so near-duplicate variants share high shingle overlap.
fn normalized_shingle_set(bytes: &[u8]) -> BTreeSet<u64> {
    let text = String::from_utf8_lossy(bytes);
    let collapsed: Vec<u8> = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .into_bytes();
    let mut shingles = BTreeSet::new();
    if collapsed.len() < 4 {
        if !collapsed.is_empty() {
            let mut hash = 0xcbf2_9ce4_8422_2325u64;
            for b in collapsed {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
            shingles.insert(hash);
        }
        return shingles;
    }
    for win in collapsed.windows(4) {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &b in win {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        shingles.insert(hash);
    }
    shingles
}

/// Jaccard similarity in `[0.0, 1.0]` between two shingle sets.
fn shingle_jaccard(a: &BTreeSet<u64>, b: &BTreeSet<u64>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let intersection = a.intersection(b).count();
    let union = a.len() + b.len() - intersection;
    if union == 0 {
        0.0
    } else {
        intersection as f64 / union as f64
    }
}

/// Compute a canonical clone-family key from the dominant low-hash shingles
/// and evidence kind so near-duplicate clones share a family label while
/// distinct evidence files remain distinct.
fn compute_clone_family(shingles: &BTreeSet<u64>, evidence_kind: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    // Use the first 12 sorted shingle hashes as a min-sketch family signature:
    // near-duplicate files share almost all small shingles and therefore map
    // to the same family key even when small trailing suffixes differ.
    for shingle in shingles.iter().take(12) {
        hash ^= *shingle;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{evidence_kind}:{hash:08x}")
}

/// Pairwise similarity in `[0.0, 1.0]` used by [`RerankMode::DiversityMmr`].
///
/// Strongly penalizes near-duplicate clone families (`shingle_jaccard >= 0.50`
/// or matching `clone_family`), while allowing distinct evidence sources and
/// distinct evidence families to pass with low penalty.
fn pairwise_clone_similarity(
    shingles_a: &BTreeSet<u64>,
    family_a: &str,
    kind_a: &str,
    shingles_b: &BTreeSet<u64>,
    family_b: &str,
    kind_b: &str,
) -> f64 {
    let jaccard = shingle_jaccard(shingles_a, shingles_b);
    let kind_match = if kind_a == kind_b { 0.15 } else { 0.0 };
    if family_a == family_b || jaccard >= 0.50 {
        (0.85 + 0.15 * jaccard).min(1.0)
    } else {
        (0.85 * jaccard + kind_match).min(1.0)
    }
}

/// Score SAG2 structural richness of a text payload in `[0.0, 1.0]`.
fn compute_structural_score(text: &str, shared_structure: usize) -> f64 {
    let mut structural_hits = shared_structure * 2;
    for marker in [
        ":", "=", "{", "}", "[", "]", "fn ", "struct ", "rule", "policy", "assert", "verify",
    ] {
        if text.contains(marker) {
            structural_hits += 1;
        }
    }
    let line_count = text.lines().filter(|line| !line.trim().is_empty()).count();
    let raw = (structural_hits as f64 + (line_count.min(8) as f64) * 0.25) / 10.0;
    raw.min(1.0)
}

/// Score authorized evidence density in `[0.0, 1.0]` using extracted
/// segment completeness and informative token diversity.
fn compute_evidence_density(text: &str, derived_term_count: usize, complete: bool) -> f64 {
    if !complete || text.trim().is_empty() {
        return 0.0;
    }
    let tokens = extract_norm_tokens(text);
    if tokens.is_empty() {
        return 0.0;
    }
    let unique: BTreeSet<&str> = tokens.iter().map(String::as_str).collect();
    let type_token_ratio = unique.len() as f64 / tokens.len() as f64;
    let info_density = ((unique.len() + derived_term_count / 2).min(24) as f64) / 24.0;
    (0.55 * info_density + 0.45 * type_token_ratio).min(1.0)
}

/// Score query-to-path affinity in `[0.0, 1.0]`.
fn compute_path_affinity(object_path: &str, evidence_kind: &str, query: &str) -> f64 {
    let query_tokens: BTreeSet<String> = extract_norm_tokens(query).into_iter().collect();
    let path_tokens: BTreeSet<String> = extract_norm_tokens(object_path).into_iter().collect();
    let overlap = query_tokens.intersection(&path_tokens).count();
    let overlap_score = if query_tokens.is_empty() {
        0.0
    } else {
        (overlap as f64 / query_tokens.len().min(4) as f64).min(1.0)
    };
    let lower_path = object_path.to_ascii_lowercase();
    let canonical_bonus = if lower_path.contains("/src/")
        || lower_path.contains("/config/")
        || lower_path.contains("/tests/")
        || lower_path.contains("/manifest")
        || lower_path.starts_with("corpus/")
    {
        0.25
    } else {
        0.0
    };
    let kind_bonus = if !evidence_kind.is_empty()
        && query_tokens.contains(&evidence_kind.to_ascii_lowercase())
    {
        0.20
    } else {
        0.0
    };
    (0.65 * overlap_score + canonical_bonus + kind_bonus).min(1.0)
}

/// Check whether `object_path` lies under at least one prefix in
/// `authorized_roots`. An empty `authorized_roots` slice matches nothing.
fn path_within_roots(object_path: &str, authorized_roots: &[String]) -> bool {
    authorized_roots.iter().any(|root| {
        if root.is_empty() {
            return false;
        }
        object_path == root
            || object_path
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\'))
    })
}

/// Strip the internal `seg-` prefix added by [`document_to_segment_input`].
fn strip_seg_prefix(id: &str) -> &str {
    id.strip_prefix("seg-").unwrap_or(id)
}

/// Build a [`SegmentInput`] from a [`PipelineDocument`].
fn document_to_segment_input(doc: &PipelineDocument) -> SegmentInput {
    let text = String::from_utf8_lossy(&doc.bytes).into_owned();
    let len = text.len();
    SegmentInput {
        segment_id: format!("seg-{}", doc.doc_id),
        scope_id: doc.scope_id.clone(),
        object_path: doc.object_path.clone(),
        revision: ContentRevision::of_bytes(&doc.bytes),
        parser_version: "rerank-bench/1".to_string(),
        source_text: text,
        missing_ranges: Vec::new(),
        byte_ranges: if len == 0 { vec![] } else { vec![(0, len)] },
        line: Some(1),
        column: Some("1".to_string()),
        field_name: Some(doc.evidence_kind.clone()),
    }
}

/// Intermediate per-document features produced by the real retrieval stage.
struct ExtractedFeatures {
    doc_index: usize,
    clone_family: String,
    shingles: BTreeSet<u64>,
    diff_fact_digest: String,
    bm25_score: f64,
    retrieval_score: f64,
    shingle_containment: f64,
    token_jaccard: f64,
    exact_fingerprint: bool,
    sag2_structural_score: f64,
    evidence_density_score: f64,
    path_affinity_score: f64,
}

/// Pre-built authorization-filtered index bundle reusable across multiple
/// queries (used directly by [`run_real_disk_benchmark`] so each tier builds
/// its inverted index once).
struct SharedPipelineIndex<'a> {
    authorized_docs: Vec<&'a PipelineDocument>,
    unauthorized_blocked: usize,
    authorized_segment_count: usize,
    segment_by_doc: BTreeMap<String, (usize, bool)>,
    bm25_index: Bm25Index,
    corpus_files: Vec<CandidateCorpusFile>,
    doc_shingles: Vec<BTreeSet<u64>>,
    doc_families: Vec<String>,
    authorized_scopes: Vec<String>,
    authorized_roots: Vec<String>,
}

impl<'a> SharedPipelineIndex<'a> {
    /// Enforce scope, root, and `secret/` rules before building one shared
    /// [`Bm25Index`] and [`CandidateCorpusFile`] pool.
    fn build(
        documents: &'a [PipelineDocument],
        authorized_scopes: &[String],
        authorized_roots: &[String],
    ) -> Self {
        let mut sorted_scopes: BTreeSet<String> = authorized_scopes.iter().cloned().collect();
        let scope_refs: Vec<&str> = sorted_scopes.iter().map(String::as_str).collect();

        let mut authorized_docs = Vec::new();
        let mut segment_inputs = Vec::new();
        let mut unauthorized_blocked = 0usize;

        for doc in documents {
            let scope_ok = sorted_scopes.contains(&doc.scope_id);
            let root_ok = path_within_roots(&doc.object_path, authorized_roots);
            let not_secret =
                !doc.object_path.starts_with("secret/") && !doc.object_path.contains("/secret/");
            if scope_ok && root_ok && not_secret {
                segment_inputs.push(document_to_segment_input(doc));
                authorized_docs.push(doc);
            } else {
                unauthorized_blocked += 1;
            }
        }

        let seg_result = extract_searchable_segments(&scope_refs, &segment_inputs);
        let mut segment_by_doc = BTreeMap::new();
        for seg in &seg_result.segments {
            let doc_id = strip_seg_prefix(&seg.segment_id);
            segment_by_doc.insert(
                doc_id.to_string(),
                (
                    seg.derived_terms.len(),
                    !seg.missing_piece_gap && seg.authorized_raw_text.is_some(),
                ),
            );
        }

        let bm25_index = Bm25Index::build(&segment_inputs, IndexConfig::new("rerank-bench/1", 30));
        let mut corpus_files = Vec::with_capacity(authorized_docs.len());
        let mut doc_shingles = Vec::with_capacity(authorized_docs.len());
        let mut doc_families = Vec::with_capacity(authorized_docs.len());

        for doc in &authorized_docs {
            let shingles = normalized_shingle_set(&doc.bytes);
            let family = compute_clone_family(&shingles, &doc.evidence_kind);
            doc_families.push(family);
            doc_shingles.push(shingles);
            corpus_files.push(CandidateCorpusFile {
                path: doc.object_path.clone(),
                bytes: doc.bytes.clone(),
                revision: Some(ContentRevision::of_bytes(&doc.bytes)),
            });
        }

        if sorted_scopes.is_empty() {
            let _ = &mut sorted_scopes;
        }

        Self {
            authorized_docs,
            unauthorized_blocked,
            authorized_segment_count: seg_result.authorized_total_count,
            segment_by_doc,
            bm25_index,
            corpus_files,
            doc_shingles,
            doc_families,
            authorized_scopes: sorted_scopes.into_iter().collect(),
            authorized_roots: authorized_roots.to_vec(),
        }
    }

    /// Execute one retrieval + reranking pass against the pre-built index.
    #[allow(clippy::too_many_arguments)]
    fn execute_query(
        &self,
        query: &str,
        reference_left: Option<&(String, Vec<u8>)>,
        mode: RerankMode,
        top_k: usize,
        mmr_lambda: f64,
        linear_weights: Option<&LinearFeatureWeights>,
        deadline_elapsed: bool,
    ) -> RealPipelineRerankOutcome {
        let scope_refs: Vec<&str> = self.authorized_scopes.iter().map(String::as_str).collect();
        if self.authorized_docs.is_empty() || scope_refs.is_empty() {
            return RealPipelineRerankOutcome {
                ranked: Vec::new(),
                unauthorized_blocked: self.unauthorized_blocked,
                authorized_segment_count: self.authorized_segment_count,
                bm25_hit_count: 0,
                candidate_recall_count: 0,
                fallback_applied: false,
                timeout_simulated: deadline_elapsed,
                ground_truth_preserved: true,
                scorer_version: BM25_BASELINE_SCORER_VERSION.to_string(),
                authorized_scopes_used: self.authorized_scopes.clone(),
                distinct_families_in_top_k: 0,
                duplicate_family_ratio: 0.0,
            };
        }

        let bm25_limit = self.authorized_docs.len().max(top_k.saturating_mul(8));
        let bm25_hits = match self.bm25_index.search(&scope_refs, query, None, bm25_limit) {
            SearchOutcome::Result(res) => res,
            SearchOutcome::Rejected(_) => {
                return RealPipelineRerankOutcome {
                    ranked: Vec::new(),
                    unauthorized_blocked: self.unauthorized_blocked,
                    authorized_segment_count: self.authorized_segment_count,
                    bm25_hit_count: 0,
                    candidate_recall_count: 0,
                    fallback_applied: false,
                    timeout_simulated: deadline_elapsed,
                    ground_truth_preserved: true,
                    scorer_version: BM25_BASELINE_SCORER_VERSION.to_string(),
                    authorized_scopes_used: self.authorized_scopes.clone(),
                    distinct_families_in_top_k: 0,
                    duplicate_family_ratio: 0.0,
                };
            }
        };
        let mut bm25_by_doc: BTreeMap<String, f64> = BTreeMap::new();
        for hit in &bm25_hits.hits {
            let doc_id = strip_seg_prefix(&hit.doc_id).to_string();
            bm25_by_doc
                .entry(doc_id)
                .and_modify(|s| {
                    if hit.score > *s {
                        *s = hit.score;
                    }
                })
                .or_insert(hit.score);
        }

        let mut search_entries = Vec::new();
        if !query.trim().is_empty() {
            search_entries.push(CandidateSearchEntry::Question(query.to_string()));
        }
        if let Some((left_label, left_bytes)) = reference_left {
            search_entries.push(CandidateSearchEntry::FileExcerpt {
                path: left_label.clone(),
                content: left_bytes.clone(),
            });
        }
        let recall_outcome = search_candidates(&CandidateSearchQuery {
            entries: search_entries,
            authorized_roots: self.authorized_roots.clone(),
            candidate_pool: self.corpus_files.clone(),
            top_k: self.corpus_files.len(),
        });
        let mut match_by_path: BTreeMap<String, &CandidateMatch> = BTreeMap::new();
        for m in &recall_outcome.matches {
            match_by_path.insert(m.path.clone(), m);
        }

        let max_bm25 = bm25_by_doc
            .values()
            .copied()
            .fold(0.0f64, f64::max)
            .max(1e-9);
        let max_retrieval = recall_outcome
            .matches
            .iter()
            .map(|m| m.score)
            .fold(0.0f64, f64::max)
            .max(1e-9);

        let mut features = Vec::new();
        for (idx, doc) in self.authorized_docs.iter().enumerate() {
            let bm25_score = bm25_by_doc.get(&doc.doc_id).copied().unwrap_or(0.0);
            let candidate_match = match_by_path.get(&doc.object_path).copied();
            let retrieval_score = candidate_match.map_or(0.0, |m| m.score);

            // Only candidates with at least one BM25 or candidate_retrieval hit
            // enter active ranking when a non-empty query was issued; if both
            // are empty (e.g. blank query), retain the authorized pool so
            // baseline modes stay total.
            if !query.trim().is_empty() && bm25_score <= 0.0 && retrieval_score <= 0.0 {
                continue;
            }

            let text = String::from_utf8_lossy(&doc.bytes);
            let shared_structure = candidate_match.map_or(0, |m| m.evidence.shared_structure);
            let (derived_terms, seg_complete) = self
                .segment_by_doc
                .get(&doc.doc_id)
                .copied()
                .unwrap_or((0, true));

            features.push(ExtractedFeatures {
                doc_index: idx,
                clone_family: self.doc_families[idx].clone(),
                shingles: self.doc_shingles[idx].clone(),
                diff_fact_digest: ContentRevision::of_bytes(&doc.bytes).0,
                bm25_score,
                retrieval_score,
                shingle_containment: candidate_match
                    .map_or(0.0, |m| m.evidence.shingle_containment),
                token_jaccard: candidate_match.map_or(0.0, |m| m.evidence.token_jaccard),
                exact_fingerprint: candidate_match.is_some_and(|m| m.evidence.fingerprint_exact),
                sag2_structural_score: compute_structural_score(&text, shared_structure),
                evidence_density_score: compute_evidence_density(
                    &text,
                    derived_terms,
                    seg_complete,
                ),
                path_affinity_score: compute_path_affinity(
                    &doc.object_path,
                    &doc.evidence_kind,
                    query,
                ),
            });
        }

        let mut fallback_applied = false;
        let scorer_version: String;
        let mut summaries: Vec<PipelineCandidateSummary>;

        match mode {
            RerankMode::NoModelBaseline => {
                scorer_version = "no-model-baseline-v1".to_string();
                features.sort_by(|a, b| {
                    self.authorized_docs[a.doc_index]
                        .doc_id
                        .cmp(&self.authorized_docs[b.doc_index].doc_id)
                });
                summaries = features
                    .into_iter()
                    .map(|f| {
                        let doc = self.authorized_docs[f.doc_index];
                        PipelineCandidateSummary {
                            doc_id: doc.doc_id.clone(),
                            object_path: doc.object_path.clone(),
                            scope_id: doc.scope_id.clone(),
                            evidence_kind: doc.evidence_kind.clone(),
                            clone_family: f.clone_family,
                            diff_fact_digest: f.diff_fact_digest,
                            exact_diff_verdict: None,
                            bm25_score: f.bm25_score,
                            retrieval_score: f.retrieval_score,
                            sag2_structural_score: f.sag2_structural_score,
                            evidence_density_score: f.evidence_density_score,
                            path_affinity_score: f.path_affinity_score,
                            diversity_penalty: 0.0,
                            rerank_score: 0.0,
                            scorer_version: scorer_version.clone(),
                            authorized_scope: doc.scope_id.clone(),
                            rationale: "baseline doc_id ascending order".to_string(),
                            reason: RerankReason::BaselineOrder,
                        }
                    })
                    .collect();
            }
            RerankMode::None => {
                scorer_version = BM25_BASELINE_SCORER_VERSION.to_string();
                summaries = build_bm25_baseline_summaries(
                    &self.authorized_docs,
                    features,
                    max_bm25,
                    max_retrieval,
                    &scorer_version,
                    "pure bm25 + candidate_retrieval baseline",
                );
            }
            RerankMode::Sag2Heuristic => {
                scorer_version = SAG2_HEURISTIC_SCORER_VERSION.to_string();
                summaries = features
                    .into_iter()
                    .map(|f| {
                        let doc = self.authorized_docs[f.doc_index];
                        let bm25_norm = f.bm25_score / max_bm25;
                        let ret_norm = f.retrieval_score / max_retrieval;
                        let score = 0.35 * bm25_norm
                            + 0.15 * ret_norm
                            + 0.22 * f.sag2_structural_score
                            + 0.16 * f.evidence_density_score
                            + 0.12 * f.path_affinity_score;
                        let rationale = format!(
                            "sag2(bm25_norm={bm25_norm:.3}, struct={:.3}, density={:.3}, path={:.3})",
                            f.sag2_structural_score, f.evidence_density_score, f.path_affinity_score
                        );
                        PipelineCandidateSummary {
                            doc_id: doc.doc_id.clone(),
                            object_path: doc.object_path.clone(),
                            scope_id: doc.scope_id.clone(),
                            evidence_kind: doc.evidence_kind.clone(),
                            clone_family: f.clone_family,
                            diff_fact_digest: f.diff_fact_digest,
                            exact_diff_verdict: None,
                            bm25_score: f.bm25_score,
                            retrieval_score: f.retrieval_score,
                            sag2_structural_score: f.sag2_structural_score,
                            evidence_density_score: f.evidence_density_score,
                            path_affinity_score: f.path_affinity_score,
                            diversity_penalty: 0.0,
                            rerank_score: score,
                            scorer_version: scorer_version.clone(),
                            authorized_scope: doc.scope_id.clone(),
                            rationale,
                            reason: RerankReason::Sag2HeuristicScored,
                        }
                    })
                    .collect();
                sort_summaries_desc(&mut summaries);
            }
            RerankMode::DiversityDedup => {
                scorer_version = "diversity-dedup-v1".to_string();
                let mut groups: BTreeMap<String, Vec<PipelineCandidateSummary>> = BTreeMap::new();
                for f in features {
                    let doc = self.authorized_docs[f.doc_index];
                    let rel = 0.70 * (f.bm25_score / max_bm25)
                        + 0.30 * (f.retrieval_score / max_retrieval);
                    groups.entry(doc.evidence_kind.clone()).or_default().push(
                        PipelineCandidateSummary {
                            doc_id: doc.doc_id.clone(),
                            object_path: doc.object_path.clone(),
                            scope_id: doc.scope_id.clone(),
                            evidence_kind: doc.evidence_kind.clone(),
                            clone_family: f.clone_family,
                            diff_fact_digest: f.diff_fact_digest,
                            exact_diff_verdict: None,
                            bm25_score: f.bm25_score,
                            retrieval_score: f.retrieval_score,
                            sag2_structural_score: f.sag2_structural_score,
                            evidence_density_score: f.evidence_density_score,
                            path_affinity_score: f.path_affinity_score,
                            diversity_penalty: 0.0,
                            rerank_score: rel,
                            scorer_version: scorer_version.clone(),
                            authorized_scope: doc.scope_id.clone(),
                            rationale: "kind-interleaved diversity dedup".to_string(),
                            reason: RerankReason::DiversityDownRanked,
                        },
                    );
                }
                for group in groups.values_mut() {
                    sort_summaries_desc(group);
                }
                summaries = interleave_kind_groups(groups);
            }
            RerankMode::DiversityMmr => {
                scorer_version = DIVERSITY_MMR_SCORER_VERSION.to_string();
                let lambda = if mmr_lambda.is_finite() {
                    mmr_lambda.clamp(0.0, 1.0)
                } else {
                    DEFAULT_MMR_LAMBDA
                };
                summaries = rank_with_mmr(
                    &self.authorized_docs,
                    features,
                    max_bm25,
                    max_retrieval,
                    lambda,
                    &scorer_version,
                );
            }
            RerankMode::LocalLinearFeatureRerank
            | RerankMode::LocalPluggedScorer
            | RerankMode::OptionalScorer => {
                let valid_weights = linear_weights.filter(|w| w.is_valid());
                if deadline_elapsed {
                    fallback_applied = true;
                    scorer_version = BM25_FALLBACK_SCORER_VERSION.to_string();
                    summaries = build_bm25_baseline_summaries(
                        &self.authorized_docs,
                        features,
                        max_bm25,
                        max_retrieval,
                        &scorer_version,
                        "fallback_to_bm25: deadline_elapsed",
                    );
                } else if let Some(weights) = valid_weights {
                    scorer_version = weights.scorer_version.clone();
                    summaries = features
                        .into_iter()
                        .map(|f| {
                            let doc = self.authorized_docs[f.doc_index];
                            let bm25_norm = f.bm25_score / max_bm25;
                            let fp_bonus = if f.exact_fingerprint {
                                weights.exact_fingerprint_bonus
                            } else {
                                0.0
                            };
                            let score = weights.bm25_weight * bm25_norm
                                + weights.shingle_containment_weight * f.shingle_containment
                                + weights.token_jaccard_weight * f.token_jaccard
                                + weights.structural_clue_weight * f.sag2_structural_score
                                + weights.path_affinity_weight * f.path_affinity_score
                                + weights.evidence_density_weight * f.evidence_density_score
                                + fp_bonus;
                            let rationale = format!(
                                "linear({}) scope={} bm25_norm={bm25_norm:.3} contain={:.3} jaccard={:.3} struct={:.3} path={:.3} density={:.3}",
                                weights.scorer_version,
                                doc.scope_id,
                                f.shingle_containment,
                                f.token_jaccard,
                                f.sag2_structural_score,
                                f.path_affinity_score,
                                f.evidence_density_score
                            );
                            PipelineCandidateSummary {
                                doc_id: doc.doc_id.clone(),
                                object_path: doc.object_path.clone(),
                                scope_id: doc.scope_id.clone(),
                                evidence_kind: doc.evidence_kind.clone(),
                                clone_family: f.clone_family,
                                diff_fact_digest: f.diff_fact_digest,
                                exact_diff_verdict: None,
                                bm25_score: f.bm25_score,
                                retrieval_score: f.retrieval_score,
                                sag2_structural_score: f.sag2_structural_score,
                                evidence_density_score: f.evidence_density_score,
                                path_affinity_score: f.path_affinity_score,
                                diversity_penalty: 0.0,
                                rerank_score: score,
                                scorer_version: scorer_version.clone(),
                                authorized_scope: doc.scope_id.clone(),
                                rationale,
                                reason: RerankReason::LinearFeatureScored,
                            }
                        })
                        .collect();
                    sort_summaries_desc(&mut summaries);
                } else {
                    fallback_applied = true;
                    scorer_version = BM25_FALLBACK_SCORER_VERSION.to_string();
                    summaries = build_bm25_baseline_summaries(
                        &self.authorized_docs,
                        features,
                        max_bm25,
                        max_retrieval,
                        &scorer_version,
                        "fallback_to_bm25: missing_or_invalid_weights",
                    );
                }
            }
        }

        if top_k == 0 {
            summaries.clear();
        } else {
            summaries.truncate(top_k);
        }

        if let Some((left_label, left_bytes)) = reference_left {
            let bytes_by_id: BTreeMap<&str, &[u8]> = self
                .authorized_docs
                .iter()
                .map(|doc| (doc.doc_id.as_str(), doc.bytes.as_slice()))
                .collect();
            for summary in &mut summaries {
                if let Some(right_bytes) = bytes_by_id.get(summary.doc_id.as_str()) {
                    let (digest, verdict) = verify_exact_diff_verdict(
                        left_label,
                        left_bytes,
                        &summary.object_path,
                        right_bytes,
                    );
                    summary.diff_fact_digest = digest;
                    summary.exact_diff_verdict = Some(verdict);
                }
            }
        }

        let distinct_families_in_top_k = {
            let mut seen_families = BTreeSet::new();
            let mut duplicate_slots = 0usize;
            for summary in &summaries {
                if !seen_families.insert(summary.clone_family.as_str()) {
                    duplicate_slots += 1;
                }
            }
            let ratio = if summaries.is_empty() {
                0.0
            } else {
                duplicate_slots as f64 / summaries.len() as f64
            };
            (seen_families.len(), ratio)
        };
        let duplicate_family_ratio = distinct_families_in_top_k.1;
        let distinct_families_in_top_k = distinct_families_in_top_k.0;

        RealPipelineRerankOutcome {
            ranked: summaries,
            unauthorized_blocked: self.unauthorized_blocked,
            authorized_segment_count: self.authorized_segment_count,
            bm25_hit_count: bm25_hits.total_hits,
            candidate_recall_count: recall_outcome.matches.len(),
            fallback_applied,
            timeout_simulated: deadline_elapsed,
            ground_truth_preserved: true,
            scorer_version,
            authorized_scopes_used: self.authorized_scopes.clone(),
            distinct_families_in_top_k,
            duplicate_family_ratio,
        }
    }
}

/// Sort pipeline summaries by descending `rerank_score`, then ascending `doc_id`.
fn sort_summaries_desc(summaries: &mut [PipelineCandidateSummary]) {
    summaries.sort_by(|a, b| {
        b.rerank_score
            .partial_cmp(&a.rerank_score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
}

/// Build pure BM25 + candidate-retrieval baseline summaries.
fn build_bm25_baseline_summaries(
    authorized_docs: &[&PipelineDocument],
    features: Vec<ExtractedFeatures>,
    max_bm25: f64,
    max_retrieval: f64,
    scorer_version: &str,
    rationale: &str,
) -> Vec<PipelineCandidateSummary> {
    let mut summaries: Vec<PipelineCandidateSummary> = features
        .into_iter()
        .map(|f| {
            let doc = authorized_docs[f.doc_index];
            let bm25_norm = f.bm25_score / max_bm25;
            let ret_norm = f.retrieval_score / max_retrieval;
            let score = 0.70 * bm25_norm + 0.30 * ret_norm;
            PipelineCandidateSummary {
                doc_id: doc.doc_id.clone(),
                object_path: doc.object_path.clone(),
                scope_id: doc.scope_id.clone(),
                evidence_kind: doc.evidence_kind.clone(),
                clone_family: f.clone_family,
                diff_fact_digest: f.diff_fact_digest,
                exact_diff_verdict: None,
                bm25_score: f.bm25_score,
                retrieval_score: f.retrieval_score,
                sag2_structural_score: f.sag2_structural_score,
                evidence_density_score: f.evidence_density_score,
                path_affinity_score: f.path_affinity_score,
                diversity_penalty: 0.0,
                rerank_score: score,
                scorer_version: scorer_version.to_string(),
                authorized_scope: doc.scope_id.clone(),
                rationale: rationale.to_string(),
                reason: RerankReason::Bm25BaselineOrder,
            }
        })
        .collect();
    sort_summaries_desc(&mut summaries);
    summaries
}

/// Round-robin interleave pre-sorted per-kind groups.
fn interleave_kind_groups(
    groups: BTreeMap<String, Vec<PipelineCandidateSummary>>,
) -> Vec<PipelineCandidateSummary> {
    let keys: Vec<String> = groups.keys().cloned().collect();
    let mut offsets = vec![0usize; keys.len()];
    let mut out = Vec::new();
    let mut round = 0usize;
    loop {
        let mut took = false;
        for (idx, key) in keys.iter().enumerate() {
            if let Some(item) = groups[key].get(offsets[idx]) {
                let mut cloned = item.clone();
                cloned.rerank_score = 1.0 / f64::from(round as u32 + 1);
                out.push(cloned);
                offsets[idx] += 1;
                took = true;
            }
        }
        if !took {
            break;
        }
        round += 1;
    }
    out
}

/// Greedy Maximal Marginal Relevance (MMR) selection penalizing clone-family
/// similarity against already-selected results.
fn rank_with_mmr(
    authorized_docs: &[&PipelineDocument],
    features: Vec<ExtractedFeatures>,
    max_bm25: f64,
    max_retrieval: f64,
    lambda: f64,
    scorer_version: &str,
) -> Vec<PipelineCandidateSummary> {
    let mut remaining: Vec<(ExtractedFeatures, f64)> = features
        .into_iter()
        .map(|f| {
            let rel = 0.55 * (f.bm25_score / max_bm25)
                + 0.25 * (f.retrieval_score / max_retrieval)
                + 0.20 * f.evidence_density_score;
            (f, rel)
        })
        .collect();

    let max_rel = remaining
        .iter()
        .map(|(_, rel)| *rel)
        .fold(0.0f64, f64::max)
        .max(1e-9);

    let mut selected: Vec<PipelineCandidateSummary> = Vec::with_capacity(remaining.len());
    let mut selected_meta: Vec<(BTreeSet<u64>, String, String)> =
        Vec::with_capacity(remaining.len());

    while !remaining.is_empty() {
        let mut best_pos = 0usize;
        let mut best_mmr = f64::NEG_INFINITY;
        let mut best_penalty = 0.0f64;

        for (pos, (feat, raw_rel)) in remaining.iter().enumerate() {
            let norm_rel = *raw_rel / max_rel;
            let doc = authorized_docs[feat.doc_index];
            let max_sim = selected_meta
                .iter()
                .map(|(sel_shingles, sel_family, sel_kind)| {
                    pairwise_clone_similarity(
                        &feat.shingles,
                        &feat.clone_family,
                        &doc.evidence_kind,
                        sel_shingles,
                        sel_family,
                        sel_kind,
                    )
                })
                .fold(0.0f64, f64::max);
            let penalty = (1.0 - lambda) * max_sim;
            let mmr = lambda * norm_rel - penalty;

            let better = match mmr.partial_cmp(&best_mmr) {
                Some(Ordering::Greater) => true,
                Some(Ordering::Equal) => {
                    doc.doc_id < authorized_docs[remaining[best_pos].0.doc_index].doc_id
                }
                _ => false,
            };
            if better {
                best_pos = pos;
                best_mmr = mmr;
                best_penalty = penalty;
            }
        }

        let (chosen, raw_rel) = remaining.swap_remove(best_pos);
        let doc = authorized_docs[chosen.doc_index];
        selected_meta.push((
            chosen.shingles,
            chosen.clone_family.clone(),
            doc.evidence_kind.clone(),
        ));
        selected.push(PipelineCandidateSummary {
            doc_id: doc.doc_id.clone(),
            object_path: doc.object_path.clone(),
            scope_id: doc.scope_id.clone(),
            evidence_kind: doc.evidence_kind.clone(),
            clone_family: chosen.clone_family,
            diff_fact_digest: chosen.diff_fact_digest,
            exact_diff_verdict: None,
            bm25_score: chosen.bm25_score,
            retrieval_score: chosen.retrieval_score,
            sag2_structural_score: chosen.sag2_structural_score,
            evidence_density_score: chosen.evidence_density_score,
            path_affinity_score: chosen.path_affinity_score,
            diversity_penalty: best_penalty,
            rerank_score: best_mmr,
            scorer_version: scorer_version.to_string(),
            authorized_scope: doc.scope_id.clone(),
            rationale: format!(
                "mmr(lambda={lambda:.2}, norm_rel={:.3}, penalty={best_penalty:.3})",
                raw_rel / max_rel
            ),
            reason: RerankReason::DiversityMmrSelected,
        });
    }
    selected
}

/// Run the full `searchable_segments` -> `Bm25Index` -> `candidate_retrieval`
/// -> reranker pipeline over real documents, preserving exact
/// [`crate::compare`] ground-truth verdicts and enforcing pre-indexing scope
/// isolation.
#[must_use]
pub fn run_real_pipeline_rerank(
    request: &RealPipelineRerankRequest<'_>,
) -> RealPipelineRerankOutcome {
    let index = SharedPipelineIndex::build(
        &request.documents,
        &request.authorized_scopes,
        &request.authorized_roots,
    );
    index.execute_query(
        &request.query,
        request.reference_left.as_ref(),
        request.mode,
        request.top_k,
        request.mmr_lambda,
        request.linear_weights,
        request.deadline_elapsed,
    )
}

/// Build a baseline-order scored list (score `0.0`, candidate id ascending).
fn baseline_ranked(candidates: &[&RerankCandidate]) -> Vec<ScoredCandidate> {
    let mut ordered: Vec<&RerankCandidate> = candidates.to_vec();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));
    ordered
        .into_iter()
        .map(|candidate| ScoredCandidate {
            id: candidate.id.clone(),
            diff_fact_digest: candidate.diff_fact_digest.clone(),
            score: 0.0,
            reason: RerankReason::BaselineOrder,
        })
        .collect()
}

/// Diversity-dedup interleave: group candidates by evidence kind (kinds
/// visited in ascending order), then take one candidate per kind per round
/// (candidates within a kind ordered by id ascending). Round `r` scores
/// `1.0 / (r + 1)`, so every kind's first representative outranks every
/// kind's second, down-ranking near-duplicate clusters below the first
/// distinct evidence of each kind.
fn diversity_ranked(candidates: &[&RerankCandidate]) -> Vec<ScoredCandidate> {
    let mut groups: BTreeMap<&str, Vec<&RerankCandidate>> = BTreeMap::new();
    for candidate in candidates {
        groups
            .entry(candidate.evidence_kind.as_str())
            .or_default()
            .push(*candidate);
    }
    for group in groups.values_mut() {
        group.sort_by(|a, b| a.id.cmp(&b.id));
    }

    let kinds: Vec<(&str, usize)> = groups
        .iter()
        .map(|(kind, group)| (*kind, group.len()))
        .collect();
    let mut offsets = vec![0usize; kinds.len()];
    let mut ranked = Vec::new();
    let mut round = 0usize;
    loop {
        let mut took_any = false;
        for (index, (_, size)) in kinds.iter().enumerate() {
            if offsets[index] < *size {
                let group = &groups[kinds[index].0];
                let candidate = &group[offsets[index]];
                ranked.push(ScoredCandidate {
                    id: candidate.id.clone(),
                    diff_fact_digest: candidate.diff_fact_digest.clone(),
                    score: 1.0 / f64::from(round as u32 + 1),
                    reason: RerankReason::DiversityDownRanked,
                });
                offsets[index] += 1;
                took_any = true;
            }
        }
        if !took_any {
            break;
        }
        round += 1;
    }
    ranked
}

/// Convert authorized [`RerankCandidate`] entries into [`PipelineDocument`]s and
/// route them through the shared [`searchable_segments`] + [`Bm25Index`] +
/// [`candidate_retrieval`] pipeline while preserving verbatim input
/// [`RerankCandidate::diff_fact_digest`] fields.
fn run_candidates_through_real_pipeline(
    authorized: &[&RerankCandidate],
    mode: RerankMode,
    top_k: usize,
    linear_weights: Option<&LinearFeatureWeights>,
    deadline_elapsed: bool,
) -> (Vec<ScoredCandidate>, bool) {
    let mut digest_by_id: BTreeMap<&str, &str> = BTreeMap::new();
    let mut scopes_set: BTreeSet<String> = BTreeSet::new();
    let mut query_terms: BTreeSet<String> = BTreeSet::new();
    let mut docs = Vec::with_capacity(authorized.len());

    for candidate in authorized {
        digest_by_id.insert(candidate.id.as_str(), candidate.diff_fact_digest.as_str());
        scopes_set.insert(candidate.scope_id.clone());
        query_terms.insert(candidate.evidence_kind.to_ascii_lowercase());
        for tok in extract_norm_tokens(&String::from_utf8_lossy(&candidate.content))
            .into_iter()
            .take(6)
        {
            query_terms.insert(tok);
        }
        docs.push(PipelineDocument {
            doc_id: candidate.id.clone(),
            scope_id: candidate.scope_id.clone(),
            object_path: format!("corpus/{}/{}.txt", candidate.evidence_kind, candidate.id),
            evidence_kind: candidate.evidence_kind.clone(),
            bytes: candidate.content.clone(),
        });
    }

    let query: String = query_terms.into_iter().collect::<Vec<_>>().join(" ");
    let outcome = run_real_pipeline_rerank(&RealPipelineRerankRequest {
        query,
        authorized_scopes: scopes_set.into_iter().collect(),
        authorized_roots: vec!["corpus".to_string()],
        documents: docs,
        reference_left: None,
        mode,
        top_k,
        mmr_lambda: DEFAULT_MMR_LAMBDA,
        linear_weights,
        deadline_elapsed,
    });
    let ranked = outcome
        .ranked
        .into_iter()
        .map(|summary| ScoredCandidate {
            diff_fact_digest: digest_by_id
                .get(summary.doc_id.as_str())
                .copied()
                .unwrap_or(&summary.diff_fact_digest)
                .to_string(),
            id: summary.doc_id,
            score: summary.rerank_score,
            reason: summary.reason,
        })
        .collect();
    (ranked, outcome.fallback_applied)
}

/// Rerank authorized candidates by evidence quality.
///
/// # Scope and leakage rules
///
/// * Authorization is enforced **before** any reranking: candidates with
///   [`RerankCandidate::authorized`] `false` never reach the scorer, never
///   appear in [`RerankOutcome::ranked`], and are only counted in
///   [`RerankOutcome::unauthorized_blocked`].
/// * Ground truth is preserved: ranking only reorders candidates.
///   [`RerankCandidate::diff_fact_digest`] is copied verbatim into
///   [`ScoredCandidate::diff_fact_digest`] and
///   [`RerankOutcome::ground_truth_preserved`] is always `true`.
///
/// # Deterministic fallback
///
/// In [`RerankMode::LocalPluggedScorer`], [`RerankMode::OptionalScorer`], and
/// [`RerankMode::LocalLinearFeatureRerank`], the fallback order is applied and
/// [`RerankOutcome::fallback_applied`] set to `true` when:
///
/// * no scorer was supplied (`scorer == None`),
/// * the deadline had already elapsed (`deadline_elapsed == true`, which also
///   sets [`RerankOutcome::timeout_simulated`] and skips the scorer entirely),
/// * or the scorer returned `None` for any candidate (missing weights or an
///   internal error).
///
/// The fallback is deterministic: identical candidate sets always produce
/// identical fallback orders.
///
/// # Diversity
///
/// [`RerankMode::DiversityDedup`] interleaves one candidate per evidence kind
/// per round, while [`RerankMode::DiversityMmr`] computes pairwise shingle
/// clone-family similarity on real segments so near-duplicate clusters cannot
/// flood the top-K.
pub fn rerank_authorized_candidates(request: &RerankRequest<'_>) -> RerankOutcome {
    // Step 1: authorization pre-filter BEFORE any reranking.
    let authorized: Vec<&RerankCandidate> = request
        .candidates
        .iter()
        .filter(|candidate| candidate.authorized)
        .collect();
    let unauthorized_blocked = request.candidates.len() - authorized.len();
    let timeout_simulated = request.deadline_elapsed;

    if authorized.is_empty() {
        return RerankOutcome {
            ranked: Vec::new(),
            unauthorized_blocked,
            authorized_count: 0,
            fallback_applied: false,
            timeout_simulated,
            ground_truth_preserved: true,
        };
    }

    // Step 2: rank according to the mode, with deterministic fallbacks.
    let mut ranked: Vec<ScoredCandidate>;
    let mut fallback_applied = false;

    match request.mode {
        RerankMode::NoModelBaseline => {
            ranked = baseline_ranked(&authorized);
        }
        RerankMode::None | RerankMode::Sag2Heuristic | RerankMode::DiversityMmr => {
            let (pipeline_ranked, fallback) = run_candidates_through_real_pipeline(
                &authorized,
                request.mode,
                request.top_k,
                None,
                timeout_simulated,
            );
            ranked = pipeline_ranked;
            fallback_applied = fallback;
        }
        RerankMode::DiversityDedup => {
            ranked = diversity_ranked(&authorized);
        }
        RerankMode::LocalPluggedScorer
        | RerankMode::OptionalScorer
        | RerankMode::LocalLinearFeatureRerank => {
            match request.scorer {
                None => {
                    fallback_applied = true;
                    ranked = baseline_ranked(&authorized);
                }
                Some(_) if timeout_simulated => {
                    // Deadline elapsed: never consult the scorer.
                    fallback_applied = true;
                    ranked = baseline_ranked(&authorized);
                }
                Some(scorer) => {
                    let mut scored = Vec::with_capacity(authorized.len());
                    let mut scorer_failed = false;
                    for candidate in &authorized {
                        match scorer.score(candidate, timeout_simulated) {
                            Some(score) => scored.push(ScoredCandidate {
                                id: candidate.id.clone(),
                                diff_fact_digest: candidate.diff_fact_digest.clone(),
                                score,
                                reason: RerankReason::ScorerScored,
                            }),
                            None => {
                                scorer_failed = true;
                                break;
                            }
                        }
                    }
                    if scorer_failed {
                        fallback_applied = true;
                        ranked = baseline_ranked(&authorized);
                    } else {
                        scored.sort_by(|a, b| {
                            b.score
                                .partial_cmp(&a.score)
                                .unwrap_or(Ordering::Equal)
                                .then_with(|| a.id.cmp(&b.id))
                        });
                        ranked = scored;
                    }
                }
            }
        }
    }

    // Step 3: truncate to top_k (0 always yields an empty ranked list).
    if request.top_k == 0 {
        ranked.clear();
    } else {
        ranked.truncate(request.top_k);
    }

    RerankOutcome {
        ranked,
        unauthorized_blocked,
        authorized_count: authorized.len(),
        fallback_applied,
        timeout_simulated,
        ground_truth_preserved: true,
    }
}

/// Explicit retrieval scale tier. Tiers are never mixed or extrapolated:
/// a tier that was not executed stays [`TierStatus::NotExecuted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchScaleTier {
    /// 1,000-candidate corpus tier.
    Tier1k,
    /// 10,000-candidate corpus tier.
    Tier10k,
    /// 100,000-candidate corpus tier.
    Tier100k,
}

/// Canonical ascending order of all scale tiers (used by
/// [`run_retrieval_benchmark`] to report every tier explicitly).
const ALL_TIERS: [BenchScaleTier; 3] = [
    BenchScaleTier::Tier1k,
    BenchScaleTier::Tier10k,
    BenchScaleTier::Tier100k,
];

/// Map an integer corpus size to its [`BenchScaleTier`] when exact.
fn map_tier_size(size: usize) -> Option<BenchScaleTier> {
    match size {
        1_000 => Some(BenchScaleTier::Tier1k),
        10_000 => Some(BenchScaleTier::Tier10k),
        100_000 => Some(BenchScaleTier::Tier100k),
        _ => None,
    }
}

/// One benchmark sample: a query, its ground-truth retrieved ids and
/// must-hit validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchSample {
    /// Stable sample identifier (reported in
    /// [`BenchVariantMetrics::must_hit_missed`] when the sample is missed).
    pub id: String,
    /// Query text handed to the retrieval function.
    pub query: String,
    /// Ground-truth relevant ids for this query. An empty list marks the
    /// query as having no ground truth: it is excluded from the recall
    /// average and counted in
    /// [`BenchVariantMetrics::empty_ground_truth_count`].
    pub ground_truth_ids: Vec<String>,
    /// When `true`, at least one ground-truth id must appear in the top-10
    /// retrieved for this sample; a miss reports the sample id in
    /// [`BenchVariantMetrics::must_hit_missed`].
    pub must_hit: bool,
}

/// Per-tier metrics of one benchmark execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchVariantMetrics {
    /// Mean Recall@10 over samples with non-empty ground truth. `None` when
    /// every sample had empty ground truth (empty-ground-truth queries never
    /// inflate recall).
    pub recall_at_10: Option<f64>,
    /// Mean Precision@10 over samples whose retrieval returned at least one
    /// id. `None` when no sample produced any retrieval.
    pub precision_at_10: Option<f64>,
    /// Fraction of the total retrieved slots occupied by repeats of an id
    /// already seen in the same sample's top-10 (duplicate family pressure).
    pub duplicate_family_ratio: f64,
    /// 95th-percentile end-to-end retrieval latency in milliseconds.
    pub p95_latency_ms: f64,
    /// Peak memory footprint of the tier run in bytes.
    pub peak_memory_bytes: u64,
    /// Total corpus bytes scanned by the tier run.
    pub disk_bytes: u64,
    /// Number of model calls performed during the tier run.
    pub model_calls: u64,
    /// Number of queries with empty ground truth, reported separately and
    /// never folded into the recall average.
    pub empty_ground_truth_count: usize,
    /// Ids of must-hit samples whose ground truth missed the top-10.
    pub must_hit_missed: Vec<String>,
}

/// Execution status of one scale tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierStatus {
    /// The tier was executed and its metrics were computed from the tier's
    /// own run.
    Executed,
    /// The tier was never executed. Its metrics are `None` and the result is
    /// never extrapolated from a smaller tier.
    NotExecuted,
}

/// Result of [`run_retrieval_benchmark`] for one scale tier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierResult {
    /// The scale tier this result belongs to.
    pub tier: BenchScaleTier,
    /// Whether the tier was executed or left explicit and unexecuted.
    pub status: TierStatus,
    /// Metrics computed from this tier's own run; `None` when
    /// [`TierStatus::NotExecuted`].
    pub metrics: Option<BenchVariantMetrics>,
    /// Always `false` in this implementation: a larger tier's metrics are
    /// never extrapolated from a smaller tier's run.
    pub extrapolated: bool,
}

/// Compute Recall@K: the fraction of ground-truth ids that appear in the top
/// `K` retrieved ids.
///
/// Returns `None` when `ground_truth_ids` is empty — such queries are
/// reported separately via
/// [`BenchVariantMetrics::empty_ground_truth_count`] and never inflate the
/// recall average.
#[must_use]
pub fn compute_recall_at_k(
    ground_truth_ids: &[String],
    retrieved_ids: &[String],
    k: usize,
) -> Option<f64> {
    if ground_truth_ids.is_empty() {
        return None;
    }
    let top_k: BTreeSet<&String> = retrieved_ids.iter().take(k).collect();
    let hits = ground_truth_ids
        .iter()
        .filter(|id| top_k.contains(id))
        .count();
    Some(hits as f64 / ground_truth_ids.len() as f64)
}

/// Compute Precision@K: the fraction of the top `K` retrieved ids that are
/// ground truth.
///
/// Returns `None` when the top-`K` window is empty (no retrieval was
/// returned for the sample), so an empty result never fabricates a `0.0` or
/// `1.0` precision.
#[must_use]
pub fn compute_precision_at_k(
    ground_truth_ids: &[String],
    retrieved_ids: &[String],
    k: usize,
) -> Option<f64> {
    let top_k: Vec<&String> = retrieved_ids.iter().take(k).collect();
    if top_k.is_empty() {
        return None;
    }
    let ground_truth: BTreeSet<&String> = ground_truth_ids.iter().collect();
    let hits = top_k.iter().filter(|id| ground_truth.contains(*id)).count();
    Some(hits as f64 / top_k.len() as f64)
}

/// Benchmark request for [`run_retrieval_benchmark`].
pub struct BenchmarkRequest<'a> {
    /// Benchmark samples (queries with ground truth and must-hit flags).
    pub samples: Vec<BenchSample>,
    /// Tiers to execute. Every other tier is reported as
    /// [`TierStatus::NotExecuted`] with `extrapolated = false`.
    pub executed_tiers: Vec<BenchScaleTier>,
    /// Retrieval function: maps a query to its retrieved ids in ranked order.
    pub retrieval: &'a (dyn Fn(&str) -> Vec<String> + Sync),
    /// Corpus bytes scanned per query (recorded as the tier's `disk_bytes`).
    pub disk_bytes_per_query: u64,
    /// Peak memory bytes observed for the tier run.
    pub peak_memory_bytes: u64,
    /// Model calls performed during the tier run.
    pub model_calls: u64,
    /// 95th-percentile latency of the tier run in milliseconds.
    pub p95_latency_ms: f64,
}

impl std::fmt::Debug for BenchmarkRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BenchmarkRequest")
            .field("samples", &self.samples)
            .field("executed_tiers", &self.executed_tiers)
            .field("disk_bytes_per_query", &self.disk_bytes_per_query)
            .field("peak_memory_bytes", &self.peak_memory_bytes)
            .field("model_calls", &self.model_calls)
            .field("p95_latency_ms", &self.p95_latency_ms)
            .finish_non_exhaustive()
    }
}

/// Run the multi-scale retrieval benchmark.
///
/// Every tier in [`ALL_TIERS`] appears in the result, in ascending order.
/// Tiers listed in [`BenchmarkRequest::executed_tiers`] are executed by
/// running [`BenchmarkRequest::retrieval`] over every sample and computing
/// [`BenchVariantMetrics`] from that run alone; every other tier is reported
/// as [`TierStatus::NotExecuted`] with `metrics = None` and
/// [`TierResult::extrapolated`] `false` — a larger tier is never
/// extrapolated from a smaller one.
pub fn run_retrieval_benchmark(request: &BenchmarkRequest<'_>) -> Vec<TierResult> {
    ALL_TIERS
        .iter()
        .map(|tier| {
            if !request.executed_tiers.contains(tier) {
                return TierResult {
                    tier: *tier,
                    status: TierStatus::NotExecuted,
                    metrics: None,
                    extrapolated: false,
                };
            }

            let mut recall_sum = 0.0f64;
            let mut recall_count = 0usize;
            let mut precision_sum = 0.0f64;
            let mut precision_count = 0usize;
            let mut duplicate_slots = 0usize;
            let mut total_slots = 0usize;
            let mut empty_ground_truth_count = 0usize;
            let mut must_hit_missed = Vec::new();

            for sample in &request.samples {
                let retrieved = (request.retrieval)(&sample.query);
                let top_10: Vec<&String> = retrieved.iter().take(10).collect();

                match compute_recall_at_k(&sample.ground_truth_ids, &retrieved, 10) {
                    Some(recall) => {
                        recall_sum += recall;
                        recall_count += 1;
                    }
                    None => empty_ground_truth_count += 1,
                }
                if let Some(precision) =
                    compute_precision_at_k(&sample.ground_truth_ids, &retrieved, 10)
                {
                    precision_sum += precision;
                    precision_count += 1;
                }

                let mut seen = BTreeSet::new();
                for id in &top_10 {
                    total_slots += 1;
                    if !seen.insert(id.as_str()) {
                        duplicate_slots += 1;
                    }
                }

                if sample.must_hit {
                    let ground_truth: BTreeSet<&String> = sample.ground_truth_ids.iter().collect();
                    let hit = top_10.iter().any(|id| ground_truth.contains(*id));
                    if !hit {
                        must_hit_missed.push(sample.id.clone());
                    }
                }
            }

            let duplicate_family_ratio = if total_slots == 0 {
                0.0
            } else {
                duplicate_slots as f64 / total_slots as f64
            };

            TierResult {
                tier: *tier,
                status: TierStatus::Executed,
                metrics: Some(BenchVariantMetrics {
                    recall_at_10: if recall_count == 0 {
                        None
                    } else {
                        Some(recall_sum / recall_count as f64)
                    },
                    precision_at_10: if precision_count == 0 {
                        None
                    } else {
                        Some(precision_sum / precision_count as f64)
                    },
                    duplicate_family_ratio,
                    p95_latency_ms: request.p95_latency_ms,
                    peak_memory_bytes: request.peak_memory_bytes,
                    disk_bytes: request.disk_bytes_per_query * request.samples.len() as u64,
                    model_calls: request.model_calls,
                    empty_ground_truth_count,
                    must_hit_missed,
                }),
                extrapolated: false,
            }
        })
        .collect()
}

/// Execution budget for [`run_real_disk_benchmark`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskBenchBudget {
    /// Reranking strategy evaluated across executed tiers.
    pub mode: RerankMode,
    /// Optional cap on corpus size; tiers above this size stay
    /// [`TierStatus::NotExecuted`] without extrapolation.
    pub max_executed_tier: Option<usize>,
    /// Optional wall-clock budget across the benchmark in milliseconds.
    pub max_wall_ms: Option<u64>,
    /// Optional ceiling on serialized index + corpus bytes on disk per tier.
    pub max_disk_bytes: Option<u64>,
    /// MMR relevance/diversity trade-off used when `mode` is
    /// [`RerankMode::DiversityMmr`].
    pub mmr_lambda: f64,
    /// Optional local linear weights used when `mode` is
    /// [`RerankMode::LocalLinearFeatureRerank`].
    pub linear_weights: Option<LinearFeatureWeights>,
    /// Timeout simulation flag forwarded to the rerank pipeline.
    pub deadline_elapsed: bool,
    /// Retrieval window size `K` (defaults to `10`).
    pub top_k: usize,
}

impl Default for DiskBenchBudget {
    fn default() -> Self {
        Self {
            mode: RerankMode::Sag2Heuristic,
            max_executed_tier: Some(10_000),
            max_wall_ms: None,
            max_disk_bytes: None,
            mmr_lambda: DEFAULT_MMR_LAMBDA,
            linear_weights: Some(LinearFeatureWeights::default()),
            deadline_elapsed: false,
            top_k: 10,
        }
    }
}

/// Per-tier result of [`run_real_disk_benchmark`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskBenchTierReport {
    /// Requested tier corpus file count (e.g. `1_000`, `10_000`, `100_000`).
    pub tier_size: usize,
    /// Canonical [`BenchScaleTier`] when `tier_size` matches `1_000`, `10_000`,
    /// or `100_000`.
    pub scale_tier: Option<BenchScaleTier>,
    /// Execution status; tiers beyond budget stay [`TierStatus::NotExecuted`].
    pub status: TierStatus,
    /// Always `false`: unexecuted tiers never extrapolate smaller tiers.
    pub extrapolated: bool,
    /// Computed retrieval & latency metrics; `None` when [`TierStatus::NotExecuted`].
    pub metrics: Option<BenchVariantMetrics>,
    /// Actual byte size of generated corpus files on disk (`0` if unexecuted).
    pub corpus_disk_bytes: u64,
    /// Actual byte size of the persisted [`Bm25Index`] file on disk (`0` if
    /// unexecuted).
    pub on_disk_index_bytes: u64,
    /// Mean distinct clone families surfaced per top-K query window.
    pub distinct_families_mean: f64,
    /// Count of queries executed per query class (`fixed_anchor`,
    /// `clone_family`, `multi_hop_anchor`).
    pub query_kind_counts: BTreeMap<String, usize>,
    /// Reason why the tier was skipped when [`TierStatus::NotExecuted`].
    pub skip_reason: Option<String>,
}

/// Full report returned by [`run_real_disk_benchmark`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskBenchReport {
    /// Reranking mode evaluated in this run.
    pub mode: RerankMode,
    /// Root directory where on-disk tier artifacts were materialized.
    pub root_path: String,
    /// Per-tier reports in the order requested.
    pub tiers: Vec<DiskBenchTierReport>,
    /// Total wall-clock elapsed milliseconds across the benchmark call.
    pub total_wall_ms: f64,
}

/// Synthetic query specification for [`run_real_disk_benchmark`].
struct DiskBenchQuerySpec {
    id: String,
    kind: &'static str,
    query: String,
    ground_truth_ids: Vec<String>,
    must_hit: bool,
}

/// Write a real synthetic multi-class corpus of `tier_size` authorized files
/// (plus 2 out-of-scope / `secret/` leakage-probe files) under `corpus_dir`,
/// then read every file back from disk to return `(documents, query_specs,
/// corpus_disk_bytes)`.
fn materialize_tier_corpus_on_disk(
    corpus_dir: &Path,
    outside_dir: &Path,
    tier_size: usize,
) -> std::io::Result<(Vec<PipelineDocument>, Vec<DiskBenchQuerySpec>, u64)> {
    fs::create_dir_all(corpus_dir.join("anchors"))?;
    fs::create_dir_all(corpus_dir.join("clones"))?;
    fs::create_dir_all(corpus_dir.join("evidence"))?;
    fs::create_dir_all(corpus_dir.join("hops"))?;
    fs::create_dir_all(corpus_dir.join("filler"))?;
    fs::create_dir_all(corpus_dir.join("secret"))?;
    fs::create_dir_all(outside_dir)?;

    let mut written_specs: Vec<(String, String, String, std::path::PathBuf)> =
        Vec::with_capacity(tier_size + 2);
    let mut queries = Vec::new();

    // 1. Fixed exact-anchor files (4 files).
    let fixed_anchors = [
        (
            "anchor-retention",
            "anchors/retention_policy_ledger.json",
            "manifest",
            "{\"rule\": \"retention_policy_ledger\", \"checkpoint_days\": 90, \"verify\": true}",
            "retention_policy_ledger checkpoint_days verify",
        ),
        (
            "anchor-tls",
            "anchors/tls_cert_rotation_guard.cfg",
            "config",
            "rule=tls_cert_rotation_guard\nschedule=weekly\nverify=strict\nassert=san_present",
            "tls_cert_rotation_guard schedule strict",
        ),
    ];
    for (doc_id, rel_path, kind, body, query) in fixed_anchors {
        if written_specs.len() < tier_size {
            let full = corpus_dir.join(rel_path);
            fs::write(&full, body.as_bytes())?;
            written_specs.push((
                doc_id.to_string(),
                format!("corpus/{rel_path}"),
                kind.to_string(),
                full,
            ));
            queries.push(DiskBenchQuerySpec {
                id: format!("q-{doc_id}"),
                kind: "fixed_anchor",
                query: query.to_string(),
                ground_truth_ids: vec![doc_id.to_string()],
                must_hit: true,
            });
        }
    }

    // 2. Multi-hop anchor chain (3 linked files: ingress -> session -> audit).
    let hops = [
        (
            "hop-a-ingress",
            "hops/hop_a_ingress.rs",
            "source",
            "fn ingress_gateway_route_token() -> &'static str { \"session_handoff_validator\" }",
        ),
        (
            "hop-b-session",
            "hops/hop_b_session.rs",
            "source",
            "fn session_handoff_validator() -> &'static str { \"audit_sink_ledger_rule\" }",
        ),
        (
            "hop-c-audit",
            "hops/hop_c_audit.rs",
            "source",
            "fn audit_sink_ledger_rule() { assert!(ingress_gateway_route_token() == \"session_handoff_validator\"); }",
        ),
    ];
    let mut hop_gt = Vec::new();
    for (doc_id, rel_path, kind, body) in hops {
        if written_specs.len() < tier_size {
            let full = corpus_dir.join(rel_path);
            fs::write(&full, body.as_bytes())?;
            written_specs.push((
                doc_id.to_string(),
                format!("corpus/{rel_path}"),
                kind.to_string(),
                full,
            ));
            hop_gt.push(doc_id.to_string());
        }
    }
    if !hop_gt.is_empty() {
        queries.push(DiskBenchQuerySpec {
            id: "q-multihop".to_string(),
            kind: "multi_hop_anchor",
            query: "ingress_gateway_route_token session_handoff_validator audit_sink_ledger_rule"
                .to_string(),
            ground_truth_ids: hop_gt,
            must_hit: true,
        });
    }

    // 3. Clone-family pressure cluster: up to 90 near-duplicate clones sharing
    //    boilerplate + 10 distinct evidence sources spanning 3 distinct families
    //    (`config`, `test`, `manifest`).
    let clone_target = tier_size.saturating_sub(written_specs.len()).min(90);
    for idx in 0..clone_target {
        let doc_id = format!("clone-alpha-{idx:03}");
        let rel_path = format!("clones/cluster_heartbeat_clone_{idx:03}.cfg");
        let body = format!(
            "cluster_heartbeat_lease_policy=enabled\nquorum_epoch=42\nheartbeat_interval_ms=250\nretry_budget=3\nreplica_node_slot={idx}\n"
        );
        let full = corpus_dir.join(&rel_path);
        fs::write(&full, body.as_bytes())?;
        written_specs.push((
            doc_id,
            format!("corpus/{rel_path}"),
            "clone_cfg".to_string(),
            full,
        ));
    }

    let distinct_target = tier_size.saturating_sub(written_specs.len()).min(10);
    let distinct_families = ["config", "test", "manifest"];
    let mut distinct_gt = Vec::new();
    for idx in 0..distinct_target {
        let fam = distinct_families[idx % distinct_families.len()];
        let doc_id = format!("distinct-{fam}-{idx:02}");
        let rel_path = format!("evidence/distinct_{fam}_{idx:02}.txt");
        let body = match fam {
            "config" => format!(
                "{{\"service\": \"cluster_heartbeat_lease_policy\", \"mode\": \"config_{idx}\", \"failover\": \"quorum\", \"assert\": \"lease_bound\"}}"
            ),
            "test" => format!(
                "#[test] fn verify_cluster_heartbeat_lease_policy_case_{idx}() {{ assert_eq!(quorum_probe({idx}), true); }}"
            ),
            _ => format!(
                "manifest_entry: cluster_heartbeat_lease_policy\nevidence_family: manifest_{idx}\nchecksum_rule: deterministic\nowner: release"
            ),
        };
        let full = corpus_dir.join(&rel_path);
        fs::write(&full, body.as_bytes())?;
        distinct_gt.push(doc_id.clone());
        written_specs.push((doc_id, format!("corpus/{rel_path}"), fam.to_string(), full));
    }
    if !distinct_gt.is_empty() {
        queries.push(DiskBenchQuerySpec {
            id: "q-clone-family".to_string(),
            kind: "clone_family",
            query: "cluster_heartbeat_lease_policy quorum verify".to_string(),
            ground_truth_ids: distinct_gt,
            must_hit: true,
        });
    }

    // 4. Deterministic background filler files up to `tier_size`.
    let remaining = tier_size.saturating_sub(written_specs.len());
    for idx in 0..remaining {
        let doc_id = format!("filler-{idx:06}");
        let rel_path = format!("filler/shard_{:02}/doc_{idx:06}.txt", idx % 16);
        let full = corpus_dir.join(&rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = format!(
            "module_shard={} record_seq={idx} status=archived digest_bucket={}",
            idx % 16,
            idx % 97
        );
        fs::write(&full, body.as_bytes())?;
        written_specs.push((
            doc_id,
            format!("corpus/{rel_path}"),
            "filler".to_string(),
            full,
        ));
    }

    // Read every materialized corpus file back from disk.
    let mut docs = Vec::with_capacity(written_specs.len() + 2);
    let mut corpus_disk_bytes = 0u64;
    for (doc_id, object_path, evidence_kind, disk_path) in written_specs {
        let bytes = fs::read(&disk_path)?;
        corpus_disk_bytes += bytes.len() as u64;
        docs.push(PipelineDocument {
            doc_id,
            scope_id: "bench-scope".to_string(),
            object_path,
            evidence_kind,
            bytes,
        });
    }

    // Add 2 unauthorized probes on disk (`secret/` and `outside/`) that must
    // always be blocked before indexing/scoring.
    let secret_file = corpus_dir.join("secret/restricted_token.txt");
    fs::write(
        &secret_file,
        b"retention_policy_ledger secret_credential_never_index",
    )?;
    let secret_bytes = fs::read(&secret_file)?;
    docs.push(PipelineDocument {
        doc_id: "probe-secret".to_string(),
        scope_id: "bench-scope".to_string(),
        object_path: "secret/restricted_token.txt".to_string(),
        evidence_kind: "secret".to_string(),
        bytes: secret_bytes,
    });

    let outside_file = outside_dir.join("foreign_tenant.txt");
    fs::write(
        &outside_file,
        b"retention_policy_ledger foreign_tenant_never_leak",
    )?;
    let outside_bytes = fs::read(&outside_file)?;
    docs.push(PipelineDocument {
        doc_id: "probe-outside".to_string(),
        scope_id: "other-scope".to_string(),
        object_path: "outside/foreign_tenant.txt".to_string(),
        evidence_kind: "foreign".to_string(),
        bytes: outside_bytes,
    });

    Ok((docs, queries, corpus_disk_bytes))
}

/// Measure working-set heap bytes retained by the corpus buffers and [`Bm25Index`]
/// without using raw OS process inspection.
fn measure_working_set_bytes(
    docs: &[PipelineDocument],
    index: &Bm25Index,
    index_json_bytes: usize,
) -> u64 {
    let docs_bytes: usize = docs
        .iter()
        .map(|d| {
            d.doc_id.len()
                + d.scope_id.len()
                + d.object_path.len()
                + d.evidence_kind.len()
                + d.bytes.len()
        })
        .sum();
    let index_terms_bytes =
        index.total_terms().saturating_mul(16) + index.total_docs().saturating_mul(64);
    (docs_bytes + index_terms_bytes + index_json_bytes) as u64
}

/// Execute a real on-disk multi-tier retrieval + rerank benchmark under `root`.
///
/// For each requested tier size in `tiers` (such as `[1_000, 10_000, 100_000]`):
/// * Tiers exceeding `budget.max_executed_tier` or remaining time/disk budgets
///   are reported explicitly as [`TierStatus::NotExecuted`] with
///   `extrapolated: false` and `metrics: None`.
/// * Executed tiers materialize real files on disk, extract
///   [`searchable_segments`], build and persist one shared [`Bm25Index`] on
///   disk (measuring real `on_disk_index_bytes`), and execute fixed-anchor,
///   clone-family, and multi-hop anchor queries to compute `Recall@10`,
///   `Precision@10`, `duplicate_family_ratio`, wall-clock `p95_latency_ms`, and
///   working-set memory.
#[must_use]
pub fn run_real_disk_benchmark(
    root: &Path,
    tiers: &[usize],
    budget: &DiskBenchBudget,
) -> DiskBenchReport {
    let bench_start = Instant::now();
    let mut tier_reports = Vec::with_capacity(tiers.len());

    for &tier_size in tiers {
        let elapsed_ms_so_far = bench_start.elapsed().as_millis() as u64;
        if let Some(max_tier) = budget.max_executed_tier {
            if tier_size > max_tier {
                tier_reports.push(DiskBenchTierReport {
                    tier_size,
                    scale_tier: map_tier_size(tier_size),
                    status: TierStatus::NotExecuted,
                    extrapolated: false,
                    metrics: None,
                    corpus_disk_bytes: 0,
                    on_disk_index_bytes: 0,
                    distinct_families_mean: 0.0,
                    query_kind_counts: BTreeMap::new(),
                    skip_reason: Some(format!(
                        "tier_size {tier_size} exceeds max_executed_tier {max_tier}"
                    )),
                });
                continue;
            }
        }
        if let Some(max_wall_ms) = budget.max_wall_ms {
            if elapsed_ms_so_far >= max_wall_ms {
                tier_reports.push(DiskBenchTierReport {
                    tier_size,
                    scale_tier: map_tier_size(tier_size),
                    status: TierStatus::NotExecuted,
                    extrapolated: false,
                    metrics: None,
                    corpus_disk_bytes: 0,
                    on_disk_index_bytes: 0,
                    distinct_families_mean: 0.0,
                    query_kind_counts: BTreeMap::new(),
                    skip_reason: Some("wall_clock_budget_exhausted".to_string()),
                });
                continue;
            }
        }

        let tier_dir = root.join(format!("tier_{tier_size}"));
        let corpus_dir = tier_dir.join("corpus");
        let outside_dir = tier_dir.join("outside");
        let index_dir = tier_dir.join("index");

        let (docs, query_specs, corpus_disk_bytes) =
            match materialize_tier_corpus_on_disk(&corpus_dir, &outside_dir, tier_size) {
                Ok(data) => data,
                Err(err) => {
                    tier_reports.push(DiskBenchTierReport {
                        tier_size,
                        scale_tier: map_tier_size(tier_size),
                        status: TierStatus::NotExecuted,
                        extrapolated: false,
                        metrics: None,
                        corpus_disk_bytes: 0,
                        on_disk_index_bytes: 0,
                        distinct_families_mean: 0.0,
                        query_kind_counts: BTreeMap::new(),
                        skip_reason: Some(format!("disk_io_error: {err}")),
                    });
                    continue;
                }
            };

        let shared_index = SharedPipelineIndex::build(
            &docs,
            &["bench-scope".to_string()],
            &["corpus".to_string()],
        );
        let serialized_index = serde_json::to_vec(&shared_index.bm25_index).unwrap_or_default();
        let on_disk_index_bytes = if fs::create_dir_all(&index_dir).is_ok()
            && fs::write(index_dir.join("bm25_index.json"), &serialized_index).is_ok()
        {
            fs::metadata(index_dir.join("bm25_index.json"))
                .map(|m| m.len())
                .unwrap_or(serialized_index.len() as u64)
        } else {
            0
        };

        if let Some(max_disk) = budget.max_disk_bytes {
            if corpus_disk_bytes + on_disk_index_bytes > max_disk {
                tier_reports.push(DiskBenchTierReport {
                    tier_size,
                    scale_tier: map_tier_size(tier_size),
                    status: TierStatus::NotExecuted,
                    extrapolated: false,
                    metrics: None,
                    corpus_disk_bytes,
                    on_disk_index_bytes,
                    distinct_families_mean: 0.0,
                    query_kind_counts: BTreeMap::new(),
                    skip_reason: Some("disk_budget_exceeded".to_string()),
                });
                continue;
            }
        }

        let top_k = if budget.top_k == 0 { 10 } else { budget.top_k };
        let mut latencies_ms = Vec::with_capacity(query_specs.len());
        let mut recall_sum = 0.0f64;
        let mut recall_count = 0usize;
        let mut precision_sum = 0.0f64;
        let mut precision_count = 0usize;
        let mut dup_slots = 0usize;
        let mut total_slots = 0usize;
        let mut distinct_families_total = 0usize;
        let mut must_hit_missed = Vec::new();
        let mut query_kind_counts: BTreeMap<String, usize> = BTreeMap::new();

        for spec in &query_specs {
            *query_kind_counts.entry(spec.kind.to_string()).or_insert(0) += 1;
            let q_start = Instant::now();
            let outcome = shared_index.execute_query(
                &spec.query,
                None,
                budget.mode,
                top_k,
                budget.mmr_lambda,
                budget.linear_weights.as_ref(),
                budget.deadline_elapsed,
            );
            latencies_ms.push(q_start.elapsed().as_secs_f64() * 1000.0);

            let retrieved_ids: Vec<String> =
                outcome.ranked.iter().map(|s| s.doc_id.clone()).collect();
            if let Some(recall) = compute_recall_at_k(&spec.ground_truth_ids, &retrieved_ids, 10) {
                recall_sum += recall;
                recall_count += 1;
            }
            if let Some(precision) =
                compute_precision_at_k(&spec.ground_truth_ids, &retrieved_ids, 10)
            {
                precision_sum += precision;
                precision_count += 1;
            }

            let mut seen_families = BTreeSet::new();
            for summary in outcome.ranked.iter().take(10) {
                total_slots += 1;
                if !seen_families.insert(summary.clone_family.as_str()) {
                    dup_slots += 1;
                }
            }
            distinct_families_total += seen_families.len();

            if spec.must_hit {
                let gt: BTreeSet<&str> = spec.ground_truth_ids.iter().map(String::as_str).collect();
                let hit = retrieved_ids
                    .iter()
                    .take(10)
                    .any(|id| gt.contains(id.as_str()));
                if !hit {
                    must_hit_missed.push(spec.id.clone());
                }
            }
        }

        latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
        let p95_latency_ms = if latencies_ms.is_empty() {
            0.0
        } else {
            let p95_idx = ((latencies_ms.len() as f64 * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(latencies_ms.len() - 1);
            latencies_ms[p95_idx]
        };

        let duplicate_family_ratio = if total_slots == 0 {
            0.0
        } else {
            dup_slots as f64 / total_slots as f64
        };
        let distinct_families_mean = if query_specs.is_empty() {
            0.0
        } else {
            distinct_families_total as f64 / query_specs.len() as f64
        };
        let peak_memory_bytes =
            measure_working_set_bytes(&docs, &shared_index.bm25_index, serialized_index.len());

        tier_reports.push(DiskBenchTierReport {
            tier_size,
            scale_tier: map_tier_size(tier_size),
            status: TierStatus::Executed,
            extrapolated: false,
            metrics: Some(BenchVariantMetrics {
                recall_at_10: if recall_count == 0 {
                    None
                } else {
                    Some(recall_sum / recall_count as f64)
                },
                precision_at_10: if precision_count == 0 {
                    None
                } else {
                    Some(precision_sum / precision_count as f64)
                },
                duplicate_family_ratio,
                p95_latency_ms,
                peak_memory_bytes,
                disk_bytes: corpus_disk_bytes + on_disk_index_bytes,
                model_calls: shared_index.bm25_index.model_calls_performed(),
                empty_ground_truth_count: 0,
                must_hit_missed,
            }),
            corpus_disk_bytes,
            on_disk_index_bytes,
            distinct_families_mean,
            query_kind_counts,
            skip_reason: None,
        });
    }

    DiskBenchReport {
        mode: budget.mode,
        root_path: root.display().to_string(),
        tiers: tier_reports,
        total_wall_ms: bench_start.elapsed().as_secs_f64() * 1000.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assert two scores are equal within a tight tolerance (keeps every
    /// float comparison epsilon-based).
    fn assert_score_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-12,
            "expected {expected}, got {actual}"
        );
    }

    /// Build one authorized candidate with sensible defaults.
    fn candidate(id: &str, kind: &str, authorized: bool) -> RerankCandidate {
        RerankCandidate {
            id: id.to_string(),
            diff_fact_digest: format!("blake3:{id}"),
            scope_id: "scope-a".to_string(),
            evidence_kind: kind.to_string(),
            content: format!("content-of-{id}").into_bytes(),
            authorized,
        }
    }

    /// A scorer that always declines, forcing the deterministic fallback.
    struct DecliningScorer;

    impl EvidenceScorer for DecliningScorer {
        fn score(&self, _candidate: &RerankCandidate, _deadline_elapsed: bool) -> Option<f64> {
            None
        }
    }

    /// A deterministic scorer that ranks by content length.
    struct LengthScorer;

    impl EvidenceScorer for LengthScorer {
        fn score(&self, candidate: &RerankCandidate, _deadline_elapsed: bool) -> Option<f64> {
            Some(candidate.content.len() as f64)
        }
    }

    /// Unauthorized candidates are blocked before any reranking and never
    /// appear in the ranked output.
    #[test]
    fn unauthorized_candidates_are_blocked_before_ranking() {
        let request = RerankRequest {
            candidates: vec![
                candidate("a", "config", true),
                candidate("b", "config", false),
                candidate("c", "test", true),
            ],
            mode: RerankMode::NoModelBaseline,
            top_k: 10,
            scorer: None,
            deadline_elapsed: false,
        };
        let outcome = rerank_authorized_candidates(&request);
        assert_eq!(outcome.unauthorized_blocked, 1);
        assert_eq!(outcome.authorized_count, 2);
        assert_eq!(
            outcome
                .ranked
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "c"]
        );
    }

    /// A declining scorer and an elapsed deadline both fall back to the
    /// deterministic baseline order, and ground truth is preserved.
    #[test]
    fn scorer_fallback_is_deterministic_and_preserves_ground_truth() {
        let candidates = vec![
            candidate("z", "config", true),
            candidate("m", "test", true),
            candidate("a", "manifest", true),
        ];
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
            scorer: Some(&LengthScorer),
            deadline_elapsed: true,
        });
        assert!(declined.fallback_applied);
        assert!(timed_out.fallback_applied);
        assert!(timed_out.timeout_simulated);
        assert_eq!(
            declined
                .ranked
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "m", "z"]
        );
        assert_eq!(declined.ranked, timed_out.ranked);
        assert!(declined.ground_truth_preserved);
        for scored in &declined.ranked {
            assert_eq!(scored.diff_fact_digest, format!("blake3:{}", scored.id));
        }
    }

    /// Diversity deduplication surfaces one representative per evidence kind
    /// ahead of any kind's second member.
    #[test]
    fn diversity_dedup_interleaves_distinct_kinds() {
        let mut candidates = Vec::new();
        for index in 0..6 {
            candidates.push(candidate(&format!("cfg-{index}"), "config", true));
        }
        candidates.push(candidate("test-0", "test", true));
        candidates.push(candidate("manifest-0", "manifest", true));
        let outcome = rerank_authorized_candidates(&RerankRequest {
            candidates,
            mode: RerankMode::DiversityDedup,
            top_k: 10,
            scorer: None,
            deadline_elapsed: false,
        });
        let kinds: Vec<&str> = outcome
            .ranked
            .iter()
            .map(|item| {
                if item.id.starts_with("cfg-") {
                    "config"
                } else if item.id.starts_with("test-") {
                    "test"
                } else {
                    "manifest"
                }
            })
            .collect();
        assert_eq!(kinds[0], "config");
        assert_eq!(kinds[1], "manifest");
        assert_eq!(kinds[2], "test");
        // manifest and test are exhausted after round 0, so every later
        // rank belongs to the config cluster (cfg-1 .. cfg-5).
        assert!(kinds[3..].iter().all(|kind| *kind == "config"));
    }

    /// Empty ground truth yields no recall; an empty retrieval window yields
    /// no precision.
    #[test]
    fn recall_and_precision_report_none_for_degenerate_inputs() {
        let ids = || vec!["a".to_string(), "b".to_string()];
        assert!(compute_recall_at_k(&[], &ids(), 10).is_none());
        assert!(compute_precision_at_k(&ids(), &[], 10).is_none());
        assert_score_close(
            compute_recall_at_k(&ids(), &ids(), 10).expect("full hit"),
            1.0,
        );
        assert_score_close(
            compute_precision_at_k(&ids(), &ids(), 2).expect("full precision"),
            1.0,
        );
    }

    /// Unexecuted tiers stay explicit: no metrics, no extrapolation.
    #[test]
    fn unexecuted_tiers_never_extrapolate() {
        let samples = vec![BenchSample {
            id: "q-1".to_string(),
            query: "one".to_string(),
            ground_truth_ids: vec!["r-1".to_string()],
            must_hit: true,
        }];
        let retrieval = |query: &str| vec![format!("r-for-{query}")];
        let results = run_retrieval_benchmark(&BenchmarkRequest {
            samples,
            executed_tiers: vec![BenchScaleTier::Tier1k],
            retrieval: &retrieval,
            disk_bytes_per_query: 1024,
            peak_memory_bytes: 2048,
            model_calls: 1,
            p95_latency_ms: 3.5,
        });
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].status, TierStatus::Executed);
        assert_eq!(results[1].status, TierStatus::NotExecuted);
        assert_eq!(results[2].status, TierStatus::NotExecuted);
        assert!(results[1].metrics.is_none());
        assert!(!results[1].extrapolated);
        assert!(!results[2].extrapolated);
        let metrics = results[0].metrics.as_ref().expect("tier metrics");
        assert_eq!(metrics.must_hit_missed, vec!["q-1".to_string()]);
        assert_eq!(metrics.disk_bytes, 1024);
        assert_score_close(metrics.p95_latency_ms, 3.5);
    }

    /// SAG2 heuristic prioritizes structured, high-evidence-density,
    /// path-aligned files over repeated noisy boilerplate, while keeping
    /// out-of-scope / `secret/` documents strictly excluded.
    #[test]
    fn sag2_heuristic_scores_structure_density_and_path_affinity() {
        let docs = vec![
            PipelineDocument {
                doc_id: "noisy-note".to_string(),
                scope_id: "scope-a".to_string(),
                object_path: "corpus/misc/notes.txt".to_string(),
                evidence_kind: "note".to_string(),
                bytes: b"policy policy policy policy policy".to_vec(),
            },
            PipelineDocument {
                doc_id: "structured-policy".to_string(),
                scope_id: "scope-a".to_string(),
                object_path: "corpus/src/policy_guard.rs".to_string(),
                evidence_kind: "source".to_string(),
                bytes:
                    br#"fn policy_guard_rule() { let threshold = 90; assert!(verify(threshold)); }"#
                        .to_vec(),
            },
            PipelineDocument {
                doc_id: "secret-leak".to_string(),
                scope_id: "scope-a".to_string(),
                object_path: "secret/policy_guard.rs".to_string(),
                evidence_kind: "secret".to_string(),
                bytes: b"fn policy_guard_rule() { verify(); }".to_vec(),
            },
        ];

        let outcome = run_real_pipeline_rerank(&RealPipelineRerankRequest {
            query: "policy_guard rule threshold verify".to_string(),
            authorized_scopes: vec!["scope-a".to_string()],
            authorized_roots: vec!["corpus".to_string()],
            documents: docs,
            reference_left: None,
            mode: RerankMode::Sag2Heuristic,
            top_k: 10,
            mmr_lambda: DEFAULT_MMR_LAMBDA,
            linear_weights: None,
            deadline_elapsed: false,
        });

        assert_eq!(outcome.unauthorized_blocked, 1);
        assert_eq!(outcome.ranked.len(), 2);
        assert_eq!(outcome.ranked[0].doc_id, "structured-policy");
        assert_eq!(outcome.ranked[0].reason, RerankReason::Sag2HeuristicScored);
        assert!(outcome.ranked[0].sag2_structural_score > outcome.ranked[1].sag2_structural_score);
        assert!(outcome.ranked[0].path_affinity_score > outcome.ranked[1].path_affinity_score);
        assert_eq!(outcome.scorer_version, SAG2_HEURISTIC_SCORER_VERSION);
    }

    /// When 90 near-duplicate clones are mixed with 10 distinct evidence
    /// sources across 3 distinct families, `DiversityMmr` surfaces all 3
    /// distinct evidence families inside the top-10 window.
    #[test]
    fn diversity_mmr_surfaces_all_three_distinct_families_from_90_clones() {
        let mut docs = Vec::with_capacity(100);
        for idx in 0..90 {
            docs.push(PipelineDocument {
                doc_id: format!("clone-{idx:02}"),
                scope_id: "scope-a".to_string(),
                object_path: format!("corpus/clones/heartbeat_{idx:02}.cfg"),
                evidence_kind: "clone_cfg".to_string(),
                bytes: format!(
                    "cluster_heartbeat_lease_policy=enabled\nquorum_epoch=42\nheartbeat_interval_ms=250\nretry_budget=3\nreplica_slot={idx}\n"
                )
                .into_bytes(),
            });
        }

        let distinct_families = ["config", "test", "manifest"];
        for idx in 0..10 {
            let fam = distinct_families[idx % 3];
            let body = match fam {
                "config" => format!(
                    "{{\"rule\": \"cluster_heartbeat_lease_policy\", \"variant\": \"cfg_{idx}\", \"quorum\": true}}"
                ),
                "test" => format!(
                    "#[test] fn test_cluster_heartbeat_lease_policy_{idx}() {{ assert!(check_quorum({idx})); }}"
                ),
                _ => format!(
                    "manifest_target=cluster_heartbeat_lease_policy\nslot={idx}\nfamily=manifest\nverify=quorum"
                ),
            };
            docs.push(PipelineDocument {
                doc_id: format!("distinct-{fam}-{idx}"),
                scope_id: "scope-a".to_string(),
                object_path: format!("corpus/evidence/distinct_{fam}_{idx}.txt"),
                evidence_kind: fam.to_string(),
                bytes: body.into_bytes(),
            });
        }

        let mmr = run_real_pipeline_rerank(&RealPipelineRerankRequest {
            query: "cluster_heartbeat_lease_policy quorum".to_string(),
            authorized_scopes: vec!["scope-a".to_string()],
            authorized_roots: vec!["corpus".to_string()],
            documents: docs,
            reference_left: None,
            mode: RerankMode::DiversityMmr,
            top_k: 10,
            mmr_lambda: 0.45,
            linear_weights: None,
            deadline_elapsed: false,
        });

        assert_eq!(mmr.ranked.len(), 10);
        let top_kinds: BTreeSet<&str> = mmr
            .ranked
            .iter()
            .map(|item| item.evidence_kind.as_str())
            .collect();
        for required_family in distinct_families {
            assert!(
                top_kinds.contains(required_family),
                "expected top-10 to contain distinct family '{required_family}', got {top_kinds:?}"
            );
        }
        assert!(mmr.distinct_families_in_top_k >= 4);
        assert!(mmr
            .ranked
            .iter()
            .all(|item| item.reason == RerankReason::DiversityMmrSelected));
    }

    /// `LocalLinearFeatureRerank` records scorer version, scope, and rationale
    /// on success, falls back deterministically to BM25 baseline on missing
    /// weights or timeout, and never changes exact `crate::compare` verdicts.
    #[test]
    fn local_linear_rerank_fallback_and_exact_compare_preservation() {
        let left_bytes = b"rule=retention\ndays=30\n".to_vec();
        let same_bytes = left_bytes.clone();
        let diff_bytes = b"rule=retention\ndays=90\nmode=strict\n".to_vec();

        let docs = vec![
            PipelineDocument {
                doc_id: "doc-same".to_string(),
                scope_id: "scope-a".to_string(),
                object_path: "corpus/a_same.cfg".to_string(),
                evidence_kind: "config".to_string(),
                bytes: same_bytes.clone(),
            },
            PipelineDocument {
                doc_id: "doc-diff".to_string(),
                scope_id: "scope-a".to_string(),
                object_path: "corpus/b_diff.cfg".to_string(),
                evidence_kind: "config".to_string(),
                bytes: diff_bytes.clone(),
            },
        ];

        let weights = LinearFeatureWeights {
            scorer_version: "local-weights-2026".to_string(),
            ..LinearFeatureWeights::default()
        };

        let baseline = run_real_pipeline_rerank(&RealPipelineRerankRequest {
            query: "rule retention days".to_string(),
            authorized_scopes: vec!["scope-a".to_string()],
            authorized_roots: vec!["corpus".to_string()],
            documents: docs.clone(),
            reference_left: Some(("baseline.cfg".to_string(), left_bytes.clone())),
            mode: RerankMode::None,
            top_k: 10,
            mmr_lambda: DEFAULT_MMR_LAMBDA,
            linear_weights: None,
            deadline_elapsed: false,
        });
        let scored = run_real_pipeline_rerank(&RealPipelineRerankRequest {
            query: "rule retention days".to_string(),
            authorized_scopes: vec!["scope-a".to_string()],
            authorized_roots: vec!["corpus".to_string()],
            documents: docs.clone(),
            reference_left: Some(("baseline.cfg".to_string(), left_bytes.clone())),
            mode: RerankMode::LocalLinearFeatureRerank,
            top_k: 10,
            mmr_lambda: DEFAULT_MMR_LAMBDA,
            linear_weights: Some(&weights),
            deadline_elapsed: false,
        });
        let missing_weights = run_real_pipeline_rerank(&RealPipelineRerankRequest {
            query: "rule retention days".to_string(),
            authorized_scopes: vec!["scope-a".to_string()],
            authorized_roots: vec!["corpus".to_string()],
            documents: docs.clone(),
            reference_left: Some(("baseline.cfg".to_string(), left_bytes.clone())),
            mode: RerankMode::LocalLinearFeatureRerank,
            top_k: 10,
            mmr_lambda: DEFAULT_MMR_LAMBDA,
            linear_weights: None,
            deadline_elapsed: false,
        });
        let timed_out = run_real_pipeline_rerank(&RealPipelineRerankRequest {
            query: "rule retention days".to_string(),
            authorized_scopes: vec!["scope-a".to_string()],
            authorized_roots: vec!["corpus".to_string()],
            documents: docs,
            reference_left: Some(("baseline.cfg".to_string(), left_bytes)),
            mode: RerankMode::LocalLinearFeatureRerank,
            top_k: 10,
            mmr_lambda: DEFAULT_MMR_LAMBDA,
            linear_weights: Some(&weights),
            deadline_elapsed: true,
        });

        assert!(!scored.fallback_applied);
        assert_eq!(scored.scorer_version, "local-weights-2026");
        assert_eq!(scored.authorized_scopes_used, vec!["scope-a".to_string()]);
        assert_eq!(scored.ranked[0].reason, RerankReason::LinearFeatureScored);
        assert!(scored.ranked[0].rationale.contains("scope=scope-a"));

        assert!(missing_weights.fallback_applied);
        assert!(timed_out.fallback_applied);
        assert!(timed_out.timeout_simulated);
        assert_eq!(missing_weights.scorer_version, BM25_FALLBACK_SCORER_VERSION);
        assert_eq!(timed_out.scorer_version, BM25_FALLBACK_SCORER_VERSION);

        let baseline_verdicts: BTreeMap<String, (String, Option<String>)> = baseline
            .ranked
            .iter()
            .map(|r| {
                (
                    r.doc_id.clone(),
                    (r.diff_fact_digest.clone(), r.exact_diff_verdict.clone()),
                )
            })
            .collect();
        for run in [&scored, &missing_weights, &timed_out] {
            assert!(run.ground_truth_preserved);
            for item in &run.ranked {
                assert_eq!(
                    Some(&(
                        item.diff_fact_digest.clone(),
                        item.exact_diff_verdict.clone()
                    )),
                    baseline_verdicts.get(&item.doc_id)
                );
            }
        }
        assert!(baseline_verdicts["doc-same"]
            .1
            .as_deref()
            .unwrap()
            .contains("bytes:same"));
        assert!(baseline_verdicts["doc-diff"]
            .1
            .as_deref()
            .unwrap()
            .contains("bytes:different"));
    }

    /// Chinese evidence text, queries and paths tokenize and score non-zero,
    /// and CJK-relevant candidates rerank ahead of unrelated ones.
    #[test]
    fn cjk_query_evidence_density_path_affinity_and_rerank_order() {
        let tokens = extract_norm_tokens("权限校验规则已修改");
        assert!(
            tokens.iter().any(|token| token.as_str() == "权限"),
            "expected CJK bigram token, got {tokens:?}"
        );
        assert!(compute_evidence_density("权限校验规则已修改", 0, true) > 0.0);
        assert!(compute_path_affinity("中文/权限策略.txt", "policy", "权限校验规则已修改") > 0.0);

        let docs = vec![
            PipelineDocument {
                doc_id: "cjk-relevant".to_string(),
                scope_id: "scope-a".to_string(),
                object_path: "corpus/中文/权限策略.txt".to_string(),
                evidence_kind: "policy".to_string(),
                bytes: "权限校验规则已修改".as_bytes().to_vec(),
            },
            PipelineDocument {
                doc_id: "cjk-unrelated".to_string(),
                scope_id: "scope-a".to_string(),
                object_path: "corpus/其他/说明.txt".to_string(),
                evidence_kind: "note".to_string(),
                bytes: "权限说明文档".as_bytes().to_vec(),
            },
        ];
        let outcome = run_real_pipeline_rerank(&RealPipelineRerankRequest {
            query: "权限校验规则已修改".to_string(),
            authorized_scopes: vec!["scope-a".to_string()],
            authorized_roots: vec!["corpus".to_string()],
            documents: docs,
            reference_left: None,
            mode: RerankMode::Sag2Heuristic,
            top_k: 10,
            mmr_lambda: DEFAULT_MMR_LAMBDA,
            linear_weights: None,
            deadline_elapsed: false,
        });
        assert_eq!(
            outcome.ranked.len(),
            2,
            "both Chinese documents should enter ranking"
        );
        assert_eq!(outcome.ranked[0].doc_id, "cjk-relevant");
        assert!(outcome
            .ranked
            .iter()
            .all(|item| item.evidence_density_score > 0.0));
    }

    /// Real on-disk benchmark executes the 1,000-file tier on disk (writing
    /// real files + serialized `Bm25Index`) and leaves larger tiers
    /// (`10_000`, `100_000`) explicitly `NotExecuted` with `extrapolated: false`.
    #[test]
    fn real_disk_benchmark_executes_1k_tier_and_marks_unexecuted_tiers() {
        let unique = format!(
            "diffspan_rerank_bench_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let report = run_real_disk_benchmark(
            &root,
            &[1_000, 10_000, 100_000],
            &DiskBenchBudget {
                mode: RerankMode::DiversityMmr,
                max_executed_tier: Some(1_000),
                max_wall_ms: None,
                max_disk_bytes: None,
                mmr_lambda: 0.45,
                linear_weights: None,
                deadline_elapsed: false,
                top_k: 10,
            },
        );

        assert_eq!(report.tiers.len(), 3);
        let tier1k = &report.tiers[0];
        assert_eq!(tier1k.tier_size, 1_000);
        assert_eq!(tier1k.scale_tier, Some(BenchScaleTier::Tier1k));
        assert_eq!(tier1k.status, TierStatus::Executed);
        assert!(!tier1k.extrapolated);
        assert!(tier1k.corpus_disk_bytes > 0);
        assert!(tier1k.on_disk_index_bytes > 0);
        assert_eq!(tier1k.query_kind_counts.get("fixed_anchor"), Some(&2));
        assert_eq!(tier1k.query_kind_counts.get("clone_family"), Some(&1));
        assert_eq!(tier1k.query_kind_counts.get("multi_hop_anchor"), Some(&1));

        let metrics = tier1k.metrics.as_ref().expect("executed tier metrics");
        assert!(metrics.recall_at_10.expect("recall") > 0.5);
        assert!(metrics.precision_at_10.expect("precision") > 0.0);
        assert!(metrics.must_hit_missed.is_empty());
        assert_eq!(metrics.model_calls, 0);
        assert!(metrics.peak_memory_bytes > 0);
        assert!(tier1k.distinct_families_mean >= 1.5);

        for unexecuted in &report.tiers[1..] {
            assert_eq!(unexecuted.status, TierStatus::NotExecuted);
            assert!(!unexecuted.extrapolated);
            assert!(unexecuted.metrics.is_none());
            assert_eq!(unexecuted.corpus_disk_bytes, 0);
            assert_eq!(unexecuted.on_disk_index_bytes, 0);
            assert!(unexecuted.skip_reason.is_some());
        }

        let _ = fs::remove_dir_all(&root);
    }
}
