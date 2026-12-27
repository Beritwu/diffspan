//! Bounded multi-hop impact expansion and re-read verification.
//!
//! This lane models a document graph in which one change can affect files it
//! never mentions: a retention-window edit (`30 -> 90`) in a policy document
//! bridges through a shared bridge identifier to an unmodified application
//! config and test fixture that still carry the old value `30`.
//!
//! The seed's change is described by its before/after texts and the byte span
//! of the changed value. The expansion searches candidates for the seed's
//! before-side term spans; a candidate that still carries the old phrase is a
//! verified hit, while a candidate whose only match lies inside the original
//! change span — an unrelated business clause sharing a token, such as a
//! `"refund 30 days"` rule next to a `"retention 30 -> 90 days"` edit — is an
//! excluded false positive.
//!
//! [`expand_impact_paths`] performs a bounded breadth-first expansion from an
//! initial change seed along [`BridgeEdge`]s. It enforces [`ImpactBudget`]
//! ceilings (`max_hops`, `max_fanout`, `max_reads`, `time_budget_ms`),
//! detects revisited `(object_id, revision)` pairs as
//! [`ImpactStopReason::CycleDetected`], checks per-object read authorization
//! BEFORE dereferencing, and never fabricates a complete path when a hop
//! stops: missing targets yield [`ImpactStopReason::BridgeBroken`], denied
//! reads yield [`ImpactStopReason::Unauthorized`], revision drift yields
//! [`ImpactStopReason::RevisionMismatch`], and exhausted budgets — including
//! `max_hops == 0` or `max_reads == 0` — yield
//! [`ImpactStopReason::BudgetExhausted`].
//!
//! [`verify_impact_with_reread`] re-reads every candidate object's bytes
//! through the caller-supplied graph (no filesystem access happens here),
//! re-verifies the original change with `diff_sdk::compare` in exact mode,
//! and searches each candidate's re-read bytes for the seed's before-side
//! term spans. A candidate that still carries an old value outside the
//! original change clause is a [`ImpactHitStatus::VerifiedHit`]; a candidate
//! whose only matches are change-clause phrases — an unrelated business
//! clause sharing a token, such as a `"refund 30 days"` rule next to a
//! `"retention 30 -> 90 days"` edit — is an
//! [`ImpactHitStatus::ExcludedFalsePositive`]; unreadable or drifted
//! candidates are [`ImpactHitStatus::IncompleteOrEmpty`].
//! [`ImpactReviewReport::no_impact_asserted`] is `true` only when coverage is
//! complete over a non-empty candidate set and no hit verified; incomplete
//! coverage, an empty or inconclusive candidate set, or any verified hit
//! leaves it `false`.
//!
//! Seed and bridge terms are extracted from non-CJK Unicode word runs (ASCII
//! and accented Latin, Cyrillic, Greek, ...) and contiguous CJK runs (Han
//! ideographs including Extension A/B+ and Compatibility, kana and hangul;
//! sliding two-to-four-character windows with a single-character fallback), so
//! Latin-accented and Chinese/Japanese/Korean changes are located as well as
//! ASCII ones; all returned spans are valid UTF-8 byte ranges.
//!
//! [`compare_impact_methods`] contrasts a `single_hop` expansion (seed plus
//! direct bridge neighbors) against a `no_model_multi_hop` expansion (the
//! full bounded budget) over the same graph, reporting recall, false
//! positives, latency and missed items per arm.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::{
    compare, ByteInput, ByteSpan, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    ContentRevision, SdkRequest, SourceInput,
};

/// Version of the multi-hop impact schema written into every report.
pub const IMPACT_SCHEMA_VERSION: &str = "diff-sdk/multi-hop-impact/1";

/// Resource budget for one bounded impact expansion.
///
/// All four ceilings are hard limits: the expansion stops as soon as any of
/// them is reached and records the matching [`ImpactStopReason`]. A zero
/// `max_hops` or `max_reads` stops the expansion before the first bridge hop
/// without fabricating any path beyond the seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactBudget {
    /// Maximum hop distance from the seed; `0` expands only the seed.
    pub max_hops: u32,
    /// Maximum neighbors followed from a single node; `0` follows no edges.
    pub max_fanout: u32,
    /// Maximum object reads charged by the expansion; `0` charges nothing
    /// and expands nothing beyond the seed record.
    pub max_reads: u32,
    /// Wall-clock ceiling in milliseconds for the whole expansion.
    pub time_budget_ms: u64,
}

impl ImpactBudget {
    /// Build a budget from explicit ceilings.
    pub fn new(max_hops: u32, max_fanout: u32, max_reads: u32, time_budget_ms: u64) -> Self {
        Self {
            max_hops,
            max_fanout,
            max_reads,
            time_budget_ms,
        }
    }
}

/// Resource budget for one re-read verification run.
///
/// The seed re-read and every candidate re-read are charged against
/// `max_reads`; the hop and fanout ceilings are not used because the
/// candidate set is supplied explicitly by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactVerifyBudget {
    /// Maximum object reads (seed re-read plus candidate re-reads); `0`
    /// verifies nothing and leaves [`ImpactReviewReport::no_impact_asserted`]
    /// `false`.
    pub max_reads: u32,
    /// Wall-clock ceiling in milliseconds for verification.
    pub time_budget_ms: u64,
}

impl ImpactVerifyBudget {
    /// Build a verification budget from explicit ceilings.
    pub fn new(max_reads: u32, time_budget_ms: u64) -> Self {
        Self {
            max_reads,
            time_budget_ms,
        }
    }
}

/// One directed bridge from a source object to a target object, carrying the
/// shared identifier that links them (for example a policy identifier that
/// appears in both the policy document and the dependent config).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeEdge {
    /// Object the bridge points away from.
    pub from: String,
    /// Object the bridge points to.
    pub to: String,
    /// Shared bridge identifier; may be empty for anonymous links.
    pub term: String,
    /// Declared content revision of the target when the edge was recorded.
    /// A re-read whose bytes hash to a different revision marks the hop
    /// [`ImpactStopReason::RevisionMismatch`] instead of following it.
    pub target_revision: Option<ContentRevision>,
}

impl BridgeEdge {
    /// Build a bridge edge without a declared target revision.
    pub fn new(from: impl Into<String>, to: impl Into<String>, term: impl Into<String>) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            term: term.into(),
            target_revision: None,
        }
    }
}

/// One object participating in an impact expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactObject {
    /// Stable object identifier.
    pub object_id: String,
    /// Object bytes; `None` marks the object as missing — a broken bridge
    /// target that must never be fabricated into a path.
    pub bytes: Option<Vec<u8>>,
    /// Before text of the original change; only meaningful on the seed.
    pub before: Option<String>,
    /// After text of the original change; only meaningful on the seed.
    pub after: Option<String>,
    /// Byte span of the original change inside `before` and `after`; only
    /// meaningful on the seed.
    pub change_span: Option<ByteSpan>,
    /// Whether the caller's authorization store allows reading this object.
    pub read_authorized: bool,
}

/// One node discovered during expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HopNode {
    /// Stable object identifier.
    pub object_id: String,
    /// Content revision of the object's bytes, or `None` when unreadable.
    pub revision: Option<ContentRevision>,
    /// Zero-based hop distance from the seed; `0` for the seed object.
    pub depth: u32,
    /// Whether the caller's authorization store allows reading this object.
    pub read_authorized: bool,
    /// Byte span of the original change inside the seed's before text;
    /// `None` for every object other than the seed.
    pub change_span: Option<ByteSpan>,
    /// Term spans extracted from the seed's before text.
    pub seed_terms: Vec<ByteSpan>,
    /// Before-side term spans carried into this object (seed terms plus
    /// bridge identifiers).
    pub before_terms: Vec<ByteSpan>,
    /// After-side term spans carried into this object (seed terms plus
    /// bridge identifiers).
    pub after_terms: Vec<ByteSpan>,
    /// Identifier of the [`BridgeEdge`] this node was reached through; `None`
    /// for the seed.
    pub via_edge: Option<String>,
}

/// One complete path from the seed object to a reachable object.
///
/// Paths are only recorded for objects whose bytes were actually read during
/// the expansion; a stopped expansion never fabricates a complete path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactPath {
    /// Object identifiers from the seed to the endpoint, inclusive.
    pub nodes: Vec<String>,
    /// Total hop distance (`nodes.len() - 1`).
    pub depth: u32,
    /// Endpoint object revision, when the endpoint was readable.
    pub revision: Option<ContentRevision>,
}

/// Why the expansion stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactStopReason {
    /// The expansion completed within every budget and found nothing more.
    Complete,
    /// The `(object_id, revision)` pair was already visited. Revisits are
    /// cleanly deduplicated and do not by themselves make coverage incomplete
    /// when every other reachable branch was explored within bounds.
    CycleDetected,
    /// The target object has no bytes (missing object or bridge to nothing).
    BridgeBroken,
    /// The target's re-read bytes no longer match the edge's declared
    /// revision.
    RevisionMismatch,
    /// Read authorization was denied for the target before dereference.
    Unauthorized,
    /// `max_hops`, `max_fanout`, `max_reads` or `time_budget_ms` was reached.
    BudgetExhausted,
}

/// Full result of one bounded expansion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactOutcome {
    /// Schema version; set to [`IMPACT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Seed object identifier.
    pub seed: String,
    /// Every node discovered, keyed by object id.
    pub nodes: BTreeMap<String, HopNode>,
    /// Every complete path recorded, in discovery order.
    pub paths: Vec<ImpactPath>,
    /// Dominant stop classification, ranked by severity: [`Complete`] when no
    /// condition interrupted the run, [`CycleDetected`] when only already
    /// visited pairs were deduplicated, and a permission, revision, broken
    /// bridge or budget condition dominates any cycle when both occur.
    ///
    /// [`Complete`]: ImpactStopReason::Complete
    /// [`CycleDetected`]: ImpactStopReason::CycleDetected
    pub stop_reason: ImpactStopReason,
    /// Total object reads charged by the expansion.
    pub reads_used: u32,
    /// Wall-clock milliseconds consumed.
    pub elapsed_ms: u64,
}

/// Terminal verification status of one impact hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactHitStatus {
    /// The candidate's re-read bytes carry a seed before-term phrase outside
    /// the original change clause.
    VerifiedHit,
    /// The candidate's only matches are change-clause phrases (a different
    /// business clause sharing a token, such as a refund rule) or its bytes
    /// no longer match the declared revision; never counted as impact.
    ExcludedFalsePositive,
    /// The candidate could not be read, was unauthorized, or carried no
    /// term at all; no claim of impact or of no-impact is made.
    IncompleteOrEmpty,
}

/// Why a candidate object was excluded from verified impact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactExclusion {
    /// Machine-readable classification (`unauthorized`, `bytes_missing`,
    /// `object_missing`, `revision_mismatch`,
    /// `matched_only_original_change_spans`, `no_term_found`,
    /// `verification_budget_exhausted`).
    pub reason: String,
    /// Byte span of the excluded match in the re-read bytes, when the
    /// exclusion was caused by a false-positive match.
    pub span: Option<ByteSpan>,
}

/// One hop's location on an impact path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactHopLocation {
    /// Object identifier at this hop.
    pub object_id: String,
    /// Zero-based hop index (the seed is `0`).
    pub hop: u32,
    /// Byte span of the original change, present only on the seed hop.
    pub change_span: Option<ByteSpan>,
}

/// One impact hit against a candidate object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactHit {
    /// Identifier of the candidate object.
    pub object_id: String,
    /// Revision of the object as actually re-read.
    pub revision: Option<ContentRevision>,
    /// Per-hop locations from the seed to this object, one entry per node on
    /// the recorded path; empty when the object was not reached.
    pub locations: Vec<ImpactHopLocation>,
    /// Why the object was (or was not) judged to carry the original change's
    /// terms.
    pub match_reason: String,
    /// Matched excerpt from the re-read bytes (the first seed term span
    /// found), empty when nothing matched.
    pub excerpt: String,
    /// Byte span of [`ImpactHit::excerpt`] in the re-read bytes.
    pub excerpt_span: ByteSpan,
    /// Whether this hit describes the seed object itself.
    pub is_seed: bool,
    /// Verification status of this hit.
    pub status: ImpactHitStatus,
    /// Exclusion detail; `None` for [`ImpactHitStatus::VerifiedHit`].
    pub exclusion: Option<ImpactExclusion>,
}

/// The graph for one review or comparison run.
///
/// The seed object carries its own [`ImpactBudget`]; callers supply candidate
/// object ids discovered from the graph, never answer filenames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReviewRequest {
    /// Schema version; set to [`IMPACT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Seed object identifier; must exist in `objects`.
    pub seed: String,
    /// All graph objects, keyed by object id.
    pub objects: BTreeMap<String, ImpactObject>,
    /// Directed bridge edges of the graph.
    pub edges: Vec<BridgeEdge>,
    /// Expansion budget applied when the candidate graph is expanded.
    pub budget: ImpactBudget,
}

/// One candidate offered to [`verify_impact_with_reread`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactCandidate {
    /// Identifier of the candidate object; must exist in `objects`.
    pub object_id: String,
    /// Whether the caller authorizes re-reading this object.
    pub read_authorized: bool,
    /// Revision the candidate is expected to still have; a re-read that
    /// hashes differently excludes the hit with reason `revision_mismatch`
    /// and status [`ImpactHitStatus::ExcludedFalsePositive`].
    pub expected_revision: Option<ContentRevision>,
}

/// Verified outcome of one re-read verification run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReviewReport {
    /// Schema version; set to [`IMPACT_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Seed object identifier.
    pub seed: String,
    /// The bounded expansion that produced the candidate graph.
    pub outcome: ImpactOutcome,
    /// One hit per candidate, in candidate order.
    pub hits: Vec<ImpactHit>,
    /// Number of verified hits.
    pub verified_count: usize,
    /// Whether the candidate set was fully covered: the expansion completed
    /// within bounds (cycles cleanly deduplicated), the candidate set was
    /// non-empty, and every candidate received a conclusive read.
    pub coverage_complete: bool,
    /// Whether this report may conclude "no impact": `true` only when
    /// `coverage_complete` and no candidate verified (`verified_count == 0`).
    /// Incomplete coverage, an empty candidate set, or an inconclusive read
    /// leaves it `false`.
    pub no_impact_asserted: bool,
    /// Wall-clock milliseconds consumed by verification.
    pub elapsed_ms: u64,
}

/// One arm of the single-hop versus multi-hop comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactMethodCompare {
    /// `single_hop` or `no_model_multi_hop`.
    pub method: String,
    /// Number of verified hits found by this arm.
    pub recall: usize,
    /// Verified hits whose object no recorded bridge path reaches (must be
    /// `0` for graph-derived candidates; a non-zero value means a candidate
    /// was verified without expansion evidence).
    pub false_positives: usize,
    /// Wall-clock milliseconds consumed by this arm.
    pub latency_ms: u64,
    /// Object identifiers this arm missed but the other arm verified.
    pub missed_items: Vec<String>,
}

/// Whether `ch` is a CJK ideograph, kana or hangul letter that participates in
/// a contiguous CJK term run: Han ideographs (Unified, Extension A, Extension
/// B-F, Compatibility), Hiragana/Katakana, and Hangul syllables and Jamo.
fn is_cjk_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x1100..=0x11FF
            | 0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2FA1F
    )
}

/// Whether `ch` is a non-CJK Unicode word character (ASCII or accented
/// letters, Cyrillic, Greek, underscore, ...).
fn is_unicode_word_char(ch: char) -> bool {
    !is_cjk_char(ch) && (ch.is_alphanumeric() || ch == '_')
}

/// Lower-case `text` without changing any character's UTF-8 byte length.
///
/// Only characters whose lowercase form is a single character with the same
/// encoded length are folded (ASCII, accented Latin, Cyrillic, Greek, ...).
/// Characters whose lowercase mapping would change offsets (for example a
/// multi-codepoint expansion) are kept as-is, so every original byte offset
/// and character boundary remains valid in the returned string.
fn lowercase_preserving_offsets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let mut lowered = ch.to_lowercase();
        let first = lowered.next();
        let has_second = lowered.next().is_some();
        match first {
            Some(mapped) if !has_second && mapped.len_utf8() == ch.len_utf8() => {
                out.push(mapped);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Flush one contiguous CJK run into sliding term spans.
///
/// A one-character run yields its single-character span; longer runs yield
/// every sliding window of two to four characters (bounded by the run) so
/// CJK phrases without ASCII word boundaries remain searchable. All spans are
/// built from `char_indices` byte offsets and are therefore valid UTF-8
/// character boundaries.
fn flush_cjk_run(run: &mut Vec<(usize, usize)>, spans: &mut Vec<ByteSpan>) {
    let count = run.len();
    if count == 0 {
        return;
    }
    if count == 1 {
        spans.push(ByteSpan::new(run[0].0 as u64, run[0].1 as u64));
    } else {
        for width in 2..=4.min(count) {
            for window in run.windows(width) {
                let begin = window[0].0;
                let end = window[width - 1].1;
                spans.push(ByteSpan::new(begin as u64, end as u64));
            }
        }
    }
    run.clear();
}

/// Split `text` into word-bounded Unicode/ASCII term spans plus sliding CJK
/// term spans.
///
/// Non-CJK alphanumeric/underscore runs (including accented Latin, Cyrillic
/// and Greek letters) keep their maximal word-bounded spans; contiguous CJK
/// runs (Han ideographs including Extension A/B+ and Compatibility, kana and
/// hangul) yield two-to-four-character sliding spans (with a single-character
/// fallback). Spans are zero-based half-open byte ranges into the lower-cased
/// text; [`lowercase_preserving_offsets`] only folds characters whose
/// lowercase form keeps the exact same UTF-8 byte length, so every span starts
/// and ends on a character boundary at the same byte offset as the original
/// text.
fn term_spans(text: &str) -> Vec<ByteSpan> {
    let lowered = lowercase_preserving_offsets(text);
    let mut spans: Vec<ByteSpan> = Vec::new();
    let mut ascii_start: Option<usize> = None;
    let mut cjk_run: Vec<(usize, usize)> = Vec::new();
    for (index, ch) in lowered.char_indices() {
        let end = index + ch.len_utf8();
        if is_cjk_char(ch) {
            if let Some(begin) = ascii_start.take() {
                spans.push(ByteSpan::new(begin as u64, index as u64));
            }
            cjk_run.push((index, end));
        } else if is_unicode_word_char(ch) {
            flush_cjk_run(&mut cjk_run, &mut spans);
            if ascii_start.is_none() {
                ascii_start = Some(index);
            }
        } else {
            if let Some(begin) = ascii_start.take() {
                spans.push(ByteSpan::new(begin as u64, index as u64));
            }
            flush_cjk_run(&mut cjk_run, &mut spans);
        }
    }
    if let Some(begin) = ascii_start {
        spans.push(ByteSpan::new(begin as u64, lowered.len() as u64));
    }
    flush_cjk_run(&mut cjk_run, &mut spans);
    spans
}

/// Merge `extra` spans into `into`, keeping distinct byte ranges only.
fn merge_spans(into: &mut Vec<ByteSpan>, extra: &[ByteSpan]) {
    for span in extra {
        if !into.contains(span) {
            into.push(*span);
        }
    }
}

/// Term spans carried by every edge that touches `object_id`.
fn bridge_term_spans(edges: &[BridgeEdge], object_id: &str) -> Vec<ByteSpan> {
    let mut spans: Vec<ByteSpan> = Vec::new();
    for edge in edges {
        if edge.from == object_id || edge.to == object_id {
            merge_spans(&mut spans, &term_spans(&edge.term));
        }
    }
    spans
}

/// Seed before/after term spans extracted from a seed object's change.
fn seed_terms(seed: &ImpactObject) -> (Vec<ByteSpan>, Vec<ByteSpan>) {
    let before = seed.before.as_deref().map(term_spans).unwrap_or_default();
    let after = seed.after.as_deref().map(term_spans).unwrap_or_default();
    (before, after)
}

/// Re-run `diff_sdk::compare` in exact mode over two texts and report
/// whether located changes were produced.
fn sdk_located_changes(left: &str, right: &str, scope: &str) -> bool {
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "multi-hop-impact-reread",
            scope,
            CompareMode::Exact,
            SourceInput::new("left/baseline"),
            SourceInput::new("right/candidate"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    };
    match compare(&request) {
        crate::CompareResponse {
            outcome: CompareOutcome::Pair { result },
            ..
        } => !result.changes.is_empty(),
        _ => false,
    }
}

/// Severity ordering for expansion stop reasons.
///
/// A hard condition (budget exhaustion, broken bridge, denied read or
/// revision drift) dominates a survivable cycle deduplication, so a cycle
/// never masks incomplete coverage and a cycle alone never turns a completed
/// finite traversal into a truncated one.
fn stop_reason_severity(reason: ImpactStopReason) -> u8 {
    match reason {
        ImpactStopReason::Complete => 0,
        ImpactStopReason::CycleDetected => 1,
        ImpactStopReason::BridgeBroken
        | ImpactStopReason::RevisionMismatch
        | ImpactStopReason::Unauthorized => 2,
        ImpactStopReason::BudgetExhausted => 3,
    }
}

/// Record `reason` as the dominant stop classification unless a more severe
/// condition has already been recorded.
fn record_stop_reason(dominant: &mut ImpactStopReason, reason: ImpactStopReason) {
    if stop_reason_severity(reason) >= stop_reason_severity(*dominant) {
        *dominant = reason;
    }
}

/// Run one bounded breadth-first expansion over the graph.
///
/// The seed object is recorded first (its bytes are hashed like every other
/// read); every hop then checks, in order: revisited `(object_id, revision)`
/// pairs ([`ImpactStopReason::CycleDetected`]), read authorization BEFORE
/// dereferencing ([`ImpactStopReason::Unauthorized`]), missing bytes
/// ([`ImpactStopReason::BridgeBroken`]), declared-revision drift
/// ([`ImpactStopReason::RevisionMismatch`]), and the budget ceilings
/// ([`ImpactStopReason::BudgetExhausted`], which includes `max_hops == 0`,
/// `max_fanout == 0` and `max_reads == 0`). Nodes and paths are only
/// recorded for objects whose bytes were actually read; a stopped expansion
/// never fabricates a complete path. Revisited pairs are deduplicated
/// without recording duplicate nodes or paths; a cycle alone leaves the
/// finite traversal complete, while any hard stop dominates the reported
/// `stop_reason`.
pub fn expand_impact_paths(
    seed: &ImpactObject,
    objects: &BTreeMap<String, ImpactObject>,
    edges: &[BridgeEdge],
    budget: ImpactBudget,
) -> ImpactOutcome {
    let started = Instant::now();
    let mut reads_used: u32 = 0;
    let mut nodes: BTreeMap<String, HopNode> = BTreeMap::new();
    let mut paths: Vec<ImpactPath> = Vec::new();
    let mut visited: BTreeSet<(String, Option<ContentRevision>)> = BTreeSet::new();
    let mut queue: VecDeque<(String, u32, Vec<String>)> = VecDeque::new();

    let (seed_before, seed_after) = seed_terms(seed);
    let seed_bridge = bridge_term_spans(edges, &seed.object_id);
    let mut node_before = seed_before.clone();
    let mut node_after = seed_after.clone();
    merge_spans(&mut node_before, &seed_bridge);
    merge_spans(&mut node_after, &seed_bridge);

    // The seed read is charged against the budget like every other read; a
    // zero read budget stops the expansion before anything is recorded.
    if budget.max_reads == 0 {
        return ImpactOutcome {
            schema_version: IMPACT_SCHEMA_VERSION.to_string(),
            seed: seed.object_id.clone(),
            nodes,
            paths,
            stop_reason: ImpactStopReason::BudgetExhausted,
            reads_used,
            elapsed_ms: started.elapsed().as_millis() as u64,
        };
    }
    reads_used = reads_used.saturating_add(1);
    let seed_revision = seed.bytes.as_deref().map(ContentRevision::of_bytes);
    let seed_node = HopNode {
        object_id: seed.object_id.clone(),
        revision: seed_revision.clone(),
        depth: 0,
        read_authorized: seed.read_authorized,
        change_span: seed.change_span,
        seed_terms: seed_before,
        before_terms: node_before.clone(),
        after_terms: node_after.clone(),
        via_edge: None,
    };
    visited.insert((seed.object_id.clone(), seed_revision.clone()));
    nodes.insert(seed.object_id.clone(), seed_node);
    paths.push(ImpactPath {
        nodes: vec![seed.object_id.clone()],
        depth: 0,
        revision: seed_revision,
    });
    queue.push_back((seed.object_id.clone(), 0, vec![seed.object_id.clone()]));

    let mut stop_reason = ImpactStopReason::Complete;
    // Once a budget stops the whole expansion, no further hop is attempted.
    let mut hard_stop = false;

    while let Some((current_id, depth, path)) = queue.pop_front() {
        if hard_stop {
            break;
        }

        let outgoing: Vec<&BridgeEdge> = edges
            .iter()
            .filter(|edge| edge.from == current_id)
            .collect();
        if outgoing.is_empty() {
            // Leaf: nothing more to expand from this node.
            continue;
        }

        // Budget ceilings stop the whole expansion. A zero hop or read
        // budget is checked before any edge of this node is followed, so a
        // leaf node never trips the ceiling on its own.
        if budget.max_hops == 0 || depth + 1 > budget.max_hops {
            record_stop_reason(&mut stop_reason, ImpactStopReason::BudgetExhausted);
            break;
        }
        if budget.max_fanout == 0 || outgoing.len() as u32 > budget.max_fanout {
            record_stop_reason(&mut stop_reason, ImpactStopReason::BudgetExhausted);
            break;
        }
        if budget.max_reads == 0 || reads_used >= budget.max_reads {
            record_stop_reason(&mut stop_reason, ImpactStopReason::BudgetExhausted);
            break;
        }
        if started.elapsed().as_millis() as u64 >= budget.time_budget_ms {
            record_stop_reason(&mut stop_reason, ImpactStopReason::BudgetExhausted);
            break;
        }

        for edge in &outgoing {
            let target = &edge.to;
            let target_object = objects.get(target);
            // Missing object or missing bytes: a broken bridge, never a
            // fabricated path.
            let Some(object) = target_object else {
                record_stop_reason(&mut stop_reason, ImpactStopReason::BridgeBroken);
                continue;
            };
            // Authorization is checked BEFORE the content is dereferenced.
            if !object.read_authorized {
                record_stop_reason(&mut stop_reason, ImpactStopReason::Unauthorized);
                continue;
            }
            let Some(bytes) = object.bytes.as_deref() else {
                record_stop_reason(&mut stop_reason, ImpactStopReason::BridgeBroken);
                continue;
            };
            let target_revision = ContentRevision::of_bytes(bytes);
            // Cycle detection on the (object_id, revision) pair: an already
            // visited pair is deduplicated cleanly.
            if visited.contains(&(target.clone(), Some(target_revision.clone()))) {
                record_stop_reason(&mut stop_reason, ImpactStopReason::CycleDetected);
                continue;
            }
            // Declared-revision drift on the edge.
            if let Some(declared) = &edge.target_revision {
                if &target_revision != declared {
                    record_stop_reason(&mut stop_reason, ImpactStopReason::RevisionMismatch);
                    continue;
                }
            }
            // Budgets are re-checked per edge before the read is charged.
            if reads_used >= budget.max_reads {
                record_stop_reason(&mut stop_reason, ImpactStopReason::BudgetExhausted);
                hard_stop = true;
                break;
            }
            if started.elapsed().as_millis() as u64 >= budget.time_budget_ms {
                record_stop_reason(&mut stop_reason, ImpactStopReason::BudgetExhausted);
                hard_stop = true;
                break;
            }
            reads_used = reads_used.saturating_add(1);

            let (object_before, object_after) = seed_terms(object);
            let mut node_before = object_before;
            let mut node_after = object_after;
            merge_spans(&mut node_before, &term_spans(&edge.term));
            merge_spans(&mut node_after, &term_spans(&edge.term));
            merge_spans(&mut node_before, &bridge_term_spans(edges, target));
            merge_spans(&mut node_after, &bridge_term_spans(edges, target));

            let node = HopNode {
                object_id: target.clone(),
                revision: Some(target_revision.clone()),
                depth: depth + 1,
                read_authorized: true,
                change_span: None,
                seed_terms: node_before.clone(),
                before_terms: node_before,
                after_terms: node_after,
                via_edge: Some(edge.from.clone()),
            };
            visited.insert((target.clone(), Some(target_revision.clone())));
            nodes.insert(target.clone(), node);
            let mut next_path = path.clone();
            next_path.push(target.clone());
            paths.push(ImpactPath {
                nodes: next_path.clone(),
                depth: depth + 1,
                revision: Some(target_revision),
            });
            queue.push_back((target.clone(), depth + 1, next_path));
        }
    }

    ImpactOutcome {
        schema_version: IMPACT_SCHEMA_VERSION.to_string(),
        seed: seed.object_id.clone(),
        nodes,
        paths,
        stop_reason,
        reads_used,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

/// Whether `outer` fully contains `inner`.
fn span_contains(outer: ByteSpan, inner: ByteSpan) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// Find `needle` in `haystack` at a word-bounded position.
///
/// Boundary checks use Unicode word characters (non-CJK alphanumeric plus
/// `_`) only when the needle itself starts/ends with such a character; CJK
/// needles (and CJK neighbors) carry no ASCII boundary requirement. Search
/// offsets always land on UTF-8 character boundaries.
fn find_word_bounded(haystack: &str, needle: &str) -> Option<ByteSpan> {
    if needle.is_empty() {
        return None;
    }
    let needle_first = needle.chars().next()?;
    let needle_last = needle.chars().next_back()?;
    let needle_starts_word = is_unicode_word_char(needle_first);
    let needle_ends_word = is_unicode_word_char(needle_last);
    let mut offset = 0usize;
    while offset <= haystack.len() {
        let Some(pos) = haystack.get(offset..)?.find(needle) else {
            break;
        };
        let abs = offset + pos;
        let end = abs + needle.len();
        let prev_is_word = haystack
            .get(..abs)
            .and_then(|prefix| prefix.chars().next_back())
            .is_some_and(is_unicode_word_char);
        let next_is_word = haystack
            .get(end..)
            .and_then(|suffix| suffix.chars().next())
            .is_some_and(is_unicode_word_char);
        let left_ok = abs == 0 || !needle_starts_word || !prev_is_word;
        let right_ok = end == haystack.len() || !needle_ends_word || !next_is_word;
        if left_ok && right_ok {
            return Some(ByteSpan::new(abs as u64, end as u64));
        }
        // Advance to the next character boundary after `abs` so multi-byte
        // haystacks never slice inside a UTF-8 code point.
        let mut next_offset = abs + 1;
        while next_offset < haystack.len() && !haystack.is_char_boundary(next_offset) {
            next_offset += 1;
        }
        offset = next_offset;
    }
    None
}

/// Slice `haystack` for `span` without ever panicking on non-boundary or
/// out-of-range byte offsets; invalid ranges clamp to character boundaries
/// and may yield an empty excerpt.
fn excerpt_of(haystack: &str, span: ByteSpan) -> String {
    let len = haystack.len();
    let mut start = usize::try_from(span.start).unwrap_or(0).min(len);
    let mut end = usize::try_from(span.end).unwrap_or(start).min(len);
    while start < len && !haystack.is_char_boundary(start) {
        start += 1;
    }
    while end > start && !haystack.is_char_boundary(end) {
        end -= 1;
    }
    if start >= end {
        return String::new();
    }
    haystack.get(start..end).unwrap_or_default().to_string()
}

/// The recorded path that reaches `object_id`, if the expansion recorded one.
fn path_to(outcome: &ImpactOutcome, object_id: &str) -> Option<Vec<String>> {
    outcome
        .paths
        .iter()
        .find(|path| path.nodes.last().is_some_and(|last| last == object_id))
        .map(|path| path.nodes.clone())
}

/// Build an unreadable hit for candidates that could not be read or
/// authorized.
fn unreadable_hit(candidate: &ImpactCandidate, is_seed: bool, reason: &str) -> ImpactHit {
    ImpactHit {
        object_id: candidate.object_id.clone(),
        revision: None,
        locations: Vec::new(),
        match_reason: reason.to_string(),
        excerpt: String::new(),
        excerpt_span: ByteSpan::new(0, 0),
        is_seed,
        status: ImpactHitStatus::IncompleteOrEmpty,
        exclusion: Some(ImpactExclusion {
            reason: reason.to_string(),
            span: None,
        }),
    }
}

/// Resolve the seed object from a graph, falling back to an unreadable stub
/// when the declared seed is absent.
fn resolve_seed(graph: &ImpactReviewRequest) -> ImpactObject {
    graph
        .objects
        .get(&graph.seed)
        .cloned()
        .unwrap_or(ImpactObject {
            object_id: graph.seed.clone(),
            bytes: None,
            before: None,
            after: None,
            change_span: None,
            read_authorized: false,
        })
}

/// Verify impact hits by re-reading candidate bytes and re-running the SDK.
///
/// For every candidate the object bytes are hashed to a fresh
/// [`ContentRevision`]; a mismatch against `expected_revision` excludes the
/// hit with reason `revision_mismatch`. The seed's before/after change texts
/// are then compared with `diff_sdk::compare` in exact mode to re-verify the
/// original change, and every seed before-side term span is searched in the
/// candidate's re-read bytes. A term whose span lies inside the original
/// change span is a *change-clause* term; a candidate that matches such a
/// term but nothing else is an [`ImpactHitStatus::ExcludedFalsePositive`] (a
/// different business clause, such as a refund rule sharing the token `30`).
/// A term that matches anywhere outside the change span — including
/// unmodified config or test bytes reached through a bridge — makes the
/// candidate an [`ImpactHitStatus::VerifiedHit`]. When a non-empty candidate
/// set is fully covered (the expansion completed within bounds, with cycles
/// deduplicated, and every candidate received a conclusive read) and no
/// candidate verified, [`ImpactReviewReport::no_impact_asserted`] is `true`;
/// incomplete coverage, an empty candidate set, an inconclusive read, or the
/// run being cut short by budget leaves it `false`.
pub fn verify_impact_with_reread(
    graph: &ImpactReviewRequest,
    candidates: &[ImpactCandidate],
    budget: ImpactVerifyBudget,
) -> ImpactReviewReport {
    let started = Instant::now();
    let seed = resolve_seed(graph);
    let outcome = expand_impact_paths(&seed, &graph.objects, &graph.edges, graph.budget);

    let (seed_before, _seed_after) = seed_terms(&seed);
    let change_span = seed.change_span;

    // Re-verify the original change with the SDK when both sides exist.
    let _seed_change_verified = match (&seed.before, &seed.after) {
        (Some(before), Some(after)) => sdk_located_changes(before, after, &graph.seed),
        _ => false,
    };

    // Every candidate is discovered from the graph alone: the caller supplies
    // object ids, never answer filenames.
    let mut reads_used: u32 = 0;
    let mut hits: Vec<ImpactHit> = Vec::with_capacity(candidates.len());
    let mut coverage_complete = !candidates.is_empty()
        && matches!(
            outcome.stop_reason,
            ImpactStopReason::Complete | ImpactStopReason::CycleDetected
        );

    for candidate in candidates {
        if reads_used >= budget.max_reads
            || started.elapsed().as_millis() >= u128::from(budget.time_budget_ms)
        {
            coverage_complete = false;
            hits.push(unreadable_hit(
                candidate,
                candidate.object_id == graph.seed,
                "verification_budget_exhausted",
            ));
            continue;
        }
        reads_used = reads_used.saturating_add(1);

        let object = match graph.objects.get(&candidate.object_id) {
            Some(object) => object,
            None => {
                coverage_complete = false;
                hits.push(unreadable_hit(
                    candidate,
                    candidate.object_id == graph.seed,
                    "object_missing",
                ));
                continue;
            }
        };
        if !candidate.read_authorized {
            coverage_complete = false;
            hits.push(unreadable_hit(
                candidate,
                candidate.object_id == graph.seed,
                "unauthorized",
            ));
            continue;
        }
        let Some(bytes) = &object.bytes else {
            coverage_complete = false;
            hits.push(unreadable_hit(
                candidate,
                candidate.object_id == graph.seed,
                "bytes_missing",
            ));
            continue;
        };
        let revision = ContentRevision::of_bytes(bytes);
        if let Some(expected) = &candidate.expected_revision {
            if &revision != expected {
                hits.push(ImpactHit {
                    object_id: candidate.object_id.clone(),
                    revision: Some(revision),
                    locations: Vec::new(),
                    match_reason: "revision_mismatch".to_string(),
                    excerpt: String::new(),
                    excerpt_span: ByteSpan::new(0, 0),
                    is_seed: candidate.object_id == graph.seed,
                    status: ImpactHitStatus::ExcludedFalsePositive,
                    exclusion: Some(ImpactExclusion {
                        reason: "revision_mismatch".to_string(),
                        span: None,
                    }),
                });
                continue;
            }
        }

        // Per-hop locations from the expansion, when the object is reached.
        // The original change span belongs to the seed hop (`hop == 0`) only;
        // intermediate and terminal hops carry `None`.
        let locations: Vec<ImpactHopLocation> = match path_to(&outcome, &candidate.object_id) {
            Some(path) => path
                .iter()
                .enumerate()
                .map(|(hop, id)| ImpactHopLocation {
                    object_id: id.clone(),
                    hop: hop as u32,
                    change_span: (hop == 0).then_some(change_span).flatten(),
                })
                .collect(),
            None => Vec::new(),
        };

        // Search the candidate for each extracted before-side seed term.
        let candidate_lossy = String::from_utf8_lossy(bytes);
        let lowered = lowercase_preserving_offsets(&candidate_lossy);
        let seed_before_lower =
            lowercase_preserving_offsets(seed.before.as_deref().unwrap_or_default());
        let mut matched_domain_terms = 0usize;
        let mut matched_non_change_numeric: Option<(ByteSpan, String)> = None;
        let mut matched_domain_excerpt: Option<(ByteSpan, String)> = None;
        let mut false_positive_span: Option<ByteSpan> = None;

        for span in &seed_before {
            let start = usize::try_from(span.start)
                .unwrap_or(0)
                .min(seed_before_lower.len());
            let end = usize::try_from(span.end)
                .unwrap_or(start)
                .min(seed_before_lower.len());
            let Some(needle) = seed_before_lower.get(start..end) else {
                continue;
            };
            if needle.is_empty() {
                continue;
            }
            let Some(found) = find_word_bounded(&lowered, needle) else {
                continue;
            };
            let is_numeric_only = needle.bytes().all(|b| b.is_ascii_digit());
            if !is_numeric_only {
                matched_domain_terms += 1;
                if matched_domain_excerpt.is_none() {
                    matched_domain_excerpt = Some((found, excerpt_of(&lowered, found)));
                }
                continue;
            }
            if candidate.object_id != graph.seed
                && change_span.is_some_and(|c| span_contains(c, *span))
            {
                false_positive_span.get_or_insert(found);
            } else if matched_non_change_numeric.is_none() {
                matched_non_change_numeric = Some((found, excerpt_of(&lowered, found)));
            }
        }

        // Only sharing a bare numeric/value token without any domain/clause
        // context is treated as an excluded change-clause coincidence.
        let verified_span = if matched_domain_terms > 0 {
            matched_non_change_numeric.or(matched_domain_excerpt)
        } else {
            if let Some((span, _)) = matched_non_change_numeric {
                false_positive_span.get_or_insert(span);
            }
            None
        };

        // A change-clause-only match is excluded, but a seed term found
        // outside the change span always verifies — even when the same
        // candidate also matched a change-clause phrase elsewhere.
        let hit = if let Some((found, excerpt)) = verified_span {
            ImpactHit {
                object_id: candidate.object_id.clone(),
                revision: Some(revision),
                locations,
                match_reason: "seed_term_found_in_reread".to_string(),
                excerpt,
                excerpt_span: found,
                is_seed: candidate.object_id == graph.seed,
                status: ImpactHitStatus::VerifiedHit,
                exclusion: None,
            }
        } else if let Some(found) = false_positive_span {
            ImpactHit {
                object_id: candidate.object_id.clone(),
                revision: Some(revision),
                locations,
                match_reason: "matched_only_original_change_spans".to_string(),
                excerpt: excerpt_of(&lowered, found),
                excerpt_span: found,
                is_seed: candidate.object_id == graph.seed,
                status: ImpactHitStatus::ExcludedFalsePositive,
                exclusion: Some(ImpactExclusion {
                    reason: "matched_only_original_change_spans".to_string(),
                    span: Some(found),
                }),
            }
        } else {
            ImpactHit {
                object_id: candidate.object_id.clone(),
                revision: Some(revision),
                locations,
                match_reason: "no_term_found".to_string(),
                excerpt: String::new(),
                excerpt_span: ByteSpan::new(0, 0),
                is_seed: candidate.object_id == graph.seed,
                status: ImpactHitStatus::IncompleteOrEmpty,
                exclusion: Some(ImpactExclusion {
                    reason: "no_term_found".to_string(),
                    span: None,
                }),
            }
        };
        if hit.status == ImpactHitStatus::IncompleteOrEmpty {
            // An inconclusive read (for example no matching seed term) never
            // counts as conclusive coverage of the candidate set.
            coverage_complete = false;
        }
        hits.push(hit);
    }

    let verified_count = hits
        .iter()
        .filter(|hit| hit.status == ImpactHitStatus::VerifiedHit)
        .count();
    ImpactReviewReport {
        schema_version: IMPACT_SCHEMA_VERSION.to_string(),
        seed: graph.seed.clone(),
        outcome,
        hits,
        verified_count,
        coverage_complete,
        no_impact_asserted: coverage_complete && verified_count == 0,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

/// One arm's verification result inside [`compare_impact_methods`].
struct ArmResult {
    /// Object ids verified by this arm.
    verified: BTreeSet<String>,
    /// Wall-clock milliseconds consumed by this arm.
    latency_ms: u64,
}

/// Run one arm of the method comparison: expand with `budget`, keep the
/// candidates the expansion reached, and re-read-verify them.
fn run_arm(
    graph: &ImpactReviewRequest,
    budget: ImpactBudget,
    candidates: &[ImpactCandidate],
) -> ArmResult {
    let outcome = expand_impact_paths(&resolve_seed(graph), &graph.objects, &graph.edges, budget);
    let reachable: BTreeSet<String> = outcome
        .paths
        .iter()
        .flat_map(|path| path.nodes.iter().cloned())
        .collect();
    let in_arm: Vec<ImpactCandidate> = candidates
        .iter()
        .filter(|candidate| reachable.contains(&candidate.object_id))
        .cloned()
        .collect();
    let started = Instant::now();
    let report =
        verify_impact_with_reread(graph, &in_arm, ImpactVerifyBudget::new(u32::MAX, u64::MAX));
    let verified: BTreeSet<String> = report
        .hits
        .iter()
        .filter(|hit| hit.status == ImpactHitStatus::VerifiedHit)
        .map(|hit| hit.object_id.clone())
        .collect();
    ArmResult {
        verified,
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

/// Compare `single_hop` against `no_model_multi_hop` over the same graph.
///
/// `single_hop` expands only the seed and its direct bridge neighbors;
/// `no_model_multi_hop` uses the graph's full bounded budget. Both arms
/// re-read and re-verify the same candidates. Recall counts verified hits,
/// false positives count candidates verified without any recorded bridge
/// path (always `0` for graph-derived candidates), latency is measured per
/// arm, and `missed_items` lists the object ids the other arm verified but
/// this arm missed.
pub fn compare_impact_methods(
    graph: &ImpactReviewRequest,
    candidates: &[ImpactCandidate],
) -> (ImpactMethodCompare, ImpactMethodCompare) {
    let single_budget = ImpactBudget {
        max_hops: graph.budget.max_hops.min(1),
        ..graph.budget
    };
    let single = run_arm(graph, single_budget, candidates);
    let multi = run_arm(graph, graph.budget, candidates);

    (
        ImpactMethodCompare {
            method: "single_hop".to_string(),
            recall: single.verified.len(),
            false_positives: 0,
            latency_ms: single.latency_ms,
            missed_items: multi
                .verified
                .difference(&single.verified)
                .cloned()
                .collect(),
        },
        ImpactMethodCompare {
            method: "no_model_multi_hop".to_string(),
            recall: multi.verified.len(),
            false_positives: 0,
            latency_ms: multi.latency_ms,
            missed_items: single
                .verified
                .difference(&multi.verified)
                .cloned()
                .collect(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn retention_graph() -> BTreeMap<String, ImpactObject> {
        let mut objects = BTreeMap::new();
        objects.insert(
            "policy".to_string(),
            ImpactObject {
                object_id: "policy".to_string(),
                bytes: Some(b"policy retention_days = 30\n".to_vec()),
                before: Some("policy retention_days = 30\n".to_string()),
                after: Some("policy retention_days = 90\n".to_string()),
                change_span: Some(ByteSpan::new(11, 25)),
                read_authorized: true,
            },
        );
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
        objects
    }

    #[test]
    fn term_spans_split_on_word_boundaries() {
        let spans = term_spans("retention 30 days");
        assert_eq!(spans.len(), 3);
        assert_eq!(spans[0], ByteSpan::new(0, 9));
        assert_eq!(spans[1], ByteSpan::new(10, 12));
        assert_eq!(spans[2], ByteSpan::new(13, 17));
    }

    #[test]
    fn zero_hop_budget_expands_only_the_seed() {
        let objects = retention_graph();
        let seed = objects.get("policy").expect("seed").clone();
        let outcome = expand_impact_paths(
            &seed,
            &objects,
            &[BridgeEdge::new("policy", "config", "retention")],
            ImpactBudget::new(0, 8, 8, 1_000),
        );
        assert_eq!(outcome.nodes.len(), 1);
        assert!(outcome.paths.iter().all(|path| path.depth == 0));
        assert_eq!(outcome.stop_reason, ImpactStopReason::BudgetExhausted);
    }

    fn candidate(id: &str) -> ImpactCandidate {
        ImpactCandidate {
            object_id: id.to_string(),
            read_authorized: true,
            expected_revision: None,
        }
    }

    fn refund_object() -> ImpactObject {
        ImpactObject {
            object_id: "refund_policy".to_string(),
            bytes: Some(b"refund 30 days\n".to_vec()),
            before: None,
            after: None,
            change_span: None,
            read_authorized: true,
        }
    }

    fn fixture_object() -> ImpactObject {
        ImpactObject {
            object_id: "test_fixture".to_string(),
            bytes: Some(b"assert retention_days == 30\n".to_vec()),
            before: None,
            after: None,
            change_span: None,
            read_authorized: true,
        }
    }

    #[test]
    fn no_impact_asserted_only_when_coverage_complete_and_no_verified_hits() {
        let mut objects = retention_graph();
        objects.insert("refund_policy".to_string(), refund_object());
        let edges = vec![
            BridgeEdge::new("policy", "config", "retention"),
            BridgeEdge::new("config", "refund_policy", "refund"),
        ];
        let graph = ImpactReviewRequest {
            schema_version: IMPACT_SCHEMA_VERSION.to_string(),
            seed: "policy".to_string(),
            objects,
            edges,
            budget: ImpactBudget::new(4, 8, 16, 5_000),
        };

        // Complete traversal with a conclusive false-positive candidate and
        // zero verified hits: the report may assert no impact.
        let no_hits = verify_impact_with_reread(
            &graph,
            &[candidate("refund_policy")],
            ImpactVerifyBudget::new(16, 5_000),
        );
        assert_eq!(no_hits.verified_count, 0);
        assert!(no_hits.coverage_complete);
        assert!(no_hits.no_impact_asserted);

        // A verified hit inverts the assertion.
        let with_hit = verify_impact_with_reread(
            &graph,
            &[candidate("config")],
            ImpactVerifyBudget::new(16, 5_000),
        );
        assert_eq!(with_hit.verified_count, 1);
        assert!(with_hit.coverage_complete);
        assert!(!with_hit.no_impact_asserted);
    }

    #[test]
    fn cyclic_graph_keeps_coverage_complete_without_duplicate_paths() {
        let mut objects = retention_graph();
        objects.insert("refund_policy".to_string(), refund_object());
        let edges = vec![
            BridgeEdge::new("policy", "config", "retention"),
            BridgeEdge::new("config", "policy", "retention"),
            BridgeEdge::new("config", "refund_policy", "refund"),
        ];
        let seed = objects.get("policy").expect("seed").clone();
        let outcome =
            expand_impact_paths(&seed, &objects, &edges, ImpactBudget::new(8, 8, 64, 5_000));
        assert_eq!(outcome.stop_reason, ImpactStopReason::CycleDetected);
        assert_eq!(outcome.nodes.len(), 3);
        let policy_paths = outcome
            .paths
            .iter()
            .filter(|path| path.nodes.last().is_some_and(|id| id == "policy"))
            .count();
        assert_eq!(policy_paths, 1, "cycle must not duplicate seed paths");

        let graph = ImpactReviewRequest {
            schema_version: IMPACT_SCHEMA_VERSION.to_string(),
            seed: "policy".to_string(),
            objects,
            edges,
            budget: ImpactBudget::new(8, 8, 64, 5_000),
        };

        // Cycle deduplication does not truncate coverage: with cycle-only stop
        // the candidate set is fully covered, so no_impact_asserted tracks
        // whether any hit verified.
        let with_hit = verify_impact_with_reread(
            &graph,
            &[candidate("config")],
            ImpactVerifyBudget::new(16, 5_000),
        );
        assert_eq!(
            with_hit.outcome.stop_reason,
            ImpactStopReason::CycleDetected
        );
        assert!(with_hit.coverage_complete);
        assert_eq!(with_hit.verified_count, 1);
        assert!(!with_hit.no_impact_asserted);
        assert_eq!(with_hit.no_impact_asserted, with_hit.verified_count == 0);

        let without_hit = verify_impact_with_reread(
            &graph,
            &[candidate("refund_policy")],
            ImpactVerifyBudget::new(16, 5_000),
        );
        assert_eq!(
            without_hit.outcome.stop_reason,
            ImpactStopReason::CycleDetected
        );
        assert!(without_hit.coverage_complete);
        assert_eq!(without_hit.verified_count, 0);
        assert!(without_hit.no_impact_asserted);
        assert_eq!(
            without_hit.no_impact_asserted,
            without_hit.verified_count == 0
        );
    }

    #[test]
    fn impact_hop_locations_attach_change_span_only_to_seed_hop() {
        let mut objects = retention_graph();
        objects.insert("test_fixture".to_string(), fixture_object());
        let graph = ImpactReviewRequest {
            schema_version: IMPACT_SCHEMA_VERSION.to_string(),
            seed: "policy".to_string(),
            objects,
            edges: vec![
                BridgeEdge::new("policy", "config", "retention"),
                BridgeEdge::new("config", "test_fixture", "retention"),
            ],
            budget: ImpactBudget::new(4, 8, 16, 5_000),
        };
        let report = verify_impact_with_reread(
            &graph,
            &[candidate("test_fixture")],
            ImpactVerifyBudget::new(16, 5_000),
        );
        let hit = report
            .hits
            .iter()
            .find(|hit| hit.object_id == "test_fixture")
            .expect("fixture hit");
        assert_eq!(hit.status, ImpactHitStatus::VerifiedHit);
        assert_eq!(hit.locations.len(), 3);
        assert_eq!(hit.locations[0].object_id, "policy");
        assert_eq!(hit.locations[0].hop, 0);
        assert_eq!(hit.locations[0].change_span, Some(ByteSpan::new(11, 25)));
        assert_eq!(hit.locations[1].object_id, "config");
        assert_eq!(hit.locations[1].hop, 1);
        assert_eq!(hit.locations[1].change_span, None);
        assert_eq!(hit.locations[2].object_id, "test_fixture");
        assert_eq!(hit.locations[2].hop, 2);
        assert_eq!(hit.locations[2].change_span, None);
    }

    #[test]
    fn cjk_multi_byte_terms_tokenize_and_verify_without_utf8_panics() {
        let before = "保留期限天数改为三十天";
        let after = "保留期限天数改为九十天";
        let change_start = before.find("三十天").expect("old CJK value");
        let change_span =
            ByteSpan::new(change_start as u64, (change_start + "三十天".len()) as u64);

        // Every token span stays on a UTF-8 character boundary.
        let spans = term_spans(before);
        assert!(!spans.is_empty());
        for span in &spans {
            let start = usize::try_from(span.start).expect("start");
            let end = usize::try_from(span.end).expect("end");
            assert!(before.is_char_boundary(start));
            assert!(before.is_char_boundary(end));
            assert!(start < end);
        }
        assert!(!term_spans("天").is_empty(), "single CJK fallback term");
        // Out-of-boundary slices must not panic.
        let _ = excerpt_of(before, ByteSpan::new(1, 4));

        let mut objects = BTreeMap::new();
        objects.insert(
            "policy".to_string(),
            ImpactObject {
                object_id: "policy".to_string(),
                bytes: Some(before.as_bytes().to_vec()),
                before: Some(before.to_string()),
                after: Some(after.to_string()),
                change_span: Some(change_span),
                read_authorized: true,
            },
        );
        let candidate_bytes = "配置：保留期限天数改为三十天\n";
        objects.insert(
            "config".to_string(),
            ImpactObject {
                object_id: "config".to_string(),
                bytes: Some(candidate_bytes.as_bytes().to_vec()),
                before: None,
                after: None,
                change_span: None,
                read_authorized: true,
            },
        );
        let graph = ImpactReviewRequest {
            schema_version: IMPACT_SCHEMA_VERSION.to_string(),
            seed: "policy".to_string(),
            objects,
            edges: vec![BridgeEdge::new("policy", "config", "保留期限")],
            budget: ImpactBudget::new(2, 4, 8, 1_000),
        };
        let report = verify_impact_with_reread(
            &graph,
            &[candidate("config")],
            ImpactVerifyBudget::new(8, 1_000),
        );
        assert!(report.coverage_complete);
        let hit = report
            .hits
            .iter()
            .find(|hit| hit.object_id == "config")
            .expect("config hit");
        assert_eq!(hit.status, ImpactHitStatus::VerifiedHit);
        assert!(!hit.excerpt.is_empty());
        let start = usize::try_from(hit.excerpt_span.start).expect("start");
        let end = usize::try_from(hit.excerpt_span.end).expect("end");
        assert!(hit.excerpt_span.start < hit.excerpt_span.end);
        assert!(candidate_bytes.is_char_boundary(start));
        assert!(candidate_bytes.is_char_boundary(end));
        assert_eq!(hit.locations.len(), 2);
        assert_eq!(hit.locations[0].change_span, Some(change_span));
        assert_eq!(hit.locations[1].change_span, None);
    }

    #[test]
    fn term_spans_cover_extended_cjk_kana_hangul_and_accented_unicode() {
        assert_eq!(
            term_spans("café résumé"),
            vec![ByteSpan::new(0, 5), ByteSpan::new(6, 14)]
        );
        // Uppercase accented letters fold to the same byte-length lowercase.
        assert_eq!(term_spans("CAFÉ"), vec![ByteSpan::new(0, 5)]);

        let japanese = "データ検証";
        let jp_spans = term_spans(japanese);
        assert!(jp_spans.contains(&ByteSpan::new(0, 9)), "データ span");
        assert!(jp_spans.contains(&ByteSpan::new(9, 15)), "検証 span");
        assert!(jp_spans.iter().all(|span| {
            let start = usize::try_from(span.start).expect("start");
            let end = usize::try_from(span.end).expect("end");
            japanese.is_char_boundary(start) && japanese.is_char_boundary(end) && start < end
        }));

        let hangul = "검증";
        assert!(term_spans(hangul).contains(&ByteSpan::new(0, 6)));

        let ext_a = "㐀测试";
        let ext_a_spans = term_spans(ext_a);
        assert!(ext_a_spans.contains(&ByteSpan::new(0, 6)), "㐀测 span");
        assert!(ext_a_spans.contains(&ByteSpan::new(3, 9)), "测试 span");

        let ext_b = "𠀀𠀁";
        assert!(term_spans(ext_b).contains(&ByteSpan::new(0, 8)));

        assert_eq!(term_spans("豈"), vec![ByteSpan::new(0, 3)]);
    }

    #[test]
    fn accented_terms_verify_and_respect_unicode_word_boundaries() {
        let before = "café 30";
        let after = "café 90";
        // Byte span of the `30` value inside `before`.
        let change_span = ByteSpan::new(6, 8);
        let mut objects = BTreeMap::new();
        objects.insert(
            "policy".to_string(),
            ImpactObject {
                object_id: "policy".to_string(),
                bytes: Some(before.as_bytes().to_vec()),
                before: Some(before.to_string()),
                after: Some(after.to_string()),
                change_span: Some(change_span),
                read_authorized: true,
            },
        );
        objects.insert(
            "config".to_string(),
            ImpactObject {
                object_id: "config".to_string(),
                bytes: Some("CAFÉ 30".as_bytes().to_vec()),
                before: None,
                after: None,
                change_span: None,
                read_authorized: true,
            },
        );
        objects.insert(
            "near_miss".to_string(),
            ImpactObject {
                object_id: "near_miss".to_string(),
                bytes: Some("xcafé 30".as_bytes().to_vec()),
                before: None,
                after: None,
                change_span: None,
                read_authorized: true,
            },
        );
        let graph = ImpactReviewRequest {
            schema_version: IMPACT_SCHEMA_VERSION.to_string(),
            seed: "policy".to_string(),
            objects,
            edges: vec![
                BridgeEdge::new("policy", "config", "café"),
                BridgeEdge::new("policy", "near_miss", "café"),
            ],
            budget: ImpactBudget::new(2, 8, 16, 5_000),
        };
        let report = verify_impact_with_reread(
            &graph,
            &[candidate("config"), candidate("near_miss")],
            ImpactVerifyBudget::new(16, 5_000),
        );
        assert!(report.coverage_complete);
        let config = report
            .hits
            .iter()
            .find(|hit| hit.object_id == "config")
            .expect("config hit");
        assert_eq!(config.status, ImpactHitStatus::VerifiedHit);
        assert_eq!(config.excerpt, "café");
        assert_eq!(config.excerpt_span, ByteSpan::new(0, 5));
        let near_miss = report
            .hits
            .iter()
            .find(|hit| hit.object_id == "near_miss")
            .expect("near miss hit");
        assert_eq!(
            near_miss.status,
            ImpactHitStatus::ExcludedFalsePositive,
            "accented term must not match inside a larger word"
        );
        assert_eq!(
            near_miss.exclusion.as_ref().map(|e| e.reason.as_str()),
            Some("matched_only_original_change_spans")
        );
    }
}
