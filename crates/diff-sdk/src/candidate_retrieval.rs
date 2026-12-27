//! Authorized cross-root candidate search and SDK-backed pairwise
//! verification for the private retrieval lane of `diff-sdk`.
//!
//! Two independent surfaces live here:
//!
//! * [`search_candidates`] recalls historical renamed/rewritten versions and
//!   related materials for one or more [`CandidateSearchEntry`] inputs. The
//!   authorized-root list is enforced **before** any indexing, scoring or
//!   ranking: candidates outside every authorized root are blocked outright
//!   ([`CandidateSearchOutcome::out_of_scope_blocked`]) and never reach the
//!   fingerprint / byte-shingle / token / structure index, so they produce
//!   zero hits and zero count leakage. Recall combines three signals:
//!   * content fingerprint / byte-shingle overlap,
//!   * rare-term / CJK + identifier token overlap,
//!   * structural clue match (shared heading markers / JSON-like keys).
//!
//!   An unrelated same-basename file with disjoint content and structure is
//!   never classified as a historical predecessor: predecessor status
//!   requires byte-level or term-level content evidence, never a name
//!   coincidence. `top_k == 0` always yields empty matches with
//!   `truncated_by_top_k = true` whenever candidates passed the recall floor,
//!   and search never reports pair identity — identity claims exist only on
//!   verified kernel results (see [`verify_candidates_with_sdk`]).
//! * [`verify_candidates_with_sdk`] performs pairwise verification against
//!   the existing SDK: each candidate pair is compared by calling
//!   [`crate::compare`] with a [`CompareRequest`] built from explicitly
//!   supplied left/right content and declared revisions under the caller's
//!   [`CompareProfile`]. Verified diff facts and locations are exactly what a
//!   direct [`crate::compare`] on the same explicit pair produces.
//!   Candidates that are swapped (content digest != expected revision),
//!   unreadable, missing, or excluded by `top_k` are reported as
//!   [`VerifiedCandidateStatus::Incomplete`] or
//!   [`VerifiedCandidateStatus::Unverified`] and are **never** marked
//!   identical: `identical` is derived only from the kernel's byte-layer
//!   verdict in a completed pair result. Direct explicit verification takes
//!   no search input, so it behaves identically whether retrieval is enabled
//!   or disabled.
//!
//! This module is read-only: it never writes inputs and never exposes
//! write-back.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    compare, ByteInput, BytesVerdict, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    CompareResponse, CompareResult, ContentRevision, CoverageState, ProfileRef, RunState,
    SdkRequest, SourceInput,
};

/// Comparison profile reference accepted by [`verify_candidates_with_sdk`].
///
/// This reuses the existing engine contract type ([`ProfileRef`]: a stable
/// profile id plus rule revision) instead of defining a parallel profile
/// struct, so verification results carry the same profile identity as direct
/// `diff-sdk` comparisons.
pub type CompareProfile = ProfileRef;

/// Width of the byte-shingle window used for content-overlap recall.
const SHINGLE_BYTES: usize = 8;

/// Weight of an exact content-fingerprint hit in the ranking score.
const FINGERPRINT_WEIGHT: f64 = 4.0;

/// Weight of the byte-shingle containment term in the ranking score.
const SHINGLE_WEIGHT: f64 = 2.5;

/// Weight of the token-overlap (identifier + CJK) term in the ranking score.
const TOKEN_WEIGHT: f64 = 2.0;

/// Weight cap of the rare-term (inverse document frequency) bonus term.
const RARE_WEIGHT: f64 = 1.0;

/// Weight of the structural-clue term in the ranking score.
const STRUCTURE_WEIGHT: f64 = 1.2;

/// Minimum ASCII identifier length kept as a recall token.
const MIN_TOKEN_CHARS: usize = 2;

/// Shingle containment at or above which (with term support) a candidate is
/// a historical predecessor.
const PREDECESSOR_CONTAINMENT: f64 = 0.6;

/// Shared shingles at or above which (with shared tokens) a candidate is a
/// historical predecessor.
const PREDECESSOR_SHINGLES: usize = 4;

/// Shared tokens at or above which a candidate shows predecessor-level term
/// support.
const PREDECESSOR_TOKENS: usize = 3;

/// Shared tokens at or above which a heavily rewritten candidate is recalled
/// as a rewritten variant.
const REWRITTEN_MIN_TOKENS: usize = 2;

/// Byte-shingle containment below which a token-heavy candidate counts as
/// heavily rewritten rather than lightly edited.
const REWRITTEN_CONTAINMENT_MAX: f64 = 0.35;

/// Corpus document frequency at or below which a token counts as rare.
const RARE_DOC_FREQ: usize = 2;

/// FNV-1a 64-bit hash used to fold byte windows into shingle identities.
///
/// The lane is dependency-free (`std` only), so a small deterministic
/// multiplicative hash replaces an external digest crate; hash collisions
/// only merge two nearly identical shingles and can never fabricate identity.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2384;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// Collect the set of distinct `SHINGLE_BYTES`-wide byte shingles.
///
/// Inputs no longer than the window width contribute their whole content as a
/// single shingle; empty input contributes nothing.
fn shingles_of(bytes: &[u8]) -> BTreeSet<u64> {
    let mut shingles = BTreeSet::new();
    if bytes.is_empty() {
        return shingles;
    }
    if bytes.len() <= SHINGLE_BYTES {
        shingles.insert(fnv1a64(bytes));
        return shingles;
    }
    for window in bytes.windows(SHINGLE_BYTES) {
        shingles.insert(fnv1a64(window));
    }
    shingles
}

/// Whether `ch` is a CJK ideograph (CJK Unified Ideographs or Extension A).
fn is_cjk(ch: char) -> bool {
    ('\u{4e00}'..='\u{9fff}').contains(&ch) || ('\u{3400}'..='\u{4dbf}').contains(&ch)
}

/// Insert the current ASCII identifier word (when long enough) into `tokens`.
fn flush_word(word: &mut String, tokens: &mut BTreeSet<String>) {
    if word.chars().count() >= MIN_TOKEN_CHARS {
        tokens.insert(word.to_ascii_lowercase());
    }
    word.clear();
}

/// Insert the current CJK run as bigrams (or a single-character token) into
/// `tokens`.
fn flush_cjk_run(run: &mut Vec<char>, tokens: &mut BTreeSet<String>) {
    if run.len() >= 2 {
        for pair in run.windows(2) {
            if let [a, b] = pair {
                tokens.insert(format!("c{a}{b}"));
            }
        }
    } else if let Some(&only) = run.first() {
        tokens.insert(format!("c{only}"));
    }
    run.clear();
}

/// Extract recall tokens from text: lowercase ASCII identifier words (>= 2
/// chars, digits included) plus CJK bigrams (single characters for lone
/// ideographs, prefixed `c` to avoid collisions with ASCII tokens).
fn tokenize(text: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let mut word = String::new();
    let mut cjk_run: Vec<char> = Vec::new();

    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            flush_cjk_run(&mut cjk_run, &mut tokens);
            word.push(ch);
            continue;
        }
        if is_cjk(ch) {
            flush_word(&mut word, &mut tokens);
            cjk_run.push(ch);
            continue;
        }
        flush_word(&mut word, &mut tokens);
        flush_cjk_run(&mut cjk_run, &mut tokens);
    }
    flush_word(&mut word, &mut tokens);
    flush_cjk_run(&mut cjk_run, &mut tokens);
    tokens
}

/// Extract structural clue keys from text: markdown-style heading lines
/// (`#...`) and JSON-like quoted keys followed by a colon.
fn structural_keys(text: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'#' {
            let mut end = index;
            while end < bytes.len() && bytes[end] != b'\n' {
                end += 1;
            }
            let heading = text[index..end].trim();
            if !heading.is_empty() {
                keys.insert(format!("heading:{heading}"));
            }
            index = end;
            continue;
        }
        if bytes[index] == b'"' {
            let start = index + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += 1;
            }
            if end < bytes.len() {
                let name = &text[start..end];
                let mut probe = end + 1;
                while probe < bytes.len() && (bytes[probe] == b' ' || bytes[probe] == b'\t') {
                    probe += 1;
                }
                if probe < bytes.len() && bytes[probe] == b':' {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        keys.insert(format!("key:{trimmed}"));
                    }
                }
            }
        }
        index += 1;
    }
    keys
}

/// Quantitative recall evidence for one candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateMatchEvidence {
    /// `true` when the candidate's non-empty bytes are byte-identical to a
    /// single query entry's bytes (exact content fingerprint; entries are
    /// never concatenated together).
    pub fingerprint_exact: bool,
    /// Number of distinct byte shingles shared with the query.
    pub shared_shingles: usize,
    /// Fraction of the query shingle set contained in the candidate
    /// (`0.0..=1.0`).
    pub shingle_containment: f64,
    /// Number of distinct recall tokens (identifiers + CJK) shared with the
    /// query.
    pub shared_tokens: usize,
    /// Jaccard overlap of the query and candidate token sets.
    pub token_jaccard: f64,
    /// Number of distinct structural keys (headings / JSON-like keys) shared
    /// with the query.
    pub shared_structure: usize,
}

/// Why one candidate was recalled for the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateMatchReason {
    /// The candidate's bytes are byte-identical to a single query entry's
    /// bytes (exact content fingerprint; entries are never concatenated).
    ContentFingerprint,
    /// The candidate shares at least one byte shingle with the query.
    ByteShingleOverlap,
    /// The candidate shares at least one recall token (identifier or CJK
    /// bigram) with the query.
    TokenOverlap,
    /// The candidate shares at least one structural clue (heading marker or
    /// JSON-like key) with the query.
    StructuralClue,
    /// The candidate's basename equals a query entry's basename.
    /// Informational only: this reason never by itself promotes a relation.
    SameBaseName,
}

/// How one recalled candidate relates to the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateRelation {
    /// The candidate looks like a historical predecessor of the query:
    /// byte-identical, or strong byte-level content overlap backed by term
    /// or structure evidence. A same-basename coincidence alone never yields
    /// this relation.
    HistoricalPredecessor,
    /// The candidate looks like a heavily rewritten variant: meaningful term
    /// overlap with low byte-level overlap.
    RewrittenVariant,
    /// The candidate shares at least one weak content signal (term, shingle
    /// or structural key) but not enough for a stronger relation.
    RelatedMaterial,
}

/// One recalled candidate with its relation, score and evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateMatch {
    /// Path of the recalled candidate.
    pub path: String,
    /// Relation of the candidate to the query.
    pub relation: CandidateRelation,
    /// Ranking score (higher is stronger). Deterministic for identical
    /// inputs.
    pub score: f64,
    /// Recall reasons that fired for this candidate.
    pub reasons: Vec<CandidateMatchReason>,
    /// Quantitative evidence behind the match.
    pub evidence: CandidateMatchEvidence,
}

/// One search input entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CandidateSearchEntry {
    /// A natural-language question used as query content.
    Question(String),
    /// A file excerpt: a path plus the excerpt's content bytes.
    FileExcerpt {
        /// Path the excerpt came from (used for basename hints only).
        path: String,
        /// Excerpt content bytes.
        content: Vec<u8>,
    },
    /// A byte selection: a path, the half-open byte range `[start_byte,
    /// end_byte)` inside that file, and the selected content bytes.
    Selection {
        /// Path the selection came from (used for basename hints only).
        path: String,
        /// Start of the selected byte range, inclusive, zero-based.
        start_byte: usize,
        /// End of the selected byte range, exclusive, zero-based.
        end_byte: usize,
        /// Selected content bytes.
        content: Vec<u8>,
    },
}

impl CandidateSearchEntry {
    /// The content bytes used for feature extraction (question text, excerpt
    /// content or selection content).
    fn content_bytes(&self) -> &[u8] {
        match self {
            CandidateSearchEntry::Question(text) => text.as_bytes(),
            CandidateSearchEntry::FileExcerpt { content, .. } => content,
            CandidateSearchEntry::Selection { content, .. } => content,
        }
    }

    /// The path this entry refers to, when it has one.
    fn entry_path(&self) -> Option<&str> {
        match self {
            CandidateSearchEntry::Question(_) => None,
            CandidateSearchEntry::FileExcerpt { path, .. } => Some(path),
            CandidateSearchEntry::Selection { path, .. } => Some(path),
        }
    }

    /// The basename (final path segment) of this entry's path, when it has
    /// one.
    fn base_name(&self) -> Option<&str> {
        self.entry_path()
            .map(|path| path.rsplit(['/', '\\']).next().unwrap_or(path))
    }
}

/// One candidate file in the search corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateCorpusFile {
    /// Full path of the candidate.
    pub path: String,
    /// Candidate content bytes.
    pub bytes: Vec<u8>,
    /// Declared content revision of the candidate, when known. Carried
    /// through to verification as the expected revision (swap guard).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<ContentRevision>,
}

/// Query for [`search_candidates`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateSearchQuery {
    /// Search entries whose content and basename hints are aggregated.
    pub entries: Vec<CandidateSearchEntry>,
    /// Authorized path prefixes. A candidate is in scope only when its path
    /// equals a prefix or lies under it (separator-aware). Out-of-scope
    /// candidates are blocked before indexing and never appear in matches or
    /// in any count other than [`CandidateSearchOutcome::out_of_scope_blocked`].
    pub authorized_roots: Vec<String>,
    /// Candidate corpus scanned by the search.
    pub candidate_pool: Vec<CandidateCorpusFile>,
    /// Maximum number of matches returned. `0` yields empty matches with
    /// `truncated_by_top_k = true` whenever any candidate passed the recall
    /// floor, and search never marks any pair identical.
    pub top_k: usize,
}

/// Result of [`search_candidates`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateSearchOutcome {
    /// Matches in ranked order (score descending, path ascending on ties).
    /// Empty when `top_k == 0` even when candidates existed.
    pub matches: Vec<CandidateMatch>,
    /// Number of in-scope candidates scanned (after root filtering, before
    /// ranking).
    pub authorized_candidate_count: usize,
    /// Number of candidates blocked because their path is outside every
    /// authorized root. This is the only count that ever mentions them.
    pub out_of_scope_blocked: usize,
    /// `true` when candidates passed the recall floor but were cut short by
    /// `top_k` (including `top_k == 0` with a non-empty recall pool).
    pub truncated_by_top_k: bool,
}

/// One ranked candidate before truncation.
struct RankedCandidate {
    /// Candidate path.
    path: String,
    /// Ranking score.
    score: f64,
    /// Relation to the query.
    relation: CandidateRelation,
    /// Fired recall reasons.
    reasons: Vec<CandidateMatchReason>,
    /// Quantitative evidence.
    evidence: CandidateMatchEvidence,
}

/// Lexically normalize a path for root containment checks.
///
/// `\` separators are folded to `/`, `.` and empty components are dropped,
/// trailing slashes disappear, and any `..` component rejects the whole path
/// so traversals such as `workspace/../secret/a.txt` can never pass a root
/// check.
fn normalize_root_path(path: &str) -> Option<String> {
    let replaced = path.replace('\\', "/");
    let absolute = replaced.starts_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for segment in replaced.split('/') {
        match segment {
            "" | "." => {}
            ".." => return None,
            other => segments.push(other),
        }
    }
    let joined = segments.join("/");
    if absolute {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

/// Whether a candidate path lies under (or equals) an authorized prefix.
fn is_within_authorized_root(path: &str, authorized_roots: &[String]) -> bool {
    let Some(path) = normalize_root_path(path) else {
        return false;
    };
    authorized_roots.iter().any(|root| {
        let Some(root) = normalize_root_path(root) else {
            return false;
        };
        if root.is_empty() {
            return false;
        }
        if root == "/" {
            return path.starts_with('/');
        }
        path == root
            || path
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Basename of a path's final segment.
fn base_name_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Aggregated query features shared by every candidate ranking.
struct QueryFeatures<'a> {
    /// Per-entry non-empty content bytes, never concatenated across entries.
    entry_bytes: Vec<&'a [u8]>,
    /// Distinct query shingles, unioned per entry without crossing boundaries.
    shingles: BTreeSet<u64>,
    /// Distinct query recall tokens.
    tokens: BTreeSet<String>,
    /// Distinct query structural keys.
    structure: BTreeSet<String>,
    /// Basename hints from file-backed entries.
    base_names: BTreeSet<String>,
}

impl<'a> QueryFeatures<'a> {
    fn build(entries: &'a [CandidateSearchEntry]) -> Self {
        let mut entry_bytes = Vec::new();
        let mut shingles = BTreeSet::new();
        let mut tokens = BTreeSet::new();
        let mut structure = BTreeSet::new();
        let mut base_names = BTreeSet::new();
        for entry in entries {
            let bytes = entry.content_bytes();
            if !bytes.is_empty() {
                entry_bytes.push(bytes);
                shingles.extend(shingles_of(bytes));
            }
            let text = String::from_utf8_lossy(bytes);
            tokens.extend(tokenize(&text));
            structure.extend(structural_keys(&text));
            if let Some(base) = entry.base_name() {
                base_names.insert(base.to_string());
            }
        }
        Self {
            entry_bytes,
            shingles,
            tokens,
            structure,
            base_names,
        }
    }
}

/// Build the corpus-wide token document-frequency table (in-scope files
/// only, built before per-candidate scoring).
fn build_doc_freq(in_scope: &[&CandidateCorpusFile]) -> BTreeMap<String, usize> {
    let mut doc_freq: BTreeMap<String, usize> = BTreeMap::new();
    for candidate in in_scope {
        let text = String::from_utf8_lossy(&candidate.bytes);
        for token in tokenize(&text) {
            *doc_freq.entry(token).or_insert(0) += 1;
        }
    }
    doc_freq
}

/// Score, reason and relation computation for one candidate against the
/// aggregated query features.
fn rank_candidate(
    query: &QueryFeatures<'_>,
    doc_freq: &BTreeMap<String, usize>,
    candidate: &CandidateCorpusFile,
) -> RankedCandidate {
    let mut reasons = Vec::new();
    let mut score = 0.0f64;

    let cand_text = String::from_utf8_lossy(&candidate.bytes);
    let cand_shingles = shingles_of(&candidate.bytes);
    let cand_tokens = tokenize(&cand_text);
    let cand_structure = structural_keys(&cand_text);

    let fingerprint_exact =
        !candidate.bytes.is_empty() && query.entry_bytes.contains(&candidate.bytes.as_slice());
    let shared_shingles = query.shingles.intersection(&cand_shingles).count();
    let containment = if query.shingles.is_empty() || cand_shingles.is_empty() {
        0.0
    } else {
        shared_shingles as f64 / query.shingles.len() as f64
    };
    let shared_tokens = query.tokens.intersection(&cand_tokens).count();
    let union = query.tokens.len() + cand_tokens.len() - shared_tokens;
    let jaccard = if union == 0 {
        0.0
    } else {
        shared_tokens as f64 / union as f64
    };
    let shared_structure = query.structure.intersection(&cand_structure).count();

    if fingerprint_exact {
        reasons.push(CandidateMatchReason::ContentFingerprint);
        score += FINGERPRINT_WEIGHT;
    }
    if shared_shingles > 0 {
        reasons.push(CandidateMatchReason::ByteShingleOverlap);
        score += containment * SHINGLE_WEIGHT;
    }
    if shared_tokens > 0 {
        reasons.push(CandidateMatchReason::TokenOverlap);
        score += jaccard * TOKEN_WEIGHT;
        let mut rare_hits = 0usize;
        for token in query.tokens.intersection(&cand_tokens) {
            if doc_freq.get(token).copied().unwrap_or(usize::MAX) <= RARE_DOC_FREQ {
                rare_hits += 1;
            }
        }
        if rare_hits > 0 {
            score += RARE_WEIGHT;
        }
    }
    if shared_structure > 0 {
        reasons.push(CandidateMatchReason::StructuralClue);
        score += shared_structure as f64 * STRUCTURE_WEIGHT;
    }

    // Informational name hint only: never promotes a relation on its own.
    if query.base_names.contains(base_name_of(&candidate.path)) {
        reasons.push(CandidateMatchReason::SameBaseName);
        score += 0.1;
    }

    // Relation promotion always requires content evidence. A same-basename
    // coincidence alone leaves the candidate as RelatedMaterial (and in fact
    // disjoint content yields no recall at all). High containment or an exact
    // fingerprint is a predecessor; a low-containment, token-supported
    // candidate is a rewritten variant with no upper token cap (so stronger
    // token overlap never downgrades it); remaining shingle/token evidence
    // still promotes to predecessor.
    let relation = if fingerprint_exact
        || (containment >= PREDECESSOR_CONTAINMENT && shared_tokens >= 1)
    {
        CandidateRelation::HistoricalPredecessor
    } else if shared_tokens >= REWRITTEN_MIN_TOKENS && containment <= REWRITTEN_CONTAINMENT_MAX {
        CandidateRelation::RewrittenVariant
    } else if shared_shingles >= PREDECESSOR_SHINGLES && shared_tokens >= PREDECESSOR_TOKENS {
        CandidateRelation::HistoricalPredecessor
    } else {
        CandidateRelation::RelatedMaterial
    };

    RankedCandidate {
        path: candidate.path.clone(),
        score,
        relation,
        reasons,
        evidence: CandidateMatchEvidence {
            fingerprint_exact,
            shared_shingles,
            shingle_containment: containment,
            shared_tokens,
            token_jaccard: jaccard,
            shared_structure,
        },
    }
}

/// Search the authorized candidate corpus for historical and related
/// materials of the query entries.
///
/// # Scope and leakage rules
///
/// * `authorized_roots` is enforced **before** any indexing, scoring or
///   ranking. Out-of-scope candidates are blocked outright: they never enter
///   the fingerprint/shingle/token/structure index, never appear in
///   [`CandidateSearchOutcome::matches`], and never increment
///   [`CandidateSearchOutcome::authorized_candidate_count`]. They are only
///   counted in [`CandidateSearchOutcome::out_of_scope_blocked`], so even an
///   out-of-scope file that is a byte copy of the query is invisible.
/// * An unrelated same-basename file with disjoint content and structure
///   never matches at all, let alone as a historical predecessor: promotion
///   to [`CandidateRelation::HistoricalPredecessor`] requires byte-level or
///   term-level content evidence.
/// * `top_k == 0` yields empty matches with
///   [`CandidateSearchOutcome::truncated_by_top_k`] `true` whenever any
///   candidate passed the recall floor. Search never reports pair identity;
///   identity claims exist only on verified kernel results.
///
/// # Ranking
///
/// Deterministic: score descending with path ascending as the tie-break, so
/// identical inputs always produce identical output. A candidate is only
/// recalled when it fired at least one content signal (fingerprint, shingle,
/// token or structural clue); a pure name coincidence is not a recall.
pub fn search_candidates(query: &CandidateSearchQuery) -> CandidateSearchOutcome {
    let CandidateSearchQuery {
        entries,
        authorized_roots,
        candidate_pool,
        top_k,
    } = query;

    let query = QueryFeatures::build(entries);

    // Step 1: scope filter BEFORE any indexing/scoring/ranking.
    let in_scope: Vec<&CandidateCorpusFile> = candidate_pool
        .iter()
        .filter(|candidate| is_within_authorized_root(&candidate.path, authorized_roots))
        .collect();
    let blocked = candidate_pool.len() - in_scope.len();

    // Step 2: index (document frequencies) over the in-scope corpus only.
    let doc_freq = build_doc_freq(&in_scope);

    // Step 3: score and rank; keep only candidates that fired a content
    // signal (score > 0).
    let mut ranked: Vec<RankedCandidate> = in_scope
        .iter()
        .map(|candidate| rank_candidate(&query, &doc_freq, candidate))
        .filter(|candidate| candidate.score > 0.0)
        .collect();
    ranked.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });

    let recall_pool = ranked.len();
    let matches: Vec<CandidateMatch> = if *top_k == 0 {
        Vec::new()
    } else {
        ranked
            .into_iter()
            .take(*top_k)
            .map(|candidate| CandidateMatch {
                path: candidate.path,
                relation: candidate.relation,
                score: candidate.score,
                reasons: candidate.reasons,
                evidence: candidate.evidence,
            })
            .collect()
    };
    let truncated_by_top_k = recall_pool > matches.len();

    CandidateSearchOutcome {
        matches,
        authorized_candidate_count: in_scope.len(),
        out_of_scope_blocked: blocked,
        truncated_by_top_k,
    }
}

/// Pairwise verification of one candidate against the SDK.
#[derive(Debug, Clone)]
pub struct VerifyCandidatePair<'a> {
    /// Candidate path label (also the key passed to the byte lookup).
    pub path: &'a str,
    /// Expected content revision of the candidate. When present and the
    /// looked-up bytes hash to a different digest, the candidate is treated
    /// as swapped and never verified identical.
    pub expected_revision: Option<ContentRevision>,
}

/// Pairwise verification request for [`verify_candidates_with_sdk`].
#[derive(Clone)]
pub struct VerifyCandidatesRequest<'a> {
    /// Profile under which every pair is compared. Reused directly as the
    /// engine [`CompareRequest`] profile, so verified results carry the same
    /// profile identity as direct comparisons.
    pub profile: &'a CompareProfile,
    /// Explicit left (baseline) locator label.
    pub left_label: &'a str,
    /// Explicit left (baseline) content bytes.
    pub left_bytes: &'a [u8],
    /// Candidate pairs to verify, in report order.
    pub pairs: Vec<VerifyCandidatePair<'a>>,
    /// Readable/unreadable byte lookup: returns the candidate's current
    /// bytes, or `None` when the candidate is unreadable or missing.
    pub lookup: &'a (dyn Fn(&str) -> Option<Vec<u8>> + Sync),
    /// Maximum number of verified pairs. `0` reports every pair as
    /// [`VerifiedCandidateStatus::Unverified`] (reason: `top_k` is zero) and
    /// never identical.
    pub top_k: usize,
}

impl std::fmt::Debug for VerifyCandidatesRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyCandidatesRequest")
            .field("profile", &self.profile)
            .field("left_label", &self.left_label)
            .field("left_bytes_len", &self.left_bytes.len())
            .field("pairs", &self.pairs)
            .field("top_k", &self.top_k)
            .finish()
    }
}

/// Verification outcome of one candidate pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VerifiedCandidateStatus {
    /// The candidate was compared and found byte-identical to the explicit
    /// left baseline (kernel `bytes.verdict == same` in a completed result).
    Identical {
        /// Kernel result of the pair comparison, identical to a direct
        /// [`crate::compare`] on the same explicit left/right bytes.
        result: CompareResult,
    },
    /// The candidate was compared and found different from the explicit left
    /// baseline (kernel `bytes.verdict == different` in a completed result).
    /// Verified diff facts and locations match a direct comparison exactly.
    Different {
        /// Kernel result of the pair comparison, identical to a direct
        /// [`crate::compare`] on the same explicit left/right bytes.
        result: CompareResult,
    },
    /// The candidate could not be checked to completion (for example a
    /// non-completed kernel result) and is never marked identical.
    Incomplete,
    /// The candidate was excluded from verification for an explicit reason
    /// (swapped content, unreadable or missing bytes, or `top_k == 0`) and
    /// is never marked identical.
    Unverified {
        /// Machine-readable reason slug (for example `content_swapped`,
        /// `candidate_unreadable`, `top_k_zero`).
        reason: String,
    },
}

impl VerifiedCandidateStatus {
    /// Whether this status marks the pair as identical. Only
    /// [`VerifiedCandidateStatus::Identical`] returns `true`; `Incomplete`
    /// and `Unverified` never do.
    pub fn is_identical(&self) -> bool {
        matches!(self, VerifiedCandidateStatus::Identical { .. })
    }
}

/// Report of [`verify_candidates_with_sdk`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedCandidateReport {
    /// One status per input pair, in input order.
    pub statuses: Vec<VerifiedCandidateStatus>,
    /// Number of pairs marked identical (kernel byte-layer `same` in a
    /// completed result). Never counts swapped, unreadable, missing or
    /// `top_k == 0` candidates.
    pub identical_count: usize,
    /// Number of pairs verified as different with kernel diff facts.
    pub different_count: usize,
    /// Number of pairs that could not be checked to completion.
    pub incomplete_count: usize,
    /// Number of pairs excluded for an explicit reason.
    pub unverified_count: usize,
}

/// Compare one inline pair through the public SDK surface.
fn direct_sdk_compare(
    profile: &CompareProfile,
    left_label: &str,
    left_bytes: &[u8],
    right_label: &str,
    right_bytes: &[u8],
) -> CompareResponse {
    let left_revision = ContentRevision::of_bytes(left_bytes);
    let right_revision = ContentRevision::of_bytes(right_bytes);
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            format!("verify-{right_label}"),
            left_label,
            CompareMode::Exact,
            SourceInput::new(left_label).with_revision(left_revision),
            SourceInput::new(right_label).with_revision(right_revision),
        )
        .with_profile(profile.clone()),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left_bytes),
            right: ByteInput::bytes(right_bytes),
        },
    };
    compare(&request)
}

/// Verify candidate pairs against the existing SDK.
///
/// Every readable, revision-matched candidate is compared pair-by-pair by
/// calling [`crate::compare`] with a [`CompareRequest`] over the explicitly
/// supplied left bytes and the looked-up candidate bytes, under the supplied
/// [`CompareProfile`]. Verified diff facts and locations for such candidates
/// are exactly the fields a direct `diff_sdk::compare` on the same explicit
/// left/right pair produces.
///
/// # Never-identical rules
///
/// * A candidate whose bytes hash to a different digest than its declared
///   `expected_revision` (swapped content) is reported as
///   [`VerifiedCandidateStatus::Unverified`] (reason `content_swapped`).
/// * A candidate whose byte lookup returns `None` (unreadable or missing) is
///   reported as [`VerifiedCandidateStatus::Unverified`] (reason
///   `candidate_unreadable`).
/// * `top_k == 0` reports every pair as
///   [`VerifiedCandidateStatus::Unverified`] (reason `top_k_zero`).
/// * Only a completed kernel result with `bytes.verdict == same` yields
///   [`VerifiedCandidateStatus::Identical`]; every other path yields
///   `identical == false` (see [`VerifiedCandidateStatus::is_identical`]).
///
/// This function takes explicit left/right content only — it performs no
/// search and holds no retrieval state — so it works identically whether
/// retrieval/search is enabled or disabled.
pub fn verify_candidates_with_sdk(
    request: &VerifyCandidatesRequest<'_>,
) -> VerifiedCandidateReport {
    let VerifyCandidatesRequest {
        profile,
        left_label,
        left_bytes,
        pairs,
        lookup,
        top_k,
    } = request;

    let mut statuses = Vec::with_capacity(pairs.len());
    let mut identical_count = 0usize;
    let mut different_count = 0usize;
    let mut incomplete_count = 0usize;
    let mut unverified_count = 0usize;

    for (index, pair) in pairs.iter().enumerate() {
        if *top_k == 0 {
            statuses.push(VerifiedCandidateStatus::Unverified {
                reason: "top_k_zero".to_string(),
            });
            unverified_count += 1;
            continue;
        }
        if index >= *top_k {
            statuses.push(VerifiedCandidateStatus::Unverified {
                reason: "top_k_exhausted".to_string(),
            });
            unverified_count += 1;
            continue;
        }

        let Some(right_bytes) = lookup(pair.path) else {
            statuses.push(VerifiedCandidateStatus::Unverified {
                reason: "candidate_unreadable".to_string(),
            });
            unverified_count += 1;
            continue;
        };

        let actual_revision = ContentRevision::of_bytes(&right_bytes);
        if let Some(expected) = &pair.expected_revision {
            if &actual_revision != expected {
                statuses.push(VerifiedCandidateStatus::Unverified {
                    reason: "content_swapped".to_string(),
                });
                unverified_count += 1;
                continue;
            }
        }

        let response = direct_sdk_compare(profile, left_label, left_bytes, pair.path, &right_bytes);
        let status = match &response.outcome {
            CompareOutcome::Pair { result } if result.state == RunState::Completed => {
                if result.bytes.verdict == BytesVerdict::Same
                    && result.coverage.bytes == CoverageState::Complete
                {
                    VerifiedCandidateStatus::Identical {
                        result: result.clone(),
                    }
                } else if result.bytes.verdict == BytesVerdict::Different
                    && result.coverage.bytes == CoverageState::Complete
                {
                    // A completed, complete-coverage byte verdict of
                    // `different` carries verified diff facts and located
                    // changes; expose them. Anything weaker stays incomplete.
                    VerifiedCandidateStatus::Different {
                        result: result.clone(),
                    }
                } else {
                    VerifiedCandidateStatus::Incomplete
                }
            }
            _ => VerifiedCandidateStatus::Incomplete,
        };
        match &status {
            VerifiedCandidateStatus::Identical { .. } => identical_count += 1,
            VerifiedCandidateStatus::Different { .. } => different_count += 1,
            VerifiedCandidateStatus::Incomplete => incomplete_count += 1,
            VerifiedCandidateStatus::Unverified { .. } => unverified_count += 1,
        }
        statuses.push(status);
    }

    VerifiedCandidateReport {
        statuses,
        identical_count,
        different_count,
        incomplete_count,
        unverified_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn excerpt(path: &str, bytes: &[u8]) -> CandidateCorpusFile {
        CandidateCorpusFile {
            path: path.to_string(),
            bytes: bytes.to_vec(),
            revision: None,
        }
    }

    #[test]
    fn authorized_root_normalizes_trailing_slash_and_blocks_traversal() {
        let query = CandidateSearchQuery {
            entries: vec![CandidateSearchEntry::Question("needle".to_string())],
            authorized_roots: vec!["workspace/".to_string()],
            candidate_pool: vec![
                excerpt("workspace/file.rs", b"needle"),
                excerpt("workspace/../secret/key.txt", b"needle"),
            ],
            top_k: 10,
        };

        let outcome = search_candidates(&query);

        assert_eq!(outcome.authorized_candidate_count, 1);
        assert_eq!(outcome.out_of_scope_blocked, 1);
        assert_eq!(outcome.matches.len(), 1);
        assert_eq!(outcome.matches[0].path.as_str(), "workspace/file.rs");
    }

    #[test]
    fn multi_entry_query_never_fabricates_concatenated_fingerprint_or_seam_shingles() {
        let query = CandidateSearchQuery {
            entries: vec![
                CandidateSearchEntry::FileExcerpt {
                    path: "docs/a.txt".to_string(),
                    content: b"foo".to_vec(),
                },
                CandidateSearchEntry::FileExcerpt {
                    path: "docs/b.txt".to_string(),
                    content: b"bar".to_vec(),
                },
            ],
            authorized_roots: vec!["workspace".to_string()],
            candidate_pool: vec![
                excerpt("workspace/foobar", b"foobar"),
                excerpt("workspace/foobar_with_token", b"foobar foo"),
                excerpt("workspace/single_entry_match", b"foo"),
            ],
            top_k: 10,
        };

        let outcome = search_candidates(&query);

        // "foobar" has no real signal: no fake cross-entry fingerprint and no
        // seam shingle spanning the `foo`/`bar` entry boundary.
        assert!(outcome
            .matches
            .iter()
            .all(|matched| matched.path != "workspace/foobar"));
        // A candidate that still shares a genuine token is recalled only via
        // that token, never via a fake concatenated fingerprint or seam.
        let token_match = outcome
            .matches
            .iter()
            .find(|matched| matched.path == "workspace/foobar_with_token")
            .expect("token-overlap candidate recalled");
        assert!(!token_match.evidence.fingerprint_exact);
        assert_eq!(token_match.evidence.shared_shingles, 0);
        assert!(token_match
            .reasons
            .iter()
            .all(|reason| *reason != CandidateMatchReason::ContentFingerprint));
        // A candidate exactly matching one entry still qualifies cleanly.
        let single = outcome
            .matches
            .iter()
            .find(|matched| matched.path == "workspace/single_entry_match")
            .expect("single-entry exact match recalled");
        assert!(single.evidence.fingerprint_exact);
        assert!(single
            .reasons
            .contains(&CandidateMatchReason::ContentFingerprint));
    }

    #[test]
    fn heavy_token_overlap_with_low_shingle_containment_stays_rewritten_variant() {
        let query = CandidateSearchQuery {
            entries: vec![CandidateSearchEntry::Question(
                "alpha beta gamma delta epsilon zeta eta theta iota kappa".to_string(),
            )],
            authorized_roots: vec!["workspace".to_string()],
            candidate_pool: vec![
                excerpt(
                    "workspace/ten_tokens.txt",
                    b"alpha|beta|gamma|delta|epsilon|zeta|eta|theta|iota|kappa",
                ),
                excerpt("workspace/four_tokens.txt", b"alpha|beta|gamma|delta|zzz"),
            ],
            top_k: 10,
        };

        let outcome = search_candidates(&query);

        let ten = outcome
            .matches
            .iter()
            .find(|matched| matched.path == "workspace/ten_tokens.txt")
            .expect("ten-token candidate recalled");
        assert_eq!(ten.evidence.shared_tokens, 10);
        assert!(ten.evidence.shingle_containment <= REWRITTEN_CONTAINMENT_MAX);
        assert_eq!(ten.relation, CandidateRelation::RewrittenVariant);

        let four = outcome
            .matches
            .iter()
            .find(|matched| matched.path == "workspace/four_tokens.txt")
            .expect("four-token candidate recalled");
        assert_eq!(four.evidence.shared_tokens, 4);
        assert_eq!(four.relation, CandidateRelation::RewrittenVariant);
        assert_eq!(ten.relation, four.relation);
    }
}
