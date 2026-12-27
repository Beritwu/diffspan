//! Offline, scope-partitioned BM25 inverted index with generational
//! crash-safe updates.
//!
//! The module keeps three privacy-first guarantees:
//!
//! * **Offline and deterministic.** [`Bm25Index`] tokenizes ASCII/code
//!   identifiers (`retention_days` -> `retention_days`, `retention`, `days`),
//!   Unicode word runs (accented Latin, Greek, Cyrillic and other
//!   non-CJK alphanumeric words, lowercased: `café`, `Übung` -> `übung`),
//!   CJK unigrams/bigrams (`保留期限` -> `保留`, `留期`, `期限`, `保留期限`, ...
//!   across Han ideographs including Extension A/B+ and compatibility
//!   blocks, kana, and hangul), field names and numeric literals (`"90"`).
//!   Every step is pure computation:
//!   [`Bm25Index::model_calls_performed`] is always `0` — there is no
//!   network, model, or environment access anywhere in the build or search
//!   path.
//! * **Scope-partitioned.** Documents are partitioned by `scope_id` and keyed
//!   internally by `(scope_id, doc_id)`, so identical `doc_id`s in different
//!   tenants never collide. [`Bm25Index::search`] filters by the caller's
//!   `authorized_scopes` *before* any scoring happens, and corpus statistics
//!   (document count, `avgdl`, per-term document frequency and IDF) are
//!   computed strictly within `authorized_scopes`. Out-of-scope documents are
//!   never scored, never influence authorized IDF/scores and never leaked —
//!   not even through result counts. Equal-score hits are ordered
//!   deterministically by `(scope_id, doc_id, segment_id)`.
//! * **Generational and crash-safe.** [`IndexGenerationStore`] applies change
//!   events into a staging buffer and commits the next generation atomically
//!   (`generation += 1`). A simulated crash/power-loss during the staging
//!   switch falls back cleanly to the previous verified generation and marks
//!   the store stale; a fresh
//!   [`IndexGenerationStore::rebuild_from_scratch`] then reproduces the
//!   incrementally built index item-for-item (same `doc_id` set, same
//!   `segment_id` sets, same search results).
//!
//! Segments are produced by [`extract_searchable_segments`], so scope and gap
//! rules are enforced upstream: an out-of-scope or unauthorized/gapped
//! segment contributes no index terms and no searchable content at all.
//!
//! # Examples
//!
//! ```
//! use diff_sdk::bm25_index::{Bm25Index, IndexConfig};
//! use diff_sdk::searchable_segments::SegmentInput;
//!
//! let input = SegmentInput {
//!     segment_id: "seg-1".to_string(),
//!     scope_id: "scope-a".to_string(),
//!     object_path: "policy/retention.txt".to_string(),
//!     revision: diff_core::ContentRevision("blake3:demo".to_string()),
//!     parser_version: "text/1".to_string(),
//!     source_text: "const retention_days = 90;".to_string(),
//!     missing_ranges: vec![],
//!     byte_ranges: vec![(0, 24)],
//!     line: Some(1),
//!     column: Some("1".to_string()),
//!     field_name: Some("retention_days".to_string()),
//! };
//! let index = Bm25Index::build(&[input], IndexConfig::new("rules/1", 90));
//! let search_outcome = index.search(&["scope-a"], "retention_days", None, 10);
//! let result = search_outcome
//!     .result()
//!     .expect("search accepted");
//! assert_eq!(result.hits.len(), 1);
//! assert_eq!(result.hits[0].segment_id, "seg-1");
//! assert_eq!(index.model_calls_performed(), 0);
//! ```

use crate::searchable_segments::{extract_searchable_segments, SegmentInput};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Version of the BM25 index builder/tokenizer. Bumped whenever the term
/// extraction rules change, so callers can detect incompatible generations.
pub const INDEX_PARSER_VERSION: &str = "bm25-parser/1";

/// Default Okapi BM25 term-frequency saturation constant.
pub const DEFAULT_BM25_K1: f64 = 1.2;

/// Default Okapi BM25 document-length normalization constant.
pub const DEFAULT_BM25_B: f64 = 0.75;

/// Tunables of the Okapi BM25 scoring formula.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bm25Params {
    /// Term-frequency saturation constant (`k1`), conventionally `1.2`.
    pub k1: f64,
    /// Document-length normalization constant (`b`), conventionally `0.75`.
    pub b: f64,
}

impl Default for Bm25Params {
    fn default() -> Self {
        Self {
            k1: DEFAULT_BM25_K1,
            b: DEFAULT_BM25_B,
        }
    }
}

/// Configuration of an index generation: rule set, retention and tunables.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexConfig {
    /// Version of the rule set that produced this generation.
    pub rule_version: String,
    /// Retention window in days; documents past it expire out of new
    /// generations ([`UpdateEvent::ExpiredRetention`]).
    pub retention_days: u64,
    /// BM25 scoring tunables.
    pub params: Bm25Params,
}

impl IndexConfig {
    /// Build a configuration with the default BM25 tunables.
    #[must_use]
    pub fn new(rule_version: impl Into<String>, retention_days: u64) -> Self {
        Self {
            rule_version: rule_version.into(),
            retention_days,
            params: Bm25Params::default(),
        }
    }
}

/// One indexed document: its stable id, its scope partition, and the content
/// revision of its current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bm25Document {
    /// Stable document identifier (the scope partition is `scope_id`).
    pub doc_id: String,
    /// Authorization scope partition the document belongs to.
    pub scope_id: String,
    /// Revision of the document's indexed content.
    pub revision: diff_core::ContentRevision,
}

/// One searchable segment inside a [`Bm25Document`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bm25Segment {
    /// Stable segment identifier, unique inside its document.
    pub segment_id: String,
    /// Object path the segment was extracted from.
    pub object_path: String,
    /// Structured field name carried by the segment, when known.
    pub field_name: Option<String>,
    /// Exact derived search terms for the segment (identifier parts, Unicode
    /// word runs, CJK unigrams/bigrams, numeric literals), deduplicated and
    /// sorted.
    pub terms: Vec<String>,
    /// Exact raw text carried by the segment, when fully authorized.
    pub authorized_raw_text: Option<String>,
}

/// One change event applied to the generational index.
///
/// Every event targets a document by `(doc_id, scope_id)`; events whose
/// document is not in the current generation (except [`UpdateEvent::Added`])
/// are ignored, and [`UpdateEvent::Added`] replaces any existing document
/// with the same id, so event replay and re-delivery are idempotent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateEvent {
    /// Index (or replace) a document from parsed segments.
    Added {
        /// The document to index.
        document: Bm25Document,
        /// Parsed searchable segments of the document.
        segments: Vec<Bm25Segment>,
    },
    /// Index (or replace) a document with modified content.
    Modified {
        /// The updated document.
        document: Bm25Document,
        /// Parsed searchable segments of the updated content.
        segments: Vec<Bm25Segment>,
    },
    /// Drop a document (and its segments) from the index.
    Removed {
        /// Id of the document to drop.
        doc_id: String,
        /// Scope partition the document belongs to.
        scope_id: String,
    },
    /// Move a document to a new id/path inside (or across) scopes; terms are
    /// re-tokenized from the new raw text so renamed content stays
    /// searchable.
    Renamed {
        /// Id of the document being renamed.
        doc_id: String,
        /// Scope partition the document currently belongs to.
        scope_id: String,
        /// New document id after the rename.
        new_doc_id: String,
        /// New scope partition after the rename.
        new_scope_id: String,
        /// New object path after the rename.
        new_object_path: String,
        /// New content revision after the rename.
        new_revision: diff_core::ContentRevision,
        /// Full raw text to re-tokenize for the renamed document.
        new_raw_text: String,
    },
    /// Revoke a scope: every document of that scope is dropped immediately,
    /// so a revoked scope leaks nothing even with an otherwise valid cursor.
    RevokedScope {
        /// Scope to revoke.
        scope_id: String,
    },
    /// Drop documents whose retention deadline has passed:
    /// `indexed_day + retention_days <= current_day`.
    ExpiredRetention {
        /// Current day index used to evaluate retention deadlines.
        current_day: u64,
    },
    /// The rule set changed: every document is re-tokenized under the new
    /// rule version so old and new generations never mix parser rules.
    RuleVersionChanged {
        /// New rule set version.
        new_rule_version: String,
        /// Current document contents, re-tokenized under the new rule
        /// version.
        documents: Vec<(Bm25Document, Vec<Bm25Segment>)>,
    },
}

/// The outcome of applying a batch of [`UpdateEvent`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApplyStatus {
    /// Events were applied and the next generation committed atomically.
    Committed,
    /// The batch was empty, or a staged switch crashed and fell back; no
    /// generation was created.
    NoChange,
}

/// One BM25 hit: a segment of a document, with its score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bm25Hit {
    /// Scope partition of the hit (only ever authorized scopes).
    pub scope_id: String,
    /// Id of the document the hit belongs to.
    pub doc_id: String,
    /// Id of the segment the hit belongs to.
    pub segment_id: String,
    /// BM25 score of the hit for the query.
    pub score: f64,
}

/// Result of one scope-filtered BM25 search.
///
/// [`hits`](Bm25SearchResult::hits) only ever contain documents whose scope
/// is in the caller's authorization list; out-of-scope documents are never
/// scored, never counted and never returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bm25SearchResult {
    /// Generation the result was computed on (equals `cursor_gen` of the
    /// accepted cursor).
    pub generation: u64,
    /// Matching hits, ordered by score descending with deterministic
    /// tie-breaking by `(scope_id, doc_id, segment_id)`.
    pub hits: Vec<Bm25Hit>,
    /// Number of hits that matched *before* `limit` truncation (authorized
    /// scopes only).
    pub total_hits: usize,
    /// Cursor generation the next request should carry; equals `generation`.
    pub next_cursor_gen: u64,
}

/// Explicit rejection of a search request; no segment is scored or returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchRejection {
    /// The supplied cursor generation does not match the active index
    /// generation (`cursor_gen != Some(self.generation)`): a stale cursor is
    /// rejected without leaking post-revocation or post-update segments.
    StaleCursorRejected {
        /// Generation the cursor was issued for.
        cursor_gen: u64,
        /// Generation the active index actually holds.
        active_gen: u64,
    },
}

/// Outcome of [`Bm25Index::search`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SearchOutcome {
    /// The search was accepted and scored.
    Result(Bm25SearchResult),
    /// The search was rejected; [`SearchRejection`] explains why.
    Rejected(SearchRejection),
}

impl SearchOutcome {
    /// The accepted search result, or `None` when the search was rejected.
    #[must_use]
    pub fn result(&self) -> Option<&Bm25SearchResult> {
        match self {
            Self::Result(result) => Some(result),
            Self::Rejected(_) => None,
        }
    }

    /// The accepted search result by ownership, or `None` when the search was rejected.
    #[must_use]
    pub fn into_result(self) -> Option<Bm25SearchResult> {
        match self {
            Self::Result(result) => Some(result),
            Self::Rejected(_) => None,
        }
    }

    /// The rejection, or `None` when the search was accepted.
    #[must_use]
    pub fn rejection(&self) -> Option<&SearchRejection> {
        match self {
            Self::Result(_) => None,
            Self::Rejected(rejection) => Some(rejection),
        }
    }
}

/// Composite internal key `(scope_id, doc_id)` keeping tenant documents with
/// colliding document ids isolated from one another.
///
/// It is serialized as a length-prefixed single string (`len:scope:doc_id`)
/// so it round-trips through JSON — where map keys must be strings — without
/// relying on a separator that could appear inside a scope or document id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct DocKey {
    scope_id: String,
    doc_id: String,
}

impl DocKey {
    fn new(scope_id: impl Into<String>, doc_id: impl Into<String>) -> Self {
        Self {
            scope_id: scope_id.into(),
            doc_id: doc_id.into(),
        }
    }

    fn encode(&self) -> String {
        format!("{}:{}:{}", self.scope_id.len(), self.scope_id, self.doc_id)
    }

    fn decode(raw: &str) -> Option<Self> {
        let (len_text, rest) = raw.split_once(':')?;
        let len: usize = len_text.parse().ok()?;
        let scope_part = rest.get(..len)?;
        let remainder = rest.get(len..)?;
        let doc_id = remainder.strip_prefix(':')?;
        Some(Self {
            scope_id: scope_part.to_string(),
            doc_id: doc_id.to_string(),
        })
    }
}

impl Serialize for DocKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for DocKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::decode(&raw)
            .ok_or_else(|| <D::Error as serde::de::Error>::custom("invalid composite document key"))
    }
}

/// One document as held by [`Bm25Index`]: identity, content and terms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct IndexedDoc {
    doc_id: String,
    scope_id: String,
    revision: diff_core::ContentRevision,
    indexed_day: u64,
    rule_version: String,
    segments: Vec<Bm25Segment>,
    terms: BTreeSet<String>,
    /// Raw term occurrences per term (true BM25 `tf`). Older serialized
    /// generations without this field fall back to one occurrence per term in
    /// [`IndexedDoc::terms`].
    #[serde(default)]
    term_freqs: BTreeMap<String, u32>,
}

impl IndexedDoc {
    /// Document length in raw token occurrences (BM25 `|d|`).
    fn term_count(&self) -> usize {
        if self.term_freqs.is_empty() {
            self.terms.len()
        } else {
            self.term_freqs.values().map(|&count| count as usize).sum()
        }
    }

    /// Raw occurrence count of `term` in this document.
    fn term_frequency(&self, term: &str) -> u32 {
        if self.term_freqs.is_empty() {
            u32::from(self.terms.contains(term))
        } else {
            self.term_freqs.get(term).copied().unwrap_or(0)
        }
    }
}

/// One staged (uncommitted) generation: the applied events plus the
/// bookkeeping the store needs to fall back or reconcile after a crash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Staged {
    next_gen: u64,
    docs: BTreeMap<DocKey, IndexedDoc>,
    rule_version: String,
    retention_days: u64,
    params: Bm25Params,
    total_terms: usize,
    applied_count: usize,
    /// Scope revocations committed during this staging (crash fallback must
    /// not resurrect revoked scopes).
    revoked: BTreeSet<String>,
    /// Logical day reached while staging (carried into the committed index so
    /// later added documents record the right `indexed_day`).
    #[serde(default)]
    current_day: u64,
}

/// Per-query corpus statistics computed strictly over one caller's
/// authorized scopes.
struct ScoringStats {
    avg_dl: f64,
    idf: BTreeMap<String, f64>,
}

/// Offline, scope-partitioned BM25 index for one generation.
///
/// Build it with [`Bm25Index::build`]; every field is pure data and the whole
/// generation round-trips through serde.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bm25Index {
    generation: u64,
    rule_version: String,
    retention_days: u64,
    params: Bm25Params,
    docs: BTreeMap<DocKey, IndexedDoc>,
    /// Inverted index: term -> `(scope_id, doc_id)` -> in-document term
    /// frequency.
    postings: BTreeMap<String, BTreeMap<DocKey, u32>>,
    /// Number of indexed documents (corpus size `N`).
    total_docs: usize,
    /// Total indexed term occurrences across all documents (mean-length
    /// denominator for the global metadata view).
    total_terms: usize,
    /// Logical current day tracked from [`UpdateEvent::ExpiredRetention`];
    /// documents added or replaced afterwards record this as `indexed_day`.
    #[serde(default)]
    current_day: u64,
}

impl Bm25Index {
    /// Build a fresh generation from parsed segment inputs.
    ///
    /// Segments are extracted through
    /// [`extract_searchable_segments`](crate::searchable_segments::extract_searchable_segments)
    /// with `authorized_scopes = [scope of each entry]`, so out-of-scope,
    /// unauthorized and gapped segments contribute no terms; only fully
    /// authorized segments are indexed. The document id equals the segment
    /// id, so one segment input is one indexed document.
    #[must_use]
    pub fn build(inputs: &[SegmentInput], config: IndexConfig) -> Self {
        let mut docs: BTreeMap<DocKey, IndexedDoc> = BTreeMap::new();
        for input in inputs {
            let scopes = [input.scope_id.as_str()];
            let result = extract_searchable_segments(&scopes, std::slice::from_ref(input));
            let Some(segment) = result.segments.first() else {
                // Out of scope: excluded completely, never indexed.
                continue;
            };
            let Some(raw_text) = segment.authorized_raw_text.as_deref() else {
                // Unauthorized or gapped: metadata only, no terms, no text.
                continue;
            };
            let mut term_freqs = tokenize_with_counts(raw_text);
            if let Some(field_name) = segment.location.field_name.as_deref() {
                add_term_counts(&mut term_freqs, &tokenize_with_counts(field_name));
            }
            let terms: BTreeSet<String> = term_freqs.keys().cloned().collect();
            let key = DocKey::new(input.scope_id.clone(), input.segment_id.clone());
            docs.insert(
                key,
                IndexedDoc {
                    doc_id: input.segment_id.clone(),
                    scope_id: input.scope_id.clone(),
                    revision: input.revision.clone(),
                    indexed_day: 0,
                    rule_version: config.rule_version.clone(),
                    segments: vec![Bm25Segment {
                        segment_id: input.segment_id.clone(),
                        object_path: input.object_path.clone(),
                        field_name: input.field_name.clone(),
                        terms: terms.iter().cloned().collect(),
                        authorized_raw_text: Some(raw_text.to_string()),
                    }],
                    terms,
                    term_freqs,
                },
            );
        }
        Self::assemble(0, docs, config, 0)
    }

    /// Re-assemble a generation from documents (used by the commit path and
    /// the crash-fallback path, so both are identical).
    fn assemble(
        gen: u64,
        docs: BTreeMap<DocKey, IndexedDoc>,
        config: IndexConfig,
        current_day: u64,
    ) -> Self {
        let total_docs = docs.len();
        let mut total_terms = 0usize;
        let mut postings: BTreeMap<String, BTreeMap<DocKey, u32>> = BTreeMap::new();
        for (key, doc) in &docs {
            total_terms += doc.term_count();
            if doc.term_freqs.is_empty() {
                // Legacy serialized documents: fall back to one occurrence per
                // declared term.
                for term in &doc.terms {
                    postings
                        .entry(term.clone())
                        .or_default()
                        .insert(key.clone(), 1);
                }
            } else {
                for (term, &count) in &doc.term_freqs {
                    if count > 0 {
                        postings
                            .entry(term.clone())
                            .or_default()
                            .insert(key.clone(), count);
                    }
                }
            }
        }
        Self {
            generation: gen,
            rule_version: config.rule_version,
            retention_days: config.retention_days,
            params: config.params,
            docs,
            postings,
            total_docs,
            total_terms,
            current_day,
        }
    }

    /// Current generation of this index (equals the last committed
    /// `generation` of its store).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Version of the rule set this generation was built under.
    #[must_use]
    pub fn rule_version(&self) -> &str {
        &self.rule_version
    }

    /// Retention window in days recorded for this generation.
    #[must_use]
    pub fn retention_days(&self) -> u64 {
        self.retention_days
    }

    /// Version of the BM25 tokenizer/parser that produced this generation.
    #[must_use]
    pub fn parser_version(&self) -> &'static str {
        INDEX_PARSER_VERSION
    }

    /// Number of indexed documents (corpus size `N`).
    #[must_use]
    pub fn total_docs(&self) -> usize {
        self.total_docs
    }

    /// Total indexed term occurrences across all documents.
    #[must_use]
    pub fn total_terms(&self) -> usize {
        self.total_terms
    }

    /// Ids of all indexed documents, sorted (deterministic iteration order).
    ///
    /// When two tenants both index the same `doc_id`, it appears once per
    /// indexed document.
    #[must_use]
    pub fn doc_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.docs.values().map(|doc| doc.doc_id.as_str()).collect();
        ids.sort_unstable();
        ids
    }

    /// Terms of one indexed document, sorted; empty for unknown ids.
    ///
    /// When multiple tenants hold the same `doc_id`, the deterministically
    /// first `(scope_id, doc_id)` document is returned. Use
    /// [`Bm25Index::doc_terms_in_scope`] when the tenant is known.
    #[must_use]
    pub fn doc_terms(&self, doc_id: &str) -> Vec<String> {
        self.docs
            .values()
            .find(|doc| doc.doc_id == doc_id)
            .map(|doc| doc.terms.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Terms of one indexed document inside an explicit scope partition,
    /// sorted; empty for unknown `(scope_id, doc_id)` pairs.
    ///
    /// Unlike [`Bm25Index::doc_terms`], this never falls back to another
    /// tenant's document, so shared `doc_id`s stay isolated across scopes.
    #[must_use]
    pub fn doc_terms_in_scope(&self, scope_id: &str, doc_id: &str) -> Vec<String> {
        self.docs
            .get(&DocKey::new(scope_id, doc_id))
            .map(|doc| doc.terms.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Number of times the build or search path invoked a model.
    ///
    /// The index is fully offline: this is always `0`. The accessor exists so
    /// consumers can assert the zero-model guarantee without trusting docs.
    #[must_use]
    pub const fn model_calls_performed(&self) -> u64 {
        0
    }

    /// Score one `(doc_id, segment_id)` pair against the query under the
    /// given authorized scopes, using the Okapi BM25 formula
    /// `sum(idf(t) * tf * (k1 + 1) / (tf + k1 * (1 - b + b * |d| / avgdl)))`.
    ///
    /// Only documents whose `scope_id` is in `authorized_scopes` are
    /// considered, and `idf`/`avgdl` are computed strictly within those
    /// scopes. Out-of-scope documents score `0.0` and are never scored at
    /// all; unknown ids or a `segment_id` that does not exist inside the
    /// document score `0.0`. The score is computed from the matching
    /// segment's own term frequencies (and its own term count), so a
    /// segment that carries no query term scores `0.0` even when a sibling
    /// segment of the same document matches.
    ///
    /// When two authorized tenants share the same `(doc_id, segment_id)`,
    /// the maximum score over the matching authorized segments is returned;
    /// an out-of-scope tenant's segment can never contribute.
    #[must_use]
    pub fn bm25_score(
        &self,
        authorized_scopes: &[&str],
        doc_id: &str,
        segment_id: &str,
        query: &str,
    ) -> f64 {
        let query_terms = tokenize(query);
        if query_terms.is_empty() {
            return 0.0;
        }
        let stats = self.scoring_stats(authorized_scopes, &query_terms);
        let mut best = 0.0f64;
        for doc in self.docs.values() {
            if doc.doc_id != doc_id {
                continue;
            }
            if !authorized_scopes.contains(&doc.scope_id.as_str()) {
                continue;
            }
            for segment in &doc.segments {
                if segment.segment_id != segment_id {
                    continue;
                }
                let score = self.score_segment(doc, segment, &query_terms, &stats);
                if score > best {
                    best = score;
                }
            }
        }
        best
    }

    /// Compute corpus statistics and per-term IDF strictly over the documents
    /// whose `scope_id` is in `authorized_scopes`.
    fn scoring_stats(&self, authorized_scopes: &[&str], query_terms: &[String]) -> ScoringStats {
        let mut total_docs = 0usize;
        let mut total_terms = 0usize;
        for doc in self.docs.values() {
            if authorized_scopes.contains(&doc.scope_id.as_str()) {
                total_docs += 1;
                total_terms += doc.term_count();
            }
        }
        let avg_dl = if total_terms == 0 {
            1.0
        } else {
            total_terms as f64 / total_docs.max(1) as f64
        };
        let mut idf: BTreeMap<String, f64> = BTreeMap::new();
        if total_docs > 0 {
            for term in query_terms {
                let Some(postings) = self.postings.get(term) else {
                    continue;
                };
                let df = postings
                    .keys()
                    .filter(|key| authorized_scopes.contains(&key.scope_id.as_str()))
                    .count();
                if df == 0 {
                    continue;
                }
                // IDF with the Robertson-Zaragoza smoothing so scores stay >= 0.
                let value =
                    (((total_docs as f64) - df as f64 + 0.5) / (df as f64 + 0.5) + 1.0).ln();
                idf.insert(term.clone(), value);
            }
        }
        ScoringStats { avg_dl, idf }
    }

    /// Shared BM25 summation over a pre-tokenized query with precomputed
    /// authorized-scope statistics.
    fn score_terms(&self, doc: &IndexedDoc, query_terms: &[String], stats: &ScoringStats) -> f64 {
        if query_terms.is_empty() {
            return 0.0;
        }
        let doc_len = doc.term_count();
        let avg_dl = stats.avg_dl;
        let k1 = self.params.k1;
        let b = self.params.b;
        let mut score = 0.0f64;
        for term in query_terms {
            let Some(&idf) = stats.idf.get(term) else {
                continue;
            };
            let tf = f64::from(doc.term_frequency(term));
            if tf == 0.0 {
                continue;
            }
            let denom = k1 * (1.0 - b + b * doc_len as f64 / avg_dl);
            score += idf * (tf * (k1 + 1.0)) / (tf + denom);
        }
        score
    }

    /// Score one segment of a document using that segment's own term
    /// frequencies and length. Single-segment documents reuse the document
    /// term frequencies so their scores stay identical to the document-level
    /// layout; multi-segment documents recompute the segment's term counts
    /// from its authorized raw text/field name (or declared terms when no raw
    /// text is available), so a sibling segment never inherits another
    /// segment's matches.
    fn score_segment(
        &self,
        doc: &IndexedDoc,
        segment: &Bm25Segment,
        query_terms: &[String],
        stats: &ScoringStats,
    ) -> f64 {
        if query_terms.is_empty() {
            return 0.0;
        }
        if doc.segments.len() <= 1 {
            return self.score_terms(doc, query_terms, stats);
        }
        let counts = segment_term_counts(segment);
        let segment_len: usize = counts.values().map(|&count| count as usize).sum();
        if segment_len == 0 {
            return 0.0;
        }
        let avg_dl = stats.avg_dl;
        let k1 = self.params.k1;
        let b = self.params.b;
        let mut score = 0.0f64;
        for term in query_terms {
            let Some(&idf) = stats.idf.get(term) else {
                continue;
            };
            let tf = f64::from(counts.get(term).copied().unwrap_or(0));
            if tf == 0.0 {
                continue;
            }
            let denom = k1 * (1.0 - b + b * segment_len as f64 / avg_dl);
            score += idf * (tf * (k1 + 1.0)) / (tf + denom);
        }
        score
    }

    /// Scope-filtered BM25 search over the whole authorized corpus.
    ///
    /// # Authorization and cursor rules
    ///
    /// * Documents whose `scope_id` is not in `authorized_scopes` are
    ///   filtered **before** scoring: they are never scored, never counted in
    ///   [`Bm25SearchResult::total_hits`] and never returned.
    /// * Each candidate segment is scored with its own term frequencies and
    ///   length; a segment of a matched document that carries no query term
    ///   scores `0.0` and is not returned.
    /// * When `cursor_gen` is `Some(gen)` and `gen != self.generation`, the
    ///   search is rejected with
    ///   [`SearchRejection::StaleCursorRejected`] and no segment is scored or
    ///   returned — a stale cursor (e.g. issued before a
    ///   [`UpdateEvent::RevokedScope`]) can never leak post-revocation
    ///   segments.
    #[must_use]
    pub fn search(
        &self,
        authorized_scopes: &[&str],
        query: &str,
        cursor_gen: Option<u64>,
        limit: usize,
    ) -> SearchOutcome {
        if let Some(cursor_gen) = cursor_gen {
            if cursor_gen != self.generation {
                return SearchOutcome::Rejected(SearchRejection::StaleCursorRejected {
                    cursor_gen,
                    active_gen: self.generation,
                });
            }
        }
        let query_terms = tokenize(query);
        let mut scored: Vec<Bm25Hit> = Vec::new();
        if !query_terms.is_empty() {
            let stats = self.scoring_stats(authorized_scopes, &query_terms);
            let mut matched_docs: BTreeSet<DocKey> = BTreeSet::new();
            for term in &query_terms {
                if let Some(postings) = self.postings.get(term) {
                    for key in postings.keys() {
                        if let Some(doc) = self.docs.get(key) {
                            if authorized_scopes.contains(&doc.scope_id.as_str()) {
                                matched_docs.insert(key.clone());
                            }
                        }
                    }
                }
            }
            for key in matched_docs {
                let Some(doc) = self.docs.get(&key) else {
                    continue;
                };
                let mut seen_segments: BTreeSet<&str> = BTreeSet::new();
                for segment in &doc.segments {
                    if !seen_segments.insert(segment.segment_id.as_str()) {
                        continue;
                    }
                    let score = self.score_segment(doc, segment, &query_terms, &stats);
                    if score > 0.0 {
                        scored.push(Bm25Hit {
                            scope_id: doc.scope_id.clone(),
                            doc_id: doc.doc_id.clone(),
                            segment_id: segment.segment_id.clone(),
                            score,
                        });
                    }
                }
            }
        }
        // Deterministic ordering: score descending, then stable tie-break by
        // (scope_id, doc_id, segment_id) so equal scores never reorder.
        scored.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.scope_id.cmp(&b.scope_id))
                .then_with(|| a.doc_id.cmp(&b.doc_id))
                .then_with(|| a.segment_id.cmp(&b.segment_id))
        });
        let total_hits = scored.len();
        if limit < total_hits {
            scored.truncate(limit);
        }
        SearchOutcome::Result(Bm25SearchResult {
            generation: self.generation,
            hits: scored,
            total_hits,
            next_cursor_gen: self.generation,
        })
    }
}

/// Deterministic BM25 tokenizer: ASCII/code identifiers (full token plus
/// snake_case and camelCase parts), generic non-CJK Unicode word runs, CJK
/// unigrams/bigrams (Han including Extension A/B+ and Compatibility, Kana and
/// Hangul), and numeric literals. Shared by indexing and query so both sides
/// always agree.
///
/// Identifier runs are scanned on the *original* characters so camelCase
/// boundaries survive the lowercase fold: `retentionDays` emits the whole
/// run plus `retention` and `days`.
fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = tokenize_raw(text);
    tokens.sort();
    tokens.dedup();
    tokens
}

/// Tokenizer preserving raw occurrences (duplicates retained) so document
/// indexing can record true BM25 term frequencies.
fn tokenize_with_counts(text: &str) -> BTreeMap<String, u32> {
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for token in tokenize_raw(text) {
        *counts.entry(token).or_insert(0) += 1;
    }
    counts
}

/// Merge term-frequency maps: `extra` occurrences are added into `target`.
fn add_term_counts(target: &mut BTreeMap<String, u32>, extra: &BTreeMap<String, u32>) {
    for (term, &count) in extra {
        *target.entry(term.clone()).or_insert(0) += count;
    }
}

/// Term-frequency counts of one segment: tokenized from its authorized raw
/// text plus structured field name when raw text is present, or one
/// occurrence per declared term for metadata-only segments.
fn segment_term_counts(segment: &Bm25Segment) -> BTreeMap<String, u32> {
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    if let Some(raw_text) = segment.authorized_raw_text.as_deref() {
        add_term_counts(&mut counts, &tokenize_with_counts(raw_text));
        if let Some(field_name) = segment.field_name.as_deref() {
            add_term_counts(&mut counts, &tokenize_with_counts(field_name));
        }
    } else {
        for term in &segment.terms {
            *counts.entry(term.clone()).or_insert(0) += 1;
        }
    }
    counts
}

/// Whether `ch` belongs to a CJK/kana/hangul block that participates in
/// unigram+bigram sliding tokenization: Han ideographs (Unified, Extension
/// A, Extension B-F, Compatibility), Hiragana/Katakana, and Hangul syllables
/// and Jamo.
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

/// Whether `text` contains at least two characters (single-character ASCII
/// and Unicode word runs are dropped, matching the historical ASCII rule).
fn at_least_two_chars(text: &str) -> bool {
    text.chars().nth(1).is_some()
}

/// Emit tokens for `text` with duplicates preserved (no sort/dedup).
///
/// ASCII/code identifiers keep full + snake_case + camelCase tokens, generic
/// non-CJK Unicode alphanumeric words are lowercased and emitted as word
/// runs, contiguous CJK/kana/hangul runs emit unigrams and bigrams, and
/// ASCII digit runs emit numeric literals.
fn tokenize_raw(text: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut current_camel = String::new();
    let mut current_digits = String::new();
    let mut cjk_run: Vec<char> = Vec::new();

    let flush_ascii = |buf: &mut String, camel: &mut String, out: &mut Vec<String>| {
        if at_least_two_chars(buf.as_str()) {
            out.push(buf.clone());
            if buf.contains('_') {
                for part in buf.split('_') {
                    if at_least_two_chars(part) {
                        out.push(part.to_string());
                    }
                }
            }
            for part in camel_parts(camel) {
                if at_least_two_chars(part.as_str()) && !out.contains(&part) {
                    out.push(part);
                }
            }
        }
        buf.clear();
        camel.clear();
    };
    let flush_digits = |buf: &mut String, out: &mut Vec<String>| {
        if !buf.is_empty() {
            out.push(buf.clone());
            buf.clear();
        }
    };
    let flush_cjk = |run: &mut Vec<char>, out: &mut Vec<String>| {
        if run.is_empty() {
            return;
        }
        for ch in run.iter() {
            out.push(ch.to_string());
        }
        for window in run.windows(2) {
            out.push(window.iter().collect());
        }
        run.clear();
    };

    for ch in text.chars() {
        if is_cjk_char(ch) {
            flush_digits(&mut current_digits, &mut tokens);
            flush_ascii(&mut current, &mut current_camel, &mut tokens);
            cjk_run.push(ch);
        } else if is_unicode_word_char(ch) {
            flush_cjk(&mut cjk_run, &mut tokens);
            if ch.is_ascii_digit() {
                flush_ascii(&mut current, &mut current_camel, &mut tokens);
                current_digits.push(ch);
            } else {
                flush_digits(&mut current_digits, &mut tokens);
                for lowered in ch.to_lowercase() {
                    current.push(lowered);
                }
                current_camel.push(ch);
            }
        } else {
            flush_digits(&mut current_digits, &mut tokens);
            flush_ascii(&mut current, &mut current_camel, &mut tokens);
            flush_cjk(&mut cjk_run, &mut tokens);
        }
    }
    flush_digits(&mut current_digits, &mut tokens);
    flush_ascii(&mut current, &mut current_camel, &mut tokens);
    flush_cjk(&mut cjk_run, &mut tokens);

    tokens
}

/// camelCase sub-terms of an identifier run, recovered from the run's
/// *original* (mixed-case) characters: a boundary sits between a lowercase
/// or digit character and an uppercase character (`retentionDays` ->
/// `retention`, `days`) and between an uppercase run and a following
/// lowercase word (`HTTPServer` -> `http`, `server`). Parts shorter than
/// two characters are dropped by the caller.
fn camel_parts(original: &str) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut prev: Option<char> = None;
    let mut upper_run: usize = 0;
    for ch in original.chars() {
        if !is_unicode_word_char(ch) {
            break;
        }
        if ch == '_' {
            if !current.is_empty() {
                parts.push(std::mem::take(&mut current));
            }
            prev = None;
            upper_run = 0;
            continue;
        }
        if let Some(previous) = prev {
            if (previous.is_lowercase() || previous.is_ascii_digit()) && ch.is_uppercase() {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            } else if previous.is_uppercase() && ch.is_lowercase() && upper_run > 1 {
                let tail = current.pop();
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
                if let Some(c) = tail {
                    current.push(c);
                }
            }
        }
        for lowered in ch.to_lowercase() {
            current.push(lowered);
        }
        upper_run = if ch.is_uppercase() { upper_run + 1 } else { 0 };
        prev = Some(ch);
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

/// Build an [`IndexedDoc`] from an update event's document and segments.
///
/// When a segment carries fully authorized raw text, term frequencies are
/// re-derived from that text (plus its structured field name) so incremental
/// indexing preserves the same real `tf` counts as a fresh full build. For
/// metadata-only segments the declared term list is used with `tf = 1`.
fn doc_from(document: &Bm25Document, segments: &[Bm25Segment], indexed_day: u64) -> IndexedDoc {
    let mut term_freqs: BTreeMap<String, u32> = BTreeMap::new();
    for segment in segments {
        if let Some(raw_text) = segment.authorized_raw_text.as_deref() {
            add_term_counts(&mut term_freqs, &tokenize_with_counts(raw_text));
            if let Some(field_name) = segment.field_name.as_deref() {
                add_term_counts(&mut term_freqs, &tokenize_with_counts(field_name));
            }
        } else {
            for term in &segment.terms {
                *term_freqs.entry(term.clone()).or_insert(0) += 1;
            }
        }
    }
    let terms: BTreeSet<String> = term_freqs.keys().cloned().collect();
    IndexedDoc {
        doc_id: document.doc_id.clone(),
        scope_id: document.scope_id.clone(),
        revision: document.revision.clone(),
        indexed_day,
        rule_version: String::new(),
        segments: segments.to_vec(),
        terms,
        term_freqs,
    }
}

/// Generational, crash-safe store of [`Bm25Index`] generations.
///
/// Events are applied into a staging buffer and the switch to the next
/// generation is atomic. [`IndexGenerationStore::simulate_crash_at_switch`]
/// injects a power-loss at the switch: on restart the store falls back to the
/// last verified generation (revocations survive the fallback) and is marked
/// stale; [`IndexGenerationStore::rebuild_from_scratch`] then reproduces the
/// incrementally built index item-for-item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexGenerationStore {
    config: IndexConfig,
    verified: Option<Bm25Index>,
    staged: Option<Staged>,
    /// Set when a crash hit during a staging switch: the store serves the
    /// previous verified generation only after an explicit rebuild.
    stale: bool,
    crash_at_switch: bool,
}

impl IndexGenerationStore {
    /// Create an empty store; the first [`IndexGenerationStore::apply`]
    /// produces generation 1.
    #[must_use]
    pub fn new(config: IndexConfig) -> Self {
        Self {
            config,
            verified: None,
            staged: None,
            stale: false,
            crash_at_switch: false,
        }
    }

    /// The active (verified) generation, or `None` before the first commit.
    #[must_use]
    pub fn active(&self) -> Option<&Bm25Index> {
        self.verified.as_ref()
    }

    /// Current generation number (`0` before the first commit).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.verified.as_ref().map_or(0, |index| index.generation)
    }

    /// Whether a crash marked the store stale (a rebuild is required).
    #[must_use]
    pub const fn stale(&self) -> bool {
        self.stale
    }

    /// Whether the next commit was armed to crash at the staging switch.
    ///
    /// Only the store itself sets this (via
    /// [`IndexGenerationStore::simulate_crash_at_switch`]); it exists so
    /// consumers can verify the crash injection took effect.
    #[must_use]
    pub const fn crash_armed(&self) -> bool {
        self.crash_at_switch
    }

    /// Arm a simulated crash/power-loss at the next staging switch.
    pub fn simulate_crash_at_switch(&mut self) {
        self.crash_at_switch = true;
    }

    /// Apply a batch of events, building the next generation in the staging
    /// buffer and committing it atomically (`generation += 1`).
    ///
    /// When a crash was armed, the staged switch is abandoned: the store
    /// falls back to the previous verified generation (with revocations
    /// still applied), is marked [`IndexGenerationStore::stale`], and the
    /// staged buffer is discarded. An empty batch is a no-op
    /// ([`ApplyStatus::NoChange`]).
    pub fn apply(&mut self, events: &[UpdateEvent]) -> ApplyStatus {
        if events.is_empty() {
            return ApplyStatus::NoChange;
        }
        let base_gen = self.generation();
        let config = self.config.clone();
        let base = match &self.verified {
            Some(index) => index.clone(),
            None => Bm25Index::build(&[], config.clone()),
        };
        let staged = base.stage(base_gen + 1, events);
        if self.crash_at_switch {
            // Power loss during the staging switch: fall back cleanly to the
            // previous verified generation (re-assembled with that
            // generation's own config, so stats stay identical); revocations
            // survive the fallback.
            if let Some(fallback) = self.verified.clone() {
                let mut docs = fallback.docs.clone();
                docs.retain(|_, doc| !staged.revoked.contains(&doc.scope_id));
                self.verified = Some(Bm25Index::assemble(
                    fallback.generation,
                    docs,
                    fallback.config(),
                    fallback.current_day,
                ));
            }
            self.staged = None;
            self.stale = true;
            self.crash_at_switch = false;
            return ApplyStatus::NoChange;
        }
        self.verified = Some(Bm25Index::finish_staged(staged, config));
        self.staged = None;
        self.stale = false;
        self.crash_at_switch = false;
        ApplyStatus::Committed
    }

    /// Discard any staged buffer without committing (restart hygiene).
    pub fn discard_staged(&mut self) {
        self.staged = None;
        self.crash_at_switch = false;
    }

    /// Rebuild the active generation from the full document set of the last
    /// verified generation, reproducing it item-for-item (same `doc_id` set,
    /// same terms, same search results) — the recovery path after a
    /// crash-stale store, and the path taken when the incremental cache is
    /// disabled. The rebuilt generation carries the next generation number.
    #[must_use]
    pub fn rebuild_from_scratch(&self) -> Option<Bm25Index> {
        let active = self.verified.as_ref()?;
        Some(Bm25Index::assemble(
            active.generation + 1,
            active.docs.clone(),
            active.config(),
            active.current_day,
        ))
    }

    /// Reconcile a crash-stale store: rebuild from scratch and commit, so
    /// the store serves the reconciled generation again.
    pub fn reconcile_after_crash(&mut self) -> Option<Bm25Index> {
        let rebuilt = self.rebuild_from_scratch()?;
        self.verified = Some(rebuilt);
        self.stale = false;
        self.staged = None;
        self.crash_at_switch = false;
        self.verified.clone()
    }

    /// Number of events applied since the last commit (diagnostics for the
    /// staging buffer; `0` when nothing is staged).
    #[must_use]
    pub const fn staged_event_count(&self) -> usize {
        match self.staged.as_ref() {
            Some(staged) => staged.applied_count,
            None => 0,
        }
    }

    /// Document ids of the last verified generation, sorted.
    #[must_use]
    pub fn verified_doc_ids(&self) -> Vec<String> {
        self.verified
            .as_ref()
            .map(|index| index.doc_ids().into_iter().map(str::to_string).collect())
            .unwrap_or_default()
    }

    /// Whether any document of `scope_id` exists in the active generation.
    #[must_use]
    pub fn scope_present(&self, scope_id: &str) -> bool {
        self.verified
            .as_ref()
            .is_some_and(|index| index.docs.values().any(|doc| doc.scope_id == scope_id))
    }
}

impl Bm25Index {
    /// Stage a batch of events on top of this generation.
    fn stage(&self, gen: u64, events: &[UpdateEvent]) -> Staged {
        let mut docs = self.docs.clone();
        let mut rule_version = self.rule_version.clone();
        let mut revoked: BTreeSet<String> = BTreeSet::new();
        let mut applied_count = 0usize;
        let mut active_day = self.current_day;
        for event in events {
            applied_count += 1;
            match event {
                UpdateEvent::Added { document, segments }
                | UpdateEvent::Modified { document, segments } => {
                    let key = DocKey::new(document.scope_id.clone(), document.doc_id.clone());
                    docs.insert(key, doc_from(document, segments, active_day));
                }
                UpdateEvent::Removed { doc_id, scope_id } => {
                    docs.remove(&DocKey::new(scope_id.clone(), doc_id.clone()));
                }
                UpdateEvent::Renamed {
                    doc_id,
                    scope_id,
                    new_doc_id,
                    new_scope_id,
                    new_object_path,
                    new_revision,
                    new_raw_text,
                } => {
                    let old_key = DocKey::new(scope_id.clone(), doc_id.clone());
                    let indexed_day = docs.get(&old_key).map_or(active_day, |doc| doc.indexed_day);
                    docs.remove(&old_key);
                    let mut term_freqs = tokenize_with_counts(new_raw_text);
                    add_term_counts(&mut term_freqs, &tokenize_with_counts(new_object_path));
                    let terms: BTreeSet<String> = term_freqs.keys().cloned().collect();
                    docs.insert(
                        DocKey::new(new_scope_id.clone(), new_doc_id.clone()),
                        IndexedDoc {
                            doc_id: new_doc_id.clone(),
                            scope_id: new_scope_id.clone(),
                            revision: new_revision.clone(),
                            indexed_day,
                            rule_version: rule_version.clone(),
                            segments: vec![Bm25Segment {
                                segment_id: new_doc_id.clone(),
                                object_path: new_object_path.clone(),
                                field_name: None,
                                terms: terms.iter().cloned().collect(),
                                authorized_raw_text: Some(new_raw_text.clone()),
                            }],
                            terms,
                            term_freqs,
                        },
                    );
                }
                UpdateEvent::RevokedScope { scope_id } => {
                    docs.retain(|_, doc| doc.scope_id != *scope_id);
                    revoked.insert(scope_id.clone());
                }
                UpdateEvent::ExpiredRetention { current_day } => {
                    let retention = self.retention_days;
                    docs.retain(|_, doc| doc.indexed_day.saturating_add(retention) > *current_day);
                    active_day = active_day.max(*current_day);
                }
                UpdateEvent::RuleVersionChanged {
                    new_rule_version,
                    documents,
                } => {
                    let previous = std::mem::take(&mut docs);
                    rule_version = new_rule_version.clone();
                    for (document, segments) in documents {
                        let key = DocKey::new(document.scope_id.clone(), document.doc_id.clone());
                        let indexed_day =
                            previous.get(&key).map_or(active_day, |doc| doc.indexed_day);
                        docs.insert(key, doc_from(document, segments, indexed_day));
                    }
                }
            }
        }
        let total_terms: usize = docs.values().map(IndexedDoc::term_count).sum();
        Staged {
            next_gen: gen,
            docs,
            rule_version,
            retention_days: self.retention_days,
            params: self.params.clone(),
            total_terms,
            applied_count,
            revoked,
            current_day: active_day,
        }
    }

    /// Finish a staged generation (the atomic commit step).
    fn finish_staged(staged: Staged, config: IndexConfig) -> Self {
        let mut docs = staged.docs;
        let rule_version = staged.rule_version;
        for doc in docs.values_mut() {
            doc.rule_version = rule_version.clone();
        }
        let current_day = staged.current_day;
        Self::assemble(
            staged.next_gen,
            docs,
            IndexConfig {
                rule_version,
                retention_days: config.retention_days,
                params: config.params,
            },
            current_day,
        )
    }

    /// Rule version, retention days and BM25 tunables of this generation.
    fn config(&self) -> IndexConfig {
        IndexConfig {
            rule_version: self.rule_version.clone(),
            retention_days: self.retention_days,
            params: self.params.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diff_core::ContentRevision;

    fn rev(id: &str) -> ContentRevision {
        ContentRevision(format!("blake3:{id}"))
    }

    fn seg_input(
        segment_id: &str,
        scope: &str,
        path: &str,
        text: &str,
        field: &str,
    ) -> SegmentInput {
        SegmentInput {
            segment_id: segment_id.to_string(),
            scope_id: scope.to_string(),
            object_path: path.to_string(),
            revision: rev(segment_id),
            parser_version: "text/1".to_string(),
            source_text: text.to_string(),
            missing_ranges: vec![],
            byte_ranges: vec![(0, text.len())],
            line: Some(1),
            column: Some("1".to_string()),
            field_name: Some(field.to_string()),
        }
    }

    fn event_segment(segment_id: &str, path: &str, text: &str, field: &str) -> Vec<Bm25Segment> {
        vec![Bm25Segment {
            segment_id: segment_id.to_string(),
            object_path: path.to_string(),
            field_name: Some(field.to_string()),
            terms: tokenize(text),
            authorized_raw_text: Some(text.to_string()),
        }]
    }

    fn doc(doc_id: &str, scope: &str) -> Bm25Document {
        Bm25Document {
            doc_id: doc_id.to_string(),
            scope_id: scope.to_string(),
            revision: rev(doc_id),
        }
    }

    /// Tenant collisions on `doc_id` stay isolated across additions,
    /// replacements, renames, removals and scope-local IDF/scoring.
    #[test]
    fn tenants_are_isolated_in_docs_deletions_renames_and_idf() {
        let config = IndexConfig::new("rules/1", 90);
        let mut store = IndexGenerationStore::new(config);

        let doc_a = doc("doc-1", "tenant-a");
        let doc_b = doc("doc-1", "tenant-b");
        assert_eq!(
            store.apply(&[
                UpdateEvent::Added {
                    document: doc_a.clone(),
                    segments: event_segment(
                        "doc-1",
                        "a/policy.txt",
                        "retention_days 30",
                        "record",
                    ),
                },
                UpdateEvent::Added {
                    document: doc_b.clone(),
                    segments: event_segment(
                        "doc-1",
                        "b/policy.txt",
                        "retention_days quota quota",
                        "record",
                    ),
                },
            ]),
            ApplyStatus::Committed
        );

        let baseline = store
            .active()
            .expect("committed")
            .search(&["tenant-a"], "retention_days", None, 10)
            .into_result()
            .expect("search accepted")
            .hits
            .clone();
        assert_eq!(baseline.len(), 1);
        let baseline_score = baseline[0].score;
        assert!(baseline_score > 0.0);
        let b_baseline = store
            .active()
            .expect("committed")
            .search(&["tenant-b"], "retention_days", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(b_baseline.hits.len(), 1);
        assert_eq!(b_baseline.hits[0].scope_id, "tenant-b");

        // Renaming tenant-b's doc-1 must not touch tenant-a's doc-1.
        assert_eq!(
            store.apply(&[UpdateEvent::Renamed {
                doc_id: "doc-1".to_string(),
                scope_id: "tenant-b".to_string(),
                new_doc_id: "doc-renamed".to_string(),
                new_scope_id: "tenant-b".to_string(),
                new_object_path: "b/moved.txt".to_string(),
                new_revision: rev("b-moved"),
                new_raw_text: "retention_days 30".to_string(),
            }]),
            ApplyStatus::Committed
        );
        let after_rename = store.active().expect("committed");
        let a_after_rename = after_rename
            .search(&["tenant-a"], "retention_days", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(a_after_rename.hits.len(), 1);
        assert_eq!(a_after_rename.hits[0].scope_id, "tenant-a");
        assert_eq!(a_after_rename.hits[0].doc_id, "doc-1");
        assert_eq!(a_after_rename.hits[0].score, baseline_score);
        let b_after_rename = after_rename
            .search(&["tenant-b"], "retention_days", None, 10)
            .into_result()
            .expect("search accepted");
        assert!(b_after_rename
            .hits
            .iter()
            .any(|hit| hit.doc_id == "doc-renamed"));
        assert!(!b_after_rename.hits.iter().any(|hit| hit.doc_id == "doc-1"));

        // Tenant-b replaces doc-1 and adds many competing documents carrying
        // the query term; tenant-a's IDF and score must not move.
        let mut events = vec![UpdateEvent::Added {
            document: doc_b.clone(),
            segments: event_segment(
                "doc-1",
                "b/policy.txt",
                "retention_days retention_days retention_days",
                "record",
            ),
        }];
        for index in 2..=12 {
            let id = format!("doc-{index}");
            events.push(UpdateEvent::Added {
                document: doc(&id, "tenant-b"),
                segments: event_segment(
                    &id,
                    "b/extra.txt",
                    "retention_days retention_days quota",
                    "record",
                ),
            });
        }
        assert_eq!(store.apply(&events), ApplyStatus::Committed);
        let after_add = store.active().expect("committed");
        let a_after_add = after_add
            .search(&["tenant-a"], "retention_days", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(a_after_add.hits.len(), 1);
        assert_eq!(a_after_add.hits[0].scope_id, "tenant-a");
        assert_eq!(a_after_add.hits[0].doc_id, "doc-1");
        assert_eq!(
            a_after_add.hits[0].score, baseline_score,
            "tenant-b corpus changes must not alter tenant-a IDF or score"
        );

        // Removing tenant-b's doc-1 leaves tenant-a's doc-1 intact.
        assert_eq!(
            store.apply(&[UpdateEvent::Removed {
                doc_id: "doc-1".to_string(),
                scope_id: "tenant-b".to_string(),
            }]),
            ApplyStatus::Committed
        );
        let after_remove = store.active().expect("committed");
        let a_after_remove = after_remove
            .search(&["tenant-a"], "retention_days", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(a_after_remove.hits.len(), 1);
        assert_eq!(a_after_remove.hits[0].scope_id, "tenant-a");
        assert_eq!(a_after_remove.hits[0].doc_id, "doc-1");
        assert_eq!(a_after_remove.hits[0].score, baseline_score);
        let b_after_remove = after_remove
            .search(&["tenant-b"], "retention_days", None, 10)
            .into_result()
            .expect("search accepted");
        assert!(!b_after_remove.hits.iter().any(|hit| hit.doc_id == "doc-1"));
        assert_eq!(
            after_remove.bm25_score(&["tenant-b"], "doc-1", "doc-1", "retention_days"),
            0.0
        );
        assert!(after_remove.bm25_score(&["tenant-a"], "doc-1", "doc-1", "retention_days") > 0.0);
    }

    /// Genuine raw term frequency is preserved in `postings`, so a document
    /// repeating the query term outscores an equal-length document with one
    /// occurrence.
    #[test]
    fn repeated_terms_produce_higher_bm25_scores_than_single_occurrence() {
        let config = IndexConfig::new("rules/1", 90);
        let inputs = vec![
            seg_input(
                "doc-high-tf",
                "scope-a",
                "a/high.txt",
                "quota quota quota quota quota",
                "record",
            ),
            seg_input(
                "doc-low-tf",
                "scope-a",
                "a/low.txt",
                "quota filler filler filler filler",
                "record",
            ),
        ];
        let index = Bm25Index::build(&inputs, config);
        let hits = index
            .search(&["scope-a"], "quota", None, 10)
            .into_result()
            .expect("search accepted")
            .hits;
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].doc_id, "doc-high-tf");
        assert!(
            hits[0].score > hits[1].score,
            "higher real tf must outscore lower tf at equal document length"
        );
    }

    /// Retention uses the logical active day: a document added after day 29
    /// records `indexed_day = 29` and survives the day-30 expiry that removes
    /// day-0 documents; `RuleVersionChanged` preserves recorded days.
    #[test]
    fn retention_tracks_active_day_and_keeps_recent_docs() {
        let config = IndexConfig::new("rules/1", 30);
        let mut store = IndexGenerationStore::new(config);

        assert_eq!(
            store.apply(&[UpdateEvent::Added {
                document: doc("old-day0", "scope-a"),
                segments: event_segment("old-day0", "a/old.txt", "retention_days old", "record",),
            }]),
            ApplyStatus::Committed
        );
        // Advance to day 29 and add a new document in the same batch: the
        // day-0 document still survives (0 + 30 > 29) and the new document is
        // stamped with day 29.
        assert_eq!(
            store.apply(&[
                UpdateEvent::ExpiredRetention { current_day: 29 },
                UpdateEvent::Added {
                    document: doc("new-day29", "scope-a"),
                    segments: event_segment(
                        "new-day29",
                        "a/new.txt",
                        "retention_days new",
                        "record",
                    ),
                },
            ]),
            ApplyStatus::Committed
        );
        assert!(store
            .active()
            .expect("committed")
            .doc_ids()
            .contains(&"old-day0"));

        // Re-tokenizing under a new rule version preserves each surviving
        // document's recorded indexed_day.
        assert_eq!(
            store.apply(&[UpdateEvent::RuleVersionChanged {
                new_rule_version: "rules/2".to_string(),
                documents: vec![
                    (
                        doc("old-day0", "scope-a"),
                        event_segment("old-day0", "a/old.txt", "retention_days old", "record",),
                    ),
                    (
                        doc("new-day29", "scope-a"),
                        event_segment("new-day29", "a/new.txt", "retention_days new", "record",),
                    ),
                ],
            }]),
            ApplyStatus::Committed
        );

        // At day 30 the day-0 document expires (0 + 30 <= 30) while the
        // day-29 document survives (29 + 30 > 30).
        assert_eq!(
            store.apply(&[UpdateEvent::ExpiredRetention { current_day: 30 }]),
            ApplyStatus::Committed
        );
        let active = store.active().expect("committed");
        assert_eq!(active.rule_version(), "rules/2");
        let ids = active.doc_ids();
        assert!(!ids.contains(&"old-day0"), "day-0 doc must be expired");
        assert!(ids.contains(&"new-day29"), "day-29 doc must survive");
        let hits = active
            .search(&["scope-a"], "retention_days", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(hits.hits.len(), 1);
        assert_eq!(hits.hits[0].doc_id, "new-day29");
    }

    /// Two tenants sharing one `doc_id` stay isolated for scoped term views,
    /// search results and scores; an unrelated tenant's terms never leak.
    #[test]
    fn shared_doc_id_tenants_are_isolated_in_terms_search_and_scoring() {
        let config = IndexConfig::new("rules/1", 90);
        let mut store = IndexGenerationStore::new(config);
        let segment = |text: &str, path: &str| Bm25Segment {
            segment_id: "shared-seg".to_string(),
            object_path: path.to_string(),
            field_name: Some("record".to_string()),
            terms: tokenize(text),
            authorized_raw_text: Some(text.to_string()),
        };
        assert_eq!(
            store.apply(&[
                UpdateEvent::Added {
                    document: doc("shared.md", "tenant-a"),
                    segments: vec![segment("retention retention alpha", "a/shared.md")],
                },
                UpdateEvent::Added {
                    document: doc("shared.md", "tenant-b"),
                    segments: vec![segment("retention beta", "b/shared.md")],
                },
            ]),
            ApplyStatus::Committed
        );
        let index = store.active().expect("committed generation");

        let terms_a = index.doc_terms_in_scope("tenant-a", "shared.md");
        let terms_b = index.doc_terms_in_scope("tenant-b", "shared.md");
        assert!(terms_a.contains(&"alpha".to_string()));
        assert!(!terms_a.contains(&"beta".to_string()));
        assert!(terms_b.contains(&"beta".to_string()));
        assert!(!terms_b.contains(&"alpha".to_string()));
        assert!(index.doc_terms_in_scope("tenant-c", "shared.md").is_empty());
        assert_eq!(index.doc_terms("shared.md"), terms_a);

        // Searching tenant-b returns only tenant-b's shared.md and scores it
        // with tenant-b's content; tenant-a's `alpha` never leaks.
        let b_beta = index
            .search(&["tenant-b"], "beta", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(b_beta.hits.len(), 1);
        assert_eq!(b_beta.hits[0].scope_id, "tenant-b");
        assert_eq!(b_beta.hits[0].doc_id, "shared.md");
        assert_eq!(b_beta.total_hits, 1);
        assert!(b_beta.hits[0].score > 0.0);
        assert_eq!(
            index.bm25_score(&["tenant-b"], "shared.md", "shared-seg", "beta"),
            b_beta.hits[0].score
        );
        let b_alpha = index
            .search(&["tenant-b"], "alpha", None, 10)
            .into_result()
            .expect("search accepted");
        assert!(b_alpha.hits.is_empty());
        assert_eq!(b_alpha.total_hits, 0);
        assert_eq!(
            index.bm25_score(&["tenant-b"], "shared.md", "shared-seg", "alpha"),
            0.0
        );

        // Tenant-a's repetition of `retention` must not contaminate tenant-b's
        // score when only tenant-b is authorized, nor when both are.
        let score_a = index.bm25_score(&["tenant-a"], "shared.md", "shared-seg", "retention");
        let score_b = index.bm25_score(&["tenant-b"], "shared.md", "shared-seg", "retention");
        assert!(score_a > 0.0);
        assert!(score_b > 0.0);
        assert_ne!(
            score_a, score_b,
            "tenant-a repeats retention while tenant-b has one occurrence"
        );
        let both_score = index.bm25_score(
            &["tenant-a", "tenant-b"],
            "shared.md",
            "shared-seg",
            "retention",
        );
        assert!(both_score > 0.0);

        let both = index
            .search(&["tenant-a", "tenant-b"], "retention", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(both.total_hits, 2);
        assert_eq!(both.hits.len(), 2);
        assert!(both.hits.iter().any(|hit| hit.scope_id == "tenant-a"));
        assert!(both.hits.iter().any(|hit| hit.scope_id == "tenant-b"));
        let max_hit_score = both.hits.iter().map(|hit| hit.score).fold(0.0f64, f64::max);
        assert!((both_score - max_hit_score).abs() < 1e-12);
    }

    /// Multi-segment documents score each segment from its own term counts:
    /// unrelated sibling segments score 0.0 and are never returned as hits.
    #[test]
    fn multi_segment_documents_score_each_segment_independently() {
        let config = IndexConfig::new("rules/1", 90);
        let mut store = IndexGenerationStore::new(config);
        let segment = |id: &str, text: &str| Bm25Segment {
            segment_id: id.to_string(),
            object_path: "docs/multi.txt".to_string(),
            field_name: Some("record".to_string()),
            terms: tokenize(text),
            authorized_raw_text: Some(text.to_string()),
        };
        assert_eq!(
            store.apply(&[UpdateEvent::Added {
                document: doc("multi", "scope-a"),
                segments: vec![
                    segment("seg-high", "quota quota quota"),
                    segment("seg-low", "quota filler filler"),
                    segment("seg-none", "unrelated text"),
                ],
            }]),
            ApplyStatus::Committed
        );
        let index = store.active().expect("committed generation");

        let quota = index
            .search(&["scope-a"], "quota", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(quota.total_hits, 2);
        assert_eq!(quota.hits.len(), 2);
        let high = quota
            .hits
            .iter()
            .find(|hit| hit.segment_id == "seg-high")
            .expect("seg-high hit");
        let low = quota
            .hits
            .iter()
            .find(|hit| hit.segment_id == "seg-low")
            .expect("seg-low hit");
        assert!(
            high.score > low.score,
            "higher per-segment tf must outscore lower tf at equal segment length"
        );
        assert!(!quota.hits.iter().any(|hit| hit.segment_id == "seg-none"));
        assert_eq!(
            index.bm25_score(&["scope-a"], "multi", "seg-high", "quota"),
            high.score
        );
        assert_eq!(
            index.bm25_score(&["scope-a"], "multi", "seg-low", "quota"),
            low.score
        );
        assert_eq!(
            index.bm25_score(&["scope-a"], "multi", "seg-none", "quota"),
            0.0
        );
        assert_eq!(
            index.bm25_score(&["scope-a"], "multi", "missing-segment", "quota"),
            0.0
        );

        let unrelated = index
            .search(&["scope-a"], "unrelated", None, 10)
            .into_result()
            .expect("search accepted");
        assert_eq!(unrelated.hits.len(), 1);
        assert_eq!(unrelated.hits[0].segment_id, "seg-none");
    }

    /// Accented Latin, Cyrillic/Greek, extended CJK, kana and hangul terms
    /// tokenize and match end-to-end without dropping non-ASCII letters.
    #[test]
    fn unicode_cjk_kana_hangul_and_accented_terms_tokenize_and_search() {
        let accented = tokenize("café résumé Übung");
        assert!(accented.contains(&"café".to_string()));
        assert!(accented.contains(&"résumé".to_string()));
        assert!(accented.contains(&"übung".to_string()));
        assert!(tokenize("CAFÉ").contains(&"café".to_string()));
        let cyrillic_greek = tokenize("Проверка Δοκιμή");
        assert!(cyrillic_greek.contains(&"проверка".to_string()));
        assert!(cyrillic_greek.contains(&"δοκιμή".to_string()));

        let kana = tokenize("データ検証");
        assert!(kana.contains(&"デ".to_string()));
        assert!(kana.contains(&"デー".to_string()));
        assert!(kana.contains(&"検証".to_string()));
        let hangul = tokenize("검증");
        assert!(hangul.contains(&"검".to_string()));
        assert!(hangul.contains(&"검증".to_string()));
        let ext_a = tokenize("㐀测试");
        assert!(ext_a.contains(&"㐀".to_string()));
        assert!(ext_a.contains(&"㐀测".to_string()));
        assert!(ext_a.contains(&"测试".to_string()));
        assert!(tokenize("豈").contains(&"豈".to_string()));
        let ext_b = tokenize("𠀀𠀁");
        assert!(ext_b.contains(&"𠀀𠀁".to_string()));
        assert!(ext_b.contains(&"𠀀".to_string()));

        let config = IndexConfig::new("rules/1", 90);
        let inputs = vec![
            seg_input(
                "seg-latin",
                "scope-a",
                "docs/latin.txt",
                "café résumé",
                "note",
            ),
            seg_input("seg-kana", "scope-a", "docs/jp.txt", "データ検証", "note"),
            seg_input("seg-hangul", "scope-a", "docs/kr.txt", "검증", "note"),
            seg_input("seg-exta", "scope-a", "docs/exta.txt", "㐀测试", "note"),
        ];
        let index = Bm25Index::build(&inputs, config);
        for (query, expected) in [
            ("CAFÉ", "seg-latin"),
            ("RÉSUMÉ", "seg-latin"),
            ("データ", "seg-kana"),
            ("検証", "seg-kana"),
            ("검증", "seg-hangul"),
            ("㐀测", "seg-exta"),
            ("测试", "seg-exta"),
        ] {
            let hits = index
                .search(&["scope-a"], query, None, 10)
                .into_result()
                .expect("search accepted");
            assert!(
                hits.hits.iter().any(|hit| hit.segment_id == expected),
                "query {query:?} must match {expected}"
            );
        }
        let unrelated = index
            .search(&["scope-a"], "テスト", None, 10)
            .into_result()
            .expect("search accepted");
        assert!(unrelated.hits.is_empty());
    }
}
