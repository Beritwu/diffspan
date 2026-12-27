//! Scope-protected searchable segment extraction and change-event indexing.
//!
//! This module turns parsed comparison results into two durable, privacy-first
//! artifacts:
//!
//! * [`SearchableSegment`] records — one per located fragment — carry the exact
//!   byte range they were extracted from plus derived search terms. The raw
//!   fragment text ([`SearchableSegment::authorized_raw_text`]) is populated
//!   **only** when the fragment's scope and object path are explicitly
//!   authorized *and* the byte range is complete; unauthorized or gapped
//!   entries always hold `None` so a query result can never leak text it was
//!   not allowed to carry. Authorized text is additionally stripped of
//!   secret-shaped key/value assignments before raw text and derived terms are
//!   exposed.
//! * [`ChangeEventIndex`] deduplicates change events by event id (a replay of
//!   an already-indexed id is rejected) and answers direction-aware queries:
//!   a forward `30 -> 90` transition never matches a reverse `90 -> 30` query.
//!
//! Out-of-scope entries are excluded completely from [`extract_searchable_segments`]
//! results so that even [`SegmentQueryResult::authorized_total_count`] reveals
//! zero information about out-of-scope content.
//!
//! Byte positions are zero-based and half-open (`[byte_start, byte_end)`) into
//! the fragment source buffer, matching the `diff-core` position convention.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `source_kind` recorded for terms that are copied verbatim from the source
/// object (the raw text itself or a field name).
const SOURCE_KIND_SOURCE: &str = "source";

/// `source_kind` recorded for terms the index derived itself (identifier or
/// CJK fragment tokens).
const SOURCE_KIND_DERIVED: &str = "derived";

/// One extracted searchable fragment with its location and origin terms.
///
/// # Scope protection
///
/// A [`SearchableSegment`] never carries raw text unless the whole segment is
/// authorized: [`authorized_raw_text`](SearchableSegment::authorized_raw_text)
/// is `Some` only when the segment scope is authorized, its object path is
/// authorized, and the byte range is complete (`missing_piece_gap = false`).
/// In every other case the field is `None`, and location metadata alone is
/// never sensitive enough to suppress the record itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchableSegment {
    /// Stable identifier of this searchable fragment.
    pub segment_id: String,
    /// Identifier of the scope (authorization boundary) the fragment belongs to.
    pub scope_id: String,
    /// Object path the fragment was extracted from.
    pub object_path: String,
    /// Content revision of the fragment source buffer.
    pub revision: diff_core::ContentRevision,
    /// Version of the parser that produced the fragment.
    pub parser_version: String,
    /// Where the fragment sits inside its source buffer.
    pub location: SegmentLocation,
    /// Exact UTF-8 text of `location.byte_start..location.byte_end`, or `None`
    /// when the segment is not fully authorized or its byte range is gapped.
    /// Authorized text has secret-shaped key/value assignments rewritten to
    /// `[REDACTED_SECRET]`.
    pub authorized_raw_text: Option<String>,
    /// Derived search terms paired with their origin: `(term, source_kind)`.
    /// `source_kind` is `"source"` for tokens copied verbatim from the object
    /// (raw text, field name) and `"derived"` for tokens the index produced
    /// (identifier words, CJK fragments), so exact source text is never
    /// confused with derived tokens.
    pub derived_terms: Vec<(String, String)>,
    /// `true` when one or more byte ranges of this fragment are missing.
    pub missing_piece_gap: bool,
}

/// Byte/line location of a searchable segment inside its source buffer.
///
/// `byte_start..byte_end` is zero-based and half-open; display line numbers are
/// 1-based; columns are decimal strings, matching the `diff-core` convention
/// of keeping positions machine-friendly and display values textual.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentLocation {
    /// First byte offset of the fragment, inclusive, zero-based.
    pub byte_start: usize,
    /// Byte offset just past the last byte, exclusive.
    pub byte_end: usize,
    /// 1-based display line the fragment starts on, when known.
    pub line: Option<u32>,
    /// 1-based decimal column the fragment starts on, when known.
    pub column: Option<String>,
    /// Structured field name the fragment belongs to, when known.
    pub field_name: Option<String>,
}

/// Result of a scope-protected searchable segment query.
///
/// Out-of-scope entries are excluded entirely: [`segments`] and
/// [`authorized_total_count`] both reveal nothing about content outside the
/// authorized scope list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentQueryResult {
    /// Extracted segments, in the relative order of the input entries.
    pub segments: Vec<SearchableSegment>,
    /// Number of segments that are fully authorized (raw text carried).
    /// Out-of-scope entries never increment this count.
    pub authorized_total_count: usize,
}

/// One raw entry handed to [`extract_searchable_segments`].
///
/// The entry is the product of a parse: a scope, an object path, the fragment
/// source buffer it was located in, and the located byte ranges. Missing byte
/// ranges are declared up front in [`missing_ranges`](SegmentInput::missing_ranges).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentInput {
    /// Stable identifier of the raw entry.
    pub segment_id: String,
    /// Authorization scope the entry belongs to (e.g. a tenant or dataset id).
    pub scope_id: String,
    /// Object path inside the scope.
    pub object_path: String,
    /// Content revision of the fragment source buffer.
    pub revision: diff_core::ContentRevision,
    /// Version of the parser that produced the entry.
    pub parser_version: String,
    /// Full fragment source buffer that byte ranges index into.
    pub source_text: String,
    /// Byte ranges that are known-missing inside the source buffer; a fragment
    /// with any missing range never fabricates raw text.
    pub missing_ranges: Vec<(usize, usize)>,
    /// Located complete (start, end) byte ranges of the fragment.
    pub byte_ranges: Vec<(usize, usize)>,
    /// 1-based display line the fragment starts on, when known.
    pub line: Option<u32>,
    /// 1-based decimal column the fragment starts on, when known.
    pub column: Option<String>,
    /// Structured field name the fragment belongs to, when known.
    pub field_name: Option<String>,
}

/// Extract searchable segments, honoring the authorization scope list.
///
/// # Scope and gap rules
///
/// * An entry is *in scope* only when its [`scope_id`](SegmentInput::scope_id)
///   is present in `authorized_scopes`. Out-of-scope entries are **excluded
///   completely**: they appear in neither [`SegmentQueryResult::segments`] nor
///   [`SegmentQueryResult::authorized_total_count`].
/// * In-scope entries whose `object_path` is unauthorized (inside a sensitive
///   `secret/` or `.ssh/` tree, or carrying a secret-shaped file name such as
///   `.env`, `*.pem`, `*.key`, `id_rsa`, or `.npmrc`) are recorded with
///   location metadata only and `authorized_raw_text = None`; they never
///   increment `authorized_total_count`.
/// * A gapped fragment (`missing_ranges` non-empty, or a declared byte range
///   that is not a well-formed sub-range of the source buffer) gets
///   `missing_piece_gap = true` and `authorized_raw_text = None`; byte-exact
///   text is never fabricated for gapped fragments.
/// * Otherwise `authorized_raw_text` is the UTF-8 concatenation of the
///   declared byte ranges, in ascending `[start, end)` order, with
///   secret-shaped key/value assignments rewritten to `[REDACTED_SECRET]`.
///
/// # Derived terms
///
/// [`SearchableSegment::derived_terms`] separates exact source text from
/// derived tokens via the second tuple element (`"source"` vs `"derived"`):
/// ASCII identifier words from the raw text and CJK fragment runs are
/// `"derived"` terms; the field name is a `"source"` term.
///
/// # Examples
///
/// ```
/// use diff_sdk::searchable_segments::{
///     extract_searchable_segments, SegmentInput,
/// };
///
/// let input = SegmentInput {
///     segment_id: "seg-1".to_string(),
///     scope_id: "scope-a".to_string(),
///     object_path: "records/policy.txt".to_string(),
///     revision: diff_core::ContentRevision("blake3:demo".to_string()),
///     parser_version: "text/1".to_string(),
///     source_text: "retention_days".to_string(),
///     missing_ranges: vec![],
///     byte_ranges: vec![(0, 14)],
///     line: Some(1),
///     column: Some("1".to_string()),
///     field_name: Some("retention_days".to_string()),
/// };
/// let result = extract_searchable_segments(&["scope-a"], &[input]);
/// assert_eq!(result.authorized_total_count, 1);
/// assert_eq!(
///     result.segments[0].authorized_raw_text.as_deref(),
///     Some("retention_days")
/// );
/// ```
pub fn extract_searchable_segments(
    authorized_scopes: &[&str],
    entries: &[SegmentInput],
) -> SegmentQueryResult {
    let mut segments = Vec::new();
    let mut authorized_total_count = 0usize;
    for entry in entries {
        let Some(object_auth) = object_authorization(entry, authorized_scopes) else {
            continue; // Out of scope: excluded completely, count revealed too.
        };
        let declared_gap = !entry.missing_ranges.is_empty();
        let structural_gap = has_structural_gap(entry);
        let expected_complete = object_auth && !declared_gap && !structural_gap;
        let authorized_raw_text = if expected_complete {
            assemble_byte_ranges(entry).map(|raw| crate::change_facts::redact_secrets_in_text(&raw))
        } else {
            None
        };
        // A range that indexes valid bounds but splits a UTF-8 character is a
        // gap too: raw text is never fabricated, only reported as missing.
        let missing_piece_gap =
            declared_gap || structural_gap || (expected_complete && authorized_raw_text.is_none());
        if authorized_raw_text.is_some() {
            authorized_total_count += 1;
        }
        segments.push(SearchableSegment {
            segment_id: entry.segment_id.clone(),
            scope_id: entry.scope_id.clone(),
            object_path: entry.object_path.clone(),
            revision: entry.revision.clone(),
            parser_version: entry.parser_version.clone(),
            location: segment_location(entry),
            derived_terms: derive_terms(entry, authorized_raw_text.as_deref()),
            authorized_raw_text,
            missing_piece_gap,
        });
    }
    SegmentQueryResult {
        segments,
        authorized_total_count,
    }
}

/// Resolve whether the object of `entry` is authorized.
///
/// Returns `None` when the entry is out of scope (the scope is not in
/// `authorized_scopes`), `Some(true)` when the object is fully authorized, and
/// `Some(false)` when the scope is authorized but the object path falls inside
/// an unauthorized sub-tree.
fn object_authorization(entry: &SegmentInput, authorized_scopes: &[&str]) -> Option<bool> {
    if !authorized_scopes.contains(&entry.scope_id.as_str()) {
        return None;
    }
    let Some(segments) = normalized_path_segments(&entry.object_path) else {
        // A path that traverses above its own root can never be authorized.
        return Some(false);
    };
    // Sensitive trees (`secret/`, `.ssh/`) and secret-shaped file names are
    // never part of an authorized object: an object inside them is recorded
    // with location metadata only, even when reached through `.`/`..`
    // components or `\` separators.
    if segments
        .iter()
        .any(|segment| is_sensitive_path_segment(segment))
    {
        return Some(false);
    }
    Some(true)
}

/// Whether one normalized path segment names a sensitive tree or secret file.
fn is_sensitive_path_segment(segment: &str) -> bool {
    if segment.eq_ignore_ascii_case("secret") || segment.eq_ignore_ascii_case(".ssh") {
        return true;
    }
    let lower = segment.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    matches!(lower.as_str(), ".npmrc" | ".netrc")
        || lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower == "id_rsa"
        || lower.starts_with("id_rsa.")
        || lower == "id_ed25519"
        || lower.starts_with("id_ed25519.")
        || lower.starts_with("id_dsa")
        || lower.starts_with("id_ecdsa")
}

/// Lexically normalize a relative object path into its meaningful segments.
///
/// Both `/` and `\` are accepted as separators. Empty and `.` segments are
/// skipped, and `..` pops the preceding segment. Returns `None` when a `..`
/// component would escape above the path root.
fn normalized_path_segments(path: &str) -> Option<Vec<&str>> {
    let mut segments = Vec::new();
    for segment in path.split(['/', '\\']) {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            other => segments.push(other),
        }
    }
    Some(segments)
}

/// Whether any declared byte range is structurally malformed: inverted
/// (`start > end`) or extending past the end of the source buffer.
fn has_structural_gap(entry: &SegmentInput) -> bool {
    entry
        .byte_ranges
        .iter()
        .any(|&(start, end)| start > end || end > entry.source_text.len())
}

/// Byte range recorded in the segment location: the union span of all declared
/// ranges (empty fragment when there are none), so callers can verify the
/// reconstructed text against one contiguous slice.
fn segment_location(entry: &SegmentInput) -> SegmentLocation {
    let (byte_start, byte_end) = entry
        .byte_ranges
        .iter()
        .fold((usize::MAX, 0usize), |(start, end), &(s, e)| {
            (start.min(s), end.max(e))
        });
    let (byte_start, byte_end) = if entry.byte_ranges.is_empty() {
        (0, 0)
    } else {
        (byte_start, byte_end)
    };
    SegmentLocation {
        byte_start,
        byte_end,
        line: entry.line,
        column: entry.column.clone(),
        field_name: entry.field_name.clone(),
    }
}

/// Exact UTF-8 text of the declared byte ranges, concatenated in ascending
/// start order, or `None` when a range does not land on UTF-8 character
/// boundaries. Bounds themselves are validated by [`has_structural_gap`].
fn assemble_byte_ranges(entry: &SegmentInput) -> Option<String> {
    let bytes = entry.source_text.as_bytes();
    let mut ordered: Vec<&(usize, usize)> = entry.byte_ranges.iter().collect();
    ordered.sort_by_key(|&&(start, _)| start);
    let mut text = String::new();
    for &(start, end) in ordered {
        let slice = bytes.get(start..end)?;
        text.push_str(std::str::from_utf8(slice).ok()?);
    }
    Some(text)
}

/// Derived search terms for a fragment, each paired with its origin kind.
///
/// Exact source text is kept apart from derived tokens: the field name is a
/// `"source"` term, while identifier words and CJK fragment runs read strictly
/// from authorized raw text are `"derived"` terms. Unauthorized or missing
/// fragments never emit derived terms from unreadable raw text.
fn derive_terms(entry: &SegmentInput, authorized_raw_text: Option<&str>) -> Vec<(String, String)> {
    let mut terms: Vec<(String, String)> = Vec::new();
    let mut push = |term: &str, kind: &'static str| {
        if !term.is_empty()
            && !terms
                .iter()
                .any(|(existing, existing_kind)| existing == term && existing_kind == kind)
        {
            terms.push((term.to_string(), kind.to_string()));
        }
    };
    if let Some(field_name) = &entry.field_name {
        push(field_name, SOURCE_KIND_SOURCE);
    }
    if let Some(text) = authorized_raw_text {
        for token in ascii_tokens(text) {
            push(&token, SOURCE_KIND_DERIVED);
        }
        for run in cjk_runs(text) {
            push(&run, SOURCE_KIND_DERIVED);
        }
    }
    terms
}

/// ASCII identifier tokens (letters, digits, and `_`, plus snake_case parts).
fn ascii_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let flush = |buf: &mut String, out: &mut Vec<String>| {
        if buf.len() >= 2 {
            out.push(buf.clone());
            if buf.contains('_') {
                for part in buf.split('_') {
                    if part.len() >= 2 {
                        out.push(part.to_string());
                    }
                }
            }
        }
        buf.clear();
    };
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch.to_ascii_lowercase());
        } else {
            flush(&mut current, &mut tokens);
        }
    }
    flush(&mut current, &mut tokens);
    tokens
}

/// Contiguous CJK (U+4E00..=U+9FFF) runs plus 2..=4-character CJK sub-terms.
fn cjk_runs(text: &str) -> Vec<String> {
    let mut runs = Vec::new();
    let mut current: Vec<char> = Vec::new();
    let emit_run = |chars: &mut Vec<char>, out: &mut Vec<String>| {
        if chars.is_empty() {
            return;
        }
        let full: String = chars.iter().collect();
        out.push(full);
        for width in [2usize, 3, 4] {
            if chars.len() > width {
                for window in chars.windows(width) {
                    out.push(window.iter().collect());
                }
            }
        }
        chars.clear();
    };
    for ch in text.chars() {
        if ('\u{4E00}'..='\u{9FFF}').contains(&ch) {
            current.push(ch);
        } else {
            emit_run(&mut current, &mut runs);
        }
    }
    emit_run(&mut current, &mut runs);
    runs
}

/// Kind of a change recorded by the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeEventKind {
    /// Object appeared in the right revision.
    Added,
    /// Object content changed between revisions.
    Modified,
    /// Object disappeared from the right revision.
    Removed,
    /// Object moved (renamed / relocated) between revisions.
    Moved,
}

/// One indexed change event with full provenance and gap bookkeeping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedChangeEvent {
    /// Globally unique event id; replays of an id are rejected by
    /// [`ChangeEventIndex::ingest`].
    pub event_id: String,
    /// Identifier of the source object the event refers to.
    pub source_object_id: String,
    /// Logical path of the object within its source.
    pub logical_path: String,
    /// Revision before the change, when known.
    pub before_rev: Option<diff_core::ContentRevision>,
    /// Revision after the change, when known.
    pub after_rev: Option<diff_core::ContentRevision>,
    /// Text or reference of the value before the change, when retained.
    pub before_value_or_ref: Option<String>,
    /// Text or reference of the value after the change, when retained.
    pub after_value_or_ref: Option<String>,
    /// What kind of change this event records.
    pub kind: ChangeEventKind,
    /// Basis on which event time is judged (e.g. `"commit"`, `"ingest"`).
    pub time_basis: String,
    /// Search terms associated with the event.
    pub related_terms: Vec<String>,
    /// Version of the rule set that produced the event.
    pub rule_version: String,
    /// Equivalence key shared by events that express the same rule change,
    /// used by [`EventQuery::rule_equivalence_key`] matches.
    pub rule_equivalence_key: String,
    /// Review status of the event (e.g. `"pending"`, `"approved"`).
    pub review_status: String,
    /// Explicit human-readable descriptions of known gaps.
    pub gaps: Vec<String>,
    /// `true` when the original before-value object has been superseded and
    /// is no longer available; queries then strip old unavailable text while
    /// still returning surviving authorized references.
    pub superseded_missing_original: bool,
}

/// Filters and direction constraints for [`ChangeEventIndex::query`].
///
/// All fields are optional and combined with AND. `before_value` /
/// `after_value` are matched against the *effective* values the event exposes
/// to a query (see [`ChangeEventIndex::query`]): when the original before-value
/// was superseded (`superseded_missing_original = true`), matching on the old
/// value fails instead of leaking unavailable text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventQuery {
    /// Only events whose `source_object_id` equals this value.
    pub source_object_id: Option<String>,
    /// Only events whose logical path ends with this file name (basename).
    pub file_name: Option<String>,
    /// Only events whose before value equals this value.
    pub before_value: Option<String>,
    /// Only events whose after value equals this value.
    ///
    /// Direction matters: a forward event (`30 -> 90`) matches
    /// `before_value = "30", after_value = "90"` but never
    /// `before_value = "90", after_value = "30"`.
    pub after_value: Option<String>,
    /// Only events whose `kind` equals this value.
    pub kind: Option<ChangeEventKind>,
    /// Only events whose rule equivalence key equals this value.
    pub rule_equivalence_key: Option<String>,
}

/// Deduplicating, direction-aware index of change events.
///
/// Events are stored keyed by `event_id` in a [`BTreeMap`], so ingestion is
/// idempotent per id and [`ChangeEventIndex::query`] returns matches in
/// deterministic `event_id` order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEventIndex {
    events: BTreeMap<String, IndexedChangeEvent>,
}

impl ChangeEventIndex {
    /// Create an empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest one event. Returns `true` when the event was recorded and
    /// `false` when an event with the same `event_id` was already indexed
    /// (a replay is rejected and the stored event is left untouched).
    pub fn ingest(&mut self, event: IndexedChangeEvent) -> bool {
        if self.events.contains_key(&event.event_id) {
            return false;
        }
        self.events.insert(event.event_id.clone(), event);
        true
    }

    /// Number of events currently indexed (deduplicated by `event_id`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Whether no event is indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Query indexed events, returning matches in deterministic `event_id`
    /// order.
    ///
    /// Direction, source-object identity, file name and rule equivalence are
    /// matched exactly (all provided filters apply). Events whose before-value
    /// original was superseded (`superseded_missing_original = true`) expose
    /// `before_value_or_ref = None` to the query: old unavailable text is
    /// stripped while surviving authorized references and the explicit
    /// `gaps` list are still returned.
    #[must_use]
    pub fn query(&self, query_opts: &EventQuery) -> Vec<IndexedChangeEvent> {
        self.events
            .values()
            .filter(|event| event_matches(event, query_opts))
            .map(|event| {
                let mut returned = event.clone();
                if returned.superseded_missing_original {
                    returned.before_value_or_ref = None;
                }
                returned
            })
            .collect()
    }
}

/// Whether one event satisfies every provided query filter.
fn event_matches(event: &IndexedChangeEvent, query_opts: &EventQuery) -> bool {
    if let Some(source_object_id) = &query_opts.source_object_id {
        if &event.source_object_id != source_object_id {
            return false;
        }
    }
    if let Some(file_name) = &query_opts.file_name {
        if base_name(&event.logical_path) != *file_name {
            return false;
        }
    }
    if let Some(kind) = query_opts.kind {
        if event.kind != kind {
            return false;
        }
    }
    if let Some(key) = &query_opts.rule_equivalence_key {
        if &event.rule_equivalence_key != key {
            return false;
        }
    }
    if let Some(before_value) = &query_opts.before_value {
        if !event.superseded_missing_original {
            match &event.before_value_or_ref {
                Some(value) if value == before_value => {}
                _ => return false,
            }
        } else {
            // The old original is lost: old unavailable text is stripped and
            // must never match, even if a caller still holds the old value.
            return false;
        }
    }
    if let Some(after_value) = &query_opts.after_value {
        match &event.after_value_or_ref {
            Some(value) if value == after_value => {}
            _ => return false,
        }
    }
    true
}

/// Basename of a logical path (`""` when the path has no file component).
fn base_name(path: &str) -> &str {
    match path.rfind('/') {
        Some(index) => &path[index + 1..],
        None => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(id: &str, path: &str, text: &str) -> SegmentInput {
        SegmentInput {
            segment_id: id.to_string(),
            scope_id: "scope-a".to_string(),
            object_path: path.to_string(),
            revision: diff_core::ContentRevision(format!("blake3:{id}")),
            parser_version: "text/1".to_string(),
            source_text: text.to_string(),
            missing_ranges: vec![],
            byte_ranges: vec![(0, text.len())],
            line: Some(1),
            column: Some("1".to_string()),
            field_name: Some("field".to_string()),
        }
    }

    fn lost_event(id: &str) -> IndexedChangeEvent {
        IndexedChangeEvent {
            event_id: id.to_string(),
            source_object_id: "obj-1".to_string(),
            logical_path: "policy/retention.txt".to_string(),
            before_rev: None,
            after_rev: Some(diff_core::ContentRevision("blake3:after".to_string())),
            before_value_or_ref: Some("old-secret".to_string()),
            after_value_or_ref: Some("new-value".to_string()),
            kind: ChangeEventKind::Modified,
            time_basis: "ingest".to_string(),
            related_terms: vec!["retention".to_string()],
            rule_version: "rules/1".to_string(),
            rule_equivalence_key: "key".to_string(),
            review_status: "pending".to_string(),
            gaps: vec!["original-before-object-superseded".to_string()],
            superseded_missing_original: true,
        }
    }

    #[test]
    fn query_redacts_before_value_when_original_was_superseded() {
        let mut index = ChangeEventIndex::new();
        assert!(index.ingest(lost_event("evt-lost")));

        let returned = index.query(&EventQuery::default());
        assert_eq!(returned.len(), 1);
        assert!(returned[0].before_value_or_ref.is_none());
        assert_eq!(returned[0].after_value_or_ref.as_deref(), Some("new-value"));
        assert_eq!(
            returned[0].gaps,
            vec!["original-before-object-superseded".to_string()]
        );
    }

    #[test]
    fn secret_tree_paths_with_traversal_or_windows_separators_are_unauthorized() {
        let paths = [
            "./secret/a.txt",
            "../secret/a.txt",
            "public/../secret/a.txt",
            "secret\\a.txt",
        ];
        let entries: Vec<SegmentInput> = paths
            .iter()
            .enumerate()
            .map(|(idx, path)| input(&format!("seg-{idx}"), path, "LEAK"))
            .collect();

        let result = extract_searchable_segments(&["scope-a"], &entries);

        assert_eq!(result.segments.len(), paths.len());
        assert_eq!(result.authorized_total_count, 0);
        for segment in &result.segments {
            assert!(segment.authorized_raw_text.is_none());
            assert!(segment.derived_terms.iter().all(|(term, _)| term != "leak"));
        }
    }

    #[test]
    fn secret_file_patterns_and_hidden_key_paths_are_unauthorized() {
        let blocked_paths = [
            ".env",
            ".env.local",
            "config/.env.production",
            "certs/dev.pem",
            "keys/app.key",
            "store/cert.p12",
            "store/cert.pfx",
            "ssh/id_rsa",
            "ssh/id_rsa.pub",
            "ssh/id_ed25519",
            "ssh/id_ed25519.pub",
            "home/id_dsa",
            "home/id_ecdsa",
            "home/.npmrc",
            "home/.netrc",
            "sub/secret/x.txt",
            "home/.ssh/config",
        ];
        let entries: Vec<SegmentInput> = blocked_paths
            .iter()
            .enumerate()
            .map(|(idx, path)| input(&format!("blocked-{idx}"), path, "TOP_SECRET_VALUE"))
            .collect();

        let result = extract_searchable_segments(&["scope-a"], &entries);

        assert_eq!(result.segments.len(), blocked_paths.len());
        assert_eq!(result.authorized_total_count, 0);
        for segment in &result.segments {
            assert!(
                segment.authorized_raw_text.is_none(),
                "{} must be unauthorized",
                segment.object_path
            );
            assert!(
                segment.derived_terms.iter().all(|(term, _)| {
                    term != "top_secret_value" && term != "top" && term != "secret_value"
                }),
                "{} leaked derived terms",
                segment.object_path
            );
        }

        let allowed_paths = [
            "docs/ok.txt",
            "policy/retention.txt",
            "records/notes.txt",
            "keys/readme.md",
        ];
        let allowed_entries: Vec<SegmentInput> = allowed_paths
            .iter()
            .enumerate()
            .map(|(idx, path)| input(&format!("allowed-{idx}"), path, "PUBLIC"))
            .collect();
        let allowed = extract_searchable_segments(&["scope-a"], &allowed_entries);
        assert_eq!(allowed.authorized_total_count, allowed_paths.len());
        for segment in &allowed.segments {
            assert_eq!(segment.authorized_raw_text.as_deref(), Some("PUBLIC"));
        }
    }

    #[test]
    fn authorized_json_secrets_are_redacted_from_raw_text_and_derived_terms() {
        let text = r#"{"password": "super_secret_val", "api_key": "sk_live_abc", "name": "alice"}"#;
        let entries = vec![
            input("seg-json", "records/config.json", text),
            input("seg-cjk", "records/note.txt", "保留期限 retention_days"),
        ];
        let result = extract_searchable_segments(&["scope-a"], &entries);

        assert_eq!(result.authorized_total_count, 2);

        let json_seg = &result.segments[0];
        let raw = json_seg
            .authorized_raw_text
            .as_deref()
            .expect("authorized JSON text");
        assert!(raw.contains("[REDACTED_SECRET]"));
        assert!(raw.contains(r#""name": "alice""#));
        assert!(!raw.contains("super_secret_val"));
        assert!(!raw.contains("sk_live_abc"));
        for forbidden in ["super_secret_val", "sk_live_abc", "super_secret", "sk_live"] {
            assert!(
                json_seg
                    .derived_terms
                    .iter()
                    .all(|(term, _)| term != forbidden),
                "derived terms leaked `{forbidden}`"
            );
        }
        assert!(json_seg
            .derived_terms
            .iter()
            .any(|(term, kind)| term == "alice" && kind == "derived"));

        let cjk_seg = &result.segments[1];
        assert_eq!(
            cjk_seg.authorized_raw_text.as_deref(),
            Some("保留期限 retention_days")
        );
        assert!(cjk_seg
            .derived_terms
            .iter()
            .any(|(term, kind)| term == "保留期限" && kind == "derived"));
    }

    #[test]
    fn normalized_secret_path_checks_allow_authorized_sibling_paths() {
        let entries = vec![
            input("seg-ok", "public/../docs/ok.txt", "OK"),
            input("seg-secret", "docs/../secret/a.txt", "LEAK"),
        ];
        let result = extract_searchable_segments(&["scope-a"], &entries);

        assert_eq!(result.authorized_total_count, 1);
        assert_eq!(
            result
                .segments
                .iter()
                .find(|s| s.segment_id == "seg-ok")
                .and_then(|s| s.authorized_raw_text.as_deref()),
            Some("OK")
        );
        assert!(result
            .segments
            .iter()
            .find(|s| s.segment_id == "seg-secret")
            .is_some_and(|s| s.authorized_raw_text.is_none()));
    }
}
