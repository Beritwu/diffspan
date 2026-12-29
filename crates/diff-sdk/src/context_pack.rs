//! UTF-8 budgeted evidence context packs with a cross-port dispatch wrapper.
//!
//! A *context pack* selects source excerpts, before/after diffs and evidence
//! chain items starting from task/change seeds and packs them into a
//! deterministic page that never exceeds an exact UTF-8 byte budget.
//!
//! # Guarantees
//!
//! * **Exact UTF-8 budgets.** Included fragment bodies are packed against
//!   [`ContextBudget::max_bytes`]; when a body does not fit it is truncated
//!   at the last full character boundary (manual `floor_char_boundary`:
//!   step back while `!s.is_char_boundary(end)`), so multi-byte characters
//!   are never split. `max_bytes = 0` yields zero fragments and an omitted
//!   reference for every candidate.
//! * **Dedup with distinct-origin preservation.** Identical bytes from the
//!   *same* authorized origin are deduplicated; identical bytes arriving from
//!   *distinct* origins are all preserved
//!   ([`ContextPackResult::distinct_sources_preserved`] is `true`).
//! * **Reference-only overflow.** Critical evidence that exceeds the
//!   remaining budget emits only an [`OmittedFragmentRef`] plus a
//!   [`ContinuationCursor`]; the raw body never appears in
//!   [`ContextPackResult::audit_log_lines`].
//! * **Inert data.** Every fragment carries `content_trust = "untrusted_data_only"`
//!   and [`ContextPackResult::executed_instructions`] is always `false`:
//!   instruction-like strings embedded in source files are data, never
//!   tool-execution directives.
//! * **Continuation gating.** [`continue_context_pack`] enforces
//!   `authorized_scope`, `revoked`, `expired` and `disconnected` checks and
//!   stops subsequent pages immediately with a [`ContextAbortReason`].
//!
//! # Cross-port parity
//!
//! [`serve_context_pack_port`] serves the same canonical ordering, citations,
//! source locations, coverage flags and continuation cursors over the
//! [`ContextPort::Sdk`], [`ContextPort::Cli`] (JSON request) and
//! [`ContextPort::Mcp`] (JSON-RPC tool payload) representations.

use std::collections::HashSet;

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Trust marker carried by every source-derived fragment.
///
/// Fragments are inert data: instruction-like strings inside them must never
/// be treated as tool-execution directives.
pub const CONTENT_TRUST: &str = "untrusted_data_only";

/// Canonical-order rank of a fragment category.
///
/// Packs are always emitted in this order so every port sees identical
/// ordering: excerpts, then diffs, then evidence chain items.
fn kind_rank(kind: ContextCandidateKind) -> u8 {
    match kind {
        ContextCandidateKind::SourceExcerpt => 0,
        ContextCandidateKind::BeforeAfterDiff => 1,
        ContextCandidateKind::EvidenceChainItem => 2,
    }
}

// ---------------------------------------------------------------------------
// Budget and seeds
// ---------------------------------------------------------------------------

/// Hard limits one context pack page must respect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextBudget {
    /// Maximum total UTF-8 bytes of included fragment bodies.
    pub max_bytes: usize,
    /// Maximum number of included fragments.
    pub max_fragments: usize,
}

/// A seed request for one context pack page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextSeed {
    /// Stable identifier of the task or change the pack serves.
    pub seed_id: String,
    /// Stable identifier of the change or revision the seed points at.
    pub change_id: String,
}

// ---------------------------------------------------------------------------
// Candidates
// ---------------------------------------------------------------------------

/// One unit of evidence the pack builder may include.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextCandidate {
    /// Reference identifier used in omitted-reference fallbacks.
    pub ref_id: String,
    /// Locator (citation) pointing back at the originating artifact.
    pub locator: String,
    /// Stable source location of the evidence (file/record pointer).
    pub source_location: String,
    /// Whether this evidence is critical (never silently dropped without an
    /// omitted reference).
    pub critical: bool,
    /// Raw body text. Counted against the budget only when included; may be
    /// truncated at a character boundary, never mid-character.
    pub body: String,
    /// Content revision of the body bytes.
    pub revision: ContentRevision,
    /// Authorized origin of the bytes. Identical bytes from the same origin
    /// deduplicate; identical bytes from distinct origins are preserved.
    pub origin: String,
    /// Evidence category of this candidate.
    pub kind: ContextCandidateKind,
}

/// Evidence category of a [`ContextCandidate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextCandidateKind {
    /// A verbatim excerpt from a source document.
    SourceExcerpt,
    /// A before/after diff fragment.
    BeforeAfterDiff,
    /// An item on the evidence chain linking artifacts.
    EvidenceChainItem,
}

// ---------------------------------------------------------------------------
// Pack output
// ---------------------------------------------------------------------------

/// One included fragment inside a context pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextFragment {
    /// Position of this fragment in canonical ordering (0-based).
    pub order: usize,
    /// Reference identifier carried over from the candidate.
    pub ref_id: String,
    /// Citation locator for the originating artifact.
    pub locator: String,
    /// Stable source location of the evidence.
    pub source_location: String,
    /// Evidence category of the fragment.
    pub kind: ContextCandidateKind,
    /// Inert body text: valid UTF-8, never split mid-character.
    pub text: String,
    /// Exact UTF-8 byte length of `text`.
    pub byte_len: usize,
    /// Whether this fragment completes the candidate body: `true` for a full
    /// single-page body or for the final resumed slice that carries a
    /// previously truncated candidate through to its end; `false` when the
    /// fragment stops at a character boundary before the candidate ends.
    pub complete: bool,
    /// Trust marker; always [`CONTENT_TRUST`].
    pub content_trust: String,
    /// Whether any instruction string in this fragment was executed. Always
    /// `false`: source text is inert data.
    pub executed_instructions: bool,
    /// Authorized origin of these bytes.
    pub origin: String,
    /// Content revision of the candidate body.
    pub revision: ContentRevision,
}

/// Reference-only fallback for evidence that did not fit the page.
///
/// Omitted evidence is reported by reference only; its body is never
/// inlined here or in the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmittedFragmentRef {
    /// Reference identifier of the omitted candidate.
    pub ref_id: String,
    /// Citation locator of the omitted evidence.
    pub locator: String,
    /// Why the evidence was omitted (machine-readable reason slug).
    pub omitted_reason: String,
}

/// Cursor enabling the next page of a pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuationCursor {
    /// Seed the cursor belongs to.
    pub seed_id: String,
    /// Opaque, deterministic token identifying the page state. It encodes the
    /// sequential index of the first pending candidate (`seed@skip`).
    pub token: String,
    /// Reference identifiers still pending on later pages; every pending
    /// candidate, including the one currently mid-preview, appears here.
    pub pending_refs: Vec<String>,
    /// Byte offset already previewed inside the first pending candidate
    /// (`ranked[skip]`). It advances monotonically across pages for a body
    /// larger than `max_bytes` so repeated continuation calls make progress
    /// instead of restarting at offset zero; `0` when no partial preview is
    /// carried over and omitted from serialization in that case.
    #[serde(default, skip_serializing_if = "usize_is_zero")]
    pub resume_offset: usize,
}

/// Serde helper: omit `resume_offset` when it is zero to keep the wire shape
/// of ordinary cursors unchanged.
fn usize_is_zero(value: &usize) -> bool {
    *value == 0
}

/// Why a continuation request stopped serving further pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextAbortReason {
    /// The caller's `authorized_scope` no longer covers the seed.
    ScopeDenied,
    /// The seed's authorization was revoked.
    Revoked,
    /// The seed's authorization expired.
    Expired,
    /// The delivering port disconnected.
    Disconnected,
    /// The seed's content revision changed after the continuation was authorized.
    StaleContentRevision,
}

/// Result of building or continuing one context pack page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextPackResult {
    /// Seed identifier this pack was built for.
    pub seed_id: String,
    /// Included fragments in canonical order.
    pub fragments: Vec<ContextFragment>,
    /// Reference-only fallbacks for candidates that did not fit.
    pub omitted: Vec<OmittedFragmentRef>,
    /// Cursor for the next page when evidence remains.
    pub continuation: Option<ContinuationCursor>,
    /// Total UTF-8 bytes of included fragment bodies; never above budget.
    pub used_bytes: usize,
    /// Budget enforced for this page.
    pub budget: ContextBudget,
    /// Always `true`: identical bytes from distinct origins are preserved.
    pub distinct_sources_preserved: bool,
    /// Always `false`: no source text was ever executed as instructions.
    pub executed_instructions: bool,
    /// Sanitized audit lines: identifiers, counts and flags only; never raw
    /// source bodies.
    pub audit_log_lines: Vec<String>,
    /// Set when continuation stopped serving further pages.
    pub abort_reason: Option<ContextAbortReason>,
}

// ---------------------------------------------------------------------------
// Continuation scope
// ---------------------------------------------------------------------------

/// Authorization state checked before serving a continuation page.
#[derive(Debug, Clone, Default)]
pub struct ContinuationScope {
    /// Whether the caller's authorized scope still covers the seed.
    pub authorized_scope: bool,
    /// Whether the authorization was revoked.
    pub revoked: bool,
    /// Whether the authorization has expired.
    pub expired: bool,
    /// Whether the delivering port is disconnected.
    pub disconnected: bool,
}

// ---------------------------------------------------------------------------
// Cross-port dispatch
// ---------------------------------------------------------------------------

/// A port that can serve context packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextPort {
    /// Direct in-process SDK call.
    Sdk,
    /// CLI JSON request representation.
    Cli,
    /// MCP JSON-RPC tool payload representation.
    Mcp,
}

impl ContextPort {
    /// Tool name reported inside MCP JSON-RPC payloads.
    fn tool_name(self) -> &'static str {
        "build_context_pack"
    }
}

/// One port's representation of a pack result.
///
/// All ports deliver identical canonical ordering, citations, source
/// locations, coverage flags and continuation cursors; only the envelope
/// shape differs per port.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossPortResponse {
    /// Which port produced this representation.
    pub port: ContextPort,
    /// The canonical pack result (identical across ports for identical input).
    pub pack: ContextPackResult,
    /// CLI JSON request envelope: `{ "tool": ..., "arguments": { "pack": ... } }`.
    pub request_envelope: Option<serde_json::Value>,
    /// MCP JSON-RPC tool payload envelope:
    /// `{ "jsonrpc": "2.0", "id": 0, "result": { "content": [...], "tool": ... } }`.
    pub tool_payload: Option<serde_json::Value>,
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// Build one budgeted context pack page from a task/change seed.
///
/// Candidates are canonicalized (deduplicated per origin; distinct origins
/// preserved; canonical category order), then packed until the byte budget,
/// fragment cap or candidate list is exhausted. Overflowing candidates are
/// reported as [`OmittedFragmentRef`] with a [`ContinuationCursor`]; a body
/// that only partially fits is truncated at the last full character boundary.
pub fn build_task_context_pack(
    budget: ContextBudget,
    seed: &ContextSeed,
    candidates: &[ContextCandidate],
) -> ContextPackResult {
    pack_page(budget, seed, candidates, 0, 0)
}

/// Serve the next page from a continuation cursor, after re-checking
/// authorization.
///
/// Enforces `authorized_scope`, `revoked`, `expired` and `disconnected`
/// checks and stops subsequent pages immediately with a [`ContextAbortReason`].
/// Sanitized [`ContextPackResult::audit_log_lines`] never contain raw source
/// bodies.
pub fn continue_context_pack(
    budget: ContextBudget,
    seed: &ContextSeed,
    candidates: &[ContextCandidate],
    cursor: &ContinuationCursor,
    scope: &ContinuationScope,
) -> ContextPackResult {
    let mut audit = vec![format!(
        "seed={} action=continue scope_ok={} revoked={} expired={} disconnected={}",
        seed.seed_id, scope.authorized_scope, scope.revoked, scope.expired, scope.disconnected
    )];
    let abort = if !scope.authorized_scope || cursor.seed_id != seed.seed_id {
        Some(ContextAbortReason::ScopeDenied)
    } else if scope.revoked {
        Some(ContextAbortReason::Revoked)
    } else if scope.expired {
        Some(ContextAbortReason::Expired)
    } else if scope.disconnected {
        Some(ContextAbortReason::Disconnected)
    } else {
        None
    };
    if let Some(reason) = abort {
        audit.push(format!(
            "seed={} action=stop reason={}",
            seed.seed_id,
            abort_slug(reason)
        ));
        return ContextPackResult {
            seed_id: seed.seed_id.clone(),
            fragments: Vec::new(),
            omitted: Vec::new(),
            continuation: None,
            used_bytes: 0,
            budget,
            distinct_sources_preserved: true,
            executed_instructions: false,
            audit_log_lines: audit,
            abort_reason: Some(reason),
        };
    }
    pack_page(
        budget,
        seed,
        candidates,
        cursor_offset(&cursor.token),
        cursor.resume_offset,
    )
}

/// Serve a context pack through one of the cross-port dispatch surfaces.
///
/// Produces the identical canonical pack result for every port; only the
/// representation envelope differs.
pub fn serve_context_pack_port(
    port: ContextPort,
    budget: ContextBudget,
    seed: &ContextSeed,
    candidates: &[ContextCandidate],
) -> CrossPortResponse {
    let pack = build_task_context_pack(budget, seed, candidates);
    let pack_json = serde_json::to_value(&pack).expect("pack serializes to JSON");
    let request_envelope = serde_json::json!({
        "tool": port.tool_name(),
        "arguments": { "pack": pack_json.clone() },
    });
    let tool_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 0,
        "result": {
            "content": [{ "type": "json", "data": pack_json }],
            "tool": port.tool_name(),
        },
    });
    CrossPortResponse {
        port,
        pack,
        request_envelope: Some(request_envelope),
        tool_payload: Some(tool_payload),
    }
}

/// Machine-readable slug for an abort reason.
fn abort_slug(reason: ContextAbortReason) -> &'static str {
    match reason {
        ContextAbortReason::ScopeDenied => "scope_denied",
        ContextAbortReason::Revoked => "revoked",
        ContextAbortReason::Expired => "expired",
        ContextAbortReason::Disconnected => "disconnected",
        ContextAbortReason::StaleContentRevision => "stale_content_revision",
    }
}

/// Derive the deterministic skip offset encoded in a continuation token.
fn cursor_offset(token: &str) -> usize {
    token
        .rsplit('@')
        .next()
        .and_then(|tail| tail.parse::<usize>().ok())
        .unwrap_or(0)
}

fn canonicalize(
    candidates: &[ContextCandidate],
) -> Vec<(ContextCandidateKind, usize, ContextCandidate)> {
    let mut seen = HashSet::new();
    let mut ranked: Vec<(ContextCandidateKind, usize, ContextCandidate)> = candidates
        .iter()
        .enumerate()
        .filter(|(_, candidate)| seen.insert((candidate.origin.clone(), candidate.body.clone())))
        .map(|(index, candidate)| (candidate.kind, index, candidate.clone()))
        .collect();
    ranked.sort_by_key(|(kind, index, _)| (kind_rank(*kind), *index));
    ranked
}

/// Largest prefix of `text` fitting in `limit` bytes, ending on a full
/// character boundary (manual `floor_char_boundary`: step back while the
/// boundary is not a character boundary).
fn floor_char_boundary(text: &str, limit: usize) -> &str {
    let mut end = text.len().min(limit);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn pack_page(
    budget: ContextBudget,
    seed: &ContextSeed,
    candidates: &[ContextCandidate],
    skip: usize,
    resume_offset: usize,
) -> ContextPackResult {
    let ranked = canonicalize(candidates);
    let total = ranked.len();
    let skip = skip.min(total);
    let mut fragments = Vec::new();
    let mut omitted = Vec::new();
    let mut pending = Vec::new();
    let mut used = 0usize;
    // Index and in-candidate byte offset of the first candidate not fully
    // consumed by this page. This drives both the cursor token (`@skip`) and
    // the byte offset at which a partial candidate resumes.
    let mut first_pending: Option<(usize, usize)> = None;
    let mut partial_seen = false;

    for (index, (kind, _, candidate)) in ranked.into_iter().enumerate().skip(skip) {
        if partial_seen || fragments.len() >= budget.max_fragments {
            let reason = if partial_seen {
                exhausted_reason(&candidate)
            } else {
                "fragment_cap_reached"
            };
            record_omitted(&mut omitted, &candidate, reason);
            pending.push(candidate.ref_id.clone());
            if first_pending.is_none() {
                first_pending = Some((index, 0));
            }
            continue;
        }
        let remaining = budget.max_bytes.saturating_sub(used);
        // Carry the preview offset only into the candidate the previous page
        // stopped inside. If the full body fits in the fresh page's remaining
        // budget, restart from the beginning so a resumed page re-serves the
        // complete candidate as before.
        let candidate_offset = if index == skip {
            resume_offset.min(candidate.body.len())
        } else {
            0
        };
        let mut start = candidate_offset;
        while start > 0 && !candidate.body.is_char_boundary(start) {
            start -= 1;
        }
        let start = if remaining >= candidate.body.len() {
            0
        } else {
            start
        };
        let slice = &candidate.body[start..];
        if slice.len() <= remaining {
            used += slice.len();
            let completes = start + slice.len() == candidate.body.len();
            fragments.push(fragment_from(
                &candidate,
                kind,
                fragments.len(),
                slice,
                completes,
            ));
            continue;
        }
        if remaining == 0 {
            record_omitted(&mut omitted, &candidate, exhausted_reason(&candidate));
            pending.push(candidate.ref_id.clone());
            if first_pending.is_none() {
                first_pending = Some((index, start));
            }
            // Keep scanning so every remaining candidate gets an omitted ref
            // on a zero-budget page (the established zero-budget contract).
            continue;
        }
        let prefix = floor_char_boundary(slice, remaining);
        if prefix.is_empty() {
            // Not even one character fits in the remaining budget. Report the
            // candidate by reference and advance past it so pagination can
            // never loop forever on an unrepresentable item.
            record_omitted(&mut omitted, &candidate, exhausted_reason(&candidate));
            continue;
        }
        used += prefix.len();
        let new_offset = start + prefix.len();
        fragments.push(fragment_from(
            &candidate,
            kind,
            fragments.len(),
            prefix,
            false,
        ));
        record_omitted(&mut omitted, &candidate, "partial_fit_continued");
        pending.push(candidate.ref_id.clone());
        if first_pending.is_none() {
            first_pending = Some((index, new_offset));
        }
        // Stop emitting further fragments after a partial fit: later small
        // candidates must not advance the cursor past this still-pending item,
        // which previously caused multi-byte evidence to be skipped forever.
        partial_seen = true;
    }

    let (next_skip, next_resume_offset) = match first_pending {
        Some((index, offset)) => (index, offset),
        None => (total, 0),
    };
    let has_more = !pending.is_empty();
    let continuation = has_more.then(|| ContinuationCursor {
        seed_id: seed.seed_id.clone(),
        token: format!("{}@{}", seed.seed_id, next_skip),
        pending_refs: pending,
        resume_offset: next_resume_offset,
    });

    let audit_log_lines = vec![
        format!(
            "seed={} action=pack fragments={} omitted={} used_bytes={}/{} distinct_sources_preserved=true",
            seed.seed_id,
            fragments.len(),
            omitted.len(),
            used,
            budget.max_bytes,
        ),
        format!(
            "seed={} action=coverage included={} pending={} executed_instructions=false",
            seed.seed_id,
            fragments.len(),
            has_more,
        ),
    ];

    ContextPackResult {
        seed_id: seed.seed_id.clone(),
        fragments,
        omitted,
        continuation,
        used_bytes: used,
        budget,
        distinct_sources_preserved: true,
        executed_instructions: false,
        audit_log_lines,
        abort_reason: None,
    }
}

/// Omitted reason for evidence that could not fit the remaining budget.
fn exhausted_reason(candidate: &ContextCandidate) -> &'static str {
    if candidate.critical {
        "critical_evidence_omitted"
    } else {
        "budget_exhausted"
    }
}

fn fragment_from(
    candidate: &ContextCandidate,
    kind: ContextCandidateKind,
    order: usize,
    text: &str,
    complete: bool,
) -> ContextFragment {
    ContextFragment {
        order,
        ref_id: candidate.ref_id.clone(),
        locator: candidate.locator.clone(),
        source_location: candidate.source_location.clone(),
        kind,
        text: text.to_string(),
        byte_len: text.len(),
        complete,
        content_trust: CONTENT_TRUST.to_string(),
        executed_instructions: false,
        origin: candidate.origin.clone(),
        revision: candidate.revision.clone(),
    }
}

fn record_omitted(
    omitted: &mut Vec<OmittedFragmentRef>,
    candidate: &ContextCandidate,
    reason: &str,
) {
    omitted.push(OmittedFragmentRef {
        ref_id: candidate.ref_id.clone(),
        locator: candidate.locator.clone(),
        omitted_reason: reason.to_string(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const HAN_BODY: &str = "差异计算引擎上下文本"; // 10 chars = 30 UTF-8 bytes

    fn seed() -> ContextSeed {
        ContextSeed {
            seed_id: "seed-pack-test".to_string(),
            change_id: "change-1".to_string(),
        }
    }

    fn candidate(ref_id: &str, body: &str, origin: &str) -> ContextCandidate {
        ContextCandidate {
            ref_id: ref_id.to_string(),
            locator: format!("doc://{ref_id}#L1"),
            source_location: format!("docs/{ref_id}.txt"),
            critical: true,
            body: body.to_string(),
            revision: ContentRevision::of_bytes(body.as_bytes()),
            origin: origin.to_string(),
            kind: ContextCandidateKind::SourceExcerpt,
        }
    }

    fn authorized_scope() -> ContinuationScope {
        ContinuationScope {
            authorized_scope: true,
            ..ContinuationScope::default()
        }
    }

    #[test]
    fn oversized_item_paginates_to_completion_without_spinning() {
        let seed = seed();
        let candidates = vec![candidate("han", HAN_BODY, "origin-han")];
        let budget = ContextBudget {
            max_bytes: 7,
            max_fragments: 8,
        };
        let mut page = build_task_context_pack(budget, &seed, &candidates);
        let mut collected = String::new();
        let mut steps = 0usize;
        loop {
            for fragment in &page.fragments {
                collected.push_str(&fragment.text);
            }
            let Some(cursor) = page.continuation.clone() else {
                break;
            };
            assert_eq!(cursor.seed_id, seed.seed_id);
            assert_eq!(cursor.pending_refs, vec!["han".to_string()]);
            steps += 1;
            assert!(steps <= 16, "pagination failed to terminate: {steps} steps");
            let next =
                continue_context_pack(budget, &seed, &candidates, &cursor, &authorized_scope());
            assert_eq!(next.abort_reason, None);
            if let Some(next_cursor) = next.continuation.as_ref() {
                assert!(
                    next_cursor.resume_offset > cursor.resume_offset
                        || next_cursor.token != cursor.token,
                    "continuation made no progress: {cursor:?} -> {next_cursor:?}"
                );
            }
            page = next;
        }
        assert_eq!(collected, HAN_BODY, "multi-byte payload must be lossless");
        assert!((1..=16).contains(&steps));
    }

    #[test]
    fn chinese_partial_item_is_not_skipped_by_a_later_tiny_ascii_item() {
        let seed = seed();
        let candidates = vec![
            candidate("han", HAN_BODY, "origin-han"),
            candidate("tiny", "x", "origin-tiny"),
        ];
        let budget = ContextBudget {
            max_bytes: 7,
            max_fragments: 8,
        };
        let first = build_task_context_pack(budget, &seed, &candidates);
        let cursor = first
            .continuation
            .as_ref()
            .expect("partial page must continue");
        // The cursor must point at the first pending candidate (the Chinese
        // item), not advance past it toward the tiny ASCII item.
        assert_eq!(cursor.token, format!("{}@0", seed.seed_id));
        assert_eq!(
            cursor.pending_refs,
            vec!["han".to_string(), "tiny".to_string()]
        );
        assert!(cursor.resume_offset > 0);

        let mut by_ref: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        let mut page = first;
        let mut steps = 0usize;
        loop {
            for fragment in &page.fragments {
                by_ref
                    .entry(fragment.ref_id.clone())
                    .or_default()
                    .push_str(&fragment.text);
            }
            let Some(next_cursor) = page.continuation.clone() else {
                break;
            };
            steps += 1;
            assert!(steps <= 16, "pagination failed to terminate: {steps} steps");
            page = continue_context_pack(
                budget,
                &seed,
                &candidates,
                &next_cursor,
                &authorized_scope(),
            );
            assert_eq!(page.abort_reason, None);
        }
        assert_eq!(
            by_ref.get("han").map(String::as_str),
            Some(HAN_BODY),
            "Chinese evidence must not be skipped or truncated away"
        );
        assert_eq!(by_ref.get("tiny").map(String::as_str), Some("x"));
    }
}
