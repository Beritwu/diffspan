//! Versioned compare session envelope and replay verifier.
//!
//! [`CompareSessionEnvelope`] captures a complete comparison session with budget
//! tracking, authorized locators, change facts, and sanitized diagnostics.
//! [`replay_compare_session`] validates that originals are present, unchanged,
//! and that the rule version has not drifted.

use crate::change_facts::{
    build_facts_envelope, sanitize_diagnostic, ChangeFactsEnvelope, FactsInput, LocatorRef,
    REDACTED_ABSOLUTE_PATH_CODE,
};
use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Version of the compare session envelope schema.
pub const SESSION_SCHEMA_VERSION: &str = "diff-sdk/session/1";

/// Budget and coverage tracking for a compare session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBudget {
    /// Maximum number of pages the comparison was allowed to consume.
    pub max_pages: Option<u32>,
    /// Maximum number of bytes the comparison was allowed to consume.
    pub max_bytes: Option<u64>,
    /// Whether the session was truncated due to budget exhaustion.
    pub truncated: bool,
    /// Number of pages that were not covered.
    pub missing_pages: usize,
}

/// A versioned compare session envelope.
///
/// Captures the complete state of one comparison: schema version, session id,
/// scope, verified content revisions, rule version, optional filter, budget
/// tracking, authorized locators, change facts, uncovered gaps, and sanitized
/// diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareSessionEnvelope {
    /// Schema version of this envelope; set to [`SESSION_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Caller-assigned or generated session identifier.
    pub session_id: String,
    /// Relative scope (file path or range name).
    pub scope: String,
    /// Verified content revision of the left input.
    pub left_revision: ContentRevision,
    /// Verified content revision of the right input.
    pub right_revision: ContentRevision,
    /// Rule version the session was computed under.
    pub rule_version: String,
    /// Optional filter expression applied during comparison.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_expression: Option<String>,
    /// Budget and coverage tracking.
    pub budget: SessionBudget,
    /// Locators the session is authorized to disclose.
    pub authorized_refs: Vec<LocatorRef>,
    /// Canonical change facts summary.
    pub facts: ChangeFactsEnvelope,
    /// Human-readable gaps not covered by the session.
    pub uncovered_gaps: Vec<String>,
    /// Sanitized diagnostic messages.
    pub diagnostics: Vec<String>,
}

/// Why a session replay verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionReplayMismatch {
    /// Original bytes were replaced; hash does not match recorded revision.
    ReplacedOriginalContent,
    /// Session is incomplete: truncated, missing pages, or full recomputation blocked.
    MissingPagesOrIncomplete,
    /// Active rule version differs from the session's recorded rule version.
    RuleVersionUpgraded,
    /// Original bytes were not supplied for replay verification.
    MissingOriginalBytes,
    /// Content digest does not match.
    DigestMismatch,
}

/// Verify that a compare session can be replayed with the given originals.
///
/// This function checks:
///
/// * Both left and right original bytes are supplied (`MissingOriginalBytes`).
/// * The supplied bytes hash to the recorded revisions (`ReplacedOriginalContent`).
/// * The active rule version matches the session's rule version (`RuleVersionUpgraded`).
/// * The session is complete: not truncated, zero missing pages, full recomputation
///   allowed (`MissingPagesOrIncomplete`).
///
/// # Errors
///
/// Returns a [`SessionReplayMismatch`] variant describing the first failed
/// precondition.
pub fn replay_compare_session(
    session: &CompareSessionEnvelope,
    left_bytes: Option<&[u8]>,
    right_bytes: Option<&[u8]>,
    active_rule_version: &str,
) -> Result<(), SessionReplayMismatch> {
    // Check originals are present.
    let left = left_bytes.ok_or(SessionReplayMismatch::MissingOriginalBytes)?;
    let right = right_bytes.ok_or(SessionReplayMismatch::MissingOriginalBytes)?;

    // Check originals match recorded revisions.
    if ContentRevision::of_bytes(left) != session.left_revision
        || ContentRevision::of_bytes(right) != session.right_revision
    {
        return Err(SessionReplayMismatch::ReplacedOriginalContent);
    }

    // Check rule version.
    if active_rule_version != session.rule_version {
        return Err(SessionReplayMismatch::RuleVersionUpgraded);
    }

    // Check session is complete.
    if session.budget.truncated || session.budget.missing_pages > 0 {
        return Err(SessionReplayMismatch::MissingPagesOrIncomplete);
    }
    if !session.facts.covered_full {
        return Err(SessionReplayMismatch::MissingPagesOrIncomplete);
    }

    Ok(())
}

/// Build a compare session envelope from raw inputs and change facts.
///
/// The session captures:
///
/// * Schema version and session id.
/// * Sanitized scope.
/// * Verified content revisions of both sides.
/// * Rule version.
/// * Optional filter expression.
/// * Budget tracking (max pages, max bytes, truncation, missing pages).
/// * Authorized locators (sanitized).
/// * Change facts envelope.
/// * Uncovered gaps (sanitized).
/// * Diagnostics (sanitized).
///
/// # Errors
///
/// Returns `Err` with a machine-readable reason when the facts envelope cannot be
/// built (for example unknown rule version, coverage inconsistency, or invalid
/// locators).
#[allow(clippy::too_many_arguments)]
pub fn save_compare_session(
    session_id: impl Into<String>,
    scope: impl Into<String>,
    left_bytes: &[u8],
    right_bytes: &[u8],
    rule_version: impl Into<String>,
    filter_expression: Option<String>,
    budget: SessionBudget,
    authorized_refs: Vec<LocatorRef>,
    facts_input: FactsInput,
    uncovered_gaps: Vec<String>,
    diagnostics: Vec<String>,
) -> Result<CompareSessionEnvelope, String> {
    let facts = build_facts_envelope(&facts_input)?;

    // Sanitize scope.
    let sanitized_scope = sanitize_scope(scope.into());

    // Sanitize authorized refs (preserve special characters, reject absolute paths).
    let sanitized_refs: Vec<LocatorRef> = authorized_refs
        .into_iter()
        .map(|locator| LocatorRef {
            rel_path: sanitize_path(&locator.rel_path),
            start: locator.start,
            end: locator.end,
            key: locator.key.map(sanitize_key),
        })
        .collect();

    // Sanitize gaps and diagnostics.
    let sanitized_gaps: Vec<String> = uncovered_gaps
        .into_iter()
        .map(|gap| sanitize_diagnostic(&gap).sanitized)
        .collect();
    let sanitized_diagnostics: Vec<String> = diagnostics
        .into_iter()
        .map(|diag| sanitize_diagnostic(&diag).sanitized)
        .collect();

    Ok(CompareSessionEnvelope {
        schema_version: SESSION_SCHEMA_VERSION.to_string(),
        session_id: session_id.into(),
        scope: sanitized_scope,
        left_revision: ContentRevision::of_bytes(left_bytes),
        right_revision: ContentRevision::of_bytes(right_bytes),
        rule_version: rule_version.into(),
        filter_expression,
        budget,
        authorized_refs: sanitized_refs,
        facts,
        uncovered_gaps: sanitized_gaps,
        diagnostics: sanitized_diagnostics,
    })
}

/// Sanitize a scope string, redacting absolute host paths.
fn sanitize_scope(scope: String) -> String {
    let sanitized = sanitize_diagnostic(&scope);
    sanitized.sanitized
}

/// Sanitize a path, rejecting absolute host paths but preserving special
/// characters in relative paths.
fn sanitize_path(path: &str) -> String {
    if contains_absolute_path(path) {
        return REDACTED_ABSOLUTE_PATH_CODE.to_string();
    }
    path.to_string()
}

/// Sanitize a key, preserving special characters and non-BMP unicode.
fn sanitize_key(key: String) -> String {
    // Keys are preserved verbatim, including special characters, quotes,
    // newlines, brackets, and non-BMP unicode. The change_facts module validates
    // that keys do not contain absolute paths.
    key
}

/// Check whether text starts with an absolute host path.
fn contains_absolute_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    // Windows drive root: "C:\" or "C:/", case-insensitive.
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    // UNC root: "\\host"
    if bytes.len() >= 2 && bytes[0] == b'\\' && bytes[1] == b'\\' {
        return true;
    }
    // Unix home root: "/Users/" or "/home/", case-sensitive.
    text.starts_with("/Users/") || text.starts_with("/home/")
}
