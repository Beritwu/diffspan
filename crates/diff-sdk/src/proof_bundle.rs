//! Offline proof bundles and the unified field-level masking policy.
//!
//! A [`ProofBundle`] is the offline, independently verifiable evidence package
//! for one comparison run: engine revision, input digest, rule version and
//! effective-rule digest, located inputs on both sides, coverage and error
//! state, the attachment ledger, a shareable redacted summary, and the origin
//! references that may only be published when the full originals are available
//! *and* authorized for sharing.
//!
//! [`assemble_proof_bundle`] seals a bundle by hashing the length-prefixed
//! canonical encoding of every field except the integrity digest itself into
//! [`ProofBundle::bundle_integrity_digest`]. [`verify_proof_bundle`] is the
//! consumer-side verifier: it re-computes that digest and separately reports
//! [`BundleVerifyVerdict::integrity_ok`] (self-consistency and structural
//! well-formedness, checkable without any original bytes) and
//! [`BundleVerifyVerdict::recomputable_ok`] (only ever true when the full
//! originals are actually available, coverage is complete, and no run errors
//! were recorded). The two flags are deliberately independent: a sealed,
//! untampered bundle whose originals are withheld reports
//! `integrity_ok == true` with `recomputable_ok == false`.
//!
//! [`MaskingPolicy`] is the single field-level masking surface shared by
//! results, error snippets, cache entries, filenames, paths, nested JSON
//! fields, and debug logs: [`mask_value`] replaces every sensitive marker with
//! the deterministic [`REDACTION_PLACEHOLDER`] while never touching the
//! [`MaskingPolicy::authorized_ref_token`] privileged dereference token, and
//! [`export_masked_view`] exports a bundle as a fully masked JSON value.

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Version of the proof-bundle canonical encoding written into every digest.
pub const BUNDLE_SCHEMA_VERSION: &str = "diff-sdk/proof-bundle/1";

/// Deterministic replacement inserted for every sensitive-marker occurrence.
pub const REDACTION_PLACEHOLDER: &str = "[REDACTED]";

/// One evidence attachment in a [`ProofBundle`].
///
/// `digest` is the [`ContentRevision`] (`blake3:<hex>`) of the attached
/// evidence bytes; swapping or tampering with it is detected by
/// [`verify_proof_bundle`] because it is covered by
/// [`ProofBundle::bundle_integrity_digest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofAttachment {
    /// Stable attachment identifier; must be unique inside one bundle.
    pub attachment_id: String,
    /// Logical (relative) path of the attachment.
    pub logical_path: String,
    /// Verified content revision of the attachment's bytes.
    pub digest: ContentRevision,
    /// Whether this attachment is authorized for external sharing.
    pub authorized_to_share: bool,
}

/// The offline, machine-checkable evidence package for one comparison run.
///
/// [`ProofBundle::recomputable_origin_refs`] is strictly separated from
/// [`ProofBundle::shareable_redacted_summary`]: origin references are only
/// populated when the full originals are available and authorized, while the
/// redacted summary is always safe to publish. [`assemble_proof_bundle`]
/// computes [`ProofBundle::bundle_integrity_digest`] over the canonical
/// length-prefixed encoding of every other field, so any single-byte change —
/// an attachment swap, a replaced digest, a flipped flag — invalidates the
/// seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofBundle {
    /// Revision identifier of the engine that produced the bundle.
    pub engine_revision: String,
    /// Verified content revision of the comparison input.
    pub input_digest: ContentRevision,
    /// Version identifier of the applied rule set; must be non-empty.
    pub rule_version: String,
    /// Digest of the canonical effective rule set.
    pub effective_rule_digest: ContentRevision,
    /// Relative locators of the left input.
    pub left_locators: Vec<String>,
    /// Relative locators of the right input.
    pub right_locators: Vec<String>,
    /// Whether the run covered the full input.
    pub coverage_complete: bool,
    /// Recorded run errors; non-empty blocks a recomputable claim.
    pub errors: Vec<String>,
    /// Evidence attachments with unique [`ProofAttachment::attachment_id`]s.
    pub attachments: Vec<ProofAttachment>,
    /// Always-publishable summary with sensitive markers already redacted.
    pub shareable_redacted_summary: String,
    /// Origin references, only populated when the full originals are
    /// available and authorized for sharing.
    pub recomputable_origin_refs: Vec<String>,
    /// Integrity seal: digest of the canonical encoding of every other field.
    pub bundle_integrity_digest: ContentRevision,
}

/// Verifier outcome separating self-consistency from full recomputability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerifyVerdict {
    /// Whether the bundle is self-consistent and structurally well-formed:
    /// the recomputed integrity digest matches, the rule version is present,
    /// every recorded revision is well-formed, and attachment ids are
    /// unique. Checkable without any original bytes.
    pub integrity_ok: bool,
    /// Whether the bundle may support a full recomputation claim. Only true
    /// when `integrity_ok` holds *and* the full originals are available, the
    /// run had complete coverage, and no errors were recorded.
    pub recomputable_ok: bool,
    /// Machine-readable integrity failure reasons; empty when
    /// `integrity_ok` is true.
    pub integrity_failures: Vec<String>,
    /// Machine-readable reasons blocking a recomputable claim; only evaluated
    /// when `integrity_ok` holds.
    pub recompute_blockers: Vec<String>,
}

/// Seal a bundle by computing its [`ProofBundle::bundle_integrity_digest`]
/// over the canonical length-prefixed encoding of every other field.
///
/// The input bundle is not mutated; a copy with the digest set is returned.
/// Any change to a covered field afterwards invalidates the seal, which
/// [`verify_proof_bundle`] detects.
pub fn assemble_proof_bundle(bundle: &ProofBundle) -> ProofBundle {
    let mut assembled = bundle.clone();
    assembled.bundle_integrity_digest = compute_bundle_integrity_digest(&assembled);
    assembled
}

/// Verify one [`ProofBundle`] offline, separating integrity from
/// recomputability.
///
/// Integrity checks (no original bytes required):
///
/// * [`ProofBundle::rule_version`] must be non-empty;
/// * [`ProofBundle::input_digest`], [`ProofBundle::effective_rule_digest`],
///   and every [`ProofAttachment::digest`] must be well-formed
///   `blake3:<64 lowercase hex>` revisions;
/// * [`ProofAttachment::attachment_id`]s must be unique;
/// * the recomputed canonical digest must equal
///   [`ProofBundle::bundle_integrity_digest`] — this catches swapped or
///   tampered attachments and any wrong revision or digest.
///
/// Recomputability is only claimed when integrity holds *and*
/// `originals_available` is true *and* [`ProofBundle::coverage_complete`] is
/// true *and* [`ProofBundle::errors`] is empty. With originals withheld, an
/// otherwise sealed and well-formed bundle reports `integrity_ok == true`
/// with `recomputable_ok == false`.
pub fn verify_proof_bundle(bundle: &ProofBundle, originals_available: bool) -> BundleVerifyVerdict {
    let mut integrity_failures = Vec::new();

    if bundle.rule_version.trim().is_empty() {
        integrity_failures.push("missing_rule_version".to_string());
    }
    if !is_wellformed_revision(bundle.input_digest.as_str()) {
        integrity_failures.push("malformed_input_digest".to_string());
    }
    if !is_wellformed_revision(bundle.effective_rule_digest.as_str()) {
        integrity_failures.push("malformed_effective_rule_digest".to_string());
    }

    let mut seen_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for attachment in &bundle.attachments {
        if !seen_ids.insert(attachment.attachment_id.as_str()) {
            integrity_failures.push(format!(
                "duplicate_attachment_id:{}",
                attachment.attachment_id
            ));
        }
        if !is_wellformed_revision(attachment.digest.as_str()) {
            integrity_failures.push(format!(
                "malformed_attachment_digest:{}",
                attachment.attachment_id
            ));
        }
    }

    if compute_bundle_integrity_digest(bundle) != bundle.bundle_integrity_digest {
        integrity_failures.push("integrity_digest_mismatch".to_string());
    }

    let integrity_ok = integrity_failures.is_empty();

    let mut recompute_blockers = Vec::new();
    if integrity_ok {
        if !originals_available {
            recompute_blockers.push("originals_unavailable".to_string());
        }
        if !bundle.coverage_complete {
            recompute_blockers.push("incomplete_coverage".to_string());
        }
        if !bundle.errors.is_empty() {
            recompute_blockers.push("recorded_errors".to_string());
        }
    }
    let recomputable_ok = integrity_ok && recompute_blockers.is_empty();

    BundleVerifyVerdict {
        integrity_ok,
        recomputable_ok,
        integrity_failures,
        recompute_blockers,
    }
}

/// Whether `revision` is a well-formed `blake3:<64 lowercase hex>` content
/// revision.
fn is_wellformed_revision(revision: &str) -> bool {
    let Some(hex) = revision.strip_prefix("blake3:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// Append a length-prefixed UTF-8 field to the canonical digest buffer.
fn push_field(buffer: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    buffer.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buffer.extend_from_slice(bytes);
}

/// Append every string of `values` as a length-prefixed field, preceded by
/// the big-endian element count so that moving an element between lists can
/// never alias another list's encoding.
fn push_string_list(buffer: &mut Vec<u8>, values: &[String]) {
    buffer.extend_from_slice(&(values.len() as u64).to_be_bytes());
    for value in values {
        push_field(buffer, value);
    }
}

/// Compute the canonical [`ContentRevision`] seal of a bundle: every field
/// except [`ProofBundle::bundle_integrity_digest`] itself, encoded as
/// length-prefixed UTF-8 fields in a fixed order, with each list and the
/// attachment ledger prefixed by its big-endian element count. The prefixes
/// make the encoding unambiguous, so reordering attachments, shifting items
/// between locator lists, swapping sides, or any single-byte change always
/// alters the digest.
fn compute_bundle_integrity_digest(bundle: &ProofBundle) -> ContentRevision {
    let mut buffer = Vec::new();
    buffer.extend_from_slice(BUNDLE_SCHEMA_VERSION.as_bytes());
    push_field(&mut buffer, &bundle.engine_revision);
    push_field(&mut buffer, bundle.input_digest.as_str());
    push_field(&mut buffer, &bundle.rule_version);
    push_field(&mut buffer, bundle.effective_rule_digest.as_str());
    push_string_list(&mut buffer, &bundle.left_locators);
    push_string_list(&mut buffer, &bundle.right_locators);
    buffer.push(u8::from(bundle.coverage_complete));
    push_string_list(&mut buffer, &bundle.errors);
    buffer.extend_from_slice(&(bundle.attachments.len() as u64).to_be_bytes());
    for attachment in &bundle.attachments {
        push_field(&mut buffer, &attachment.attachment_id);
        push_field(&mut buffer, &attachment.logical_path);
        push_field(&mut buffer, attachment.digest.as_str());
        buffer.push(u8::from(attachment.authorized_to_share));
    }
    push_field(&mut buffer, &bundle.shareable_redacted_summary);
    push_string_list(&mut buffer, &bundle.recomputable_origin_refs);
    ContentRevision::of_bytes(&buffer)
}

/// One field-level masking policy shared by every export surface.
///
/// [`Default`] yields an empty marker list and an empty authorized token, so
/// callers can enable leak-driven masking without suppressing any marker.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskingPolicy {
    /// Substrings treated as sensitive; each occurrence is replaced with the
    /// deterministic [`REDACTION_PLACEHOLDER`].
    pub sensitive_markers: Vec<String>,
    /// Privileged dereference token; occurrences of this exact token are
    /// always preserved verbatim, even when they overlap a marker. The token
    /// is checked first at every position, so it never gets partially
    /// redacted. An empty token protects nothing.
    pub authorized_ref_token: String,
}

/// Mask one string surface: replace every [`MaskingPolicy::sensitive_markers`]
/// occurrence with [`REDACTION_PLACEHOLDER`], preserving the
/// [`MaskingPolicy::authorized_ref_token`] verbatim.
///
/// The scan is left-to-right and character-aware (valid UTF-8 never panics):
/// at each position the authorized token wins over any marker, then markers
/// are matched longest-first (so `tok_secret_123` wins over a shorter
/// `tok` prefix and no secret suffix leaks; equal-length ties keep
/// declaration order; empty markers are skipped), then one character is
/// copied. The result is deterministic: the same policy and input always
/// produce the same output.
pub fn mask_value(policy: &MaskingPolicy, text: &str) -> String {
    let mut markers: Vec<&str> = policy
        .sensitive_markers
        .iter()
        .map(String::as_str)
        .filter(|marker| !marker.is_empty())
        .collect();
    // `sort_by_key` is stable, so equal-length markers retain declaration order.
    markers.sort_by_key(|right| std::cmp::Reverse(right.len()));

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let token = policy.authorized_ref_token.as_str();
        if !token.is_empty() && rest.starts_with(token) {
            out.push_str(token);
            rest = &rest[token.len()..];
            continue;
        }
        let mut replaced = false;
        for marker in &markers {
            if rest.starts_with(*marker) {
                out.push_str(REDACTION_PLACEHOLDER);
                rest = &rest[(*marker).len()..];
                replaced = true;
                break;
            }
        }
        if replaced {
            continue;
        }
        let ch = rest.chars().next().expect("non-empty rest yields one char");
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

/// Recursively mask every string — object keys and values alike — inside a
/// JSON value. Use it for cache entries and debug payloads so nested fields
/// never escape the masking policy.
pub fn mask_json_value(policy: &MaskingPolicy, value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => serde_json::Value::String(mask_value(policy, text)),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| mask_json_value(policy, item))
                .collect(),
        ),
        serde_json::Value::Object(entries) => serde_json::Value::Object(
            entries
                .iter()
                .map(|(key, item)| (mask_value(policy, key), mask_json_value(policy, item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Export a [`ProofBundle`] as a fully masked JSON value: every string
/// surface — locators, errors, filenames, logical paths, the shareable
/// summary (including nested JSON carried inside it), attachment fields, and
/// origin references — has been passed through [`mask_value`] recursively.
///
/// The returned value still carries the [`MaskingPolicy::authorized_ref_token`]
/// wherever it appeared, so privileged resolution remains possible.
pub fn export_masked_view(policy: &MaskingPolicy, bundle: &ProofBundle) -> serde_json::Value {
    let serialized = serde_json::to_value(bundle).unwrap_or_default();
    mask_json_value(policy, &serialized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_with_locators(left: Vec<String>, right: Vec<String>) -> ProofBundle {
        ProofBundle {
            engine_revision: "engine/1".to_string(),
            input_digest: ContentRevision::of_bytes(b"input"),
            rule_version: "rules/1".to_string(),
            effective_rule_digest: ContentRevision::of_bytes(b"rules"),
            left_locators: left,
            right_locators: right,
            coverage_complete: true,
            errors: Vec::new(),
            attachments: Vec::new(),
            shareable_redacted_summary: "summary".to_string(),
            recomputable_origin_refs: Vec::new(),
            bundle_integrity_digest: ContentRevision(String::new()),
        }
    }

    #[test]
    fn cross_list_boundary_shift_changes_bundle_digest() {
        let first = bundle_with_locators(vec!["a".to_string(), "b".to_string()], Vec::new());
        let shifted = bundle_with_locators(vec!["a".to_string()], vec!["b".to_string()]);
        assert_ne!(
            compute_bundle_integrity_digest(&first),
            compute_bundle_integrity_digest(&shifted)
        );
        let sealed_first = assemble_proof_bundle(&first);
        let sealed_shifted = assemble_proof_bundle(&shifted);
        assert_ne!(
            sealed_first.bundle_integrity_digest,
            sealed_shifted.bundle_integrity_digest
        );
        // Each sealed bundle still verifies against its own bytes.
        assert!(verify_proof_bundle(&sealed_first, true).integrity_ok);
        assert!(verify_proof_bundle(&sealed_shifted, true).integrity_ok);
    }

    #[test]
    fn attachment_count_is_bound_into_the_bundle_digest() {
        let empty = bundle_with_locators(Vec::new(), Vec::new());
        let mut one = empty.clone();
        one.attachments.push(ProofAttachment {
            attachment_id: "att-1".to_string(),
            logical_path: "evidence/a.txt".to_string(),
            digest: ContentRevision::of_bytes(b"evidence"),
            authorized_to_share: true,
        });
        assert_ne!(
            compute_bundle_integrity_digest(&empty),
            compute_bundle_integrity_digest(&one)
        );
    }

    #[test]
    fn overlapping_markers_redact_longest_match_without_suffix_leak() {
        let policy = MaskingPolicy {
            sensitive_markers: vec!["tok".to_string(), "tok_secret_123".to_string()],
            authorized_ref_token: String::new(),
        };
        let masked = mask_value(&policy, "key=tok_secret_123");
        assert_eq!(masked, format!("key={REDACTION_PLACEHOLDER}"));
        assert!(!masked.contains("secret"));
        assert!(!masked.contains("_123"));
        // Reversed declaration order behaves identically.
        let reversed = MaskingPolicy {
            sensitive_markers: vec!["tok_secret_123".to_string(), "tok".to_string()],
            authorized_ref_token: String::new(),
        };
        assert_eq!(mask_value(&reversed, "key=tok_secret_123"), masked);
        // Multi-byte markers still match at character boundaries.
        let unicode_policy = MaskingPolicy {
            sensitive_markers: vec!["密钥".to_string(), "密钥令牌".to_string()],
            authorized_ref_token: String::new(),
        };
        assert_eq!(
            mask_value(&unicode_policy, "x密钥令牌y密钥z"),
            format!("x{REDACTION_PLACEHOLDER}y{REDACTION_PLACEHOLDER}z")
        );
    }
}
