//! Integration tests for the T04 comparison request/result contract (V04).
//!
//! Covers the versioned schema and JSON roundtrips, quick metadata-only
//! comparisons, byte-vs-semantic verdicts, resource limits, cancellation,
//! stale sources, result safety invariants that refuse to promote an unknown
//! into a verified match, request validation and machine-readable error codes.

use diff_core::text::TEXT_ADAPTER_VERSION;
use diff_core::Cancel;
use diff_core::{
    compare_pair, Basis, ByteSpan, BytesVerdict, CompareInputs, CompareMode, CompareRequest,
    CompareResult, ContentRevision, CoverageState, ErrorCode, FallbackReason, GapReason,
    Importance, LimitKind, Limits, MetadataCheck, ProfileRef, QuickVerdict, RegexReplacement,
    RunState, SemanticVerdict, Side, SourceInput, TextAlgorithm, TextRules, SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Assert the invariants every result returned by `compare_pair` must satisfy.
fn assert_valid_result(result: &CompareResult) {
    assert_eq!(
        result.validate(),
        Ok(()),
        "result must satisfy contract invariants: {result:?}"
    );
    assert!(
        !result.applicable,
        "read-only kernel must always report applicable=false: {result:?}"
    );
}

/// Run `compare_pair` with a clear cancellation flag and assert the result
/// invariants.
fn run_ok(request: &CompareRequest, left: &[u8], right: &[u8]) -> CompareResult {
    let cancel = AtomicBool::new(false);
    let result = compare_pair(
        request,
        CompareInputs { left, right },
        &cancel as &dyn Cancel,
    );
    assert_valid_result(&result);
    result
}

/// Build a semantic-mode request with the default profile and limits.
fn semantic_request(ignore_case: bool) -> CompareRequest {
    CompareRequest::new(
        "req-contract-semantic",
        "scope/contract.txt",
        CompareMode::Semantic,
        SourceInput::new("left.txt"),
        SourceInput::new("right.txt"),
    )
    .with_text_rules(TextRules {
        ignore_case,
        ..TextRules::default()
    })
}

/// Serialize a real result to JSON, deserialize it back, assert equality and
/// return the JSON value for wire-format assertions.
fn assert_result_json_roundtrip(result: &CompareResult) -> Value {
    let json = serde_json::to_string(result).expect("result must serialize to JSON");
    let back: CompareResult =
        serde_json::from_str(&json).expect("serialized result must deserialize");
    assert_eq!(
        &back, result,
        "result JSON roundtrip must preserve every field"
    );

    let value = serde_json::to_value(result).expect("result must convert to JSON value");
    let back_value = serde_json::to_value(&back).expect("deserialized result to JSON value");
    assert_eq!(
        value, back_value,
        "JSON values must be equal independent of key order"
    );
    assert_eq!(value["schema_version"], json!("diff-engine/1"));
    assert_eq!(
        value["applicable"],
        json!(false),
        "JSON must carry applicable=false"
    );
    value
}

/// Assert that a wire string is lowercase snake_case.
fn assert_snake_case(value: &str, context: &str) {
    assert!(!value.is_empty(), "{context}: value must not be empty");
    assert!(
        value
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_'),
        "{context}: `{value}` must be lowercase snake_case"
    );
    assert!(
        !value.starts_with('_') && !value.ends_with('_') && !value.contains("__"),
        "{context}: `{value}` must not have empty underscore segments"
    );
}

/// Assert that `validate()` rejects a deliberately tampered result.
fn assert_invalid_result(result: &CompareResult, context: &str) {
    let error = result
        .validate()
        .expect_err(&format!("{context}: validate() must reject this result"));
    assert!(
        !error.is_empty(),
        "{context}: validation error must explain the violation"
    );
}

/// Assert the shared shape of a quick metadata-only result.
fn assert_quick_result(result: &CompareResult, expected: MetadataCheck) {
    assert_valid_result(result);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.mode, CompareMode::Quick);
    assert_eq!(result.metadata, Some(expected));
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.bytes.basis, Basis::Metadata);
    assert_eq!(result.bytes.coverage, CoverageState::None);
    assert_ne!(
        result.bytes.verdict,
        BytesVerdict::Same,
        "metadata-only comparison must never claim byte equality"
    );
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.semantic.basis, Basis::Metadata);
    assert_eq!(result.semantic.coverage, CoverageState::None);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.bytes, CoverageState::None);
    assert_eq!(result.coverage.semantic, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::QuickMetadataOnly));
    assert!(result.coverage.checked_left.is_empty());
    assert!(result.coverage.checked_right.is_empty());
    assert!(result.changes.is_empty());
    assert!(result.errors.is_empty());
    assert!(result.left.revision.is_none());
    assert!(result.right.revision.is_none());
    assert!(!result.applicable);
}

/// A valid completed semantic result with different bytes but equivalent text.
fn semantic_equivalent_result() -> CompareResult {
    run_ok(&semantic_request(true), b"Foo\n", b"foo\n")
}

/// A valid completed semantic result with different bytes and different text.
fn semantic_different_result() -> CompareResult {
    run_ok(&semantic_request(true), b"Foo\n", b"Bar\n")
}

/// A valid completed result where invalid UTF-8 keeps bytes different and
/// semantic unknown.
fn decode_fallback_result() -> CompareResult {
    run_ok(&semantic_request(true), &[0xFF], &[0xFE])
}

// ---------------------------------------------------------------------------
// V04.1 Schema version and serialization roundtrips
// ---------------------------------------------------------------------------

#[test]
fn schema_version_constant_and_handwritten_request_roundtrip() {
    assert_eq!(SCHEMA_VERSION, "diff-engine/1");

    let raw = r##"{
        "schema_version": "diff-engine/1",
        "request_id": "req-contract-json-1",
        "scope": "docs/example.txt",
        "left": {
            "locator": "left/example.txt",
            "expected_revision": "blake3:1111111111111111111111111111111111111111111111111111111111111111",
            "size_bytes": 12,
            "modified_unix_seconds": 1700000000
        },
        "right": {
            "locator": "right/example.txt",
            "size_bytes": 12,
            "modified_unix_seconds": 1700000001
        },
        "mode": "semantic",
        "profile": { "id": "text/default", "rule_revision": "rev-7" },
        "rules": {
            "text": {
                "ignore_case": true,
                "ignore_leading_whitespace": false,
                "ignore_embedded_whitespace": true,
                "ignore_trailing_whitespace": true,
                "ignore_all_whitespace": false,
                "ignore_line_endings": false,
                "replacements": [
                    { "pattern": "foo", "replacement": "bar" },
                    { "pattern": "([0-9]+)", "replacement": "#$1" }
                ],
                "algorithm": "myers_minimal"
            }
        },
        "options": { "include_changes": false },
        "limits": {
            "read_bytes": 1024,
            "decode_item_bytes": 512,
            "return_bytes": 256,
            "max_changes": 10,
            "time_ms": 500
        },
        "fallbacks": { "allow_byte_fallback_on_decode_error": false }
    }"##;

    let request: CompareRequest =
        serde_json::from_str(raw).expect("handwritten request JSON must deserialize");

    assert_eq!(request.schema_version, "diff-engine/1");
    assert_eq!(request.request_id, "req-contract-json-1");
    assert_eq!(request.scope, "docs/example.txt");
    assert_eq!(request.left.locator, "left/example.txt");
    assert_eq!(
        request.left.expected_revision,
        Some(ContentRevision(
            "blake3:1111111111111111111111111111111111111111111111111111111111111111".to_string()
        ))
    );
    assert_eq!(request.left.size_bytes, Some(12));
    assert_eq!(request.left.modified_unix_seconds, Some(1_700_000_000));
    assert_eq!(request.right.locator, "right/example.txt");
    assert_eq!(request.right.expected_revision, None);
    assert_eq!(request.right.size_bytes, Some(12));
    assert_eq!(request.right.modified_unix_seconds, Some(1_700_000_001));
    assert_eq!(request.mode, CompareMode::Semantic);
    assert_eq!(request.profile, ProfileRef::new("text/default", "rev-7"));

    let text = &request.rules.text;
    assert!(text.ignore_case);
    assert!(!text.ignore_leading_whitespace);
    assert!(text.ignore_embedded_whitespace);
    assert!(text.ignore_trailing_whitespace);
    assert!(!text.ignore_all_whitespace);
    assert!(!text.ignore_line_endings);
    assert_eq!(
        text.replacements,
        vec![
            RegexReplacement {
                pattern: "foo".to_string(),
                replacement: "bar".to_string(),
            },
            RegexReplacement {
                pattern: "([0-9]+)".to_string(),
                replacement: "#$1".to_string(),
            },
        ]
    );
    assert_eq!(text.algorithm, TextAlgorithm::MyersMinimal);

    assert!(!request.options.include_changes);
    assert_eq!(
        request.limits,
        Limits {
            read_bytes: 1024,
            decode_item_bytes: 512,
            return_bytes: 256,
            max_changes: 10,
            time_ms: 500,
        }
    );
    assert!(!request.fallbacks.allow_byte_fallback_on_decode_error);
    assert_eq!(request.validate(), Ok(()));

    // serialize -> deserialize roundtrip, compared both by value and as JSON.
    let serialized = serde_json::to_string(&request).expect("request must serialize");
    let from_string: CompareRequest =
        serde_json::from_str(&serialized).expect("serialized request must deserialize");
    assert_eq!(
        request, from_string,
        "request string roundtrip must preserve all fields"
    );

    let value = serde_json::to_value(&request).expect("request to JSON value");
    let from_value: CompareRequest =
        serde_json::from_value(value.clone()).expect("JSON value must deserialize");
    assert_eq!(
        request, from_value,
        "request value roundtrip must preserve all fields"
    );
    assert_eq!(
        value,
        serde_json::to_value(&from_value).expect("re-serialized request value"),
        "JSON values must be equal independent of key order"
    );

    // Pin the wire spellings used by the handwritten fixture.
    assert_eq!(value["schema_version"], json!("diff-engine/1"));
    assert_eq!(value["mode"], json!("semantic"));
    assert_eq!(value["rules"]["text"]["algorithm"], json!("myers_minimal"));
    assert_eq!(value["rules"]["text"]["ignore_line_endings"], json!(false));
    assert_eq!(
        value["rules"]["text"]["replacements"],
        json!([
            { "pattern": "foo", "replacement": "bar" },
            { "pattern": "([0-9]+)", "replacement": "#$1" }
        ])
    );
}

#[test]
fn compare_result_json_roundtrip_and_verdict_strings() {
    // Real semantic result with different bytes and located changes.
    let semantic_equivalent = run_ok(&semantic_request(true), b"Foo\n", b"foo\n");
    let value = assert_result_json_roundtrip(&semantic_equivalent);
    assert_eq!(value["state"], json!("completed"));
    assert_eq!(value["bytes"]["verdict"], json!("different"));
    assert_eq!(value["bytes"]["basis"], json!("bytewise"));
    assert_eq!(value["bytes"]["coverage"], json!("complete"));
    assert_eq!(value["semantic"]["verdict"], json!("equivalent"));
    assert_eq!(value["semantic"]["basis"], json!("text_rules"));
    assert_eq!(value["semantic"]["coverage"], json!("complete"));
    assert!(
        value["changes"]
            .as_array()
            .is_some_and(|changes| !changes.is_empty()),
        "JSON must carry the located changes: {value}"
    );

    // Same bytes: byte layer reports `same`, semantic layer `equivalent`.
    let identical = run_ok(&semantic_request(true), b"Foo\n", b"Foo\n");
    let identical_value = assert_result_json_roundtrip(&identical);
    assert_eq!(identical_value["state"], json!("completed"));
    assert_eq!(identical_value["bytes"]["verdict"], json!("same"));
    assert_eq!(identical_value["semantic"]["verdict"], json!("equivalent"));

    // Semantic difference: both layers report `different`.
    let different = run_ok(&semantic_request(true), b"Foo\n", b"Bar\n");
    let different_value = assert_result_json_roundtrip(&different);
    assert_eq!(different_value["state"], json!("completed"));
    assert_eq!(different_value["bytes"]["verdict"], json!("different"));
    assert_eq!(different_value["semantic"]["verdict"], json!("different"));
    assert!(different
        .changes
        .iter()
        .any(|change| change.importance == Importance::Major));

    // Unknown (quick metadata-only) result wire format.
    let quick_request = CompareRequest::new(
        "req-json-quick",
        "scope/quick.txt",
        CompareMode::Quick,
        SourceInput::new("left").with_metadata(2, Some(10)),
        SourceInput::new("right").with_metadata(2, Some(10)),
    );
    let quick = run_ok(&quick_request, b"AB", b"AC");
    let quick_value = assert_result_json_roundtrip(&quick);
    assert_eq!(quick_value["state"], json!("completed"));
    assert_eq!(quick_value["bytes"]["verdict"], json!("unknown"));
    assert_eq!(quick_value["semantic"]["verdict"], json!("unknown"));
    assert_eq!(quick_value["metadata"]["verdict"], json!("metadata_match"));
    assert_eq!(
        quick_value["coverage"]["reason"],
        json!("quick_metadata_only")
    );

    // The JSON strings for `same` and `unknown` must be distinguishable.
    let same_verdict = identical_value["bytes"]["verdict"]
        .as_str()
        .expect("bytes verdict must be a JSON string");
    let unknown_verdict = quick_value["bytes"]["verdict"]
        .as_str()
        .expect("bytes verdict must be a JSON string");
    assert_eq!(same_verdict, "same");
    assert_eq!(unknown_verdict, "unknown");
    assert_ne!(
        same_verdict, unknown_verdict,
        "same and unknown must serialize to distinct strings"
    );
    assert_ne!(
        serde_json::to_string(&identical).expect("serialize identical result"),
        serde_json::to_string(&quick).expect("serialize quick result"),
        "same and unknown results must be distinguishable as JSON"
    );

    // Failed, cancelled, stale and decode-fallback results also roundtrip.
    let zero_time = Limits {
        time_ms: 0,
        ..Limits::default()
    };
    let failed = run_ok(
        &semantic_request(true).with_limits(zero_time),
        b"Foo\n",
        b"foo\n",
    );
    let failed_value = assert_result_json_roundtrip(&failed);
    assert_eq!(failed_value["state"], json!("failed"));
    assert_eq!(failed_value["errors"][0]["code"], json!("limit_exceeded"));
    assert_eq!(failed_value["errors"][0]["limit"], json!("time"));
    assert_eq!(failed_value["coverage"]["reason"], json!("limit_exceeded"));

    let cancel = AtomicBool::new(true);
    let cancelled = compare_pair(
        &semantic_request(true),
        CompareInputs {
            left: b"Foo\n",
            right: b"foo\n",
        },
        &cancel as &dyn Cancel,
    );
    assert_valid_result(&cancelled);
    let cancelled_value = assert_result_json_roundtrip(&cancelled);
    assert_eq!(cancelled_value["state"], json!("cancelled"));
    assert_eq!(cancelled_value["coverage"]["reason"], json!("cancelled"));
    assert_eq!(cancelled_value["errors"], json!([]));

    let mut stale_request = semantic_request(true);
    stale_request.left.expected_revision = Some(ContentRevision::of_bytes(b"OLD"));
    let stale = run_ok(&stale_request, b"Foo\n", b"foo\n");
    let stale_value = assert_result_json_roundtrip(&stale);
    assert_eq!(stale_value["state"], json!("stale"));
    assert_eq!(stale_value["coverage"]["reason"], json!("stale_revision"));
    assert_eq!(stale_value["errors"][0]["code"], json!("stale_revision"));

    let fallback = decode_fallback_result();
    let fallback_value = assert_result_json_roundtrip(&fallback);
    assert_eq!(fallback_value["state"], json!("completed"));
    assert_eq!(fallback_value["semantic"]["verdict"], json!("unknown"));
    assert_eq!(fallback_value["fallback_reason"], json!("decode_error"));
    assert_eq!(fallback_value["errors"][0]["code"], json!("decode_error"));

    // Every asserted verdict/state/reason wire string must be snake_case.
    for wire in [
        same_verdict,
        unknown_verdict,
        "different",
        "equivalent",
        "metadata_match",
        "quick_metadata_only",
        "completed",
        "failed",
        "cancelled",
        "stale",
        "limit_exceeded",
        "time",
        "stale_revision",
        "decode_error",
    ] {
        assert_snake_case(wire, "result wire string");
    }
}

#[test]
fn result_echoes_request_identity_and_profile() {
    let limits = Limits {
        read_bytes: 1024,
        decode_item_bytes: 16,
        return_bytes: 64,
        max_changes: 2,
        time_ms: 5_000,
    };
    let request = CompareRequest::new(
        "req-echo-1",
        "scope/echo.txt",
        CompareMode::Semantic,
        SourceInput::new("left/echo.txt"),
        SourceInput::new("right/echo.txt"),
    )
    .with_text_rules(TextRules {
        ignore_case: true,
        ..TextRules::default()
    })
    .with_profile(ProfileRef::new("text/custom", "rev-9"))
    .with_limits(limits.clone());

    let result = run_ok(&request, b"Foo\n", b"foo\n");
    assert_eq!(result.schema_version, SCHEMA_VERSION);
    assert_eq!(result.request_id, "req-echo-1");
    assert_eq!(result.scope, "scope/echo.txt");
    assert_eq!(result.mode, CompareMode::Semantic);
    assert_eq!(result.profile_id, "text/custom");
    assert_eq!(result.rule_revision, "rev-9");
    assert_eq!(
        result.adapter_version.as_deref(),
        Some(TEXT_ADAPTER_VERSION)
    );
    assert_eq!(result.left.locator, "left/echo.txt");
    assert_eq!(result.right.locator, "right/echo.txt");
    assert_eq!(result.left.size_bytes, Some(4));
    assert_eq!(result.right.size_bytes, Some(4));
    assert_eq!(
        result.left.revision,
        Some(ContentRevision::of_bytes(b"Foo\n"))
    );
    assert_eq!(
        result.right.revision,
        Some(ContentRevision::of_bytes(b"foo\n"))
    );
    assert_eq!(result.limits_applied, limits);

    assert_result_json_roundtrip(&result);
}

// ---------------------------------------------------------------------------
// V04.2 Quick metadata match does not read content
// ---------------------------------------------------------------------------

#[test]
fn quick_metadata_match_never_reads_content() {
    let request = CompareRequest::new(
        "req-quick-match",
        "same-metadata.txt",
        CompareMode::Quick,
        SourceInput::new("left.bin").with_metadata(2, Some(1_700_000_000)),
        SourceInput::new("right.bin").with_metadata(2, Some(1_700_000_000)),
    );

    // Declared metadata matches, but the actual bytes differ (AB vs AC).
    let result = run_ok(&request, b"AB", b"AC");

    assert_quick_result(
        &result,
        MetadataCheck {
            verdict: QuickVerdict::MetadataMatch,
            size_equal: true,
            mtime_equal: Some(true),
        },
    );
    assert_eq!(result.coverage.unchecked_left, vec![ByteSpan::of_len(2)]);
    assert_eq!(result.coverage.unchecked_right, vec![ByteSpan::of_len(2)]);

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["state"], json!("completed"));
    assert_eq!(value["bytes"]["verdict"], json!("unknown"));
    assert_eq!(value["bytes"]["basis"], json!("metadata"));
    assert_eq!(value["semantic"]["verdict"], json!("unknown"));
    assert_eq!(value["metadata"]["verdict"], json!("metadata_match"));
    assert_eq!(value["metadata"]["size_equal"], json!(true));
    assert_eq!(value["metadata"]["mtime_equal"], json!(true));
    assert_eq!(value["coverage"]["reason"], json!("quick_metadata_only"));
}

#[test]
fn quick_metadata_different_cases() {
    // Size differs, mtime equal.
    let request = CompareRequest::new(
        "req-quick-size-diff",
        "scope.txt",
        CompareMode::Quick,
        SourceInput::new("left").with_metadata(2, Some(100)),
        SourceInput::new("right").with_metadata(3, Some(100)),
    );
    let result = run_ok(&request, b"AB", b"ABC");
    assert_quick_result(
        &result,
        MetadataCheck {
            verdict: QuickVerdict::MetadataDifferent,
            size_equal: false,
            mtime_equal: Some(true),
        },
    );
    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["metadata"]["verdict"], json!("metadata_different"));
    assert_eq!(value["bytes"]["verdict"], json!("unknown"));

    // Same size, mtime differs.
    let request = CompareRequest::new(
        "req-quick-mtime-diff",
        "scope.txt",
        CompareMode::Quick,
        SourceInput::new("left").with_metadata(2, Some(100)),
        SourceInput::new("right").with_metadata(2, Some(101)),
    );
    let result = run_ok(&request, b"AB", b"AB");
    assert_quick_result(
        &result,
        MetadataCheck {
            verdict: QuickVerdict::MetadataDifferent,
            size_equal: true,
            mtime_equal: Some(false),
        },
    );

    // Mtime missing on one side: mtime_equal is None and only size decides.
    let request = CompareRequest::new(
        "req-quick-mtime-missing-match",
        "scope.txt",
        CompareMode::Quick,
        SourceInput::new("left").with_metadata(2, Some(100)),
        SourceInput::new("right").with_metadata(2, None),
    );
    let result = run_ok(&request, b"AB", b"AC");
    assert_quick_result(
        &result,
        MetadataCheck {
            verdict: QuickVerdict::MetadataMatch,
            size_equal: true,
            mtime_equal: None,
        },
    );
    assert_ne!(result.bytes.verdict, BytesVerdict::Same);

    // Mtime missing and sizes differ: still MetadataDifferent.
    let request = CompareRequest::new(
        "req-quick-mtime-missing-diff",
        "scope.txt",
        CompareMode::Quick,
        SourceInput::new("left").with_metadata(2, None),
        SourceInput::new("right").with_metadata(3, None),
    );
    let result = run_ok(&request, b"AB", b"ABC");
    assert_quick_result(
        &result,
        MetadataCheck {
            verdict: QuickVerdict::MetadataDifferent,
            size_equal: false,
            mtime_equal: None,
        },
    );

    // No metadata declared at all: unknown sizes cannot match.
    let request = CompareRequest::new(
        "req-quick-no-metadata",
        "scope.txt",
        CompareMode::Quick,
        SourceInput::new("left"),
        SourceInput::new("right"),
    );
    let result = run_ok(&request, b"AB", b"AB");
    assert_quick_result(
        &result,
        MetadataCheck {
            verdict: QuickVerdict::MetadataDifferent,
            size_equal: false,
            mtime_equal: None,
        },
    );
}

// ---------------------------------------------------------------------------
// V04.3 Bytes different but semantically equivalent
// ---------------------------------------------------------------------------

#[test]
fn semantic_equivalent_despite_byte_difference() {
    let request = semantic_request(true);
    let result = run_ok(&request, b"Foo\n", b"foo\n");

    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.mode, CompareMode::Semantic);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.semantic.basis, Basis::TextRules);
    assert_eq!(result.semantic.coverage, CoverageState::Complete);
    assert_eq!(result.coverage.state, CoverageState::Complete);
    assert_eq!(result.coverage.bytes, CoverageState::Complete);
    assert_eq!(result.coverage.semantic, CoverageState::Complete);
    assert_eq!(result.coverage.reason, None);
    assert_eq!(
        result.adapter_version.as_deref(),
        Some(TEXT_ADAPTER_VERSION)
    );

    assert!(
        !result.changes.is_empty(),
        "raw byte difference under ignored case must be located: {result:?}"
    );
    assert!(
        result
            .changes
            .iter()
            .all(|change| change.importance == Importance::Minor),
        "ignored case differences must all be Minor: {:?}",
        result.changes
    );
    assert_eq!(result.total_changes, Some(result.changes.len() as u64));
    assert!(!result.changes_truncated);
    assert!(!result.has_more);
    assert!(result.errors.is_empty());

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["bytes"]["verdict"], json!("different"));
    assert_eq!(value["semantic"]["verdict"], json!("equivalent"));
    assert_eq!(value["state"], json!("completed"));
}

#[test]
fn identical_bytes_semantic_equivalent_with_no_changes() {
    let request = semantic_request(true);
    let result = run_ok(&request, b"Foo\n", b"Foo\n");

    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.semantic.basis, Basis::TextRules);
    assert_eq!(result.semantic.coverage, CoverageState::Complete);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(0));
    assert!(!result.changes_truncated);
    assert!(!result.has_more);
    assert!(result.errors.is_empty());

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["bytes"]["verdict"], json!("same"));
    assert_eq!(value["semantic"]["verdict"], json!("equivalent"));
}

// ---------------------------------------------------------------------------
// V04.4 Resource limits are distinguishable
// ---------------------------------------------------------------------------

#[test]
fn read_bytes_limit_exceeded() {
    let limits = Limits {
        read_bytes: 3,
        ..Limits::default()
    };
    let request = semantic_request(true).with_limits(limits);
    let result = run_ok(&request, b"0123456789", b"0123456789");

    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
    assert!(result.coverage.checked_left.is_empty());
    assert!(result.coverage.checked_right.is_empty());
    assert!(result.changes.is_empty());
    assert_eq!(result.limits_applied.read_bytes, 3);

    assert_eq!(result.errors.len(), 1);
    let error = &result.errors[0];
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert_eq!(error.limit, Some(LimitKind::ReadBytes));

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["state"], json!("failed"));
    assert_eq!(value["bytes"]["verdict"], json!("unknown"));
    assert_eq!(value["semantic"]["verdict"], json!("unknown"));
    assert_eq!(value["coverage"]["reason"], json!("limit_exceeded"));
    assert_eq!(value["errors"][0]["code"], json!("limit_exceeded"));
    assert_eq!(value["errors"][0]["limit"], json!("read_bytes"));
}

#[test]
fn decode_item_bytes_limit_exceeded_keeps_byte_layer() {
    let limits = Limits {
        decode_item_bytes: 3,
        ..Limits::default()
    };
    let request = semantic_request(false).with_limits(limits);
    // 11-byte lines with a 10-byte body exceed decode_item_bytes=3.
    let result = run_ok(&request, b"abcdefghij\n", b"ABCDEFGHIJ\n");

    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.semantic.basis, Basis::None);
    assert_eq!(result.semantic.coverage, CoverageState::None);
    assert_eq!(result.coverage.state, CoverageState::Partial);
    assert_eq!(result.coverage.bytes, CoverageState::Complete);
    assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
    assert!(result.changes.is_empty());

    assert_eq!(result.errors.len(), 1);
    let error = &result.errors[0];
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert_eq!(error.limit, Some(LimitKind::DecodeItemBytes));
    assert_eq!(error.side, Some(Side::Left));
    assert_eq!(error.span, Some(ByteSpan::new(0, 11)));

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["state"], json!("failed"));
    assert_eq!(value["bytes"]["basis"], json!("bytewise"));
    assert_eq!(value["bytes"]["coverage"], json!("complete"));
    assert_eq!(value["semantic"]["verdict"], json!("unknown"));
    assert_eq!(value["errors"][0]["code"], json!("limit_exceeded"));
    assert_eq!(value["errors"][0]["limit"], json!("decode_item_bytes"));
}

#[test]
fn zero_time_budget_fails_with_time_limit() {
    let limits = Limits {
        time_ms: 0,
        ..Limits::default()
    };
    let request = semantic_request(true).with_limits(limits);
    let result = run_ok(&request, b"Foo\n", b"foo\n");

    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
    assert!(result.changes.is_empty());
    assert_eq!(result.limits_applied.time_ms, 0);

    assert_eq!(result.errors.len(), 1);
    let error = &result.errors[0];
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert_eq!(error.limit, Some(LimitKind::Time));

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["state"], json!("failed"));
    assert_eq!(value["errors"][0]["code"], json!("limit_exceeded"));
    assert_eq!(value["errors"][0]["limit"], json!("time"));
    assert_eq!(value["coverage"]["reason"], json!("limit_exceeded"));
}

// ---------------------------------------------------------------------------
// V04.5 Cancellation is distinguishable
// ---------------------------------------------------------------------------

#[test]
fn pre_cancelled_distinguishable_from_failed_stale_and_unknown() {
    let request = semantic_request(true);

    // Pre-set cancellation flag.
    let cancel = AtomicBool::new(true);
    let cancelled = compare_pair(
        &request,
        CompareInputs {
            left: b"Foo\n",
            right: b"foo\n",
        },
        &cancel as &dyn Cancel,
    );
    assert_valid_result(&cancelled);
    assert_eq!(cancelled.state, RunState::Cancelled);
    assert_eq!(cancelled.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(cancelled.bytes.basis, Basis::None);
    assert_eq!(cancelled.bytes.coverage, CoverageState::None);
    assert_eq!(cancelled.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(cancelled.semantic.basis, Basis::None);
    assert_eq!(cancelled.semantic.coverage, CoverageState::None);
    assert_eq!(cancelled.coverage.state, CoverageState::None);
    assert_eq!(cancelled.coverage.reason, Some(GapReason::Cancelled));
    assert!(cancelled.coverage.checked_left.is_empty());
    assert!(cancelled.coverage.checked_right.is_empty());
    assert!(cancelled.changes.is_empty());
    assert!(cancelled.errors.is_empty());
    assert_eq!(cancelled.limits_applied, request.limits);

    // Failed (zero time budget).
    let failed_limits = Limits {
        time_ms: 0,
        ..Limits::default()
    };
    let failed = run_ok(
        &semantic_request(true).with_limits(failed_limits),
        b"Foo\n",
        b"foo\n",
    );
    assert_eq!(failed.state, RunState::Failed);
    assert_eq!(failed.coverage.reason, Some(GapReason::LimitExceeded));
    assert_eq!(failed.errors[0].code, ErrorCode::LimitExceeded);

    // Stale (declared revision does not match the actual bytes).
    let mut stale_request = semantic_request(true);
    stale_request.left.expected_revision = Some(ContentRevision::of_bytes(b"OLD"));
    let stale = run_ok(&stale_request, b"Foo\n", b"foo\n");
    assert_eq!(stale.state, RunState::Stale);
    assert_eq!(stale.coverage.reason, Some(GapReason::StaleRevision));
    assert_eq!(stale.errors[0].code, ErrorCode::StaleRevision);

    // Unknown layers with a completed metadata-only comparison.
    let quick_request = CompareRequest::new(
        "req-quick-distinct",
        "scope.txt",
        CompareMode::Quick,
        SourceInput::new("left").with_metadata(4, Some(10)),
        SourceInput::new("right").with_metadata(4, Some(10)),
    );
    let quick = run_ok(&quick_request, b"Foo\n", b"foo\n");
    assert_eq!(quick.state, RunState::Completed);
    assert_eq!(quick.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(quick.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(quick.coverage.reason, Some(GapReason::QuickMetadataOnly));

    // States and gap reasons are pairwise distinct.
    let states = [cancelled.state, failed.state, stale.state, quick.state];
    let reasons = [
        cancelled.coverage.reason,
        failed.coverage.reason,
        stale.coverage.reason,
        quick.coverage.reason,
    ];
    for i in 0..states.len() {
        for j in (i + 1)..states.len() {
            assert_ne!(
                states[i], states[j],
                "states {i} and {j} must be distinguishable"
            );
            assert_ne!(
                reasons[i], reasons[j],
                "gap reasons {i} and {j} must be distinguishable"
            );
        }
    }

    let cancelled_value = assert_result_json_roundtrip(&cancelled);
    assert_eq!(cancelled_value["state"], json!("cancelled"));
    assert_eq!(cancelled_value["coverage"]["reason"], json!("cancelled"));
    assert_eq!(cancelled_value["bytes"]["verdict"], json!("unknown"));
    assert_eq!(cancelled_value["semantic"]["verdict"], json!("unknown"));
    assert_eq!(cancelled_value["errors"], json!([]));

    let failed_value = assert_result_json_roundtrip(&failed);
    assert_eq!(failed_value["state"], json!("failed"));
    assert_eq!(failed_value["coverage"]["reason"], json!("limit_exceeded"));
    let stale_value = assert_result_json_roundtrip(&stale);
    assert_eq!(stale_value["state"], json!("stale"));
    assert_eq!(stale_value["coverage"]["reason"], json!("stale_revision"));
    let quick_value = assert_result_json_roundtrip(&quick);
    assert_eq!(
        quick_value["coverage"]["reason"],
        json!("quick_metadata_only")
    );
}

// ---------------------------------------------------------------------------
// V04.6 Stale sources are distinguishable
// ---------------------------------------------------------------------------

#[test]
fn stale_expected_revision_detected() {
    let mut request = semantic_request(true);
    request.left.expected_revision = Some(ContentRevision::of_bytes(b"OLD"));

    // Actual bytes are equal to each other but differ from the declared revision.
    let result = run_ok(&request, b"NEW", b"NEW");

    assert_eq!(result.state, RunState::Stale);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.bytes.basis, Basis::None);
    assert_eq!(result.bytes.coverage, CoverageState::None);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.semantic.basis, Basis::None);
    assert_eq!(result.semantic.coverage, CoverageState::None);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::StaleRevision));
    assert!(result.changes.is_empty());

    assert_eq!(result.errors.len(), 1);
    let error = &result.errors[0];
    assert_eq!(error.code, ErrorCode::StaleRevision);
    assert_eq!(error.side, Some(Side::Left));
    assert_eq!(error.limit, None);

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["state"], json!("stale"));
    assert_eq!(value["bytes"]["verdict"], json!("unknown"));
    assert_eq!(value["semantic"]["verdict"], json!("unknown"));
    assert_eq!(value["coverage"]["reason"], json!("stale_revision"));
    assert_eq!(value["errors"][0]["code"], json!("stale_revision"));
}

#[test]
fn stale_declared_size_detected() {
    // Left side declares a size that does not match its actual 3 bytes.
    let mut request = semantic_request(true);
    request.left.size_bytes = Some(99);
    let result = run_ok(&request, b"NEW", b"NEW");

    assert_eq!(result.state, RunState::Stale);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::StaleRevision));
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::StaleRevision);
    assert_eq!(result.errors[0].side, Some(Side::Left));
    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["state"], json!("stale"));
    assert_eq!(value["coverage"]["reason"], json!("stale_revision"));

    // Right side declares a mismatching size.
    let mut request = semantic_request(true);
    request.right.size_bytes = Some(2);
    let result = run_ok(&request, b"NEW", b"NEW");
    assert_eq!(result.state, RunState::Stale);
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::StaleRevision);
    assert_eq!(result.errors[0].side, Some(Side::Right));
    assert_result_json_roundtrip(&result);

    // Matching declared sizes do not trigger stale.
    let mut request = semantic_request(true);
    request.left.size_bytes = Some(3);
    request.right.size_bytes = Some(3);
    let result = run_ok(&request, b"Foo", b"Foo");
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
}

// ---------------------------------------------------------------------------
// V04.7 Never promote unknown to same / equivalent
// ---------------------------------------------------------------------------

#[test]
fn invalid_utf8_ff_fe_not_promoted_to_equivalent() {
    let request = semantic_request(true);
    let result = run_ok(&request, &[0xFF], &[0xFE]);

    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.semantic.basis, Basis::None);
    assert_eq!(result.semantic.coverage, CoverageState::None);
    assert_eq!(result.fallback_reason, Some(FallbackReason::DecodeError));
    assert_eq!(result.coverage.state, CoverageState::Partial);
    assert_eq!(result.coverage.semantic, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::DecodeError));
    assert!(result.errors.iter().any(|error| {
        error.code == ErrorCode::DecodeError
            && error.side == Some(Side::Left)
            && error.span == Some(ByteSpan::new(0, 1))
    }));

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["bytes"]["verdict"], json!("different"));
    assert_eq!(value["semantic"]["verdict"], json!("unknown"));
    assert_eq!(value["fallback_reason"], json!("decode_error"));
}

#[test]
fn rejects_bytes_same_with_metadata_basis() {
    let mut result = semantic_equivalent_result();
    result.bytes.verdict = BytesVerdict::Same;
    result.bytes.basis = Basis::Metadata;
    assert_invalid_result(&result, "bytes.same with metadata basis must be rejected");
}

#[test]
fn rejects_bytes_same_with_incomplete_coverage() {
    let mut result = semantic_equivalent_result();
    result.bytes.verdict = BytesVerdict::Same;
    result.bytes.basis = Basis::Bytewise;
    result.bytes.coverage = CoverageState::Partial;
    assert_invalid_result(&result, "bytes.same with partial coverage must be rejected");

    result.bytes.coverage = CoverageState::None;
    assert_invalid_result(&result, "bytes.same with no coverage must be rejected");
}

#[test]
fn rejects_semantic_equivalent_with_metadata_basis() {
    let mut result = semantic_equivalent_result();
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    result.semantic.basis = Basis::Metadata;
    assert_invalid_result(
        &result,
        "semantic.equivalent with metadata basis must be rejected",
    );
}

#[test]
fn rejects_applicable_true() {
    let mut result = semantic_equivalent_result();
    result.applicable = true;
    assert_invalid_result(&result, "applicable=true must be rejected");
}

#[test]
fn rejects_metadata_match_with_bytes_same() {
    let mut result = semantic_equivalent_result();
    result.metadata = Some(MetadataCheck {
        verdict: QuickVerdict::MetadataMatch,
        size_equal: true,
        mtime_equal: Some(true),
    });
    result.bytes.verdict = BytesVerdict::Same;
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_invalid_result(&result, "metadata match must not be promoted to bytes.same");
}

#[test]
fn rejects_changes_truncated_without_has_more() {
    let mut result = semantic_equivalent_result();
    assert!(!result.changes_truncated);
    assert!(!result.has_more);
    result.changes_truncated = true;
    result.has_more = false;
    assert_invalid_result(
        &result,
        "changes_truncated=true with has_more=false must be rejected",
    );
}

#[test]
fn rejects_cancelled_with_bytes_different() {
    let mut result = decode_fallback_result();
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    result.state = RunState::Cancelled;
    assert_invalid_result(
        &result,
        "cancelled result with bytes.different must be rejected",
    );
}

#[test]
fn rejects_failed_with_semantic_different() {
    let mut result = semantic_different_result();
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    result.state = RunState::Failed;
    assert_invalid_result(
        &result,
        "failed result with semantic.different must be rejected",
    );
}

// ---------------------------------------------------------------------------
// V04.8 Request validation
// ---------------------------------------------------------------------------

#[test]
fn wrong_schema_version_is_invalid_request() {
    let mut request = semantic_request(true);
    request.schema_version = "diff-engine/0".to_string();
    assert!(request.validate().is_err());

    let result = run_ok(&request, b"Foo\n", b"foo\n");
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.bytes.basis, Basis::None);
    assert_eq!(result.semantic.basis, Basis::None);
    assert_eq!(result.coverage.state, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::InvalidRequest));
    assert!(result.changes.is_empty());
    // Results always carry the canonical schema version.
    assert_eq!(result.schema_version, SCHEMA_VERSION);
    assert_eq!(result.request_id, request.request_id);

    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::InvalidRequest);

    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["schema_version"], json!("diff-engine/1"));
    assert_eq!(value["state"], json!("failed"));
    assert_eq!(value["errors"][0]["code"], json!("invalid_request"));
    assert_eq!(value["coverage"]["reason"], json!("invalid_request"));
}

#[test]
fn empty_request_id_is_invalid_request() {
    for request_id in ["", "   "] {
        let mut request = semantic_request(true);
        request.request_id = request_id.to_string();
        assert!(
            request.validate().is_err(),
            "request_id {request_id:?} must fail request validation"
        );

        let result = run_ok(&request, b"Foo\n", b"foo\n");
        assert_eq!(result.state, RunState::Failed);
        assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(result.bytes.basis, Basis::None);
        assert_eq!(result.semantic.basis, Basis::None);
        assert_eq!(result.coverage.state, CoverageState::None);
        assert_eq!(result.coverage.reason, Some(GapReason::InvalidRequest));
        assert!(result.changes.is_empty());
        assert_eq!(result.request_id, request_id);

        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].code, ErrorCode::InvalidRequest);

        let value = assert_result_json_roundtrip(&result);
        assert_eq!(value["state"], json!("failed"));
        assert_eq!(value["errors"][0]["code"], json!("invalid_request"));
        assert_eq!(value["coverage"]["reason"], json!("invalid_request"));
    }
}

// ---------------------------------------------------------------------------
// V04.9 Error codes are distinct snake_case strings
// ---------------------------------------------------------------------------

#[test]
fn error_codes_are_distinct_snake_case() {
    let cases = [
        (ErrorCode::UnsupportedFormat, "unsupported_format"),
        (ErrorCode::DecodeError, "decode_error"),
        (ErrorCode::AmbiguousKey, "ambiguous_key"),
        (ErrorCode::LimitExceeded, "limit_exceeded"),
        (ErrorCode::ReadError, "read_error"),
        (ErrorCode::StaleRevision, "stale_revision"),
        (ErrorCode::InvalidCursor, "invalid_cursor"),
        (ErrorCode::InvalidRule, "invalid_rule"),
        (ErrorCode::InvalidRequest, "invalid_request"),
    ];

    let mut seen = BTreeSet::new();
    for (code, expected) in cases {
        assert_snake_case(expected, "error code");
        let json = serde_json::to_string(&code).expect("error code must serialize");
        assert_eq!(json, format!("\"{expected}\""));
        assert_eq!(
            serde_json::to_value(code).expect("error code to JSON value"),
            Value::String(expected.to_string())
        );
        let parsed: ErrorCode =
            serde_json::from_str(&json).expect("serialized error code must deserialize");
        assert_eq!(parsed, code);
        assert!(
            seen.insert(expected),
            "duplicate error code wire string `{expected}`"
        );
    }
    assert_eq!(seen.len(), 9);

    // The seven P0 codes must be pairwise distinct.
    let p0 = [
        ErrorCode::UnsupportedFormat,
        ErrorCode::DecodeError,
        ErrorCode::AmbiguousKey,
        ErrorCode::LimitExceeded,
        ErrorCode::ReadError,
        ErrorCode::StaleRevision,
        ErrorCode::InvalidCursor,
    ];
    let p0_strings: BTreeSet<String> = p0
        .iter()
        .map(|code| serde_json::to_string(code).expect("serialize P0 code"))
        .collect();
    assert_eq!(p0_strings.len(), 7, "P0 error codes must be distinct");
    assert_ne!(ErrorCode::InvalidRule, ErrorCode::InvalidRequest);
}

#[test]
fn quick_zero_time_budget_fails_and_ignores_read_budget() {
    let mut time_req = CompareRequest::new(
        "quick-time-zero",
        "scope/quick.bin",
        CompareMode::Quick,
        SourceInput::new("a.bin").with_metadata(2, Some(1_700_000_000)),
        SourceInput::new("b.bin").with_metadata(2, Some(1_700_000_000)),
    );
    time_req.limits.time_ms = 0;
    let timed = run_ok(&time_req, b"AB", b"AC");
    assert_eq!(timed.state, RunState::Failed);
    assert!(timed
        .errors
        .iter()
        .any(|e| e.code == ErrorCode::LimitExceeded && e.limit == Some(LimitKind::Time)));
    assert_eq!(timed.bytes.verdict, BytesVerdict::Unknown);

    // Quick never reads content, so a zero read budget does not block it.
    let mut read_req = CompareRequest::new(
        "quick-read-zero",
        "scope/quick.bin",
        CompareMode::Quick,
        SourceInput::new("a.bin").with_metadata(2, Some(1_700_000_000)),
        SourceInput::new("b.bin").with_metadata(2, Some(1_700_000_000)),
    );
    read_req.limits.read_bytes = 0;
    let quick = run_ok(&read_req, b"AB", b"AC");
    assert_eq!(quick.state, RunState::Completed);
    assert_eq!(
        quick.metadata.as_ref().map(|m| m.verdict),
        Some(QuickVerdict::MetadataMatch)
    );
    assert_eq!(quick.bytes.verdict, BytesVerdict::Unknown);
}

#[test]
fn validate_rejects_cross_layer_and_coverage_contradictions() {
    let base = semantic_equivalent_result();
    assert_valid_result(&base);
    assert!(!base.changes.is_empty());

    // Exact mode cannot carry a semantic verdict.
    let mut exact_with_semantic = base.clone();
    exact_with_semantic.mode = CompareMode::Exact;
    exact_with_semantic.coverage.state = CoverageState::Partial;
    assert_invalid_result(&exact_with_semantic, "exact mode with semantic verdict");

    // Quick mode cannot carry a semantic verdict either.
    let mut quick_with_semantic = base.clone();
    quick_with_semantic.mode = CompareMode::Quick;
    quick_with_semantic.bytes = diff_core::LayerResult {
        verdict: BytesVerdict::Unknown,
        basis: Basis::Metadata,
        coverage: CoverageState::None,
    };
    quick_with_semantic.semantic.basis = Basis::Metadata;
    quick_with_semantic.metadata = Some(MetadataCheck {
        verdict: QuickVerdict::MetadataMatch,
        size_equal: true,
        mtime_equal: Some(true),
    });
    quick_with_semantic.coverage.bytes = CoverageState::None;
    quick_with_semantic.coverage.state = CoverageState::Complete;
    assert_invalid_result(&quick_with_semantic, "quick mode with semantic verdict");

    // coverage layer states must mirror the layer results.
    let mut layer_mismatch = base.clone();
    layer_mismatch.coverage.semantic = CoverageState::Partial;
    assert_invalid_result(&layer_mismatch, "coverage.semantic mismatch");

    // Completed overall coverage state must match the layers.
    let mut state_mismatch = base.clone();
    state_mismatch.semantic = diff_core::LayerResult {
        verdict: SemanticVerdict::Unknown,
        basis: Basis::None,
        coverage: CoverageState::None,
    };
    state_mismatch.coverage.semantic = CoverageState::None;
    state_mismatch.coverage.state = CoverageState::Complete;
    assert_invalid_result(&state_mismatch, "completed overall coverage state mismatch");

    // total_changes may never be smaller than the returned changes.
    let mut bad_total = base.clone();
    bad_total.total_changes = Some(0);
    assert_invalid_result(&bad_total, "total_changes smaller than changes.len");
}

#[test]
fn semantic_adapter_invoked_field_roundtrip_and_backcompat() {
    let semantic = semantic_request(true);
    let result = run_ok(&semantic, b"Foo\n", b"foo\n");
    assert!(result.semantic_adapter_invoked);
    let value = assert_result_json_roundtrip(&result);
    assert_eq!(value["semantic_adapter_invoked"], json!(true));

    // Older JSON without the optional flag deserializes with false.
    let mut legacy = value.clone();
    legacy
        .as_object_mut()
        .expect("result is a JSON object")
        .remove("semantic_adapter_invoked");
    let legacy_result: CompareResult =
        serde_json::from_value(legacy).expect("legacy result JSON must deserialize");
    assert!(!legacy_result.semantic_adapter_invoked);
    assert_eq!(legacy_result.validate(), Ok(()));

    // Exact results never set the flag and omit it from serialized JSON.
    let mut exact = semantic;
    exact.mode = CompareMode::Exact;
    let exact_result = run_ok(&exact, b"Foo\n", b"foo\n");
    assert!(!exact_result.semantic_adapter_invoked);
    let exact_value = assert_result_json_roundtrip(&exact_result);
    assert!(exact_value.get("semantic_adapter_invoked").is_none());

    // A non-semantic result claiming adapter dispatch is invalid.
    let mut malformed = exact_result;
    malformed.semantic_adapter_invoked = true;
    assert!(malformed.validate().is_err());
}

#[test]
fn declared_size_preflight_only_for_empty_slices_and_preserves_stale_precedence() {
    let limits = Limits {
        read_bytes: 10,
        ..Limits::default()
    };
    let mut request = semantic_request(false).with_limits(limits);
    request.left.size_bytes = Some(25);

    // Empty slice + oversized declared size models the directory preflight:
    // the engine rejects the read budget without loading the input.
    let empty = run_ok(&request, b"", b"");
    assert_eq!(empty.state, RunState::Failed);
    assert_eq!(empty.coverage.reason, Some(GapReason::LimitExceeded));
    assert!(empty.errors.iter().any(|error| {
        error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::ReadBytes)
    }));

    // With real bytes within the actual budget, a stale declared size keeps
    // stale-revision precedence instead of becoming a read-budget failure.
    let mut stale_request = request;
    stale_request.left.size_bytes = Some(99);
    let real = run_ok(&stale_request, b"NEW", b"OLD");
    assert_eq!(real.state, RunState::Stale);
    assert!(real
        .errors
        .iter()
        .any(|error| { error.code == ErrorCode::StaleRevision && error.side == Some(Side::Left) }));
}

// ---------------------------------------------------------------------------
// AUD-005: hardened negative invariants of CompareResult::validate()
//
// Every case below takes a real engine result and tampers with exactly one
// field (plus mirror fields where the contract requires consistency), then
// asserts `validate().is_err()`. The positive counterparts — real engine
// results across every state and mode — are asserted valid by the earlier
// tests in this file.
// ---------------------------------------------------------------------------

/// A valid completed quick metadata-only result.
fn quick_match_result() -> CompareResult {
    let request = CompareRequest::new(
        "req-aud-quick",
        "scope/quick.txt",
        CompareMode::Quick,
        SourceInput::new("left.bin").with_metadata(2, Some(10)),
        SourceInput::new("right.bin").with_metadata(2, Some(10)),
    );
    run_ok(&request, b"AB", b"AC")
}

/// A valid completed exact result over differing inputs.
fn exact_different_result() -> CompareResult {
    let request = CompareRequest::new(
        "req-aud-exact",
        "scope/exact.bin",
        CompareMode::Exact,
        SourceInput::new("left.bin"),
        SourceInput::new("right.bin"),
    );
    run_ok(&request, b"AB", b"AC")
}

/// Invariant 1: `Running` is not a terminal result state.
#[test]
fn rejects_running_state() {
    let mut result = semantic_equivalent_result();
    assert_valid_result(&result);
    result.state = RunState::Running;
    assert_invalid_result(&result, "state=Running must be rejected");
}

/// Invariant 2: quick results always report unknown verdicts on both layers,
/// even in a failed state.
#[test]
fn rejects_quick_with_bytes_verdict_promoted() {
    // Use metadata-different quick results so the metadata-promotion rule
    // does not mask the quick-verdict invariant under test.
    let mut result = quick_match_result();
    result.metadata = Some(MetadataCheck {
        verdict: QuickVerdict::MetadataDifferent,
        size_equal: false,
        mtime_equal: Some(true),
    });
    assert_valid_result(&result);

    result.bytes.verdict = BytesVerdict::Same;
    assert_invalid_result(&result, "quick result with bytes.same must be rejected");

    let mut result = quick_match_result();
    result.metadata = Some(MetadataCheck {
        verdict: QuickVerdict::MetadataDifferent,
        size_equal: false,
        mtime_equal: Some(true),
    });
    result.bytes.verdict = BytesVerdict::Different;
    assert_invalid_result(
        &result,
        "quick result with bytes.different must be rejected",
    );
}

/// Invariant 2: a failed quick result still may not carry any layer verdict.
#[test]
fn rejects_failed_quick_with_any_layer_verdict() {
    let mut result = quick_match_result();
    result.state = RunState::Failed;
    result.errors.push(diff_core::CompareError::new(
        ErrorCode::LimitExceeded,
        "time budget exceeded",
    ));
    // MetadataDifferent keeps the metadata-promotion rule from masking the
    // quick-verdict invariant under test.
    result.metadata = Some(MetadataCheck {
        verdict: QuickVerdict::MetadataDifferent,
        size_equal: false,
        mtime_equal: Some(true),
    });
    assert_valid_result(&result);

    result.bytes.verdict = BytesVerdict::Same;
    result.bytes.basis = Basis::Bytewise;
    result.bytes.coverage = CoverageState::Complete;
    result.coverage.bytes = CoverageState::Complete;
    result.coverage.state = CoverageState::Complete;
    assert_invalid_result(
        &result,
        "failed quick result with bytes.same must be rejected",
    );
}

/// Invariant 3a: `bytes.same` forbids a `semantic.different` verdict.
#[test]
fn rejects_bytes_same_with_semantic_different() {
    // Identical inputs give a valid bytes.same + semantic.equivalent base
    // with equal revisions, so only the contradiction under test fires.
    let mut result = run_ok(&semantic_request(true), b"Foo\n", b"Foo\n");
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_valid_result(&result);

    result.semantic.verdict = SemanticVerdict::Different;
    assert_invalid_result(
        &result,
        "bytes.same combined with semantic.different must be rejected",
    );
}

/// Invariant 3b: `bytes.same` requires equal resolved sizes.
#[test]
fn rejects_bytes_same_with_mismatched_sizes() {
    // Identical bytes on both sides with a declared size mismatch: the sizes
    // are the only contradiction, so this isolates the size invariant.
    let mut result = run_ok(&semantic_request(true), b"Foo\n", b"Foo\n");
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_valid_result(&result);

    result.right.size_bytes = Some(result.left.size_bytes.unwrap_or(0) + 1);
    assert_invalid_result(&result, "bytes.same with mismatched sizes must be rejected");
}

/// Invariant 3c: `bytes.same` requires equal revisions when both recorded.
#[test]
fn rejects_bytes_same_with_mismatched_revisions() {
    // Equal bytes on both sides, equal sizes, distinct content revisions:
    // the revision pair is the only contradiction.
    let mut result = run_ok(&semantic_request(true), b"Foo\n", b"Foo\n");
    let left_revision = result.left.revision.clone();
    let right_revision = result.right.revision.clone();
    assert!(left_revision.is_some() && left_revision == right_revision);
    result.right.revision = Some(ContentRevision::of_bytes(b"DIFFERENT"));
    assert_invalid_result(
        &result,
        "bytes.same with mismatched content revisions must be rejected",
    );

    // Restoring equal revisions but keeping mismatched sizes flips the
    // rejection to the size invariant instead.
    result.right.revision = right_revision;
    result.right.size_bytes = Some(result.left.size_bytes.unwrap_or(0) + 1);
    assert_invalid_result(
        &result,
        "bytes.same with mismatched sizes and equal revisions must be rejected",
    );
}

/// Invariant 4: `semantic.equivalent` forbids any `Major` change.
#[test]
fn rejects_semantic_equivalent_with_major_change() {
    let mut result = semantic_equivalent_result();
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(result
        .changes
        .iter()
        .all(|change| change.importance == Importance::Minor));

    result.changes[0].importance = Importance::Major;
    assert_invalid_result(
        &result,
        "semantic.equivalent carrying a Major change must be rejected",
    );
}

/// Invariant 5: completed `semantic.different` results must evidence the
/// difference once a change total was recorded.
#[test]
fn rejects_semantic_different_without_evidence() {
    let result = semantic_different_result();
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert!(!result.changes.is_empty());

    // Tampering away all evidence while keeping the recorded total at 0 must
    // be rejected: nothing located, nothing truncated, nothing claimed.
    let mut tampered = result.clone();
    tampered.changes.clear();
    tampered.total_changes = Some(0);
    tampered.changes_truncated = false;
    tampered.has_more = false;
    assert_invalid_result(
        &tampered,
        "semantic.different without any evidence must be rejected",
    );

    // A recorded positive total is valid evidence even without located
    // changes (e.g. include_changes=false paginated results).
    let mut with_total = result.clone();
    with_total.changes.clear();
    with_total.total_changes = Some(7);
    with_total.changes_truncated = true;
    with_total.has_more = true;
    assert_valid_result(&with_total);
}

/// Invariant 6: completed exact results with `bytes.different` must evidence
/// the difference once a change total was recorded.
#[test]
fn rejects_exact_different_without_evidence() {
    let result = exact_different_result();
    assert_eq!(result.mode, CompareMode::Exact);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert!(!result.changes.is_empty());

    let mut tampered = result.clone();
    tampered.changes.clear();
    tampered.total_changes = Some(0);
    tampered.changes_truncated = false;
    tampered.has_more = false;
    assert_invalid_result(
        &tampered,
        "exact bytes.different without any evidence must be rejected",
    );

    // A positive recorded total is valid evidence even without located
    // changes (e.g. include_changes=false results that record a total).
    let mut with_total = result.clone();
    with_total.changes.clear();
    with_total.total_changes = Some(3);
    with_total.changes_truncated = false;
    with_total.has_more = false;
    assert_valid_result(&with_total);
}

/// Invariant 7: coverage spans must be ordered and bounded by the side size.
#[test]
fn rejects_out_of_bounds_and_reversed_coverage_spans() {
    // Reversed span on the left side (start > end).
    let mut result = semantic_equivalent_result();
    result.coverage.checked_left[0].start = 99;
    result.coverage.checked_left[0].end = 4;
    assert_invalid_result(&result, "reversed left coverage span must be rejected");

    // Left span exceeding the left size.
    let mut result = semantic_equivalent_result();
    result.coverage.checked_left[0].end = result.left.size_bytes.unwrap() + 1;
    assert_invalid_result(
        &result,
        "left coverage span beyond left size must be rejected",
    );

    // Right span exceeding the right size.
    let mut result = semantic_equivalent_result();
    result.coverage.checked_right[0].end = result.right.size_bytes.unwrap() + 1;
    assert_invalid_result(
        &result,
        "right coverage span beyond right size must be rejected",
    );

    // Reversed span on the right side.
    let mut result = semantic_equivalent_result();
    result.coverage.checked_right[0].start = 99;
    result.coverage.checked_right[0].end = 1;
    assert_invalid_result(&result, "reversed right coverage span must be rejected");

    // Unchecked spans are bounded the same way (quick results).
    let mut result = quick_match_result();
    result.coverage.unchecked_left[0].end = result.left.size_bytes.unwrap() + 1;
    assert_invalid_result(
        &result,
        "unchecked left span beyond left size must be rejected",
    );

    let mut result = quick_match_result();
    result.coverage.unchecked_right[0].start = 5;
    result.coverage.unchecked_right[0].end = 2;
    assert_invalid_result(&result, "reversed unchecked right span must be rejected");
}

/// Invariant 7: change locations must be ordered, bounded and 1-based.
#[test]
fn rejects_out_of_bounds_and_reversed_change_locations() {
    // Left span exceeding the left size.
    let mut result = semantic_different_result();
    let left_end = result.left.size_bytes.unwrap();
    result.changes[0]
        .left
        .as_mut()
        .expect("changed lines have a left location")
        .span
        .end = left_end + 1;
    assert_invalid_result(
        &result,
        "change left span beyond left size must be rejected",
    );

    // Reversed right span.
    let mut result = semantic_different_result();
    result.changes[0]
        .right
        .as_mut()
        .expect("changed lines have a right location")
        .span = ByteSpan::new(9, 2);
    assert_invalid_result(&result, "reversed change right span must be rejected");

    // Right span exceeding the right size.
    let mut result = semantic_different_result();
    result.changes[0]
        .right
        .as_mut()
        .expect("changed lines have a right location")
        .span
        .end = result.right.size_bytes.unwrap() + 1;
    assert_invalid_result(
        &result,
        "change right span beyond right size must be rejected",
    );

    // Zero-based line numbers are not valid display lines.
    let mut result = semantic_different_result();
    let location = result.changes[0]
        .left
        .as_mut()
        .expect("changed lines have a left location");
    assert!(location.line.is_some());
    location.line = Some(0);
    assert_invalid_result(&result, "zero-based change line must be rejected");
}

/// Invariant 8: failed and stale results must carry at least one error.
#[test]
fn rejects_failed_without_errors() {
    let mut result = run_ok(
        &semantic_request(true).with_limits(Limits {
            time_ms: 0,
            ..Limits::default()
        }),
        b"Foo\n",
        b"foo\n",
    );
    assert_eq!(result.state, RunState::Failed);
    assert!(!result.errors.is_empty());
    result.errors.clear();
    assert_invalid_result(&result, "failed result without errors must be rejected");
}

#[test]
fn rejects_stale_without_errors() {
    let mut stale_request = semantic_request(true);
    stale_request.left.expected_revision = Some(ContentRevision::of_bytes(b"OLD"));
    let mut result = run_ok(&stale_request, b"Foo\n", b"foo\n");
    assert_eq!(result.state, RunState::Stale);
    assert!(!result.errors.is_empty());
    result.errors.clear();
    assert_invalid_result(&result, "stale result without errors must be rejected");
}

/// Invariant 8: cancelled results must explain the cancellation.
#[test]
fn rejects_cancelled_without_explanation() {
    let cancel = AtomicBool::new(true);
    let mut result = compare_pair(
        &semantic_request(true),
        CompareInputs {
            left: b"Foo\n",
            right: b"foo\n",
        },
        &cancel as &dyn Cancel,
    );
    assert_eq!(result.state, RunState::Cancelled);
    assert_eq!(result.coverage.reason, Some(GapReason::Cancelled));

    // Neither a cancellation reason nor non-complete coverage: reject.
    result.coverage.reason = None;
    result.coverage.state = CoverageState::Complete;
    assert_invalid_result(
        &result,
        "cancelled result without cancellation evidence must be rejected",
    );

    // A non-complete coverage state also explains the cancellation even
    // without the explicit reason.
    let mut partial = result.clone();
    partial.coverage.state = CoverageState::Partial;
    assert_valid_result(&partial);
}

/// Invariant 9: `total_changes` larger than the returned changes requires
/// truncation or more pages.
#[test]
fn rejects_total_changes_beyond_returned_without_truncation() {
    let mut result = semantic_equivalent_result();
    assert!(!result.changes.is_empty());
    let returned = result.changes.len() as u64;

    result.total_changes = Some(returned + 3);
    result.changes_truncated = false;
    result.has_more = false;
    assert_invalid_result(
        &result,
        "total_changes beyond returned changes without truncation flags must be rejected",
    );

    // has_more alone is sufficient evidence.
    let mut more_pages = result.clone();
    more_pages.has_more = true;
    assert_valid_result(&more_pages);

    // Truncation alone is sufficient evidence (with its required has_more).
    let mut truncated = result.clone();
    truncated.changes_truncated = true;
    truncated.has_more = true;
    assert_valid_result(&truncated);
}

/// Positive control: every real engine result exercised by this suite still
/// passes `validate()` after the AUD-005 hardening. This guards against
/// rejecting valid results (0 false positives).
#[test]
fn audit005_hardening_rejects_no_valid_engine_result() {
    // Completed semantic, exact and quick results.
    assert_valid_result(&semantic_equivalent_result());
    assert_valid_result(&semantic_different_result());
    assert_valid_result(&decode_fallback_result());
    assert_valid_result(&quick_match_result());
    assert_valid_result(&exact_different_result());

    // Identical inputs: bytes.same with semantic.equivalent.
    let identical = run_ok(&semantic_request(true), b"Foo\n", b"Foo\n");
    assert_eq!(identical.bytes.verdict, BytesVerdict::Same);
    assert_valid_result(&identical);

    // Failed results from budgets and invalid requests.
    let failed_time = run_ok(
        &semantic_request(true).with_limits(Limits {
            time_ms: 0,
            ..Limits::default()
        }),
        b"Foo\n",
        b"foo\n",
    );
    assert_eq!(failed_time.state, RunState::Failed);
    assert_valid_result(&failed_time);

    let mut bad_request = semantic_request(true);
    bad_request.schema_version = "diff-engine/0".to_string();
    let failed_request = run_ok(&bad_request, b"Foo\n", b"foo\n");
    assert_eq!(failed_request.state, RunState::Failed);
    assert_valid_result(&failed_request);

    // Failed with complete byte coverage but failed semantic layer.
    let failed_decode = run_ok(
        &semantic_request(true).with_limits(Limits {
            decode_item_bytes: 3,
            ..Limits::default()
        }),
        b"abcdefghij\n",
        b"ABCDEFGHIJ\n",
    );
    assert_eq!(failed_decode.state, RunState::Failed);
    assert_eq!(failed_decode.bytes.verdict, BytesVerdict::Different);
    assert_valid_result(&failed_decode);

    // Cancelled result.
    let cancel = AtomicBool::new(true);
    let cancelled = compare_pair(
        &semantic_request(true),
        CompareInputs {
            left: b"Foo\n",
            right: b"foo\n",
        },
        &cancel as &dyn Cancel,
    );
    assert_eq!(cancelled.state, RunState::Cancelled);
    assert_valid_result(&cancelled);

    // Stale results.
    let mut stale_request = semantic_request(true);
    stale_request.left.expected_revision = Some(ContentRevision::of_bytes(b"OLD"));
    let stale = run_ok(&stale_request, b"Foo\n", b"foo\n");
    assert_eq!(stale.state, RunState::Stale);
    assert_valid_result(&stale);

    // Truncated changes with has_more set (three separated differing lines).
    let truncating = semantic_request(true).with_limits(Limits {
        max_changes: 1,
        ..Limits::default()
    });
    let truncated = run_ok(
        &truncating,
        b"Foo\nkeep\nBar\nkeep\nBaz\n",
        b"foo\nkeep\nbar\nkeep\nbaz\n",
    );
    assert!(
        truncated.changes_truncated,
        "max_changes=1 over three differing lines must truncate: {truncated:?}"
    );
    assert!(truncated.has_more);
    assert_valid_result(&truncated);

    // Exact mode with include_changes=false records no total and must stay
    // valid even though no located evidence exists.
    let exact_no_changes = CompareRequest::new(
        "req-aud-exact-no-changes",
        "scope/exact.bin",
        CompareMode::Exact,
        SourceInput::new("left.bin"),
        SourceInput::new("right.bin"),
    )
    .with_include_changes(false);
    let exact_plain = run_ok(&exact_no_changes, b"AB", b"AC");
    assert_eq!(exact_plain.bytes.verdict, BytesVerdict::Different);
    assert!(exact_plain.changes.is_empty());
    assert_eq!(exact_plain.total_changes, None);
    assert_valid_result(&exact_plain);

    // Empty inputs in every mode.
    for mode in [
        CompareMode::Quick,
        CompareMode::Exact,
        CompareMode::Semantic,
    ] {
        let request = CompareRequest::new(
            "req-aud-empty",
            "scope/empty.bin",
            mode,
            SourceInput::new("left.bin"),
            SourceInput::new("right.bin"),
        );
        assert_valid_result(&run_ok(&request, b"", b""));
    }

    // Undeclared sizes with unread spans (failed preflight keeps the
    // supplied slice as the unchecked scope) remain valid.
    let mut oversized = semantic_request(true).with_limits(Limits {
        read_bytes: 10,
        ..Limits::default()
    });
    oversized.left.size_bytes = Some(25);
    let preflight = run_ok(&oversized, b"", b"");
    assert_eq!(preflight.state, RunState::Failed);
    assert_valid_result(&preflight);

    // Invalid UTF-8 decode fallback result.
    assert_valid_result(&decode_fallback_result());

    // JSON roundtrip results from earlier tests validate as well.
    let roundtrip = semantic_equivalent_result();
    let value = serde_json::to_value(&roundtrip).expect("serialize for roundtrip");
    let back: CompareResult = serde_json::from_value(value).expect("deserialize for roundtrip");
    assert_valid_result(&back);
}

/// The hardened rules must not reject legacy results that simply lack the
/// optional fields (forward/backward compatibility of the validator).
#[test]
fn audit005_hardening_keeps_legacy_json_results_valid() {
    let result = semantic_equivalent_result();
    let value = serde_json::to_value(&result).expect("serialize result");
    let mut legacy = value.clone();
    legacy
        .as_object_mut()
        .expect("result is a JSON object")
        .remove("total_changes");
    let legacy_result: CompareResult =
        serde_json::from_value(legacy).expect("legacy result JSON must deserialize");
    assert_eq!(legacy_result.total_changes, None);
    assert_valid_result(&legacy_result);
}
