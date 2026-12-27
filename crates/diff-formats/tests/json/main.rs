//! Integration tests for JSON structural comparison.
//!
//! These tests exercise the public `diff_formats::json` API only:
//! `parse_json`, `diff_json`, `escape_json_pointer_segment`, and the
//! option/error/report types. Every span assertion re-slices the original
//! source bytes, so spans are verified as real localization evidence.

use diff_formats::json::{
    diff_json, escape_json_pointer_segment, parse_json, DuplicateKeyPolicy, JsonDiffKind,
    JsonDiffOptions, JsonParseError, JsonParseErrorKind,
};

/// Default options used by tests that do not care about a specific switch.
fn default_options() -> JsonDiffOptions {
    JsonDiffOptions::default()
}

/// Options with an explicit duplicate-key policy.
fn options_with_duplicate_policy(policy: DuplicateKeyPolicy) -> JsonDiffOptions {
    JsonDiffOptions {
        duplicate_keys: policy,
        ..JsonDiffOptions::default()
    }
}

/// Test 1: Object key order is not a structural difference.
///
/// `{"a":1,"b":2}` vs `{"b":2,"a":1}` -> read-only report, not applicable
/// as a write, equivalent, zero changes.
#[test]
fn reordered_object_keys_are_equivalent() {
    let left = r#"{"a":1,"b":2}"#;
    let right = r#"{"b":2,"a":1}"#;

    let report = diff_json(left, right, &default_options()).unwrap();

    assert!(report.read_only);
    assert!(!report.applicable);
    assert!(report.equivalent);
    assert!(report.changes.is_empty());
}

/// Test 2: `1` vs `"1"` is a type mismatch with exact source spans.
///
/// The reported left span must slice to the literal `1` and the right span
/// must slice to the literal `"1"` (including quotes) in the original input.
#[test]
fn number_vs_string_is_type_mismatch_with_spans() {
    let left = "1";
    let right = "\"1\"";

    let report = diff_json(left, right, &default_options()).unwrap();

    assert!(!report.equivalent);
    assert_eq!(report.changes.len(), 1);

    let change = &report.changes[0];
    assert_eq!(change.kind, diff_formats::json::JsonDiffKind::TypeMismatch);

    // Spans must localize the exact value tokens in their respective inputs.
    let ls = change.left_span.expect("expected left_span");
    let rs = change.right_span.expect("expected right_span");
    assert_eq!(&left[ls.start..ls.end], "1");
    assert_eq!(&right[rs.start..rs.end], "\"1\"");
}

/// Test 3: `{}` vs `[]` is a type mismatch (object vs array).
#[test]
fn object_vs_array_is_type_mismatch() {
    let left = "{}";
    let right = "[]";

    let report = diff_json(left, right, &default_options()).unwrap();

    assert!(!report.equivalent);
    assert!(!report.changes.is_empty());
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.kind == diff_formats::json::JsonDiffKind::TypeMismatch),
        "expected a TypeMismatch change, got: {:?}",
        report.changes
    );
}

/// Test 4: RFC 6901 pointer escaping.
///
/// `/` -> `~1`, `~` -> `~0`; other characters (including `.`) pass through
/// unchanged. Each escaped segment carries the leading `/`.
#[test]
fn rfc6901_pointer_escaping() {
    assert_eq!(escape_json_pointer_segment("a/b"), "/a~1b");
    assert_eq!(escape_json_pointer_segment("m~n"), "/m~0n");
    assert_eq!(escape_json_pointer_segment("x.y"), "/x.y");
}

/// Test 5: Duplicate keys `{"k":1,"k":2}` vs `{"k":2}` are NEVER silently
/// merged.
///
/// Under `DuplicateKeyPolicy::Reject` the left input must fail with a
/// `DuplicateKey` parse error carrying location and the duplicated key name.
/// Under `DuplicateKeyPolicy::FlagDuplicates` the comparison must report a
/// `DuplicateKeyDetected` change, set `duplicate_keys_flagged`, and be
/// non-equivalent.
#[test]
fn duplicate_keys_rejected_or_flagged_never_merged() {
    let left = r#"{"k":1,"k":2}"#;
    let right = r#"{"k":2}"#;

    // Reject policy: hard parse error on the duplicated key.
    let rejected = diff_json(
        left,
        right,
        &options_with_duplicate_policy(DuplicateKeyPolicy::Reject),
    );
    let err: JsonParseError = rejected.expect_err("duplicates must be rejected");
    assert_eq!(err.kind, JsonParseErrorKind::DuplicateKey);
    assert!(err.span.start <= err.span.end);
    assert!(err.span.end <= left.len());
    assert!(err.line >= 1);
    assert!(err.col >= 1);
    assert!(
        err.duplicate_key.as_deref() == Some("k"),
        "duplicate_key must name the offending key, got: {:?}",
        err.duplicate_key
    );

    // FlagDuplicates policy: surfaced as a located change, not merged away.
    let report = diff_json(
        left,
        right,
        &options_with_duplicate_policy(DuplicateKeyPolicy::FlagDuplicates),
    )
    .unwrap();

    assert!(!report.equivalent);
    assert!(!report.duplicate_keys_flagged.is_empty());
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.kind == diff_formats::json::JsonDiffKind::DuplicateKeyDetected),
        "expected a DuplicateKeyDetected change, got: {:?}",
        report.changes
    );
}

/// Test 6: Invalid JSON `{"a": }` fails with a well-located error.
#[test]
fn invalid_json_reports_located_parse_error() {
    let input = r#"{"a": }"#;

    let err =
        parse_json(input, DuplicateKeyPolicy::Reject).expect_err("invalid JSON must not parse");
    assert_eq!(err.kind, JsonParseErrorKind::UnexpectedToken);
    assert!(!err.message.is_empty());

    // Span must be a valid, in-bounds half-open range.
    assert!(err.span.start <= err.span.end);
    assert!(err.span.end <= input.len());

    // 1-based line/col must be consistent for a single-line input.
    assert_eq!(err.line, 1);
    assert!(err.col >= 1);

    // A valid document parses successfully.
    assert!(parse_json(r#"{"a":1}"#, DuplicateKeyPolicy::Reject).is_ok());
}

/// Test 7: Array order sensitivity and numeric value equivalence.
///
/// Under the default `ignore_array_order: false`, `[1,2]` vs `[2,1]` is a
/// difference. With `numeric_value_equivalence: true`, `1` vs `1.0` is
/// numerically equivalent.
#[test]
fn array_order_and_numeric_equivalence() {
    // Default: array order is significant.
    let strict = diff_json("[1,2]", "[2,1]", &default_options()).unwrap();
    assert!(!strict.equivalent);
    assert!(!strict.changes.is_empty());

    // Numeric equivalence option: 1 and 1.0 compare as the same number.
    let numeric_options = JsonDiffOptions {
        numeric_value_equivalence: true,
        ..JsonDiffOptions::default()
    };
    let numeric = diff_json("[1]", "[1.0]", &numeric_options).unwrap();
    assert!(numeric.equivalent);
    assert!(numeric.changes.is_empty());
}

/// Options that match array elements as a multiset.
fn unordered_options() -> JsonDiffOptions {
    JsonDiffOptions {
        ignore_array_order: true,
        ..JsonDiffOptions::default()
    }
}

/// Test 8: With `ignore_array_order`, permuted arrays are equivalent; the
/// only reported change is the informational `ArrayReordered`.
#[test]
fn unordered_array_permutation_is_equivalent() {
    let options = unordered_options();

    let scalars = diff_json("[1, 2]", "[2, 1]", &options).unwrap();
    assert!(scalars.equivalent);
    assert!(
        scalars
            .changes
            .iter()
            .all(|c| c.kind == JsonDiffKind::ArrayReordered),
        "expected only informational ArrayReordered changes, got: {:?}",
        scalars.changes
    );

    let objects = diff_json(
        r#"[{"a": 1}, {"b": 2}]"#,
        r#"[{"b": 2}, {"a": 1}]"#,
        &options,
    )
    .unwrap();
    assert!(objects.equivalent);
    assert!(
        objects
            .changes
            .iter()
            .all(|c| c.kind == JsonDiffKind::ArrayReordered),
        "expected only informational ArrayReordered changes, got: {:?}",
        objects.changes
    );
}

/// Test 9: Unordered matching is multiset-strict: `[1,1,2]` vs `[1,2,2]` is
/// not equivalent and reports the unmatched element on each side.
#[test]
fn unordered_array_respects_multiset_counts() {
    let report = diff_json("[1, 1, 2]", "[1, 2, 2]", &unordered_options()).unwrap();

    assert!(!report.equivalent);
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.kind == JsonDiffKind::MissingRight),
        "expected a MissingRight change, got: {:?}",
        report.changes
    );
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.kind == JsonDiffKind::MissingLeft),
        "expected a MissingLeft change, got: {:?}",
        report.changes
    );
}

/// Test 10: Duplicate keys inside objects nested in unordered arrays are
/// flagged rather than silently matched away.
#[test]
fn unordered_array_flags_nested_duplicate_keys() {
    let options = JsonDiffOptions {
        duplicate_keys: DuplicateKeyPolicy::FlagDuplicates,
        ignore_array_order: true,
        ..JsonDiffOptions::default()
    };
    let report = diff_json(r#"[{"k":1,"k":2}, 9]"#, r#"[9, {"k":1,"k":2}]"#, &options).unwrap();

    assert!(!report.equivalent);
    assert!(
        !report.duplicate_keys_flagged.is_empty(),
        "expected duplicate_keys_flagged to be populated"
    );
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.kind == JsonDiffKind::DuplicateKeyDetected),
        "expected a DuplicateKeyDetected change, got: {:?}",
        report.changes
    );
}
