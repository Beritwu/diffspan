//! Integration tests for the G1.3 T07 CSV adapter (V07): keyed row pairing,
//! exact decimal tolerance, original-byte source ranges, duplicate-key
//! ambiguity, type fallback, strict UTF-8 handling, budgets, cancellation
//! and rule errors. Every result is produced through `compare_pair` and
//! validated with `CompareResult::validate`.

use diff_core::engine::{compare_pair, CompareInputs};
use diff_core::model::*;
use diff_core::Cancel;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const MTIME: i64 = 1_700_000_000;
const REVIEW_LHS: &str = "id,score\n1,10.00\n2,20.00\n";

fn source(locator: &str, bytes: &[u8]) -> SourceInput {
    source_at(locator, bytes, MTIME)
}

fn source_at(locator: &str, bytes: &[u8], mtime: i64) -> SourceInput {
    SourceInput::new(locator).with_metadata(bytes.len() as u64, Some(mtime))
}

fn review_rules() -> CsvRules {
    CsvRules::decimal_score("id", "score", "0.05")
}

#[test]
fn csv_wire_type_alias_is_input_only_and_unambiguous() {
    for name in ["type", "value_type"] {
        let raw = serde_json::json!({
            "key": "id", "column": "note", (name): "text", "future_hint": true
        });
        let rules: CsvRules = serde_json::from_value(raw).unwrap();
        assert_eq!(rules, note_text_rules());
        let encoded = serde_json::to_value(&rules).unwrap();
        assert_eq!(encoded["type"], "text");
        assert!(encoded.get("value_type").is_none());
    }
    for raw in [
        r#"{"type":"text","value_type":"decimal"}"#,
        r#"{"value_type":"text","type":"text"}"#,
        r#"{"value_type":"invalid"}"#,
        r#"{"value_type":null}"#,
    ] {
        assert!(serde_json::from_str::<CsvRules>(raw).is_err(), "{raw}");
    }
    let rules: CsvRules = serde_json::from_str("{}").unwrap();
    assert_eq!(rules, CsvRules::default());
}

#[test]
fn csv_wire_cannot_silently_drop_reserved_rules() {
    for key in ["keys", "columns", "ignore_columns", "relative_tolerance"] {
        for value in [serde_json::json!(["id", "model"]), Value::Null] {
            let mut raw = serde_json::to_value(review_rules()).unwrap();
            raw[key] = value;
            let err = serde_json::from_value::<CsvRules>(raw).unwrap_err();
            assert!(err.to_string().contains(key), "{err}");
        }
    }
}

fn note_text_rules() -> CsvRules {
    CsvRules {
        key: "id".to_string(),
        column: "note".to_string(),
        value_type: CsvColumnType::Text,
        absolute_tolerance: None,
        ..CsvRules::default()
    }
}

fn csv_request_with_profile(
    request_id: &str,
    lhs: &[u8],
    rhs: &[u8],
    rules: CsvRules,
    profile: ProfileRef,
) -> CompareRequest {
    CompareRequest::new(
        request_id,
        format!("{request_id}.csv"),
        CompareMode::Semantic,
        source("left.csv", lhs),
        source("right.csv", rhs),
    )
    .with_csv_rules(rules)
    .with_profile(profile)
}

fn csv_request(request_id: &str, lhs: &[u8], rhs: &[u8], rules: CsvRules) -> CompareRequest {
    csv_request_with_profile(
        request_id,
        lhs,
        rhs,
        rules,
        ProfileRef::new("csv-score", "1"),
    )
}

fn note_request(request_id: &str, lhs: &[u8], rhs: &[u8]) -> CompareRequest {
    csv_request_with_profile(
        request_id,
        lhs,
        rhs,
        note_text_rules(),
        ProfileRef::new("csv-note", "1"),
    )
}

fn rules_from_profile(profile: &Value) -> CsvRules {
    let key_type = match profile["key_type"].as_str() {
        Some("text") => CsvKeyType::Text,
        _ => CsvKeyType::Text,
    };
    let order = match profile["order"].as_str() {
        Some("ordered") => CsvRowOrder::Ordered,
        _ => CsvRowOrder::Unordered,
    };
    let value_type = match profile["type"].as_str() {
        Some("text") => CsvColumnType::Text,
        _ => CsvColumnType::Decimal,
    };
    let duplicate_keys = match profile["duplicate_keys"].as_str() {
        Some("ambiguous") => DuplicateKeyPolicy::Ambiguous,
        _ => DuplicateKeyPolicy::Ambiguous,
    };
    CsvRules {
        key: profile["key"].as_str().unwrap_or("").to_string(),
        key_type,
        order,
        column: profile["column"].as_str().unwrap_or("").to_string(),
        value_type,
        absolute_tolerance: profile["absolute_tolerance"]
            .as_str()
            .map(|text| text.to_string()),
        duplicate_keys,
        delimiter: None,
    }
}

fn run(request: &CompareRequest, lhs: &[u8], rhs: &[u8]) -> CompareResult {
    let cancel = AtomicBool::new(false);
    compare_pair(
        request,
        CompareInputs {
            left: lhs,
            right: rhs,
        },
        &cancel as &dyn Cancel,
    )
}

fn checked(request: &CompareRequest, lhs: &[u8], rhs: &[u8]) -> CompareResult {
    let result = run(request, lhs, rhs);
    assert_eq!(result.validate(), Ok(()), "validate() failed: {result:?}");
    assert!(!result.applicable, "results are read-only: {result:?}");
    result
}

fn find_change<'a>(changes: &'a [Change], key: &str) -> &'a Change {
    changes
        .iter()
        .find(|change| change.row_key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("no change for row_key {key:?} in {changes:?}"))
}

fn fallback(side: Side, record: u64, column: &str, value: &str, expected: &str) -> TypeFallback {
    TypeFallback {
        side,
        record,
        column: column.to_string(),
        value: value.to_string(),
        expected: expected.to_string(),
    }
}

fn assert_fallbacks(result: &CompareResult, expected: &[TypeFallback]) {
    assert_eq!(
        result.type_fallbacks.len(),
        expected.len(),
        "unexpected type_fallbacks: {:?}",
        result.type_fallbacks
    );
    for item in expected {
        assert!(
            result.type_fallbacks.contains(item),
            "missing fallback {item:?} in {:?}",
            result.type_fallbacks
        );
    }
}

fn assert_invalid_rule(result: &CompareResult, bytes_verdict: BytesVerdict) {
    assert_eq!(result.state, RunState::Failed, "{result:?}");
    assert_eq!(
        result.bytes,
        LayerResult {
            verdict: bytes_verdict,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        result.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(result.coverage.state, CoverageState::Partial);
    assert_eq!(result.coverage.bytes, CoverageState::Complete);
    assert_eq!(result.coverage.semantic, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::InvalidRule));
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    assert_eq!(result.errors[0].code, ErrorCode::InvalidRule);
    assert!(!result.errors[0].message.is_empty());
    assert!(result.changes.is_empty());
    assert!(result.total_changes.is_none());
    assert!(result.adapter_version.is_none());
}

/// Assert a corrupt-input failure: the byte layer keeps its verdict, the
/// semantic layer is unknown, and exactly one decode error carries the side
/// and the byte offset of the corrupt cell. The request must disable the
/// byte fallback so the run fails instead of completing with a fallback.
fn assert_decode_error(
    result: &CompareResult,
    bytes_verdict: BytesVerdict,
    side: Side,
    span: ByteSpan,
) {
    assert_eq!(result.state, RunState::Failed, "{result:?}");
    assert_eq!(
        result.bytes,
        LayerResult {
            verdict: bytes_verdict,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        result.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(result.coverage.state, CoverageState::Partial);
    assert_eq!(result.coverage.bytes, CoverageState::Complete);
    assert_eq!(result.coverage.semantic, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::DecodeError));
    assert_eq!(result.fallback_reason, None);
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let err = &result.errors[0];
    assert_eq!(err.code, ErrorCode::DecodeError);
    assert_eq!(err.side, Some(side));
    assert_eq!(err.span, Some(span));
    assert!(err.message.contains("corrupt"), "{}", err.message);
    assert!(result.changes.is_empty());
    assert!(result.total_changes.is_none());
    assert!(result.type_fallbacks.is_empty());
}

/// Build a CSV request that refuses the byte fallback on decode errors, so a
/// corrupt input fails the run instead of completing with a fallback.
fn csv_request_no_decode_fallback(
    request_id: &str,
    lhs: &[u8],
    rhs: &[u8],
    rules: CsvRules,
) -> CompareRequest {
    let mut request = csv_request(request_id, lhs, rhs, rules);
    request.fallbacks.allow_byte_fallback_on_decode_error = false;
    request
}

fn assert_ambiguous_error(
    result: &CompareResult,
    bytes_verdict: BytesVerdict,
    key: &str,
    left_rows: u64,
    right_rows: u64,
) {
    assert_eq!(result.state, RunState::Failed, "{result:?}");
    assert_eq!(
        result.bytes,
        LayerResult {
            verdict: bytes_verdict,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        result.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(result.coverage.state, CoverageState::Partial);
    assert_eq!(result.coverage.bytes, CoverageState::Complete);
    assert_eq!(result.coverage.semantic, CoverageState::None);
    assert_eq!(result.coverage.reason, Some(GapReason::AmbiguousKey));
    assert!(
        result.changes.is_empty(),
        "no pairing changes allowed: {:?}",
        result.changes
    );
    assert!(result.total_changes.is_none());
    assert!(result.adapter_version.is_none());
    assert!(result.type_fallbacks.is_empty());
    assert!(result.fallback_reason.is_none());
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    let err = &result.errors[0];
    assert_eq!(err.code, ErrorCode::AmbiguousKey);
    assert_eq!(err.side, None);
    assert_eq!(err.span, None);
    assert_eq!(err.limit, None);
    let expected_fragment = format!(
        "duplicate key pairing is ambiguous: key `{key}` (left_rows={left_rows}, right_rows={right_rows})"
    );
    assert!(
        err.message.contains(&expected_fragment),
        "message must contain literal {expected_fragment:?}: {}",
        err.message
    );
    assert_eq!(err.message, expected_fragment);
}

fn devkit_review_json() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/review.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
    serde_json::from_str(&text).expect("review.json must be valid JSON")
}

// ---------------------------------------------------------------------------
// 1. The three fixed devkit review.json samples
// ---------------------------------------------------------------------------

#[test]
fn review_samples_match_devkit_expectations() {
    let review = devkit_review_json();
    assert_eq!(review["schema_version"], Value::String("draft-1".into()));
    let profile = &review["profile"];
    assert_eq!(profile["id"], "csv-score");
    assert_eq!(profile["revision"], "1");
    assert_eq!(profile["key"], "id");
    assert_eq!(profile["key_type"], "text");
    assert_eq!(profile["order"], "unordered");
    assert_eq!(profile["column"], "score");
    assert_eq!(profile["type"], "decimal");
    assert_eq!(profile["absolute_tolerance"], "0.05");
    assert_eq!(profile["duplicate_keys"], "ambiguous");
    let fixture_mtime = review["mtime_seconds"]
        .as_i64()
        .expect("review.json mtime_seconds");
    assert_eq!(fixture_mtime, MTIME);
    let fixture_rules = rules_from_profile(profile);
    assert_eq!(fixture_rules, review_rules());
    let fixture_profile = ProfileRef::new(
        profile["id"].as_str().expect("profile id"),
        profile["revision"].as_str().expect("profile revision"),
    );
    assert_eq!(fixture_profile, ProfileRef::new("csv-score", "1"));

    let expected_cases: [(&str, &str, &str, &str, Importance, SemanticVerdict); 3] = [
        (
            "within",
            "within.csv",
            "id,score\n2,20.00\n1,10.04\n",
            "10.04",
            Importance::Minor,
            SemanticVerdict::Equivalent,
        ),
        (
            "boundary",
            "boundary.csv",
            "id,score\n2,20.00\n1,10.05\n",
            "10.05",
            Importance::Minor,
            SemanticVerdict::Equivalent,
        ),
        (
            "outside",
            "outside.csv",
            "id,score\n2,20.00\n1,10.06\n",
            "10.06",
            Importance::Major,
            SemanticVerdict::Different,
        ),
    ];

    let cases = review["cases"].as_array().expect("review.json cases array");
    assert_eq!(cases.len(), 3);
    let mut request_ids: Vec<&str> = cases
        .iter()
        .map(|case| case["request_id"].as_str().expect("case request_id"))
        .collect();
    let unique_ids: std::collections::BTreeSet<&str> = request_ids.iter().copied().collect();
    assert_eq!(
        unique_ids.len(),
        request_ids.len(),
        "request_id set must have no duplicates"
    );
    request_ids.sort_unstable();
    assert_eq!(
        request_ids,
        vec!["boundary", "outside", "within"],
        "fixture must cover exactly the three fixed samples"
    );

    for (case, (id, scope_exact, rhs_exact, right_value, importance, verdict)) in
        cases.iter().zip(expected_cases.iter())
    {
        assert_eq!(case["request_id"].as_str(), Some(*id));
        let fixture_scope = case["scope"].as_str().expect("case scope");
        assert_eq!(
            fixture_scope, *scope_exact,
            "scope must come from the fixture"
        );
        let fixture_mode_str = case["mode"].as_str().expect("case mode");
        let fixture_mode = match fixture_mode_str {
            "semantic" => CompareMode::Semantic,
            "exact" => CompareMode::Exact,
            "quick" => CompareMode::Quick,
            other => panic!("unknown fixture mode {other:?}"),
        };
        assert_eq!(fixture_mode, CompareMode::Semantic);
        let lhs_str = case["lhs"].as_str().expect("lhs string");
        let rhs_str = case["rhs"].as_str().expect("rhs string");
        assert_eq!(lhs_str, REVIEW_LHS, "lhs must match the fixed raw string");
        assert_eq!(rhs_str, *rhs_exact, "rhs must match the fixed raw string");
        let lhs = lhs_str.as_bytes();
        let rhs = rhs_str.as_bytes();
        assert_eq!(lhs.len(), 25);
        assert_eq!(rhs.len(), 25);
        assert!(!lhs.contains(&b'\r'), "fixture lhs must be LF-only");
        assert!(!rhs.contains(&b'\r'), "fixture rhs must be LF-only");

        let request = CompareRequest::new(
            case["request_id"].as_str().expect("request_id"),
            fixture_scope,
            fixture_mode,
            source_at("left.csv", lhs, fixture_mtime),
            source_at("right.csv", rhs, fixture_mtime),
        )
        .with_csv_rules(fixture_rules.clone())
        .with_profile(fixture_profile.clone());
        let result = checked(&request, lhs, rhs);

        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.mode, fixture_mode);
        assert!(!result.applicable);
        assert_eq!(result.profile_id, fixture_profile.id);
        assert_eq!(result.rule_revision, fixture_profile.rule_revision);
        assert_eq!(result.left.modified_unix_seconds, Some(fixture_mtime));
        assert_eq!(result.right.modified_unix_seconds, Some(fixture_mtime));
        assert_eq!(result.adapter_version.as_deref(), Some("csv-table/1"));
        assert_eq!(
            result.bytes,
            LayerResult {
                verdict: BytesVerdict::Different,
                basis: Basis::Bytewise,
                coverage: CoverageState::Complete,
            }
        );
        assert_eq!(
            result.semantic,
            LayerResult {
                verdict: *verdict,
                basis: Basis::CsvCells,
                coverage: CoverageState::Complete,
            }
        );
        assert_eq!(result.coverage.state, CoverageState::Complete);
        assert_eq!(result.coverage.bytes, CoverageState::Complete);
        assert_eq!(result.coverage.semantic, CoverageState::Complete);
        assert_eq!(result.coverage.reason, None);
        assert_eq!(result.left.size_bytes, Some(25));
        assert_eq!(result.right.size_bytes, Some(25));
        assert_eq!(result.left.modified_unix_seconds, Some(MTIME));
        assert_eq!(result.right.modified_unix_seconds, Some(MTIME));
        assert_eq!(result.left.revision, Some(ContentRevision::of_bytes(lhs)));
        assert_eq!(result.right.revision, Some(ContentRevision::of_bytes(rhs)));

        assert_eq!(result.changes.len(), 1);
        let change = &result.changes[0];
        assert_eq!(change.kind, ChangeKind::Changed);
        assert_eq!(change.importance, *importance);
        assert_eq!(change.row_key.as_deref(), Some("1"));
        assert_eq!(change.column.as_deref(), Some("score"));
        assert_eq!(change.left_value.as_deref(), Some("10.00"));
        assert_eq!(change.right_value.as_deref(), Some(*right_value));
        assert_eq!(change.left_record, Some(1));
        assert_eq!(change.right_record, Some(2));
        let left_loc = change.left.as_ref().expect("left location");
        assert_eq!(left_loc.span, ByteSpan::new(11, 16));
        assert_eq!(left_loc.line, None);
        assert_eq!(left_loc.normalized, None);
        let right_loc = change.right.as_ref().expect("right location");
        assert_eq!(right_loc.span, ByteSpan::new(19, 24));
        assert_eq!(right_loc.line, None);
        assert_eq!(right_loc.normalized, None);
        assert_eq!(&lhs[11..16], b"10.00");
        assert_eq!(&rhs[19..24], right_value.as_bytes());

        assert_eq!(result.total_changes, Some(1));
        assert!(!result.changes_truncated);
        assert!(!result.has_more);
        assert!(result.errors.is_empty());
        assert!(result.type_fallbacks.is_empty());
        assert!(result.fallback_reason.is_none());
        assert_eq!(result.metadata, None);
    }
}

// ---------------------------------------------------------------------------
// 2. Exact decimal tolerance boundaries
// ---------------------------------------------------------------------------

#[test]
fn decimal_tolerance_boundaries_are_exact() {
    // Tolerance 0.15: 10.15 is exactly on the boundary (Minor/Equivalent),
    // 10.16 is past it (Major/Different). Binary floating point would round
    // 10.15 - 10.00 to slightly more than 0.15.
    // Tolerance 0.15 uses csv-score rule_revision "4".
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rules_015 = CsvRules::decimal_score("id", "score", "0.15");
    let profile_015 = ProfileRef::new("csv-score", "4");

    let rhs_1015 = b"id,score\n2,20.00\n1,10.15\n";
    let res = checked(
        &csv_request_with_profile(
            "tol-015-within",
            lhs,
            rhs_1015,
            rules_015.clone(),
            profile_015.clone(),
        ),
        lhs,
        rhs_1015,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "4");
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].importance, Importance::Minor);
    assert_eq!(res.changes[0].row_key.as_deref(), Some("1"));
    assert_eq!(res.changes[0].right_value.as_deref(), Some("10.15"));

    let rhs_1016 = b"id,score\n2,20.00\n1,10.16\n";
    let res = checked(
        &csv_request_with_profile("tol-015-outside", lhs, rhs_1016, rules_015, profile_015),
        lhs,
        rhs_1016,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "4");
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].importance, Importance::Major);
    assert_eq!(res.changes[0].right_value.as_deref(), Some("10.16"));

    // Tolerance 0.049 under rule_revision "2": 10.05 (delta 0.05) is Major,
    // 10.04 (delta 0.04) stays Minor/Equivalent.
    let rules_0049 = CsvRules::decimal_score("id", "score", "0.049");
    let profile_0049 = ProfileRef::new("csv-score", "2");
    let rhs_1005 = b"id,score\n2,20.00\n1,10.05\n";
    let res = checked(
        &csv_request_with_profile(
            "tol-0049-outside",
            lhs,
            rhs_1005,
            rules_0049.clone(),
            profile_0049.clone(),
        ),
        lhs,
        rhs_1005,
    );
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "2");
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].importance, Importance::Major);
    assert_eq!(res.changes[0].right_value.as_deref(), Some("10.05"));

    let rhs_1004 = b"id,score\n2,20.00\n1,10.04\n";
    let res = checked(
        &csv_request_with_profile("tol-0049-within", lhs, rhs_1004, rules_0049, profile_0049),
        lhs,
        rhs_1004,
    );
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "2");
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].importance, Importance::Minor);

    // Negative and malformed tolerances are invalid rules.
    let rhs = b"id,score\n2,20.00\n1,10.04\n";
    for (label, tolerance) in [("negative", "-0.05"), ("malformed", "abc")] {
        let rules = CsvRules::decimal_score("id", "score", tolerance);
        let req = csv_request(&format!("bad-tolerance-{label}"), lhs, rhs, rules);
        let res = checked(&req, lhs, rhs);
        assert_invalid_rule(&res, BytesVerdict::Different);
    }
}

// ---------------------------------------------------------------------------
// 3. Row pairing
// ---------------------------------------------------------------------------

#[test]
fn unordered_reversed_rows_pair_by_key() {
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n2,20.06\n1,10.04\n";
    let res = checked(
        &csv_request("reversed-both-changed", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 2);
    assert_eq!(res.total_changes, Some(2));
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Different,
            basis: Basis::CsvCells,
            coverage: CoverageState::Complete,
        }
    );

    let key1 = find_change(&res.changes, "1");
    assert_eq!(key1.kind, ChangeKind::Changed);
    assert_eq!(key1.importance, Importance::Minor);
    assert_eq!(key1.column.as_deref(), Some("score"));
    assert_eq!(key1.left_value.as_deref(), Some("10.00"));
    assert_eq!(key1.right_value.as_deref(), Some("10.04"));
    assert_eq!(key1.left_record, Some(1));
    assert_eq!(key1.right_record, Some(2));
    assert_eq!(key1.left.as_ref().unwrap().span, ByteSpan::new(11, 16));
    assert_eq!(key1.right.as_ref().unwrap().span, ByteSpan::new(19, 24));

    let key2 = find_change(&res.changes, "2");
    assert_eq!(key2.kind, ChangeKind::Changed);
    assert_eq!(key2.importance, Importance::Major);
    assert_eq!(key2.column.as_deref(), Some("score"));
    assert_eq!(key2.left_value.as_deref(), Some("20.00"));
    assert_eq!(key2.right_value.as_deref(), Some("20.06"));
    assert_eq!(key2.left_record, Some(2));
    assert_eq!(key2.right_record, Some(1));
    assert_eq!(key2.left.as_ref().unwrap().span, ByteSpan::new(19, 24));
    assert_eq!(key2.right.as_ref().unwrap().span, ByteSpan::new(11, 16));
}

#[test]
fn unordered_reversed_rows_without_value_changes_are_equivalent() {
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n2,20.00\n1,10.00\n";
    let res = checked(
        &csv_request("reversed-no-change", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(
        res.bytes,
        LayerResult {
            verdict: BytesVerdict::Different,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Equivalent,
            basis: Basis::CsvCells,
            coverage: CoverageState::Complete,
        }
    );
    assert!(res.changes.is_empty());
    assert_eq!(res.total_changes, Some(0));
    assert!(!res.changes_truncated);
    assert!(!res.has_more);
}

#[test]
fn ordered_mode_does_not_equate_reversed_rows() {
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n2,20.00\n1,10.00\n";
    // Ordered mode uses csv-score rule_revision "3".
    let rules = CsvRules {
        order: CsvRowOrder::Ordered,
        ..review_rules()
    };
    let ordered_profile = ProfileRef::new("csv-score", "3");
    let res = checked(
        &csv_request_with_profile(
            "ordered-reversed",
            lhs,
            rhs,
            rules.clone(),
            ordered_profile.clone(),
        ),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "3");
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert!(!res.changes.is_empty(), "unpaired rows must be reported");
    assert!(
        res.changes
            .iter()
            .any(|ch| ch.importance == Importance::Major || ch.kind != ChangeKind::Changed),
        "expected unpaired-row or Major changes: {:?}",
        res.changes
    );
    assert!(res.changes.iter().any(|ch| ch.kind == ChangeKind::LeftOnly));
    assert!(res
        .changes
        .iter()
        .any(|ch| ch.kind == ChangeKind::RightOnly));
    assert!(res
        .changes
        .iter()
        .all(|ch| ch.importance == Importance::Major));
    let left_only = res
        .changes
        .iter()
        .find(|ch| ch.kind == ChangeKind::LeftOnly)
        .expect("left-only row");
    assert_eq!(left_only.row_key.as_deref(), Some("1"));
    assert_eq!(left_only.left_record, Some(1));
    assert_eq!(left_only.column, None);
    assert_eq!(left_only.right, None);
    assert_eq!(
        left_only.left.as_ref().map(|loc| loc.span),
        Some(ByteSpan::new(9, 16))
    );
    let right_only = res
        .changes
        .iter()
        .find(|ch| ch.kind == ChangeKind::RightOnly)
        .expect("right-only row");
    assert_eq!(right_only.row_key.as_deref(), Some("1"));
    assert_eq!(right_only.right_record, Some(2));
    assert_eq!(right_only.column, None);
    assert_eq!(right_only.left, None);
    assert_eq!(
        right_only.right.as_ref().map(|loc| loc.span),
        Some(ByteSpan::new(17, 24))
    );
    assert!(res.total_changes.unwrap_or(0) >= 1);
    assert_ne!(res.semantic.verdict, SemanticVerdict::Equivalent);

    // Rows in the same order still pair by key under Ordered.
    let rhs_ok = b"id,score\n1,10.04\n2,20.00\n";
    let res_ok = checked(
        &csv_request_with_profile("ordered-same-order", lhs, rhs_ok, rules, ordered_profile),
        lhs,
        rhs_ok,
    );
    assert_eq!(res_ok.profile_id, "csv-score");
    assert_eq!(res_ok.rule_revision, "3");
    assert_eq!(res_ok.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res_ok.changes.len(), 1);
    assert_eq!(res_ok.changes[0].importance, Importance::Minor);
    assert_eq!(res_ok.changes[0].row_key.as_deref(), Some("1"));
}

#[test]
fn keys_are_case_sensitive_and_not_numeric() {
    let rules = review_rules();
    let lhs = b"id,score\nA,10.00\n";
    let rhs = b"id,score\na,10.00\n";
    let res = checked(
        &csv_request("case-sensitive", lhs, rhs, rules.clone()),
        lhs,
        rhs,
    );
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert!(!res.changes.is_empty());
    assert!(
        res.changes
            .iter()
            .any(|ch| ch.importance == Importance::Major || ch.kind != ChangeKind::Changed),
        "{:?}",
        res.changes
    );

    // Text keys are not normalized numerically: "01" and "1" are different keys.
    let lhs_num = b"id,score\n01,10.00\n";
    let rhs_num = b"id,score\n1,10.00\n";
    let res_num = checked(
        &csv_request("text-keys", lhs_num, rhs_num, rules),
        lhs_num,
        rhs_num,
    );
    assert_eq!(res_num.semantic.verdict, SemanticVerdict::Different);
    assert!(!res_num.changes.is_empty());
}

// ---------------------------------------------------------------------------
// 4. Duplicate keys
// ---------------------------------------------------------------------------

#[test]
fn duplicate_keys_are_ambiguous() {
    // Both sides duplicate key "1" with differing values.
    let lhs = b"id,score\n1,10.00\n1,10.02\n";
    let rhs = b"id,score\n1,10.00\n1,10.03\n";
    let res = checked(&csv_request("dup-both", lhs, rhs, review_rules()), lhs, rhs);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "1");
    assert_ambiguous_error(&res, BytesVerdict::Different, "1", 2, 2);

    // Only the left side duplicates key "1".
    let lhs_one = b"id,score\n1,10.00\n1,10.01\n";
    let rhs_one = b"id,score\n1,10.00\n";
    let res = checked(
        &csv_request("dup-left", lhs_one, rhs_one, review_rules()),
        lhs_one,
        rhs_one,
    );
    assert_eq!(res.rule_revision, "1");
    assert_ambiguous_error(&res, BytesVerdict::Different, "1", 2, 1);

    // Only the right side duplicates key "1".
    let res = checked(
        &csv_request("dup-right", rhs_one, lhs_one, review_rules()),
        rhs_one,
        lhs_one,
    );
    assert_eq!(res.rule_revision, "1");
    assert_ambiguous_error(&res, BytesVerdict::Different, "1", 1, 2);

    // Duplicate keys with identical values on both sides: bytes are Same, but
    // pairing is still refused and no first-first change is fabricated.
    let identical = b"id,score\n1,10.00\n1,10.01\n";
    let res = checked(
        &csv_request("dup-identical", identical, identical, review_rules()),
        identical,
        identical,
    );
    assert_eq!(res.rule_revision, "1");
    assert_ambiguous_error(&res, BytesVerdict::Same, "1", 2, 2);
}

// ---------------------------------------------------------------------------
// 5. Quoting, escaping, multiline fields and line terminators
// ---------------------------------------------------------------------------

#[test]
fn quoted_and_escaped_cells_report_source_ranges() {
    let lhs = b"id,note\n1,\"a,b\"\n2,\"x\"\"y\"\n";
    let rhs = b"id,note\n1,\"a,b\"\n2,\"x\"\"z\"\n";
    let res = checked(&note_request("quoted-escaped", lhs, rhs), lhs, rhs);
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-note");
    assert_eq!(res.rule_revision, "1");
    assert_eq!(res.adapter_version.as_deref(), Some("csv-table/1"));
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Different,
            basis: Basis::CsvCells,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(res.changes.len(), 1);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.row_key.as_deref(), Some("2"));
    assert_eq!(change.column.as_deref(), Some("note"));
    assert_eq!(change.left_record, Some(2));
    assert_eq!(change.right_record, Some(2));
    assert_eq!(change.left_value.as_deref(), Some("x\"y"));
    assert_eq!(change.right_value.as_deref(), Some("x\"z"));
    let left = change.left.as_ref().expect("left location");
    let right = change.right.as_ref().expect("right location");
    assert_eq!(left.span, ByteSpan::new(18, 24));
    assert_eq!(right.span, ByteSpan::new(18, 24));
    assert_eq!(left.line, None);
    assert_eq!(right.line, None);
    assert_eq!(&lhs[18..24], b"\"x\"\"y\"");
    assert_eq!(&rhs[18..24], b"\"x\"\"z\"");
    assert_eq!(res.total_changes, Some(1));
    assert!(res.type_fallbacks.is_empty());
}

#[test]
fn multiline_fields_keep_original_ranges_and_record_numbers() {
    let lhs = b"id,note\n1,\"line1\nline2\"\n2,plain\n";
    let rhs = b"id,note\n1,\"line1\nline2!\"\n2,plain\n";
    let res = checked(&note_request("multiline", lhs, rhs), lhs, rhs);
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-note");
    assert_eq!(res.rule_revision, "1");
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("note"));
    assert_eq!(change.left_record, Some(1));
    assert_eq!(change.right_record, Some(1));
    assert_eq!(change.left_value.as_deref(), Some("line1\nline2"));
    assert_eq!(change.right_value.as_deref(), Some("line1\nline2!"));
    let left = change.left.as_ref().expect("left location");
    let right = change.right.as_ref().expect("right location");
    assert_eq!(left.span, ByteSpan::new(10, 23));
    assert_eq!(right.span, ByteSpan::new(10, 24));
    assert_eq!(left.line, None);
    assert_eq!(right.line, None);
    let left_raw = &lhs[left.span.start as usize..left.span.end as usize];
    let right_raw = &rhs[right.span.start as usize..right.span.end as usize];
    assert_eq!(left_raw, b"\"line1\nline2\"");
    assert_eq!(right_raw, b"\"line1\nline2!\"");
    assert!(
        left_raw.contains(&b'\n'),
        "left source range must cover the embedded LF"
    );
    assert!(
        right_raw.contains(&b'\n'),
        "right source range must cover the embedded LF"
    );
    // Record 2 starts after the multiline record on both sides (physical line
    // counts differ, logical record number stays 2).
    assert_eq!(change.left_value.as_deref().unwrap().lines().count(), 2);
    assert_eq!(res.total_changes, Some(1));
    assert!(res.type_fallbacks.is_empty());
}

#[test]
fn line_terminators_are_not_cell_content() {
    // CRLF vs LF outside fields: raw bytes differ, cells are identical.
    let lhs_crlf = b"id,score\r\n1,10.00\r\n";
    let rhs_lf = b"id,score\n1,10.00\n";
    let res = checked(
        &csv_request("crlf-vs-lf", lhs_crlf, rhs_lf, review_rules()),
        lhs_crlf,
        rhs_lf,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(
        res.bytes,
        LayerResult {
            verdict: BytesVerdict::Different,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Equivalent,
            basis: Basis::CsvCells,
            coverage: CoverageState::Complete,
        }
    );
    assert!(res.changes.is_empty());
    assert_eq!(res.total_changes, Some(0));

    // Same logical table with LF on the left and CRLF on the right, score
    // modified: spans point into the original bytes of each side.
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\r\n1,10.04\r\n2,20.00\r\n";
    let res = checked(
        &csv_request("lf-vs-crlf-modified", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Minor);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
    assert_eq!(change.left_value.as_deref(), Some("10.00"));
    assert_eq!(change.right_value.as_deref(), Some("10.04"));
    let left = change.left.as_ref().expect("left location");
    let right = change.right.as_ref().expect("right location");
    assert_eq!(left.span, ByteSpan::new(11, 16));
    assert_eq!(right.span, ByteSpan::new(12, 17));
    assert_eq!(&lhs[11..16], b"10.00");
    assert_eq!(&rhs[12..17], b"10.04");
}

#[test]
fn quoted_numeric_cell_includes_quotes_in_span_but_not_value() {
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n1,\"10.04\"\n2,20.00\n";
    let res = checked(
        &csv_request("quoted-numeric", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "1");
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Minor);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
    assert_eq!(change.left_value.as_deref(), Some("10.00"));
    assert_eq!(change.right_value.as_deref(), Some("10.04"));
    assert_eq!(change.left.as_ref().unwrap().span, ByteSpan::new(11, 16));
    let right_span = change.right.as_ref().unwrap().span;
    assert_eq!(right_span, ByteSpan::new(11, 18));
    assert_eq!(
        &rhs[right_span.start as usize..right_span.end as usize],
        b"\"10.04\""
    );
    assert!(res.type_fallbacks.is_empty());
}

// ---------------------------------------------------------------------------
// 6. Type fallback on non-decimal values
// ---------------------------------------------------------------------------

#[test]
fn type_fallback_records_both_sides() {
    let rules = review_rules();
    let lhs = b"id,score\n1,abc\n2,20.00\n";
    let rhs = b"id,score\n1,abc\n2,20.00\n";
    let res = checked(
        &csv_request("fallback-both-equal", lhs, rhs, rules.clone()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(res.changes.is_empty());
    assert_eq!(res.total_changes, Some(0));
    assert_fallbacks(
        &res,
        &[
            fallback(Side::Left, 1, "score", "abc", "decimal"),
            fallback(Side::Right, 1, "score", "abc", "decimal"),
        ],
    );
    assert_eq!(res.adapter_version.as_deref(), Some("csv-table/1"));
}

#[test]
fn type_fallback_non_numeric_difference_is_major() {
    let rules = review_rules();
    let lhs = b"id,score\n1,abc\n2,20.00\n";
    let rhs = b"id,score\n1,abd\n2,20.00\n";
    let res = checked(
        &csv_request("fallback-different", lhs, rhs, rules.clone()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
    assert_eq!(change.left_value.as_deref(), Some("abc"));
    assert_eq!(change.right_value.as_deref(), Some("abd"));
    assert_eq!(change.left_record, Some(1));
    assert_eq!(change.right_record, Some(1));
    assert_fallbacks(
        &res,
        &[
            fallback(Side::Left, 1, "score", "abc", "decimal"),
            fallback(Side::Right, 1, "score", "abd", "decimal"),
        ],
    );

    // One side non-numeric, the other numeric: only the failing side falls back.
    let lhs_one = b"id,score\n1,abc\n2,20.00\n";
    let rhs_one = b"id,score\n1,10.00\n2,20.00\n";
    let res = checked(
        &csv_request("fallback-one-side", lhs_one, rhs_one, rules),
        lhs_one,
        rhs_one,
    );
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1);
    let change = &res.changes[0];
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.left_value.as_deref(), Some("abc"));
    assert_eq!(change.right_value.as_deref(), Some("10.00"));
    assert_fallbacks(&res, &[fallback(Side::Left, 1, "score", "abc", "decimal")]);
}

#[test]
fn type_fallback_empty_cells() {
    let rules = review_rules();

    // Empty score cell vs numeric: parse fails on the empty cell, which falls
    // back to text comparison and produces a Major difference.
    let lhs = b"id,score\n1,\n2,20.00\n";
    let rhs = b"id,score\n1,10.00\n2,20.00\n";
    let res = checked(
        &csv_request("fallback-empty-vs-numeric", lhs, rhs, rules.clone()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
    assert_eq!(change.left_value.as_deref(), Some(""));
    assert_eq!(change.right_value.as_deref(), Some("10.00"));
    assert_eq!(change.left_record, Some(1));
    assert_eq!(change.right_record, Some(1));
    assert_fallbacks(&res, &[fallback(Side::Left, 1, "score", "", "decimal")]);

    // Both sides empty: no cell difference, both sides still record the fallback.
    let both_empty = b"id,score\n1,\n2,20.00\n";
    let res = checked(
        &csv_request("fallback-both-empty", both_empty, both_empty, rules),
        both_empty,
        both_empty,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(res.changes.is_empty());
    assert_eq!(res.total_changes, Some(0));
    assert_fallbacks(
        &res,
        &[
            fallback(Side::Left, 1, "score", "", "decimal"),
            fallback(Side::Right, 1, "score", "", "decimal"),
        ],
    );
}

// ---------------------------------------------------------------------------
// 7. Invalid UTF-8
// ---------------------------------------------------------------------------

#[test]
fn invalid_utf8_fallback_on_keeps_bytes_and_reports_decode_span() {
    let left = b"id,score\n1,10.00\n";
    let right: &[u8] = b"id,score\n1,10.0\xff\n";
    let res = checked(
        &csv_request("utf8-fallback", left, right, review_rules()),
        left,
        right,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(
        res.bytes,
        LayerResult {
            verdict: BytesVerdict::Different,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(res.fallback_reason, Some(FallbackReason::DecodeError));
    assert_eq!(res.coverage.state, CoverageState::Partial);
    assert_eq!(res.coverage.bytes, CoverageState::Complete);
    assert_eq!(res.coverage.semantic, CoverageState::None);
    assert_eq!(res.coverage.reason, Some(GapReason::DecodeError));
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    let err = &res.errors[0];
    assert_eq!(err.code, ErrorCode::DecodeError);
    assert_eq!(err.side, Some(Side::Right));
    assert_eq!(err.span, Some(ByteSpan::new(15, 16)));
    assert_eq!(err.limit, None);
    assert_ne!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(
        res.changes.iter().all(|ch| ch.row_key.is_none()),
        "fallback changes come from the byte layer: {:?}",
        res.changes
    );
    assert!(res.type_fallbacks.is_empty());
}

#[test]
fn invalid_utf8_fallback_off_fails_with_bytes_retained() {
    let left = b"id,score\n1,10.00\n";
    let right: &[u8] = b"id,score\n1,10.0\xff\n";
    let mut request = csv_request("utf8-no-fallback", left, right, review_rules());
    request.fallbacks.allow_byte_fallback_on_decode_error = false;
    let res = checked(&request, left, right);
    assert_eq!(res.state, RunState::Failed);
    assert_eq!(
        res.bytes,
        LayerResult {
            verdict: BytesVerdict::Different,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(res.fallback_reason, None);
    assert_eq!(res.coverage.reason, Some(GapReason::DecodeError));
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    let err = &res.errors[0];
    assert_eq!(err.code, ErrorCode::DecodeError);
    assert_eq!(err.side, Some(Side::Right));
    assert_eq!(err.span, Some(ByteSpan::new(15, 16)));
    assert!(res.changes.is_empty());
    assert!(res.total_changes.is_none());
}

#[test]
fn invalid_utf8_both_sides_reports_left_first_and_is_never_equivalent() {
    let left: &[u8] = b"id,score\n1,10.0\xff\n";
    let right: &[u8] = b"id,score\n1,10.0\xfe\n";
    let res = checked(
        &csv_request("utf8-both-invalid", left, right, review_rules()),
        left,
        right,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Unknown);
    assert_ne!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.fallback_reason, Some(FallbackReason::DecodeError));
    assert_eq!(res.coverage.reason, Some(GapReason::DecodeError));
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    let err = &res.errors[0];
    assert_eq!(err.code, ErrorCode::DecodeError);
    assert_eq!(err.side, Some(Side::Left));
    assert_eq!(err.span, Some(ByteSpan::new(15, 16)));
}

// ---------------------------------------------------------------------------
// 8. Limits, cancellation and truncation
// ---------------------------------------------------------------------------

#[test]
fn decode_item_bytes_budget_fails_with_side_and_span() {
    let lhs = b"k,v\n1,10.0000000000\n";
    let rhs = b"k,v\n1,10.0000000001\n";
    let mut request = csv_request(
        "decode-item-limit",
        lhs,
        rhs,
        CsvRules::decimal_score("k", "v", "0.05"),
    )
    .with_profile(ProfileRef::new("csv-decode-limit", "1"));
    request.limits.decode_item_bytes = 8;
    let res = checked(&request, lhs, rhs);
    assert_eq!(res.state, RunState::Failed);
    assert_eq!(
        res.bytes,
        LayerResult {
            verdict: BytesVerdict::Different,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(res.coverage.state, CoverageState::Partial);
    assert_eq!(res.coverage.reason, Some(GapReason::LimitExceeded));
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    let err = &res.errors[0];
    assert_eq!(err.code, ErrorCode::LimitExceeded);
    assert_eq!(err.limit, Some(LimitKind::DecodeItemBytes));
    assert_eq!(err.side, Some(Side::Left));
    assert_eq!(err.span, Some(ByteSpan::new(4, 19)));
    assert!(err.message.contains("left data row 1 is 15 bytes"));
    assert!(err.message.contains("decode_item_bytes budget 8"));
    assert_eq!(res.profile_id, "csv-decode-limit");
    assert_eq!(res.rule_revision, "1");
    assert!(res.changes.is_empty());
    assert!(res.total_changes.is_none());
}

#[test]
fn max_changes_truncates_but_verdict_uses_all_changes() {
    let lhs = b"id,score\n1,10.00\n2,20.00\n3,30.00\n";
    let rhs_major = b"id,score\n1,10.60\n2,20.70\n3,30.80\n";
    let rhs_minor = b"id,score\n1,10.04\n2,20.04\n3,30.04\n";

    for (label, max_changes) in [("one", 1u64), ("zero", 0u64)] {
        let mut request = csv_request(
            &format!("trunc-major-{label}"),
            lhs,
            rhs_major,
            review_rules(),
        );
        request.limits.max_changes = max_changes;
        let res = checked(&request, lhs, rhs_major);
        assert_eq!(res.state, RunState::Completed);
        assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
        assert_eq!(res.changes.len(), max_changes as usize);
        assert_eq!(res.total_changes, Some(3));
        assert!(res.changes_truncated);
        assert!(res.has_more);

        let mut request_minor = csv_request(
            &format!("trunc-minor-{label}"),
            lhs,
            rhs_minor,
            review_rules(),
        );
        request_minor.limits.max_changes = max_changes;
        let res_minor = checked(&request_minor, lhs, rhs_minor);
        assert_eq!(res_minor.state, RunState::Completed);
        assert_eq!(
            res_minor.semantic.verdict,
            SemanticVerdict::Equivalent,
            "minor-only sample stays equivalent even when truncated"
        );
        assert_eq!(res_minor.changes.len(), max_changes as usize);
        assert_eq!(res_minor.total_changes, Some(3));
        assert!(res_minor.changes_truncated);
        assert!(res_minor.has_more);
        assert!(res_minor
            .changes
            .iter()
            .all(|ch| ch.importance == Importance::Minor));
    }
}

#[test]
fn return_bytes_boundary_truncates_changes() {
    let lhs = b"id,score\n1,10.00\n2,20.00\n3,30.00\n";
    let rhs = b"id,score\n1,10.60\n2,20.70\n3,30.80\n";
    // Each changed score cell is 5 bytes on each side: cost 10 per change.
    for (budget, expected_len) in [(10u64, 1usize), (20, 2), (9, 0)] {
        let mut request = csv_request(&format!("return-bytes-{budget}"), lhs, rhs, review_rules());
        request.limits.return_bytes = budget;
        let res = checked(&request, lhs, rhs);
        assert_eq!(res.state, RunState::Completed);
        assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
        assert_eq!(res.changes.len(), expected_len, "budget {budget}");
        assert_eq!(res.total_changes, Some(3));
        assert!(res.changes_truncated, "budget {budget}");
        assert!(res.has_more, "budget {budget}");
    }
}

#[test]
fn pre_cancelled_returns_cancelled() {
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n2,20.00\n1,10.04\n";
    let request = csv_request("pre-cancel", lhs, rhs, review_rules());
    let flag = AtomicBool::new(true);
    let res = compare_pair(
        &request,
        CompareInputs {
            left: lhs,
            right: rhs,
        },
        &flag as &dyn Cancel,
    );
    assert_eq!(res.validate(), Ok(()), "{res:?}");
    assert_eq!(res.state, RunState::Cancelled);
    assert_eq!(
        res.bytes,
        LayerResult {
            verdict: BytesVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(res.coverage.state, CoverageState::None);
    assert_eq!(res.coverage.reason, Some(GapReason::Cancelled));
    assert!(res.errors.is_empty());
    assert!(res.changes.is_empty());
}

struct CancelAfter {
    polls: AtomicUsize,
    after: usize,
}

impl Cancel for CancelAfter {
    fn is_cancelled(&self) -> bool {
        self.polls.fetch_add(1, Ordering::Relaxed) >= self.after
    }
}

#[test]
fn deterministic_mid_run_cancel_returns_cancelled() {
    let lhs = b"id,score\n1,10.00\n2,20.00\n";
    let rhs = b"id,score\n2,20.00\n1,10.04\n";
    let request = csv_request("mid-cancel", lhs, rhs, review_rules());
    // Poll 1 is the engine precheck; polls 2..4 are the byte verification and
    // the semantic layer. Cancelling after two completed polls is deterministic.
    let cancel = CancelAfter {
        polls: AtomicUsize::new(0),
        after: 2,
    };
    let res = compare_pair(
        &request,
        CompareInputs {
            left: lhs,
            right: rhs,
        },
        &cancel as &dyn Cancel,
    );
    assert_eq!(res.validate(), Ok(()), "{res:?}");
    assert_eq!(res.state, RunState::Cancelled);
    assert_eq!(res.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(res.coverage.reason, Some(GapReason::Cancelled));
    assert!(res.errors.is_empty());
    assert!(res.changes.is_empty());
    assert!(
        cancel.polls.load(Ordering::Relaxed) >= 3,
        "cancellation must be observed by a poll"
    );
}

// ---------------------------------------------------------------------------
// 9. Rule errors
// ---------------------------------------------------------------------------

#[test]
fn missing_key_or_value_column_is_invalid_rule() {
    // Missing key column header.
    let lhs = b"name,score\nx,10.00\n";
    let rhs = b"name,score\nx,10.01\n";
    let res = checked(
        &csv_request("missing-key-column", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_invalid_rule(&res, BytesVerdict::Different);

    // Missing value column header.
    let lhs = b"id,other\n1,x\n";
    let rhs = b"id,other\n1,y\n";
    let res = checked(
        &csv_request("missing-value-column", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_invalid_rule(&res, BytesVerdict::Different);

    // Header present on one side only.
    let lhs = b"id,score\n1,10.00\n";
    let rhs = b"name,score\n1,10.00\n";
    let res = checked(
        &csv_request("missing-key-one-side", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_invalid_rule(&res, BytesVerdict::Different);
}

#[test]
fn empty_or_headerless_files_are_invalid_rule() {
    // Both files empty: no header, so the configured columns cannot exist.
    let res = checked(
        &csv_request("empty-both", b"", b"", review_rules()),
        b"",
        b"",
    );
    assert_invalid_rule(&res, BytesVerdict::Same);

    // One side empty.
    let rhs = b"id,score\n1,10.00\n";
    let res = checked(
        &csv_request("empty-left", b"", rhs, review_rules()),
        b"",
        rhs,
    );
    assert_invalid_rule(&res, BytesVerdict::Different);
}

// ---------------------------------------------------------------------------
// 10. Exact header binding regressions (case-sensitive, exact-name pairing)
// ---------------------------------------------------------------------------

#[test]
fn header_binding_case_variant_right_column_is_extra() {
    // `ID` on the right differs only by case from the required key `id`; the
    // exact-name binding must pair left `id` with right `id` and treat `ID` as
    // a right-only extra column.
    let left = b"id,score\n1,10.00\n";
    let right = b"ID,id,score\nx,1,10.00\n";
    let res = checked(
        &csv_request("header-case-variant-extra", left, right, review_rules()),
        left,
        right,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "1");
    assert_eq!(res.adapter_version.as_deref(), Some("csv-table/1"));
    assert_eq!(
        res.bytes,
        LayerResult {
            verdict: BytesVerdict::Different,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Different,
            basis: Basis::CsvCells,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::RightOnly);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("ID"));
    assert!(change.left.is_none(), "left side has no `ID` column");
    assert_eq!(change.left_value, None);
    assert_eq!(change.right_value.as_deref(), Some("x"));
    assert_eq!(change.left_record, Some(1));
    assert_eq!(change.right_record, Some(1));
    let right_loc = change.right.as_ref().expect("right cell location");
    assert_eq!(right_loc.span, ByteSpan::new(12, 13));
    assert_eq!(right_loc.line, None);
    assert_eq!(right_loc.normalized, None);
    assert_eq!(&right[12..13], b"x");
    // The row paired by exact key `id`; there is no row-level mispairing.
    assert!(res
        .changes
        .iter()
        .all(|ch| ch.column.is_some() && ch.row_key.as_deref() == Some("1")));
    assert!(res.changes.iter().all(|ch| ch.kind != ChangeKind::LeftOnly
        && ch.kind != ChangeKind::RightOnly
        || ch.column.is_some()));
    assert_eq!(res.total_changes, Some(1));
    assert!(!res.changes_truncated);
    assert!(!res.has_more);
    assert!(res.errors.is_empty());
    assert!(res.type_fallbacks.is_empty());
}

#[test]
fn header_binding_duplicate_key_from_exact_column() {
    // `ID` on the left is an extra column; the required key column is the
    // exact `id` column, whose key "1" occurs twice on the left.
    let left = b"ID,id,score\nx,1,10.00\ny,1,20.00\n";
    let right = b"id,score\n1,10.00\n";
    let res = checked(
        &csv_request("header-duplicate-key-exact", left, right, review_rules()),
        left,
        right,
    );
    assert_ambiguous_error(&res, BytesVerdict::Different, "1", 2, 1);
    assert_ne!(res.state, RunState::Completed);
    assert_ne!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "1");
}

#[test]
fn duplicate_required_header_name_is_invalid_rule() {
    let rules = review_rules();
    let cases: [(&str, &[u8], &[u8], &str); 4] = [
        (
            "dup-key-left",
            b"id,id,score\n1,2,10\n",
            b"id,score\n1,10\n",
            "key column `id` appears 2 times in the left header",
        ),
        (
            "dup-value-left",
            b"id,score,score\n1,10,10\n",
            b"id,score\n1,10\n",
            "value column `score` appears 2 times in the left header",
        ),
        (
            "dup-key-right",
            b"id,score\n1,10\n",
            b"id,id,score\n1,2,10\n",
            "key column `id` appears 2 times in the right header",
        ),
        (
            "dup-value-right",
            b"id,score\n1,10\n",
            b"id,score,score\n1,10,10\n",
            "value column `score` appears 2 times in the right header",
        ),
    ];
    for (label, lhs, rhs, expected_message) in cases {
        let res = checked(
            &csv_request(&format!("dup-header-{label}"), lhs, rhs, rules.clone()),
            lhs,
            rhs,
        );
        assert_invalid_rule(&res, BytesVerdict::Different);
        assert_eq!(res.errors[0].message, expected_message, "case {label}");
        assert_eq!(res.profile_id, "csv-score");
        assert_eq!(res.rule_revision, "1");
    }
}

#[test]
fn swapped_right_header_order_maps_columns_by_exact_name() {
    // Right header order `score,id` still maps key->id and value->score.
    let left = b"id,score\n1,10.00\n";
    let right = b"score,id\n10.04,1\n";
    let res = checked(
        &csv_request("swapped-header-modified", left, right, review_rules()),
        left,
        right,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "1");
    assert_eq!(res.adapter_version.as_deref(), Some("csv-table/1"));
    assert_eq!(res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Equivalent,
            basis: Basis::CsvCells,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Minor);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
    assert_eq!(change.left_value.as_deref(), Some("10.00"));
    assert_eq!(change.right_value.as_deref(), Some("10.04"));
    assert_eq!(change.left_record, Some(1));
    assert_eq!(change.right_record, Some(1));
    let left_loc = change.left.as_ref().expect("left location");
    let right_loc = change.right.as_ref().expect("right location");
    assert_eq!(left_loc.span, ByteSpan::new(11, 16));
    assert_eq!(right_loc.span, ByteSpan::new(9, 14));
    assert_eq!(left_loc.line, None);
    assert_eq!(right_loc.line, None);
    assert_eq!(&left[11..16], b"10.00");
    assert_eq!(&right[9..14], b"10.04");
    assert_eq!(res.total_changes, Some(1));
    assert!(res.errors.is_empty());
    assert!(res.type_fallbacks.is_empty());

    // Equal values in swapped right header: equivalent with no changes.
    let right_equal = b"score,id\n10.00,1\n";
    let res_equal = checked(
        &csv_request_with_profile(
            "swapped-header-equal",
            left,
            right_equal,
            review_rules(),
            ProfileRef::new("csv-score", "1"),
        ),
        left,
        right_equal,
    );
    assert_eq!(res_equal.state, RunState::Completed);
    assert_eq!(res_equal.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res_equal.semantic.basis, Basis::CsvCells);
    assert!(res_equal.changes.is_empty());
    assert_eq!(res_equal.total_changes, Some(0));
}

// ---------------------------------------------------------------------------
// 11. Unnamed columns / ragged inputs and header decode budget
// ---------------------------------------------------------------------------

#[test]
fn unnamed_trailing_delimiters_and_extra_cells_are_equivalent() {
    let rules = review_rules();
    let identical_cases: [(&str, &[u8]); 3] = [
        ("unnamed-trailing-row-delimiter", b"id,score\n1,10.00,\n"),
        ("unnamed-trailing-header-delimiter", b"id,score,\n"),
        ("unnamed-extra-ragged-cell", b"id,score\n1,10.00,extra\n"),
    ];
    for (label, sample) in identical_cases {
        let res = checked(
            &csv_request(label, sample, sample, rules.clone()),
            sample,
            sample,
        );
        assert_eq!(res.state, RunState::Completed, "{label}");
        assert_eq!(res.profile_id, "csv-score");
        assert_eq!(res.rule_revision, "1");
        assert_eq!(res.adapter_version.as_deref(), Some("csv-table/1"));
        assert_eq!(
            res.bytes,
            LayerResult {
                verdict: BytesVerdict::Same,
                basis: Basis::Bytewise,
                coverage: CoverageState::Complete,
            },
            "{label}"
        );
        assert_eq!(
            res.semantic,
            LayerResult {
                verdict: SemanticVerdict::Equivalent,
                basis: Basis::CsvCells,
                coverage: CoverageState::Complete,
            },
            "{label}"
        );
        assert_eq!(res.coverage.state, CoverageState::Complete, "{label}");
        assert!(res.changes.is_empty(), "{label}: {:?}", res.changes);
        assert_eq!(res.total_changes, Some(0), "{label}");
        assert!(!res.changes_truncated);
        assert!(!res.has_more);
        assert!(res.errors.is_empty(), "{label}");
        assert!(
            res.type_fallbacks.is_empty(),
            "{label}: {:?}",
            res.type_fallbacks
        );
    }

    // Identical ragged rows with trimmed values consume unnamed cells on both
    // sides; nothing is reported.
    let ragged = b"id,score\n1,10.00,\n2,20.00,extra\n";
    let res = checked(
        &csv_request("unnamed-ragged-identical", ragged, ragged, review_rules()),
        ragged,
        ragged,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.bytes.verdict, BytesVerdict::Same);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.semantic.basis, Basis::CsvCells);
    assert!(res.changes.is_empty(), "{:?}", res.changes);
    assert_eq!(res.total_changes, Some(0));
    assert!(res.type_fallbacks.is_empty());
}

#[test]
fn unnamed_trailing_delimiter_only_reports_score_change() {
    let lhs = b"id,score\n1,10.00,\n";
    let rhs = b"id,score\n1,10.04,\n";
    let res = checked(
        &csv_request("unnamed-trailing-diff", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Equivalent,
            basis: Basis::CsvCells,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Minor);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
    assert_eq!(change.left_value.as_deref(), Some("10.00"));
    assert_eq!(change.right_value.as_deref(), Some("10.04"));
    assert_eq!(change.left_record, Some(1));
    assert_eq!(change.right_record, Some(1));
    let left_loc = change.left.as_ref().expect("left location");
    let right_loc = change.right.as_ref().expect("right location");
    assert_eq!(left_loc.span, ByteSpan::new(11, 16));
    assert_eq!(right_loc.span, ByteSpan::new(11, 16));
    assert_eq!(&lhs[11..16], b"10.00");
    assert_eq!(&rhs[11..16], b"10.04");
    assert_eq!(res.total_changes, Some(1));
    assert!(!res.changes_truncated);
    assert!(!res.has_more);
    assert!(res.errors.is_empty());
    assert!(res.type_fallbacks.is_empty());
    assert!(res
        .changes
        .iter()
        .all(|ch| ch.importance == Importance::Minor));
}

#[test]
fn header_trailing_delimiter_difference_is_minor_score_only() {
    let lhs = b"id,score,\n1,10.00,\n";
    let rhs = b"id,score,\n1,10.04,\n";
    let res = checked(
        &csv_request("header-trailing-diff", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.profile_id, "csv-score");
    assert_eq!(res.rule_revision, "1");
    assert_eq!(res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Equivalent,
            basis: Basis::CsvCells,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Minor);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
    assert_eq!(change.left_value.as_deref(), Some("10.00"));
    assert_eq!(change.right_value.as_deref(), Some("10.04"));
    assert_eq!(change.left_record, Some(1));
    assert_eq!(change.right_record, Some(1));
    let left_loc = change.left.as_ref().expect("left location");
    let right_loc = change.right.as_ref().expect("right location");
    assert_eq!(left_loc.span, ByteSpan::new(12, 17));
    assert_eq!(right_loc.span, ByteSpan::new(12, 17));
    assert_eq!(&lhs[12..17], b"10.00");
    assert_eq!(&rhs[12..17], b"10.04");
    assert_eq!(res.total_changes, Some(1));
    assert!(res.errors.is_empty());
    assert!(res.type_fallbacks.is_empty());
    assert!(res
        .changes
        .iter()
        .all(|ch| ch.importance == Importance::Minor));
}

#[test]
fn header_row_decode_budget_is_enforced() {
    // Header content "id,note" is 7 bytes; budget 0 fails on the left header
    // row first even when the raw bytes are identical.
    let lhs = b"id,note\n";
    let rhs = b"id,note\n";
    let mut request = note_request("header-budget-zero", lhs, rhs);
    request.limits.decode_item_bytes = 0;
    let res = checked(&request, lhs, rhs);
    assert_eq!(res.state, RunState::Failed);
    assert_eq!(res.profile_id, "csv-note");
    assert_eq!(res.rule_revision, "1");
    assert_eq!(res.adapter_version, None);
    assert_eq!(
        res.bytes,
        LayerResult {
            verdict: BytesVerdict::Same,
            basis: Basis::Bytewise,
            coverage: CoverageState::Complete,
        }
    );
    assert_eq!(
        res.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(res.coverage.state, CoverageState::Partial);
    assert_eq!(res.coverage.bytes, CoverageState::Complete);
    assert_eq!(res.coverage.semantic, CoverageState::None);
    assert_eq!(res.coverage.reason, Some(GapReason::LimitExceeded));
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    let err = &res.errors[0];
    assert_eq!(err.code, ErrorCode::LimitExceeded);
    assert_eq!(err.limit, Some(LimitKind::DecodeItemBytes));
    assert_eq!(err.side, Some(Side::Left));
    assert_eq!(err.span, Some(ByteSpan::new(0, 7)));
    assert_eq!(
        err.message,
        "left header row is 7 bytes, exceeding decode_item_bytes budget 0"
    );
    assert!(res.changes.is_empty());
    assert!(res.total_changes.is_none());

    // Different raw bytes: the byte verdict differs, the header error stays
    // left-first with the same header span.
    let rhs_diff = b"id,note\n1,x\n";
    let mut request_diff = note_request("header-budget-zero-diff", lhs, rhs_diff);
    request_diff.limits.decode_item_bytes = 0;
    let res_diff = checked(&request_diff, lhs, rhs_diff);
    assert_eq!(res_diff.state, RunState::Failed);
    assert_eq!(res_diff.bytes.verdict, BytesVerdict::Different);
    assert_eq!(res_diff.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(res_diff.coverage.reason, Some(GapReason::LimitExceeded));
    assert_eq!(res_diff.errors.len(), 1);
    assert_eq!(res_diff.errors[0].code, ErrorCode::LimitExceeded);
    assert_eq!(res_diff.errors[0].limit, Some(LimitKind::DecodeItemBytes));
    assert_eq!(res_diff.errors[0].side, Some(Side::Left));
    assert_eq!(res_diff.errors[0].span, Some(ByteSpan::new(0, 7)));
    assert_eq!(
        res_diff.errors[0].message,
        "left header row is 7 bytes, exceeding decode_item_bytes budget 0"
    );

    // Longer header with budget 8: header content is 17 bytes, LF excluded.
    let lhs_long = b"id,score,xxxxxxxx\n1,10.00,x\n";
    let rhs_long = b"id,score,xxxxxxxx\n1,10.04,x\n";
    let mut request_long = csv_request("header-budget-eight", lhs_long, rhs_long, review_rules());
    request_long.limits.decode_item_bytes = 8;
    let res_long = checked(&request_long, lhs_long, rhs_long);
    assert_eq!(res_long.state, RunState::Failed);
    assert_eq!(res_long.bytes.verdict, BytesVerdict::Different);
    assert_eq!(
        res_long.semantic,
        LayerResult {
            verdict: SemanticVerdict::Unknown,
            basis: Basis::None,
            coverage: CoverageState::None,
        }
    );
    assert_eq!(res_long.coverage.state, CoverageState::Partial);
    assert_eq!(res_long.coverage.reason, Some(GapReason::LimitExceeded));
    assert_eq!(res_long.errors.len(), 1);
    let err = &res_long.errors[0];
    assert_eq!(err.code, ErrorCode::LimitExceeded);
    assert_eq!(err.limit, Some(LimitKind::DecodeItemBytes));
    assert_eq!(err.side, Some(Side::Left));
    assert_eq!(err.span, Some(ByteSpan::new(0, 17)));
    assert_eq!(
        err.message,
        "left header row is 17 bytes, exceeding decode_item_bytes budget 8"
    );
    assert_eq!(b"id,score,xxxxxxxx".len() as u64, 17);

    // Header length exactly equal to the budget passes; the row budget applies next.
    let fits = b"id,score\n1,123456\n";
    let mut request_fit = csv_request("header-budget-exact-fit", fits, fits, review_rules());
    request_fit.limits.decode_item_bytes = 8;
    let res_fit = checked(&request_fit, fits, fits);
    assert_eq!(res_fit.state, RunState::Completed);
    assert_eq!(res_fit.bytes.verdict, BytesVerdict::Same);
    assert_eq!(res_fit.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(res_fit.changes.is_empty());
    assert!(res_fit.errors.is_empty());

    let row_over = b"id,score\n1,1234567\n";
    let mut request_row = csv_request(
        "header-budget-row-exceeded",
        row_over,
        row_over,
        review_rules(),
    );
    request_row.limits.decode_item_bytes = 8;
    let res_row = checked(&request_row, row_over, row_over);
    assert_eq!(res_row.state, RunState::Failed);
    assert_eq!(res_row.bytes.verdict, BytesVerdict::Same);
    assert_eq!(res_row.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(res_row.coverage.reason, Some(GapReason::LimitExceeded));
    assert_eq!(res_row.errors.len(), 1);
    let err = &res_row.errors[0];
    assert_eq!(err.code, ErrorCode::LimitExceeded);
    assert_eq!(err.limit, Some(LimitKind::DecodeItemBytes));
    assert_eq!(err.side, Some(Side::Left));
    assert_eq!(err.span, Some(ByteSpan::new(9, 18)));
    assert_eq!(
        err.message,
        "left data row 1 is 9 bytes, exceeding decode_item_bytes budget 8"
    );
    assert!(res_row.changes.is_empty());
    assert!(res_row.total_changes.is_none());
}

// ---------------------------------------------------------------------------
// 12. Audit regressions (AUD-003, AUD-021, AUD-022, AUD-024, AUD-004,
//     AUD-030/AUD-016, cancellation M12)
// ---------------------------------------------------------------------------

#[test]
fn aud003_corrupt_qualifier_never_returns_equivalent() {
    // AUD-003: a quoted field followed by trailing garbage must be rejected,
    // not silently compared. `1,"10.00"999999_CORRUPT` has text after the
    // closing quote at byte offset 18. The byte fallback is disabled so the
    // corrupt input fails the run with the offset-bearing decode error.
    let lhs = b"id,score\n1,\"10.00\"999999_CORRUPT\n";
    let rhs = b"id,score\n1,10.00\n";
    let res = checked(
        &csv_request_no_decode_fallback("aud003-corrupt-left", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_decode_error(
        &res,
        BytesVerdict::Different,
        Side::Left,
        ByteSpan::new(18, 19),
    );
    // The semantic layer must never claim equivalence for corrupt input.
    assert_ne!(res.semantic.verdict, SemanticVerdict::Equivalent);

    // Unterminated qualifier: the quote never closes.
    let lhs_open = b"id,score\n1,\"10.00\n";
    let res = checked(
        &csv_request_no_decode_fallback("aud003-unterminated-left", lhs_open, rhs, review_rules()),
        lhs_open,
        rhs,
    );
    assert_eq!(res.state, RunState::Failed, "{res:?}");
    assert_ne!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    assert_eq!(res.errors[0].code, ErrorCode::DecodeError);
    assert_eq!(res.errors[0].side, Some(Side::Left));
    assert!(
        res.errors[0].message.contains("offset"),
        "{}",
        res.errors[0].message
    );

    // Corruption on the right side is reported with the right side.
    let res = checked(
        &csv_request_no_decode_fallback("aud003-corrupt-right", rhs, lhs, review_rules()),
        rhs,
        lhs,
    );
    assert_eq!(res.state, RunState::Failed, "{res:?}");
    assert_ne!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.errors.len(), 1);
    assert_eq!(res.errors[0].code, ErrorCode::DecodeError);
    assert_eq!(res.errors[0].side, Some(Side::Right));
}

#[test]
fn aud021_surrounding_whitespace_is_not_a_delimiter() {
    // AUD-021: unquoted `alice` vs `  alice  ` in a text column is a real
    // difference; surrounding whitespace must not be treated as a delimiter
    // that trims the cell.
    let lhs = b"id,note\n1,alice\n";
    let rhs = b"id,note\n1,  alice  \n";
    let res = checked(&note_request("aud021-whitespace-text", lhs, rhs), lhs, rhs);
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    let change = &res.changes[0];
    assert_eq!(change.kind, ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.column.as_deref(), Some("note"));
    assert_eq!(change.left_value.as_deref(), Some("alice"));
    assert_eq!(change.right_value.as_deref(), Some("  alice  "));

    // With a custom delimiter the same rule applies.
    let mut rules = note_text_rules();
    rules.delimiter = Some(';');
    let lhs_semi = b"id;note\n1;alice\n";
    let rhs_semi = b"id;note\n1;  alice  \n";
    let res = checked(
        &csv_request_with_profile(
            "aud021-whitespace-delimiter",
            lhs_semi,
            rhs_semi,
            rules,
            ProfileRef::new("csv-note", "1"),
        ),
        lhs_semi,
        rhs_semi,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);

    // Identical padded cells stay equivalent.
    let res = checked(&note_request("aud021-whitespace-equal", lhs, lhs), lhs, lhs);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
}

#[test]
fn aud022_leading_zero_is_major_in_both_branches() {
    // AUD-022: a leading-zero integer spelling is important in the equal and
    // the tolerance branch alike, so "007" vs "7" and "007" vs "7.01" are
    // monotonically different.
    let lhs = b"id,score\n1,007\n";
    let rhs_equal = b"id,score\n1,7\n";
    let res = checked(
        &csv_request("aud022-leading-zero-equal", lhs, rhs_equal, review_rules()),
        lhs,
        rhs_equal,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    assert_eq!(res.changes[0].importance, Importance::Major);
    assert_eq!(res.changes[0].left_value.as_deref(), Some("007"));
    assert_eq!(res.changes[0].right_value.as_deref(), Some("7"));

    // Within tolerance but leading-zero on one side: still Major.
    let rhs_within = b"id,score\n1,7.01\n";
    let res = checked(
        &csv_request(
            "aud022-leading-zero-tolerance",
            lhs,
            rhs_within,
            review_rules(),
        ),
        lhs,
        rhs_within,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    assert_eq!(res.changes[0].importance, Importance::Major);
    assert_eq!(res.changes[0].left_value.as_deref(), Some("007"));
    assert_eq!(res.changes[0].right_value.as_deref(), Some("7.01"));

    // Leading zero on the right side is symmetric.
    let res = checked(
        &csv_request("aud022-leading-zero-right", rhs_equal, lhs, review_rules()),
        rhs_equal,
        lhs,
    );
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].importance, Importance::Major);

    // Without a leading zero the tolerance branch stays Minor.
    let lhs_plain = b"id,score\n1,7\n";
    let rhs_plain = b"id,score\n1,7.01\n";
    let res = checked(
        &csv_request(
            "aud022-no-leading-zero",
            lhs_plain,
            rhs_plain,
            review_rules(),
        ),
        lhs_plain,
        rhs_plain,
    );
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].importance, Importance::Minor);
}

#[test]
fn aud024_invalid_delimiters_are_rejected() {
    // AUD-024: line terminators, the quote character and NUL cannot be field
    // delimiters; each is an invalid rule naming the delimiter.
    for (label, delimiter) in [("lf", '\n'), ("cr", '\r'), ("quote", '"'), ("nul", '\0')] {
        let mut rules = review_rules();
        rules.delimiter = Some(delimiter);
        let lhs = b"id;score\n1;10.00\n";
        let rhs = b"id;score\n1;10.00\n";
        let res = checked(
            &csv_request_with_profile(
                &format!("aud024-delimiter-{label}"),
                lhs,
                rhs,
                rules,
                ProfileRef::new("csv-score", "1"),
            ),
            lhs,
            rhs,
        );
        assert_invalid_rule(&res, BytesVerdict::Same);
        assert!(
            res.errors[0].message.contains("delimiter"),
            "case {label}: {}",
            res.errors[0].message
        );
    }

    // A valid custom delimiter still works.
    let mut rules = review_rules();
    rules.delimiter = Some(';');
    let lhs = b"id;score\n1;10.00\n";
    let rhs = b"id;score\n1;10.04\n";
    let res = checked(
        &csv_request_with_profile(
            "aud024-delimiter-valid",
            lhs,
            rhs,
            rules,
            ProfileRef::new("csv-score", "1"),
        ),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].importance, Importance::Minor);
}

#[test]
fn aud024_embedded_quote_in_header_does_not_scan_to_eof() {
    // AUD-024: a `"` inside an unquoted header field must not open quote mode
    // (RFC 4180 / ca-table only enter quote mode at a field start), so the
    // header span ends at the line terminator instead of running to EOF.
    // `id,a"b,score` is a three-column header; the middle column is `a"b`.
    let lhs = b"id,a\"b,score\n1,x,10.00\n";
    let rhs = b"id,a\"b,score\n1,x,10.04\n";
    let rules = CsvRules {
        key: "id".to_string(),
        column: "score".to_string(),
        value_type: CsvColumnType::Decimal,
        absolute_tolerance: Some("0.05".to_string()),
        delimiter: None,
        ..CsvRules::default()
    };
    let res = checked(
        &csv_request("aud024-header-embedded-quote", lhs, rhs, rules),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    assert_eq!(res.changes[0].column.as_deref(), Some("score"));
    assert_eq!(res.changes[0].importance, Importance::Minor);

    // With a small decode budget the header span must be the real header row
    // (`id,a"b,score` is 12 bytes), not the whole 23-byte file: the budget
    // error proves the scan stopped at the line terminator instead of running
    // into quote mode at the embedded `"`.
    let mut request = csv_request("aud024-header-quote-budget", lhs, rhs, review_rules());
    request.limits.decode_item_bytes = 4;
    let res = checked(&request, lhs, rhs);
    assert_eq!(res.state, RunState::Failed);
    assert_eq!(res.coverage.reason, Some(GapReason::LimitExceeded));
    let err = &res.errors[0];
    assert_eq!(err.code, ErrorCode::LimitExceeded);
    assert_eq!(err.span, Some(ByteSpan::new(0, 12)));
    assert!(
        err.message.contains("header row is 12 bytes"),
        "{}",
        err.message
    );
}

#[test]
fn aud004_extreme_exponent_spread_uses_exact_comparison() {
    // AUD-004: `1e-10` vs `1e-5000` has an exponent spread beyond the engine
    // decimal's fixed-precision difference limit. Both magnitudes are far
    // below a 0.05 tolerance, so the exact comparison must report Minor.
    let lhs = b"id,score\n1,1e-10\n";
    let rhs = b"id,score\n1,1e-5000\n";
    let res = checked(
        &csv_request("aud004-spread-tiny-tol", lhs, rhs, review_rules()),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    assert_eq!(res.changes[0].importance, Importance::Minor);

    // With a tighter tolerance (1e-12) the difference 1e-10 - 1e-5000 exceeds
    // it, so the exact comparison must report Major.
    let rules_tight = CsvRules::decimal_score("id", "score", "1e-12");
    let res = checked(
        &csv_request_with_profile(
            "aud004-spread-tight-tol",
            lhs,
            rhs,
            rules_tight,
            ProfileRef::new("csv-score", "1"),
        ),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(res.changes.len(), 1, "{:?}", res.changes);
    assert_eq!(res.changes[0].importance, Importance::Major);

    // Same-sign large spread within tolerance stays Minor.
    let lhs = b"id,score\n1,1e5000\n";
    let rhs = b"id,score\n1,1.0000000001e5000\n";
    let rules_wide = CsvRules::decimal_score("id", "score", "1e4999");
    let res = checked(
        &csv_request_with_profile(
            "aud004-spread-large-tol",
            lhs,
            rhs,
            rules_wide,
            ProfileRef::new("csv-score", "1"),
        ),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(res.changes.len(), 1);
    assert_eq!(res.changes[0].importance, Importance::Minor);
}

#[test]
fn aud030_explicit_empty_header_vs_extra_cells_and_synthetic_names() {
    // AUD-030 / AUD-016: an explicit empty header `""` must not steal a real
    // header's name match, and out-of-bounds extra row cells past the header
    // width must not collide with a real header such as `B`.
    let rules = CsvRules {
        key: "id".to_string(),
        column: "B".to_string(),
        value_type: CsvColumnType::Text,
        absolute_tolerance: None,
        ..CsvRules::default()
    };
    // Left has an explicit empty middle header and a real `B`; right has a
    // real `B` with a different value. The empty left column must not steal
    // the `B` match: `B` pairs by exact name and the value difference is
    // reported against the `B` column.
    let lhs = b"id,,B\n1,x,y\n";
    let rhs = b"id,B\n1,z\n";
    let res = checked(
        &csv_request_with_profile(
            "aud030-empty-vs-real-B",
            lhs,
            rhs,
            rules.clone(),
            ProfileRef::new("csv-note", "1"),
        ),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Different);
    let b_change = res
        .changes
        .iter()
        .find(|ch| ch.column.as_deref() == Some("B") && ch.kind == ChangeKind::Changed)
        .unwrap_or_else(|| panic!("no changed `B` in {:?}", res.changes));
    assert_eq!(b_change.left_value.as_deref(), Some("y"));
    assert_eq!(b_change.right_value.as_deref(), Some("z"));

    // Identical ragged rows with an extra cell past the header width stay
    // equivalent: the extra cell is out-of-bounds, not a named column, and no
    // synthetic fallback name collides with the real `B` header.
    let lhs = b"id,B\n1,y,extra\n";
    let rhs = b"id,B\n1,y,extra\n";
    let res = checked(
        &csv_request_with_profile(
            "aud030-extra-cell-identical",
            lhs,
            rhs,
            rules,
            ProfileRef::new("csv-note", "1"),
        ),
        lhs,
        rhs,
    );
    assert_eq!(res.state, RunState::Completed);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(res.changes.is_empty(), "{:?}", res.changes);
}

#[test]
fn m12_cancellation_is_polled_during_work() {
    // M12: a cancel flag raised after the initial polls must be observed by a
    // periodic poll during row/cell processing, not only at entry.
    let lhs = b"id,score\n1,10.00\n2,20.00\n3,30.00\n4,40.00\n";
    let rhs = b"id,score\n4,40.00\n3,30.04\n2,20.00\n1,10.00\n";
    let request = csv_request("m12-cancel-mid", lhs, rhs, review_rules());
    // Cancel after the engine precheck and the byte verification polls so the
    // semantic layer's periodic poll is the one that observes the flag.
    let cancel = CancelAfter {
        polls: AtomicUsize::new(0),
        after: 2,
    };
    let res = compare_pair(
        &request,
        CompareInputs {
            left: lhs,
            right: rhs,
        },
        &cancel as &dyn Cancel,
    );
    assert_eq!(res.validate(), Ok(()), "{res:?}");
    assert_eq!(res.state, RunState::Cancelled);
    assert_eq!(res.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(res.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(res.coverage.reason, Some(GapReason::Cancelled));
    assert!(res.errors.is_empty());
    assert!(res.changes.is_empty());
    assert!(
        cancel.polls.load(Ordering::Relaxed) >= 3,
        "cancellation must be observed by a periodic poll"
    );
}
