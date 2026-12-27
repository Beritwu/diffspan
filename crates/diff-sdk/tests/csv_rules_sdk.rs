//! Integration tests for CSV rule parsing, validation, and verdict switches in diff-sdk.
//!
//! Coverage:
//!
//! * `type: "decimal"` and the input-only alias `value_type: "decimal"` both
//!   yield [`SemanticVerdict::Equivalent`] for `10.00` vs `10.0`.
//! * `type: "text"` / `value_type: "text"` yield [`SemanticVerdict::Different`].
//! * Omitting both spelling switches defaults to decimal (equivalent).
//! * Dual-fill (both `type` and `value_type` present), invalid enum values and
//!   an explicit `"type": null` are rejected as `invalid_request`.
//! * Every reserved comparison operation (`keys`, `columns`,
//!   `relative_tolerance`, `ignore_columns`) inside `rules.csv` fails with
//!   `invalid_request` and is never silently ignored.
//! * A harmless unknown top-level field stays forward compatible per the
//!   existing [`SdkRequest`] deserialization policy.

use diff_sdk::{
    compare, wire, CompareOutcome, CompareResponse, ResponseStatus, SdkError, SdkErrorCode,
    SdkRequest, SemanticVerdict,
};
use serde_json::{json, Value};

/// Left CSV sample: one record whose score is written with two decimals.
const LEFT: &str = "id,score\n1,10.00\n";
/// Right CSV sample: the same key with a trailing-zero-truncated score. The
/// byte layers differ; only decimal-aware rules make these equivalent.
const RIGHT: &str = "id,score\n1,10.0\n";

/// Build a structurally complete `SdkRequest` value for the fixed CSV sample
/// pair with the given `rules.csv` object. Everything the request contract
/// requires (`schema_version`, ids, scope, profile, locators, limits) is
/// present so rule-level behavior is what the tests exercise.
fn request_json(id: &str, csv_rules: Value) -> Value {
    json!({
        "format": "csv",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": id,
            "scope": format!("{id}.csv"),
            "left": { "locator": format!("left/{id}.csv") },
            "right": { "locator": format!("right/{id}.csv") },
            "mode": "semantic",
            "profile": { "id": "csv-score", "rule_revision": "1" },
            "rules": { "csv": csv_rules },
            "options": { "include_changes": true },
            "limits": {
                "read_bytes": 67_108_864,
                "decode_item_bytes": 4_194_304,
                "return_bytes": 4_194_304,
                "max_changes": 10_000,
                "time_ms": 60_000
            },
            "fallbacks": { "allow_byte_fallback_on_decode_error": true },
        },
        "input": {
            "kind": "inline",
            "left": { "encoding": "utf8", "data": LEFT },
            "right": { "encoding": "utf8", "data": RIGHT },
        }
    })
}

/// The base `rules.csv` object used by the verdict-switch tests.
fn base_rules() -> Value {
    json!({
        "key": "id",
        "key_type": "text",
        "order": "unordered",
        "column": "score",
        "duplicate_keys": "ambiguous"
    })
}

/// Deserialize a JSON request value into the typed SDK request.
fn typed_request(value: &Value) -> SdkRequest {
    serde_json::from_value(value.clone()).expect("request value deserializes into SdkRequest")
}

/// Assert the response is a completed pair result and return the semantic
/// verdict of its semantic layer.
fn completed_semantic_verdict(response: &CompareResponse, expected: SemanticVerdict) {
    assert_eq!(
        response.status,
        ResponseStatus::Completed,
        "status must be completed, response: {response:?}"
    );
    let result = match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("expected a pair outcome, got {other:?}"),
    };
    assert_eq!(
        result.validate(),
        Ok(()),
        "pair result must satisfy contract invariants: {result:?}"
    );
    assert_eq!(
        response.format.as_deref(),
        Some("csv"),
        "rules.csv implies the csv format"
    );
    assert_eq!(
        result.semantic.verdict, expected,
        "unexpected semantic verdict: {result:?}"
    );
}

/// Assert the response failed structurally with `invalid_request` and return
/// the error.
fn assert_invalid_request(response: &CompareResponse) -> &SdkError {
    assert_eq!(
        response.status,
        ResponseStatus::Failed,
        "invalid CSV rules must fail the response, got {response:?}"
    );
    match &response.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(
                error.code,
                SdkErrorCode::InvalidRequest,
                "unexpected error: {error:?}"
            );
            assert!(
                !error.message.is_empty(),
                "invalid_request errors carry a message: {error:?}"
            );
            error
        }
        other => panic!("expected an error outcome, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Verdict switches: canonical `type`, input-only alias `value_type`, default
// ---------------------------------------------------------------------------

#[test]
fn decimal_type_switch_is_equivalent() {
    let mut rules = base_rules();
    rules["type"] = json!("decimal");
    let request = typed_request(&request_json("csv-type-decimal", rules));
    let response = compare(&request);
    completed_semantic_verdict(&response, SemanticVerdict::Equivalent);
}

#[test]
fn decimal_value_type_alias_is_equivalent_and_canonicalizes_to_type() {
    let mut rules = base_rules();
    rules["value_type"] = json!("decimal");

    // The input-only alias behaves identically to the canonical `type`.
    let request = typed_request(&request_json("csv-value-type-decimal", rules.clone()));
    let response = compare(&request);
    completed_semantic_verdict(&response, SemanticVerdict::Equivalent);

    // The alias is input-only: serializing the parsed request emits the
    // canonical `type` and never echoes `value_type`.
    let request_wire = serde_json::to_value(&request).expect("request serializes");
    assert_eq!(
        request_wire["request"]["rules"]["csv"]["type"],
        json!("decimal"),
        "serialized rules.csv must use the canonical `type`"
    );
    assert!(
        request_wire["request"]["rules"]["csv"]
            .get("value_type")
            .is_none(),
        "serialized rules.csv must not contain `value_type`: {request_wire}"
    );

    // The response carries the same canonical rule surface.
    let response_wire = serde_json::to_value(&response).expect("response serializes");
    assert!(
        !response_wire.to_string().contains("value_type"),
        "response JSON must not echo `value_type`: {response_wire}"
    );
}

#[test]
fn text_type_switch_is_different() {
    let mut rules = base_rules();
    rules["type"] = json!("text");
    let request = typed_request(&request_json("csv-type-text", rules));
    let response = compare(&request);
    completed_semantic_verdict(&response, SemanticVerdict::Different);
}

#[test]
fn text_value_type_alias_is_different() {
    let mut rules = base_rules();
    rules["value_type"] = json!("text");
    let request = typed_request(&request_json("csv-value-type-text", rules));
    let response = compare(&request);
    completed_semantic_verdict(&response, SemanticVerdict::Different);
}

#[test]
fn omitted_type_defaults_to_decimal() {
    // Neither `type` nor `value_type`: the default column type is decimal, so
    // `10.00` and `10.0` remain equivalent.
    let request = typed_request(&request_json("csv-type-default", base_rules()));
    let response = compare(&request);
    completed_semantic_verdict(&response, SemanticVerdict::Equivalent);

    // The default round-trips through serialization as the canonical value.
    let request_wire = serde_json::to_value(&request).expect("request serializes");
    assert_eq!(
        request_wire["request"]["rules"]["csv"]["type"],
        json!("decimal")
    );
}

// ---------------------------------------------------------------------------
// Dual-fill, invalid enums and explicit null are invalid_request
// ---------------------------------------------------------------------------
//
// These rule objects cannot deserialize into `CsvRules` at all (duplicate
// field, unknown enum variant, null enum, rejected `TryFrom`), so the wire
// path (`wire::compare_json`) is the canonical way they reach the SDK and
// must be rejected as `invalid_request` rather than silently accepted.

#[test]
fn dual_fill_same_value_is_invalid_request() {
    let mut rules = base_rules();
    rules["type"] = json!("decimal");
    rules["value_type"] = json!("decimal");
    let decoded = wire::compare_json(&request_json("csv-dual-same", rules).to_string());
    let error = assert_invalid_request(&decoded.value);
    assert!(
        error.message.contains("duplicate field"),
        "message must explain the duplicate spelling: {}",
        error.message
    );
}

#[test]
fn dual_fill_conflict_is_invalid_request() {
    let mut rules = base_rules();
    rules["type"] = json!("text");
    rules["value_type"] = json!("decimal");
    let decoded = wire::compare_json(&request_json("csv-dual-conflict", rules).to_string());
    let error = assert_invalid_request(&decoded.value);
    assert!(
        error.message.contains("duplicate field"),
        "message must explain the duplicate spelling: {}",
        error.message
    );
}

#[test]
fn invalid_type_enum_is_invalid_request() {
    let mut rules = base_rules();
    rules["type"] = json!("float");
    let decoded = wire::compare_json(&request_json("csv-type-float", rules).to_string());
    let error = assert_invalid_request(&decoded.value);
    assert!(
        error.message.contains("float"),
        "message must name the rejected value: {}",
        error.message
    );
}

#[test]
fn explicit_null_type_is_invalid_request() {
    // An explicit `"type": null` is a request to parse a null as the column
    // type and must fail, not fall back to the default.
    let mut rules = base_rules();
    rules["type"] = Value::Null;
    let decoded = wire::compare_json(&request_json("csv-type-null", rules).to_string());
    assert_invalid_request(&decoded.value);
}

// ---------------------------------------------------------------------------
// Reserved comparison operations are never silently ignored
// ---------------------------------------------------------------------------

#[test]
fn reserved_rule_fields_are_invalid_request() {
    // Each reserved field must fail with `invalid_request` whatever its value,
    // including null and empty payloads: presence alone is the violation.
    // The reserved objects deserialize into `CsvRules` only through the
    // rejecting `TryFrom`, so they are exercised on the wire path where the
    // rejection surfaces as `invalid_request`.
    for (field, value) in [
        ("keys", json!(["id"])),
        ("columns", json!(["score"])),
        ("relative_tolerance", json!("0.01")),
        ("ignore_columns", json!(["note"])),
        ("keys", Value::Null),
        ("columns", json!([])),
        ("relative_tolerance", Value::Null),
        ("ignore_columns", json!(null)),
    ] {
        let mut rules = base_rules();
        rules[field] = value.clone();
        let decoded = wire::compare_json(&request_json("csv-reserved", rules).to_string());
        let error = assert_invalid_request(&decoded.value);
        assert!(
            error.message.contains(field),
            "message must name the rejected field `{field}`: {}",
            error.message
        );
    }
}

// ---------------------------------------------------------------------------
// Forward compatibility: unknown top-level fields stay harmless
// ---------------------------------------------------------------------------

#[test]
fn unknown_top_level_field_is_tolerated() {
    // Per the existing SdkRequest deserialization policy (no
    // deny_unknown_fields), an unrelated top-level metadata field is ignored
    // and does not change the verdict.
    let mut value = request_json("csv-unknown-top", {
        let mut rules = base_rules();
        rules["type"] = json!("decimal");
        rules
    });
    value["future_top_field"] = json!({"anything": [1, 2, 3]});
    let response = compare(&typed_request(&value));
    completed_semantic_verdict(&response, SemanticVerdict::Equivalent);

    // The policy also holds through the JSON text wire path.
    let decoded = wire::compare_json(&value.to_string());
    assert!(decoded.framing_ok, "unknown top-level fields frame cleanly");
    completed_semantic_verdict(&decoded.value, SemanticVerdict::Equivalent);
}
