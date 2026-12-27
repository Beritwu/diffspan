//! Integration tests for host-neutral schema and dependency boundary.
//!
//! These tests exercise only the public `diff_sdk` API surface (the
//! re-exported `diff_core` contract types plus the SDK wrappers) with `std`
//! and `serde_json`. They verify three boundary guarantees:
//!
//! * the serialized schema of `Capabilities`, `CompareResponse`,
//!   `BatchResponse` and `SdkError` carries no host-specific identifiers and
//!   keeps the read-only invariants (`read_only == true`,
//!   `write_back == false`, `applicable_always_false == true`);
//! * the legacy public fixtures under `fixtures/` decode and execute cleanly
//!   through `diff_sdk::compare` / `diff_sdk::batch`;
//! * unsupported formats and incompatible schema versions fail with
//!   structured `SdkError` responses instead of silently succeeding.

use diff_sdk::{
    batch, capabilities, compare, BatchResponse, ByteInput, CompareInput, CompareMode,
    CompareOutcome, CompareResponse, Importance, ResponseStatus, SdkError, SdkErrorCode,
    SdkRequest, SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::path::Path;

const HOST_IDENTIFIERS: [&str; 3] = ["star_map", "desktop_ui", "billing"];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn read_fixture_text(name: &str) -> String {
    let path = fixture_path(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read fixture {}: {error}", path.display()))
}

fn read_fixture_json(name: &str) -> Value {
    serde_json::from_str(&read_fixture_text(name))
        .unwrap_or_else(|error| panic!("parse fixture JSON {name}: {error}"))
}

fn csv_score_rules() -> diff_sdk::CsvRules {
    diff_sdk::CsvRules {
        key: "id".to_owned(),
        key_type: diff_sdk::CsvKeyType::Text,
        order: diff_sdk::CsvRowOrder::Unordered,
        column: "score".to_owned(),
        value_type: diff_sdk::CsvColumnType::Decimal,
        absolute_tolerance: Some("0.05".to_owned()),
        duplicate_keys: diff_sdk::DuplicateKeyPolicy::Ambiguous,
        ..diff_sdk::CsvRules::default()
    }
}

fn review_case_request(case: &Value) -> SdkRequest {
    let request_id = case["request_id"].as_str().expect("case request_id");
    let lhs = case["lhs"].as_str().expect("case lhs");
    let rhs = case["rhs"].as_str().expect("case rhs");
    let mut request = diff_sdk::CompareRequest::new(
        request_id,
        format!("{request_id}.csv"),
        CompareMode::Semantic,
        diff_sdk::SourceInput::new(format!("before/{request_id}.csv")),
        diff_sdk::SourceInput::new(format!("after/{request_id}.csv")),
    )
    .with_csv_rules(csv_score_rules());
    request.profile = diff_sdk::ProfileRef::new("csv-score", "1");
    SdkRequest {
        format: Some("csv".to_owned()),
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(lhs),
            right: ByteInput::utf8(rhs),
        },
    }
}

/// Every compare response — successful, failed or error — must carry the
/// current schema version and the two read-only invariants.
fn assert_read_only_response(response: &CompareResponse, label: &str) {
    assert_eq!(response.schema_version, SCHEMA_VERSION, "{label}");
    assert!(response.read_only, "{label}: read_only must be true");
    assert!(!response.applicable, "{label}: applicable must be false");
    let value = serde_json::to_value(response).expect("response serializes");
    assert_eq!(value["read_only"], json!(true), "{label} wire read_only");
    assert_eq!(value["applicable"], json!(false), "{label} wire applicable");
    assert_eq!(
        value["schema_version"],
        json!(SCHEMA_VERSION),
        "{label} wire schema_version"
    );
}

/// Every batch response item and the envelope itself must keep the invariants.
fn assert_batch_invariants(response: &BatchResponse, label: &str) {
    assert_eq!(response.schema_version, SCHEMA_VERSION, "{label}");
    assert_eq!(
        response.total,
        response.responses.len(),
        "{label}: one response per request"
    );
    assert_eq!(
        response.succeeded + response.failed,
        response.total,
        "{label}: counts must cover every item"
    );
    for (index, item) in response.responses.iter().enumerate() {
        assert_read_only_response(item, &format!("{label} item {index}"));
    }
}

/// Recursively collect every JSON string found in a serialized value.
fn collect_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(entries) => {
            for (key, item) in entries {
                out.push(key.clone());
                collect_strings(item, out);
            }
        }
        _ => {}
    }
}

/// No serialized schema value may mention a host-specific identifier, neither
/// as a key nor inside any string.
fn assert_no_host_identifiers(value: &Value, label: &str) {
    let mut strings = Vec::new();
    collect_strings(value, &mut strings);
    for text in &strings {
        for host in HOST_IDENTIFIERS {
            assert!(
                !text.contains(host),
                "{label}: host-specific identifier `{host}` leaked into schema: {text}"
            );
        }
    }
}

fn expect_error<'a>(response: &'a CompareResponse, label: &str) -> &'a SdkError {
    match &response.outcome {
        CompareOutcome::Error { error } => error,
        other => panic!("{label}: expected structured error outcome, got {other:?}"),
    }
}

fn expect_pair<'a>(response: &'a CompareResponse, label: &str) -> &'a diff_sdk::CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("{label}: expected pair outcome, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Host-neutral capability and response schemas
// ---------------------------------------------------------------------------

#[test]
fn capabilities_and_response_schemas_are_host_neutral_and_read_only() {
    let caps = capabilities();
    let caps_value = serde_json::to_value(&caps).expect("capabilities serialize");
    assert_no_host_identifiers(&caps_value, "capabilities");
    assert_eq!(caps_value["read_only"], json!(true));
    assert_eq!(caps_value["write_back"], json!(false));
    assert_eq!(caps_value["applicable_always_false"], json!(true));
    assert_eq!(caps_value["schema_version"], json!(SCHEMA_VERSION));

    // A successful pair response and a structured error response.
    let mut request = diff_sdk::CompareRequest::new(
        "boundary-text",
        "boundary.txt",
        CompareMode::Exact,
        diff_sdk::SourceInput::new("left/boundary.txt"),
        diff_sdk::SourceInput::new("right/boundary.txt"),
    );
    request.profile = diff_sdk::ProfileRef::new("bytes/exact", "1");
    let ok_request = SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8("alpha\n"),
            right: ByteInput::utf8("beta\n"),
        },
    };
    let ok_response = compare(&ok_request);
    assert_read_only_response(&ok_response, "pair response");
    let ok_value = serde_json::to_value(&ok_response).expect("pair response serializes");
    assert_no_host_identifiers(&ok_value, "CompareResponse");
    assert_eq!(ok_value["read_only"], json!(true));
    assert_eq!(ok_value["applicable"], json!(false));
    assert_eq!(ok_value["outcome"]["kind"], json!("pair"));

    let mut bad = ok_request.clone();
    bad.request.request_id = "boundary-unsupported".to_owned();
    bad.format = Some("avro".to_owned());
    let err_response = compare(&bad);
    assert_eq!(err_response.status, ResponseStatus::Failed);
    assert_read_only_response(&err_response, "error response");
    let err_value = serde_json::to_value(&err_response).expect("error response serializes");
    assert_no_host_identifiers(&err_value, "CompareResponse error");
    assert_eq!(err_value["outcome"]["kind"], json!("error"));
    assert_eq!(
        err_value["outcome"]["error"]["code"],
        json!("unsupported_format")
    );

    // A serialized SdkError exposes only the documented structured fields.
    let error = SdkError::new(SdkErrorCode::InvalidRequest, "structured failure");
    let error_value = serde_json::to_value(&error).expect("SdkError serializes");
    assert_no_host_identifiers(&error_value, "SdkError");
    assert_eq!(error_value["code"], json!("invalid_request"));
    assert_eq!(error_value["message"], json!("structured failure"));

    // A batch response envelope is host-neutral as well.
    let batch_response = batch(&[ok_request]);
    let batch_value = serde_json::to_value(&batch_response).expect("BatchResponse serializes");
    assert_no_host_identifiers(&batch_value, "BatchResponse");
    assert_eq!(batch_value["schema_version"], json!(SCHEMA_VERSION));
    assert_eq!(batch_value["responses"][0]["read_only"], json!(true));
    assert_eq!(batch_value["responses"][0]["applicable"], json!(false));

    // Capabilities serialization is deterministic across calls.
    let again = serde_json::to_value(capabilities()).expect("capabilities serialize again");
    assert_eq!(
        caps_value, again,
        "capabilities must serialize deterministically"
    );
}

// ---------------------------------------------------------------------------
// Legacy public fixtures decode and execute cleanly
// ---------------------------------------------------------------------------

#[test]
fn request_fixture_decodes_and_executes() {
    let request: SdkRequest =
        serde_json::from_str(&read_fixture_text("request.json")).expect("request.json decodes");
    assert_eq!(request.request.request_id, "budget-change");
    let response = compare(&request);
    assert_read_only_response(&response, "request.json");
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(response.format.as_deref(), Some("text"));
    let result = expect_pair(&response, "request.json");
    assert_eq!(result.validate(), Ok(()));
    assert!(!result.applicable);
    assert_eq!(result.request_id, "budget-change");
    assert_eq!(result.left.size_bytes, Some(22));
    assert_eq!(result.right.size_bytes, Some(22));
    assert!(!result.changes.is_empty());
}

#[test]
fn csv_fixture_decodes_and_executes() {
    let request: SdkRequest =
        serde_json::from_str(&read_fixture_text("csv.json")).expect("csv.json decodes");
    assert_eq!(request.request.request_id, "score-check");
    let response = compare(&request);
    assert_read_only_response(&response, "csv.json");
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(response.format.as_deref(), Some("csv"));
    let result = expect_pair(&response, "csv.json");
    assert_eq!(result.validate(), Ok(()));
    assert!(!result.applicable);
    assert_eq!(
        result.changes.len(),
        1,
        "within tolerance yields one change"
    );
    let change = &result.changes[0];
    assert_eq!(change.importance, Importance::Minor);
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
}

#[test]
fn review_fixture_cases_execute_with_expected_verdicts() {
    let fixture = read_fixture_json("review.json");
    assert_eq!(fixture["schema_version"], json!("draft-1"));
    let cases = fixture["cases"].as_array().expect("review cases array");
    assert_eq!(cases.len(), 3);

    let expected_verdicts = [
        ("within", "equivalent", "minor"),
        ("boundary", "equivalent", "minor"),
        ("outside", "different", "major"),
    ];
    for (index, (request_id, verdict, importance)) in expected_verdicts.into_iter().enumerate() {
        let request = review_case_request(&cases[index]);
        assert_eq!(request.request.request_id, request_id);
        let response = compare(&request);
        assert_read_only_response(&response, &format!("review case {request_id}"));
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some("csv"));
        let result = expect_pair(&response, &format!("review case {request_id}"));
        assert_eq!(result.validate(), Ok(()));
        assert!(!result.applicable);
        assert_eq!(
            serde_json::to_value(result.semantic.verdict).expect("verdict serializes"),
            json!(verdict),
            "review case {request_id} semantic verdict"
        );
        assert_eq!(result.changes.len(), 1);
        assert_eq!(
            serde_json::to_value(result.changes[0].importance).expect("importance serializes"),
            json!(importance),
            "review case {request_id} importance"
        );

        // The fixture's own expected record agrees with the live result.
        let expected = &cases[index]["expected"];
        assert_eq!(expected["applicable"], json!(false));
        assert_eq!(expected["semantic"]["verdict"], json!(verdict));
        assert_eq!(expected["changes"][0]["importance"], json!(importance));
    }
}

#[test]
fn review_batch_fixture_executes_per_recorded_output() {
    let fixture_text = read_fixture_text("review-batch.json");
    let value: Value = serde_json::from_str(&fixture_text).expect("review-batch.json parses");
    let requests_value = value["requests"].as_array().expect("batch requests array");
    assert_eq!(requests_value.len(), 6);

    let mut requests = Vec::with_capacity(requests_value.len());
    for (index, item) in requests_value.iter().enumerate() {
        let request: SdkRequest = serde_json::from_value(item.clone())
            .unwrap_or_else(|error| panic!("batch request {index} decodes: {error}"));
        requests.push(request);
    }
    let response = batch(&requests);
    assert_batch_invariants(&response, "review-batch");
    assert_eq!(response.responses.len(), 6);

    // Statuses match the recorded reference output.
    let expected: [(&str, ResponseStatus); 6] = [
        ("within", ResponseStatus::Completed),
        ("edge", ResponseStatus::Completed),
        ("outside", ResponseStatus::Completed),
        ("duplicate", ResponseStatus::Failed),
        ("unread", ResponseStatus::Failed),
        ("budget-change", ResponseStatus::Completed),
    ];
    let mut succeeded = 0;
    for (index, (request_id, status)) in expected.into_iter().enumerate() {
        let item = &response.responses[index];
        assert_eq!(
            item.request_id.as_deref(),
            Some(request_id),
            "batch item {index} request_id"
        );
        assert_eq!(item.status, status, "batch item {request_id} status");
        if status.is_success() {
            succeeded += 1;
        }
        let value = serde_json::to_value(item).expect("batch item serializes");
        assert_no_host_identifiers(&value, &format!("batch item {request_id}"));
    }
    assert_eq!(response.succeeded, succeeded);
    assert_eq!(response.failed, 6 - succeeded);
}

#[test]
fn review_batch_reference_output_decodes_and_agrees() {
    let text = read_fixture_text("review-batch.output.json");
    let reference: BatchResponse =
        serde_json::from_str(&text).expect("review-batch.output.json decodes");
    assert_eq!(reference.schema_version, SCHEMA_VERSION);
    assert_eq!(reference.batch_id.as_deref(), Some("review-6"));
    assert_eq!(reference.total, 6);
    assert_eq!(reference.succeeded, 4);
    assert_eq!(reference.failed, 2);
    let reference_value = serde_json::to_value(&reference).expect("reference serializes");
    assert_no_host_identifiers(&reference_value, "reference batch output");
    for (index, item) in reference.responses.iter().enumerate() {
        assert_read_only_response(item, &format!("reference item {index}"));
    }

    // Re-executing the recorded batch reproduces the same per-item statuses.
    let fixture_text = read_fixture_text("review-batch.json");
    let value: Value = serde_json::from_str(&fixture_text).expect("review-batch.json parses");
    let requests_value = value["requests"].as_array().expect("batch requests array");
    let mut requests = Vec::with_capacity(requests_value.len());
    for item in requests_value {
        requests.push(serde_json::from_value::<SdkRequest>(item.clone()).expect("request decodes"));
    }
    let live = batch(&requests);
    assert_eq!(live.total, reference.total);
    assert_eq!(live.succeeded, reference.succeeded);
    assert_eq!(live.failed, reference.failed);
    for (index, (live_item, reference_item)) in live
        .responses
        .iter()
        .zip(reference.responses.iter())
        .enumerate()
    {
        assert_eq!(
            live_item.request_id, reference_item.request_id,
            "item {index} request_id"
        );
        assert_eq!(
            live_item.status, reference_item.status,
            "item {index} status"
        );
    }
}

// ---------------------------------------------------------------------------
// Structured rejection of unsupported formats and schema versions
// ---------------------------------------------------------------------------

#[test]
fn unsupported_formats_are_rejected_with_structured_errors() {
    for format in ["avro", "yaml", "toml", "docx"] {
        let mut request = diff_sdk::CompareRequest::new(
            format!("format-{format}"),
            "payload.txt",
            CompareMode::Exact,
            diff_sdk::SourceInput::new("left/payload.txt"),
            diff_sdk::SourceInput::new("right/payload.txt"),
        );
        request.profile = diff_sdk::ProfileRef::new("bytes/exact", "1");
        let sdk_request = SdkRequest {
            format: Some(format.to_owned()),
            request,
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\n"),
                right: ByteInput::utf8("beta\n"),
            },
        };
        let response = compare(&sdk_request);
        assert_read_only_response(&response, &format!("format {format}"));
        assert_eq!(response.status, ResponseStatus::Failed);
        let expected_id = format!("format-{format}");
        assert_eq!(
            response.request_id.as_deref(),
            Some(expected_id.as_str()),
            "request_id preserved on rejection"
        );
        let error = expect_error(&response, &format!("format {format}"));
        assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
        assert_eq!(error.format.as_deref(), Some(format));
        assert!(!error.message.is_empty());
        let value = serde_json::to_value(error).expect("error serializes");
        assert_eq!(value["code"], json!("unsupported_format"));
    }
}

#[test]
fn incompatible_schema_versions_are_rejected_with_structured_errors() {
    for version in ["draft-1", "diff-engine/0", "diff-engine/2", ""] {
        let mut request = diff_sdk::CompareRequest::new(
            format!("schema-{version}"),
            "payload.txt",
            CompareMode::Exact,
            diff_sdk::SourceInput::new("left/payload.txt"),
            diff_sdk::SourceInput::new("right/payload.txt"),
        );
        request.profile = diff_sdk::ProfileRef::new("bytes/exact", "1");
        request.schema_version = version.to_owned();
        let sdk_request = SdkRequest {
            format: None,
            request,
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\n"),
                right: ByteInput::utf8("beta\n"),
            },
        };
        let response = compare(&sdk_request);
        assert_read_only_response(&response, &format!("schema {version}"));
        assert_eq!(response.status, ResponseStatus::Failed);
        let error = expect_error(&response, &format!("schema {version}"));
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert!(!error.message.is_empty());
        let value = serde_json::to_value(error).expect("error serializes");
        assert_eq!(value["code"], json!("invalid_request"));
        // Rejections are never reported as successful results.
        assert!(!matches!(&response.outcome, CompareOutcome::Pair { .. }));
    }

    // The same rejection holds through the batch surface.
    let mut request = diff_sdk::CompareRequest::new(
        "schema-batch-bad",
        "payload.txt",
        CompareMode::Exact,
        diff_sdk::SourceInput::new("left/payload.txt"),
        diff_sdk::SourceInput::new("right/payload.txt"),
    );
    request.profile = diff_sdk::ProfileRef::new("bytes/exact", "1");
    request.schema_version = "draft-1".to_owned();
    let sdk_request = SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8("alpha\n"),
            right: ByteInput::utf8("beta\n"),
        },
    };
    let response = batch(&[sdk_request]);
    assert_batch_invariants(&response, "batch schema rejection");
    assert_eq!(response.succeeded, 0);
    assert_eq!(response.failed, 1);
    let error = expect_error(&response.responses[0], "batch schema rejection");
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
}
