//! Hardened wire/JSONL behavior tests: malformed line/item duplicate
//! semantics, batch_id typing, and reassemble_events invariant checks.

use super::*;
use diff_sdk::wire::{self, JsonlSession, WireEvent};

fn event_values(req: &SdkRequest) -> (CompareResponse, Vec<Value>) {
    let direct = compare(req);
    let values = wire::events_for_response(&direct)
        .iter()
        .map(|event| serde_json::to_value(event).expect("event JSON"))
        .collect();
    (direct, values)
}

fn stream_of(values: &[Value]) -> String {
    let lines: Vec<String> = values
        .iter()
        .map(|value| serde_json::to_string(value).expect("line JSON"))
        .collect();
    lines.join("\n")
}

#[allow(clippy::result_large_err)]
fn reassemble_values(values: &[Value]) -> Result<Vec<CompareResponse>, SdkError> {
    wire::reassemble_jsonl(&stream_of(values))
}

fn rejected(values: &[Value], label: &str) -> SdkError {
    match reassemble_values(values) {
        Ok(responses) => panic!("{label}: expected rejection, got {responses:?}"),
        Err(error) => {
            assert!(!error.message.is_empty(), "{label}: message required");
            assert!(
                matches!(
                    error.code,
                    SdkErrorCode::InvalidRequest | SdkErrorCode::IncompleteStream
                ),
                "{label}: unexpected error code {:?}",
                error.code
            );
            error
        }
    }
}

#[test]
fn malformed_jsonl_line_does_not_reserve_request_id_and_keeps_raw_fields() {
    let mut session = JsonlSession::new();
    let schema_invalid_line = json!({
        "format": "text",
        "request": {
            "schema_version": SCHEMA_VERSION,
            "request_id": "not-reserved"
        },
        "input": {"kind": "inline"}
    })
    .to_string();
    let invalid_outcome = session.process_line(&schema_invalid_line);
    assert!(
        !invalid_outcome.framing_ok,
        "schema-invalid line framing false"
    );
    assert_eq!(invalid_outcome.events.len(), 3);
    let invalid_events: Vec<Value> = invalid_outcome
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    assert_eq!(invalid_events[0]["event"], json!("started"));
    assert_eq!(invalid_events[0]["schema_version"], json!(SCHEMA_VERSION));
    assert_eq!(invalid_events[0]["request_id"], json!("not-reserved"));
    assert_eq!(invalid_events[0]["format"], json!("text"));
    assert_eq!(invalid_events[1]["event"], json!("item"));
    assert_eq!(invalid_events[1]["item_index"], json!(0));
    assert_eq!(invalid_events[1]["request_id"], json!("not-reserved"));
    let invalid_response = &invalid_events[1]["response"];
    assert_eq!(invalid_response["request_id"], json!("not-reserved"));
    assert_eq!(invalid_response["format"], json!("text"));
    assert_eq!(invalid_response["status"], json!("failed"));
    assert_eq!(invalid_response["outcome"]["kind"], json!("error"));
    assert_eq!(
        invalid_response["outcome"]["error"]["code"],
        json!("invalid_request")
    );
    assert_eq!(invalid_response["read_only"], json!(true));
    assert_eq!(invalid_response["applicable"], json!(false));
    assert_eq!(invalid_events[2]["event"], json!("finished"));
    assert_eq!(invalid_events[2]["request_id"], json!("not-reserved"));
    assert_eq!(invalid_events[2]["status"], json!("failed"));
    assert_eq!(invalid_events[2]["item_count"], json!(1));
    assert_eq!(invalid_events[2]["error_count"], json!(1));
    assert_eq!(invalid_events[2]["framing_ok"], json!(false));

    // The malformed line must not reserve "not-reserved": a later valid request
    // with the same id executes normally (not duplicate_request_id).
    let valid_same_id = text_request("not-reserved", "alpha\n", "gamma\n", TextRules::default());
    let valid_line = serde_json::to_string(&valid_same_id).unwrap();
    let after = session.process_line(&valid_line);
    assert!(after.framing_ok);
    assert_eq!(after.events.len(), 3);
    let after_values: Vec<Value> = after
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    assert_eq!(after_values[0]["request_id"], json!("not-reserved"));
    let direct = compare(&valid_same_id);
    assert_eq!(
        after_values[1]["response"],
        serde_json::to_value(&direct).unwrap()
    );
    assert_eq!(after_values[1]["response"]["status"], json!("completed"));
    assert_eq!(after_values[2]["framing_ok"], json!(true));

    // A syntactically malformed line yields null id/format and invalid_json.
    let malformed = session.process_line("{not json");
    assert!(!malformed.framing_ok);
    assert_eq!(malformed.events.len(), 3);
    let malformed_values: Vec<Value> = malformed
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    assert_eq!(malformed_values[0]["request_id"], Value::Null);
    assert_eq!(malformed_values[0]["format"], Value::Null);
    assert_eq!(
        malformed_values[1]["response"]["outcome"]["error"]["code"],
        json!("invalid_json")
    );
    assert_eq!(malformed_values[2]["framing_ok"], json!(false));

    // Genuine framing_ok=false failed trios still reassemble Ok to a failed response.
    let malformed_reassembled =
        reassemble_values(&malformed_values).expect("framing-false failed trio reassembles");
    assert_eq!(malformed_reassembled.len(), 1);
    assert_eq!(malformed_reassembled[0].status, ResponseStatus::Failed);
    assert_eq!(malformed_reassembled[0].request_id, None);
    assert_eq!(
        expect_error(&malformed_reassembled[0]).code,
        SdkErrorCode::InvalidJson
    );
    assert_eq!(
        wire::reassemble_events(&malformed.events).expect("direct reassemble_events"),
        malformed_reassembled
    );

    let invalid_reassembled =
        reassemble_values(&invalid_events).expect("framing-false invalid_request trio reassembles");
    assert_eq!(invalid_reassembled.len(), 1);
    assert_eq!(invalid_reassembled[0].status, ResponseStatus::Failed);
    assert_eq!(
        invalid_reassembled[0].request_id.as_deref(),
        Some("not-reserved")
    );
    assert_eq!(
        expect_error(&invalid_reassembled[0]).code,
        SdkErrorCode::InvalidRequest
    );

    // A valid line after the malformed line still executes.
    let last = text_request("after-malformed", "x\n", "x\n", TextRules::default());
    let last_outcome = session.process_line(&serde_json::to_string(&last).unwrap());
    assert!(last_outcome.framing_ok);
    let last_values: Vec<Value> = last_outcome
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    assert_eq!(
        last_values[1]["response"],
        serde_json::to_value(compare(&last)).unwrap()
    );
}

#[test]
fn batch_json_malformed_item_does_not_participate_in_duplicate_ids() {
    let malformed_collide = json!({
        "format": "text",
        "request": {
            "schema_version": SCHEMA_VERSION,
            "request_id": "collide"
        },
        "input": {"kind": "inline"}
    });
    let valid_collide_req = text_request("collide", "alpha\n", "alpha\n", TextRules::default());
    let valid_collide = serde_json::to_value(&valid_collide_req).unwrap();

    // One malformed item with raw request_id "collide" must NOT suppress the
    // valid request with the same id: the malformed item is an InvalidRequest
    // placeholder, the valid item executes.
    let envelope = json!({
        "schema_version": SCHEMA_VERSION,
        "batch_id": "collide-batch",
        "requests": [malformed_collide.clone(), valid_collide.clone()]
    });
    let decoded = wire::batch_json(&envelope.to_string());
    assert!(decoded.framing_ok);
    assert_eq!(decoded.value.batch_id.as_deref(), Some("collide-batch"));
    assert_eq!(decoded.value.total, 2);
    assert_eq!(decoded.value.succeeded, 1);
    assert_eq!(decoded.value.failed, 1);
    assert!(decoded.value.errors.is_empty());
    let placeholder = &decoded.value.responses[0];
    assert_eq!(placeholder.request_id.as_deref(), Some("collide"));
    assert_eq!(placeholder.format.as_deref(), Some("text"));
    assert_eq!(placeholder.status, ResponseStatus::Failed);
    let placeholder_error = expect_error(placeholder);
    assert_eq!(placeholder_error.code, SdkErrorCode::InvalidRequest);
    assert_eq!(decoded.value.responses[1], compare(&valid_collide_req));
    assert_eq!(decoded.value.responses[1].status, ResponseStatus::Completed);

    // Two valid duplicates plus a malformed item sharing the id: both valid
    // items are DuplicateRequestId; the malformed item stays InvalidRequest.
    let valid_dup_a = text_request("dup2", "alpha\n", "beta\n", TextRules::default());
    let valid_dup_b = text_request("dup2", "alpha\n", "gamma\n", TextRules::default());
    let malformed_dup = json!({
        "request": {
            "schema_version": SCHEMA_VERSION,
            "request_id": "dup2"
        },
        "input": {"kind": "inline"}
    });
    let envelope = json!({
        "schema_version": SCHEMA_VERSION,
        "requests": [
            malformed_dup,
            serde_json::to_value(&valid_dup_a).unwrap(),
            serde_json::to_value(&valid_dup_b).unwrap()
        ]
    });
    let decoded = wire::batch_json(&envelope.to_string());
    assert!(decoded.framing_ok);
    assert_eq!(decoded.value.total, 3);
    assert_eq!(decoded.value.succeeded, 0);
    assert_eq!(decoded.value.failed, 3);
    assert_eq!(
        expect_error(&decoded.value.responses[0]).code,
        SdkErrorCode::InvalidRequest
    );
    assert_eq!(
        decoded.value.responses[0].request_id.as_deref(),
        Some("dup2")
    );
    for index in [1usize, 2] {
        let response = &decoded.value.responses[index];
        assert_eq!(response.request_id.as_deref(), Some("dup2"));
        assert_eq!(response.status, ResponseStatus::Failed);
        let error = expect_error(response);
        assert_eq!(error.code, SdkErrorCode::DuplicateRequestId);
        assert_eq!(error.field.as_deref(), Some("request_id"));
    }
}

#[test]
fn batch_json_batch_id_type_validation_and_null_handling() {
    let valid_req = text_request("batch-id-ok", "same\n", "same\n", TextRules::default());
    let valid_value = serde_json::to_value(&valid_req).unwrap();

    for bad in [json!(123), json!(true), json!(["a"]), json!({"id": "x"})] {
        let envelope = json!({
            "schema_version": SCHEMA_VERSION,
            "batch_id": bad,
            "requests": [valid_value.clone()]
        });
        let decoded = wire::batch_json(&envelope.to_string());
        assert!(
            !decoded.framing_ok,
            "non-string batch_id {bad} must fail framing"
        );
        assert_eq!(decoded.value.schema_version, SCHEMA_VERSION);
        assert_eq!(decoded.value.batch_id, None);
        assert_eq!(decoded.value.total, 0);
        assert_eq!(decoded.value.succeeded, 0);
        assert_eq!(decoded.value.failed, 0);
        assert!(decoded.value.responses.is_empty());
        assert_eq!(decoded.value.errors.len(), 1);
        let error = &decoded.value.errors[0];
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert_eq!(error.field.as_deref(), Some("batch_id"));
        assert!(!error.message.is_empty());
    }

    // Explicit null batch_id is accepted and omitted in the response.
    let envelope = json!({
        "schema_version": SCHEMA_VERSION,
        "batch_id": null,
        "requests": [valid_value.clone()]
    });
    let decoded = wire::batch_json(&envelope.to_string());
    assert!(decoded.framing_ok);
    assert_eq!(decoded.value.batch_id, None);
    assert_eq!(decoded.value.total, 1);
    assert_eq!(decoded.value.succeeded, 1);
    assert_eq!(decoded.value.failed, 0);
    assert_eq!(decoded.value.responses.len(), 1);
    assert_eq!(decoded.value.responses[0], compare(&valid_req));
    let serialized =
        serde_json::to_value(&decoded.value).expect("null batch_id response serializes");
    assert!(
        serialized.get("batch_id").is_none(),
        "null batch_id must be omitted from serialized response: {serialized}"
    );
    assert!(
        serialized.get("errors").is_none(),
        "successful batch response must omit errors: {serialized}"
    );
}

#[test]
fn reassemble_events_hardening_rejects_tampered_streams() {
    let req = text_request("rs-1", "alpha\n", "beta\n", TextRules::default());
    let (direct, base) = event_values(&req);
    assert_eq!(base.len(), 3);
    let base_stream = stream_of(&base);
    assert_eq!(
        wire::reassemble_jsonl(&base_stream).expect("valid stream reassembles"),
        vec![direct.clone()]
    );
    let parsed: Vec<WireEvent> = base
        .iter()
        .map(|value| serde_json::from_value(value.clone()).unwrap())
        .collect();
    assert_eq!(
        wire::reassemble_events(&parsed).expect("direct reassemble_events valid"),
        vec![direct.clone()]
    );

    // Event schema_version mismatch on each of the three events.
    for index in 0..3 {
        let mut tampered = base.clone();
        tampered[index]["schema_version"] = json!("draft-1");
        rejected(
            &tampered,
            &format!("schema_version tamper on event {index}"),
        );
    }

    // Envelope request_id mismatch on started/item/finished.
    for (index, label) in [
        (0usize, "started request_id mismatch"),
        (1, "item request_id mismatch"),
        (2, "finished request_id mismatch"),
    ] {
        let mut tampered = base.clone();
        tampered[index]["request_id"] = json!("envelope-other");
        rejected(&tampered, label);
    }

    // Payload response.request_id mismatch against envelope request_id.
    {
        let mut tampered = base.clone();
        tampered[1]["response"]["request_id"] = json!("payload-other");
        rejected(&tampered, "response.request_id vs envelope mismatch");
    }

    // started.format mismatch against response.format.
    {
        let mut tampered = base.clone();
        tampered[0]["format"] = json!("csv");
        rejected(&tampered, "started.format vs response.format mismatch");
    }
    {
        let mut tampered = base.clone();
        tampered[1]["response"]["format"] = json!("csv");
        rejected(&tampered, "response.format vs started.format mismatch");
    }

    // finished.error_count mismatch (completed response expects 0).
    {
        let mut tampered = base.clone();
        tampered[2]["error_count"] = json!(1);
        rejected(&tampered, "error_count mismatch for completed response");
    }

    // framing_ok=false with a non-Failed/non-Error response is rejected.
    {
        let mut tampered = base.clone();
        tampered[2]["framing_ok"] = json!(false);
        rejected(&tampered, "framing_ok=false with completed response");
    }

    // Interleaved groups are rejected as IncompleteStream.
    let req_b = text_request("rs-2", "gamma\n", "delta\n", TextRules::default());
    let (_, base_b) = event_values(&req_b);
    let interleaved = vec![
        base[0].clone(),
        base[1].clone(),
        base_b[0].clone(),
        base[2].clone(),
        base_b[1].clone(),
        base_b[2].clone(),
    ];
    let error = rejected(&interleaved, "interleaved started before finished");
    assert_eq!(
        error.code,
        SdkErrorCode::IncompleteStream,
        "interleaving must report incomplete_stream: {error:?}"
    );

    // Missing started event.
    rejected(&base[1..], "missing started event");
    // Missing finished event -> IncompleteStream.
    let error = rejected(&base[..2], "missing finished event");
    assert_eq!(error.code, SdkErrorCode::IncompleteStream);
    // Missing item event.
    rejected(&[base[0].clone(), base[2].clone()], "missing item event");
    // Duplicate finished.
    {
        let mut tampered = base.clone();
        tampered.push(base[2].clone());
        rejected(&tampered, "duplicate finished event");
    }
    // Duplicate item.
    {
        let mut tampered = base.clone();
        tampered.insert(2, base[1].clone());
        rejected(&tampered, "duplicate item event");
    }
    // item_index != 0.
    {
        let mut tampered = base.clone();
        tampered[1]["item_index"] = json!(1);
        rejected(&tampered, "item_index != 0");
    }
    // item_count != 1.
    for bad_count in [0i64, 2] {
        let mut tampered = base.clone();
        tampered[2]["item_count"] = json!(bad_count);
        rejected(&tampered, &format!("item_count {bad_count}"));
    }
    // finished.status mismatch.
    {
        let mut tampered = base.clone();
        tampered[2]["status"] = json!("failed");
        rejected(&tampered, "finished.status mismatch");
    }
    // Genuine framing_ok=false failed trio with wrong error_count also rejects.
    let mut session = JsonlSession::new();
    let malformed = session.process_line("{not json");
    let mut malformed_values: Vec<Value> = malformed
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    assert_eq!(
        reassemble_values(&malformed_values)
            .expect("failed framing trio reassembles")
            .len(),
        1
    );
    malformed_values[2]["error_count"] = json!(0);
    rejected(&malformed_values, "failed response with error_count 0");
}
