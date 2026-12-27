//! JSON and JSONL wire helpers: framing, per-line lifecycle events, batch
//! envelopes and stream reassembly.
//!
//! The wire layer never panics on malformed input. Malformed framing is
//! reported through `framing_ok = false` and structured `invalid_json` /
//! `invalid_request` responses, while valid protocol requests that fail at the
//! engine layer keep `framing_ok = true`.

use std::collections::{BTreeMap, BTreeSet};

use diff_core::SCHEMA_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::runner::compare;
pub use crate::types::error_response;
use crate::types::{
    duplicate_response, BatchResponse, CompareOutcome, CompareResponse, ResponseStatus, SdkError,
    SdkErrorCode, SdkRequest,
};

/// A decoded value together with whether its outer framing was valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded<T> {
    /// Decoded protocol value (or an error protocol response on framing
    /// failure).
    pub value: T,
    /// Whether the outer JSON/framing layer was valid.
    pub framing_ok: bool,
}

/// Result of processing one JSONL input line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineOutcome {
    /// Lifecycle events emitted for the line (empty for blank lines).
    pub events: Vec<WireEvent>,
    /// Whether the line's framing was valid.
    pub framing_ok: bool,
}

/// One event in the JSONL lifecycle stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum WireEvent {
    /// First event of one request lifecycle.
    Started {
        /// Contract schema version (`diff-engine/1`).
        schema_version: String,
        /// Request identifier, when extractable.
        request_id: Option<String>,
        /// Requested or effective format, when known.
        format: Option<String>,
    },
    /// Carries the single response for the request.
    Item {
        /// Contract schema version (`diff-engine/1`).
        schema_version: String,
        /// Request identifier, when extractable.
        request_id: Option<String>,
        /// Zero-based item index (always `0`).
        item_index: usize,
        /// The compare response.
        response: CompareResponse,
    },
    /// Terminal event of one request lifecycle.
    Finished {
        /// Contract schema version (`diff-engine/1`).
        schema_version: String,
        /// Request identifier, when extractable.
        request_id: Option<String>,
        /// Must match `item.response.status`.
        status: ResponseStatus,
        /// Number of item events in this lifecycle (always `1`).
        item_count: usize,
        /// `1` when the response failed or carries an error outcome, else `0`.
        error_count: usize,
        /// Whether the input line's framing was valid.
        framing_ok: bool,
    },
}

fn raw_request_id(value: &Value) -> Option<String> {
    value
        .pointer("/request/request_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}

fn raw_format(value: &Value) -> Option<String> {
    value
        .get("format")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Build an error response carrying whatever `request_id` and `format` can be
/// extracted from a raw JSON value.
pub fn invalid_response_for_value(value: &Value, error: SdkError) -> CompareResponse {
    error_response(raw_request_id(value), raw_format(value), error)
}

fn response_error_count(response: &CompareResponse) -> usize {
    if response.status == ResponseStatus::Failed
        || matches!(&response.outcome, CompareOutcome::Error { .. })
    {
        1
    } else {
        0
    }
}

fn events_for_response_framing(response: &CompareResponse, framing_ok: bool) -> Vec<WireEvent> {
    let schema_version = response.schema_version.clone();
    let request_id = response.request_id.clone();
    vec![
        WireEvent::Started {
            schema_version: schema_version.clone(),
            request_id: request_id.clone(),
            format: response.format.clone(),
        },
        WireEvent::Item {
            schema_version: schema_version.clone(),
            request_id: request_id.clone(),
            item_index: 0,
            response: response.clone(),
        },
        WireEvent::Finished {
            schema_version,
            request_id,
            status: response.status,
            item_count: 1,
            error_count: response_error_count(response),
            framing_ok,
        },
    ]
}

/// Build the canonical three-event lifecycle for one response with
/// `framing_ok = true`.
pub fn events_for_response(response: &CompareResponse) -> Vec<WireEvent> {
    events_for_response_framing(response, true)
}

/// Stateful JSONL line processor enforcing the stream-wide duplicate
/// `request_id` rule.
#[derive(Debug, Clone, Default)]
pub struct JsonlSession {
    seen: BTreeSet<String>,
}

impl JsonlSession {
    /// Create an empty session.
    pub fn new() -> Self {
        Self {
            seen: BTreeSet::new(),
        }
    }

    /// Process one input line.
    ///
    /// * Blank/whitespace-only lines are ignored and yield no events with
    ///   `framing_ok = true`.
    /// * Invalid JSON or a JSON value that does not decode to [`SdkRequest`]
    ///   yields three lifecycle events with `framing_ok = false` and an
    ///   `invalid_json` / `invalid_request` response. Such a malformed line
    ///   never claims its extracted `request_id` in the stream's seen set.
    /// * Valid requests are executed with [`compare`]; a repeated non-empty
    ///   `request_id` is not executed and yields `duplicate_request_id`. Valid
    ///   framing always reports `framing_ok = true`, even when the protocol
    ///   outcome is an error.
    pub fn process_line(&mut self, line: &str) -> LineOutcome {
        if line.trim().is_empty() {
            return LineOutcome {
                events: Vec::new(),
                framing_ok: true,
            };
        }

        let value: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(error) => {
                let error =
                    SdkError::new(SdkErrorCode::InvalidJson, format!("invalid JSON: {error}"));
                let response = error_response(None, None, error);
                return LineOutcome {
                    events: events_for_response_framing(&response, false),
                    framing_ok: false,
                };
            }
        };

        // The DOM is moved into `from_value` (no clone): the happy path pays
        // zero DOM copies. On the malformed path the original line is parsed
        // once more, only for raw request_id/format extraction.
        let request = match serde_json::from_value::<SdkRequest>(value) {
            Ok(request) => request,
            Err(error) => {
                let value: Value = serde_json::from_str(line).unwrap_or(Value::Null);
                let error = SdkError::new(
                    SdkErrorCode::InvalidRequest,
                    format!("invalid request: {error}"),
                );
                let response = invalid_response_for_value(&value, error);
                return LineOutcome {
                    events: events_for_response_framing(&response, false),
                    framing_ok: false,
                };
            }
        };

        let id = request.request.request_id.clone();
        if !id.is_empty() && !self.seen.insert(id.clone()) {
            let response = duplicate_response(Some(id), request.format.clone());
            return LineOutcome {
                events: events_for_response_framing(&response, true),
                framing_ok: true,
            };
        }

        let response = compare(&request);
        LineOutcome {
            events: events_for_response_framing(&response, true),
            framing_ok: true,
        }
    }
}

/// Parse and execute a single JSON `SdkRequest` document.
///
/// Empty input or invalid JSON yields an `invalid_json` error response and
/// `framing_ok = false`. Valid JSON that does not decode to [`SdkRequest`]
/// yields `invalid_request` with `framing_ok = false`. Valid requests execute
/// through [`compare`] with `framing_ok = true`.
pub fn compare_json(input: &str) -> Decoded<CompareResponse> {
    if input.trim().is_empty() {
        let error = SdkError::new(
            SdkErrorCode::InvalidJson,
            "empty input; expected a JSON SdkRequest object",
        );
        return Decoded {
            value: error_response(None, None, error),
            framing_ok: false,
        };
    }

    let value: Value = match serde_json::from_str(input) {
        Ok(value) => value,
        Err(error) => {
            let error = SdkError::new(SdkErrorCode::InvalidJson, format!("invalid JSON: {error}"));
            return Decoded {
                value: error_response(None, None, error),
                framing_ok: false,
            };
        }
    };

    // The DOM is moved into `from_value` (no clone). On the malformed path
    // the original input is parsed once more, only for raw id/format
    // extraction on the error response.
    match serde_json::from_value::<SdkRequest>(value) {
        Ok(request) => Decoded {
            value: compare(&request),
            framing_ok: true,
        },
        Err(error) => {
            let value: Value = serde_json::from_str(input).unwrap_or(Value::Null);
            let error = SdkError::new(
                SdkErrorCode::InvalidRequest,
                format!("invalid request: {error}"),
            );
            Decoded {
                value: invalid_response_for_value(&value, error),
                framing_ok: false,
            }
        }
    }
}

fn batch_error_envelope(batch_id: Option<String>, error: SdkError) -> Decoded<BatchResponse> {
    Decoded {
        value: BatchResponse {
            schema_version: SCHEMA_VERSION.to_string(),
            batch_id,
            total: 0,
            succeeded: 0,
            failed: 0,
            responses: Vec::new(),
            errors: vec![error],
        },
        framing_ok: false,
    }
}

/// Parse and execute a JSON `BatchRequest` document.
///
/// A structurally valid envelope (`schema_version == "diff-engine/1"` and a
/// `requests` array) always yields `framing_ok = true`, even when individual
/// items are malformed or fail at the engine layer: each item still produces
/// one placeholder or real [`CompareResponse`] preserving count and order.
/// Items are decoded first; duplicate non-empty `request_id` values are
/// detected only among successfully decoded requests, and all of their
/// occurrences are rejected with `duplicate_request_id` without execution.
/// Malformed items produce `invalid_request` placeholders and never reserve or
/// participate in duplicate-id checks for valid items. A non-string, non-null
/// `batch_id` is an envelope error. Envelope errors yield an empty `responses`
/// list, one batch-level error and `framing_ok = false`.
pub fn batch_json(input: &str) -> Decoded<BatchResponse> {
    if input.trim().is_empty() {
        let error = SdkError::new(
            SdkErrorCode::InvalidJson,
            "empty input; expected a JSON BatchRequest object",
        );
        return batch_error_envelope(None, error);
    }

    let value: Value = match serde_json::from_str(input) {
        Ok(value) => value,
        Err(error) => {
            let error = SdkError::new(SdkErrorCode::InvalidJson, format!("invalid JSON: {error}"));
            return batch_error_envelope(None, error);
        }
    };

    let Some(object) = value.as_object() else {
        let error = SdkError::new(
            SdkErrorCode::InvalidRequest,
            "batch request must be a JSON object",
        );
        return batch_error_envelope(None, error);
    };

    let batch_id = match object.get("batch_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) => Some(id.clone()),
        Some(_) => {
            let error = SdkError::new(
                SdkErrorCode::InvalidRequest,
                "batch_id must be a string or null",
            )
            .with_field("batch_id");
            return batch_error_envelope(None, error);
        }
    };

    match object.get("schema_version") {
        Some(Value::String(version)) if version.as_str() == SCHEMA_VERSION => {}
        Some(Value::String(version)) => {
            let error = SdkError::new(
                SdkErrorCode::InvalidRequest,
                format!("unsupported schema_version `{version}` (expected `{SCHEMA_VERSION}`)"),
            )
            .with_field("schema_version");
            return batch_error_envelope(batch_id, error);
        }
        Some(_) => {
            let error = SdkError::new(
                SdkErrorCode::InvalidRequest,
                "schema_version must be a string",
            )
            .with_field("schema_version");
            return batch_error_envelope(batch_id, error);
        }
        None => {
            let error = SdkError::new(
                SdkErrorCode::InvalidRequest,
                "missing required field `schema_version`",
            )
            .with_field("schema_version");
            return batch_error_envelope(batch_id, error);
        }
    }

    let Some(requests_value) = object.get("requests") else {
        let error = SdkError::new(
            SdkErrorCode::InvalidRequest,
            "missing required field `requests`",
        )
        .with_field("requests");
        return batch_error_envelope(batch_id, error);
    };
    let Some(requests) = requests_value.as_array() else {
        let error = SdkError::new(SdkErrorCode::InvalidRequest, "`requests` must be an array")
            .with_field("requests");
        return batch_error_envelope(batch_id, error);
    };

    let total = requests.len();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut parsed: Vec<Result<SdkRequest, (&Value, String)>> = Vec::with_capacity(total);
    // Deserialize directly from `&Value` without cloning the JSON DOM tree.
    for item in requests {
        match <SdkRequest as serde::Deserialize>::deserialize(item) {
            Ok(request) => {
                let id = request.request.request_id.clone();
                if !id.is_empty() {
                    *counts.entry(id).or_insert(0) += 1;
                }
                parsed.push(Ok(request));
            }
            Err(error) => parsed.push(Err((item, error.to_string()))),
        }
    }

    let mut responses = Vec::with_capacity(total);
    for entry in parsed {
        match entry {
            Ok(request) => {
                let id = request.request.request_id.clone();
                if !id.is_empty() && counts.get(&id).copied().unwrap_or(0) > 1 {
                    responses.push(duplicate_response(Some(id), request.format.clone()));
                } else {
                    responses.push(compare(&request));
                }
            }
            Err((item, message)) => {
                let error = SdkError::new(
                    SdkErrorCode::InvalidRequest,
                    format!("invalid request: {message}"),
                );
                responses.push(invalid_response_for_value(item, error));
            }
        }
    }

    let succeeded = responses
        .iter()
        .filter(|response| response.status.is_success())
        .count();
    let failed = responses.len().saturating_sub(succeeded);

    Decoded {
        value: BatchResponse {
            schema_version: SCHEMA_VERSION.to_string(),
            batch_id,
            total,
            succeeded,
            failed,
            responses,
            errors: Vec::new(),
        },
        framing_ok: true,
    }
}

fn invalid_event(message: impl Into<String>) -> SdkError {
    SdkError::new(SdkErrorCode::InvalidRequest, message)
}

fn incomplete_stream(message: impl Into<String>) -> SdkError {
    SdkError::new(SdkErrorCode::IncompleteStream, message)
}

/// Reassemble lifecycle events into final responses in `started` order.
///
/// Every request group must contain `Started`, exactly one `Item` with
/// `item_index = 0`, and a matching `Finished` with `item_count = 1`. All
/// event `schema_version` values must equal `diff-engine/1`; envelope ids and
/// formats must match the item response; `Finished.status` and `error_count`
/// must match the item response; and `framing_ok = false` is only accepted
/// for a failed `invalid_json` / `invalid_request` error response. Missing
/// parts, mismatched fields or truncated groups yield `incomplete_stream` or
/// `invalid_request` errors; a partial item is never returned as a final
/// result.
pub fn reassemble_events(events: &[WireEvent]) -> Result<Vec<CompareResponse>, SdkError> {
    struct OpenGroup {
        request_id: Option<String>,
        format: Option<String>,
        item: Option<CompareResponse>,
    }

    let mut responses = Vec::new();
    let mut open: Option<OpenGroup> = None;

    for event in events {
        match event {
            WireEvent::Started {
                schema_version,
                request_id,
                format,
            } => {
                if open.is_some() {
                    return Err(incomplete_stream(
                        "started event arrived before the previous request finished",
                    ));
                }
                if schema_version.as_str() != SCHEMA_VERSION {
                    return Err(invalid_event(format!(
                        "started schema_version `{schema_version}` does not match `{SCHEMA_VERSION}`"
                    )));
                }
                open = Some(OpenGroup {
                    request_id: request_id.clone(),
                    format: format.clone(),
                    item: None,
                });
            }
            WireEvent::Item {
                schema_version,
                request_id,
                item_index,
                response,
            } => {
                let Some(group) = open.as_mut() else {
                    return Err(invalid_event(
                        "item event without a preceding started event",
                    ));
                };
                if group.item.is_some() {
                    return Err(invalid_event("duplicate item event for one request"));
                }
                if schema_version.as_str() != SCHEMA_VERSION {
                    return Err(invalid_event(format!(
                        "item schema_version `{schema_version}` does not match `{SCHEMA_VERSION}`"
                    )));
                }
                if response.schema_version != SCHEMA_VERSION {
                    return Err(invalid_event(format!(
                        "item response schema_version `{}` does not match `{SCHEMA_VERSION}`",
                        response.schema_version
                    )));
                }
                if group.request_id != *request_id {
                    return Err(invalid_event(
                        "item request_id does not match started request_id",
                    ));
                }
                if group.request_id != response.request_id {
                    return Err(invalid_event(
                        "item response request_id does not match started request_id",
                    ));
                }
                if group.format != response.format {
                    return Err(invalid_event(
                        "item response format does not match started format",
                    ));
                }
                if *item_index != 0 {
                    return Err(invalid_event(format!(
                        "item_index must be 0 for a single-item response, got {item_index}"
                    )));
                }
                group.item = Some(response.clone());
            }
            WireEvent::Finished {
                schema_version,
                request_id,
                status,
                item_count,
                error_count,
                framing_ok,
            } => {
                let Some(group) = open.as_ref() else {
                    return Err(invalid_event(
                        "finished event without a preceding started event",
                    ));
                };
                let Some(response) = group.item.as_ref() else {
                    return Err(incomplete_stream(
                        "finished event arrived without an item event",
                    ));
                };
                if schema_version.as_str() != SCHEMA_VERSION {
                    return Err(invalid_event(format!(
                        "finished schema_version `{schema_version}` does not match `{SCHEMA_VERSION}`"
                    )));
                }
                if group.request_id != *request_id {
                    return Err(invalid_event(
                        "finished request_id does not match started request_id",
                    ));
                }
                if *item_count != 1 {
                    return Err(invalid_event(format!(
                        "finished item_count must be 1, got {item_count}"
                    )));
                }
                if *status != response.status {
                    return Err(invalid_event(
                        "finished status does not match item response status",
                    ));
                }
                let expected_error_count = response_error_count(response);
                if *error_count != expected_error_count {
                    return Err(invalid_event(format!(
                        "finished error_count must be {expected_error_count}, got {error_count}"
                    )));
                }
                if !*framing_ok {
                    let valid_framing_failure = response.status == ResponseStatus::Failed
                        && matches!(
                            &response.outcome,
                            CompareOutcome::Error { error }
                                if matches!(
                                    error.code,
                                    SdkErrorCode::InvalidJson | SdkErrorCode::InvalidRequest
                                )
                        );
                    if !valid_framing_failure {
                        return Err(invalid_event(
                            "finished framing_ok=false requires a failed invalid_json or invalid_request error response",
                        ));
                    }
                }
                let response = response.clone();
                open = None;
                responses.push(response);
            }
        }
    }

    if open.is_some() {
        return Err(incomplete_stream("stream ended before the finished event"));
    }

    Ok(responses)
}

/// Parse a JSONL event stream (one `WireEvent` JSON object per non-blank
/// line) and reassemble it with [`reassemble_events`].
///
/// Blank lines are ignored. Invalid JSON or an unknown event type returns
/// `invalid_request`; a truncated or otherwise incomplete lifecycle returns
/// `incomplete_stream`.
pub fn reassemble_jsonl(input: &str) -> Result<Vec<CompareResponse>, SdkError> {
    let mut events = Vec::new();
    for (index, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<WireEvent>(line) {
            Ok(event) => events.push(event),
            Err(error) => {
                return Err(invalid_event(format!(
                    "invalid JSONL event on line {}: {error}",
                    index + 1
                )));
            }
        }
    }
    reassemble_events(&events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ByteInput, CompareInput, CompareOutcome};
    use diff_core::{CompareMode, CompareRequest, SourceInput};

    fn sample_request(id: &str) -> SdkRequest {
        SdkRequest {
            format: None,
            request: CompareRequest::new(
                id,
                "demo.txt",
                CompareMode::Exact,
                SourceInput::new("left/demo.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("a\n"),
                right: ByteInput::utf8("b\n"),
            },
        }
    }

    fn item_response(outcome: &LineOutcome) -> CompareResponse {
        match &outcome.events[1] {
            WireEvent::Item { response, .. } => response.clone(),
            other => panic!("expected item event, got {other:?}"),
        }
    }

    #[test]
    fn malformed_jsonl_line_does_not_reserve_request_id() {
        let mut session = JsonlSession::new();
        let malformed = session.process_line(r#"{"request":{"request_id":"same"}}"#);
        assert!(!malformed.framing_ok);
        assert_eq!(malformed.events.len(), 3);
        let response = item_response(&malformed);
        assert_eq!(response.status, ResponseStatus::Failed);
        assert_eq!(response.request_id.as_deref(), Some("same"));
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::InvalidRequest);
            }
            other => panic!("unexpected outcome {other:?}"),
        }

        let malformed_with_format =
            session.process_line(r#"{"format":"text","request":{"request_id":"fmt"}}"#);
        assert!(!malformed_with_format.framing_ok);
        assert_eq!(
            item_response(&malformed_with_format).format.as_deref(),
            Some("text")
        );
        for event in &malformed_with_format.events {
            match event {
                WireEvent::Started { format, .. } => {
                    assert_eq!(format.as_deref(), Some("text"))
                }
                WireEvent::Finished { framing_ok, .. } => assert!(!framing_ok),
                _ => {}
            }
        }

        let valid_line = serde_json::to_string(&sample_request("same")).unwrap();
        let valid = session.process_line(&valid_line);
        assert!(valid.framing_ok);
        let response = item_response(&valid);
        assert_eq!(response.status, ResponseStatus::Completed);
        match &response.outcome {
            CompareOutcome::Pair { .. } => {}
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn malformed_batch_item_does_not_suppress_or_collide_with_valid_items() {
        let valid_same = serde_json::to_value(sample_request("same")).unwrap();
        let malformed_same = serde_json::json!({"request": {"request_id": "same"}});
        let valid_dup = serde_json::to_value(sample_request("dup")).unwrap();
        let malformed_dup =
            serde_json::json!({"format": "bytes", "request": {"request_id": "dup"}});
        let input = serde_json::json!({
            "schema_version": "diff-engine/1",
            "requests": [malformed_same, valid_same, valid_dup, valid_dup, malformed_dup]
        });
        let decoded = batch_json(&input.to_string());
        assert!(decoded.framing_ok);
        assert_eq!(decoded.value.total, 5);
        assert_eq!(decoded.value.responses.len(), 5);
        assert_eq!(decoded.value.succeeded, 1);
        assert_eq!(decoded.value.failed, 4);
        assert!(decoded.value.errors.is_empty());

        // Index 0: malformed placeholder with preserved raw request_id.
        assert_eq!(
            decoded.value.responses[0].request_id.as_deref(),
            Some("same")
        );
        match &decoded.value.responses[0].outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::InvalidRequest)
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        // Index 1: valid request executes normally despite the malformed collision.
        assert_eq!(
            decoded.value.responses[1].request_id.as_deref(),
            Some("same")
        );
        assert_eq!(decoded.value.responses[1].status, ResponseStatus::Completed);
        match &decoded.value.responses[1].outcome {
            CompareOutcome::Pair { .. } => {}
            other => panic!("unexpected outcome {other:?}"),
        }
        // Index 2 and 3: both valid duplicate occurrences are rejected.
        for index in [2usize, 3] {
            assert_eq!(
                decoded.value.responses[index].status,
                ResponseStatus::Failed
            );
            match &decoded.value.responses[index].outcome {
                CompareOutcome::Error { error } => {
                    assert_eq!(error.code, SdkErrorCode::DuplicateRequestId);
                    assert_eq!(error.field.as_deref(), Some("request_id"));
                }
                other => panic!("unexpected outcome {other:?}"),
            }
        }
        // Index 4: malformed item remains an invalid_request placeholder.
        match &decoded.value.responses[4].outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::InvalidRequest)
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        assert_eq!(
            decoded.value.responses[4].request_id.as_deref(),
            Some("dup")
        );
        assert_eq!(decoded.value.responses[4].format.as_deref(), Some("bytes"));
    }

    #[test]
    fn batch_id_type_is_validated() {
        let missing = batch_json(r#"{"schema_version":"diff-engine/1","requests":[]}"#);
        assert!(missing.framing_ok);
        assert_eq!(missing.value.batch_id, None);

        let null =
            batch_json(r#"{"schema_version":"diff-engine/1","batch_id":null,"requests":[]}"#);
        assert!(null.framing_ok);
        assert_eq!(null.value.batch_id, None);

        let named =
            batch_json(r#"{"schema_version":"diff-engine/1","batch_id":"b-1","requests":[]}"#);
        assert!(named.framing_ok);
        assert_eq!(named.value.batch_id.as_deref(), Some("b-1"));

        for bad in [
            r#"{"schema_version":"diff-engine/1","batch_id":123,"requests":[]}"#,
            r#"{"schema_version":"diff-engine/1","batch_id":true,"requests":[]}"#,
            r#"{"schema_version":"diff-engine/1","batch_id":[],"requests":[]}"#,
        ] {
            let decoded = batch_json(bad);
            assert!(!decoded.framing_ok);
            assert_eq!(decoded.value.batch_id, None);
            assert_eq!(decoded.value.total, 0);
            assert!(decoded.value.responses.is_empty());
            assert_eq!(decoded.value.errors.len(), 1);
            assert_eq!(decoded.value.errors[0].code, SdkErrorCode::InvalidRequest);
            assert_eq!(decoded.value.errors[0].field.as_deref(), Some("batch_id"));
        }
    }

    #[test]
    fn reassemble_rejects_tampered_fields() {
        let response = compare(&sample_request("r1"));
        assert_eq!(response.status, ResponseStatus::Completed);
        let events = events_for_response(&response);
        assert_eq!(reassemble_events(&events).unwrap(), vec![response.clone()]);

        let expect_invalid = |mut tampered: Vec<WireEvent>, label: &str| {
            let error = reassemble_events(&tampered).expect_err(label);
            assert_eq!(
                error.code,
                SdkErrorCode::InvalidRequest,
                "{label}: {error:?}"
            );
            tampered.clear();
        };

        // Tampered event schema_version on started / item / finished.
        for index in 0..3 {
            let mut tampered = events.clone();
            match &mut tampered[index] {
                WireEvent::Started { schema_version, .. }
                | WireEvent::Item { schema_version, .. }
                | WireEvent::Finished { schema_version, .. } => {
                    *schema_version = "diff-engine/0".to_string();
                }
            }
            expect_invalid(tampered, "event schema_version");
        }

        // Tampered item response schema_version.
        let mut tampered = events.clone();
        if let WireEvent::Item { response, .. } = &mut tampered[1] {
            response.schema_version = "diff-engine/0".to_string();
        }
        expect_invalid(tampered, "response schema_version");

        // Tampered response request_id (envelope stays consistent with itself).
        let mut tampered = events.clone();
        if let WireEvent::Item { response, .. } = &mut tampered[1] {
            response.request_id = Some("other".to_string());
        }
        expect_invalid(tampered, "response request_id");

        // Tampered envelope request_id on started, item, finished.
        for index in 0..3 {
            let mut tampered = events.clone();
            match &mut tampered[index] {
                WireEvent::Started { request_id, .. }
                | WireEvent::Item { request_id, .. }
                | WireEvent::Finished { request_id, .. } => {
                    *request_id = Some("other".to_string());
                }
            }
            expect_invalid(tampered, "envelope request_id");
        }

        // None request_id equality: envelope None must match response None;
        // all three envelopes None against a response carrying Some is invalid.
        let mut tampered = events.clone();
        for event in &mut tampered {
            match event {
                WireEvent::Started { request_id, .. }
                | WireEvent::Item { request_id, .. }
                | WireEvent::Finished { request_id, .. } => *request_id = None,
            }
        }
        expect_invalid(tampered, "none request_id mismatch");

        // Tampered started format.
        let mut tampered = events.clone();
        if let WireEvent::Started { format, .. } = &mut tampered[0] {
            *format = Some("csv".to_string());
        }
        expect_invalid(tampered, "started format");

        // Tampered response format.
        let mut tampered = events.clone();
        if let WireEvent::Item { response, .. } = &mut tampered[1] {
            response.format = Some("csv".to_string());
        }
        expect_invalid(tampered, "response format");

        // Tampered error_count on a successful response.
        let mut tampered = events.clone();
        if let WireEvent::Finished { error_count, .. } = &mut tampered[2] {
            *error_count = 1;
        }
        expect_invalid(tampered, "error_count");

        // framing_ok=false on a completed successful response.
        let mut tampered = events.clone();
        if let WireEvent::Finished { framing_ok, .. } = &mut tampered[2] {
            *framing_ok = false;
        }
        expect_invalid(tampered, "framing_ok completed");

        // framing_ok=false on a non-framing protocol error is rejected.
        let mut unsupported = sample_request("r2");
        unsupported.format = Some("yaml".to_string());
        let error_response = compare(&unsupported);
        let mut error_events = events_for_response(&error_response);
        if let WireEvent::Finished { framing_ok, .. } = &mut error_events[2] {
            *framing_ok = false;
        }
        expect_invalid(error_events, "framing_ok unsupported_format");

        // Tampered status and item_count.
        let mut tampered = events.clone();
        if let WireEvent::Finished { status, .. } = &mut tampered[2] {
            *status = ResponseStatus::Cancelled;
        }
        expect_invalid(tampered, "status");

        let mut tampered = events.clone();
        if let WireEvent::Finished { item_count, .. } = &mut tampered[2] {
            *item_count = 2;
        }
        expect_invalid(tampered, "item_count");

        // Tampered item_index.
        let mut tampered = events.clone();
        if let WireEvent::Item { item_index, .. } = &mut tampered[1] {
            *item_index = 1;
        }
        expect_invalid(tampered, "item_index");
    }

    #[test]
    fn reassemble_accepts_genuine_framing_failed_trio() {
        let mut session = JsonlSession::new();
        let syntax = session.process_line("{not json");
        assert!(!syntax.framing_ok);
        assert_eq!(syntax.events.len(), 3);
        let response = item_response(&syntax);
        assert_eq!(response.status, ResponseStatus::Failed);
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::InvalidJson);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        let rebuilt = reassemble_events(&syntax.events).unwrap();
        assert_eq!(rebuilt, vec![response]);

        let shape = session.process_line(r#"{"request":{"request_id":"bad"}}"#);
        assert!(!shape.framing_ok);
        let response = item_response(&shape);
        assert_eq!(response.status, ResponseStatus::Failed);
        assert_eq!(response.request_id.as_deref(), Some("bad"));
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::InvalidRequest);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        let rebuilt = reassemble_events(&shape.events).unwrap();
        assert_eq!(rebuilt, vec![response]);
    }

    #[test]
    fn reassemble_rejects_interleaved_events() {
        let response_a = compare(&sample_request("a"));
        let response_b = compare(&sample_request("b"));
        let events_a = events_for_response(&response_a);
        let events_b = events_for_response(&response_b);

        let mut concatenated = events_a.clone();
        concatenated.extend(events_b.clone());
        assert_eq!(
            reassemble_events(&concatenated).unwrap(),
            vec![response_a.clone(), response_b.clone()]
        );

        let interleaved = vec![
            events_a[0].clone(),
            events_b[0].clone(),
            events_a[1].clone(),
            events_a[2].clone(),
            events_b[1].clone(),
            events_b[2].clone(),
        ];
        let error = reassemble_events(&interleaved).unwrap_err();
        assert_eq!(error.code, SdkErrorCode::IncompleteStream);

        let interleaved_items = vec![
            events_a[0].clone(),
            events_a[1].clone(),
            events_b[0].clone(),
            events_a[2].clone(),
            events_b[1].clone(),
            events_b[2].clone(),
        ];
        let error = reassemble_events(&interleaved_items).unwrap_err();
        assert_eq!(error.code, SdkErrorCode::IncompleteStream);
    }
}
