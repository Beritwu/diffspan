//! Structured-consumer integration tests for the read-only DiffSpan SDK.
//!
//! These tests connect the real producer (`diff_sdk::compare` dispatching the
//! `diff-formats` JSON/XML adapters) to its real public consumers: the
//! capability registry (`capabilities()`), the synchronous compare path, the
//! wire surface (`wire::compare_json` plus serde round-trips), and the paged
//! job surface. Three contracts are covered:
//!
//! * `capabilities_match_real_dispatch` — the registry's `json`/`xml`
//!   advertisement matches what `compare()` actually dispatches, and an
//!   unknown explicit format is refused, never executed.
//! * `malformed_input_never_becomes_equal` — a broken JSON or XML document
//!   yields a decode-error result under both fallback policies and never a
//!   semantic `equivalent` claim.
//! * `structural_verdict_preserves_byte_verdict` — semantic `equivalent` for
//!   reordered JSON or prefix-rebound XML still keeps the byte verdict
//!   `different`; real structural differences keep typed, re-slicable spans.
//!
//! All inputs are inline byte payloads; nothing is written outside the
//! process. CLI wire transport lives in `structured_wire`, session
//! cancellation/coverage in `structured_session`, and single-file vs
//! directory agreement in `structured_directory`; none are duplicated here.

#![forbid(unsafe_code)]

use diff_sdk::wire::WireEvent;
use diff_sdk::{
    capabilities, compare, AdapterCapability, Basis, ByteInput, ByteSpan, BytesVerdict,
    CompareError, CompareInput, CompareMode, CompareOutcome, CompareRequest, CompareResponse,
    CompareResult, CoverageState, ErrorCode, Fallbacks, FormatCapability, Importance,
    ResponseStatus, RunState, SdkErrorCode, SdkRequest, SemanticVerdict, Side, SourceInput,
};
use serde_json::json;
use std::time::{Duration, Instant};

// Fixtures: inline JSON/XML payloads. Spans are verified by re-slicing the
// exact same literals.
const JSON_LEFT: &str = r#"{"a/b": 1, "k": "v"}"#;
const JSON_REORDERED: &str = r#"{"k":"v","a/b":1}"#;
const JSON_TYPE_CHANGED: &str = r#"{"a/b": "1", "k": "v"}"#;
const XML_LEFT: &str = r#"<r xmlns:a="urn:demo"><a:i id="1"/></r>"#;
const XML_REBOUND: &str = r#"<r xmlns:b="urn:demo"><b:i id="1"/></r>"#;
const XML_ATTR_CHANGED: &str = r#"<r xmlns:a="urn:demo"><a:i id="2"/></r>"#;

fn sdk_request(
    id: &str,
    format: Option<&str>,
    mode: CompareMode,
    scope: &str,
    left: &str,
    right: &str,
) -> SdkRequest {
    SdkRequest {
        format: format.map(str::to_string),
        request: CompareRequest::new(
            id,
            scope,
            mode,
            SourceInput::new(format!("left/{scope}")),
            SourceInput::new(format!("right/{scope}")),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

fn pair_result(response: &CompareResponse) -> &CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("expected a pair outcome, got {other:?}"),
    }
}

fn format_capability<'a>(caps: &'a diff_sdk::Capabilities, id: &str) -> &'a FormatCapability {
    caps.formats
        .iter()
        .find(|format| format.id == id)
        .unwrap_or_else(|| panic!("capability registry must advertise `{id}`"))
}

fn adapter_capability<'a>(caps: &'a diff_sdk::Capabilities, id: &str) -> &'a AdapterCapability {
    caps.adapters
        .iter()
        .find(|adapter| adapter.id == id)
        .unwrap_or_else(|| panic!("capability registry must advertise adapter `{id}`"))
}

/// Assert one located change's spans re-slice to the exact source bytes.
fn assert_span_slice(input: &str, span: &ByteSpan, expected: &str) {
    let (start, end) = (span.start as usize, span.end as usize);
    assert!(
        start <= end && end <= input.len(),
        "span [{start}, {end}) must be inside the {} byte input",
        input.len()
    );
    assert_eq!(
        &input.as_bytes()[start..end],
        expected.as_bytes(),
        "span [{start}, {end}) must re-slice to {expected:?}"
    );
}

// ---------------------------------------------------------------------------
// Contract 1: the capability registry matches real dispatch.
// ---------------------------------------------------------------------------

#[test]
fn capabilities_match_real_dispatch() {
    let caps = capabilities();

    // json / xml are advertised available with their tree adapters.
    for (id, adapter) in [("json", "json-tree/1"), ("xml", "xml-tree/1")] {
        let format = format_capability(&caps, id);
        assert!(format.available, "format `{id}` must be available");
        assert_eq!(format.unavailable_reason, None);
        assert!(
            format.adapters.iter().any(|entry| entry == adapter),
            "format `{id}` must advertise `{adapter}`, got {:?}",
            format.adapters
        );
        assert!(adapter_capability(&caps, adapter).available);
    }

    // Build-dependent facts hold for whichever feature set compiled this.
    #[cfg(feature = "directory")]
    {
        assert!(caps.unavailable_reasons.is_empty());
        assert!(format_capability(&caps, "local_directory").available);
    }
    #[cfg(not(feature = "directory"))]
    {
        assert!(caps.unavailable_reasons.contains_key("local_directory"));
        assert!(!format_capability(&caps, "local_directory").available);
    }
    for id in ["bytes", "text", "csv"] {
        assert!(format_capability(&caps, id).available);
    }

    // Real dispatch: semantic json/xml requests execute on the advertised
    // adapter; exact-mode requests stay byte-only.
    for (format, left, right, adapter) in [
        ("json", JSON_LEFT, JSON_REORDERED, "json-tree/1"),
        ("xml", XML_LEFT, XML_REBOUND, "xml-tree/1"),
    ] {
        let request = sdk_request(
            &format!("caps-{format}-semantic"),
            Some(format),
            CompareMode::Semantic,
            &format!("caps.{format}"),
            left,
            right,
        );
        let response = compare(&request);
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some(format));
        let result = pair_result(&response);
        assert_eq!(result.adapter_version.as_deref(), Some(adapter));
        assert!(result.semantic_adapter_invoked);
        assert_eq!(result.semantic.basis, Basis::Structured);
        assert_eq!(result.semantic.coverage, CoverageState::Complete);
        assert_eq!(result.coverage.state, CoverageState::Complete);
    }
    for format in ["json", "xml"] {
        let request = sdk_request(
            &format!("caps-{format}-exact"),
            Some(format),
            CompareMode::Exact,
            &format!("caps.{format}"),
            JSON_LEFT,
            JSON_TYPE_CHANGED,
        );
        let response = compare(&request);
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some(format));
        let result = pair_result(&response);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(
            result.semantic.verdict,
            SemanticVerdict::Unknown,
            "exact mode claims no semantic conclusion"
        );
        assert_eq!(result.semantic.basis, Basis::None);
    }

    // An unsupported explicit format is refused before any comparison runs.
    for name in ["yaml", "toml"] {
        let request = sdk_request(
            "caps-unknown-format",
            Some(name),
            CompareMode::Semantic,
            "caps.txt",
            "a",
            "b",
        );
        let response = compare(&request);
        assert_eq!(
            response.status,
            ResponseStatus::Failed,
            "format `{name}` must fail, never execute"
        );
        assert_eq!(response.format.as_deref(), Some(name));
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
                assert_eq!(error.format.as_deref(), Some(name));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        assert!(
            !matches!(response.outcome, CompareOutcome::Pair { .. }),
            "an unsupported format must never produce a pair result"
        );
    }
}

// ---------------------------------------------------------------------------
// Contract 2: malformed structured input never becomes equal.
// ---------------------------------------------------------------------------

/// Assert the exact result shape of one structured decode failure. Both
/// `allow_byte_fallback_on_decode_error` settings converge on the same
/// observable contract: semantic `unknown` with no basis, partial coverage
/// with the semantic layer uncovered, exactly one `decode_error` on the
/// failing side, no changes, and a `failed` status. The structured path
/// never retains a byte-layer verdict, so equality is impossible under
/// either policy.
fn assert_decode_failure_never_equal(response: &CompareResponse, left: &str, policy: &str) {
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            assert_eq!(result.state, RunState::Failed, "{policy}");
            assert_eq!(
                result.semantic.verdict,
                SemanticVerdict::Unknown,
                "{policy}"
            );
            assert_ne!(
                result.semantic.verdict,
                SemanticVerdict::Equivalent,
                "{policy}: never an equality claim"
            );
            assert_eq!(result.semantic.basis, Basis::None);
            assert_ne!(result.coverage.state, CoverageState::Complete, "{policy}");
            assert_eq!(result.coverage.semantic, CoverageState::None);
            let errors: Vec<&CompareError> = result
                .errors
                .iter()
                .filter(|error| error.code == ErrorCode::DecodeError)
                .collect();
            assert_eq!(errors.len(), 1, "{policy}: got {:?}", result.errors);
            assert_eq!(errors[0].side, Some(Side::Left));
            let span = errors[0]
                .span
                .expect("decode errors locate the offending region");
            assert!(
                span.start as usize <= span.end as usize && span.end as usize <= left.len(),
                "{policy}: error span {span} must stay inside the input"
            );
            assert!(result.changes.is_empty(), "{policy}");
        }
        other => panic!("{policy}: expected a pair result, got {other:?}"),
    }
    assert_eq!(response.status, ResponseStatus::Failed, "{policy}");
}

#[test]
fn malformed_input_never_becomes_equal() {
    // Broken JSON on the left under both fallback policies.
    let broken_json = "{\"a\":";
    for allow_byte_fallback in [true, false] {
        let policy = if allow_byte_fallback {
            "byte-fallback-on"
        } else {
            "byte-fallback-off"
        };
        let mut request = sdk_request(
            "malformed-json",
            Some("json"),
            CompareMode::Semantic,
            "bad.json",
            broken_json,
            r#"{"a": 1}"#,
        );
        request.request.fallbacks = Fallbacks {
            allow_byte_fallback_on_decode_error: allow_byte_fallback,
        };
        let response = compare(&request);
        assert_eq!(response.format.as_deref(), Some("json"));
        assert_decode_failure_never_equal(&response, broken_json, policy);
    }

    // Broken XML on the left (unclosed element).
    let broken_xml = "<root><unclosed>";
    for allow_byte_fallback in [true, false] {
        let policy = if allow_byte_fallback {
            "byte-fallback-on"
        } else {
            "byte-fallback-off"
        };
        let mut request = sdk_request(
            "malformed-xml",
            Some("xml"),
            CompareMode::Semantic,
            "bad.xml",
            broken_xml,
            "<root/>",
        );
        request.request.fallbacks = Fallbacks {
            allow_byte_fallback_on_decode_error: allow_byte_fallback,
        };
        let response = compare(&request);
        assert_eq!(response.format.as_deref(), Some("xml"));
        assert_decode_failure_never_equal(&response, broken_xml, policy);
    }

    // A valid JSON envelope carrying the broken document still flows through
    // the real wire dispatch and never becomes equal.
    let envelope = serde_json::to_string(&sdk_request(
        "malformed-json-wire",
        Some("json"),
        CompareMode::Semantic,
        "bad.json",
        broken_json,
        "{\"a\": 1}",
    ))
    .expect("serialize broken request");
    let decoded = diff_sdk::wire::compare_json(&envelope);
    assert!(decoded.framing_ok, "the envelope itself is valid JSON");
    let response = &decoded.value;
    assert_eq!(response.status, ResponseStatus::Failed);
    assert_eq!(response.request_id.as_deref(), Some("malformed-json-wire"));
    assert_eq!(response.format.as_deref(), Some("json"));
    assert_decode_failure_never_equal(response, broken_json, "wire-envelope");
}

// ---------------------------------------------------------------------------
// Contract 3: the structural verdict preserves the byte verdict.
// ---------------------------------------------------------------------------

#[test]
fn structural_verdict_preserves_byte_verdict() {
    // Reordered JSON and prefix-rebound XML: different bytes, structurally
    // equivalent. The byte verdict must stay `different` on Basis::Bytewise.
    for (id, format, scope, left, right, adapter) in [
        (
            "struct-json-reordered",
            "json",
            "order.json",
            JSON_LEFT,
            JSON_REORDERED,
            "json-tree/1",
        ),
        (
            "struct-xml-rebound",
            "xml",
            "prefix.xml",
            XML_LEFT,
            XML_REBOUND,
            "xml-tree/1",
        ),
    ] {
        assert_ne!(left.as_bytes(), right.as_bytes());
        let response = compare(&sdk_request(
            id,
            Some(format),
            CompareMode::Semantic,
            scope,
            left,
            right,
        ));
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some(format));
        let result = pair_result(&response);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.adapter_version.as_deref(), Some(adapter));
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result.bytes.basis, Basis::Bytewise);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
        assert_eq!(result.semantic.basis, Basis::Structured);
        assert_eq!(result.coverage.state, CoverageState::Complete);
        assert!(result.changes.is_empty());
    }

    // Type-changed JSON under `/a~1b`: a real difference keeps typed change
    // records whose spans re-slice to the exact source bytes.
    let left = JSON_TYPE_CHANGED.to_string();
    let right = JSON_LEFT.to_string();
    let response = compare(&sdk_request(
        "struct-json-type",
        Some("json"),
        CompareMode::Semantic,
        "type.json",
        &left,
        &right,
    ));
    assert_eq!(response.status, ResponseStatus::Completed);
    let result = pair_result(&response);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(result.semantic.basis, Basis::Structured);
    assert_eq!(result.adapter_version.as_deref(), Some("json-tree/1"));
    assert_eq!(result.total_changes, Some(1));
    assert_eq!(result.changes.len(), 1);
    let change = &result.changes[0];
    assert_eq!(change.kind, diff_sdk::ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.pointer.as_deref(), Some("/a~1b"));
    assert_eq!(change.left_type.as_deref(), Some("string"));
    assert_eq!(change.right_type.as_deref(), Some("number"));
    assert_eq!(change.left_value.as_deref(), Some(r#""1""#));
    assert_eq!(change.right_value.as_deref(), Some("1"));
    assert_span_slice(
        &left,
        &change.left.as_ref().expect("left location").span,
        r#""1""#,
    );
    assert_span_slice(
        &right,
        &change.right.as_ref().expect("right location").span,
        "1",
    );

    // Attribute-changed XML: the difference carries the resolved namespace
    // context and value spans that re-slice to the exact attribute bytes
    // (the adapter records value spans without the surrounding quotes).
    let left = XML_ATTR_CHANGED.to_string();
    let right = XML_LEFT.to_string();
    let response = compare(&sdk_request(
        "struct-xml-attr",
        Some("xml"),
        CompareMode::Semantic,
        "attr.xml",
        &left,
        &right,
    ));
    assert_eq!(response.status, ResponseStatus::Completed);
    let result = pair_result(&response);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(result.semantic.basis, Basis::Structured);
    assert_eq!(result.adapter_version.as_deref(), Some("xml-tree/1"));
    assert_eq!(result.total_changes, Some(1));
    assert_eq!(result.changes.len(), 1);
    let change = &result.changes[0];
    assert_eq!(change.kind, diff_sdk::ChangeKind::Changed);
    assert_eq!(change.importance, Importance::Major);
    assert_eq!(change.pointer.as_deref(), Some("/r/i[0]/@id"));
    assert_eq!(change.left_value.as_deref(), Some("2"));
    assert_eq!(change.right_value.as_deref(), Some("1"));
    assert_span_slice(&left, &change.left.as_ref().expect("left").span, "2");
    assert_span_slice(&right, &change.right.as_ref().expect("right").span, "1");

    // The byte verdict survives serde transport of the whole response: a
    // semantic `equivalent` beside a byte verdict of `different` is never
    // flattened or reordered on the wire.
    let response = compare(&sdk_request(
        "struct-wire-roundtrip",
        Some("json"),
        CompareMode::Semantic,
        "wire.json",
        JSON_LEFT,
        JSON_REORDERED,
    ));
    let text = serde_json::to_string(&response).expect("response serializes");
    let round_tripped: CompareResponse = serde_json::from_str(&text).expect("response parses");
    assert_eq!(round_tripped, response);
    let round_tripped_result = pair_result(&round_tripped);
    assert_eq!(round_tripped_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(
        round_tripped_result.semantic.verdict,
        SemanticVerdict::Equivalent
    );
}

// ---------------------------------------------------------------------------
// Pagination: typed structured changes survive the paged job surface.
// ---------------------------------------------------------------------------

fn wait_for_job_terminal(runtime: &diff_sdk::JobRuntime, job_id: &str) -> diff_sdk::JobStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = runtime.status(job_id).expect("status query");
        if !matches!(
            status.state,
            diff_sdk::job::JobState::Queued | diff_sdk::job::JobState::Running
        ) {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "job {job_id} never reached a terminal state"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn page_slice(
    runtime: &diff_sdk::JobRuntime,
    job_id: &str,
    cursor: Option<&str>,
    max_items: u32,
) -> diff_sdk::PageResponse {
    runtime
        .next_page(&diff_sdk::PageRequest {
            job_id: job_id.to_string(),
            cursor: cursor.map(str::to_string),
            limit: Some(diff_sdk::PageLimit {
                max_items,
                max_bytes: 1_048_576,
            }),
            wait_ms: 2_000,
        })
        .expect("page serves")
}

fn five_change_json_pair() -> (String, String) {
    let mut left = String::from("{\"items\":[");
    let mut right = String::from("{\"items\":[");
    for index in 0..5 {
        left.push_str(&format!("{{\"id\":{},\"v\":\"a\"}}", index));
        right.push_str(&format!("{{\"id\":{},\"v\":\"b\"}}", index));
        if index < 4 {
            left.push(',');
            right.push(',');
        }
    }
    left.push_str("]}");
    right.push_str("]}");
    (left, right)
}

#[test]
fn paging_reassembles_typed_structured_changes() {
    let (left, right) = five_change_json_pair();
    let direct = compare(&sdk_request(
        "paging-json-direct",
        Some("json"),
        CompareMode::Semantic,
        "paging.json",
        &left,
        &right,
    ));
    let direct_changes = pair_result(&direct).changes.clone();
    assert_eq!(direct_changes.len(), 5);

    // Submit through the job runtime and reassemble every page: typed
    // pointers, values, types and spans must match the single-shot result.
    let runtime =
        diff_sdk::JobRuntime::new(diff_sdk::JobConfig::default()).expect("job runtime builds");
    let handle = runtime
        .submit(
            sdk_request(
                "paging-json",
                Some("json"),
                CompareMode::Semantic,
                "paging.json",
                &left,
                &right,
            ),
            diff_sdk::JobOptions::default(),
        )
        .expect("job submits");
    let status = wait_for_job_terminal(&runtime, handle.id());
    assert_eq!(status.state, diff_sdk::job::JobState::Completed);
    assert_eq!(status.available_changes, 5);

    let mut paged_changes: Vec<diff_sdk::Change> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = page_slice(&runtime, handle.id(), cursor.as_deref(), 2);
        assert!(page.read_only && !page.applicable);
        paged_changes.extend(page.page.items.iter().map(|item| item.change.clone()));
        match page.page.next_cursor {
            Some(next) if page.page.has_more => cursor = Some(next),
            _ => {
                assert!(!page.page.has_more);
                break;
            }
        }
    }
    assert_eq!(paged_changes.len(), 5);
    assert_eq!(paged_changes, direct_changes);
    for (index, change) in paged_changes.iter().enumerate() {
        let pointer = change
            .pointer
            .as_deref()
            .unwrap_or_else(|| panic!("paged change {index} must carry a pointer"));
        assert!(
            pointer.starts_with("/items/"),
            "paged change {index} must locate under /items/, got {pointer}"
        );
        assert_eq!(change.left_type.as_deref(), Some("string"));
        assert_eq!(change.right_type.as_deref(), Some("string"));
        assert_span_slice(
            &left,
            &change.left.as_ref().expect("left span").span,
            "\"a\"",
        );
        assert_span_slice(
            &right,
            &change.right.as_ref().expect("right span").span,
            "\"b\"",
        );
    }
    assert_eq!(
        runtime.status(handle.id()).expect("status").total_changes,
        Some(5)
    );
    let _ = runtime.release(handle.id());
}

// ---------------------------------------------------------------------------
// The lifecycle stream carries the structured result verbatim.
// ---------------------------------------------------------------------------

#[test]
fn structured_result_survives_the_jsonl_lifecycle() {
    let response = compare(&sdk_request(
        "lifecycle-json",
        Some("json"),
        CompareMode::Semantic,
        "life.json",
        JSON_TYPE_CHANGED,
        JSON_LEFT,
    ));
    let events = diff_sdk::wire::events_for_response(&response);
    assert_eq!(events.len(), 3);
    let lines: Vec<String> = events
        .iter()
        .map(|event| serde_json::to_string(event).expect("event serializes"))
        .collect();
    let rebuilt = diff_sdk::wire::reassemble_jsonl(&lines.join("\n")).expect("stream reassembles");
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0], response);

    // Typed change fields survive the JSON serialization boundary.
    match &events[1] {
        WireEvent::Item { response, .. } => {
            let result = pair_result(response);
            assert_eq!(result.adapter_version.as_deref(), Some("json-tree/1"));
            assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
            let value = serde_json::to_value(response).expect("response JSON");
            assert_eq!(value["outcome"]["kind"], json!("pair"));
            assert_eq!(value["read_only"], json!(true));
            assert_eq!(value["applicable"], json!(false));
            let change = &value["outcome"]["result"]["changes"][0];
            assert_eq!(change["pointer"], json!("/a~1b"));
            assert_eq!(change["left_type"], json!("string"));
            assert_eq!(change["right_type"], json!("number"));
            assert!(change["left"]["span"]["start"].is_number());
            assert!(change["right"]["span"]["end"].is_number());
        }
        other => panic!("expected the item event, got {other:?}"),
    }
}
