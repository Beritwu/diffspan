//! Integration tests for safe ABI handle and version registry.
//!
//! Exercises the `diff_sdk::abi_core` safe handle table, version negotiation,
//! job lifecycle, buffer ownership, and sync compare parity against `diff_sdk::compare`.

use diff_sdk::abi_core::{AbiContext, AbiStatus, ABI_VERSION_MAJOR, ABI_VERSION_MINOR};
use diff_sdk::{compare, CompareInput, CompareMode, CompareRequest, SourceInput, SCHEMA_VERSION};
use serde_json::{json, Value};

fn sample_compare_json(request_id: &str) -> String {
    let request = CompareRequest::new(
        request_id,
        format!("{request_id}.txt"),
        CompareMode::Exact,
        SourceInput::new("left/demo.txt"),
        SourceInput::new("right/demo.txt"),
    );
    let req = diff_sdk::SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: diff_sdk::ByteInput::utf8("alpha\nbeta\n"),
            right: diff_sdk::ByteInput::utf8("alpha\ngamma\n"),
        },
    };
    serde_json::to_string(&req).expect("SdkRequest serializes")
}

fn parse_response(json: &str) -> Value {
    serde_json::from_str(json).expect("ABI JSON response parses")
}

#[test]
fn version_1_0_negotiates_ok() {
    assert!(AbiContext::negotiate_version(ABI_VERSION_MAJOR, ABI_VERSION_MINOR).is_ok());
    let ctx = AbiContext::new();
    let caps = ctx.capabilities_json().expect("capabilities json");
    let value = parse_response(&caps);
    assert!(
        value.is_object(),
        "capabilities JSON must be an object: {value}"
    );
}

#[test]
fn version_2_0_is_incompatible() {
    let result = AbiContext::negotiate_version(2, 0);
    assert!(
        matches!(result, Err((AbiStatus::IncompatibleVersion, _))),
        "2.0 must fail with IncompatibleVersion, got {result:?}"
    );
}

#[test]
fn version_1_99_is_incompatible() {
    let result = AbiContext::negotiate_version(1, 99);
    assert!(
        matches!(result, Err((AbiStatus::IncompatibleVersion, _))),
        "1.99 must fail with IncompatibleVersion, got {result:?}"
    );
}

#[test]
fn compare_json_matches_sdk_compare() {
    let ctx = AbiContext::new();
    let req_json = sample_compare_json("abi-parity-1");
    let abi_json = ctx.compare_json(&req_json).expect("compare_json");
    let abi_value = parse_response(&abi_json);

    let request: diff_sdk::SdkRequest =
        serde_json::from_str(&req_json).expect("request JSON deserializes");
    let direct = compare(&request);
    let direct_value = serde_json::to_value(&direct).expect("direct response serializes");

    assert_eq!(
        abi_value, direct_value,
        "ABI compare must match SDK compare"
    );
}

#[test]
fn compare_json_reports_schema_version_and_read_only() {
    let ctx = AbiContext::new();
    let req_json = sample_compare_json("abi-shape-1");
    let value = parse_response(&ctx.compare_json(&req_json).expect("compare_json"));

    assert_eq!(value["schema_version"], json!(SCHEMA_VERSION));
    assert_eq!(value["read_only"], json!(true));
    assert_eq!(value["applicable"], json!(false));
    assert_eq!(value["status"], json!("completed"));
    assert_eq!(value["request_id"], json!("abi-shape-1"));
}

#[test]
fn compare_json_invalid_json_returns_invalid_request() {
    let ctx = AbiContext::new();
    for bad in ["", "   ", "{not json", "[1,2,3]"] {
        let err = ctx.compare_json(bad).expect_err("bad input must fail");
        assert_eq!(
            err.0,
            AbiStatus::InvalidRequest,
            "bad={bad:?}, msg={}",
            err.1
        );
    }
}

#[test]
fn job_lifecycle_create_page_release() {
    let mut ctx = AbiContext::new();
    let jobs_before = ctx.live_job_count();
    let req_json = sample_compare_json("abi-job-1");

    let handle = ctx
        .job_create(ABI_VERSION_MAJOR, ABI_VERSION_MINOR, &req_json)
        .expect("job_create succeeds");
    assert_eq!(ctx.live_job_count(), jobs_before + 1);

    let page_req = json!({ "job_id": "", "wait_ms": 5_000 }).to_string();
    let page_json = ctx
        .job_next_page_json(handle, &page_req)
        .expect("job_next_page_json succeeds");
    let page_value = parse_response(&page_json);
    assert!(page_value.is_object(), "page response: {page_value}");

    let _ = ctx.job_release(handle).expect("first release succeeds");
    assert_eq!(ctx.live_job_count(), jobs_before);
}

#[test]
fn job_double_release_returns_invalid_handle() {
    let mut ctx = AbiContext::new();
    let req_json = sample_compare_json("abi-job-2");
    let handle = ctx
        .job_create(ABI_VERSION_MAJOR, ABI_VERSION_MINOR, &req_json)
        .expect("job_create succeeds");

    let _ = ctx.job_release(handle).expect("first release succeeds");
    let second = ctx.job_release(handle);
    assert!(
        matches!(second, Err((AbiStatus::InvalidHandle, _))),
        "double release must return InvalidHandle, got {second:?}"
    );
    assert_eq!(ctx.live_job_count(), 0);
}

#[test]
fn job_create_incompatible_version_fails() {
    let mut ctx = AbiContext::new();
    let req_json = sample_compare_json("abi-job-3");
    let result = ctx.job_create(2, 0, &req_json);
    assert!(matches!(result, Err((AbiStatus::IncompatibleVersion, _))));
    assert_eq!(ctx.live_job_count(), 0);
}

#[test]
fn job_cancel_unknown_handle_returns_invalid_handle() {
    let mut ctx = AbiContext::new();
    let result = ctx.job_cancel(u64::MAX);
    assert!(matches!(result, Err((AbiStatus::InvalidHandle, _))));
    assert_eq!(ctx.live_job_count(), 0);
}

#[test]
fn job_next_page_unknown_handle_returns_invalid_handle() {
    let mut ctx = AbiContext::new();
    let page_req = json!({ "cursor": null }).to_string();
    let result = ctx.job_next_page_json(u64::MAX, &page_req);
    assert!(matches!(result, Err((AbiStatus::InvalidHandle, _))));
    assert_eq!(ctx.live_job_count(), 0);
}

#[test]
fn buffer_alloc_read_free_and_double_free() {
    let mut ctx = AbiContext::new();
    assert_eq!(ctx.live_buffer_count(), 0);

    let payload = b"diff-engine-abi-buffer-payload".to_vec();
    let id = ctx.alloc_buffer(payload.clone());
    assert_eq!(ctx.live_buffer_count(), 1);

    let read = ctx.read_buffer(id).expect("read_buffer succeeds");
    assert_eq!(read, payload.as_slice());

    assert!(ctx.free_buffer(id));
    assert_eq!(ctx.live_buffer_count(), 0);
    assert!(!ctx.free_buffer(id));
    assert_eq!(ctx.live_buffer_count(), 0);
}

#[test]
fn buffer_unknown_id_returns_none_or_false() {
    let mut ctx = AbiContext::new();
    assert!(ctx.read_buffer(u64::MAX).is_none());
    assert!(!ctx.free_buffer(u64::MAX));
    assert_eq!(ctx.live_buffer_count(), 0);
}

#[test]
fn multiple_buffers_track_live_count() {
    let mut ctx = AbiContext::new();
    let mut ids = Vec::new();
    for size in [1usize, 8, 64, 256] {
        ids.push(ctx.alloc_buffer(vec![0x42u8; size]));
    }
    assert_eq!(ctx.live_buffer_count(), ids.len());
    let unique: std::collections::HashSet<u64> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len());

    for id in ids {
        assert!(ctx.free_buffer(id));
    }
    assert_eq!(ctx.live_buffer_count(), 0);
}

#[test]
fn abi_version_constants_are_consistent() {
    assert!(AbiContext::negotiate_version(ABI_VERSION_MAJOR, ABI_VERSION_MINOR).is_ok());
    assert!(AbiContext::negotiate_version(ABI_VERSION_MAJOR + 1, 0).is_err());
    if ABI_VERSION_MAJOR > 0 {
        assert!(AbiContext::negotiate_version(ABI_VERSION_MAJOR - 1, 0).is_err());
    }
}
