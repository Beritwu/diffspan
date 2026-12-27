//! Integration tests for the read-only Diff Engine SDK (G2.1 T09 / V09).
//!
//! All tests exercise only the public `diff_sdk` API (re-exported `diff_core`
//! types plus the SDK wrapper) with `std` and `serde_json`. Temporary
//! directories are created under `std::env::temp_dir()` with unique names and
//! removed by `Drop`; no user directories or upstream trees are touched.

use diff_sdk::{
    batch, capabilities, compare, Basis, ByteInput, ByteSpan, BytesVerdict, ChangeKind,
    CompareInput, CompareMode, CompareOutcome, CompareRequest, CompareResponse, CompareResult,
    CoverageState, CsvColumnType, CsvKeyType, CsvRowOrder, CsvRules, DuplicateKeyPolicy, ErrorCode,
    FallbackReason, Fallbacks, GapReason, Importance, LimitKind, Limits, ProfileRef,
    RegexReplacement, ResponseStatus, RunState, SdkError, SdkErrorCode, SdkRequest,
    SemanticVerdict, Side, SourceInput, TextRules, PROTOCOL_VERSION, SCHEMA_VERSION, SDK_VERSION,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod s1_compat_tests;
#[cfg(feature = "directory")]
mod s1_directory_tests;
mod wire_hardening_tests;

// ---------------------------------------------------------------------------
// Fixed review.json-equivalent CSV samples (25 bytes each, tolerance 0.05)
// ---------------------------------------------------------------------------

const WITHIN_LHS: &str = "id,score\n1,10.00\n2,20.00\n";
const WITHIN_RHS: &str = "id,score\n2,20.00\n1,10.04\n";
const BOUNDARY_RHS: &str = "id,score\n2,20.00\n1,10.05\n";
const OUTSIDE_RHS: &str = "id,score\n2,20.00\n1,10.06\n";
const FIXED_LEN: usize = 25;
const REVIEW_MTIME: i64 = 1_700_000_000;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Temporary directory under `std::env::temp_dir()`, removed on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-t09-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(path, bytes).expect("write file");
}

fn write_file_with_mtime(path: &Path, bytes: &[u8], seconds: u64) {
    write_file(path, bytes);
    let file = std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open file for mtime");
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
        .expect("set mtime");
    drop(file);
}

#[cfg(all(feature = "directory", windows))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(all(feature = "directory", not(windows)))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    let file = std::fs::File::open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

/// Set every real directory under and including `root` to a fixed mtime so
/// NTFS lazy directory timestamp updates cannot make directory snapshots drift
/// for fixture-creation reasons.
#[cfg(feature = "directory")]
fn stabilize_directory_mtimes(root: &Path) {
    fn walk(dir: &Path) {
        if let Ok(items) = std::fs::read_dir(dir) {
            for item in items.flatten() {
                let Ok(file_type) = item.file_type() else {
                    continue;
                };
                if file_type.is_dir() && !file_type.is_symlink() {
                    let child = item.path();
                    walk(&child);
                    let _ = set_directory_mtime(&child, 1_700_000_000);
                }
            }
        }
    }
    walk(root);
    let _ = set_directory_mtime(root, 1_700_000_000);
}

// ---------------------------------------------------------------------------
// Shared request / assertion helpers
// ---------------------------------------------------------------------------

fn csv_review_rules() -> CsvRules {
    CsvRules {
        key: "id".to_owned(),
        key_type: CsvKeyType::Text,
        order: CsvRowOrder::Unordered,
        column: "score".to_owned(),
        value_type: CsvColumnType::Decimal,
        absolute_tolerance: Some("0.05".to_owned()),
        duplicate_keys: DuplicateKeyPolicy::Ambiguous,
        ..CsvRules::default()
    }
}

fn text_request(id: &str, left: &str, right: &str, rules: TextRules) -> SdkRequest {
    let mut request = CompareRequest::new(
        id,
        format!("{id}.txt"),
        CompareMode::Semantic,
        SourceInput::new("left/demo.txt"),
        SourceInput::new("right/demo.txt"),
    )
    .with_text_rules(rules);
    request.profile = ProfileRef::new("text/review", "rev-7");
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

fn csv_request(id: &str, lhs: &str, rhs: &str) -> SdkRequest {
    let mut request = CompareRequest::new(
        id,
        format!("{id}.csv"),
        CompareMode::Semantic,
        SourceInput::new("left/review.csv"),
        SourceInput::new("right/review.csv"),
    )
    .with_csv_rules(csv_review_rules());
    request.profile = ProfileRef::new("csv-score", "1");
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(lhs),
            right: ByteInput::utf8(rhs),
        },
    }
}

fn expect_pair(resp: &CompareResponse) -> &CompareResult {
    match &resp.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!(
            "expected Pair outcome for {:?}, got {other:?}",
            resp.request_id
        ),
    }
}

fn expect_error(resp: &CompareResponse) -> &SdkError {
    match &resp.outcome {
        CompareOutcome::Error { error } => error,
        other => panic!(
            "expected Error outcome for {:?}, got {other:?}",
            resp.request_id
        ),
    }
}

fn expected_status_for_result(result: &CompareResult) -> ResponseStatus {
    match result.state {
        RunState::Completed => match result.coverage.state {
            CoverageState::Partial => ResponseStatus::Partial,
            _ => ResponseStatus::Completed,
        },
        RunState::Failed => ResponseStatus::Failed,
        RunState::Cancelled => ResponseStatus::Cancelled,
        RunState::Stale => ResponseStatus::Stale,
        RunState::Running => panic!("result must not remain Running"),
    }
}

fn assert_response_invariants(resp: &CompareResponse) {
    assert_eq!(resp.schema_version, SCHEMA_VERSION);
    assert!(
        resp.read_only,
        "SDK compare response read_only must be true"
    );
    assert!(
        !resp.applicable,
        "SDK compare response applicable must always be false"
    );
    match &resp.outcome {
        CompareOutcome::Pair { result } => {
            assert_eq!(
                result.validate(),
                Ok(()),
                "pair result must validate: {result:?}"
            );
            assert!(!result.applicable);
            assert_eq!(resp.status, expected_status_for_result(result));
            assert_eq!(Some(result.request_id.clone()), resp.request_id);
        }
        CompareOutcome::Error { error } => {
            assert_eq!(resp.status, ResponseStatus::Failed);
            assert!(!error.message.is_empty(), "error message must not be empty");
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { report } => {
            // Directory status mapping is checked in directory-specific tests.
            let _ = report;
        }
        _ => unreachable!("unexpected CompareOutcome variant"),
    }
}

// ---------------------------------------------------------------------------
// V09 mixed batch
// ---------------------------------------------------------------------------

#[test]
fn v09_mixed_batch_four_real_requests() {
    let dir = TempDir::new("mixed-batch");
    let existing = dir.path().join("left-valid.txt");
    write_file(&existing, b"alpha\n");

    let text = text_request(
        "mixed-1-text",
        "Alpha\nbeta\n",
        "alpha\nbeta\n",
        TextRules {
            ignore_case: true,
            ..TextRules::default()
        },
    );
    let csv = csv_request("mixed-2-csv", WITHIN_LHS, BOUNDARY_RHS);

    // Unsupported explicit format, otherwise structurally valid.
    let mut unsupported = text_request("mixed-3-unsupported", "a\n", "b\n", TextRules::default());
    unsupported.format = Some("yaml".to_owned());

    // Real missing file on the right side.
    let missing = dir.path().join("right-genuinely-missing.txt");
    assert!(!missing.exists());
    let mut read_failure = CompareRequest::new(
        "mixed-4-read-failure",
        "missing.txt",
        CompareMode::Semantic,
        SourceInput::new("left/valid.txt"),
        SourceInput::new("right/missing.txt"),
    );
    read_failure.profile = ProfileRef::new("text/review", "rev-7");
    let read_failure_req = SdkRequest {
        format: None,
        request: read_failure,
        input: CompareInput::Files {
            left_path: existing.to_string_lossy().into_owned(),
            right_path: missing.to_string_lossy().into_owned(),
        },
    };

    let requests = vec![
        text.clone(),
        csv.clone(),
        unsupported.clone(),
        read_failure_req.clone(),
    ];
    let response = batch(&requests);

    assert_eq!(response.schema_version, SCHEMA_VERSION);
    assert_eq!(response.total, 4);
    assert_eq!(response.responses.len(), 4);
    assert!(
        response.errors.is_empty(),
        "batch errors: {:?}",
        response.errors
    );
    assert_eq!(response.succeeded, 2, "text + csv succeeded: {response:?}");
    assert_eq!(
        response.failed, 2,
        "unsupported + read failure failed: {response:?}"
    );

    let expected_ids = [
        "mixed-1-text",
        "mixed-2-csv",
        "mixed-3-unsupported",
        "mixed-4-read-failure",
    ];
    let expected_statuses = [
        ResponseStatus::Completed,
        ResponseStatus::Completed,
        ResponseStatus::Failed,
        ResponseStatus::Failed,
    ];
    for (index, expected_id) in expected_ids.iter().enumerate() {
        let item = &response.responses[index];
        assert_eq!(item.request_id.as_deref(), Some(*expected_id));
        assert_eq!(item.status, expected_statuses[index], "item {index}");
        assert_response_invariants(item);
    }

    // (1) text result: ignore_case makes the two sides semantically equivalent.
    let text_item = &response.responses[0];
    assert_eq!(text_item.format.as_deref(), Some("text"));
    let text_result = expect_pair(text_item);
    assert_eq!(text_result.request_id, "mixed-1-text");
    assert_eq!(text_result.state, RunState::Completed);
    assert_eq!(text_result.profile_id, "text/review");
    assert_eq!(text_result.rule_revision, "rev-7");
    assert_eq!(text_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(text_result.bytes.basis, Basis::Bytewise);
    assert_eq!(text_result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(text_result.semantic.basis, Basis::TextRules);
    assert!(!text_result.changes.is_empty());
    assert!(text_result
        .changes
        .iter()
        .all(|change| change.importance == Importance::Minor));
    assert!(!text_result.applicable);

    // (2) CSV result: boundary tolerance sample is equivalent with minor change.
    let csv_item = &response.responses[1];
    assert_eq!(csv_item.format.as_deref(), Some("csv"));
    let csv_result = expect_pair(csv_item);
    assert_eq!(csv_result.state, RunState::Completed);
    assert_eq!(csv_result.profile_id, "csv-score");
    assert_eq!(csv_result.rule_revision, "1");
    assert_eq!(csv_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(csv_result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(csv_result.semantic.basis, Basis::CsvCells);
    assert_eq!(csv_result.changes.len(), 1);
    let change = &csv_result.changes[0];
    assert_eq!(change.row_key.as_deref(), Some("1"));
    assert_eq!(change.column.as_deref(), Some("score"));
    assert_eq!(change.importance, Importance::Minor);
    assert_eq!(
        change.left.as_ref().map(|l| l.span),
        Some(ByteSpan::new(11, 16))
    );
    assert_eq!(
        change.right.as_ref().map(|r| r.span),
        Some(ByteSpan::new(19, 24))
    );
    assert_eq!(change.left_record, Some(1));
    assert_eq!(change.right_record, Some(2));

    // (3) unsupported format is a structured error, request_id preserved.
    let unsupported_item = &response.responses[2];
    let error = expect_error(unsupported_item);
    assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
    assert_eq!(error.format.as_deref(), Some("yaml"));

    // (4) real read failure is a structured error with side and path.
    let failure_item = &response.responses[3];
    let error = expect_error(failure_item);
    assert_eq!(error.code, SdkErrorCode::ReadError);
    assert_eq!(error.side, Some(Side::Right));
    assert_eq!(
        error.path.as_deref(),
        Some(missing.to_string_lossy().as_ref())
    );
    assert!(!error.message.is_empty());

    // JSON serialization preserves one-to-one order and fields.
    let wire: Value = serde_json::to_value(&response).expect("batch response serializes");
    let wire_items = wire["responses"].as_array().expect("responses array");
    assert_eq!(wire_items.len(), 4);
    for (index, expected_id) in expected_ids.iter().enumerate() {
        assert_eq!(wire_items[index]["request_id"], json!(expected_id));
    }
    assert_eq!(wire["total"], json!(4));
    assert_eq!(wire["succeeded"], json!(2));
    assert_eq!(wire["failed"], json!(2));
    assert_eq!(wire_items[2]["outcome"]["kind"], json!("error"));
    assert_eq!(
        wire_items[2]["outcome"]["error"]["code"],
        json!("unsupported_format")
    );
    assert_eq!(wire_items[3]["outcome"]["kind"], json!("error"));
    assert_eq!(
        wire_items[3]["outcome"]["error"]["code"],
        json!("read_error")
    );
    assert_eq!(wire_items[3]["outcome"]["error"]["side"], json!("right"));
}

// ---------------------------------------------------------------------------
// CSV tolerance boundaries and exact locations
// ---------------------------------------------------------------------------

#[test]
fn csv_tolerance_three_samples_spans_records_importance() {
    assert_eq!(WITHIN_LHS.len(), FIXED_LEN);
    assert_eq!(WITHIN_RHS.len(), FIXED_LEN);
    assert_eq!(BOUNDARY_RHS.len(), FIXED_LEN);
    assert_eq!(OUTSIDE_RHS.len(), FIXED_LEN);

    let samples = [
        (
            "within",
            WITHIN_RHS,
            SemanticVerdict::Equivalent,
            Importance::Minor,
            "10.04",
        ),
        (
            "boundary",
            BOUNDARY_RHS,
            SemanticVerdict::Equivalent,
            Importance::Minor,
            "10.05",
        ),
        (
            "outside",
            OUTSIDE_RHS,
            SemanticVerdict::Different,
            Importance::Major,
            "10.06",
        ),
    ];

    let requests: Vec<SdkRequest> = samples
        .iter()
        .map(|(id, rhs, _, _, _)| csv_request(id, WITHIN_LHS, rhs))
        .collect();
    let response = batch(&requests);
    assert_eq!(response.total, 3);
    assert_eq!(response.succeeded, 3);
    assert_eq!(response.failed, 0);
    assert!(
        response.errors.is_empty(),
        "batch errors: {:?}",
        response.errors
    );

    for (index, (id, rhs, expected_verdict, expected_importance, expected_right)) in
        samples.iter().enumerate()
    {
        let item = &response.responses[index];
        assert_response_invariants(item);
        assert_eq!(item.request_id.as_deref(), Some(*id));
        assert_eq!(item.format.as_deref(), Some("csv"));
        assert_eq!(item.status, ResponseStatus::Completed);
        let result = expect_pair(item);
        assert_eq!(result.validate(), Ok(()));
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.scope, format!("{id}.csv"));
        assert_eq!(result.mode, CompareMode::Semantic);
        assert_eq!(result.profile_id, "csv-score");
        assert_eq!(result.rule_revision, "1");
        assert_eq!(result.adapter_version.as_deref(), Some("csv-table/1"));
        assert!(result.semantic_adapter_invoked);
        assert_eq!(result.bytes.basis, Basis::Bytewise);
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result.bytes.coverage, CoverageState::Complete);
        assert_eq!(result.semantic.basis, Basis::CsvCells);
        assert_eq!(result.semantic.verdict, *expected_verdict);
        assert_eq!(result.semantic.coverage, CoverageState::Complete);
        assert_eq!(result.coverage.state, CoverageState::Complete);
        assert_eq!(result.coverage.reason, None);
        assert_eq!(result.left.size_bytes, Some(FIXED_LEN as u64));
        assert_eq!(result.right.size_bytes, Some(FIXED_LEN as u64));
        assert_eq!(result.changes.len(), 1, "exactly one located cell change");
        assert_eq!(result.total_changes, Some(1));
        assert!(!result.changes_truncated);
        assert!(!result.has_more);
        assert!(result.errors.is_empty());
        assert!(!result.applicable);

        let change = &result.changes[0];
        assert_eq!(change.kind, ChangeKind::Changed);
        assert_eq!(change.importance, *expected_importance);
        assert_eq!(change.row_key.as_deref(), Some("1"));
        assert_eq!(change.column.as_deref(), Some("score"));
        assert_eq!(change.left_value.as_deref(), Some("10.00"));
        assert_eq!(change.right_value.as_deref(), Some(*expected_right));
        assert_eq!(change.left_record, Some(1));
        assert_eq!(change.right_record, Some(2));
        assert_eq!(
            change.left.as_ref().map(|l| l.span),
            Some(ByteSpan::new(11, 16))
        );
        assert_eq!(
            change.right.as_ref().map(|r| r.span),
            Some(ByteSpan::new(19, 24))
        );
        let left_loc = change.left.as_ref().expect("left location");
        let right_loc = change.right.as_ref().expect("right location");
        assert_eq!(left_loc.line, None);
        assert_eq!(right_loc.line, None);
        assert_eq!(&WITHIN_LHS[11..16], "10.00");
        assert_eq!(&rhs[19..24], *expected_right);
    }
}

// ---------------------------------------------------------------------------
// SDK vs direct kernel equality
// ---------------------------------------------------------------------------

struct NeverCancel;

impl diff_sdk::Cancel for NeverCancel {
    fn is_cancelled(&self) -> bool {
        false
    }
}

fn assert_sdk_matches_direct(request: &SdkRequest, left_bytes: &[u8], right_bytes: &[u8]) {
    let sdk_response = compare(request);
    assert_response_invariants(&sdk_response);
    assert_eq!(sdk_response.status, ResponseStatus::Completed);
    let sdk_result = expect_pair(&sdk_response);

    let cancel = NeverCancel;
    let direct = diff_sdk::compare_pair(
        &request.request,
        diff_sdk::CompareInputs {
            left: left_bytes,
            right: right_bytes,
        },
        &cancel as &dyn diff_sdk::Cancel,
    );
    assert_eq!(direct.validate(), Ok(()));
    assert_eq!(
        sdk_result, &direct,
        "SDK pair result equals direct compare_pair"
    );
    let sdk_json = serde_json::to_string(sdk_result).expect("SDK result JSON");
    let direct_json = serde_json::to_string(&direct).expect("direct result JSON");
    assert_eq!(sdk_json, direct_json, "serialized JSON must be identical");
    assert_eq!(
        serde_json::to_value(sdk_result).unwrap(),
        serde_json::to_value(&direct).unwrap()
    );
}

#[test]
fn sdk_matches_direct_kernel_text_csv_bytes_exact_quick() {
    // Text semantic with rules.
    let text_req = text_request(
        "eq-text",
        "Alpha\n beta \n",
        "alpha\nbeta\n",
        TextRules {
            ignore_case: true,
            ignore_trailing_whitespace: true,
            ..TextRules::default()
        },
    );
    assert_sdk_matches_direct(&text_req, b"Alpha\n beta \n", b"alpha\nbeta\n");

    // CSV 0.05 boundary.
    let csv_req = csv_request("eq-csv", WITHIN_LHS, BOUNDARY_RHS);
    assert_sdk_matches_direct(&csv_req, WITHIN_LHS.as_bytes(), BOUNDARY_RHS.as_bytes());
    let csv_response = compare(&csv_req);
    let csv_result = expect_pair(&csv_response);
    assert_eq!(csv_result.semantic.verdict, SemanticVerdict::Equivalent);
    let change = &csv_result.changes[0];
    assert_eq!(
        change.left.as_ref().map(|l| l.span),
        Some(ByteSpan::new(11, 16))
    );
    assert_eq!(
        change.right.as_ref().map(|r| r.span),
        Some(ByteSpan::new(19, 24))
    );
    assert_eq!(change.importance, Importance::Minor);

    // Bytes (exact mode, explicit format).
    let mut bytes_req = SdkRequest {
        format: Some("bytes".to_owned()),
        request: CompareRequest::new(
            "eq-bytes",
            "eq-bytes.bin",
            CompareMode::Exact,
            SourceInput::new("left.bin"),
            SourceInput::new("right.bin"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8("alpha\nbeta\n"),
            right: ByteInput::utf8("alpha\ngamma\n"),
        },
    };
    bytes_req.request.profile = ProfileRef::new("bytes/exact", "1");
    assert_sdk_matches_direct(&bytes_req, b"alpha\nbeta\n", b"alpha\ngamma\n");
    let bytes_response = compare(&bytes_req);
    let bytes_result = expect_pair(&bytes_response);
    assert_eq!(bytes_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(bytes_result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(bytes_result.semantic.basis, Basis::None);

    // Exact same bytes.
    let same_req = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "eq-exact-same",
            "same.bin",
            CompareMode::Exact,
            SourceInput::new("left.bin"),
            SourceInput::new("right.bin"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::hex("00ff10"),
            right: ByteInput::hex("00FF10"),
        },
    };
    assert_sdk_matches_direct(&same_req, &[0x00, 0xff, 0x10], &[0x00, 0xff, 0x10]);
    let same_response = compare(&same_req);
    let same_result = expect_pair(&same_response);
    assert_eq!(same_result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(same_result.semantic.verdict, SemanticVerdict::Unknown);

    // Quick metadata match and mismatch.
    for (id, left_meta, right_meta) in [
        ("eq-quick-match", (5u64, 100i64), (5u64, 100i64)),
        ("eq-quick-diff", (5u64, 100i64), (6u64, 101i64)),
    ] {
        let mut request = CompareRequest::new(
            id,
            format!("{id}.bin"),
            CompareMode::Quick,
            SourceInput::new("left.bin").with_metadata(left_meta.0, Some(left_meta.1)),
            SourceInput::new("right.bin").with_metadata(right_meta.0, Some(right_meta.1)),
        );
        request.profile = ProfileRef::new("bytes/quick", "1");
        let req = SdkRequest {
            format: None,
            request,
            input: CompareInput::Inline {
                left: ByteInput::utf8("aaaaa"),
                right: ByteInput::utf8("bbbbb"),
            },
        };
        assert_sdk_matches_direct(&req, b"aaaaa", b"bbbbb");
        let quick_response = compare(&req);
        let result = expect_pair(&quick_response);
        assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
        assert_eq!(result.bytes.basis, Basis::Metadata);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    }
}

// ---------------------------------------------------------------------------
// Empty inputs and empty batch
// ---------------------------------------------------------------------------

#[test]
fn empty_inputs_and_identical_text_are_completed_without_changes() {
    // Both sides empty inline bytes, semantic text.
    let empty = text_request("empty-text", "", "", TextRules::default());
    let response = compare(&empty);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(response.format.as_deref(), Some("text"));
    let result = expect_pair(&response);
    assert_eq!(result.validate(), Ok(()));
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.semantic.basis, Basis::TextRules);
    assert_eq!(result.semantic.coverage, CoverageState::Complete);
    assert!(result.changes.is_empty(), "no changes on empty inputs");
    assert_eq!(result.total_changes, Some(0));
    assert!(!result.changes_truncated);
    assert!(!result.has_more);
    assert!(result.errors.is_empty());
    assert!(!result.applicable);
    assert_eq!(result.left.size_bytes, Some(0));
    assert_eq!(result.right.size_bytes, Some(0));

    // Identical text.
    let identical = text_request(
        "identical-text",
        "alpha\nbeta\n",
        "alpha\nbeta\n",
        TextRules::default(),
    );
    let response = compare(&identical);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    let result = expect_pair(&response);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(0));

    // Exact same bytes via inline hex (including empty bytes).
    for (id, left, right, left_bytes, right_bytes) in [
        (
            "identical-bytes",
            "616263",
            "616263",
            &b"abc"[..],
            &b"abc"[..],
        ),
        ("empty-bytes", "", "", &b""[..], &b""[..]),
    ] {
        let req = SdkRequest {
            format: Some("bytes".to_owned()),
            request: CompareRequest::new(
                id,
                format!("{id}.bin"),
                CompareMode::Exact,
                SourceInput::new("left.bin"),
                SourceInput::new("right.bin"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::hex(left),
                right: ByteInput::hex(right),
            },
        };
        let response = compare(&req);
        assert_response_invariants(&response);
        assert_eq!(response.status, ResponseStatus::Completed);
        let result = expect_pair(&response);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.bytes.verdict, BytesVerdict::Same);
        assert_eq!(result.bytes.basis, Basis::Bytewise);
        assert!(result.changes.is_empty());
        assert_eq!(result.total_changes, Some(0));
        let direct = diff_sdk::compare_pair(
            &req.request,
            diff_sdk::CompareInputs {
                left: left_bytes,
                right: right_bytes,
            },
            &NeverCancel,
        );
        assert_eq!(result, &direct);
    }
}

#[test]
fn empty_batch_has_zero_counts() {
    let response = batch(&[]);
    assert_eq!(response.schema_version, SCHEMA_VERSION);
    assert!(response.batch_id.is_none());
    assert_eq!(response.total, 0);
    assert_eq!(response.succeeded, 0);
    assert_eq!(response.failed, 0);
    assert!(response.responses.is_empty());
    assert!(response.errors.is_empty());
    let value: Value = serde_json::to_value(&response).expect("empty batch serializes");
    assert_eq!(value["schema_version"], json!(SCHEMA_VERSION));
    assert_eq!(value["total"], json!(0));
    assert_eq!(value["succeeded"], json!(0));
    assert_eq!(value["failed"], json!(0));
    assert_eq!(value["responses"], json!([]));
    assert!(
        value.get("errors").is_none(),
        "empty batch omits errors: {value}"
    );
    assert!(
        value.get("batch_id").is_none(),
        "empty batch omits absent batch_id: {value}"
    );
}

// ---------------------------------------------------------------------------
// Duplicate request IDs
// ---------------------------------------------------------------------------

#[test]
fn duplicate_request_ids_all_duplicates_fail_unique_succeeds() {
    let requests = vec![
        text_request("dup", "a\n", "a\n", TextRules::default()),
        text_request(
            "unique-1",
            "alpha\nbeta\n",
            "alpha\nbeta\n",
            TextRules::default(),
        ),
        text_request("dup", "b\n", "b\n", TextRules::default()),
        csv_request("dup-2", WITHIN_LHS, WITHIN_RHS),
        text_request("dup", "c\n", "c\n", TextRules::default()),
        csv_request("dup-2", WITHIN_LHS, BOUNDARY_RHS),
    ];
    let response = batch(&requests);
    assert_eq!(response.total, 6);
    assert_eq!(response.responses.len(), 6);
    assert!(
        response.errors.is_empty(),
        "batch errors: {:?}",
        response.errors
    );
    assert_eq!(response.succeeded, 1);
    assert_eq!(response.failed, 5);

    // All duplicate occurrences (not just later ones) fail, order preserved.
    for index in [0usize, 2, 4] {
        let item = &response.responses[index];
        assert_response_invariants(item);
        assert_eq!(item.request_id.as_deref(), Some("dup"));
        assert_eq!(item.status, ResponseStatus::Failed);
        let error = expect_error(item);
        assert_eq!(error.code, SdkErrorCode::DuplicateRequestId);
        assert_eq!(error.field.as_deref(), Some("request_id"));
    }
    for index in [3usize, 5] {
        let item = &response.responses[index];
        assert_response_invariants(item);
        assert_eq!(item.request_id.as_deref(), Some("dup-2"));
        assert_eq!(item.status, ResponseStatus::Failed);
        let error = expect_error(item);
        assert_eq!(error.code, SdkErrorCode::DuplicateRequestId);
        assert_eq!(error.field.as_deref(), Some("request_id"));
    }

    // Unique item still executes normally.
    let unique = &response.responses[1];
    assert_response_invariants(unique);
    assert_eq!(unique.request_id.as_deref(), Some("unique-1"));
    assert_eq!(unique.status, ResponseStatus::Completed);
    let result = expect_pair(unique);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
}

// ---------------------------------------------------------------------------
// Invalid rules, encodings and request schemas
// ---------------------------------------------------------------------------

#[test]
fn invalid_text_regex_is_invalid_rule_in_pair_result() {
    let req = text_request(
        "bad-regex",
        "a\n",
        "b\n",
        TextRules {
            replacements: vec![RegexReplacement {
                pattern: "(".to_owned(),
                replacement: "x".to_owned(),
            }],
            ..TextRules::default()
        },
    );
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.request_id.as_deref(), Some("bad-regex"));
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.coverage.state, CoverageState::Partial);
    assert_eq!(result.coverage.reason, Some(GapReason::InvalidRule));
    assert!(result.changes.is_empty());
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::InvalidRule);
    assert!(!result.errors[0].message.is_empty());
    assert!(!result.applicable);
}

#[test]
fn csv_header_and_duplicate_key_errors_structured() {
    // Missing key column header.
    let missing_key = csv_request(
        "csv-missing-key",
        "name,score\nx,10.00\n",
        "name,score\nx,10.01\n",
    );
    let response = compare(&missing_key);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.coverage.reason, Some(GapReason::InvalidRule));
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::InvalidRule);

    // Empty headerless CSV: both empty -> invalid rule, bytes same retained.
    let empty_csv = csv_request("csv-empty", "", "");
    let response = compare(&empty_csv);
    assert_response_invariants(&response);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.errors[0].code, ErrorCode::InvalidRule);

    // Duplicate header name for required column -> InvalidRule with detail.
    let duplicate_header = csv_request(
        "csv-dup-header",
        "id,id,score\n1,2,10\n",
        "id,score\n1,10\n",
    );
    let response = compare(&duplicate_header);
    assert_response_invariants(&response);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::InvalidRule);
    assert!(
        result.errors[0].message.contains("id") && result.errors[0].message.contains("2 times"),
        "duplicate header detail: {}",
        result.errors[0].message
    );

    // Duplicate data key rows -> AmbiguousKey (refused, never first-first pairing).
    let duplicate_rows = csv_request(
        "csv-dup-rows",
        "id,score\n1,10.00\n1,11.00\n",
        "id,score\n1,10.01\n",
    );
    let response = compare(&duplicate_rows);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.coverage.reason, Some(GapReason::AmbiguousKey));
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::AmbiguousKey);
    assert!(result.errors[0].message.contains("key `1`"));
    assert!(result.changes.is_empty());
}

#[test]
fn invalid_utf8_hex_input_fallback_and_failure() {
    let mut req = text_request("utf8-fallback", "", "", TextRules::default());
    req.input = CompareInput::Inline {
        left: ByteInput::hex("ff"),
        right: ByteInput::hex("fe"),
    };
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Partial);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.fallback_reason, Some(FallbackReason::DecodeError));
    assert_eq!(result.coverage.state, CoverageState::Partial);
    assert_eq!(result.coverage.reason, Some(GapReason::DecodeError));
    assert!(
        !result.changes.is_empty(),
        "byte-layer evidence changes are retained on decode fallback"
    );
    assert!(result.errors.iter().any(|error| {
        error.code == ErrorCode::DecodeError
            && error.side == Some(Side::Left)
            && error.span == Some(ByteSpan::new(0, 1))
    }));
    assert!(!result.applicable);

    // Fallback disabled: Failed, semantic unknown, bytes evidence retained.
    let mut strict = req.clone();
    strict.request.request_id = "utf8-fallback-off".to_owned();
    strict.request.fallbacks = Fallbacks {
        allow_byte_fallback_on_decode_error: false,
    };
    let response = compare(&strict);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.fallback_reason, None);
    assert!(result
        .errors
        .iter()
        .any(|error| error.code == ErrorCode::DecodeError));
    assert!(result.changes.is_empty());

    // Same invalid UTF-8 on both sides is still never equivalent.
    let mut both = text_request("utf8-both", "", "", TextRules::default());
    both.input = CompareInput::Inline {
        left: ByteInput::hex("ff"),
        right: ByteInput::hex("ff"),
    };
    let response = compare(&both);
    assert_response_invariants(&response);
    let result = expect_pair(&response);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.fallback_reason, Some(FallbackReason::DecodeError));

    // Hex encoding ignores case; bytes decoded correctly.
    let mut hex_case = text_request("utf8-hex-case", "", "", TextRules::default());
    hex_case.input = CompareInput::Inline {
        left: ByteInput::hex("4142"),
        right: ByteInput::hex("4142"),
    };
    let response = compare(&hex_case);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    let result = expect_pair(&response);
    assert_eq!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
}

#[test]
fn invalid_hex_encoding_and_request_schema_are_invalid_request_errors() {
    // Invalid hex characters.
    let mut bad_hex = text_request("bad-hex-chars", "a", "a", TextRules::default());
    bad_hex.input = CompareInput::Inline {
        left: ByteInput::hex("zz"),
        right: ByteInput::hex("00"),
    };
    let response = compare(&bad_hex);
    assert_response_invariants(&response);
    assert_eq!(response.request_id.as_deref(), Some("bad-hex-chars"));
    assert_eq!(response.status, ResponseStatus::Failed);
    let error = expect_error(&response);
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
    assert!(!error.message.is_empty());

    // Odd-length hex.
    let mut odd_hex = text_request("odd-hex", "a", "a", TextRules::default());
    odd_hex.input = CompareInput::Inline {
        left: ByteInput::hex("abc"),
        right: ByteInput::hex("00"),
    };
    let response = compare(&odd_hex);
    assert_response_invariants(&response);
    let error = expect_error(&response);
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);

    // Unknown encoding name.
    let mut bad_encoding = text_request("bad-encoding", "a", "a", TextRules::default());
    bad_encoding.input = CompareInput::Inline {
        left: ByteInput {
            encoding: "base64".to_owned(),
            data: "YQ==".to_owned(),
        },
        right: ByteInput::hex("61"),
    };
    let response = compare(&bad_encoding);
    assert_response_invariants(&response);
    let error = expect_error(&response);
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
    assert!(!error.message.is_empty());

    // Old schema version is rejected, request_id preserved when available.
    let mut old_schema = text_request("old-schema", "a", "a", TextRules::default());
    old_schema.request.schema_version = "draft-1".to_owned();
    let response = compare(&old_schema);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Failed);
    assert_eq!(response.request_id.as_deref(), Some("old-schema"));
    let error = expect_error(&response);
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);

    // Empty scope fails request validation.
    let mut empty_scope = text_request("empty-scope", "a", "a", TextRules::default());
    empty_scope.request.scope = "  ".to_owned();
    let response = compare(&empty_scope);
    assert_response_invariants(&response);
    let error = expect_error(&response);
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);

    // Explicit format conflicting with CSV rules is invalid_request.
    let mut conflict = csv_request("format-conflict", WITHIN_LHS, WITHIN_RHS);
    conflict.format = Some("text".to_owned());
    let response = compare(&conflict);
    assert_response_invariants(&response);
    let error = expect_error(&response);
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
    assert_eq!(error.field.as_deref(), Some("format"));
    assert_eq!(error.format.as_deref(), Some("text"));
    assert_eq!(response.format.as_deref(), Some("text"));

    // Explicit unknown formats are UnsupportedFormat and echo the format.
    for format in ["toml", "ini", "yaml"] {
        let mut unknown =
            text_request(&format!("unknown-{format}"), "a", "b", TextRules::default());
        unknown.format = Some(format.to_owned());
        let response = compare(&unknown);
        assert_response_invariants(&response);
        assert_eq!(response.status, ResponseStatus::Failed);
        assert!(response.request_id.is_some());
        let error = expect_error(&response);
        assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
        assert_eq!(error.format.as_deref(), Some(format));
    }

    // Explicit text format with Semantic mode and no CSV rules is allowed.
    let mut explicit_text = text_request("explicit-text", "a\n", "a\n", TextRules::default());
    explicit_text.format = Some("text".to_owned());
    let response = compare(&explicit_text);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(response.format.as_deref(), Some("text"));
}

// ---------------------------------------------------------------------------
// Same length / same mtime / different content
// ---------------------------------------------------------------------------

#[test]
fn same_length_same_mtime_different_content_is_not_same() {
    // Inline: quick metadata check matches but content must never be "same".
    let mut quick = CompareRequest::new(
        "same-meta-inline-quick",
        "inline.bin",
        CompareMode::Quick,
        SourceInput::new("left.bin").with_metadata(4, Some(REVIEW_MTIME)),
        SourceInput::new("right.bin").with_metadata(4, Some(REVIEW_MTIME)),
    );
    quick.profile = ProfileRef::new("bytes/quick", "1");
    let quick = SdkRequest {
        format: Some("bytes".to_owned()),
        request: quick,
        input: CompareInput::Inline {
            left: ByteInput::utf8("aaaa"),
            right: ByteInput::utf8("bbbb"),
        },
    };
    let response = compare(&quick);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.bytes.basis, Basis::Metadata);
    assert_eq!(
        result.metadata.as_ref().map(|m| m.verdict),
        Some(diff_sdk::QuickVerdict::MetadataMatch)
    );

    // Inline exact: same length and mtime, different bytes -> bytes different.
    let mut inline_exact = CompareRequest::new(
        "same-meta-inline-exact",
        "inline.bin",
        CompareMode::Exact,
        SourceInput::new("left.bin").with_metadata(4, Some(REVIEW_MTIME)),
        SourceInput::new("right.bin").with_metadata(4, Some(REVIEW_MTIME)),
    );
    inline_exact.profile = ProfileRef::new("bytes/exact", "1");
    let inline_exact = SdkRequest {
        format: Some("bytes".to_owned()),
        request: inline_exact,
        input: CompareInput::Inline {
            left: ByteInput::utf8("aaaa"),
            right: ByteInput::utf8("bbbb"),
        },
    };
    let response = compare(&inline_exact);
    assert_response_invariants(&response);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_ne!(result.bytes.verdict, BytesVerdict::Same);

    // File input: real files with equal length and equal mtime, different bytes.
    let dir = TempDir::new("same-meta-files");
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    write_file_with_mtime(&left_path, b"aaaa", 1_700_000_000);
    write_file_with_mtime(&right_path, b"bbbb", 1_700_000_000);
    let left_meta = std::fs::metadata(&left_path).unwrap();
    let right_meta = std::fs::metadata(&right_path).unwrap();
    assert_eq!(left_meta.len(), right_meta.len());
    assert_eq!(
        left_meta
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        right_meta
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    );

    let mut file_request = CompareRequest::new(
        "same-meta-files",
        "files.bin",
        CompareMode::Exact,
        SourceInput::new("left/left.bin").with_metadata(4, Some(1_700_000_000)),
        SourceInput::new("right/right.bin").with_metadata(4, Some(1_700_000_000)),
    );
    file_request.profile = ProfileRef::new("bytes/exact", "1");
    let file_request = SdkRequest {
        format: Some("bytes".to_owned()),
        request: file_request,
        input: CompareInput::Files {
            left_path: left_path.to_string_lossy().into_owned(),
            right_path: right_path.to_string_lossy().into_owned(),
        },
    };
    let response = compare(&file_request);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_ne!(result.bytes.verdict, BytesVerdict::Same);
    assert_eq!(result.left.size_bytes, Some(4));
    assert_eq!(result.right.size_bytes, Some(4));
}

// ---------------------------------------------------------------------------
// Resource limits and explicit truncation
// ---------------------------------------------------------------------------

#[test]
fn limits_read_bytes_and_item_budget_fail_structured() {
    // read_bytes too small for the 11-byte input.
    let mut req = text_request(
        "limit-read-bytes",
        "1234567890\n",
        "1234567890\n",
        TextRules::default(),
    );
    req.request.limits = Limits {
        read_bytes: 4,
        ..Limits::default()
    };
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::LimitExceeded);
    assert_eq!(result.errors[0].limit, Some(LimitKind::ReadBytes));
    assert_eq!(result.errors[0].side, Some(Side::Left));
    assert!(result.changes.is_empty());
    assert_eq!(result.limits_applied.read_bytes, 4);

    // decode_item_bytes too small for a single line body.
    let mut req = text_request(
        "limit-decode-item",
        "12345\n",
        "12345\n",
        TextRules::default(),
    );
    req.request.limits = Limits {
        decode_item_bytes: 4,
        ..Limits::default()
    };
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Failed);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Failed);
    assert_eq!(result.errors[0].code, ErrorCode::LimitExceeded);
    assert_eq!(result.errors[0].limit, Some(LimitKind::DecodeItemBytes));
    assert_eq!(result.errors[0].side, Some(Side::Left));
}

#[test]
fn max_changes_and_return_bytes_truncate_explicitly() {
    let lhs = "id,score\n1,10.00\n2,20.00\n3,30.00\n";
    let rhs = "id,score\n1,10.60\n2,20.70\n3,30.80\n";

    // max_changes = 1 keeps verdict complete and records truncation flags.
    let mut max_one = csv_request("trunc-max-one", lhs, rhs);
    max_one.request.limits = Limits {
        max_changes: 1,
        ..Limits::default()
    };
    let response = compare(&max_one);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    let result = expect_pair(&response);
    assert_eq!(result.validate(), Ok(()));
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(result.coverage.state, CoverageState::Complete);
    assert_eq!(result.changes.len(), 1);
    assert_eq!(result.total_changes, Some(3));
    assert!(result.changes_truncated);
    assert!(result.has_more);
    assert_eq!(result.limits_applied.max_changes, 1);

    // max_changes = 0 returns no changes but still reports the total.
    let mut max_zero = csv_request("trunc-max-zero", lhs, rhs);
    max_zero.request.limits = Limits {
        max_changes: 0,
        ..Limits::default()
    };
    let response = compare(&max_zero);
    assert_response_invariants(&response);
    let result = expect_pair(&response);
    assert_eq!(result.state, RunState::Completed);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(3));
    assert!(result.changes_truncated);
    assert!(result.has_more);

    // return_bytes: each score change spans 5+5 = 10 bytes.
    for (budget, expected_len) in [(10u64, 1usize), (20, 2), (9, 0)] {
        let mut req = csv_request(&format!("trunc-return-{budget}"), lhs, rhs);
        req.request.limits = Limits {
            return_bytes: budget,
            ..Limits::default()
        };
        let response = compare(&req);
        assert_response_invariants(&response);
        assert_eq!(response.status, ResponseStatus::Completed);
        let result = expect_pair(&response);
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
        assert_eq!(result.changes.len(), expected_len, "budget {budget}");
        assert_eq!(result.total_changes, Some(3));
        assert!(result.changes_truncated, "budget {budget}");
        assert!(result.has_more, "budget {budget}");
        assert_eq!(result.limits_applied.return_bytes, budget);
    }
}

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

fn capability_format<'a>(caps: &'a Value, id: &str) -> &'a Value {
    caps["formats"]
        .as_array()
        .expect("formats array")
        .iter()
        .find(|format| format["id"] == json!(id))
        .unwrap_or_else(|| panic!("format {id} present in capabilities"))
}

fn capability_adapter<'a>(caps: &'a Value, id: &str) -> &'a Value {
    caps["adapters"]
        .as_array()
        .expect("adapters array")
        .iter()
        .find(|adapter| adapter["id"] == json!(id))
        .unwrap_or_else(|| panic!("adapter {id} present in capabilities"))
}

fn json_identifier_set(value: &Value, key: &str) -> Vec<String> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("expected array for {key}: {value}"))
        .iter()
        .map(|item| match item {
            Value::String(text) => text.clone(),
            Value::Object(_) => item[key]
                .as_str()
                .or_else(|| item["name"].as_str())
                .unwrap_or_else(|| panic!("identifier in {item}"))
                .to_owned(),
            other => panic!("unexpected item shape: {other}"),
        })
        .collect()
}

#[test]
fn capabilities_contract_is_deterministic_and_complete() {
    let caps = capabilities();
    let value = serde_json::to_value(&caps).expect("capabilities serialize");
    let again = serde_json::to_value(capabilities()).expect("capabilities serialize again");
    assert_eq!(value, again, "capabilities output must be deterministic");
    assert_eq!(
        serde_json::to_string(&caps).unwrap(),
        serde_json::to_string(&capabilities()).unwrap(),
        "serialized capabilities must be identical across calls"
    );

    assert_eq!(SDK_VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(SDK_VERSION, "0.1.0");
    assert_eq!(PROTOCOL_VERSION, "diff-sdk/1");
    assert_eq!(value["schema_version"], json!("diff-engine/1"));
    assert_eq!(value["sdk_version"], json!(SDK_VERSION));
    assert_eq!(value["protocol_version"], json!(PROTOCOL_VERSION));
    assert_eq!(value["read_only"], json!(true));
    assert_eq!(value["applicable_always_false"], json!(true));
    assert_eq!(value["write_back"], json!(false));

    let features = &value["features"];
    assert_eq!(features["batch"], json!(true));
    assert_eq!(features["inline_inputs"], json!(true));
    assert_eq!(features["file_inputs"], json!(true));
    assert_eq!(
        features["directory_inputs"],
        json!(cfg!(feature = "directory"))
    );
    assert_eq!(features["jsonl_events"], json!(true));
    assert_eq!(features["pagination"], json!(true));
    assert_eq!(features["cancellation"], json!(true));
    assert_eq!(features["job_release"], json!(true));
    assert_eq!(features["job_status"], json!(true));
    assert_eq!(features["persistence"], json!(false));
    assert_eq!(
        value["protocol_versions"],
        json!(["diff-sdk/1", "diff-sdk/2"])
    );
    assert_eq!(value["job_protocol_version"], json!("diff-sdk/2"));
    assert_eq!(value["jobs"]["protocol_version"], json!("diff-sdk/2"));
    assert_eq!(value["jobs"]["persistence"], json!(false));
    assert_eq!(value["jobs"]["pagination"], json!(true));
    assert_eq!(value["jobs"]["cancellation"], json!(true));
    assert_eq!(value["jobs"]["release"], json!(true));

    // Formats include all four documented ids.
    let format_ids = json_identifier_set(&value["formats"], "id");
    for expected in ["bytes", "text", "csv", "local_directory"] {
        assert!(
            format_ids.iter().any(|id| id == expected),
            "format {expected} listed: {format_ids:?}"
        );
    }
    for format in value["formats"].as_array().unwrap() {
        let id = format["id"].as_str().unwrap();
        assert!(
            !format["input_kinds"].as_array().unwrap().is_empty(),
            "{id} input_kinds"
        );
        assert!(
            !format["modes"].as_array().unwrap().is_empty(),
            "{id} modes"
        );
        assert!(
            !format["locating"].as_array().unwrap().is_empty(),
            "{id} locating"
        );
        assert!(
            format.get("available").and_then(Value::as_bool).is_some(),
            "{id} available"
        );
    }
    let text_fmt = capability_format(&value, "text");
    assert_eq!(
        text_fmt["rules"],
        json!(["text"]),
        "text format declares the text rule layer"
    );
    assert!(json_identifier_set(&text_fmt["adapters"], "id")
        .iter()
        .any(|id| id == "text-rules/1"));
    assert!(json_identifier_set(&text_fmt["modes"], "id")
        .iter()
        .any(|id| id == "semantic"));

    let csv_fmt = capability_format(&value, "csv");
    assert_eq!(csv_fmt["rules"], json!(["csv"]));
    assert!(json_identifier_set(&csv_fmt["adapters"], "id")
        .iter()
        .any(|id| id == "csv-table/1"));
    let csv_locating = json_identifier_set(&csv_fmt["locating"], "id");
    for expected in [
        "byte_span",
        "csv_row_key",
        "csv_column",
        "csv_record_number",
    ] {
        assert!(
            csv_locating.iter().any(|l| l == expected),
            "csv locating {expected}"
        );
    }

    let bytes_fmt = capability_format(&value, "bytes");
    assert_eq!(bytes_fmt["rules"], json!([]));
    assert!(json_identifier_set(&bytes_fmt["locating"], "id")
        .iter()
        .any(|id| id == "byte_span"));

    let dir_fmt = capability_format(&value, "local_directory");
    assert_eq!(dir_fmt["available"], json!(cfg!(feature = "directory")));
    let dir_rules = json_identifier_set(&dir_fmt["rules"], "id");
    assert!(dir_rules.iter().any(|r| r == "text"));
    assert!(dir_rules.iter().any(|r| r == "csv"));
    assert!(json_identifier_set(&dir_fmt["adapters"], "id")
        .iter()
        .any(|id| id == "dir-local/1"));
    let dir_locating = json_identifier_set(&dir_fmt["locating"], "id");
    for expected in ["relative_path", "per_file_result", "directory_snapshot"] {
        assert!(
            dir_locating.iter().any(|l| l == expected),
            "directory locating {expected}"
        );
    }
    if !cfg!(feature = "directory") {
        let reason = dir_fmt["unavailable_reason"]
            .as_str()
            .expect("unavailable_reason present when directory feature is off");
        assert!(
            reason.to_lowercase().contains("directory"),
            "reason mentions directory: {reason}"
        );
    }

    // Modes list all three comparison strengths.
    let mode_ids = json_identifier_set(&value["modes"], "id");
    for expected in ["quick", "exact", "semantic"] {
        assert!(
            mode_ids.iter().any(|m| m == expected),
            "mode {expected} listed: {mode_ids:?}"
        );
    }

    // Rules, limits, locating and adapters are non-empty and consistent.
    assert!(value["rules"].get("text").is_some(), "rules.text present");
    assert!(value["rules"].get("csv").is_some(), "rules.csv present");
    assert!(
        value["limits"]
            .as_object()
            .map(|o| !o.is_empty())
            .unwrap_or(false),
        "limits nonempty"
    );
    assert!(
        value["locating"]
            .as_object()
            .map(|o| !o.is_empty())
            .unwrap_or(false),
        "locating nonempty"
    );
    let adapter_ids = json_identifier_set(&value["adapters"], "id");
    for expected in ["text-rules/1", "csv-table/1", "dir-local/1"] {
        assert!(
            adapter_ids.iter().any(|id| id == expected),
            "adapter {expected}"
        );
    }
    let dir_adapter = capability_adapter(&value, "dir-local/1");
    assert_eq!(dir_adapter["available"], json!(cfg!(feature = "directory")));
    if !cfg!(feature = "directory") {
        let reason = dir_adapter["unavailable_reason"]
            .as_str()
            .expect("dir-local unavailable reason");
        assert!(reason.to_lowercase().contains("directory"));
        let reasons = value["unavailable_reasons"]
            .as_object()
            .expect("unavailable_reasons map");
        assert!(
            reasons.contains_key("local_directory"),
            "unavailable_reasons local_directory"
        );
    } else {
        let reasons = value["unavailable_reasons"]
            .as_object()
            .expect("unavailable_reasons map");
        assert!(!reasons.contains_key("local_directory"));
    }

    // G2.2 capabilities are implemented: the deferred list is empty.
    let deferred: Vec<String> = value["deferred"]
        .as_array()
        .expect("deferred array")
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| panic!("deferred item not string: {item}"))
        })
        .collect();
    assert!(
        deferred.is_empty(),
        "deferred should be empty: {deferred:?}"
    );
}

// ---------------------------------------------------------------------------
// Directory feature tests
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
mod directory_tests {
    use super::*;
    use diff_sdk::compare_with_observer;
    use diff_sdk::scan::{
        AdapterKind, DirectoryEvent, DirectoryReport, DirectoryState, PairOutcome, PairReport,
    };
    use std::cell::Cell;

    fn directory_request(id: &str, left_root: &Path, right_root: &Path) -> SdkRequest {
        let mut request = CompareRequest::new(
            id,
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        )
        .with_text_rules(TextRules::default());
        request.profile = ProfileRef::new("text/review", "rev-7");
        SdkRequest {
            format: None,
            request,
            input: CompareInput::LocalDirectory {
                left_root: left_root.to_string_lossy().into_owned(),
                right_root: right_root.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        }
    }

    fn expect_directory(resp: &CompareResponse) -> &DirectoryReport {
        match &resp.outcome {
            CompareOutcome::Directory { report } => report,
            other => panic!("expected Directory outcome, got {other:?}"),
        }
    }

    fn entry<'a>(report: &'a DirectoryReport, rel: &str) -> &'a PairReport {
        report
            .entries
            .iter()
            .find(|entry| entry.rel == rel)
            .unwrap_or_else(|| panic!("missing directory entry {rel} in {:?}", report.entries))
    }

    #[test]
    fn directory_capabilities_are_available() {
        let caps = serde_json::to_value(capabilities()).expect("capabilities JSON");
        assert_eq!(caps["features"]["directory_inputs"], json!(true));
        let dir_fmt = capability_format(&caps, "local_directory");
        assert_eq!(dir_fmt["available"], json!(true));
        assert!(dir_fmt["unavailable_reason"].is_null());
        let adapter = capability_adapter(&caps, "dir-local/1");
        assert_eq!(adapter["available"], json!(true));
        let reasons = caps["unavailable_reasons"].as_object().unwrap();
        assert!(!reasons.contains_key("local_directory"));
    }

    #[test]
    fn directory_normal_run_reports_complete_and_read_only() {
        let dir = TempDir::new("dir-normal");
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        write_file(&left.join("same.txt"), b"same\n");
        write_file(&right.join("same.txt"), b"same\n");
        write_file(&left.join("differ.txt"), b"alpha\n");
        write_file(&right.join("differ.txt"), b"gamma\n");
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let req = directory_request("dir-complete", &left, &right);
        let response = compare(&req);
        assert_response_invariants(&response);
        assert_eq!(response.request_id.as_deref(), Some("dir-complete"));
        assert_eq!(response.format.as_deref(), Some("local_directory"));
        assert_eq!(response.status, ResponseStatus::Completed);
        let report = expect_directory(&response);
        assert_eq!(report.adapter_version, "dir-local/1");
        assert_eq!(report.state, DirectoryState::Complete);
        assert!(report.results_valid);
        assert!(report.read_only, "normal run leaves snapshots untouched");
        assert!(report.drift.is_none());
        assert!(report.request_errors.is_empty());
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.left_before, report.left_after);
        assert_eq!(report.right_before, report.right_after);
        assert_eq!(report.adapter_calls.text, 2);
        assert_eq!(report.adapter_calls.csv, 0);
        assert_eq!(report.adapter_calls.total, 2);
        assert_eq!(report.mode, CompareMode::Semantic);
        assert_eq!(report.profile_id, "text/review");
        assert_eq!(report.rule_revision, "rev-7");

        match &entry(report, "same.txt").outcome {
            PairOutcome::Compared {
                result, adapter, ..
            } => {
                assert_eq!(result.validate(), Ok(()));
                assert_eq!(result.bytes.verdict, BytesVerdict::Same);
                assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
                assert_eq!(adapter, &AdapterKind::Text);
            }
            other => panic!("expected Compared for same.txt, got {other:?}"),
        }
        match &entry(report, "differ.txt").outcome {
            PairOutcome::Compared { result, .. } => {
                assert_eq!(result.validate(), Ok(()));
                assert_eq!(result.bytes.verdict, BytesVerdict::Different);
                assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
                assert_eq!(result.semantic.basis, Basis::TextRules);
            }
            other => panic!("expected Compared for differ.txt, got {other:?}"),
        }
    }

    #[test]
    fn directory_partial_orphan_is_valid_read_only_partial() {
        let dir = TempDir::new("dir-partial");
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        write_file(&left.join("shared.txt"), b"same\n");
        write_file(&right.join("shared.txt"), b"same\n");
        write_file(&left.join("extra-left.txt"), b"orphan\n");
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let req = directory_request("dir-partial", &left, &right);
        let response = compare(&req);
        assert_response_invariants(&response);
        // AUD-031: a clean enumeration with no scan/read/type errors is Complete
        // even when files exist only on one side.
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some("local_directory"));
        let report = expect_directory(&response);
        assert_eq!(report.state, DirectoryState::Complete);
        assert!(report.results_valid);
        assert!(report.read_only);
        assert!(report.drift.is_none());
        assert_eq!(report.left_before, report.left_after);
        assert_eq!(report.right_before, report.right_after);
        assert_eq!(
            entry(report, "extra-left.txt").outcome,
            PairOutcome::LeftOnly { is_dir: false }
        );
        match &entry(report, "shared.txt").outcome {
            PairOutcome::Compared { result, .. } => {
                assert_eq!(result.validate(), Ok(()));
                assert_eq!(result.bytes.verdict, BytesVerdict::Same);
            }
            other => panic!("expected Compared for shared.txt, got {other:?}"),
        }
        // No absent-file deletion claim: LeftOnly is presence-only, never a delete.
        assert!(report
            .entries
            .iter()
            .all(|e| !matches!(e.outcome, PairOutcome::RightOnly { .. })));
        assert!(report.entries.iter().any(
            |e| e.rel == "extra-left.txt" && matches!(e.outcome, PairOutcome::LeftOnly { .. })
        ));

        // Genuine structural gap (file vs directory type conflict) still yields Partial.
        write_file(&left.join("conflict"), b"file-on-left\n");
        std::fs::create_dir_all(right.join("conflict")).expect("create conflict dir");
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);
        let conflict_resp = compare(&directory_request("dir-partial-conflict", &left, &right));
        assert_response_invariants(&conflict_resp);
        assert_eq!(conflict_resp.status, ResponseStatus::Partial);
        let conflict_report = expect_directory(&conflict_resp);
        assert_eq!(conflict_report.state, DirectoryState::Partial);
        assert!(conflict_report.results_valid);
    }

    #[test]
    fn directory_drift_via_observer_invalidates_every_outcome() {
        let dir = TempDir::new("dir-drift");
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        write_file(&left.join("a.txt"), b"alpha\n");
        write_file(&right.join("a.txt"), b"beta\n");
        write_file(&left.join("b.txt"), b"same\n");
        write_file(&right.join("b.txt"), b"same\n");
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let req = directory_request("dir-drift", &left, &right);
        let done = Cell::new(false);
        let right_a = right.join("a.txt");
        let observer = |event: DirectoryEvent| {
            if let DirectoryEvent::AfterPairCompared { rel } = &event {
                if rel == "a.txt" && !done.get() {
                    done.set(true);
                    std::fs::write(&right_a, b"drifted-beta-content\n").expect("drift write");
                }
            }
        };
        let response = compare_with_observer(&req, &observer);
        assert!(done.get(), "observer must have fired on paired file");
        assert_response_invariants(&response);
        assert_eq!(response.request_id.as_deref(), Some("dir-drift"));
        assert_eq!(response.status, ResponseStatus::Stale);
        assert!(response.read_only, "SDK operation stays read-only");
        assert!(!response.applicable);
        let report = expect_directory(&response);
        assert_eq!(report.state, DirectoryState::Stale);
        assert!(!report.results_valid);
        assert!(
            !report.read_only,
            "drifted snapshots invalidate report proof"
        );
        assert!(report.drift.is_some(), "drift detail recorded");
        assert!(!report.entries.is_empty());
        for pair in &report.entries {
            match &pair.outcome {
                PairOutcome::Stale { reason } => {
                    assert!(!reason.is_empty(), "stale reason for {}", pair.rel);
                }
                other => panic!(
                    "expected every non-stale outcome replaced by Stale for {}, got {other:?}",
                    pair.rel
                ),
            }
        }
        assert_ne!(report.right_before, report.right_after);
    }

    #[test]
    fn directory_missing_root_is_failed_with_scan_issues_and_no_orphans() {
        let dir = TempDir::new("dir-missing-root");
        let left = dir.path().join("left");
        let missing_root = dir.path().join("right-does-not-exist");
        write_file(&left.join("present.txt"), b"content\n");
        stabilize_directory_mtimes(&left);
        assert!(!missing_root.exists());

        let req = directory_request("dir-missing-root", &left, &missing_root);
        let response = compare(&req);
        assert_response_invariants(&response);
        assert_eq!(response.request_id.as_deref(), Some("dir-missing-root"));
        assert_eq!(response.status, ResponseStatus::Failed);
        let report = expect_directory(&response);
        assert_eq!(report.state, DirectoryState::Failed);
        assert!(!report.results_valid);
        assert!(!report.read_only);
        assert!(
            !report.scan_issues.is_empty(),
            "structured scan issues recorded"
        );
        assert!(
            report
                .scan_issues
                .iter()
                .any(|issue| issue.side == Side::Right && !issue.message.is_empty()),
            "right-side scan issue: {:?}",
            report.scan_issues
        );
        assert!(
            report.entries.iter().all(|e| !matches!(
                e.outcome,
                PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
            )),
            "missing root must never produce deletion/orphan claims: {:?}",
            report.entries
        );
    }

    #[test]
    fn directory_format_conflicts_are_invalid_request() {
        let dir = TempDir::new("dir-format-conflict");
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::create_dir_all(&right).unwrap();
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let mut req = directory_request("dir-conflict", &left, &right);
        req.format = Some("text".to_owned());
        let response = compare(&req);
        assert_response_invariants(&response);
        let error = expect_error(&response);
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert_eq!(error.field.as_deref(), Some("format"));
        assert_eq!(error.format.as_deref(), Some("text"));
        assert_eq!(response.format.as_deref(), Some("text"));

        let mut inline = text_request("inline-dir-format", "a\n", "a\n", TextRules::default());
        inline.format = Some("local_directory".to_owned());
        let response = compare(&inline);
        assert_response_invariants(&response);
        let error = expect_error(&response);
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert_eq!(error.field.as_deref(), Some("format"));
        assert_eq!(error.format.as_deref(), Some("local_directory"));
        assert_eq!(response.format.as_deref(), Some("local_directory"));
    }

    #[test]
    fn directory_same_length_same_mtime_different_content_not_same() {
        let dir = TempDir::new("dir-same-meta");
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        write_file_with_mtime(&left.join("a.txt"), b"aaaa", 1_700_000_000);
        write_file_with_mtime(&right.join("a.txt"), b"bbbb", 1_700_000_000);
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);
        let req = directory_request("dir-same-meta", &left, &right);
        let response = compare(&req);
        assert_response_invariants(&response);
        let report = expect_directory(&response);
        assert!(report.results_valid);
        assert!(report.read_only);
        match &entry(report, "a.txt").outcome {
            PairOutcome::Compared { result, .. } => {
                assert_eq!(result.validate(), Ok(()));
                assert_eq!(result.bytes.verdict, BytesVerdict::Different);
                assert_ne!(result.bytes.verdict, BytesVerdict::Same);
                assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
            }
            other => panic!("expected Compared for a.txt, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Directory feature disabled tests
// ---------------------------------------------------------------------------

#[cfg(not(feature = "directory"))]
mod directory_disabled_tests {
    use super::*;

    #[test]
    fn capabilities_report_directory_unavailable_with_reason() {
        let caps = serde_json::to_value(capabilities()).unwrap();
        assert_eq!(caps["features"]["directory_inputs"], json!(false));
        let dir_fmt = capability_format(&caps, "local_directory");
        assert_eq!(dir_fmt["available"], json!(false));
        let reason = dir_fmt["unavailable_reason"]
            .as_str()
            .expect("unavailable_reason set");
        assert!(
            reason.to_lowercase().contains("directory"),
            "reason: {reason}"
        );
        let adapter = capability_adapter(&caps, "dir-local/1");
        assert_eq!(adapter["available"], json!(false));
        assert!(adapter["unavailable_reason"]
            .as_str()
            .map(|r| r.to_lowercase().contains("directory"))
            .unwrap_or(false));
        let reasons = caps["unavailable_reasons"].as_object().unwrap();
        assert!(reasons
            .get("local_directory")
            .and_then(Value::as_str)
            .map(|r| r.to_lowercase().contains("directory"))
            .unwrap_or(false));
    }

    #[test]
    fn local_directory_request_returns_unsupported_format_error() {
        let mut request = CompareRequest::new(
            "dir-disabled",
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        )
        .with_text_rules(TextRules::default());
        request.profile = ProfileRef::new("text/review", "rev-7");
        let req = SdkRequest {
            format: None,
            request,
            input: CompareInput::LocalDirectory {
                left_root: "C:/nonexistent-left-dir".to_owned(),
                right_root: "C:/nonexistent-right-dir".to_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        };
        let response = compare(&req);
        assert_response_invariants(&response);
        assert_eq!(response.request_id.as_deref(), Some("dir-disabled"));
        assert_eq!(response.status, ResponseStatus::Failed);
        let error = expect_error(&response);
        assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
        assert!(
            error.message.to_lowercase().contains("directory"),
            "clear message about missing directory feature: {}",
            error.message
        );
    }
}

// ---------------------------------------------------------------------------
// Wire JSON / JSONL protocol helpers
// ---------------------------------------------------------------------------

mod wire_tests {
    use super::*;
    use diff_sdk::wire::{self, JsonlSession};

    fn request_json(req: &SdkRequest) -> Value {
        serde_json::to_value(req).expect("SdkRequest serializes to JSON")
    }

    #[test]
    fn wire_compare_json_valid_unknown_fields_and_old_schema() {
        let req = text_request(
            "wire-text",
            "alpha\nbeta\n",
            "alpha\ngamma\n",
            TextRules::default(),
        );
        let value = request_json(&req);

        let decoded = wire::compare_json(&value.to_string());
        assert!(decoded.framing_ok, "valid request JSON must frame cleanly");
        let direct = compare(&req);
        assert_eq!(decoded.value, direct);

        // Unknown fields at every level are ignored and do not change output.
        let mut unknown = value.clone();
        unknown["future_top_field"] = json!({"anything": [1, 2, 3]});
        unknown["request"]["future_request_field"] = json!(true);
        unknown["request"]["rules"]["future_rule_field"] = json!("ignored");
        unknown["input"]["future_input_field"] = json!(42);
        unknown["input"]["left"]["future_byte_input_field"] = json!({"x": "y"});
        let decoded_unknown = wire::compare_json(&unknown.to_string());
        assert!(decoded_unknown.framing_ok);
        assert_eq!(
            decoded_unknown.value, direct,
            "unknown fields must be ignored"
        );
        assert_eq!(
            serde_json::to_value(&decoded_unknown.value).unwrap(),
            serde_json::to_value(&direct).unwrap()
        );

        // Old schema version `draft-1` is parsed framing-valid but rejected as invalid_request.
        let mut old = value.clone();
        old["request"]["schema_version"] = json!("draft-1");
        let decoded_old = wire::compare_json(&old.to_string());
        assert!(
            decoded_old.framing_ok,
            "old schema is request-level invalid, not framing"
        );
        assert_eq!(decoded_old.value.request_id.as_deref(), Some("wire-text"));
        assert_eq!(decoded_old.value.status, ResponseStatus::Failed);
        let error = expect_error(&decoded_old.value);
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        let old_req: SdkRequest = serde_json::from_value(old).unwrap();
        assert_eq!(decoded_old.value, compare(&old_req));
        assert!(decoded_old.value.read_only);
        assert!(!decoded_old.value.applicable);
    }

    #[test]
    fn wire_compare_json_malformed_and_missing_fields() {
        // Malformed JSON -> InvalidJson, framing_ok false.
        for (label, text) in [
            ("malformed", "{not json"),
            ("empty", ""),
            ("whitespace", "   \n\t "),
        ] {
            let decoded = wire::compare_json(text);
            assert!(!decoded.framing_ok, "{label}: framing must be false");
            assert_eq!(decoded.value.status, ResponseStatus::Failed, "{label}");
            let error = expect_error(&decoded.value);
            assert_eq!(error.code, SdkErrorCode::InvalidJson, "{label}");
            assert!(!error.message.is_empty(), "{label}");
            assert_eq!(decoded.value.request_id, None, "{label}");
            assert_eq!(decoded.value.format, None, "{label}");
            assert!(decoded.value.read_only, "{label}");
            assert!(!decoded.value.applicable, "{label}");
        }

        // Missing / non-string required fields -> InvalidRequest, framing false.
        let valid = request_json(&text_request(
            "wire-missing",
            "alpha\n",
            "beta\n",
            TextRules::default(),
        ));

        let mut missing_scope = valid.clone();
        missing_scope["request"]
            .as_object_mut()
            .unwrap()
            .remove("scope");
        let decoded = wire::compare_json(&missing_scope.to_string());
        assert!(!decoded.framing_ok);
        let error = expect_error(&decoded.value);
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert_ne!(error.code, SdkErrorCode::InvalidJson);
        assert!(!error.message.is_empty());
        assert_eq!(decoded.value.status, ResponseStatus::Failed);

        let mut non_string_id = valid.clone();
        non_string_id["request"]["request_id"] = json!(123);
        let decoded = wire::compare_json(&non_string_id.to_string());
        assert!(!decoded.framing_ok);
        let error = expect_error(&decoded.value);
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);

        let mut missing_input = valid.clone();
        missing_input.as_object_mut().unwrap().remove("input");
        let decoded = wire::compare_json(&missing_input.to_string());
        assert!(!decoded.framing_ok);
        assert_eq!(
            expect_error(&decoded.value).code,
            SdkErrorCode::InvalidRequest
        );

        let mut wrong_type_data = valid.clone();
        wrong_type_data["input"]["left"]["data"] = json!(["not", "a", "string"]);
        let decoded = wire::compare_json(&wrong_type_data.to_string());
        assert!(!decoded.framing_ok);
        assert_eq!(
            expect_error(&decoded.value).code,
            SdkErrorCode::InvalidRequest
        );

        let decoded = wire::compare_json("{}");
        assert!(!decoded.framing_ok);
        assert_eq!(
            expect_error(&decoded.value).code,
            SdkErrorCode::InvalidRequest
        );

        let decoded = wire::compare_json("[]");
        assert!(!decoded.framing_ok);
        assert_eq!(
            expect_error(&decoded.value).code,
            SdkErrorCode::InvalidRequest
        );
    }

    #[test]
    fn wire_batch_json_matches_sdk_and_handles_errors() {
        let requests = [
            text_request("wb-text", "alpha\n", "beta\n", TextRules::default()),
            csv_request("wb-csv", WITHIN_LHS, OUTSIDE_RHS),
            text_request("wb-unsupported", "a\n", "b\n", TextRules::default()),
        ];
        let mut unsupported = requests[2].clone();
        unsupported.format = Some("yaml".to_owned());
        let requests = vec![requests[0].clone(), requests[1].clone(), unsupported];
        let request_values: Vec<Value> = requests.iter().map(request_json).collect();

        let envelope = json!({
            "schema_version": SCHEMA_VERSION,
            "batch_id": "wire-batch-1",
            "requests": request_values,
        });
        let decoded = wire::batch_json(&envelope.to_string());
        assert!(decoded.framing_ok, "valid batch framing");
        let direct = batch(&requests);
        assert_eq!(decoded.value.schema_version, SCHEMA_VERSION);
        assert_eq!(decoded.value.batch_id.as_deref(), Some("wire-batch-1"));
        assert_eq!(decoded.value.total, direct.total);
        assert_eq!(decoded.value.succeeded, direct.succeeded);
        assert_eq!(decoded.value.failed, direct.failed);
        assert_eq!(decoded.value.responses, direct.responses);
        assert!(decoded.value.errors.is_empty());
        assert_eq!(decoded.value.total, 3);
        assert_eq!(decoded.value.succeeded, 2);
        assert_eq!(decoded.value.failed, 1);
        assert_eq!(
            expect_error(&decoded.value.responses[2]).code,
            SdkErrorCode::UnsupportedFormat
        );

        // Duplicate IDs in a wire batch: all duplicates error, unique succeeds.
        let dup = [
            text_request("wb-dup", "a\n", "a\n", TextRules::default()),
            text_request("wb-unique", "b\n", "b\n", TextRules::default()),
            text_request("wb-dup", "c\n", "c\n", TextRules::default()),
        ];
        let dup_values: Vec<Value> = dup.iter().map(request_json).collect();
        let dup_envelope = json!({
            "schema_version": SCHEMA_VERSION,
            "requests": dup_values,
        });
        let decoded_dup = wire::batch_json(&dup_envelope.to_string());
        assert!(decoded_dup.framing_ok);
        assert_eq!(decoded_dup.value.total, 3);
        assert_eq!(decoded_dup.value.succeeded, 1);
        assert_eq!(decoded_dup.value.failed, 2);
        for index in [0usize, 2] {
            let error = expect_error(&decoded_dup.value.responses[index]);
            assert_eq!(error.code, SdkErrorCode::DuplicateRequestId);
            assert_eq!(error.field.as_deref(), Some("request_id"));
        }
        assert_eq!(
            decoded_dup.value.responses[1].status,
            ResponseStatus::Completed
        );

        // Malformed items preserve count/order and produce placeholder errors.
        let valid_single = request_json(&text_request(
            "wb-item-valid",
            "alpha\n",
            "beta\n",
            TextRules::default(),
        ));
        let raw_items = json!([
            valid_single,
            {"bad": true},
            42,
            {
                "format": "text",
                "request": {"schema_version": SCHEMA_VERSION},
                "input": {"kind": "inline"}
            }
        ]);
        let raw_envelope = json!({
            "schema_version": SCHEMA_VERSION,
            "batch_id": "wb-malformed",
            "requests": raw_items,
        });
        let decoded_items = wire::batch_json(&raw_envelope.to_string());
        assert!(
            decoded_items.framing_ok,
            "valid envelope with malformed items keeps framing"
        );
        assert_eq!(decoded_items.value.total, 4);
        assert_eq!(decoded_items.value.responses.len(), 4);
        assert_eq!(decoded_items.value.succeeded, 1);
        assert_eq!(decoded_items.value.failed, 3);
        let expected_first = compare(&text_request(
            "wb-item-valid",
            "alpha\n",
            "beta\n",
            TextRules::default(),
        ));
        assert_eq!(decoded_items.value.responses[0], expected_first);
        for response in &decoded_items.value.responses[1..] {
            assert_eq!(response.request_id, None);
            assert_eq!(response.status, ResponseStatus::Failed);
            assert_eq!(expect_error(response).code, SdkErrorCode::InvalidRequest);
            assert!(response.read_only);
            assert!(!response.applicable);
        }

        // Envelope-level failures: responses empty, one batch error, framing false.
        let bad_cases: Vec<(&str, String, SdkErrorCode)> = vec![
            (
                "malformed",
                "{not json".to_owned(),
                SdkErrorCode::InvalidJson,
            ),
            ("empty", String::new(), SdkErrorCode::InvalidJson),
            (
                "missing requests",
                json!({"schema_version": SCHEMA_VERSION, "batch_id": "b"}).to_string(),
                SdkErrorCode::InvalidRequest,
            ),
            (
                "old schema",
                json!({"schema_version": "draft-1", "requests": []}).to_string(),
                SdkErrorCode::InvalidRequest,
            ),
            (
                "requests not array",
                json!({"schema_version": SCHEMA_VERSION, "requests": {}}).to_string(),
                SdkErrorCode::InvalidRequest,
            ),
        ];
        for (label, text, expected_code) in bad_cases {
            let decoded = wire::batch_json(&text);
            assert!(!decoded.framing_ok, "{label}: framing must be false");
            assert_eq!(decoded.value.schema_version, SCHEMA_VERSION, "{label}");
            assert_eq!(decoded.value.total, 0, "{label}");
            assert_eq!(decoded.value.succeeded, 0, "{label}");
            assert_eq!(decoded.value.failed, 0, "{label}");
            assert!(decoded.value.responses.is_empty(), "{label}");
            assert_eq!(decoded.value.errors.len(), 1, "{label}");
            assert_eq!(decoded.value.errors[0].code, expected_code, "{label}");
            assert!(!decoded.value.errors[0].message.is_empty(), "{label}");
        }
    }

    #[test]
    fn wire_jsonl_session_events_lifecycle_assemble_and_duplicates() {
        let req_text = text_request(
            "jl-text",
            "alpha\nbeta\n",
            "alpha\ngamma\n",
            TextRules::default(),
        );
        let req_csv = csv_request("jl-csv", WITHIN_LHS, WITHIN_BOUNDARY_ALIAS);
        let mut req_unsupported =
            text_request("jl-unsupported", "a\n", "b\n", TextRules::default());
        req_unsupported.format = Some("yaml".to_owned());

        let mut session = JsonlSession::new();
        let mut raw_event_lines: Vec<String> = Vec::new();
        let mut expected_responses: Vec<CompareResponse> = Vec::new();

        for req in [&req_text, &req_csv, &req_unsupported] {
            let line = serde_json::to_string(req).unwrap();
            let outcome = session.process_line(&line);
            assert!(outcome.framing_ok);
            assert_eq!(outcome.events.len(), 3, "started/item/finished");
            let events: Vec<Value> = outcome
                .events
                .iter()
                .map(|event| serde_json::to_value(event).expect("event serializes"))
                .collect();
            let (started, item, finished) = (&events[0], &events[1], &events[2]);
            let direct = compare(req);
            assert_eq!(direct.request_id, Some(req.request.request_id.clone()));
            assert_eq!(started["event"], json!("started"));
            assert_eq!(started["schema_version"], json!(SCHEMA_VERSION));
            assert_eq!(started["request_id"], json!(req.request.request_id));
            assert_eq!(
                started["format"],
                serde_json::to_value(&direct.format).unwrap()
            );
            assert_eq!(item["event"], json!("item"));
            assert_eq!(item["schema_version"], json!(SCHEMA_VERSION));
            assert_eq!(item["request_id"], json!(req.request.request_id));
            assert_eq!(item["item_index"], json!(0));
            assert_eq!(item["response"], serde_json::to_value(&direct).unwrap());
            assert_eq!(finished["event"], json!("finished"));
            assert_eq!(finished["schema_version"], json!(SCHEMA_VERSION));
            assert_eq!(finished["request_id"], json!(req.request.request_id));
            assert_eq!(
                finished["status"],
                serde_json::to_value(direct.status).unwrap()
            );
            assert_eq!(finished["item_count"], json!(1));
            let expects_error = direct.status == ResponseStatus::Failed;
            assert_eq!(
                finished["error_count"],
                json!(if expects_error { 1 } else { 0 })
            );
            assert_eq!(finished["framing_ok"], json!(true));
            for event in &outcome.events {
                raw_event_lines.push(serde_json::to_string(event).expect("event line"));
            }
            expected_responses.push(direct);
        }

        // Blank lines are ignored with no events.
        let blank = session.process_line("   ");
        assert!(blank.events.is_empty());
        assert!(blank.framing_ok);

        // Malformed line: still three events with framing_ok=false, later lines processed.
        let malformed = session.process_line("{not json");
        assert!(!malformed.framing_ok);
        assert_eq!(malformed.events.len(), 3);
        let malformed_events: Vec<Value> = malformed
            .events
            .iter()
            .map(|event| serde_json::to_value(event).unwrap())
            .collect();
        assert_eq!(malformed_events[0]["event"], json!("started"));
        assert_eq!(malformed_events[0]["request_id"], Value::Null);
        assert_eq!(malformed_events[0]["format"], Value::Null);
        assert_eq!(malformed_events[1]["event"], json!("item"));
        assert_eq!(malformed_events[1]["response"]["status"], json!("failed"));
        assert_eq!(
            malformed_events[1]["response"]["outcome"]["kind"],
            json!("error")
        );
        assert_eq!(
            malformed_events[1]["response"]["outcome"]["error"]["code"],
            json!("invalid_json")
        );
        assert_eq!(malformed_events[1]["response"]["read_only"], json!(true));
        assert_eq!(malformed_events[1]["response"]["applicable"], json!(false));
        assert_eq!(malformed_events[2]["event"], json!("finished"));
        assert_eq!(malformed_events[2]["status"], json!("failed"));
        assert_eq!(malformed_events[2]["item_count"], json!(1));
        assert_eq!(malformed_events[2]["error_count"], json!(1));
        assert_eq!(malformed_events[2]["framing_ok"], json!(false));

        let req_after = text_request("jl-after", "same\n", "same\n", TextRules::default());
        let after = session.process_line(&serde_json::to_string(&req_after).unwrap());
        assert!(after.framing_ok);
        assert_eq!(after.events.len(), 3);
        let after_values: Vec<Value> = after
            .events
            .iter()
            .map(|event| serde_json::to_value(event).unwrap())
            .collect();
        assert_eq!(after_values[0]["request_id"], json!("jl-after"));
        assert_eq!(
            after_values[1]["response"],
            serde_json::to_value(compare(&req_after)).unwrap()
        );
        assert_eq!(after_values[2]["framing_ok"], json!(true));
        for event in &after.events {
            raw_event_lines.push(serde_json::to_string(event).expect("event line"));
        }
        expected_responses.push(compare(&req_after));

        // Reassembly equals direct compare() responses in order.
        let stream = format!("{}\n\n   \n", raw_event_lines.join("\n"));
        let reassembled = wire::reassemble_jsonl(&stream).expect("complete stream reassembles");
        assert_eq!(reassembled, expected_responses);

        // Truncated stream (missing finished line) -> IncompleteStream.
        let truncated = format!(
            "{}\n",
            raw_event_lines[..raw_event_lines.len() - 1].join("\n")
        );
        let err = wire::reassemble_jsonl(&truncated).expect_err("missing finished is incomplete");
        assert_eq!(err.code, SdkErrorCode::IncompleteStream);

        // Missing item line -> incomplete/invalid error.
        let mut without_item = raw_event_lines.clone();
        without_item.remove(1);
        let err = wire::reassemble_jsonl(&format!("{}\n", without_item.join("\n")))
            .expect_err("missing item must not reassemble");
        assert!(
            err.code == SdkErrorCode::IncompleteStream || err.code == SdkErrorCode::InvalidRequest,
            "unexpected code {:?}",
            err.code
        );

        // Invalid event JSON / unknown event type -> InvalidRequest.
        let err = wire::reassemble_jsonl("{broken}\n").expect_err("invalid event line");
        assert_eq!(err.code, SdkErrorCode::InvalidRequest);
        let err = wire::reassemble_jsonl(
            &json!({"event": "unknown_event", "schema_version": SCHEMA_VERSION}).to_string(),
        )
        .expect_err("unknown event type");
        assert!(
            err.code == SdkErrorCode::InvalidRequest || err.code == SdkErrorCode::IncompleteStream
        );

        // Duplicate request IDs in a JSONL stream: first runs, later occurrences error.
        let mut dup_session = JsonlSession::new();
        let dup_first = text_request("jl-dup", "alpha\n", "beta\n", TextRules::default());
        let dup_second = text_request("jl-dup", "alpha\n", "gamma\n", TextRules::default());
        let first = dup_session.process_line(&serde_json::to_string(&dup_first).unwrap());
        assert!(first.framing_ok);
        let first_item: Value = serde_json::to_value(&first.events[1]).unwrap();
        assert_eq!(
            first_item["response"],
            serde_json::to_value(compare(&dup_first)).unwrap()
        );
        let second = dup_session.process_line(&serde_json::to_string(&dup_second).unwrap());
        assert!(
            second.framing_ok,
            "valid framing even when stream duplicate rejected"
        );
        assert_eq!(second.events.len(), 3);
        let second_values: Vec<Value> = second
            .events
            .iter()
            .map(|event| serde_json::to_value(event).unwrap())
            .collect();
        assert_eq!(second_values[0]["request_id"], json!("jl-dup"));
        let dup_response = &second_values[1]["response"];
        assert_eq!(dup_response["request_id"], json!("jl-dup"));
        assert_eq!(dup_response["status"], json!("failed"));
        assert_eq!(dup_response["outcome"]["kind"], json!("error"));
        assert_eq!(
            dup_response["outcome"]["error"]["code"],
            json!("duplicate_request_id")
        );
        assert_eq!(
            dup_response["outcome"]["error"]["field"],
            json!("request_id")
        );
        assert_eq!(second_values[2]["framing_ok"], json!(true));
        assert_eq!(second_values[2]["error_count"], json!(1));
        // Standalone compare of the same request still succeeds (rule is per stream).
        assert_eq!(compare(&dup_second).status, ResponseStatus::Completed);

        // Reassembling the duplicate stream yields both responses in order.
        let mut dup_stream = String::new();
        for outcome in [&first, &second] {
            for event in &outcome.events {
                dup_stream.push_str(&serde_json::to_string(event).unwrap());
                dup_stream.push('\n');
            }
        }
        let reassembled_dup = wire::reassemble_jsonl(&dup_stream).expect("complete dup stream");
        assert_eq!(reassembled_dup.len(), 2);
        assert_eq!(reassembled_dup[0], compare(&dup_first));
        assert_eq!(reassembled_dup[1].status, ResponseStatus::Failed);
        assert_eq!(
            error_of_response(&reassembled_dup[1]).code,
            SdkErrorCode::DuplicateRequestId
        );
    }

    fn error_of_response(response: &CompareResponse) -> &SdkError {
        expect_error(response)
    }

    const WITHIN_BOUNDARY_ALIAS: &str = BOUNDARY_RHS;
}
