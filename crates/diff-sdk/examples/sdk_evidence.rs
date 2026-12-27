//! Evidence generator for the read-only DiffSpan SDK.
//!
//! Prints exactly one JSON document to stdout; diagnostics (if any) go to
//! stderr. Every assertion is computed from real SDK calls made in this run,
//! and each case includes the observed inputs and responses. Exits with code 1
//! after printing the document if any assertion failed.

use diff_sdk::{
    batch, capabilities, compare, ByteInput, ByteSpan, BytesVerdict, CompareInput, CompareMode,
    CompareOutcome, CompareRequest, CompareResponse, CompareResult, CoverageState, CsvRules,
    ErrorCode, GapReason, Importance, LimitKind, Limits, ProfileRef, ResponseStatus, RunState,
    SdkErrorCode, SdkRequest, SemanticVerdict, Side, SourceInput, TextRules, PROTOCOL_VERSION,
    SCHEMA_VERSION, SDK_VERSION,
};
use serde_json::{json, Value};
#[cfg(feature = "directory")]
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WITHIN_LHS: &str = "id,score\n1,10.00\n2,20.00\n";
const WITHIN_RHS: &str = "id,score\n2,20.00\n1,10.04\n";
const BOUNDARY_RHS: &str = "id,score\n2,20.00\n1,10.05\n";
const OUTSIDE_RHS: &str = "id,score\n2,20.00\n1,10.06\n";
const FIXED_LEN: usize = 25;
const REVIEW_MTIME: i64 = 1_700_000_000;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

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
            "diff-sdk-evidence-{label}-{}-{nonce}-{seq}",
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
        std::fs::create_dir_all(parent).expect("create parent");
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

#[cfg(feature = "directory")]
#[cfg(windows)]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(feature = "directory")]
#[cfg(not(windows))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    let file = std::fs::File::open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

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

fn csv_review_rules() -> CsvRules {
    CsvRules {
        key: "id".to_owned(),
        column: "score".to_owned(),
        absolute_tolerance: Some("0.05".to_owned()),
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

fn pair_result(response: &CompareResponse) -> Option<&CompareResult> {
    match &response.outcome {
        CompareOutcome::Pair { result } => Some(result),
        _ => None,
    }
}

fn error_of(response: &CompareResponse) -> Option<&diff_sdk::SdkError> {
    match &response.outcome {
        CompareOutcome::Error { error } => Some(error),
        _ => None,
    }
}

struct Evidence {
    checks: Vec<Value>,
    passed: usize,
    failed: usize,
}

impl Evidence {
    fn new() -> Self {
        Self {
            checks: Vec::new(),
            passed: 0,
            failed: 0,
        }
    }

    fn check(&mut self, name: &str, passed: bool, detail: impl Into<String>) {
        if passed {
            self.passed += 1;
        } else {
            self.failed += 1;
        }
        self.checks.push(json!({
            "name": name,
            "passed": passed,
            "detail": detail.into(),
        }));
    }
}

struct NeverCancel;

impl diff_sdk::Cancel for NeverCancel {
    fn is_cancelled(&self) -> bool {
        false
    }
}

fn pair_ok(response: &CompareResponse) -> bool {
    response.schema_version == SCHEMA_VERSION
        && response.read_only
        && !response.applicable
        && match &response.outcome {
            CompareOutcome::Pair { result } => result.validate().is_ok() && !result.applicable,
            _ => false,
        }
}

fn response_well_formed(response: &CompareResponse) -> bool {
    response.schema_version == SCHEMA_VERSION
        && response.read_only
        && !response.applicable
        && match &response.outcome {
            CompareOutcome::Pair { result } => result.validate().is_ok() && !result.applicable,
            CompareOutcome::Error { error } => !error.message.is_empty(),
            #[cfg(feature = "directory")]
            CompareOutcome::Directory { report } => !report.adapter_version.is_empty(),
            _ => false,
        }
}

// ---------------------------------------------------------------------------
// Case: V09 mixed batch (4 requests)
// ---------------------------------------------------------------------------

fn case_v09_mixed_batch(ev: &mut Evidence) -> Value {
    let dir = TempDir::new("v09");
    let existing = dir.path().join("left-valid.txt");
    write_file(&existing, b"alpha\nbeta\n");
    let missing = dir.path().join("right-missing.txt");
    assert!(!missing.exists());

    let text = text_request(
        "v09-text",
        "Alpha\nbeta\n",
        "alpha\nbeta\n",
        TextRules {
            ignore_case: true,
            ..TextRules::default()
        },
    );
    let csv = csv_request("v09-csv", WITHIN_LHS, BOUNDARY_RHS);
    let mut unsupported = text_request("v09-unsupported", "a\n", "b\n", TextRules::default());
    unsupported.format = Some("yaml".to_owned());
    let mut read_failure_request = CompareRequest::new(
        "v09-read-failure",
        "missing.txt",
        CompareMode::Semantic,
        SourceInput::new("left/valid.txt"),
        SourceInput::new("right/missing.txt"),
    );
    read_failure_request.profile = ProfileRef::new("text/review", "rev-7");
    let read_failure = SdkRequest {
        format: None,
        request: read_failure_request,
        input: CompareInput::Files {
            left_path: existing.to_string_lossy().into_owned(),
            right_path: missing.to_string_lossy().into_owned(),
        },
    };

    let requests = vec![text, csv, unsupported, read_failure];
    let observed = batch(&requests);
    let value = serde_json::to_value(&observed).expect("batch serializes");

    let ids: Vec<Option<&str>> = observed
        .responses
        .iter()
        .map(|r| r.request_id.as_deref())
        .collect();
    ev.check(
        "v09.batch_four_responses_one_to_one_order",
        observed.total == 4
            && observed.responses.len() == 4
            && ids
                == vec![
                    Some("v09-text"),
                    Some("v09-csv"),
                    Some("v09-unsupported"),
                    Some("v09-read-failure"),
                ],
        format!("total={} ids={ids:?}", observed.total),
    );
    ev.check(
        "v09.batch_counts_two_succeeded_two_failed",
        observed.succeeded == 2 && observed.failed == 2 && observed.errors.is_empty(),
        format!(
            "succeeded={} failed={} errors={}",
            observed.succeeded,
            observed.failed,
            observed.errors.len()
        ),
    );

    let all_valid = observed.responses.iter().all(response_well_formed);
    let pair_count = observed
        .responses
        .iter()
        .filter(|r| matches!(r.outcome, CompareOutcome::Pair { .. }))
        .count();
    let error_count = observed
        .responses
        .iter()
        .filter(|r| matches!(r.outcome, CompareOutcome::Error { .. }))
        .count();
    ev.check(
        "v09.all_pair_results_validate_read_only_not_applicable",
        all_valid
            && pair_count == 2
            && error_count == 2
            && observed
                .responses
                .iter()
                .all(|r| r.read_only && !r.applicable),
        format!(
            "responses={} all_well_formed={all_valid} pairs={pair_count} errors={error_count}",
            observed.responses.len()
        ),
    );

    let text_ok = observed.responses.first().is_some_and(|item| {
        item.status == ResponseStatus::Completed
            && item.format.as_deref() == Some("text")
            && pair_result(item).is_some_and(|result| {
                result.state == RunState::Completed
                    && result.bytes.verdict == BytesVerdict::Different
                    && result.semantic.verdict == SemanticVerdict::Equivalent
                    && result.profile_id == "text/review"
                    && result.rule_revision == "rev-7"
                    && !result.changes.is_empty()
                    && result
                        .changes
                        .iter()
                        .all(|change| change.importance == Importance::Minor)
            })
    });
    ev.check(
        "v09.text_success_preserved_ignore_case_equivalent",
        text_ok,
        format!("item0={}", value["responses"][0]),
    );

    let csv_ok = observed.responses.get(1).is_some_and(|item| {
        item.status == ResponseStatus::Completed
            && item.format.as_deref() == Some("csv")
            && pair_result(item).is_some_and(|result| {
                result.state == RunState::Completed
                    && result.bytes.verdict == BytesVerdict::Different
                    && result.semantic.verdict == SemanticVerdict::Equivalent
                    && result.semantic.basis == diff_sdk::Basis::CsvCells
                    && result.changes.len() == 1
                    && result.changes[0].left.as_ref().map(|l| l.span)
                        == Some(ByteSpan::new(11, 16))
                    && result.changes[0].right.as_ref().map(|r| r.span)
                        == Some(ByteSpan::new(19, 24))
                    && result.changes[0].importance == Importance::Minor
            })
    });
    ev.check(
        "v09.csv_success_preserved_boundary_spans",
        csv_ok,
        format!("item1={}", value["responses"][1]),
    );

    let unsupported_ok = observed.responses.get(2).is_some_and(|item| {
        item.status == ResponseStatus::Failed
            && item.request_id.as_deref() == Some("v09-unsupported")
            && error_of(item).is_some_and(|error| {
                error.code == SdkErrorCode::UnsupportedFormat
                    && error.format.as_deref() == Some("yaml")
            })
    });
    ev.check(
        "v09.unsupported_format_structured_error_request_id_preserved",
        unsupported_ok,
        format!("item2={}", value["responses"][2]),
    );

    let missing_str = missing.to_string_lossy().into_owned();
    let read_failure_ok = observed.responses.get(3).is_some_and(|item| {
        item.status == ResponseStatus::Failed
            && item.request_id.as_deref() == Some("v09-read-failure")
            && error_of(item).is_some_and(|error| {
                error.code == SdkErrorCode::ReadError
                    && error.side == Some(Side::Right)
                    && error.path.as_deref() == Some(missing_str.as_str())
                    && !error.message.is_empty()
            })
    });
    ev.check(
        "v09.missing_file_read_error_structured_side_path",
        read_failure_ok,
        format!("item3={}", value["responses"][3]),
    );

    json!({
        "id": "v09_mixed_batch",
        "description": "One text, one CSV, one unsupported format and one real missing-file read failure in a single batch",
        "input": {
            "request_ids": ["v09-text", "v09-csv", "v09-unsupported", "v09-read-failure"],
            "missing_path": missing_str,
        },
        "observed": value,
    })
}

// ---------------------------------------------------------------------------
// Case: fixed CSV tolerance samples
// ---------------------------------------------------------------------------

fn case_csv_tolerance(ev: &mut Evidence) -> Value {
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
    let mut observed_samples = Vec::new();
    for (id, rhs, expected_verdict, expected_importance, expected_right) in samples {
        let request = csv_request(id, WITHIN_LHS, rhs);
        let response = compare(&request);
        let result = pair_result(&response);
        let valid = pair_ok(&response) && response.status == ResponseStatus::Completed;
        let change = result.and_then(|r| r.changes.first());
        let left_span = change.and_then(|c| c.left.as_ref()).map(|l| l.span);
        let right_span = change.and_then(|c| c.right.as_ref()).map(|r| r.span);
        let verdict_ok = result.is_some_and(|r| {
            r.state == RunState::Completed
                && r.bytes.verdict == BytesVerdict::Different
                && r.bytes.basis == diff_sdk::Basis::Bytewise
                && r.semantic.verdict == expected_verdict
                && r.semantic.basis == diff_sdk::Basis::CsvCells
                && r.coverage.state == CoverageState::Complete
                && r.profile_id == "csv-score"
                && r.rule_revision == "1"
                && r.adapter_version.as_deref() == Some("csv-table/1")
        });
        let change_ok = change.is_some_and(|c| {
            c.row_key.as_deref() == Some("1")
                && c.column.as_deref() == Some("score")
                && c.left_value.as_deref() == Some("10.00")
                && c.right_value.as_deref() == Some(expected_right)
                && c.left_record == Some(1)
                && c.right_record == Some(2)
                && c.importance == expected_importance
                && left_span == Some(ByteSpan::new(11, 16))
                && right_span == Some(ByteSpan::new(19, 24))
                && result.is_some_and(|r| r.changes.len() == 1 && r.total_changes == Some(1))
        });
        ev.check(
            &format!("csv.{id}.verdict_basis_profile_formats"),
            valid && verdict_ok,
            format!(
                "status={:?} bytes={:?} semantic={:?} basis={:?}",
                response.status,
                result.map(|r| r.bytes.verdict),
                result.map(|r| r.semantic.verdict),
                result.map(|r| r.semantic.basis)
            ),
        );
        ev.check(
            &format!("csv.{id}.raw_spans_records_importance"),
            change_ok,
            format!(
                "left_span={left_span:?} right_span={right_span:?} importance={:?} left_value={:?} right_value={:?} records=({:?},{:?})",
                change.map(|c| c.importance),
                change.and_then(|c| c.left_value.clone()),
                change.and_then(|c| c.right_value.clone()),
                change.and_then(|c| c.left_record),
                change.and_then(|c| c.right_record),
            ),
        );
        if id == "within" || id == "boundary" {
            ev.check(
                &format!("csv.{id}.equivalent_minor"),
                result.is_some_and(|r| {
                    r.semantic.verdict == SemanticVerdict::Equivalent
                        && r.changes.iter().all(|c| c.importance == Importance::Minor)
                }),
                format!("semantic={:?}", result.map(|r| r.semantic.verdict)),
            );
        } else {
            ev.check(
                "csv.outside.different_major",
                result.is_some_and(|r| {
                    r.semantic.verdict == SemanticVerdict::Different
                        && r.changes.iter().any(|c| c.importance == Importance::Major)
                }),
                format!("semantic={:?}", result.map(|r| r.semantic.verdict)),
            );
        }
        observed_samples.push(json!({
            "request_id": id,
            "lhs": WITHIN_LHS,
            "rhs": rhs,
            "lhs_bytes": WITHIN_LHS.len(),
            "rhs_bytes": rhs.len(),
            "expected": {
                "left_value": "10.00",
                "right_value": expected_right,
                "row_key": "1",
                "column": "score",
                "left_record": 1,
                "right_record": 2,
                "left_span": [11, 16],
                "right_span": [19, 24],
                "tolerance": "0.05",
                "semantic_verdict": expected_verdict,
                "importance": expected_importance,
                "profile": {"id": "csv-score", "rule_revision": "1"},
            },
            "response": response,
        }));
    }
    let all_ok = observed_samples.iter().all(|s| {
        s["response"]["status"] == json!("completed")
            && s["response"]["outcome"]["kind"] == json!("pair")
    });
    ev.check(
        "csv.all_samples_valid_pair_results",
        all_ok,
        format!("samples={}", observed_samples.len()),
    );
    json!({
        "id": "csv_tolerance_samples",
        "description": "Fixed fixture review.json-equivalent 25-byte CSV samples with absolute tolerance 0.05",
        "input": {"lhs": WITHIN_LHS, "tolerance": "0.05", "mtime_seconds": REVIEW_MTIME},
        "observed": observed_samples,
    })
}

// ---------------------------------------------------------------------------
// Case: SDK vs direct kernel equality
// ---------------------------------------------------------------------------

fn case_sdk_vs_direct(ev: &mut Evidence) -> Value {
    struct DirectCase {
        id: &'static str,
        request: SdkRequest,
        left: Vec<u8>,
        right: Vec<u8>,
    }
    let mut text_req = text_request(
        "eq-text",
        "Alpha\n beta \n",
        "alpha\nbeta\n",
        TextRules {
            ignore_case: true,
            ignore_trailing_whitespace: true,
            ..TextRules::default()
        },
    );
    text_req.request.request_id = "eq-text".to_owned();
    let csv_req = csv_request("eq-csv-boundary", WITHIN_LHS, BOUNDARY_RHS);
    let mut bytes_req = SdkRequest {
        format: Some("bytes".to_owned()),
        request: CompareRequest::new(
            "eq-bytes-exact",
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
    let mut quick_req = CompareRequest::new(
        "eq-quick",
        "eq-quick.bin",
        CompareMode::Quick,
        SourceInput::new("left.bin").with_metadata(5, Some(100)),
        SourceInput::new("right.bin").with_metadata(5, Some(100)),
    );
    quick_req.profile = ProfileRef::new("bytes/quick", "1");
    let quick_req = SdkRequest {
        format: Some("bytes".to_owned()),
        request: quick_req,
        input: CompareInput::Inline {
            left: ByteInput::utf8("aaaaa"),
            right: ByteInput::utf8("bbbbb"),
        },
    };

    let cases = vec![
        DirectCase {
            id: "text",
            request: text_req,
            left: b"Alpha\n beta \n".to_vec(),
            right: b"alpha\nbeta\n".to_vec(),
        },
        DirectCase {
            id: "csv_boundary",
            request: csv_req,
            left: WITHIN_LHS.as_bytes().to_vec(),
            right: BOUNDARY_RHS.as_bytes().to_vec(),
        },
        DirectCase {
            id: "bytes_exact",
            request: bytes_req,
            left: b"alpha\nbeta\n".to_vec(),
            right: b"alpha\ngamma\n".to_vec(),
        },
        DirectCase {
            id: "quick",
            request: quick_req,
            left: b"aaaaa".to_vec(),
            right: b"bbbbb".to_vec(),
        },
    ];

    let mut observations = Vec::new();
    for case in &cases {
        let sdk_response = compare(&case.request);
        let sdk_result = pair_result(&sdk_response);
        let cancel = NeverCancel;
        let direct = diff_sdk::compare_pair(
            &case.request.request,
            diff_sdk::CompareInputs {
                left: &case.left,
                right: &case.right,
            },
            &cancel as &dyn diff_sdk::Cancel,
        );
        let equal = sdk_result == Some(&direct);
        let sdk_json = sdk_result
            .map(|r| serde_json::to_string(r).expect("SDK JSON"))
            .unwrap_or_default();
        let direct_json = serde_json::to_string(&direct).expect("direct JSON");
        let json_equal = sdk_json == direct_json && !sdk_json.is_empty();
        let valid = pair_ok(&sdk_response) && direct.validate().is_ok();
        ev.check(
            &format!("sdk_vs_direct.{}.result_equal", case.id),
            equal,
            format!(
                "equal={equal} sdk_status={:?} direct_state={:?}",
                sdk_response.status, direct.state
            ),
        );
        ev.check(
            &format!("sdk_vs_direct.{}.serialized_json_equal", case.id),
            json_equal,
            format!("equal={json_equal} json_len={}", sdk_json.len()),
        );
        ev.check(
            &format!("sdk_vs_direct.{}.valid", case.id),
            valid,
            format!("valid={valid} direct_state={:?}", direct.state),
        );
        observations.push(json!({
            "case": case.id,
            "request_id": case.request.request.request_id,
            "sdk_response": sdk_response,
            "direct_result": direct,
            "result_equal": equal,
            "serialized_json_equal": json_equal,
        }));
    }
    let csv_result = observations
        .iter()
        .find(|o| o["case"] == json!("csv_boundary"))
        .and_then(|o| o["sdk_response"]["outcome"]["result"].get("changes"))
        .and_then(|c| c.get(0));
    let spans_ok = csv_result.is_some_and(|change| {
        change["left"]["span"] == json!({"start": 11, "end": 16})
            && change["right"]["span"] == json!({"start": 19, "end": 24})
            && change["importance"] == json!("minor")
    });
    ev.check(
        "sdk_vs_direct.csv_boundary_raw_spans_11_16_19_24",
        spans_ok,
        format!("csv_change={csv_result:?}"),
    );
    json!({
        "id": "sdk_vs_direct_kernel",
        "description": "SDK Pair results equal direct diff_core::compare_pair via re-export and serialize identically",
        "observed": observations,
    })
}

// ---------------------------------------------------------------------------
// Case: empty inputs, empty batch, duplicate ids, invalid inputs
// ---------------------------------------------------------------------------

fn case_edges_and_errors(ev: &mut Evidence) -> Value {
    // Empty inline bytes and identical text.
    let empty_text = compare(&text_request("empty-text", "", "", TextRules::default()));
    let empty_result = pair_result(&empty_text);
    ev.check(
        "empty.both_empty_inline_completed_same_no_changes",
        pair_ok(&empty_text)
            && empty_text.status == ResponseStatus::Completed
            && empty_result.is_some_and(|r| {
                r.state == RunState::Completed
                    && r.bytes.verdict == BytesVerdict::Same
                    && r.bytes.basis == diff_sdk::Basis::Bytewise
                    && r.changes.is_empty()
                    && r.total_changes == Some(0)
                    && !r.changes_truncated
                    && !r.has_more
            }),
        format!(
            "status={:?} observed={:?}",
            empty_text.status, empty_text.outcome
        ),
    );

    let identical_text = compare(&text_request(
        "identical-text",
        "alpha\nbeta\n",
        "alpha\nbeta\n",
        TextRules::default(),
    ));
    let identical_result = pair_result(&identical_text);
    ev.check(
        "empty.identical_text_completed_same_equivalent_no_changes",
        pair_ok(&identical_text)
            && identical_result.is_some_and(|r| {
                r.bytes.verdict == BytesVerdict::Same
                    && r.semantic.verdict == SemanticVerdict::Equivalent
                    && r.changes.is_empty()
                    && r.total_changes == Some(0)
            }),
        format!("status={:?}", identical_text.status),
    );

    let exact_same_req = SdkRequest {
        format: Some("bytes".to_owned()),
        request: CompareRequest::new(
            "identical-bytes",
            "identical.bin",
            CompareMode::Exact,
            SourceInput::new("left.bin"),
            SourceInput::new("right.bin"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::hex("00ff10"),
            right: ByteInput::hex("00FF10"),
        },
    };
    let exact_same = compare(&exact_same_req);
    let exact_result = pair_result(&exact_same);
    ev.check(
        "empty.exact_same_bytes_completed_same",
        pair_ok(&exact_same)
            && exact_same.status == ResponseStatus::Completed
            && exact_result.is_some_and(|r| {
                r.state == RunState::Completed
                    && r.bytes.verdict == BytesVerdict::Same
                    && r.semantic.verdict == SemanticVerdict::Unknown
                    && r.changes.is_empty()
            }),
        format!(
            "status={:?} observed={:?}",
            exact_same.status, exact_same.outcome
        ),
    );

    // Empty batch.
    let empty_batch = batch(&[]);
    ev.check(
        "empty.batch_zero_counts_and_empty_arrays",
        empty_batch.total == 0
            && empty_batch.succeeded == 0
            && empty_batch.failed == 0
            && empty_batch.responses.is_empty()
            && empty_batch.errors.is_empty(),
        format!(
            "total={} succeeded={} failed={} responses={} errors={}",
            empty_batch.total,
            empty_batch.succeeded,
            empty_batch.failed,
            empty_batch.responses.len(),
            empty_batch.errors.len()
        ),
    );

    // Duplicate IDs in a batch.
    let dup_batch = batch(&[
        text_request("dup", "a\n", "a\n", TextRules::default()),
        text_request("unique", "alpha\n", "alpha\n", TextRules::default()),
        text_request("dup", "b\n", "b\n", TextRules::default()),
    ]);
    let dup_ok = dup_batch.responses.len() == 3
        && dup_batch.succeeded == 1
        && dup_batch.failed == 2
        && dup_batch.responses[0].request_id.as_deref() == Some("dup")
        && dup_batch.responses[1].request_id.as_deref() == Some("unique")
        && dup_batch.responses[2].request_id.as_deref() == Some("dup")
        && [0usize, 2].iter().all(|&i| {
            dup_batch.responses[i].status == ResponseStatus::Failed
                && error_of(&dup_batch.responses[i]).is_some_and(|e| {
                    e.code == SdkErrorCode::DuplicateRequestId
                        && e.field.as_deref() == Some("request_id")
                })
        })
        && dup_batch.responses[1].status == ResponseStatus::Completed
        && pair_result(&dup_batch.responses[1]).is_some();
    ev.check(
        "duplicate_ids.all_duplicates_error_unique_succeeds_order_preserved",
        dup_ok,
        format!(
            "total={} succeeded={} failed={} observed={}",
            dup_batch.total,
            dup_batch.succeeded,
            dup_batch.failed,
            serde_json::to_string(&dup_batch).unwrap_or_default()
        ),
    );

    // Bad regex -> Pair result Failed InvalidRule.
    let bad_regex = compare(&text_request(
        "bad-regex",
        "a\n",
        "b\n",
        TextRules {
            replacements: vec![diff_sdk::RegexReplacement {
                pattern: "(".to_owned(),
                replacement: "x".to_owned(),
            }],
            ..TextRules::default()
        },
    ));
    let bad_regex_ok = bad_regex.status == ResponseStatus::Failed
        && pair_result(&bad_regex).is_some_and(|r| {
            r.validate().is_ok()
                && r.state == RunState::Failed
                && r.errors.iter().any(|e| e.code == ErrorCode::InvalidRule)
                && r.semantic.verdict == SemanticVerdict::Unknown
                && r.bytes.verdict == BytesVerdict::Different
        });
    ev.check(
        "invalid.bad_regex_pair_failed_invalid_rule",
        bad_regex_ok,
        format!("observed={:?}", bad_regex.outcome),
    );

    // CSV missing header / duplicate key rows.
    let missing_header = compare(&csv_request(
        "csv-missing-header",
        "name,score\nx,10.00\n",
        "name,score\nx,10.01\n",
    ));
    let missing_header_ok = pair_result(&missing_header).is_some_and(|r| {
        r.validate().is_ok()
            && r.state == RunState::Failed
            && r.errors.iter().any(|e| e.code == ErrorCode::InvalidRule)
            && r.coverage.reason == Some(GapReason::InvalidRule)
    });
    ev.check(
        "invalid.csv_missing_header_pair_failed_invalid_rule",
        missing_header_ok,
        format!("observed={:?}", missing_header.outcome),
    );

    let dup_key = compare(&csv_request(
        "csv-dup-key",
        "id,score\n1,10.00\n1,11.00\n",
        "id,score\n1,10.01\n",
    ));
    let dup_key_ok = pair_result(&dup_key).is_some_and(|r| {
        r.validate().is_ok()
            && r.state == RunState::Failed
            && r.errors
                .iter()
                .any(|e| e.code == ErrorCode::AmbiguousKey && e.message.contains("key `1`"))
            && r.semantic.verdict == SemanticVerdict::Unknown
            && r.changes.is_empty()
    });
    ev.check(
        "invalid.csv_duplicate_key_pair_failed_ambiguous_key",
        dup_key_ok,
        format!("observed={:?}", dup_key.outcome),
    );

    let dup_header = compare(&csv_request(
        "csv-dup-header",
        "id,id,score\n1,2,10\n",
        "id,score\n1,10\n",
    ));
    let dup_header_ok = pair_result(&dup_header).is_some_and(|r| {
        r.validate().is_ok()
            && r.state == RunState::Failed
            && r.errors.iter().any(|e| {
                e.code == ErrorCode::InvalidRule
                    && e.message.contains("id")
                    && e.message.contains("2 times")
            })
    });
    ev.check(
        "invalid.csv_duplicate_header_pair_failed_invalid_rule",
        dup_header_ok,
        format!("observed={:?}", dup_header.outcome),
    );

    // Invalid UTF-8 via hex: fallback allowed / disabled.
    let mut utf8_fallback = text_request("utf8-fallback", "", "", TextRules::default());
    utf8_fallback.input = CompareInput::Inline {
        left: ByteInput::hex("ff"),
        right: ByteInput::hex("fe"),
    };
    let utf8_fallback_resp = compare(&utf8_fallback);
    let fallback_ok = utf8_fallback_resp.status == ResponseStatus::Partial
        && pair_result(&utf8_fallback_resp).is_some_and(|r| {
            r.validate().is_ok()
                && r.state == RunState::Completed
                && r.bytes.verdict == BytesVerdict::Different
                && r.semantic.verdict == SemanticVerdict::Unknown
                && r.fallback_reason == Some(diff_sdk::FallbackReason::DecodeError)
                && r.errors.iter().any(|e| {
                    e.code == ErrorCode::DecodeError
                        && e.side == Some(Side::Left)
                        && e.span == Some(ByteSpan::new(0, 1))
                })
        });
    ev.check(
        "utf8.invalid_hex_bytes_fallback_semantic_unknown_never_equivalent",
        fallback_ok,
        format!(
            "status={:?} observed={:?}",
            utf8_fallback_resp.status, utf8_fallback_resp.outcome
        ),
    );

    let mut utf8_strict = utf8_fallback.clone();
    utf8_strict.request.request_id = "utf8-fallback-off".to_owned();
    utf8_strict.request.fallbacks = diff_sdk::Fallbacks {
        allow_byte_fallback_on_decode_error: false,
    };
    let utf8_strict_resp = compare(&utf8_strict);
    let strict_ok = utf8_strict_resp.status == ResponseStatus::Failed
        && pair_result(&utf8_strict_resp).is_some_and(|r| {
            r.validate().is_ok()
                && r.state == RunState::Failed
                && r.bytes.verdict == BytesVerdict::Different
                && r.semantic.verdict == SemanticVerdict::Unknown
                && r.fallback_reason.is_none()
                && r.errors.iter().any(|e| e.code == ErrorCode::DecodeError)
        });
    ev.check(
        "utf8.fallback_disabled_failed_decode_error_bytes_retained",
        strict_ok,
        format!(
            "status={:?} observed={:?}",
            utf8_strict_resp.status, utf8_strict_resp.outcome
        ),
    );

    // Invalid hex / encoding / old schema -> Error InvalidRequest.
    let mut bad_hex_req = text_request("bad-hex", "a", "a", TextRules::default());
    bad_hex_req.input = CompareInput::Inline {
        left: ByteInput::hex("zz"),
        right: ByteInput::hex("00"),
    };
    let bad_hex = compare(&bad_hex_req);
    let bad_hex_ok = bad_hex.status == ResponseStatus::Failed
        && error_of(&bad_hex).is_some_and(|e| e.code == SdkErrorCode::InvalidRequest)
        && bad_hex.request_id.as_deref() == Some("bad-hex");
    ev.check(
        "invalid.hex_decode_failure_error_invalid_request",
        bad_hex_ok,
        format!("observed={:?}", bad_hex.outcome),
    );

    let mut bad_enc_req = text_request("bad-encoding", "a", "a", TextRules::default());
    bad_enc_req.input = CompareInput::Inline {
        left: ByteInput {
            encoding: "base64".to_owned(),
            data: "YQ==".to_owned(),
        },
        right: ByteInput::hex("61"),
    };
    let bad_enc = compare(&bad_enc_req);
    let bad_enc_ok = bad_enc.status == ResponseStatus::Failed
        && error_of(&bad_enc).is_some_and(|e| e.code == SdkErrorCode::InvalidRequest);
    ev.check(
        "invalid.unknown_encoding_error_invalid_request",
        bad_enc_ok,
        format!("observed={:?}", bad_enc.outcome),
    );

    let mut old_schema_req = text_request("old-schema", "a", "a", TextRules::default());
    old_schema_req.request.schema_version = "draft-1".to_owned();
    let old_schema = compare(&old_schema_req);
    let old_schema_ok = old_schema.status == ResponseStatus::Failed
        && error_of(&old_schema).is_some_and(|e| e.code == SdkErrorCode::InvalidRequest)
        && old_schema.request_id.as_deref() == Some("old-schema");
    ev.check(
        "invalid.old_schema_draft_1_rejected_invalid_request",
        old_schema_ok,
        format!("observed={:?}", old_schema.outcome),
    );

    json!({
        "id": "edge_and_error_cases",
        "description": "Empty inputs, empty batch, duplicate request ids, invalid rules/encodings/schema",
        "observed": {
            "empty_text": empty_text,
            "identical_text": identical_text,
            "exact_same_bytes": exact_same,
            "empty_batch": empty_batch,
            "duplicate_batch": dup_batch,
            "bad_regex": bad_regex,
            "csv_missing_header": missing_header,
            "csv_duplicate_key": dup_key,
            "csv_duplicate_header": dup_header,
            "utf8_fallback": utf8_fallback_resp,
            "utf8_fallback_off": utf8_strict_resp,
            "bad_hex": bad_hex,
            "bad_encoding": bad_enc,
            "old_schema": old_schema,
        }
    })
}

// ---------------------------------------------------------------------------
// Case: same length / same mtime / different content
// ---------------------------------------------------------------------------

fn case_same_size_same_mtime(ev: &mut Evidence) -> Value {
    let dir = TempDir::new("same-meta");
    let left_file = dir.path().join("left.bin");
    let right_file = dir.path().join("right.bin");
    write_file_with_mtime(&left_file, b"aaaa", 1_700_000_000);
    write_file_with_mtime(&right_file, b"bbbb", 1_700_000_000);

    let mut quick_req = CompareRequest::new(
        "same-meta-quick",
        "inline.bin",
        CompareMode::Quick,
        SourceInput::new("left.bin").with_metadata(4, Some(REVIEW_MTIME)),
        SourceInput::new("right.bin").with_metadata(4, Some(REVIEW_MTIME)),
    );
    quick_req.profile = ProfileRef::new("bytes/quick", "1");
    let quick_req = SdkRequest {
        format: Some("bytes".to_owned()),
        request: quick_req,
        input: CompareInput::Inline {
            left: ByteInput::utf8("aaaa"),
            right: ByteInput::utf8("bbbb"),
        },
    };
    let quick_response = compare(&quick_req);
    let quick_ok = pair_result(&quick_response).is_some_and(|r| {
        r.bytes.verdict == BytesVerdict::Unknown
            && r.bytes.basis == diff_sdk::Basis::Metadata
            && r.metadata
                .as_ref()
                .map(|m| m.verdict == diff_sdk::QuickVerdict::MetadataMatch)
                .unwrap_or(false)
    });
    ev.check(
        "same_meta.inline_quick_metadata_match_never_same",
        pair_ok(&quick_response) && quick_ok,
        format!("observed={:?}", quick_response.outcome),
    );

    let mut inline_req = CompareRequest::new(
        "same-meta-inline-exact",
        "inline.bin",
        CompareMode::Exact,
        SourceInput::new("left.bin").with_metadata(4, Some(REVIEW_MTIME)),
        SourceInput::new("right.bin").with_metadata(4, Some(REVIEW_MTIME)),
    );
    inline_req.profile = ProfileRef::new("bytes/exact", "1");
    let inline_req = SdkRequest {
        format: Some("bytes".to_owned()),
        request: inline_req,
        input: CompareInput::Inline {
            left: ByteInput::utf8("aaaa"),
            right: ByteInput::utf8("bbbb"),
        },
    };
    let inline_response = compare(&inline_req);
    let inline_ok = pair_result(&inline_response).is_some_and(|r| {
        r.state == RunState::Completed
            && r.bytes.verdict == BytesVerdict::Different
            && r.bytes.verdict != BytesVerdict::Same
    });
    ev.check(
        "same_meta.inline_exact_different_not_same",
        pair_ok(&inline_response) && inline_ok,
        format!("observed={:?}", inline_response.outcome),
    );

    let mut file_req = CompareRequest::new(
        "same-meta-files-exact",
        "files.bin",
        CompareMode::Exact,
        SourceInput::new("left/left.bin").with_metadata(4, Some(1_700_000_000)),
        SourceInput::new("right/right.bin").with_metadata(4, Some(1_700_000_000)),
    );
    file_req.profile = ProfileRef::new("bytes/exact", "1");
    let file_req = SdkRequest {
        format: Some("bytes".to_owned()),
        request: file_req,
        input: CompareInput::Files {
            left_path: left_file.to_string_lossy().into_owned(),
            right_path: right_file.to_string_lossy().into_owned(),
        },
    };
    let file_response = compare(&file_req);
    let file_ok = pair_result(&file_response).is_some_and(|r| {
        r.state == RunState::Completed
            && r.bytes.verdict == BytesVerdict::Different
            && r.bytes.verdict != BytesVerdict::Same
            && r.left.size_bytes == Some(4)
            && r.right.size_bytes == Some(4)
    });
    ev.check(
        "same_meta.files_equal_size_mtime_different_content_not_same",
        pair_ok(&file_response) && file_ok,
        format!("observed={:?}", file_response.outcome),
    );

    #[cfg(feature = "directory")]
    let dir_response_json = {
        let left = dir.path().join("dir-left");
        let right = dir.path().join("dir-right");
        write_file_with_mtime(&left.join("a.txt"), b"aaaa", 1_700_000_000);
        write_file_with_mtime(&right.join("a.txt"), b"bbbb", 1_700_000_000);
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);
        let mut request = CompareRequest::new(
            "same-meta-directory",
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        )
        .with_text_rules(TextRules::default());
        request.profile = ProfileRef::new("text/review", "1");
        let req = SdkRequest {
            format: None,
            request,
            input: CompareInput::LocalDirectory {
                left_root: left.to_string_lossy().into_owned(),
                right_root: right.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        };
        let response = compare(&req);
        let value = serde_json::to_value(&response).expect("directory response JSON");
        let report = &value["outcome"]["report"];
        let compared = report["entries"][0]["outcome"]["kind"] == json!("compared");
        let bytes_diff =
            report["entries"][0]["outcome"]["result"]["bytes"]["verdict"] == json!("different");
        let response_ok = value["schema_version"] == json!(SCHEMA_VERSION)
            && value["read_only"] == json!(true)
            && value["applicable"] == json!(false)
            && report["results_valid"] == json!(true)
            && (response.status == ResponseStatus::Completed
                || response.status == ResponseStatus::Partial);
        ev.check(
            "same_meta.directory_equal_size_mtime_different_content_not_same",
            response_ok,
            format!(
                "status={:?} report_state={}",
                response.status, report["state"]
            ),
        );
        ev.check(
            "same_meta.directory_entry_compared_bytes_different",
            compared && bytes_diff,
            format!("entry={}", report["entries"][0]),
        );
        value
    };
    #[cfg(not(feature = "directory"))]
    let dir_response_json = json!({"skipped": "directory feature disabled"});

    json!({
        "id": "same_size_same_mtime",
        "description": "Equal length and equal mtime with different content is never judged same/equivalent",
        "observed": {
            "inline_quick": quick_response,
            "inline_exact": inline_response,
            "files_exact": file_response,
            "directory": dir_response_json,
        }
    })
}

// ---------------------------------------------------------------------------
// Case: limits and truncation
// ---------------------------------------------------------------------------

fn case_limits_and_truncation(ev: &mut Evidence) -> Value {
    let mut read_limit_req = text_request(
        "limit-read-bytes",
        "1234567890\n",
        "1234567890\n",
        TextRules::default(),
    );
    read_limit_req.request.limits = Limits {
        read_bytes: 4,
        ..Limits::default()
    };
    let read_limit = compare(&read_limit_req);
    let read_ok = pair_result(&read_limit).is_some_and(|r| {
        r.validate().is_ok()
            && r.state == RunState::Failed
            && r.coverage.reason == Some(GapReason::LimitExceeded)
            && r.errors.iter().any(|e| {
                e.code == ErrorCode::LimitExceeded
                    && e.limit == Some(LimitKind::ReadBytes)
                    && e.side == Some(Side::Left)
            })
    });
    ev.check(
        "limits.read_bytes_small_pair_failed_limit_exceeded",
        read_limit.status == ResponseStatus::Failed && read_ok,
        format!("observed={:?}", read_limit.outcome),
    );

    let lhs = "id,score\n1,10.00\n2,20.00\n3,30.00\n";
    let rhs = "id,score\n1,10.60\n2,20.70\n3,30.80\n";
    let mut max_one = csv_request("trunc-max-changes-one", lhs, rhs);
    max_one.request.limits = Limits {
        max_changes: 1,
        ..Limits::default()
    };
    let max_one_response = compare(&max_one);
    let max_one_ok = pair_result(&max_one_response).is_some_and(|r| {
        r.validate().is_ok()
            && r.state == RunState::Completed
            && r.semantic.verdict == SemanticVerdict::Different
            && r.changes.len() == 1
            && r.total_changes == Some(3)
            && r.changes_truncated
            && r.has_more
    });
    ev.check(
        "limits.max_changes_one_truncates_with_flags_preserved",
        max_one_response.status == ResponseStatus::Completed && max_one_ok,
        format!("observed={:?}", max_one_response.outcome),
    );

    let mut max_zero = csv_request("trunc-max-changes-zero", lhs, rhs);
    max_zero.request.limits = Limits {
        max_changes: 0,
        ..Limits::default()
    };
    let max_zero_response = compare(&max_zero);
    let max_zero_ok = pair_result(&max_zero_response).is_some_and(|r| {
        r.validate().is_ok()
            && r.changes.is_empty()
            && r.total_changes == Some(3)
            && r.changes_truncated
            && r.has_more
    });
    ev.check(
        "limits.max_changes_zero_truncates_all_with_total_preserved",
        max_zero_ok,
        format!("observed={:?}", max_zero_response.outcome),
    );

    let mut return_results = Vec::new();
    let mut all_return_ok = true;
    for (budget, expected_len) in [(10u64, 1usize), (20, 2), (9, 0)] {
        let mut req = csv_request(&format!("trunc-return-{budget}"), lhs, rhs);
        req.request.limits = Limits {
            return_bytes: budget,
            ..Limits::default()
        };
        let response = compare(&req);
        let ok = pair_result(&response).is_some_and(|r| {
            r.validate().is_ok()
                && r.state == RunState::Completed
                && r.semantic.verdict == SemanticVerdict::Different
                && r.changes.len() == expected_len
                && r.total_changes == Some(3)
                && r.changes_truncated
                && r.has_more
                && r.limits_applied.return_bytes == budget
        });
        all_return_ok &= ok;
        ev.check(
            &format!("limits.return_bytes_{budget}_expected_changes_{expected_len}"),
            ok,
            format!("observed={:?}", response.outcome),
        );
        return_results
            .push(json!({"budget": budget, "expected_len": expected_len, "response": response}));
    }

    json!({
        "id": "limits_and_truncation",
        "description": "read_bytes failure and explicit change truncation flags",
        "observed": {
            "read_bytes_limit": read_limit,
            "max_changes_one": max_one_response,
            "max_changes_zero": max_zero_response,
            "return_bytes": return_results,
            "all_return_ok": all_return_ok,
        }
    })
}

// ---------------------------------------------------------------------------
// Case: capabilities
// ---------------------------------------------------------------------------

fn case_capabilities(ev: &mut Evidence) -> Value {
    let caps = capabilities();
    let value = serde_json::to_value(&caps).expect("capabilities serialize");
    let again = serde_json::to_value(capabilities()).expect("capabilities serialize again");
    let json_text = serde_json::to_string(&caps).expect("capabilities string");
    let again_text = serde_json::to_string(&capabilities()).expect("capabilities string again");
    let feature_dir = cfg!(feature = "directory");

    let format_ids: Vec<&str> = value["formats"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|f| f["id"].as_str()).collect())
        .unwrap_or_default();
    let adapter_ids: Vec<&str> = value["adapters"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|a| a["id"].as_str()).collect())
        .unwrap_or_default();
    let dir_format = value["formats"]
        .as_array()
        .and_then(|arr| arr.iter().find(|f| f["id"] == json!("local_directory")));
    let dir_adapter = value["adapters"]
        .as_array()
        .and_then(|arr| arr.iter().find(|a| a["id"] == json!("dir-local/1")));

    ev.check(
        "capabilities.versions_and_read_only_flags",
        value["schema_version"] == json!(SCHEMA_VERSION)
            && value["sdk_version"] == json!(SDK_VERSION)
            && value["protocol_version"] == json!(PROTOCOL_VERSION)
            && value["read_only"] == json!(true)
            && value["applicable_always_false"] == json!(true)
            && value["write_back"] == json!(false),
        format!(
            "schema={} sdk={} protocol={} read_only={} applicable_always_false={} write_back={}",
            value["schema_version"],
            value["sdk_version"],
            value["protocol_version"],
            value["read_only"],
            value["applicable_always_false"],
            value["write_back"]
        ),
    );
    ev.check(
        "capabilities.formats_include_bytes_text_csv_local_directory",
        ["bytes", "text", "csv", "local_directory"]
            .iter()
            .all(|id| format_ids.contains(id)),
        format!("formats={format_ids:?}"),
    );
    ev.check(
        "capabilities.adapters_include_text_csv_dir_local",
        ["text-rules/1", "csv-table/1", "dir-local/1"]
            .iter()
            .all(|id| adapter_ids.contains(id)),
        format!("adapters={adapter_ids:?}"),
    );
    ev.check(
        "capabilities.features_directory_inputs_matches_build",
        value["features"]["directory_inputs"] == json!(feature_dir)
            && value["features"]["batch"] == json!(true)
            && value["features"]["jsonl_events"] == json!(true)
            && value["features"]["pagination"] == json!(true)
            && value["features"]["cancellation"] == json!(true)
            && value["features"]["job_release"] == json!(true),
        format!("features={}", value["features"]),
    );
    ev.check(
        "capabilities.local_directory_available_matches_build",
        dir_format.is_some_and(|f| f["available"] == json!(feature_dir))
            && dir_adapter.is_some_and(|a| a["available"] == json!(feature_dir)),
        format!(
            "feature_directory={feature_dir} format_available={:?} adapter_available={:?}",
            dir_format.map(|f| f["available"].clone()),
            dir_adapter.map(|a| a["available"].clone())
        ),
    );
    if !feature_dir {
        let reason_ok = dir_format
            .and_then(|f| f["unavailable_reason"].as_str())
            .is_some_and(|r| r.to_lowercase().contains("directory"))
            && value["unavailable_reasons"]
                .get("local_directory")
                .and_then(Value::as_str)
                .is_some_and(|r| r.to_lowercase().contains("directory"));
        ev.check(
            "capabilities.directory_unavailable_reason_explained",
            reason_ok,
            format!("dir_format={:?}", dir_format),
        );
    } else {
        let reason_ok = dir_format
            .and_then(|f| f["unavailable_reason"].as_str())
            .is_none()
            && !value["unavailable_reasons"]
                .as_object()
                .map(|m| m.contains_key("local_directory"))
                .unwrap_or(true);
        ev.check(
            "capabilities.directory_enabled_no_unavailable_reason",
            reason_ok,
            format!("dir_format={:?}", dir_format),
        );
    }
    ev.check(
        "capabilities.job_protocol_available",
        value["deferred"] == json!([]) && value["job_protocol_version"] == json!("diff-sdk/2"),
        format!("deferred={}", value["deferred"]),
    );
    ev.check(
        "capabilities.deterministic_serialization",
        value == again && json_text == again_text,
        format!(
            "json_bytes={} identical={}",
            json_text.len(),
            json_text == again_text
        ),
    );
    json!({
        "id": "capabilities",
        "description": "Capabilities schema, features, formats, adapters and deterministic output for the current build",
        "input": {"directory_feature": feature_dir},
        "observed": value,
    })
}

// ---------------------------------------------------------------------------
// Case: directory (feature enabled or disabled)
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
fn case_directory(ev: &mut Evidence) -> Value {
    use diff_sdk::compare_with_observer;
    use diff_sdk::scan::DirectoryEvent;

    let dir = TempDir::new("directory");
    // Normal complete run.
    let left = dir.path().join("normal-left");
    let right = dir.path().join("normal-right");
    write_file(&left.join("same.txt"), b"shared\n");
    write_file(&right.join("same.txt"), b"shared\n");
    write_file(&left.join("changed.txt"), b"alpha\nbeta\n");
    write_file(&right.join("changed.txt"), b"alpha\ngamma\n");
    stabilize_directory_mtimes(&left);
    stabilize_directory_mtimes(&right);
    let make_req = |id: &str, l: &Path, r: &Path| {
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
                left_root: l.to_string_lossy().into_owned(),
                right_root: r.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        }
    };
    let normal_req = make_req("evidence-dir-normal", &left, &right);
    let normal = compare(&normal_req);
    let normal_value = serde_json::to_value(&normal).expect("normal directory JSON");
    let normal_ok = normal.status == ResponseStatus::Completed
        && normal.schema_version == SCHEMA_VERSION
        && normal.read_only
        && !normal.applicable
        && {
            let report = &normal_value["outcome"]["report"];
            report["state"] == json!("complete")
                && report["results_valid"] == json!(true)
                && report["read_only"] == json!(true)
                && report["adapter_version"] == json!("dir-local/1")
                && report["left_before"] == report["left_after"]
                && report["right_before"] == report["right_after"]
                && report["adapter_calls"]["total"] == json!(2)
                && report["entries"].as_array().map(|e| e.len()) == Some(2)
        };
    ev.check(
        "directory.normal_complete_read_only_snapshots_unchanged",
        normal_ok,
        format!(
            "status={:?} report_state={}",
            normal.status, normal_value["outcome"]["report"]["state"]
        ),
    );

    // Partial: orphan file on the left.
    let partial_left = dir.path().join("partial-left");
    let partial_right = dir.path().join("partial-right");
    write_file(&partial_left.join("shared.txt"), b"same\n");
    write_file(&partial_right.join("shared.txt"), b"same\n");
    write_file(&partial_left.join("extra-left.txt"), b"orphan\n");
    write_file(&partial_left.join("type-conflict"), b"file\n");
    std::fs::create_dir_all(partial_right.join("type-conflict")).expect("create conflict dir");
    stabilize_directory_mtimes(&partial_left);
    stabilize_directory_mtimes(&partial_right);
    let partial_req = make_req("evidence-dir-partial", &partial_left, &partial_right);
    let partial = compare(&partial_req);
    let partial_value = serde_json::to_value(&partial).expect("partial directory JSON");
    let partial_ok = partial.status == ResponseStatus::Partial
        && partial_value["outcome"]["report"]["state"] == json!("partial")
        && partial_value["outcome"]["report"]["results_valid"] == json!(true)
        && partial_value["outcome"]["report"]["read_only"] == json!(true)
        && partial_value["outcome"]["report"]["entries"]
            .as_array()
            .map(|entries| {
                entries.iter().any(|e| {
                    e["rel"] == json!("extra-left.txt")
                        && e["outcome"]["kind"] == json!("left_only")
                })
            })
            .unwrap_or(false);
    ev.check(
        "directory.partial_orphan_results_valid_read_only",
        partial_ok,
        format!(
            "status={:?} report_state={}",
            partial.status, partial_value["outcome"]["report"]["state"]
        ),
    );

    // Missing root: Failed with scan issues, no orphan claims.
    let missing_left = dir.path().join("missing-left-root");
    let missing_right = dir.path().join("missing-right-root");
    std::fs::create_dir_all(&missing_left).unwrap();
    write_file(&missing_left.join("present.txt"), b"content\n");
    stabilize_directory_mtimes(&missing_left);
    let missing_req = make_req("evidence-dir-missing-root", &missing_left, &missing_right);
    let missing = compare(&missing_req);
    let missing_value = serde_json::to_value(&missing).expect("missing root JSON");
    let missing_ok = missing.status == ResponseStatus::Failed
        && missing_value["outcome"]["report"]["state"] == json!("failed")
        && missing_value["outcome"]["report"]["results_valid"] == json!(false)
        && missing_value["outcome"]["report"]["scan_issues"]
            .as_array()
            .map(|issues| {
                issues.iter().any(|i| {
                    i["side"] == json!("right")
                        && i["message"]
                            .as_str()
                            .map(|m| !m.is_empty())
                            .unwrap_or(false)
                })
            })
            .unwrap_or(false)
        && missing_value["outcome"]["report"]["entries"]
            .as_array()
            .map(|entries| {
                entries.iter().all(|e| {
                    e["outcome"]["kind"] != json!("left_only")
                        && e["outcome"]["kind"] != json!("right_only")
                })
            })
            .unwrap_or(true);
    ev.check(
        "directory.missing_root_failed_scan_issues_no_orphans",
        missing_ok,
        format!(
            "status={:?} report_state={}",
            missing.status, missing_value["outcome"]["report"]["state"]
        ),
    );

    // Deterministic drift via observer: modify right/a.txt after its pair was compared.
    let drift_left = dir.path().join("drift-left");
    let drift_right = dir.path().join("drift-right");
    write_file(&drift_left.join("a.txt"), b"alpha\n");
    write_file(&drift_right.join("a.txt"), b"beta\n");
    write_file(&drift_left.join("b.txt"), b"same\n");
    write_file(&drift_right.join("b.txt"), b"same\n");
    stabilize_directory_mtimes(&drift_left);
    stabilize_directory_mtimes(&drift_right);
    let drift_req = make_req("evidence-dir-drift", &drift_left, &drift_right);
    let fired = Cell::new(false);
    let right_a = drift_right.join("a.txt");
    let observer = |event: DirectoryEvent| {
        if let DirectoryEvent::AfterPairCompared { rel } = &event {
            if rel == "a.txt" && !fired.get() {
                fired.set(true);
                std::fs::write(&right_a, b"drifted-beta-content\n").expect("drift write");
            }
        }
    };
    let drift = compare_with_observer(&drift_req, &observer);
    let drift_value = serde_json::to_value(&drift).expect("drift JSON");
    let all_stale = drift_value["outcome"]["report"]["entries"]
        .as_array()
        .map(|entries| {
            !entries.is_empty()
                && entries.iter().all(|e| {
                    e["outcome"]["kind"] == json!("stale")
                        && e["outcome"]["reason"]
                            .as_str()
                            .map(|r| !r.is_empty())
                            .unwrap_or(false)
                })
        })
        .unwrap_or(false);
    let drift_ok = fired.get()
        && drift.status == ResponseStatus::Stale
        && drift.read_only
        && !drift.applicable
        && drift_value["outcome"]["report"]["state"] == json!("stale")
        && drift_value["outcome"]["report"]["results_valid"] == json!(false)
        && drift_value["outcome"]["report"]["read_only"] == json!(false)
        && drift_value["outcome"]["report"]["drift"].is_object()
        && all_stale;
    ev.check(
        "directory.observer_drift_stale_invalidates_all_outcomes",
        drift_ok,
        format!(
            "observer_fired={} status={:?} report_state={} all_stale={all_stale}",
            fired.get(),
            drift.status,
            drift_value["outcome"]["report"]["state"]
        ),
    );

    json!({
        "id": "directory_comparison",
        "description": "Real temp directory runs: normal complete, partial orphan, missing root, observer-induced drift",
        "input": {"directory_feature": true},
        "observed": {
            "normal": normal,
            "partial": partial,
            "missing_root": missing,
            "drift": drift,
        }
    })
}

#[cfg(not(feature = "directory"))]
fn case_directory(ev: &mut Evidence) -> Value {
    let caps = serde_json::to_value(capabilities()).expect("capabilities");
    let dir_format = caps["formats"]
        .as_array()
        .and_then(|arr| arr.iter().find(|f| f["id"] == json!("local_directory")));
    let caps_ok = caps["features"]["directory_inputs"] == json!(false)
        && dir_format.is_some_and(|f| {
            f["available"] == json!(false)
                && f["unavailable_reason"]
                    .as_str()
                    .is_some_and(|r| r.to_lowercase().contains("directory"))
        });
    ev.check(
        "directory_disabled.capabilities_mark_unavailable_with_reason",
        caps_ok,
        format!("dir_format={dir_format:?}"),
    );

    let mut request = CompareRequest::new(
        "evidence-dir-disabled",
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
            left_root: "unused-left".to_owned(),
            right_root: "unused-right".to_owned(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    };
    let response = compare(&req);
    let error_ok = response.status == ResponseStatus::Failed
        && error_of(&response).is_some_and(|e| {
            e.code == SdkErrorCode::UnsupportedFormat
                && e.message.to_lowercase().contains("directory")
        });
    ev.check(
        "directory_disabled.request_returns_unsupported_format_error",
        error_ok,
        format!("observed={:?}", response.outcome),
    );

    json!({
        "id": "directory_comparison",
        "description": "Directory feature disabled: capabilities unavailable and request returns UnsupportedFormat",
        "input": {"directory_feature": false},
        "observed": {
            "capabilities_directory": dir_format,
            "request": response,
        }
    })
}

// ---------------------------------------------------------------------------
// Case: JSONL reassembly (wire API)
// ---------------------------------------------------------------------------

fn case_jsonl_reassembly(ev: &mut Evidence) -> Value {
    use diff_sdk::wire::{compare_json, reassemble_jsonl, JsonlSession};

    let req_text = text_request(
        "ev-jl-text",
        "alpha\nbeta\n",
        "alpha\ngamma\n",
        TextRules::default(),
    );
    let req_csv = csv_request("ev-jl-csv", WITHIN_LHS, BOUNDARY_RHS);
    let mut req_unsupported = text_request("ev-jl-unsupported", "a\n", "b\n", TextRules::default());
    req_unsupported.format = Some("yaml".to_owned());
    let req_after = text_request("ev-jl-after", "same\n", "same\n", TextRules::default());

    let mut session = JsonlSession::new();
    let mut event_values: Vec<Value> = Vec::new();
    let mut event_lines: Vec<String> = Vec::new();
    let mut lifecycle_ok = true;
    let mut item_matches = true;
    let mut framing_ok_true = true;
    let mut unique_responses = Vec::new();
    let mut unique_requests: Vec<(&str, &SdkRequest)> = Vec::new();

    for (label, req) in [
        ("ev-jl-text", &req_text),
        ("ev-jl-csv", &req_csv),
        ("ev-jl-unsupported", &req_unsupported),
    ] {
        let line = serde_json::to_string(req).expect("request serializes");
        let outcome = session.process_line(&line);
        let values: Vec<Value> = outcome
            .events
            .iter()
            .map(|event| serde_json::to_value(event).expect("event JSON"))
            .collect();
        let direct = compare(req);
        lifecycle_ok &= values.len() == 3
            && values[0]["event"] == json!("started")
            && values[1]["event"] == json!("item")
            && values[2]["event"] == json!("finished")
            && values[1]["item_index"] == json!(0)
            && values[2]["item_count"] == json!(1)
            && values[2]["status"] == values[1]["response"]["status"]
            && values[0]["request_id"] == values[1]["request_id"]
            && values[1]["request_id"] == values[2]["request_id"];
        let expected_response = serde_json::to_value(&direct).expect("response JSON");
        item_matches &= values
            .get(1)
            .is_some_and(|item| item["response"] == expected_response);
        framing_ok_true &= outcome.framing_ok
            && values
                .get(2)
                .is_some_and(|finished| finished["framing_ok"] == json!(true));
        for event in &outcome.events {
            event_lines.push(serde_json::to_string(event).expect("event line"));
        }
        event_values.push(json!({
            "kind": label,
            "line": line,
            "framing_ok": outcome.framing_ok,
            "events": values,
        }));
        unique_responses.push(direct);
        unique_requests.push((label, req));
    }

    // Malformed line: still 3 events with framing_ok=false.
    let malformed_line = "{not valid json";
    let malformed = session.process_line(malformed_line);
    let malformed_values: Vec<Value> = malformed
        .events
        .iter()
        .map(|event| serde_json::to_value(event).expect("malformed event JSON"))
        .collect();
    let malformed_json_response = compare_json(malformed_line);
    let malformed_ok = !malformed.framing_ok
        && malformed_values.len() == 3
        && malformed_values[0]["event"] == json!("started")
        && malformed_values[0]["request_id"].is_null()
        && malformed_values[1]["event"] == json!("item")
        && malformed_values[1]["response"]["outcome"]["error"]["code"] == json!("invalid_json")
        && malformed_values[1]["response"]
            == serde_json::to_value(&malformed_json_response.value).unwrap()
        && malformed_values[2]["event"] == json!("finished")
        && malformed_values[2]["framing_ok"] == json!(false)
        && malformed_values[2]["status"] == json!("failed")
        && malformed_values[2]["error_count"] == json!(1);
    for event in &malformed.events {
        event_lines.push(serde_json::to_string(event).expect("malformed event line"));
    }
    event_values.push(json!({
        "kind": "malformed",
        "line": malformed_line,
        "framing_ok": malformed.framing_ok,
        "events": malformed_values,
    }));

    // Later line after malformed is still processed.
    let after_line = serde_json::to_string(&req_after).expect("request serializes");
    let after_outcome = session.process_line(&after_line);
    let after_values: Vec<Value> = after_outcome
        .events
        .iter()
        .map(|event| serde_json::to_value(event).expect("after event JSON"))
        .collect();
    let after_ok = after_outcome.framing_ok
        && after_values.len() == 3
        && after_values[0]["request_id"] == json!("ev-jl-after")
        && after_values[1]["response"] == serde_json::to_value(compare(&req_after)).unwrap()
        && after_values[2]["framing_ok"] == json!(true);
    for event in &after_outcome.events {
        event_lines.push(serde_json::to_string(event).expect("after event line"));
    }
    event_values.push(json!({
        "kind": "after_malformed",
        "line": after_line,
        "framing_ok": after_outcome.framing_ok,
        "events": after_values,
    }));
    unique_responses.push(compare(&req_after));

    // Duplicate request id within one stream.
    let dup_a = text_request("ev-jl-dup", "alpha\n", "beta\n", TextRules::default());
    let dup_b = text_request("ev-jl-dup", "alpha\n", "gamma\n", TextRules::default());
    let mut dup_session = JsonlSession::new();
    let dup_first = dup_session.process_line(&serde_json::to_string(&dup_a).unwrap());
    let dup_second = dup_session.process_line(&serde_json::to_string(&dup_b).unwrap());
    let dup_first_values: Vec<Value> = dup_first
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    let dup_second_values: Vec<Value> = dup_second
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    let dup_ok = dup_first.framing_ok
        && dup_second.framing_ok
        && dup_first_values.len() == 3
        && dup_second_values.len() == 3
        && dup_first_values[1]["response"] == serde_json::to_value(compare(&dup_a)).unwrap()
        && dup_second_values[1]["response"]["status"] == json!("failed")
        && dup_second_values[1]["response"]["outcome"]["kind"] == json!("error")
        && dup_second_values[1]["response"]["outcome"]["error"]["code"]
            == json!("duplicate_request_id")
        && dup_second_values[1]["response"]["outcome"]["error"]["field"] == json!("request_id")
        && dup_second_values[2]["framing_ok"] == json!(true)
        && compare(&dup_b).status == ResponseStatus::Completed;
    for event in dup_first.events.iter().chain(dup_second.events.iter()) {
        event_lines.push(serde_json::to_string(event).expect("dup event line"));
    }
    event_values.push(json!({
        "kind": "duplicate_stream",
        "first_events": dup_first_values,
        "second_events": dup_second_values,
    }));

    // Reassemble all emitted event lines and verify equality with direct responses.
    let stream = format!("{}\n", event_lines.join("\n"));
    let reassembled = reassemble_jsonl(&stream);
    let mut reassembly_ok = false;
    let mut reassembled_value = Value::Null;
    if let Ok(responses) = &reassembled {
        reassembled_value = serde_json::to_value(responses).unwrap_or(Value::Null);
        let mut expected = unique_responses.clone();
        // malformed response comes from compare_json framing result
        let malformed_resp = malformed_json_response.value.clone();
        // Order: 3 unique requests, malformed, after, duplicate first, duplicate second
        expected.insert(3, malformed_resp);
        expected.push(compare(&dup_a));
        let dup_expected: CompareResponse =
            serde_json::from_value(dup_second_values[1]["response"].clone())
                .expect("duplicate response JSON");
        expected.push(dup_expected);
        reassembly_ok = responses.len() == expected.len()
            && responses
                .iter()
                .zip(expected.iter())
                .all(|(got, want)| got == want)
            && responses.len() == 7
            && responses
                .last()
                .and_then(|response| error_of(response))
                .is_some_and(|error| error.code == SdkErrorCode::DuplicateRequestId);
    }

    // Truncated stream (drop final finished event) -> IncompleteStream.
    let truncated = format!("{}\n", event_lines[..event_lines.len() - 1].join("\n"));
    let truncated_result = reassemble_jsonl(&truncated);
    let truncated_ok = truncated_result
        .as_ref()
        .err()
        .is_some_and(|error| error.code == SdkErrorCode::IncompleteStream);
    let truncated_error = truncated_result.err().map(|error| json!(error));

    ev.check(
        "jsonl.three_events_started_item_finished_per_valid_line",
        lifecycle_ok && framing_ok_true,
        format!(
            "events_recorded={} lifecycle_ok={lifecycle_ok}",
            event_values.len()
        ),
    );
    ev.check(
        "jsonl.item_response_equals_direct_compare",
        item_matches,
        format!(
            "item_matches={item_matches} unique={}",
            unique_requests.len()
        ),
    );
    ev.check(
        "jsonl.malformed_line_three_events_framing_false_later_line_processed",
        malformed_ok && after_ok,
        format!("malformed_ok={malformed_ok} after_ok={after_ok}"),
    );
    ev.check(
        "jsonl.duplicate_later_item_duplicate_request_id",
        dup_ok,
        format!("dup_ok={dup_ok}"),
    );
    ev.check(
        "jsonl.reassembly_equals_compare_responses",
        reassembly_ok,
        format!(
            "reassembly_ok={reassembly_ok} reassembled_count={}",
            reassembled_value.as_array().map(|a| a.len()).unwrap_or(0)
        ),
    );
    ev.check(
        "jsonl.truncated_stream_incomplete_stream",
        truncated_ok,
        format!("error={truncated_error:?}"),
    );

    json!({
        "id": "jsonl_reassembly",
        "description": "JsonlSession lifecycle events, malformed line handling, stream duplicate ids and reassembly equality",
        "observed": {
            "events": event_values,
            "reassembled": reassembled_value,
            "reassembled_error": reassembled.err().map(|error| json!(error)),
            "truncated_error": truncated_error,
        }
    })
}

fn main() {
    let mut ev = Evidence::new();
    let cases = vec![
        case_capabilities(&mut ev),
        case_v09_mixed_batch(&mut ev),
        case_csv_tolerance(&mut ev),
        case_sdk_vs_direct(&mut ev),
        case_edges_and_errors(&mut ev),
        case_same_size_same_mtime(&mut ev),
        case_limits_and_truncation(&mut ev),
        case_directory(&mut ev),
        case_jsonl_reassembly(&mut ev),
    ];

    let feature_dir = cfg!(feature = "directory");
    let run_id = std::env::var("DIFF_ENGINE_RUN_ID").unwrap_or_else(|_| "r3-01".to_owned());
    let generated = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let command = if feature_dir {
        "cargo run --locked --offline -p diff-sdk --features directory --example sdk_evidence"
    } else {
        "cargo run --locked --offline -p diff-sdk --example sdk_evidence"
    };
    let total = ev.passed + ev.failed;
    let all_passed = ev.failed == 0;
    let document = json!({
        "schema": "diff-engine.g2.1.sdk/v1",
        "gate": "G2.1",
        "run_id": run_id,
        "task": "T09",
        "case_id": "V09",
        "product": {
            "name": "diff-sdk",
            "version": env!("CARGO_PKG_VERSION"),
            "sdk_version": SDK_VERSION,
            "protocol_version": PROTOCOL_VERSION,
            "schema_version": SCHEMA_VERSION,
        },
        "toolchain": {
            "package": "diff-sdk",
            "version": env!("CARGO_PKG_VERSION"),
            "edition": "2021",
            "target_os": std::env::consts::OS,
            "target_arch": std::env::consts::ARCH,
            "directory_feature": feature_dir,
        },
        "generated_unix_seconds": generated,
        "command": command,
        "cases": cases,
        "assertions": ev.checks,
        "summary": {
            "total": total,
            "passed": ev.passed,
            "failed": ev.failed,
            "all_assertions_passed": all_passed,
        },
        "all_assertions_passed": all_passed,
        "exit_code": if all_passed { 0 } else { 1 },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&document).expect("evidence JSON serializes")
    );
    if !all_passed {
        eprintln!("sdk_evidence: {} of {} assertions failed", ev.failed, total);
        std::process::exit(1);
    }
}
