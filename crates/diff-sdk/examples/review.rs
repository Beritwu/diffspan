//! Human-readable walkthrough of the public read-only `diff-sdk` API.
//!
//! Runs with the default feature set (directory feature off, printing that the
//! local directory demo is unavailable) and with `--features directory` (which
//! additionally compares two real temporary directories). Temporary files live
//! under `std::env::temp_dir()` and are removed on drop.

use diff_sdk::{
    batch, capabilities, compare, ByteInput, CompareInput, CompareMode, CompareOutcome,
    CompareRequest, CompareResponse, CompareResult, CsvRules, ProfileRef, ResponseStatus,
    SdkErrorCode, SdkRequest, TextRules, PROTOCOL_VERSION, SCHEMA_VERSION, SDK_VERSION,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "directory")]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

const WITHIN_LHS: &str = "id,score\n1,10.00\n2,20.00\n";
const WITHIN_RHS: &str = "id,score\n2,20.00\n1,10.04\n";
const BOUNDARY_RHS: &str = "id,score\n2,20.00\n1,10.05\n";
const OUTSIDE_RHS: &str = "id,score\n2,20.00\n1,10.06\n";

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
            "diff-sdk-review-{label}-{}-{nonce}-{seq}",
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
    std::fs::write(path, bytes).expect("write temp file");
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

fn csv_request(request_id: &str, lhs: &str, rhs: &str) -> SdkRequest {
    let mut request = CompareRequest::new(
        request_id,
        format!("{request_id}.csv"),
        CompareMode::Semantic,
        diff_sdk::SourceInput::new("left/review.csv"),
        diff_sdk::SourceInput::new("right/review.csv"),
    )
    .with_csv_rules(CsvRules::decimal_score("id", "score", "0.05"));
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

fn pair_result(response: &CompareResponse) -> &CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("expected Pair outcome, got {other:?}"),
    }
}

fn print_capabilities() {
    let caps = capabilities();
    let value = serde_json::to_value(&caps).expect("capabilities serialize");
    println!("== capabilities ==");
    println!(
        "schema_version={} sdk_version={} protocol_version={}",
        value["schema_version"], value["sdk_version"], value["protocol_version"]
    );
    println!(
        "read_only={} applicable_always_false={} write_back={}",
        value["read_only"], value["applicable_always_false"], value["write_back"]
    );
    println!(
        "features: batch={} inline_inputs={} file_inputs={} directory_inputs={} jsonl_events={}",
        value["features"]["batch"],
        value["features"]["inline_inputs"],
        value["features"]["file_inputs"],
        value["features"]["directory_inputs"],
        value["features"]["jsonl_events"]
    );
    if let Some(formats) = value["formats"].as_array() {
        println!("formats:");
        for format in formats {
            println!(
                "  - {} available={} input_kinds={} modes={} rules={} adapters={}",
                format["id"],
                format["available"],
                format["input_kinds"],
                format["modes"],
                format["rules"],
                format["adapters"]
            );
            if let Some(reason) = format["unavailable_reason"].as_str() {
                println!("    unavailable_reason: {reason}");
            }
        }
    }
    if let Some(adapters) = value["adapters"].as_array() {
        println!("adapters:");
        for adapter in adapters {
            println!(
                "  - {} version={} available={}",
                adapter["id"], adapter["version"], adapter["available"]
            );
        }
    }
    println!("deferred: {}", value["deferred"]);
    println!("limitations:");
    if let Some(limitations) = value["limitations"].as_object() {
        for (key, text) in limitations {
            println!("  - {key}: {}", text.as_str().unwrap_or_default());
        }
        for key in [
            "read_only_operation",
            "directory_read_only",
            "directory_quick_snapshot_io",
            "content_hash_skipped",
            "directory_budget_scope",
            "sdk_file_reads",
            "batch_partial_semantics",
            "determinism_scope",
        ] {
            assert!(
                limitations.get(key).and_then(|v| v.as_str()).is_some(),
                "limitations.{key} present"
            );
        }
    } else {
        panic!("capabilities.limitations must be present");
    }
    assert_eq!(
        value["schema_version"],
        Value::String(SCHEMA_VERSION.to_owned())
    );
    assert_eq!(value["sdk_version"], Value::String(SDK_VERSION.to_owned()));
    assert_eq!(
        value["protocol_version"],
        Value::String(PROTOCOL_VERSION.to_owned())
    );
    assert_eq!(value["read_only"], Value::Bool(true));
    assert_eq!(value["applicable_always_false"], Value::Bool(true));
    assert_eq!(value["write_back"], Value::Bool(false));
}

fn run_text_demo() {
    println!("\n== text comparison ==");
    let mut request = CompareRequest::new(
        "review-text-1",
        "demo.txt",
        CompareMode::Semantic,
        diff_sdk::SourceInput::new("left/demo.txt"),
        diff_sdk::SourceInput::new("right/demo.txt"),
    )
    .with_text_rules(TextRules {
        ignore_case: true,
        ..TextRules::default()
    });
    request.profile = ProfileRef::new("text/review", "1");
    let req = SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8("Alpha\nbeta\ngamma\n"),
            right: ByteInput::utf8("alpha\nbeta\ndelta\n"),
        },
    };
    let response = compare(&req);
    let result = pair_result(&response);
    println!(
        "request_id={:?} format={:?} status={:?} read_only={} applicable={}",
        response.request_id,
        response.format,
        response.status,
        response.read_only,
        response.applicable
    );
    println!(
        "bytes={:?} basis={:?} semantic={:?} basis={:?} changes={} profile={}/{}",
        result.bytes.verdict,
        result.bytes.basis,
        result.semantic.verdict,
        result.semantic.basis,
        result.changes.len(),
        result.profile_id,
        result.rule_revision
    );
    for change in &result.changes {
        println!(
            "  change kind={:?} importance={:?} left={:?} right={:?}",
            change.kind,
            change.importance,
            change.left.as_ref().map(|l| l.span),
            change.right.as_ref().map(|r| r.span)
        );
    }
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(result.validate(), Ok(()));
    assert_eq!(result.bytes.verdict, diff_sdk::BytesVerdict::Different);
    assert_eq!(
        result.semantic.verdict,
        diff_sdk::SemanticVerdict::Different
    );
    assert!(!result.applicable);
    assert_eq!(result.profile_id, "text/review");
    assert_eq!(result.rule_revision, "1");
}

fn run_csv_demo() {
    println!("\n== CSV tolerance demo (fixed 25-byte review samples, tolerance 0.05) ==");
    let samples = [
        (
            "within",
            WITHIN_RHS,
            diff_sdk::SemanticVerdict::Equivalent,
            diff_sdk::Importance::Minor,
        ),
        (
            "boundary",
            BOUNDARY_RHS,
            diff_sdk::SemanticVerdict::Equivalent,
            diff_sdk::Importance::Minor,
        ),
        (
            "outside",
            OUTSIDE_RHS,
            diff_sdk::SemanticVerdict::Different,
            diff_sdk::Importance::Major,
        ),
    ];
    for (id, rhs, expected_verdict, expected_importance) in samples {
        assert_eq!(WITHIN_LHS.len(), 25);
        assert_eq!(rhs.len(), 25);
        let response = compare(&csv_request(id, WITHIN_LHS, rhs));
        let result = pair_result(&response);
        println!(
            "case={id} status={:?} format={:?} bytes={:?} semantic={:?} basis={:?}",
            response.status,
            response.format,
            result.bytes.verdict,
            result.semantic.verdict,
            result.semantic.basis
        );
        assert_eq!(result.validate(), Ok(()));
        assert_eq!(result.semantic.verdict, expected_verdict);
        assert_eq!(result.changes.len(), 1);
        let change = &result.changes[0];
        let left_span = change.left.as_ref().map(|l| l.span);
        let right_span = change.right.as_ref().map(|r| r.span);
        println!(
            "  change row_key={:?} column={:?} left_value={:?} right_value={:?} records=({:?},{:?}) spans=({:?},{:?}) importance={:?}",
            change.row_key,
            change.column,
            change.left_value,
            change.right_value,
            change.left_record,
            change.right_record,
            left_span,
            right_span,
            change.importance
        );
        assert_eq!(left_span, Some(diff_sdk::ByteSpan::new(11, 16)));
        assert_eq!(right_span, Some(diff_sdk::ByteSpan::new(19, 24)));
        assert_eq!(change.importance, expected_importance);
        assert_eq!(result.profile_id, "csv-score");
        assert_eq!(result.rule_revision, "1");
    }
}

fn run_mixed_batch_demo() {
    println!("\n== mixed batch (text, CSV, unsupported format, missing-file read failure) ==");
    let temp = TempDir::new("mixed-batch");
    let existing = temp.path().join("left.txt");
    write_file(&existing, b"alpha\nbeta\n");
    let missing = temp.path().join("right-missing.txt");
    assert!(!missing.exists());

    let mut text = CompareRequest::new(
        "review-mixed-text",
        "demo.txt",
        CompareMode::Semantic,
        diff_sdk::SourceInput::new("left/demo.txt"),
        diff_sdk::SourceInput::new("right/demo.txt"),
    )
    .with_text_rules(TextRules {
        ignore_case: true,
        ..TextRules::default()
    });
    text.profile = ProfileRef::new("text/review", "1");
    let text = SdkRequest {
        format: None,
        request: text,
        input: CompareInput::Inline {
            left: ByteInput::utf8("Hello\nWorld\n"),
            right: ByteInput::utf8("hello\nworld\n"),
        },
    };

    let csv = csv_request("review-mixed-csv", WITHIN_LHS, BOUNDARY_RHS);

    let mut unsupported = CompareRequest::new(
        "review-mixed-unsupported",
        "demo.xml",
        CompareMode::Semantic,
        diff_sdk::SourceInput::new("left/demo.xml"),
        diff_sdk::SourceInput::new("right/demo.xml"),
    );
    unsupported.profile = ProfileRef::new("text/review", "1");
    let unsupported = SdkRequest {
        format: Some("yaml".to_owned()),
        request: unsupported,
        input: CompareInput::Inline {
            left: ByteInput::utf8("a: 1\n"),
            right: ByteInput::utf8("a: 2\n"),
        },
    };

    let mut read_fail = CompareRequest::new(
        "review-mixed-read-failure",
        "missing.txt",
        CompareMode::Semantic,
        diff_sdk::SourceInput::new("left/left.txt"),
        diff_sdk::SourceInput::new("right/right-missing.txt"),
    );
    read_fail.profile = ProfileRef::new("text/review", "1");
    let read_fail = SdkRequest {
        format: None,
        request: read_fail,
        input: CompareInput::Files {
            left_path: existing.to_string_lossy().into_owned(),
            right_path: missing.to_string_lossy().into_owned(),
        },
    };

    let batch = batch(&[text, csv, unsupported, read_fail]);
    println!(
        "batch total={} succeeded={} failed={} errors={}",
        batch.total,
        batch.succeeded,
        batch.failed,
        batch.errors.len()
    );
    for (index, item) in batch.responses.iter().enumerate() {
        match &item.outcome {
            CompareOutcome::Pair { result } => println!(
                "  [{index}] request_id={:?} format={:?} status={:?} bytes={:?} semantic={:?} changes={}",
                item.request_id,
                item.format,
                item.status,
                result.bytes.verdict,
                result.semantic.verdict,
                result.changes.len()
            ),
            CompareOutcome::Error { error } => println!(
                "  [{index}] request_id={:?} status={:?} error={:?} side={:?} path={:?} message={}",
                item.request_id, item.status, error.code, error.side, error.path, error.message
            ),
            #[cfg(feature = "directory")]
            CompareOutcome::Directory { report } => println!(
                "  [{index}] request_id={:?} status={:?} directory state={:?}",
                item.request_id, item.status, report.state
            ),
            _ => println!(
                "  [{index}] request_id={:?} status={:?} unknown outcome",
                item.request_id, item.status
            ),
        }
    }
    assert_eq!(batch.total, 4);
    assert_eq!(batch.responses.len(), 4);
    assert_eq!(batch.succeeded, 2);
    assert_eq!(batch.failed, 2);
    assert!(batch.errors.is_empty());
    assert_eq!(batch.responses[0].status, ResponseStatus::Completed);
    assert_eq!(batch.responses[1].status, ResponseStatus::Completed);
    assert_eq!(batch.responses[2].status, ResponseStatus::Failed);
    assert_eq!(batch.responses[3].status, ResponseStatus::Failed);
    let text_result = pair_result(&batch.responses[0]);
    assert_eq!(text_result.validate(), Ok(()));
    assert_eq!(
        text_result.semantic.verdict,
        diff_sdk::SemanticVerdict::Equivalent
    );
    let csv_result = pair_result(&batch.responses[1]);
    assert_eq!(csv_result.validate(), Ok(()));
    assert_eq!(
        csv_result.semantic.verdict,
        diff_sdk::SemanticVerdict::Equivalent
    );
    match &batch.responses[2].outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            assert_eq!(error.format.as_deref(), Some("yaml"));
        }
        other => panic!("expected unsupported format error, got {other:?}"),
    }
    match &batch.responses[3].outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::ReadError);
            assert_eq!(error.side, Some(diff_sdk::Side::Right));
            assert_eq!(
                error.path.as_deref(),
                Some(missing.to_string_lossy().as_ref())
            );
        }
        other => panic!("expected read error, got {other:?}"),
    }
}

#[cfg(feature = "directory")]
fn run_directory_demo() {
    println!("\n== directory comparison (directory feature enabled) ==");
    let temp = TempDir::new("directory-demo");
    let left = temp.path().join("left");
    let right = temp.path().join("right");
    write_file(&left.join("same.txt"), b"shared\n");
    write_file(&right.join("same.txt"), b"shared\n");
    write_file(&left.join("changed.txt"), b"alpha\nbeta\n");
    write_file(&right.join("changed.txt"), b"alpha\ngamma\n");
    write_file(&left.join("only-left.txt"), b"removed candidate\n");
    stabilize_directory_mtimes(&left);
    stabilize_directory_mtimes(&right);

    let mut request = CompareRequest::new(
        "review-directory-1",
        "dir",
        CompareMode::Semantic,
        diff_sdk::SourceInput::new("left/dir"),
        diff_sdk::SourceInput::new("right/dir"),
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
    let value = serde_json::to_value(&response).expect("directory response serialize");
    let report = &value["outcome"]["report"];
    println!(
        "request_id={:?} format={:?} status={:?} read_only={} applicable={}",
        response.request_id,
        response.format,
        response.status,
        response.read_only,
        response.applicable
    );
    println!(
        "directory state={} results_valid={} read_only={} adapter_version={} adapter_calls={}",
        report["state"],
        report["results_valid"],
        report["read_only"],
        report["adapter_version"],
        report["adapter_calls"]
    );
    if let Some(entries) = report["entries"].as_array() {
        for entry in entries {
            println!(
                "  entry rel={} outcome={}",
                entry["rel"], entry["outcome"]["kind"]
            );
        }
    }
    assert_eq!(
        response.status,
        ResponseStatus::Completed,
        "AUD-031: clean enumeration with one-sided orphan is Complete"
    );
    assert_eq!(report["state"], Value::String("complete".to_owned()));
    assert_eq!(report["results_valid"], Value::Bool(true));
    assert_eq!(report["read_only"], Value::Bool(true));
    assert_eq!(
        report["adapter_version"],
        Value::String("dir-local/1".to_owned())
    );
    assert!(response.read_only);
    assert!(!response.applicable);
    println!(
        "note: CompareResponse.read_only={} means the SDK operation does not write; \
         DirectoryReport.read_only={} is a before/after snapshot-consistency proof \
         (false when content_hash_skipped/drift/time_ms=0) and Partial reports with \
         unreadable files or directory links may still be true.",
        response.read_only, report["read_only"]
    );
}

#[cfg(not(feature = "directory"))]
fn run_directory_demo() {
    println!("\n== directory demonstration unavailable ==");
    println!(
        "This build of diff-sdk does not enable the optional `directory` feature; \
         local_directory inputs report UnsupportedFormat and capabilities report available=false."
    );
    let caps = serde_json::to_value(capabilities()).expect("capabilities JSON");
    assert_eq!(caps["features"]["directory_inputs"], Value::Bool(false));
    let dir_fmt = caps["formats"]
        .as_array()
        .unwrap()
        .iter()
        .find(|format| format["id"] == Value::String("local_directory".to_owned()))
        .expect("local_directory format listed");
    assert_eq!(dir_fmt["available"], Value::Bool(false));

    let mut request = CompareRequest::new(
        "review-directory-unavailable",
        "dir",
        CompareMode::Semantic,
        diff_sdk::SourceInput::new("left/dir"),
        diff_sdk::SourceInput::new("right/dir"),
    )
    .with_text_rules(TextRules::default());
    request.profile = ProfileRef::new("text/review", "1");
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
    match &response.outcome {
        CompareOutcome::Error { error } => {
            println!(
                "local_directory request -> status={:?} error={:?} message={}",
                response.status, error.code, error.message
            );
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
        }
        other => panic!("expected unsupported format error, got {other:?}"),
    }
    println!(
        "Run with `cargo run --locked --offline -p diff-sdk --features directory --example review` \
         to execute the directory demo."
    );
}

fn main() {
    println!("diff-sdk review example (read-only)\n");
    print_capabilities();
    run_text_demo();
    run_csv_demo();
    run_mixed_batch_demo();
    run_directory_demo();
    println!("\nreview example completed successfully.");
}
