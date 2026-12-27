//! Integration tests for the read-only local directory scheduler (G1.3 T08 / V08).

#![cfg(feature = "directory")]

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_core::{
    compare_pair, Basis, BytesVerdict, CompareInputs, CompareMode, CompareOptions, CompareRequest,
    CompareResult, CoverageState, CsvColumnType, CsvKeyType, CsvRowOrder, CsvRules,
    DuplicateKeyPolicy, ErrorCode, FallbackReason, Fallbacks, GapReason, Importance, LimitKind,
    Limits, ProfileRef, QuickVerdict, RuleSpec, RunState, SemanticVerdict, SourceInput, TextRules,
};
use diff_local::scan::{
    compare_directories, compare_directories_observed, file_request, AdapterCalls, AdapterKind,
    DirectoryEvent, DirectoryOptions, DirectoryState, FileFacts, PairOutcome, PairReport,
    SemanticSkip, UnknownReason, ADAPTER_VERSION, DEFAULT_SEMANTIC_THRESHOLD_BYTES,
};
use serde_json::Value;

const MTIME_SECONDS: u64 = 1_700_000_000;
const WITHIN_LHS: &str = "id,score\n1,10.00\n2,20.00\n";
const WITHIN_RHS: &str = "id,score\n2,20.00\n1,10.04\n";
const BOUNDARY_RHS: &str = "id,score\n2,20.00\n1,10.05\n";
const OUTSIDE_RHS: &str = "id,score\n2,20.00\n1,10.06\n";
const FIXED_LEN: usize = 25;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-engine-t08-{label}-{}-{nonce}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn review_json_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/review.json")
}

fn load_and_assert_review_strings() {
    let text = std::fs::read_to_string(review_json_path()).expect("review.json readable");
    let value: Value = serde_json::from_str(&text).expect("review.json parses");
    assert_eq!(value["mtime_seconds"].as_u64(), Some(MTIME_SECONDS));
    let profile = &value["profile"];
    assert_eq!(profile["id"].as_str(), Some("csv-score"));
    assert_eq!(profile["revision"].as_str(), Some("1"));
    assert_eq!(profile["key"].as_str(), Some("id"));
    assert_eq!(profile["key_type"].as_str(), Some("text"));
    assert_eq!(profile["order"].as_str(), Some("unordered"));
    assert_eq!(profile["column"].as_str(), Some("score"));
    assert_eq!(profile["type"].as_str(), Some("decimal"));
    assert_eq!(profile["absolute_tolerance"].as_str(), Some("0.05"));
    assert_eq!(profile["duplicate_keys"].as_str(), Some("ambiguous"));
    let cases = value["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 3);
    for (id, lhs, rhs) in [
        ("within", WITHIN_LHS, WITHIN_RHS),
        ("boundary", WITHIN_LHS, BOUNDARY_RHS),
        ("outside", WITHIN_LHS, OUTSIDE_RHS),
    ] {
        let case = cases
            .iter()
            .find(|case| case["request_id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("case {id} present"));
        assert_eq!(case["scope"].as_str(), Some(&format!("{id}.csv")[..]));
        assert_eq!(case["lhs"].as_str(), Some(lhs));
        assert_eq!(case["rhs"].as_str(), Some(rhs));
        assert_eq!(case["mode"].as_str(), Some("semantic"));
        assert_eq!(lhs.len(), FIXED_LEN);
        assert_eq!(rhs.len(), FIXED_LEN);
    }
}

fn csv_template(mode: CompareMode) -> CompareRequest {
    let rules = CsvRules {
        key: "id".to_owned(),
        key_type: CsvKeyType::Text,
        order: CsvRowOrder::Unordered,
        column: "score".to_owned(),
        value_type: CsvColumnType::Decimal,
        absolute_tolerance: Some("0.05".to_owned()),
        duplicate_keys: DuplicateKeyPolicy::Ambiguous,
        delimiter: None,
    };
    let mut request = CompareRequest::new(
        "dir",
        "dir",
        mode,
        SourceInput::new("left/dir"),
        SourceInput::new("right/dir"),
    );
    request.profile = ProfileRef::new("csv-score", "1");
    request.rules = RuleSpec {
        text: TextRules::default(),
        csv: Some(rules),
        ..RuleSpec::default()
    };
    request.options = CompareOptions {
        include_changes: true,
    };
    request.limits = Limits::default();
    request.fallbacks = Fallbacks::default();
    request
}

fn write_file_with_mtime(path: &Path, bytes: &[u8], seconds: u64) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
        .unwrap();
    drop(file);
    let meta = std::fs::metadata(path).unwrap();
    assert_eq!(meta.len(), bytes.len() as u64);
    let modified = meta.modified().unwrap();
    let secs = modified
        .duration_since(UNIX_EPOCH)
        .expect("mtime after epoch")
        .as_secs();
    assert_eq!(secs, seconds, "mtime readback for {}", path.display());
}

fn write_file_with_system_time(path: &Path, bytes: &[u8], time: SystemTime) -> SystemTime {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(time).unwrap();
    drop(file);
    let meta = std::fs::metadata(path).unwrap();
    assert_eq!(meta.len(), bytes.len() as u64);
    meta.modified().expect("modified time readback")
}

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

#[cfg(not(windows))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    let file = std::fs::File::open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

/// Set every real directory below and including `root` to the fixed test mtime,
/// post-order, so NTFS lazy directory timestamp updates cannot make before and
/// after snapshots diverge for fixture-creation reasons.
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
                    let _ = set_directory_mtime(&child, MTIME_SECONDS);
                }
            }
        }
    }
    walk(root);
    let _ = set_directory_mtime(root, MTIME_SECONDS);
}

fn write_fixed_sample_dirs(root: &Path) -> (PathBuf, PathBuf) {
    let left = root.join("left");
    let right = root.join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    for (name, lhs, rhs) in [
        ("within.csv", WITHIN_LHS, WITHIN_RHS),
        ("boundary.csv", WITHIN_LHS, BOUNDARY_RHS),
        ("outside.csv", WITHIN_LHS, OUTSIDE_RHS),
    ] {
        write_file_with_mtime(&left.join(name), lhs.as_bytes(), MTIME_SECONDS);
        write_file_with_mtime(&right.join(name), rhs.as_bytes(), MTIME_SECONDS);
    }
    stabilize_directory_mtimes(root);
    (left, right)
}

fn standalone_result(
    template: &CompareRequest,
    rel: &str,
    left_bytes: &[u8],
    right_bytes: &[u8],
    size: u64,
    mtime: Option<i64>,
) -> CompareResult {
    let left_facts = FileFacts::from_bytes(size, mtime, left_bytes);
    let right_facts = FileFacts::from_bytes(size, mtime, right_bytes);
    let request = file_request(template, rel, &left_facts, &right_facts);
    let never = AtomicBool::new(false);
    compare_pair(
        &request,
        CompareInputs {
            left: left_bytes,
            right: right_bytes,
        },
        &never,
    )
}

fn report_entry<'a>(report: &'a diff_local::scan::DirectoryReport, rel: &str) -> &'a PairReport {
    report
        .entries
        .iter()
        .find(|entry| entry.rel == rel)
        .unwrap_or_else(|| panic!("entry `{rel}` present in report"))
}

struct NoopControl;
impl diff_local::scan::DirectoryControl for NoopControl {
    fn is_cancelled(&self) -> bool {
        false
    }
}

fn compared(
    entry: &PairReport,
) -> (
    &CompareResult,
    AdapterKind,
    Option<&CompareResult>,
    Option<SemanticSkip>,
) {
    match &entry.outcome {
        PairOutcome::Compared {
            result,
            adapter,
            quick,
            semantic_skip,
        } => (result, *adapter, quick.as_ref(), *semantic_skip),
        other => panic!("expected Compared for {}, got {other:?}", entry.rel),
    }
}

fn assert_result_valid(result: &CompareResult) {
    assert!(
        result.validate().is_ok(),
        "result must validate: {:?}",
        result.validate()
    );
}

fn replace_file_with_same_metadata(path: &Path, bytes: &[u8], seconds: u64) {
    let file_name = path.file_name().unwrap().to_string_lossy().into_owned();
    let tmp = path.with_file_name(format!("{file_name}.tmp-replace"));
    std::fs::write(&tmp, bytes).unwrap();
    let file = std::fs::File::options().write(true).open(&tmp).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
        .unwrap();
    drop(file);
    std::fs::rename(&tmp, path).unwrap();
    let meta = std::fs::metadata(path).unwrap();
    assert_eq!(meta.len(), bytes.len() as u64);
    let secs = meta
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(secs, seconds);
}

fn create_junction(link: &Path, target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map_err(|error| format!("failed to spawn cmd /C mklink /J: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "mklink /J failed with {:?}: stdout=`{}` stderr=`{}`",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ))
        }
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link).map_err(|error| format!("symlink failed: {error}"))
    }
}

fn write_padded_csv_pair(root: &Path, target_size: usize) -> (PathBuf, PathBuf) {
    let prefix_left = "id,score,pad\n1,10.00,\"";
    let prefix_right = "id,score,pad\n1,10.04,\"";
    let suffix = "\"\n";
    let pad_len = target_size
        .checked_sub(prefix_left.len() + suffix.len())
        .expect("target size large enough for csv scaffolding");
    let pad = " ".repeat(pad_len);
    let left_content = format!("{prefix_left}{pad}{suffix}");
    let right_content = format!("{prefix_right}{pad}{suffix}");
    assert_eq!(left_content.len(), target_size);
    assert_eq!(right_content.len(), target_size);
    let left_root = root.join("left");
    let right_root = root.join("right");
    write_file_with_mtime(
        &left_root.join("sample.csv"),
        left_content.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right_root.join("sample.csv"),
        right_content.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root);
    (left_root, right_root)
}

#[test]
fn directories_match_standalone_for_fixed_csv_samples() {
    load_and_assert_review_strings();
    let root = TempRoot::new("parity");
    let (left, right) = write_fixed_sample_dirs(root.path());

    for side in [&left, &right] {
        for name in ["within.csv", "boundary.csv", "outside.csv"] {
            let meta = std::fs::metadata(side.join(name)).unwrap();
            assert_eq!(meta.len(), FIXED_LEN as u64);
            let secs = meta
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            assert_eq!(secs, MTIME_SECONDS);
        }
    }

    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template.clone());
    assert_eq!(
        options.semantic_threshold_bytes,
        DEFAULT_SEMANTIC_THRESHOLD_BYTES
    );
    assert_eq!(options.semantic_threshold_bytes, 4_194_304);
    assert!(!options.quick_skip_on_metadata_match);

    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);

    assert_eq!(report.adapter_version, ADAPTER_VERSION);
    assert_eq!(report.adapter_version, "dir-local/1");
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert_eq!(report.mode, CompareMode::Semantic);
    assert_eq!(report.profile_id, "csv-score");
    assert_eq!(report.rule_revision, "1");
    assert_eq!(
        report.adapter_calls,
        AdapterCalls {
            csv: 3,
            text: 0,
            total: 3
        }
    );
    assert!(report.scan_issues.is_empty());
    assert!(report.drift.is_none());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
    assert_eq!(report.left_before.entries.len(), 3);
    assert_eq!(report.right_before.entries.len(), 3);
    for entry in &report.left_before.entries {
        assert!(!entry.is_dir);
        assert!(!entry.is_link);
        assert_eq!(entry.size, FIXED_LEN as u64);
        assert_eq!(entry.mtime_unix_seconds, Some(MTIME_SECONDS as i64));
        assert!(entry
            .content_revision
            .as_deref()
            .is_some_and(|rev| rev.starts_with("blake3:")));
        assert!(entry.error.is_none());
    }
    assert_eq!(
        report
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect::<Vec<_>>(),
        vec!["boundary.csv", "outside.csv", "within.csv"]
    );

    for (rel, rhs, semantic_verdict, importance) in [
        (
            "within.csv",
            WITHIN_RHS,
            SemanticVerdict::Equivalent,
            Importance::Minor,
        ),
        (
            "boundary.csv",
            BOUNDARY_RHS,
            SemanticVerdict::Equivalent,
            Importance::Minor,
        ),
        (
            "outside.csv",
            OUTSIDE_RHS,
            SemanticVerdict::Different,
            Importance::Major,
        ),
    ] {
        let entry = report_entry(&report, rel);
        let (result, adapter, quick, semantic_skip) = compared(entry);
        assert_eq!(adapter, AdapterKind::Csv);
        assert!(semantic_skip.is_none());
        assert_result_valid(result);
        assert_eq!(result.mode, CompareMode::Semantic);
        assert_eq!(result.request_id, format!("dir:{rel}"));
        assert_eq!(result.scope, rel);
        assert_eq!(result.left.locator, format!("left/{rel}"));
        assert_eq!(result.right.locator, format!("right/{rel}"));
        assert_eq!(result.state, RunState::Completed);
        assert_eq!(result.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result.bytes.basis, Basis::Bytewise);
        assert_eq!(result.bytes.coverage, CoverageState::Complete);
        assert_eq!(result.semantic.verdict, semantic_verdict);
        assert_eq!(result.semantic.basis, Basis::CsvCells);
        assert_eq!(result.semantic.coverage, CoverageState::Complete);
        assert_eq!(result.coverage.state, CoverageState::Complete);
        assert!(result.coverage.reason.is_none());
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.total_changes, Some(1));
        let change = &result.changes[0];
        assert_eq!(change.importance, importance);
        assert_eq!(change.row_key.as_deref(), Some("1"));
        assert_eq!(change.column.as_deref(), Some("score"));
        assert_eq!(change.left_value.as_deref(), Some("10.00"));
        let left_span = change.left.as_ref().unwrap().span;
        let right_span = change.right.as_ref().unwrap().span;
        assert_eq!((left_span.start, left_span.end), (11, 16));
        assert_eq!((right_span.start, right_span.end), (19, 24));
        assert_eq!(change.left_record, Some(1));
        assert_eq!(change.right_record, Some(2));
        assert!(!result.applicable);

        let quick = quick.expect("metadata proof quick result present");
        assert_result_valid(quick);
        assert_eq!(quick.mode, CompareMode::Quick);
        let metadata = quick.metadata.as_ref().expect("quick metadata present");
        assert_eq!(metadata.verdict, QuickVerdict::MetadataMatch);
        assert!(metadata.size_equal);
        assert_eq!(metadata.mtime_equal, Some(true));
        assert_eq!(quick.bytes.verdict, BytesVerdict::Unknown);
        assert_eq!(quick.bytes.basis, Basis::Metadata);
        assert_eq!(quick.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(quick.semantic.basis, Basis::Metadata);
        assert_eq!(quick.coverage.state, CoverageState::None);
        assert_eq!(quick.coverage.reason, Some(GapReason::QuickMetadataOnly));
        assert_eq!(
            quick.coverage.unchecked_left,
            vec![diff_core::ByteSpan::new(0, FIXED_LEN as u64)]
        );
        assert_eq!(
            quick.coverage.unchecked_right,
            vec![diff_core::ByteSpan::new(0, FIXED_LEN as u64)]
        );

        let standalone = standalone_result(
            &template,
            rel,
            WITHIN_LHS.as_bytes(),
            rhs.as_bytes(),
            FIXED_LEN as u64,
            Some(MTIME_SECONDS as i64),
        );
        assert_result_valid(&standalone);
        assert_eq!(&standalone, result, "full CompareResult equality for {rel}");
        assert_eq!(
            serde_json::to_value(&standalone).unwrap(),
            serde_json::to_value(result).unwrap(),
            "serialized CompareResult equality for {rel}"
        );
    }
}

#[test]
fn quick_skip_policy_and_quick_mode() {
    load_and_assert_review_strings();
    let root = TempRoot::new("quick");
    let (left, right) = write_fixed_sample_dirs(root.path());
    let template = csv_template(CompareMode::Semantic);
    let cancel = diff_local::scan::DirectoryCancel::new();

    let default_options = DirectoryOptions::new(template.clone());
    let report = compare_directories(&left, &right, &default_options, &cancel);
    assert_eq!(report.adapter_calls.total, 3);
    for rel in ["within.csv", "boundary.csv", "outside.csv"] {
        let (result, adapter, quick, semantic_skip) = compared(report_entry(&report, rel));
        assert_eq!(adapter, AdapterKind::Csv);
        assert!(semantic_skip.is_none());
        assert!(result.semantic.verdict != SemanticVerdict::Unknown);
        let quick = quick.unwrap();
        assert!(quick
            .metadata
            .as_ref()
            .is_some_and(|m| m.verdict == QuickVerdict::MetadataMatch));
        assert_eq!(
            quick.coverage.unchecked_left,
            vec![diff_core::ByteSpan::new(0, FIXED_LEN as u64)]
        );
        assert_eq!(
            quick.coverage.unchecked_right,
            vec![diff_core::ByteSpan::new(0, FIXED_LEN as u64)]
        );
    }

    let mut options_on = DirectoryOptions::new(template.clone());
    options_on.quick_skip_on_metadata_match = true;
    let report_on = compare_directories(&left, &right, &options_on, &cancel);
    assert_eq!(report_on.state, DirectoryState::Partial);
    assert!(report_on.results_valid);
    assert!(report_on.read_only);
    assert_eq!(report_on.adapter_calls, AdapterCalls::default());
    assert_eq!(report_on.entries.len(), 3);
    for entry in &report_on.entries {
        let (result, adapter, quick, semantic_skip) = compared(entry);
        assert_eq!(adapter, AdapterKind::None);
        assert_eq!(semantic_skip, Some(SemanticSkip::QuickMetadataMatch));
        assert!(quick.is_some());
        assert_result_valid(result);
        assert_eq!(result.mode, CompareMode::Quick);
        let metadata = result.metadata.as_ref().unwrap();
        assert_eq!(metadata.verdict, QuickVerdict::MetadataMatch);
        assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
        assert_eq!(result.bytes.basis, Basis::Metadata);
        assert_eq!(result.bytes.coverage, CoverageState::None);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(result.semantic.basis, Basis::Metadata);
        assert_eq!(result.semantic.coverage, CoverageState::None);
        assert_eq!(result.coverage.state, CoverageState::None);
        assert_eq!(result.coverage.reason, Some(GapReason::QuickMetadataOnly));
        assert_eq!(
            result.coverage.unchecked_left,
            vec![diff_core::ByteSpan::new(0, FIXED_LEN as u64)]
        );
        assert_eq!(
            result.coverage.unchecked_right,
            vec![diff_core::ByteSpan::new(0, FIXED_LEN as u64)]
        );
        assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
        assert_ne!(result.semantic.verdict, SemanticVerdict::Different);
        assert_ne!(result.bytes.verdict, BytesVerdict::Same);
        assert_ne!(result.bytes.verdict, BytesVerdict::Different);
    }

    let quick_template = csv_template(CompareMode::Quick);
    let quick_options = DirectoryOptions::new(quick_template);
    let quick_report = compare_directories(&left, &right, &quick_options, &cancel);
    assert_eq!(quick_report.state, DirectoryState::Complete);
    assert!(quick_report.results_valid);
    assert!(quick_report.read_only);
    assert_eq!(quick_report.adapter_calls, AdapterCalls::default());
    assert_eq!(quick_report.entries.len(), 3);
    for entry in &quick_report.entries {
        let (result, adapter, quick, semantic_skip) = compared(entry);
        assert_eq!(adapter, AdapterKind::None);
        assert!(quick.is_none());
        assert!(semantic_skip.is_none());
        assert_result_valid(result);
        assert_eq!(result.mode, CompareMode::Quick);
        assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert!(result
            .metadata
            .as_ref()
            .is_some_and(|m| m.verdict == QuickVerdict::MetadataMatch));
        assert_eq!(
            result.coverage.unchecked_left,
            vec![diff_core::ByteSpan::new(0, FIXED_LEN as u64)]
        );
        assert_eq!(
            result.coverage.unchecked_right,
            vec![diff_core::ByteSpan::new(0, FIXED_LEN as u64)]
        );
    }

    // Metadata mismatch must still run the full semantic comparison.
    let root_mismatch = TempRoot::new("quick-mismatch");
    let (left2, right2) = write_fixed_sample_dirs(root_mismatch.path());
    write_file_with_mtime(
        &right2.join("within.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS + 1,
    );
    stabilize_directory_mtimes(root_mismatch.path());
    let mismatch_report = compare_directories(&left2, &right2, &options_on, &cancel);
    assert_eq!(mismatch_report.state, DirectoryState::Partial);
    assert_eq!(
        mismatch_report.adapter_calls,
        AdapterCalls {
            csv: 1,
            text: 0,
            total: 1
        }
    );
    let entry = report_entry(&mismatch_report, "within.csv");
    let (result, adapter, quick, semantic_skip) = compared(entry);
    assert_eq!(adapter, AdapterKind::Csv);
    assert!(semantic_skip.is_none());
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(
        quick.unwrap().metadata.as_ref().unwrap().verdict,
        QuickVerdict::MetadataDifferent
    );
    for rel in ["boundary.csv", "outside.csv"] {
        let (_, adapter_other, _, skip_other) = compared(report_entry(&mismatch_report, rel));
        assert_eq!(adapter_other, AdapterKind::None);
        assert_eq!(skip_other, Some(SemanticSkip::QuickMetadataMatch));
    }

    // Exact template ignores the semantic threshold.
    let mut exact_options = DirectoryOptions::new(csv_template(CompareMode::Exact));
    exact_options.semantic_threshold_bytes = 0;
    let exact_report = compare_directories(&left, &right, &exact_options, &cancel);
    assert_eq!(exact_report.state, DirectoryState::Complete);
    assert_eq!(exact_report.adapter_calls, AdapterCalls::default());
    for entry in &exact_report.entries {
        let (result, adapter, quick, semantic_skip) = compared(entry);
        assert_eq!(adapter, AdapterKind::None);
        assert!(semantic_skip.is_none());
        assert_eq!(result.mode, CompareMode::Exact);
        assert_eq!(result.coverage.state, CoverageState::Complete);
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
        assert!(quick.is_some());
        assert_result_valid(result);
    }
}

#[test]
fn semantic_threshold_boundaries_and_zero_threshold() {
    load_and_assert_review_strings();
    let template = csv_template(CompareMode::Semantic);
    assert_eq!(template.limits.read_bytes, 64 * 1024 * 1024);
    assert_eq!(template.limits.decode_item_bytes, 4 * 1024 * 1024);
    let cancel = diff_local::scan::DirectoryCancel::new();

    // 4,194,303 bytes with default threshold 4,194,304 executes the adapter.
    let root_exec = TempRoot::new("threshold-exec");
    let (left, right) = write_padded_csv_pair(root_exec.path(), 4_194_303);
    assert_eq!(
        std::fs::metadata(left.join("sample.csv")).unwrap().len(),
        4_194_303
    );
    assert_eq!(
        std::fs::metadata(right.join("sample.csv")).unwrap().len(),
        4_194_303
    );
    let options = DirectoryOptions::new(template.clone());
    let report = compare_directories(&left, &right, &options, &cancel);
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert_eq!(
        report.adapter_calls,
        AdapterCalls {
            csv: 1,
            text: 0,
            total: 1
        }
    );
    let entry = report_entry(&report, "sample.csv");
    let (result, adapter, quick, semantic_skip) = compared(entry);
    assert_eq!(adapter, AdapterKind::Csv);
    assert!(semantic_skip.is_none());
    assert_result_valid(result);
    assert_eq!(result.mode, CompareMode::Semantic);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.bytes.coverage, CoverageState::Complete);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(result.semantic.basis, Basis::CsvCells);
    assert_eq!(result.semantic.coverage, CoverageState::Complete);
    assert_eq!(result.coverage.state, CoverageState::Complete);
    assert_eq!(result.changes.len(), 1);
    assert_eq!(result.changes[0].importance, Importance::Minor);
    assert_eq!(result.changes[0].row_key.as_deref(), Some("1"));
    assert_eq!(result.changes[0].column.as_deref(), Some("score"));
    assert_eq!(result.changes[0].left_value.as_deref(), Some("10.00"));
    assert_eq!(result.changes[0].right_value.as_deref(), Some("10.04"));
    assert_eq!(result.total_changes, Some(1));
    assert!(quick.is_some());
    assert_eq!(
        quick.unwrap().metadata.as_ref().unwrap().verdict,
        QuickVerdict::MetadataMatch
    );

    // 4,194,304 and 4,194,305 bytes with default threshold skip semantic.
    for target in [4_194_304_u64, 4_194_305_u64] {
        let root_skip = TempRoot::new(&format!("threshold-{target}"));
        let (left_s, right_s) = write_padded_csv_pair(root_skip.path(), target as usize);
        assert_eq!(
            std::fs::metadata(left_s.join("sample.csv")).unwrap().len(),
            target
        );
        let report_s = compare_directories(&left_s, &right_s, &options, &cancel);
        assert_eq!(report_s.state, DirectoryState::Partial);
        assert!(report_s.results_valid);
        assert!(report_s.read_only);
        assert_eq!(report_s.adapter_calls, AdapterCalls::default());
        let entry_s = report_entry(&report_s, "sample.csv");
        let (result_s, adapter_s, quick_s, skip_s) = compared(entry_s);
        assert_eq!(adapter_s, AdapterKind::None);
        assert_eq!(
            skip_s,
            Some(SemanticSkip::ThresholdExceeded {
                threshold_bytes: 4_194_304,
                left_size: target,
                right_size: target
            })
        );
        assert!(quick_s.is_some());
        assert_result_valid(result_s);
        assert_eq!(result_s.mode, CompareMode::Semantic);
        assert_eq!(result_s.bytes.verdict, BytesVerdict::Different);
        assert_eq!(result_s.bytes.basis, Basis::Bytewise);
        assert_eq!(result_s.bytes.coverage, CoverageState::Complete);
        assert_eq!(result_s.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(result_s.semantic.basis, Basis::None);
        assert_eq!(result_s.semantic.coverage, CoverageState::None);
        assert_eq!(result_s.coverage.bytes, CoverageState::Complete);
        assert_eq!(result_s.coverage.semantic, CoverageState::None);
        assert_eq!(result_s.coverage.state, CoverageState::Partial);
        assert_eq!(
            result_s.coverage.reason,
            Some(GapReason::SemanticThresholdExceeded)
        );
        assert!(result_s.adapter_version.is_none());
        assert_eq!(result_s.errors.len(), 1);
        let error = &result_s.errors[0];
        assert_eq!(error.code, ErrorCode::LimitExceeded);
        assert_eq!(error.limit, None);
        assert_eq!(error.side, Some(diff_core::Side::Left));
        assert!(error.message.contains("semantic adapter skipped"));
        assert!(error.message.contains(&format!("input size {target}")));
        assert!(error.message.contains("threshold 4194304"));
        if let Some(total) = result_s.total_changes {
            assert!(total >= result_s.changes.len() as u64);
        }
        assert_ne!(result_s.semantic.verdict, SemanticVerdict::Equivalent);
        assert_ne!(result_s.semantic.verdict, SemanticVerdict::Different);
    }

    // Threshold 0 skips even a 25-byte sample; the byte conclusion is kept.
    let root_zero = TempRoot::new("threshold-zero");
    let left_zero = root_zero.path().join("left");
    let right_zero = root_zero.path().join("right");
    write_file_with_mtime(
        &left_zero.join("sample.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right_zero.join("sample.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root_zero.path());
    let mut zero_options = DirectoryOptions::new(template);
    zero_options.semantic_threshold_bytes = 0;
    let zero_report = compare_directories(&left_zero, &right_zero, &zero_options, &cancel);
    assert_eq!(zero_report.state, DirectoryState::Partial);
    assert!(zero_report.results_valid);
    assert!(zero_report.read_only);
    assert_eq!(zero_report.adapter_calls, AdapterCalls::default());
    let (zero_result, zero_adapter, _, zero_skip) =
        compared(report_entry(&zero_report, "sample.csv"));
    assert_eq!(zero_adapter, AdapterKind::None);
    assert_eq!(
        zero_skip,
        Some(SemanticSkip::ThresholdExceeded {
            threshold_bytes: 0,
            left_size: 25,
            right_size: 25
        })
    );
    assert_result_valid(zero_result);
    assert_eq!(zero_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(zero_result.bytes.basis, Basis::Bytewise);
    assert_eq!(zero_result.bytes.coverage, CoverageState::Complete);
    assert_eq!(zero_result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(zero_result.semantic.basis, Basis::None);
    assert_eq!(zero_result.coverage.state, CoverageState::Partial);
    assert_eq!(
        zero_result.coverage.reason,
        Some(GapReason::SemanticThresholdExceeded)
    );
    assert_eq!(zero_result.errors.len(), 1);
    assert_eq!(zero_result.errors[0].code, ErrorCode::LimitExceeded);
    assert_eq!(zero_result.errors[0].side, Some(diff_core::Side::Left));
    assert!(zero_result.errors[0]
        .message
        .contains("semantic adapter skipped: input size 25 >= threshold 0"));
    assert!(zero_result.adapter_version.is_none());
}

#[test]
fn type_conflicts_orphans_nested_and_empty_directories() {
    load_and_assert_review_strings();
    let cancel = diff_local::scan::DirectoryCancel::new();
    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template.clone());

    // Left file vs right directory.
    let root_conflict = TempRoot::new("type-conflict");
    let left = root_conflict.path().join("left");
    let right = root_conflict.path().join("right");
    write_file_with_mtime(&left.join("conflict"), b"x", MTIME_SECONDS);
    write_file_with_mtime(
        &right.join("conflict").join("child.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root_conflict.path());
    let report = compare_directories(&left, &right, &options, &cancel);
    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].rel, "conflict");
    match &report.entries[0].outcome {
        PairOutcome::TypeConflict {
            left_is_dir,
            right_is_dir,
            detail,
        } => {
            assert!(!left_is_dir);
            assert!(*right_is_dir);
            assert!(detail.contains("file"));
            assert!(detail.contains("directory"));
        }
        other => panic!("expected TypeConflict, got {other:?}"),
    }
    assert!(!report
        .entries
        .iter()
        .any(|entry| entry.rel.contains("child")));

    // Reverse: left directory vs right file.
    let root_reverse = TempRoot::new("type-conflict-rev");
    let left_r = root_reverse.path().join("left");
    let right_r = root_reverse.path().join("right");
    write_file_with_mtime(
        &left_r.join("conflict").join("child.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(&right_r.join("conflict"), b"x", MTIME_SECONDS);
    stabilize_directory_mtimes(root_reverse.path());
    let report_r = compare_directories(&left_r, &right_r, &options, &cancel);
    assert_eq!(report_r.state, DirectoryState::Partial);
    assert_eq!(report_r.adapter_calls, AdapterCalls::default());
    assert_eq!(report_r.entries.len(), 1);
    assert_eq!(report_r.entries[0].rel, "conflict");
    match &report_r.entries[0].outcome {
        PairOutcome::TypeConflict {
            left_is_dir,
            right_is_dir,
            detail,
        } => {
            assert!(*left_is_dir);
            assert!(!right_is_dir);
            assert!(detail.contains("directory"));
            assert!(detail.contains("file"));
        }
        other => panic!("expected reverse TypeConflict, got {other:?}"),
    }
    assert!(!report_r
        .entries
        .iter()
        .any(|entry| entry.rel.contains("child")));

    // Real orphan files on a complete scan are presence claims, not deletions.
    let root_orphan = TempRoot::new("orphan");
    let left_o = root_orphan.path().join("left");
    let right_o = root_orphan.path().join("right");
    write_file_with_mtime(&left_o.join("only_left.csv"), b"left", MTIME_SECONDS);
    write_file_with_mtime(&right_o.join("only_right.csv"), b"right", MTIME_SECONDS);
    stabilize_directory_mtimes(root_orphan.path());
    let report_o = compare_directories(&left_o, &right_o, &options, &cancel);
    // AUD-031: a clean LeftOnly/RightOnly presence difference on a complete,
    // issue-free scan is a valid presence claim, not a coverage gap, so the
    // report state stays Complete.
    assert_eq!(
        report_o.state,
        DirectoryState::Complete,
        "clean LeftOnly/RightOnly must not degrade to Partial"
    );
    assert!(report_o.results_valid);
    assert!(report_o.read_only);
    assert!(report_o.scan_issues.is_empty());
    assert!(report_o.drift.is_none());
    assert_eq!(report_o.adapter_calls, AdapterCalls::default());
    assert_eq!(
        report_o
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect::<Vec<_>>(),
        vec!["only_left.csv", "only_right.csv"]
    );
    assert_eq!(
        report_o.entries[0].outcome,
        PairOutcome::LeftOnly { is_dir: false }
    );
    assert_eq!(
        report_o.entries[1].outcome,
        PairOutcome::RightOnly { is_dir: false }
    );

    // Empty directories on both sides complete with no entries.
    let root_empty = TempRoot::new("empty");
    let left_e = root_empty.path().join("left");
    let right_e = root_empty.path().join("right");
    std::fs::create_dir_all(left_e.join("sub")).unwrap();
    std::fs::create_dir_all(right_e.join("sub")).unwrap();
    stabilize_directory_mtimes(root_empty.path());
    let report_e = compare_directories(&left_e, &right_e, &options, &cancel);
    assert_eq!(report_e.state, DirectoryState::Complete);
    assert!(report_e.results_valid);
    assert!(report_e.read_only);
    assert!(report_e.entries.is_empty());
    assert_eq!(report_e.adapter_calls, AdapterCalls::default());
    assert!(report_e.drift.is_none());
    assert_eq!(report_e.left_before, report_e.left_after);
    assert!(report_e
        .left_before
        .entries
        .iter()
        .any(|entry| entry.rel == "sub" && entry.is_dir));

    // Orphan empty directory uses is_dir=true.
    let root_empty_orphan = TempRoot::new("empty-orphan");
    let left_eo = root_empty_orphan.path().join("left");
    let right_eo = root_empty_orphan.path().join("right");
    std::fs::create_dir_all(left_eo.join("lonely")).unwrap();
    std::fs::create_dir_all(&right_eo).unwrap();
    stabilize_directory_mtimes(root_empty_orphan.path());
    let report_eo = compare_directories(&left_eo, &right_eo, &options, &cancel);
    assert_eq!(report_eo.state, DirectoryState::Complete);
    assert_eq!(report_eo.entries.len(), 1);
    assert_eq!(
        report_eo.entries[0].outcome,
        PairOutcome::LeftOnly { is_dir: true }
    );

    // Nested subdirectory parity reproduces the standalone result.
    let root_nested = TempRoot::new("nested");
    let left_n = root_nested.path().join("left");
    let right_n = root_nested.path().join("right");
    write_file_with_mtime(
        &left_n.join("sub").join("within.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right_n.join("sub").join("within.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root_nested.path());
    let report_n = compare_directories(&left_n, &right_n, &options, &cancel);
    assert_eq!(report_n.state, DirectoryState::Complete);
    assert!(report_n.read_only);
    assert_eq!(
        report_n.adapter_calls,
        AdapterCalls {
            csv: 1,
            text: 0,
            total: 1
        }
    );
    assert_eq!(report_n.entries.len(), 1);
    let entry_n = &report_n.entries[0];
    assert_eq!(entry_n.rel, "sub/within.csv");
    let (result_n, adapter_n, _, skip_n) = compared(entry_n);
    assert_eq!(adapter_n, AdapterKind::Csv);
    assert!(skip_n.is_none());
    assert_result_valid(result_n);
    let standalone_n = standalone_result(
        &template,
        "sub/within.csv",
        WITHIN_LHS.as_bytes(),
        WITHIN_RHS.as_bytes(),
        FIXED_LEN as u64,
        Some(MTIME_SECONDS as i64),
    );
    assert_eq!(result_n, &standalone_n);
    assert_eq!(
        report_n
            .left_before
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect::<Vec<_>>(),
        vec!["sub", "sub/within.csv"]
    );
    assert!(report_n
        .left_before
        .entries
        .iter()
        .all(|entry| !entry.rel.contains('\\')));

    // Nested extra file on top of the fixed sample is reported as LeftOnly.
    let root_nested_extra = TempRoot::new("nested-extra");
    let left_ne = root_nested_extra.path().join("left");
    let right_ne = root_nested_extra.path().join("right");
    write_file_with_mtime(
        &left_ne.join("sub").join("within.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right_ne.join("sub").join("within.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &left_ne.join("sub").join("extra.csv"),
        b"extra",
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root_nested_extra.path());
    let report_ne = compare_directories(&left_ne, &right_ne, &options, &cancel);
    assert_eq!(report_ne.state, DirectoryState::Complete);
    assert_eq!(
        report_ne
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect::<Vec<_>>(),
        vec!["sub/extra.csv", "sub/within.csv"]
    );
    assert_eq!(
        report_ne.entries[0].outcome,
        PairOutcome::LeftOnly { is_dir: false }
    );
    let (_, adapter_ne, _, _) = compared(&report_ne.entries[1]);
    assert_eq!(adapter_ne, AdapterKind::Csv);
}

#[test]
fn incomplete_subtree_junction_is_unknown_not_deletion() {
    let root = TempRoot::new("junction");
    let left = root.path().join("left");
    let right = root.path().join("right");
    let target = root.path().join("target");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    write_file_with_mtime(&target.join("inside_a.csv"), b"a", MTIME_SECONDS);
    write_file_with_mtime(&target.join("inside_b.csv"), b"b", MTIME_SECONDS);
    write_file_with_mtime(
        &right.join("link").join("inside_a.csv"),
        b"a",
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right.join("link").join("inside_b.csv"),
        b"b",
        MTIME_SECONDS,
    );
    write_file_with_mtime(&left.join("orphan_left.csv"), b"orphan", MTIME_SECONDS);

    let link_path = left.join("link");
    if let Err(error) = create_junction(&link_path, &target) {
        panic!("could not create directory junction for incomplete-subtree test: {error}");
    }
    stabilize_directory_mtimes(root.path());

    // Validate the simulation with the local non-following scanner: it must
    // report listing_incomplete on the junction and never descend it.
    let raw_cancel = diff_local::scan::DirectoryCancel::new();
    let raw_scan = diff_local::scan::scan_local_tree(&left, &raw_cancel, &NoopControl)
        .expect("left root scans");
    let junction_entry = raw_scan
        .entries
        .get(Path::new("link"))
        .expect("junction entry present in local scan");
    assert!(junction_entry.is_dir());
    assert!(junction_entry.is_link());
    assert_eq!(
        junction_entry.kind,
        diff_local::scan::EntryKind::DirectoryLink
    );
    assert!(
        junction_entry.listing_incomplete,
        "the local scanner must report listing_incomplete for the unfollowed junction"
    );
    assert!(!raw_scan
        .entries
        .contains_key(&Path::new("link").join("inside_a.csv")));

    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template);
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);

    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    let link_issues: Vec<_> = report
        .scan_issues
        .iter()
        .filter(|issue| issue.rel == "link")
        .collect();
    assert!(
        !link_issues.is_empty(),
        "incomplete junction listing must be traceable in report.scan_issues"
    );
    assert!(link_issues.iter().any(|issue| {
        issue.side == diff_core::Side::Left && issue.message.contains("incomplete")
    }));
    assert!(report.entries.iter().all(|entry| entry.rel != "link"));
    let rels: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel.as_str())
        .collect();
    assert_eq!(
        rels,
        vec!["link/inside_a.csv", "link/inside_b.csv", "orphan_left.csv"]
    );
    for rel in ["link/inside_a.csv", "link/inside_b.csv"] {
        let entry = report_entry(&report, rel);
        match &entry.outcome {
            PairOutcome::Unknown { reason, detail } => {
                assert_eq!(*reason, UnknownReason::IncompleteSubtree);
                assert!(!detail.is_empty());
            }
            other => panic!("expected Unknown(IncompleteSubtree) for {rel}, got {other:?}"),
        }
        assert!(!matches!(
            entry.outcome,
            PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
        ));
    }
    assert_eq!(
        report_entry(&report, "orphan_left.csv").outcome,
        PairOutcome::LeftOnly { is_dir: false }
    );
    assert_eq!(
        report.adapter_calls,
        AdapterCalls::default(),
        "no file comparison may run for the incomplete subtree"
    );
    let junction_snapshot = report
        .left_before
        .entries
        .iter()
        .find(|entry| entry.rel == "link")
        .expect("junction recorded in left snapshot");
    assert!(junction_snapshot.is_dir);
    assert!(junction_snapshot.is_link);
    assert!(junction_snapshot.listing_incomplete);
    assert!(report
        .right_before
        .entries
        .iter()
        .any(|entry| entry.rel == "link/inside_a.csv" && !entry.is_dir));
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);

    // Remove the junction explicitly before the root guard cleans up.
    let _ = std::fs::remove_dir(&link_path);
}

#[test]
fn root_scan_failures_are_failed_not_orphans() {
    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template);
    let cancel = diff_local::scan::DirectoryCancel::new();

    // Missing right root: the left files must not become LeftOnly claims.
    let root_missing = TempRoot::new("missing-root");
    let left = root_missing.path().join("left");
    let right = root_missing.path().join("missing");
    write_file_with_mtime(&left.join("a.csv"), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
    write_file_with_mtime(&left.join("b.csv"), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
    let report = compare_directories(&left, &right, &options, &cancel);
    assert_eq!(report.state, DirectoryState::Failed);
    assert!(!report.results_valid);
    assert!(!report.read_only);
    assert!(report.entries.is_empty());
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    let issue = report
        .scan_issues
        .iter()
        .find(|issue| issue.side == diff_core::Side::Right)
        .expect("right root issue recorded");
    assert_eq!(issue.rel, "");
    assert!(!issue.message.is_empty());
    assert!(!report
        .entries
        .iter()
        .any(|entry| matches!(entry.outcome, PairOutcome::LeftOnly { .. })));

    // Root pointing to a file follows the same failure path.
    let root_file = TempRoot::new("file-root");
    let left_file = root_file.path().join("left_file.txt");
    let right_dir = root_file.path().join("right");
    std::fs::write(&left_file, b"not a directory").unwrap();
    write_file_with_mtime(
        &right_dir.join("c.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    let report_file = compare_directories(&left_file, &right_dir, &options, &cancel);
    assert_eq!(report_file.state, DirectoryState::Failed);
    assert!(!report_file.results_valid);
    assert!(!report_file.read_only);
    assert!(report_file.entries.is_empty());
    assert!(report_file.drift.is_none());
    assert_eq!(report_file.adapter_calls, AdapterCalls::default());
    let issue_file = report_file
        .scan_issues
        .iter()
        .find(|issue| issue.side == diff_core::Side::Left)
        .expect("left root issue recorded");
    assert_eq!(issue_file.rel, "");
    assert!(!issue_file.message.is_empty());
    assert!(!report_file
        .entries
        .iter()
        .any(|entry| matches!(entry.outcome, PairOutcome::RightOnly { .. })));
}

fn single_sample_dirs(root: &Path) -> (PathBuf, PathBuf) {
    let left = root.join("left");
    let right = root.join("right");
    write_file_with_mtime(
        &left.join("sample.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right.join("sample.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root);
    (left, right)
}

#[test]
fn drift_invalidates_earlier_verdicts() {
    load_and_assert_review_strings();
    let left_replacement = "id,score\n1,10.50\n2,20.00\n";
    assert_eq!(left_replacement.len(), FIXED_LEN);
    let right_replacement = "id,score\n2,20.00\n1,10.06\n";
    assert_eq!(right_replacement.len(), FIXED_LEN);
    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template.clone());
    let cancel = diff_local::scan::DirectoryCancel::new();

    // Baseline: one pair is complete and equivalent.
    let root_base = TempRoot::new("drift-base");
    let (left_b, right_b) = single_sample_dirs(root_base.path());
    let base_report = compare_directories(&left_b, &right_b, &options, &cancel);
    assert_eq!(base_report.state, DirectoryState::Complete);
    assert!(base_report.read_only);
    let (base_result, _, _, _) = compared(report_entry(&base_report, "sample.csv"));
    assert_eq!(base_result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(base_result.changes[0].importance, Importance::Minor);

    // BeforePairRead left drift: compare_pair sees the stale revision.
    let root_brl = TempRoot::new("drift-before-left");
    let (left_brl, right_brl) = single_sample_dirs(root_brl.path());
    let fired = Cell::new(false);
    let observer = |event: DirectoryEvent| {
        if let DirectoryEvent::BeforePairRead { rel } = &event {
            if rel == "sample.csv" && !fired.get() {
                fired.set(true);
                replace_file_with_same_metadata(
                    &left_brl.join("sample.csv"),
                    left_replacement.as_bytes(),
                    MTIME_SECONDS,
                );
            }
        }
    };
    let report_brl =
        compare_directories_observed(&left_brl, &right_brl, &options, &cancel, &observer);
    assert!(fired.get());
    assert_eq!(report_brl.state, DirectoryState::Stale);
    assert!(!report_brl.results_valid);
    assert!(!report_brl.read_only);
    assert_eq!(report_brl.adapter_calls, AdapterCalls::default());
    let drift_brl = report_brl.drift.as_ref().expect("drift reported");
    assert!(drift_brl.left_changed.contains(&"sample.csv".to_owned()));
    assert!(drift_brl.right_changed.is_empty());
    assert!(!drift_brl.detail.is_empty());
    assert_ne!(report_brl.left_before, report_brl.left_after);
    assert_eq!(report_brl.right_before, report_brl.right_after);
    assert_eq!(report_brl.entries.len(), 1);
    match &report_brl.entries[0].outcome {
        PairOutcome::Stale { reason } => assert!(!reason.is_empty()),
        other => panic!("expected Stale, got {other:?}"),
    }
    let before_entry = &report_brl.left_before.entries[0];
    let after_entry = &report_brl.left_after.entries[0];
    assert_eq!(before_entry.mtime_unix_seconds, Some(MTIME_SECONDS as i64));
    assert_eq!(after_entry.mtime_unix_seconds, Some(MTIME_SECONDS as i64));
    assert_ne!(before_entry.content_revision, after_entry.content_revision);

    // BeforePairRead right drift.
    let root_brr = TempRoot::new("drift-before-right");
    let (left_brr, right_brr) = single_sample_dirs(root_brr.path());
    let fired_r = Cell::new(false);
    let observer_r = |event: DirectoryEvent| {
        if let DirectoryEvent::BeforePairRead { rel } = &event {
            if rel == "sample.csv" && !fired_r.get() {
                fired_r.set(true);
                replace_file_with_same_metadata(
                    &right_brr.join("sample.csv"),
                    right_replacement.as_bytes(),
                    MTIME_SECONDS,
                );
            }
        }
    };
    let report_brr =
        compare_directories_observed(&left_brr, &right_brr, &options, &cancel, &observer_r);
    assert!(fired_r.get());
    assert_eq!(report_brr.state, DirectoryState::Stale);
    assert!(!report_brr.results_valid);
    assert!(!report_brr.read_only);
    assert_eq!(report_brr.adapter_calls, AdapterCalls::default());
    let drift_brr = report_brr.drift.as_ref().expect("drift reported");
    assert!(drift_brr.left_changed.is_empty());
    assert_eq!(drift_brr.right_changed, vec!["sample.csv".to_owned()]);
    assert_eq!(report_brr.left_before, report_brr.left_after);
    assert_ne!(report_brr.right_before, report_brr.right_after);
    assert!(matches!(
        report_brr.entries[0].outcome,
        PairOutcome::Stale { .. }
    ));

    // AfterPairCompared right drift: the computed result is invalidated and a
    // fresh comparison on the modified inputs gives the new correct verdict.
    let root_ar = TempRoot::new("drift-after-right");
    let (left_ar, right_ar) = single_sample_dirs(root_ar.path());
    let fired_ar = Cell::new(false);
    let observer_ar = |event: DirectoryEvent| {
        if let DirectoryEvent::AfterPairCompared { rel } = &event {
            if rel == "sample.csv" && !fired_ar.get() {
                fired_ar.set(true);
                replace_file_with_same_metadata(
                    &right_ar.join("sample.csv"),
                    right_replacement.as_bytes(),
                    MTIME_SECONDS,
                );
            }
        }
    };
    let report_ar =
        compare_directories_observed(&left_ar, &right_ar, &options, &cancel, &observer_ar);
    assert!(fired_ar.get());
    assert_eq!(report_ar.state, DirectoryState::Stale);
    assert!(!report_ar.results_valid);
    assert!(!report_ar.read_only);
    assert_eq!(report_ar.adapter_calls.csv, 1);
    let drift_ar = report_ar.drift.as_ref().expect("drift reported");
    assert!(drift_ar.left_changed.is_empty());
    assert_eq!(drift_ar.right_changed, vec!["sample.csv".to_owned()]);
    assert_eq!(report_ar.left_before, report_ar.left_after);
    assert_ne!(report_ar.right_before, report_ar.right_after);
    assert_eq!(report_ar.entries.len(), 1);
    match &report_ar.entries[0].outcome {
        PairOutcome::Stale { reason } => assert!(!reason.is_empty()),
        other => panic!("expected Stale after drift, got {other:?}"),
    }
    assert!(!report_ar.entries.iter().any(|entry| {
        matches!(
            &entry.outcome,
            PairOutcome::Compared { result, .. }
                if result.semantic.verdict == SemanticVerdict::Equivalent
        )
    }));

    let fresh = compare_directories(&left_ar, &right_ar, &options, &cancel);
    assert_eq!(fresh.state, DirectoryState::Complete);
    assert!(fresh.results_valid);
    assert!(fresh.read_only);
    assert!(fresh.drift.is_none());
    assert_eq!(fresh.adapter_calls.csv, 1);
    let (fresh_result, fresh_adapter, _, fresh_skip) = compared(report_entry(&fresh, "sample.csv"));
    assert_eq!(fresh_adapter, AdapterKind::Csv);
    assert!(fresh_skip.is_none());
    assert_result_valid(fresh_result);
    assert_eq!(fresh_result.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(fresh_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(fresh_result.changes.len(), 1);
    assert_eq!(fresh_result.changes[0].importance, Importance::Major);
    assert_eq!(fresh_result.changes[0].row_key.as_deref(), Some("1"));
    assert_eq!(fresh_result.changes[0].column.as_deref(), Some("score"));
    assert_eq!(fresh_result.changes[0].left_value.as_deref(), Some("10.00"));
    assert_eq!(
        fresh_result.changes[0].right_value.as_deref(),
        Some("10.06")
    );
    let left_span = fresh_result.changes[0].left.as_ref().unwrap().span;
    let right_span = fresh_result.changes[0].right.as_ref().unwrap().span;
    assert_eq!((left_span.start, left_span.end), (11, 16));
    assert_eq!((right_span.start, right_span.end), (19, 24));

    // AfterPairCompared left drift leaves the right snapshot unchanged.
    let root_al = TempRoot::new("drift-after-left");
    let (left_al, right_al) = single_sample_dirs(root_al.path());
    let fired_al = Cell::new(false);
    let observer_al = |event: DirectoryEvent| {
        if let DirectoryEvent::AfterPairCompared { rel } = &event {
            if rel == "sample.csv" && !fired_al.get() {
                fired_al.set(true);
                replace_file_with_same_metadata(
                    &left_al.join("sample.csv"),
                    left_replacement.as_bytes(),
                    MTIME_SECONDS,
                );
            }
        }
    };
    let report_al =
        compare_directories_observed(&left_al, &right_al, &options, &cancel, &observer_al);
    assert!(fired_al.get());
    assert_eq!(report_al.state, DirectoryState::Stale);
    assert!(!report_al.results_valid);
    assert!(!report_al.read_only);
    let drift_al = report_al.drift.as_ref().expect("drift reported");
    assert_eq!(drift_al.left_changed, vec!["sample.csv".to_owned()]);
    assert!(drift_al.right_changed.is_empty());
    assert_ne!(report_al.left_before, report_al.left_after);
    assert_eq!(report_al.right_before, report_al.right_after);
    assert!(matches!(
        report_al.entries[0].outcome,
        PairOutcome::Stale { .. }
    ));
}

#[test]
fn pre_cancel_and_observer_cancel_never_emit_verdicts() {
    load_and_assert_review_strings();
    let root = TempRoot::new("cancel");
    let (left, right) = write_fixed_sample_dirs(root.path());
    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template);

    // Pre-cancel before scan.
    let pre_cancel = diff_local::scan::DirectoryCancel::new();
    pre_cancel.cancel();
    let pre_report = compare_directories(&left, &right, &options, &pre_cancel);
    assert_eq!(pre_report.state, DirectoryState::Cancelled);
    assert!(!pre_report.results_valid);
    assert!(!pre_report.read_only);
    assert!(pre_report.entries.is_empty());
    assert_eq!(pre_report.adapter_calls, AdapterCalls::default());
    assert!(pre_report.drift.is_none());
    assert!(pre_report.left_before.entries.is_empty());
    for entry in &pre_report.entries {
        if let PairOutcome::Compared { result, .. } = &entry.outcome {
            assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
            assert_ne!(result.bytes.verdict, BytesVerdict::Same);
        }
    }

    // Observer cancels on the first paired file: compare_pair's Cancelled
    // result is used for that pair and all other paths are Unknown(Cancelled).
    let root_obs = TempRoot::new("cancel-observer");
    let (left_o, right_o) = write_fixed_sample_dirs(root_obs.path());
    let cancel = diff_local::scan::DirectoryCancel::new();
    let fired = Cell::new(false);
    let events = RefCell::new(Vec::new());
    let observer = |event: DirectoryEvent| {
        events.borrow_mut().push(event.clone());
        if let DirectoryEvent::BeforePairRead { rel } = &event {
            if rel == "boundary.csv" && !fired.get() {
                fired.set(true);
                cancel.cancel();
            }
        }
    };
    let report = compare_directories_observed(&left_o, &right_o, &options, &cancel, &observer);
    assert!(fired.get());
    assert_eq!(report.state, DirectoryState::Cancelled);
    assert!(!report.results_valid);
    assert!(!report.read_only);
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    assert!(report.drift.is_none());
    assert_eq!(report.entries.len(), 3);
    // Every paired-file outcome gets an AfterPairCompared event; the
    // cancelled pair's BeforePairRead is emitted before cancellation, and the
    // remaining pairs are already globally cancelled when they are recorded.
    let observed_events = events.borrow();
    assert_eq!(
        *observed_events,
        vec![
            DirectoryEvent::BeforePairRead {
                rel: "boundary.csv".to_owned()
            },
            DirectoryEvent::AfterPairCompared {
                rel: "boundary.csv".to_owned()
            },
            DirectoryEvent::AfterPairCompared {
                rel: "outside.csv".to_owned()
            },
            DirectoryEvent::AfterPairCompared {
                rel: "within.csv".to_owned()
            },
        ]
    );
    let mut saw_cancelled_result = false;
    for entry in &report.entries {
        match &entry.outcome {
            PairOutcome::Compared {
                result, adapter, ..
            } => {
                assert_eq!(*adapter, AdapterKind::None);
                assert_eq!(result.state, RunState::Cancelled);
                assert_result_valid(result);
                assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
                assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
                assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
                assert_ne!(result.bytes.verdict, BytesVerdict::Same);
                if entry.rel == "boundary.csv" {
                    saw_cancelled_result = true;
                    assert_eq!(result.request_id, "dir:boundary.csv");
                    assert_eq!(result.scope, "boundary.csv");
                }
            }
            PairOutcome::Unknown { reason, .. } => {
                assert_eq!(*reason, UnknownReason::Cancelled);
            }
            other => panic!("unexpected outcome after cancel: {other:?}"),
        }
    }
    assert!(saw_cancelled_result, "compare_pair Cancelled result used");
}

#[test]
fn partial_mixed_valid_invalid_and_orphan() {
    load_and_assert_review_strings();
    let root = TempRoot::new("partial-mixed");
    let left = root.path().join("left");
    let right = root.path().join("right");
    write_file_with_mtime(
        &left.join("valid.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right.join("valid.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    let invalid_left = b"id,score\n1,\xff\n";
    let invalid_right = b"id,score\n1,\xfe\n";
    assert_eq!(invalid_left.len(), invalid_right.len());
    write_file_with_mtime(&left.join("invalid.csv"), invalid_left, MTIME_SECONDS);
    write_file_with_mtime(&right.join("invalid.csv"), invalid_right, MTIME_SECONDS);
    write_file_with_mtime(
        &left.join("orphan.csv"),
        b"id,score\n1,1.00\n",
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root.path());

    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template.clone());
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);

    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    assert!(report.scan_issues.is_empty());
    assert_eq!(
        report.adapter_calls,
        AdapterCalls {
            csv: 2,
            text: 0,
            total: 2
        }
    );
    assert_eq!(
        report
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect::<Vec<_>>(),
        vec!["invalid.csv", "orphan.csv", "valid.csv"]
    );

    let (valid_result, valid_adapter, valid_quick, valid_skip) =
        compared(report_entry(&report, "valid.csv"));
    assert_eq!(valid_adapter, AdapterKind::Csv);
    assert!(valid_skip.is_none());
    assert!(valid_quick.is_some());
    assert_result_valid(valid_result);
    assert_eq!(valid_result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(valid_result.semantic.basis, Basis::CsvCells);
    assert_eq!(valid_result.bytes.verdict, BytesVerdict::Different);
    let standalone_valid = standalone_result(
        &template,
        "valid.csv",
        WITHIN_LHS.as_bytes(),
        WITHIN_RHS.as_bytes(),
        FIXED_LEN as u64,
        Some(MTIME_SECONDS as i64),
    );
    assert_eq!(valid_result, &standalone_valid);

    let (invalid_result, invalid_adapter, invalid_quick, invalid_skip) =
        compared(report_entry(&report, "invalid.csv"));
    assert_eq!(invalid_adapter, AdapterKind::Csv);
    assert!(invalid_skip.is_none());
    assert!(invalid_quick.is_some());
    assert_result_valid(invalid_result);
    assert_eq!(invalid_result.state, RunState::Completed);
    assert_eq!(invalid_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(invalid_result.bytes.basis, Basis::Bytewise);
    assert_eq!(invalid_result.bytes.coverage, CoverageState::Complete);
    assert_eq!(invalid_result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(invalid_result.semantic.basis, Basis::None);
    assert_eq!(invalid_result.semantic.coverage, CoverageState::None);
    assert_eq!(invalid_result.coverage.state, CoverageState::Partial);
    assert_eq!(invalid_result.coverage.reason, Some(GapReason::DecodeError));
    assert_eq!(
        invalid_result.fallback_reason,
        Some(FallbackReason::DecodeError)
    );
    assert!(invalid_result
        .errors
        .iter()
        .any(|error| error.code == ErrorCode::DecodeError));
    assert!(!invalid_result.changes.is_empty());

    assert_eq!(
        report_entry(&report, "orphan.csv").outcome,
        PairOutcome::LeftOnly { is_dir: false }
    );
}

#[test]
fn empty_and_one_sided_directories() {
    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template);
    let cancel = diff_local::scan::DirectoryCancel::new();

    let root_empty = TempRoot::new("empty-dirs");
    let left = root_empty.path().join("left");
    let right = root_empty.path().join("right");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    let report = compare_directories(&left, &right, &options, &cancel);
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.entries.is_empty());
    assert!(report.scan_issues.is_empty());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    assert!(report.left_before.entries.is_empty());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);

    // One side empty: complete scan, files on the other side are RightOnly.
    let root_one = TempRoot::new("one-sided");
    let left_one = root_one.path().join("left");
    let right_one = root_one.path().join("right");
    std::fs::create_dir_all(&left_one).unwrap();
    write_file_with_mtime(&right_one.join("b.csv"), b"b", MTIME_SECONDS);
    write_file_with_mtime(&right_one.join("a.csv"), b"a", MTIME_SECONDS);
    write_file_with_mtime(
        &right_one.join("sub").join("inner.csv"),
        b"i",
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root_one.path());
    let report_one = compare_directories(&left_one, &right_one, &options, &cancel);
    // AUD-031: clean RightOnly presence differences on a complete scan stay
    // Complete.
    assert_eq!(
        report_one.state,
        DirectoryState::Complete,
        "clean RightOnly must not degrade to Partial"
    );
    assert!(report_one.results_valid);
    assert!(report_one.read_only);
    assert!(report_one.scan_issues.is_empty());
    assert!(report_one.drift.is_none());
    assert_eq!(report_one.adapter_calls, AdapterCalls::default());
    assert_eq!(
        report_one
            .entries
            .iter()
            .map(|entry| (entry.rel.as_str(), &entry.outcome))
            .collect::<Vec<_>>(),
        vec![
            ("a.csv", &PairOutcome::RightOnly { is_dir: false }),
            ("b.csv", &PairOutcome::RightOnly { is_dir: false }),
            ("sub", &PairOutcome::RightOnly { is_dir: true }),
            ("sub/inner.csv", &PairOutcome::RightOnly { is_dir: false }),
        ]
    );
    assert!(!report_one
        .entries
        .iter()
        .any(|entry| matches!(entry.outcome, PairOutcome::Unknown { .. })));
    assert_eq!(report_one.left_before, report_one.left_after);
    assert_eq!(report_one.right_before, report_one.right_after);
}

#[test]
fn read_only_normal_run_keeps_snapshots_identical() {
    load_and_assert_review_strings();
    let root = TempRoot::new("read-only");
    let (left, right) = write_fixed_sample_dirs(root.path());
    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
    assert_eq!(
        report.left_before.scan_issues,
        report.left_after.scan_issues
    );
    assert_eq!(
        report.right_before.scan_issues,
        report.right_after.scan_issues
    );
}

#[test]
fn text_adapter_and_read_budget_counting() {
    let cancel = diff_local::scan::DirectoryCancel::new();

    // Text adapter (no csv rules) increments text and total, not csv.
    let root_text = TempRoot::new("text-adapter");
    let left_t = root_text.path().join("left");
    let right_t = root_text.path().join("right");
    write_file_with_mtime(&left_t.join("note.txt"), b"alpha\n", MTIME_SECONDS);
    write_file_with_mtime(&right_t.join("note.txt"), b"beta\n", MTIME_SECONDS);
    stabilize_directory_mtimes(root_text.path());
    let mut text_template = csv_template(CompareMode::Semantic);
    text_template.rules.csv = None;
    text_template.profile = ProfileRef::new("text/default", "1");
    let text_options = DirectoryOptions::new(text_template);
    let text_report = compare_directories(&left_t, &right_t, &text_options, &cancel);
    assert_eq!(text_report.state, DirectoryState::Complete);
    assert!(text_report.read_only);
    assert_eq!(
        text_report.adapter_calls,
        AdapterCalls {
            csv: 0,
            text: 1,
            total: 1
        }
    );
    let (text_result, text_adapter, _, text_skip) =
        compared(report_entry(&text_report, "note.txt"));
    assert_eq!(text_adapter, AdapterKind::Text);
    assert!(text_skip.is_none());
    assert_result_valid(text_result);
    assert_eq!(text_result.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(text_result.semantic.basis, Basis::TextRules);
    assert_eq!(text_result.bytes.verdict, BytesVerdict::Different);

    // A read-budget failure before the byte layer completes does not count the
    // semantic adapter and never reports a verdict.
    let root_budget = TempRoot::new("read-budget");
    let (left_b, right_b) = single_sample_dirs(root_budget.path());
    let mut budget_template = csv_template(CompareMode::Semantic);
    budget_template.limits.read_bytes = 10;
    let budget_options = DirectoryOptions::new(budget_template);
    let budget_report = compare_directories(&left_b, &right_b, &budget_options, &cancel);
    assert_eq!(budget_report.state, DirectoryState::Partial);
    assert_eq!(budget_report.adapter_calls, AdapterCalls::default());
    let (budget_result, budget_adapter, budget_quick, budget_skip) =
        compared(report_entry(&budget_report, "sample.csv"));
    assert_eq!(budget_adapter, AdapterKind::None);
    assert!(budget_skip.is_none());
    assert!(budget_quick.is_some());
    assert_result_valid(budget_result);
    assert_eq!(budget_result.state, RunState::Failed);
    assert_eq!(budget_result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(budget_result.bytes.coverage, CoverageState::None);
    assert_eq!(budget_result.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(budget_result.coverage.state, CoverageState::None);
    assert_eq!(
        budget_result.coverage.reason,
        Some(GapReason::LimitExceeded)
    );
    assert!(budget_result.errors.iter().any(|error| {
        error.code == ErrorCode::LimitExceeded
            && error.limit == Some(diff_core::LimitKind::ReadBytes)
            && error.side == Some(diff_core::Side::Left)
    }));
    // The directory layer must not load or hash over-budget inputs: the
    // snapshot records that content hashing was skipped and cannot claim a
    // full content-digest read-only proof.
    for snapshot in [
        &budget_report.left_before,
        &budget_report.right_before,
        &budget_report.left_after,
        &budget_report.right_after,
    ] {
        let row = snapshot
            .entries
            .iter()
            .find(|entry| entry.rel == "sample.csv")
            .expect("sample.csv snapshot row");
        assert!(row.content_hash_skipped);
        assert!(row.content_revision.is_none());
    }
    assert!(!budget_report.read_only);
}

#[test]
fn template_validation_failures_are_failed() {
    let cancel = diff_local::scan::DirectoryCancel::new();

    // Invalid schema_version on empty roots.
    let root_schema = TempRoot::new("bad-schema");
    let left_s = root_schema.path().join("left");
    let right_s = root_schema.path().join("right");
    std::fs::create_dir_all(&left_s).unwrap();
    std::fs::create_dir_all(&right_s).unwrap();
    let mut bad_schema = csv_template(CompareMode::Semantic);
    bad_schema.schema_version = "diff-engine/999".to_owned();
    let report_schema = compare_directories(
        &left_s,
        &right_s,
        &DirectoryOptions::new(bad_schema),
        &cancel,
    );
    assert_eq!(report_schema.state, DirectoryState::Failed);
    assert!(!report_schema.results_valid);
    assert!(!report_schema.read_only);
    assert!(report_schema.entries.is_empty());
    assert!(report_schema.scan_issues.is_empty());
    assert!(report_schema.drift.is_none());
    assert_eq!(report_schema.adapter_calls, AdapterCalls::default());
    assert_eq!(report_schema.request_errors.len(), 1);
    assert_eq!(
        report_schema.request_errors[0].code,
        ErrorCode::InvalidRequest
    );
    assert!(report_schema.request_errors[0]
        .message
        .contains("schema_version"));

    // Empty request_id with real files still fails before scanning/pairing.
    let root_id = TempRoot::new("bad-request-id");
    let (left_id, right_id) = single_sample_dirs(root_id.path());
    let mut bad_id = csv_template(CompareMode::Semantic);
    bad_id.request_id.clear();
    let report_id =
        compare_directories(&left_id, &right_id, &DirectoryOptions::new(bad_id), &cancel);
    assert_eq!(report_id.state, DirectoryState::Failed);
    assert!(!report_id.results_valid);
    assert!(report_id.entries.is_empty());
    assert!(report_id.scan_issues.is_empty());
    assert_eq!(report_id.request_errors.len(), 1);
    assert_eq!(report_id.request_errors[0].code, ErrorCode::InvalidRequest);
    assert!(report_id.request_errors[0].message.contains("request_id"));

    // Valid template on empty roots completes with no errors.
    let root_ok = TempRoot::new("valid-empty");
    let left_ok = root_ok.path().join("left");
    let right_ok = root_ok.path().join("right");
    std::fs::create_dir_all(&left_ok).unwrap();
    std::fs::create_dir_all(&right_ok).unwrap();
    let report_ok = compare_directories(
        &left_ok,
        &right_ok,
        &DirectoryOptions::new(csv_template(CompareMode::Semantic)),
        &cancel,
    );
    assert_eq!(report_ok.state, DirectoryState::Complete);
    assert!(report_ok.results_valid);
    assert!(report_ok.read_only);
    assert!(report_ok.entries.is_empty());
    assert!(report_ok.request_errors.is_empty());
    assert!(report_ok.scan_issues.is_empty());
}

#[test]
fn stale_invalidation_replaces_all_previously_good_entries() {
    load_and_assert_review_strings();
    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template);
    let cancel = diff_local::scan::DirectoryCancel::new();

    // Two sorted pairs: a.csv is compared cleanly first; b.csv changes between
    // its before snapshot and read (stale result), then is restored before the
    // after snapshot so drift is None yet every outcome is invalidated.
    let root = TempRoot::new("stale-all");
    let left = root.path().join("left");
    let right = root.path().join("right");
    for name in ["a.csv", "b.csv"] {
        write_file_with_mtime(&left.join(name), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
        write_file_with_mtime(&right.join(name), WITHIN_RHS.as_bytes(), MTIME_SECONDS);
    }
    stabilize_directory_mtimes(root.path());
    let state = RefCell::new((false, false));
    let observer = |event: DirectoryEvent| match event {
        DirectoryEvent::BeforePairRead { rel } if rel == "b.csv" => {
            let change = {
                let mut state = state.borrow_mut();
                if !state.0 {
                    state.0 = true;
                    true
                } else {
                    false
                }
            };
            if change {
                replace_file_with_same_metadata(
                    &right.join("b.csv"),
                    OUTSIDE_RHS.as_bytes(),
                    MTIME_SECONDS,
                );
            }
        }
        DirectoryEvent::AfterPairCompared { rel } if rel == "b.csv" => {
            let restore = {
                let mut state = state.borrow_mut();
                if state.0 && !state.1 {
                    state.1 = true;
                    true
                } else {
                    false
                }
            };
            if restore {
                replace_file_with_same_metadata(
                    &right.join("b.csv"),
                    WITHIN_RHS.as_bytes(),
                    MTIME_SECONDS,
                );
            }
        }
        _ => {}
    };
    let report = compare_directories_observed(&left, &right, &options, &cancel, &observer);
    assert_eq!(*state.borrow(), (true, true));
    assert_eq!(report.state, DirectoryState::Stale);
    assert!(!report.results_valid);
    assert!(!report.read_only);
    assert!(
        report.drift.is_none(),
        "restored b.csv matches before snapshot"
    );
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
    assert_eq!(
        report
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect::<Vec<_>>(),
        vec!["a.csv", "b.csv"]
    );
    assert_eq!(report.entries.len(), 2);
    for entry in &report.entries {
        match &entry.outcome {
            PairOutcome::Stale { reason } => assert!(!reason.is_empty()),
            other => panic!("expected Stale for {}, got {other:?}", entry.rel),
        }
    }
    assert!(!report
        .entries
        .iter()
        .any(|entry| matches!(entry.outcome, PairOutcome::Compared { .. })));
    assert_eq!(
        report.adapter_calls.csv, 1,
        "only a.csv reached the adapter"
    );

    // Presence-claim invalidation: extra.csv starts LeftOnly, but a mid-run
    // creation of right/extra.csv causes drift and invalidates every entry.
    let root_p = TempRoot::new("stale-presence");
    let left_p = root_p.path().join("left");
    let right_p = root_p.path().join("right");
    write_file_with_mtime(&left_p.join("a.csv"), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
    write_file_with_mtime(&right_p.join("a.csv"), WITHIN_RHS.as_bytes(), MTIME_SECONDS);
    write_file_with_mtime(&left_p.join("extra.csv"), b"extra", MTIME_SECONDS);
    stabilize_directory_mtimes(root_p.path());
    let fired = Cell::new(false);
    let observer_p = |event: DirectoryEvent| {
        if let DirectoryEvent::BeforePairRead { rel } = &event {
            if rel == "a.csv" && !fired.get() {
                fired.set(true);
                write_file_with_mtime(&right_p.join("extra.csv"), b"extra", MTIME_SECONDS);
            }
        }
    };
    let report_p = compare_directories_observed(&left_p, &right_p, &options, &cancel, &observer_p);
    assert!(fired.get());
    assert_eq!(report_p.state, DirectoryState::Stale);
    assert!(!report_p.results_valid);
    assert!(!report_p.read_only);
    let drift = report_p
        .drift
        .as_ref()
        .expect("right extra.csv drift reported");
    assert!(drift.right_changed.contains(&"extra.csv".to_owned()));
    assert!(drift.left_changed.is_empty());
    assert_eq!(report_p.left_before, report_p.left_after);
    assert_ne!(report_p.right_before, report_p.right_after);
    assert_eq!(
        report_p
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect::<Vec<_>>(),
        vec!["a.csv", "extra.csv"]
    );
    for entry in &report_p.entries {
        match &entry.outcome {
            PairOutcome::Stale { reason } => assert!(!reason.is_empty()),
            other => panic!("expected Stale for {}, got {other:?}", entry.rel),
        }
    }
    assert!(!matches!(
        report_entry(&report_p, "extra.csv").outcome,
        PairOutcome::LeftOnly { .. }
    ));
}

#[test]
fn directory_mtime_change_is_tolerated() {
    load_and_assert_review_strings();
    let root = TempRoot::new("dir-mtime-tolerance");
    let (left, right) = write_fixed_sample_dirs(root.path());
    std::fs::create_dir_all(left.join("observed_dir")).unwrap();
    std::fs::create_dir_all(right.join("observed_dir")).unwrap();
    stabilize_directory_mtimes(root.path());
    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let fired = Cell::new(false);
    let left_for_observer = left.clone();
    let observer = |event: DirectoryEvent| {
        if let DirectoryEvent::BeforePairRead { .. } = &event {
            if !fired.get() {
                fired.set(true);
                set_directory_mtime(&left_for_observer, MTIME_SECONDS + 100).unwrap();
                set_directory_mtime(&left_for_observer.join("observed_dir"), MTIME_SECONDS + 200)
                    .unwrap();
            }
        }
    };
    let report = compare_directories_observed(&left, &right, &options, &cancel, &observer);
    assert!(fired.get());
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    assert_eq!(report.entries.len(), 3);
    for entry in &report.entries {
        assert!(
            matches!(entry.outcome, PairOutcome::Compared { .. }),
            "no Stale invalidation for {}",
            entry.rel
        );
    }
    let before_dir = report
        .left_before
        .entries
        .iter()
        .find(|entry| entry.rel == "observed_dir")
        .expect("observed_dir recorded before");
    let after_dir = report
        .left_after
        .entries
        .iter()
        .find(|entry| entry.rel == "observed_dir")
        .expect("observed_dir recorded after");
    assert!(before_dir.is_dir && after_dir.is_dir);
    assert_ne!(before_dir.mtime_unix_seconds, after_dir.mtime_unix_seconds);
    assert_eq!(
        after_dir.mtime_unix_seconds,
        Some((MTIME_SECONDS + 200) as i64)
    );
    assert_ne!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
    for name in ["within.csv", "boundary.csv", "outside.csv"] {
        let before = report
            .left_before
            .entries
            .iter()
            .find(|entry| entry.rel == name)
            .unwrap();
        let after = report
            .left_after
            .entries
            .iter()
            .find(|entry| entry.rel == name)
            .unwrap();
        assert!(before == after, "file row {name} must be unchanged");
        assert_eq!(before.mtime_unix_seconds, Some(MTIME_SECONDS as i64));
    }
}

#[test]
fn pre_epoch_mtime_floors_seconds_and_keeps_nanos() {
    let root = TempRoot::new("pre-epoch");
    let left = root.path().join("left");
    let right = root.path().join("right");
    let pre_epoch = UNIX_EPOCH - Duration::new(1, 500_000_000);
    let actual_left =
        write_file_with_system_time(&left.join("old.csv"), WITHIN_LHS.as_bytes(), pre_epoch);
    let actual_right =
        write_file_with_system_time(&right.join("old.csv"), WITHIN_RHS.as_bytes(), pre_epoch);
    stabilize_directory_mtimes(root.path());

    let expected_parts = |actual: SystemTime| -> (i64, u32) {
        match actual.duration_since(UNIX_EPOCH) {
            Ok(delta) => (
                i64::try_from(delta.as_secs()).unwrap_or(i64::MAX),
                delta.subsec_nanos(),
            ),
            Err(error) => {
                let duration = error.duration();
                let seconds = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
                let nanos = duration.subsec_nanos();
                if nanos == 0 {
                    (seconds.saturating_neg(), 0)
                } else {
                    (
                        seconds.saturating_neg().saturating_sub(1),
                        1_000_000_000 - nanos,
                    )
                }
            }
        }
    };
    assert_eq!(
        actual_left, pre_epoch,
        "temp filesystem round-trips 100ns time"
    );
    assert_eq!(expected_parts(actual_left), (-2, 500_000_000));
    assert_eq!(expected_parts(actual_right), (-2, 500_000_000));

    let options = DirectoryOptions::new(csv_template(CompareMode::Quick));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);
    assert_eq!(report.state, DirectoryState::Complete);
    assert_eq!(report.entries.len(), 1);
    let left_snapshot = report
        .left_before
        .entries
        .iter()
        .find(|entry| entry.rel == "old.csv")
        .expect("left pre-epoch row");
    let right_snapshot = report
        .right_before
        .entries
        .iter()
        .find(|entry| entry.rel == "old.csv")
        .expect("right pre-epoch row");
    assert_eq!(left_snapshot.mtime_unix_seconds, Some(-2));
    assert_eq!(left_snapshot.mtime_nanos, Some(500_000_000));
    assert_eq!(right_snapshot.mtime_unix_seconds, Some(-2));
    assert_eq!(right_snapshot.mtime_nanos, Some(500_000_000));
    assert_eq!(
        (
            left_snapshot.mtime_unix_seconds.unwrap(),
            left_snapshot.mtime_nanos.unwrap()
        ),
        expected_parts(actual_left)
    );
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
}

#[test]
fn subsecond_mtime_drift_is_detected_in_snapshots() {
    let root = TempRoot::new("subsecond-drift");
    let left = root.path().join("left");
    let right = root.path().join("right");
    let base_time = UNIX_EPOCH + Duration::new(MTIME_SECONDS, 250_000_000);
    write_file_with_system_time(&left.join("sample.csv"), WITHIN_LHS.as_bytes(), base_time);
    write_file_with_system_time(&right.join("sample.csv"), WITHIN_RHS.as_bytes(), base_time);
    stabilize_directory_mtimes(root.path());
    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let fired = Cell::new(false);
    let right_for_observer = right.clone();
    let observer = |event: DirectoryEvent| {
        if let DirectoryEvent::BeforePairRead { rel } = &event {
            if rel == "sample.csv" && !fired.get() {
                fired.set(true);
                let file = std::fs::File::options()
                    .write(true)
                    .open(right_for_observer.join("sample.csv"))
                    .unwrap();
                file.set_modified(UNIX_EPOCH + Duration::new(MTIME_SECONDS, 750_000_000))
                    .unwrap();
            }
        }
    };
    let report = compare_directories_observed(&left, &right, &options, &cancel, &observer);
    assert!(fired.get());
    assert_eq!(report.state, DirectoryState::Stale);
    assert!(!report.results_valid);
    assert!(!report.read_only);
    let drift = report
        .drift
        .as_ref()
        .expect("subsecond mtime drift reported");
    assert!(drift.right_changed.contains(&"sample.csv".to_owned()));
    assert!(drift.left_changed.is_empty());
    let before = report
        .right_before
        .entries
        .iter()
        .find(|entry| entry.rel == "sample.csv")
        .unwrap();
    let after = report
        .right_after
        .entries
        .iter()
        .find(|entry| entry.rel == "sample.csv")
        .unwrap();
    assert_eq!(before.mtime_unix_seconds, Some(MTIME_SECONDS as i64));
    assert_eq!(before.mtime_nanos, Some(250_000_000));
    assert_eq!(after.mtime_unix_seconds, Some(MTIME_SECONDS as i64));
    assert_eq!(after.mtime_nanos, Some(750_000_000));
    assert_eq!(
        before.content_revision, after.content_revision,
        "content unchanged; drift comes from nanosecond mtime"
    );
    assert_eq!(report.entries.len(), 1);
    assert!(matches!(
        report.entries[0].outcome,
        PairOutcome::Stale { .. }
    ));
}

#[cfg(windows)]
#[test]
fn unreadable_orphan_and_quick_paired_stay_partial() {
    use std::os::windows::fs::OpenOptionsExt;

    let cancel = diff_local::scan::DirectoryCancel::new();

    // Locked file present only on the left: Unreadable, never LeftOnly.
    let root = TempRoot::new("locked-orphan");
    let left = root.path().join("left");
    let right = root.path().join("right");
    write_file_with_mtime(
        &left.join("locked.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    std::fs::create_dir_all(&right).unwrap();
    stabilize_directory_mtimes(root.path());
    let guard = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(left.join("locked.csv"))
        .expect("open exclusive handle on orphan");
    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let report = compare_directories(&left, &right, &options, &cancel);
    drop(guard);
    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    assert_eq!(report.entries.len(), 1);
    let entry = &report.entries[0];
    assert_eq!(entry.rel, "locked.csv");
    match &entry.outcome {
        PairOutcome::Unreadable { side, reason } => {
            assert_eq!(*side, diff_core::Side::Left);
            assert!(!reason.is_empty());
        }
        other => panic!("expected Unreadable for locked orphan, got {other:?}"),
    }
    assert!(!matches!(
        entry.outcome,
        PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
    ));
    assert!(report
        .scan_issues
        .iter()
        .any(|issue| issue.side == diff_core::Side::Left && issue.rel == "locked.csv"));
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);

    // Paired locked file under CompareMode::Quick: Unreadable, not Compared,
    // state Partial rather than Complete.
    let root_q = TempRoot::new("locked-quick");
    let left_q = root_q.path().join("left");
    let right_q = root_q.path().join("right");
    write_file_with_mtime(
        &left_q.join("locked.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right_q.join("locked.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root_q.path());
    let guard_q = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(left_q.join("locked.csv"))
        .expect("open exclusive handle for quick pair");
    let quick_options = DirectoryOptions::new(csv_template(CompareMode::Quick));
    let report_q = compare_directories(&left_q, &right_q, &quick_options, &cancel);
    drop(guard_q);
    assert_eq!(report_q.state, DirectoryState::Partial);
    assert_ne!(report_q.state, DirectoryState::Complete);
    assert!(report_q.results_valid);
    assert!(report_q.read_only);
    assert!(report_q.drift.is_none());
    assert_eq!(report_q.adapter_calls, AdapterCalls::default());
    assert_eq!(report_q.entries.len(), 1);
    let entry_q = &report_q.entries[0];
    assert_eq!(entry_q.rel, "locked.csv");
    match &entry_q.outcome {
        PairOutcome::Unreadable { side, reason } => {
            assert_eq!(*side, diff_core::Side::Left);
            assert!(!reason.is_empty());
        }
        other => panic!("expected Unreadable in quick mode, got {other:?}"),
    }
    assert!(!matches!(entry_q.outcome, PairOutcome::Compared { .. }));
    assert!(report_q
        .scan_issues
        .iter()
        .any(|issue| issue.side == diff_core::Side::Left && issue.rel == "locked.csv"));
}

#[cfg(windows)]
#[test]
fn exclusive_file_lock_is_unreadable_not_deleted() {
    use std::os::windows::fs::OpenOptionsExt;

    let root = TempRoot::new("locked");
    let left = root.path().join("left");
    let right = root.path().join("right");
    write_file_with_mtime(
        &left.join("locked.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right.join("locked.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root.path());
    let guard = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(left.join("locked.csv"))
        .expect("open exclusive handle");
    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let events = RefCell::new(Vec::new());
    let observer = |event: DirectoryEvent| events.borrow_mut().push(event);
    let report = compare_directories_observed(&left, &right, &options, &cancel, &observer);
    drop(guard);

    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    // The locked pair never reaches a content read, but its outcome still
    // emits AfterPairCompared (and no BeforePairRead).
    assert_eq!(
        events.into_inner(),
        vec![DirectoryEvent::AfterPairCompared {
            rel: "locked.csv".to_owned()
        }]
    );
    let entry = report_entry(&report, "locked.csv");
    match &entry.outcome {
        PairOutcome::Unreadable { side, reason } => {
            assert_eq!(*side, diff_core::Side::Left);
            assert!(!reason.is_empty());
        }
        other => panic!("expected Unreadable for locked file, got {other:?}"),
    }
    let snapshot_entry = report
        .left_before
        .entries
        .iter()
        .find(|entry| entry.rel == "locked.csv")
        .expect("locked file recorded in snapshot");
    assert!(snapshot_entry.content_revision.is_none());
    assert!(snapshot_entry.error.is_some());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
}

#[cfg(unix)]
#[test]
fn unix_chmod_unreadable_orphan_stays_unreadable() {
    use std::os::unix::fs::PermissionsExt;

    let root = TempRoot::new("chmod-orphan");
    let left = root.path().join("left");
    let right = root.path().join("right");
    write_file_with_mtime(
        &left.join("locked.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    std::fs::create_dir_all(&right).unwrap();
    stabilize_directory_mtimes(root.path());
    let locked = left.join("locked.csv");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();

    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    assert_eq!(report.entries.len(), 1);
    let entry = &report.entries[0];
    assert_eq!(entry.rel, "locked.csv");
    match &entry.outcome {
        PairOutcome::Unreadable { side, reason } => {
            assert_eq!(*side, diff_core::Side::Left);
            assert!(!reason.is_empty());
        }
        other => panic!("expected Unreadable for chmod-0o000 orphan, got {other:?}"),
    }
    assert!(!matches!(
        entry.outcome,
        PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
    ));
    assert!(report
        .scan_issues
        .iter()
        .any(|issue| issue.side == diff_core::Side::Left && issue.rel == "locked.csv"));
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
}

#[cfg(unix)]
#[test]
fn file_symlinks_are_unreadable_not_false_stale() {
    use std::os::unix::fs::symlink;

    let root = TempRoot::new("file-link");
    let left = root.path().join("left");
    let right = root.path().join("right");
    let target = root.path().join("outside-target.csv");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    write_file_with_mtime(&target, WITHIN_LHS.as_bytes(), MTIME_SECONDS);
    write_file_with_mtime(
        &right.join("sample.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    symlink(&target, left.join("sample.csv")).expect("create file symlink");
    stabilize_directory_mtimes(root.path());

    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);
    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(
        !report.read_only,
        "content digest proof is incomplete for links"
    );
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    let entry = report_entry(&report, "sample.csv");
    match &entry.outcome {
        PairOutcome::Unreadable { side, reason } => {
            assert_eq!(*side, diff_core::Side::Left);
            assert!(reason.contains("file link"), "{reason}");
        }
        other => panic!("expected Unreadable for file link, got {other:?}"),
    }
    let left_row = report
        .left_before
        .entries
        .iter()
        .find(|row| row.rel == "sample.csv")
        .expect("left link snapshot row");
    assert!(left_row.is_link);
    assert!(left_row.content_hash_skipped);
    assert!(left_row.content_revision.is_none());
    assert_eq!(std::fs::read(&target).unwrap(), WITHIN_LHS.as_bytes());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
}

#[test]
fn zero_time_budget_skips_snapshot_hashing_and_fails_preflight() {
    load_and_assert_review_strings();
    let root = TempRoot::new("zero-time");
    let (left, right) = write_fixed_sample_dirs(root.path());
    let cancel = diff_local::scan::DirectoryCancel::new();

    for mode in [
        CompareMode::Semantic,
        CompareMode::Exact,
        CompareMode::Quick,
    ] {
        let mut template = csv_template(mode);
        template.limits.time_ms = 0;
        let options = DirectoryOptions::new(template);
        let report = compare_directories(&left, &right, &options, &cancel);

        assert_eq!(report.mode, mode);
        assert_eq!(report.state, DirectoryState::Partial, "{mode:?}");
        assert!(report.results_valid, "{mode:?}");
        assert!(!report.read_only, "{mode:?}");
        assert!(report.drift.is_none(), "{mode:?}");
        assert_eq!(report.adapter_calls, AdapterCalls::default(), "{mode:?}");
        assert_eq!(report.left_before, report.left_after, "{mode:?}");
        assert_eq!(report.right_before, report.right_after, "{mode:?}");
        for snapshot in [
            &report.left_before,
            &report.left_after,
            &report.right_before,
            &report.right_after,
        ] {
            assert_eq!(snapshot.entries.len(), 3, "{mode:?}");
            for row in &snapshot.entries {
                assert!(!row.is_dir, "{mode:?} {}", row.rel);
                assert!(row.error.is_none(), "{mode:?} {}", row.rel);
                assert!(row.content_hash_skipped, "{mode:?} {}", row.rel);
                assert!(row.content_revision.is_none(), "{mode:?} {}", row.rel);
            }
        }
        assert_eq!(report.entries.len(), 3, "{mode:?}");
        for entry in &report.entries {
            let (result, adapter, quick, semantic_skip) = compared(entry);
            assert_eq!(adapter, AdapterKind::None, "{mode:?} {}", entry.rel);
            assert!(semantic_skip.is_none(), "{mode:?} {}", entry.rel);
            match mode {
                CompareMode::Quick => assert!(quick.is_none(), "{}", entry.rel),
                _ => assert!(quick.is_some(), "{}", entry.rel),
            }
            assert_result_valid(result);
            assert_eq!(result.mode, mode, "{}", entry.rel);
            assert_eq!(result.state, RunState::Failed, "{mode:?} {}", entry.rel);
            assert!(!result.semantic_adapter_invoked, "{mode:?} {}", entry.rel);
            assert!(
                result.errors.iter().any(|error| {
                    error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::Time)
                }),
                "{mode:?} {}: {:?}",
                entry.rel,
                result.errors
            );
            assert_ne!(result.bytes.verdict, BytesVerdict::Same);
            assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
            assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
            assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
            if let Some(quick) = quick {
                assert_result_valid(quick);
                assert_eq!(quick.mode, CompareMode::Quick);
                assert_eq!(quick.state, RunState::Failed);
                assert!(!quick.semantic_adapter_invoked);
                assert!(quick.errors.iter().any(|error| {
                    error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::Time)
                }));
            }
        }
    }
}

#[test]
fn zero_threshold_preflight_skip_takes_precedence() {
    load_and_assert_review_strings();
    let root = TempRoot::new("threshold-precedence");
    let (left, right) = single_sample_dirs(root.path());
    let cancel = diff_local::scan::DirectoryCancel::new();

    // Semantic threshold 0 combined with a tiny read budget: the read-budget
    // preflight fails before the threshold-skip byte conclusion can run, so no
    // SemanticThresholdExceeded skip is recorded.
    let mut read_budget_template = csv_template(CompareMode::Semantic);
    read_budget_template.limits.read_bytes = 10;
    let mut read_budget_options = DirectoryOptions::new(read_budget_template);
    read_budget_options.semantic_threshold_bytes = 0;
    let read_budget_report = compare_directories(&left, &right, &read_budget_options, &cancel);
    assert_eq!(read_budget_report.state, DirectoryState::Partial);
    assert!(read_budget_report.results_valid);
    assert!(!read_budget_report.read_only);
    assert!(read_budget_report.drift.is_none());
    assert_eq!(read_budget_report.adapter_calls, AdapterCalls::default());
    for snapshot in [
        &read_budget_report.left_before,
        &read_budget_report.left_after,
        &read_budget_report.right_before,
        &read_budget_report.right_after,
    ] {
        let row = snapshot
            .entries
            .iter()
            .find(|entry| entry.rel == "sample.csv")
            .expect("sample.csv snapshot row");
        assert!(row.content_hash_skipped);
        assert!(row.content_revision.is_none());
    }
    let (result, adapter, quick, semantic_skip) =
        compared(report_entry(&read_budget_report, "sample.csv"));
    assert_eq!(adapter, AdapterKind::None);
    assert!(semantic_skip.is_none());
    assert!(quick.is_some());
    assert_result_valid(result);
    assert_eq!(result.mode, CompareMode::Semantic);
    assert_eq!(result.state, RunState::Failed);
    assert!(!result.semantic_adapter_invoked);
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].code, ErrorCode::LimitExceeded);
    assert_eq!(result.errors[0].limit, Some(LimitKind::ReadBytes));
    assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
    assert_ne!(
        result.coverage.reason,
        Some(GapReason::SemanticThresholdExceeded)
    );
    assert_ne!(result.bytes.verdict, BytesVerdict::Same);
    assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);

    // Semantic threshold 0 combined with time_ms == 0: same preflight
    // precedence, keeping the Time limit error.
    let mut time_budget_template = csv_template(CompareMode::Semantic);
    time_budget_template.limits.time_ms = 0;
    let mut time_budget_options = DirectoryOptions::new(time_budget_template);
    time_budget_options.semantic_threshold_bytes = 0;
    let time_budget_report = compare_directories(&left, &right, &time_budget_options, &cancel);
    assert_eq!(time_budget_report.state, DirectoryState::Partial);
    assert!(time_budget_report.results_valid);
    assert!(!time_budget_report.read_only);
    assert!(time_budget_report.drift.is_none());
    assert_eq!(time_budget_report.adapter_calls, AdapterCalls::default());
    for snapshot in [
        &time_budget_report.left_before,
        &time_budget_report.left_after,
        &time_budget_report.right_before,
        &time_budget_report.right_after,
    ] {
        let row = snapshot
            .entries
            .iter()
            .find(|entry| entry.rel == "sample.csv")
            .expect("sample.csv snapshot row");
        assert!(row.content_hash_skipped);
        assert!(row.content_revision.is_none());
    }
    let (time_result, time_adapter, time_quick, time_skip) =
        compared(report_entry(&time_budget_report, "sample.csv"));
    assert_eq!(time_adapter, AdapterKind::None);
    assert!(time_skip.is_none());
    assert!(time_quick.is_some());
    assert_result_valid(time_result);
    assert_eq!(time_result.mode, CompareMode::Semantic);
    assert_eq!(time_result.state, RunState::Failed);
    assert!(!time_result.semantic_adapter_invoked);
    assert_eq!(time_result.errors.len(), 1);
    assert_eq!(time_result.errors[0].code, ErrorCode::LimitExceeded);
    assert_eq!(time_result.errors[0].limit, Some(LimitKind::Time));
    assert_eq!(time_result.coverage.reason, Some(GapReason::LimitExceeded));
    assert_ne!(time_result.bytes.verdict, BytesVerdict::Same);
    assert_ne!(time_result.semantic.verdict, SemanticVerdict::Equivalent);

    // Control: threshold 0 without a preflight skip still records the
    // SemanticThresholdExceeded byte conclusion and keeps read_only true.
    let mut zero_options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    zero_options.semantic_threshold_bytes = 0;
    let zero_report = compare_directories(&left, &right, &zero_options, &cancel);
    assert_eq!(zero_report.state, DirectoryState::Partial);
    assert!(zero_report.results_valid);
    assert!(zero_report.read_only);
    assert_eq!(zero_report.adapter_calls, AdapterCalls::default());
    let (zero_result, zero_adapter, zero_quick, zero_skip) =
        compared(report_entry(&zero_report, "sample.csv"));
    assert_eq!(zero_adapter, AdapterKind::None);
    assert_eq!(
        zero_skip,
        Some(SemanticSkip::ThresholdExceeded {
            threshold_bytes: 0,
            left_size: FIXED_LEN as u64,
            right_size: FIXED_LEN as u64,
        })
    );
    assert!(zero_quick.is_some());
    assert_result_valid(zero_result);
    assert_eq!(zero_result.mode, CompareMode::Semantic);
    assert_eq!(zero_result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(zero_result.bytes.basis, Basis::Bytewise);
    assert_eq!(zero_result.bytes.coverage, CoverageState::Complete);
    assert_eq!(
        zero_result.coverage.reason,
        Some(GapReason::SemanticThresholdExceeded)
    );
    assert_eq!(zero_result.errors.len(), 1);
    assert_eq!(zero_result.errors[0].code, ErrorCode::LimitExceeded);
    assert_eq!(zero_result.errors[0].limit, None);
}

#[test]
fn quick_mode_snapshot_hashing_ignores_read_budget() {
    load_and_assert_review_strings();
    let root = TempRoot::new("quick-read-budget");
    let (left, right) = single_sample_dirs(root.path());
    let mut template = csv_template(CompareMode::Quick);
    // Quick snapshot hashing streams each file through a fixed 64 KiB buffer
    // outside `limits.read_bytes`, is not cancellable and is not bounded by
    // `limits.time_ms`. This test pins that disclosed S1 exception: snapshot
    // digests are still produced even though `read_bytes` is below the file
    // size.
    template.limits.read_bytes = 1;
    let options = DirectoryOptions::new(template);
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);

    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);

    for snapshot in [
        &report.left_before,
        &report.left_after,
        &report.right_before,
        &report.right_after,
    ] {
        let row = snapshot
            .entries
            .iter()
            .find(|entry| entry.rel == "sample.csv")
            .expect("sample.csv snapshot row");
        assert!(!row.is_dir);
        assert!(row.error.is_none());
        assert!(!row.content_hash_skipped);
        assert!(
            row.content_revision
                .as_deref()
                .is_some_and(|revision| revision.starts_with("blake3:")),
            "quick snapshot must have hashed content despite read_bytes=1: {row:?}"
        );
        assert_eq!(row.size, FIXED_LEN as u64);
    }

    let (result, adapter, quick, semantic_skip) = compared(report_entry(&report, "sample.csv"));
    assert_eq!(adapter, AdapterKind::None);
    assert!(quick.is_none());
    assert!(semantic_skip.is_none());
    assert_result_valid(result);
    assert_eq!(result.mode, CompareMode::Quick);
    assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
    assert_eq!(result.bytes.basis, Basis::Metadata);
    assert_eq!(result.coverage.reason, Some(GapReason::QuickMetadataOnly));
    assert!(result
        .metadata
        .as_ref()
        .is_some_and(|meta| meta.verdict == QuickVerdict::MetadataMatch));
}

#[test]
fn mixed_csv_and_text_files_route_rules_per_extension() {
    // AUD-010: in a mixed directory only `.csv`/`.tsv` paths keep the
    // template's CSV rules; `.txt` and extensionless files fall back to
    // `rules.text` / byte comparison instead of failing with InvalidRule.
    let root = TempRoot::new("mixed-aud010");
    let left = root.path().join("left");
    let right = root.path().join("right");
    write_file_with_mtime(&left.join("data.csv"), WITHIN_LHS.as_bytes(), MTIME_SECONDS);
    write_file_with_mtime(
        &right.join("data.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(&left.join("notes.txt"), b"alpha\nbeta\n", MTIME_SECONDS);
    write_file_with_mtime(&right.join("notes.txt"), b"alpha\ngamma\n", MTIME_SECONDS);
    write_file_with_mtime(&left.join("noext"), b"raw", MTIME_SECONDS);
    write_file_with_mtime(&right.join("noext"), b"raw2", MTIME_SECONDS);
    stabilize_directory_mtimes(root.path());

    let template = csv_template(CompareMode::Semantic);
    let options = DirectoryOptions::new(template);
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);

    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    assert!(report.scan_issues.is_empty());
    // data.csv uses the CSV adapter; notes.txt and noext use the text
    // adapter; nothing fails with InvalidRule.
    assert_eq!(
        report.adapter_calls,
        AdapterCalls {
            csv: 1,
            text: 2,
            total: 3
        }
    );

    let (csv_result, csv_adapter, _, csv_skip) = compared(report_entry(&report, "data.csv"));
    assert_eq!(csv_adapter, AdapterKind::Csv);
    assert!(csv_skip.is_none());
    assert_result_valid(csv_result);
    assert_eq!(csv_result.semantic.verdict, SemanticVerdict::Equivalent);
    assert_eq!(csv_result.semantic.basis, Basis::CsvCells);

    let (txt_result, txt_adapter, _, txt_skip) = compared(report_entry(&report, "notes.txt"));
    assert_eq!(txt_adapter, AdapterKind::Text);
    assert!(txt_skip.is_none());
    assert_result_valid(txt_result);
    assert_eq!(txt_result.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(txt_result.semantic.basis, Basis::TextRules);

    let (noext_result, noext_adapter, _, noext_skip) = compared(report_entry(&report, "noext"));
    assert_eq!(noext_adapter, AdapterKind::Text);
    assert!(noext_skip.is_none());
    assert_result_valid(noext_result);
    assert_eq!(noext_result.bytes.verdict, BytesVerdict::Different);
}

#[test]
fn symlink_root_is_refused_cleanly() {
    // AUD-011: a symlink root is refused without traversing it; no entries and
    // no orphan claims can be produced from the link target.
    let root = TempRoot::new("symlink-root-aud011");
    let real = root.path().join("real");
    let right = root.path().join("right");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    write_file_with_mtime(
        &real.join("inside.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right.join("other.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    let link = root.path().join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real, &link).expect("create directory symlink");
    #[cfg(windows)]
    create_junction(&link, &real).expect("create directory junction");
    stabilize_directory_mtimes(root.path());

    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&link, &right, &options, &cancel);

    assert_eq!(report.state, DirectoryState::Failed);
    assert!(!report.results_valid);
    assert!(!report.read_only);
    assert!(report.entries.is_empty());
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    let issue = report
        .scan_issues
        .iter()
        .find(|issue| issue.side == diff_core::Side::Left)
        .expect("left root issue recorded");
    assert_eq!(issue.rel, "");
    assert!(issue.message.contains("symlink"), "{}", issue.message);
    // The link target's files must never leak in as LeftOnly claims.
    assert!(!report
        .entries
        .iter()
        .any(|entry| matches!(entry.outcome, PairOutcome::LeftOnly { .. })));
    assert!(!report
        .entries
        .iter()
        .any(|entry| entry.rel.contains("inside")));

    let cancel2 = diff_local::scan::DirectoryCancel::new();
    let direct = diff_local::scan::scan_local_tree(&link, &cancel2, &NoopControl);
    assert!(
        direct.is_err(),
        "symlink root must be refused by the scanner"
    );
    assert!(direct.unwrap_err().contains("symlink root"));
}

#[test]
fn clean_add_remove_yields_complete_state() {
    // AUD-031: a file added on the left and a file removed from the right are
    // clean LeftOnly/RightOnly presence differences on complete scans and must
    // not degrade the report to Partial.
    let root = TempRoot::new("aud031-add-remove");
    let left = root.path().join("left");
    let right = root.path().join("right");
    write_file_with_mtime(
        &left.join("shared.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right.join("shared.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(&left.join("added.csv"), b"added", MTIME_SECONDS);
    stabilize_directory_mtimes(root.path());

    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);

    assert_eq!(
        report.state,
        DirectoryState::Complete,
        "clean add/remove must keep Complete: {:?}",
        report.scan_issues
    );
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.scan_issues.is_empty());
    assert!(report.drift.is_none());
    assert_eq!(
        report
            .entries
            .iter()
            .map(|entry| entry.rel.as_str())
            .collect::<Vec<_>>(),
        vec!["added.csv", "shared.csv"]
    );
    assert!(matches!(
        report_entry(&report, "added.csv").outcome,
        PairOutcome::LeftOnly { is_dir: false }
    ));
    let (result, adapter, _, skip) = compared(report_entry(&report, "shared.csv"));
    assert_eq!(adapter, AdapterKind::Csv);
    assert!(skip.is_none());
    assert_result_valid(result);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);

    // The mirror case: a directory added on the right is RightOnly and stays
    // Complete with no scan issues.
    let root2 = TempRoot::new("aud031-dir-add");
    let left2 = root2.path().join("left");
    let right2 = root2.path().join("right");
    std::fs::create_dir_all(&left2).unwrap();
    std::fs::create_dir_all(right2.join("sub")).unwrap();
    stabilize_directory_mtimes(root2.path());
    let report2 = compare_directories(&left2, &right2, &options, &cancel);
    assert_eq!(report2.state, DirectoryState::Complete);
    assert_eq!(report2.entries.len(), 1);
    assert_eq!(
        report2.entries[0].outcome,
        PairOutcome::RightOnly { is_dir: true }
    );
    assert!(report2.scan_issues.is_empty());
}

#[test]
fn paired_directory_links_are_reported_explicitly() {
    // AUD-008/009: paired directory symlinks/junctions are never silently
    // omitted; the pair gets an explicit Unknown(IncompleteSubtree) report and
    // the snapshot rows record the lossy link target.
    let root = TempRoot::new("paired-links-aud008");
    let left = root.path().join("left");
    let right = root.path().join("right");
    let target_a = root.path().join("target_a");
    let target_b = root.path().join("target_b");
    std::fs::create_dir_all(&target_a).unwrap();
    std::fs::create_dir_all(&target_b).unwrap();
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&right).unwrap();
    write_file_with_mtime(&target_a.join("a.csv"), b"a", MTIME_SECONDS);
    write_file_with_mtime(&target_b.join("b.csv"), b"b", MTIME_SECONDS);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target_a, left.join("link")).unwrap();
        std::os::unix::fs::symlink(&target_b, right.join("link")).unwrap();
    }
    #[cfg(windows)]
    {
        create_junction(&left.join("link"), &target_a).unwrap();
        create_junction(&right.join("link"), &target_b).unwrap();
    }
    stabilize_directory_mtimes(root.path());

    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);

    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    // The paired link directory must appear explicitly, never silently.
    let link_entry = report_entry(&report, "link");
    match &link_entry.outcome {
        PairOutcome::Unknown { reason, detail } => {
            assert_eq!(*reason, UnknownReason::IncompleteSubtree);
            assert!(!detail.is_empty());
        }
        other => panic!("expected explicit Unknown for paired link directory, got {other:?}"),
    }
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    for side in [&report.left_before, &report.right_before] {
        let row = side
            .entries
            .iter()
            .find(|entry| entry.rel == "link")
            .expect("link recorded in snapshot");
        assert!(row.is_dir);
        assert!(row.is_link);
        assert!(row.listing_incomplete);
        assert!(
            row.link_target.is_some(),
            "snapshot must record the lossy read_link target: {row:?}"
        );
        assert!(row.content_hash_skipped);
        assert!(row.content_revision.is_none());
    }
    // The link target bytes were never read into the report.
    assert!(!report
        .entries
        .iter()
        .any(|entry| entry.rel.contains("a.csv") || entry.rel.contains("b.csv")));
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);

    #[cfg(unix)]
    {
        let _ = std::fs::remove_dir(left.join("link"));
        let _ = std::fs::remove_dir(right.join("link"));
    }
}

#[test]
fn error_prefix_coverage_never_degrades_clean_paths() {
    // AUD-006: pre-collected error-prefix coverage must answer O(depth log E)
    // and never mark clean paths as scan-error-covered.
    let root = TempRoot::new("error-prefix-aud006");
    let left = root.path().join("left");
    let right = root.path().join("right");
    write_file_with_mtime(
        &left.join("clean.csv"),
        WITHIN_LHS.as_bytes(),
        MTIME_SECONDS,
    );
    write_file_with_mtime(
        &right.join("clean.csv"),
        WITHIN_RHS.as_bytes(),
        MTIME_SECONDS,
    );
    stabilize_directory_mtimes(root.path());

    let options = DirectoryOptions::new(csv_template(CompareMode::Semantic));
    let cancel = diff_local::scan::DirectoryCancel::new();
    let report = compare_directories(&left, &right, &options, &cancel);
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.scan_issues.is_empty());
    let (result, adapter, _, _) = compared(report_entry(&report, "clean.csv"));
    assert_eq!(adapter, AdapterKind::Csv);
    assert_result_valid(result);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Equivalent);
}

#[test]
fn error_prefix_set_matches_scan_errors() {
    // AUD-006 unit-level check: the pre-collected prefix set must contain the
    // error paths and the O(1) empty-set fast path must not match anything.
    let empty: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    assert!(!diff_local::scan::rel_covered_by_prefixes(
        "anything.csv",
        &empty
    ));

    let mut prefixes = std::collections::BTreeSet::new();
    prefixes.insert("sub".to_owned());
    prefixes.insert("sub/deep".to_owned());
    assert!(diff_local::scan::rel_covered_by_prefixes("sub", &prefixes));
    assert!(diff_local::scan::rel_covered_by_prefixes(
        "sub/deep/x.csv",
        &prefixes
    ));
    assert!(!diff_local::scan::rel_covered_by_prefixes(
        "clean.csv",
        &prefixes
    ));
    assert!(!diff_local::scan::rel_covered_by_prefixes(
        "sub2/x.csv",
        &prefixes
    ));

    let mut root_prefix = std::collections::BTreeSet::new();
    root_prefix.insert(String::new());
    assert!(diff_local::scan::rel_covered_by_prefixes(
        "any/where",
        &root_prefix
    ));
}
