//! Independent consumer scenarios for the change-locations pipeline:
//! real comparison results and manifest deltas -> metrics via
//! `measure_changes`, `measure_from_compare_result` and
//! `measure_from_manifest_delta`, revision-bound locators via
//! `locators_from_compare_result`, and consumer-side recomputation of every
//! aggregate plus slice retrieval through the guarded extractor.
//!
//! Every scenario drives only the supported public APIs of `diff-sdk`
//! (`diff_sdk::compare`, `diff_sdk::batch`, `diff_sdk::locators::*`) and
//! `diff-core` (`diff_core::measure::*`, `diff_core::manifest_delta::*`).

#![forbid(unsafe_code)]

use diff_core::manifest_delta::{
    analyze_moves, compute_set_delta, CollectionMode, DeltaEntry, DeltaEntryKind, ManifestSnapshot,
};
use diff_core::measure::{
    measure_changes, verify_aggregate_matches_entries, FileChangeClass, FileMeasureInput,
    RenameCountMode,
};
use diff_sdk::locators::{
    extract_located_slice, locate_prefix_preview_only, locate_preview_vs_full,
    locators_from_compare_result, measure_from_compare_result, measure_from_manifest_delta,
    validate_locator_against_bytes, ByteSpan, CoverageScope, LocatorCheckResult, SourceLocator,
};
use diff_sdk::{
    batch, compare, ByteInput, CompareInput, CompareMode, CompareOutcome, CompareRequest,
    CompareResult, ContentRevision, CsvRules, ResponseStatus, SdkErrorCode, SdkRequest,
    SemanticVerdict, SourceInput,
};
use std::collections::BTreeMap;

/// Build one SDK inline request from raw bytes.
fn inline_request(
    id: &str,
    scope: &str,
    mode: CompareMode,
    left: &[u8],
    right: &[u8],
) -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            id,
            scope,
            mode,
            SourceInput::new(format!("left/{scope}")),
            SourceInput::new(format!("right/{scope}")),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left),
            right: ByteInput::bytes(right),
        },
    }
}

/// Run one SDK request and require a contract-valid completed pair result.
fn completed_result(request: &SdkRequest) -> CompareResult {
    let response = compare(request);
    assert_eq!(
        response.status,
        ResponseStatus::Completed,
        "comparison must complete, got status {:?}",
        response.status
    );
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            result
                .validate()
                .expect("kernel result must satisfy the contract invariants");
            result.clone()
        }
        other => panic!("expected a pair outcome, got {other:?}"),
    }
}

/// Recompute the report scalars from its entries under the report's own rename
/// mode, the way a host consumer would verify a shipped report.
fn entry_sums(report: &diff_core::measure::MeasureReport) -> (u64, u64, i64, u64) {
    let mut added = 0u64;
    let mut removed = 0u64;
    let mut delta = 0i64;
    let mut changed = 0u64;
    for entry in &report.entries {
        if let Some(lines) = &entry.line_counts {
            added += lines.lines_added;
            removed += lines.lines_removed;
        }
        delta += entry.byte_delta;
        match &entry.class {
            FileChangeClass::Added | FileChangeClass::Removed | FileChangeClass::Modified => {
                changed += 1
            }
            FileChangeClass::Renamed => match &report.rename_mode {
                RenameCountMode::CountRenameAsOneChangedFile => changed += 1,
                RenameCountMode::CountRenameAsAddAndRemove => changed += 2,
                RenameCountMode::ExcludePureRenames => {
                    if entry.physical_bytes_differ {
                        changed += 1;
                    }
                }
            },
            _ => {}
        }
    }
    (added, removed, delta, changed)
}

/// Consumer scenario: modified text pair, identical pair and a CSV
/// rule-equivalent pair are measured through real SDK comparison results, and
/// the consumer recomputes every aggregate from the reported entries. Binary
/// entries keep byte metrics but never line counts.
#[test]
fn recompute_totals_from_real_comparison() {
    let mode = RenameCountMode::CountRenameAsOneChangedFile;

    // Modified text pair: line 1 swapped and one line appended.
    let modified = completed_result(&inline_request(
        "modified-1",
        "doc.txt",
        CompareMode::Exact,
        b"alpha\nbeta\ngamma\n",
        b"ALPHA\nbeta\ngamma\ndelta\n",
    ));
    let report = measure_from_compare_result(
        &modified,
        b"alpha\nbeta\ngamma\n",
        b"ALPHA\nbeta\ngamma\ndelta\n",
        false,
        mode.clone(),
    );
    assert!(verify_aggregate_matches_entries(&report));
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].class, FileChangeClass::Modified);
    let (added, removed, byte_delta, changed) = entry_sums(&report);
    assert_eq!(added, report.total_lines_added);
    assert_eq!(removed, report.total_lines_removed);
    assert_eq!(byte_delta, report.total_byte_delta);
    assert_eq!(changed, report.changed_file_count);
    assert_eq!(report.total_lines_added, 2);
    assert_eq!(report.total_lines_removed, 1);
    assert_eq!(report.total_byte_delta, 6);
    assert_eq!(report.changed_file_count, 1);
    assert_eq!(report.total_left_bytes, 17);
    assert_eq!(report.total_right_bytes, 23);
    assert!(report.partial_or_unknown_entries.is_empty());

    // Identical pair: zero deltas, zero changed files, still fully verified.
    let identical = completed_result(&inline_request(
        "identical-1",
        "same.txt",
        CompareMode::Exact,
        b"alpha\nbeta\ngamma\n",
        b"alpha\nbeta\ngamma\n",
    ));
    let report = measure_from_compare_result(
        &identical,
        b"alpha\nbeta\ngamma\n",
        b"alpha\nbeta\ngamma\n",
        false,
        mode.clone(),
    );
    assert!(verify_aggregate_matches_entries(&report));
    assert_eq!(report.entries[0].class, FileChangeClass::Unchanged);
    assert_eq!(report.total_byte_delta, 0);
    assert_eq!(report.total_lines_added, 0);
    assert_eq!(report.total_lines_removed, 0);
    assert_eq!(report.changed_file_count, 0);

    // CSV rule-equivalent pair: the decimal tolerance makes the pair logically
    // equivalent while the raw bytes still differ.
    let csv_request = SdkRequest {
        format: Some("csv".to_string()),
        request: CompareRequest::new(
            "csv-1",
            "table.csv",
            CompareMode::Semantic,
            SourceInput::new("left/table.csv"),
            SourceInput::new("right/table.csv"),
        )
        .with_csv_rules(CsvRules::decimal_score("id", "score", "0.1")),
        input: CompareInput::Inline {
            left: ByteInput::utf8("id,score\nr1,1.00\n"),
            right: ByteInput::utf8("id,score\nr1,1.05\n"),
        },
    };
    let csv_result = completed_result(&csv_request);
    assert_eq!(csv_result.semantic.verdict, SemanticVerdict::Equivalent);
    let left_csv = b"id,score\nr1,1.00\n";
    let right_csv = b"id,score\nr1,1.05\n";
    let report = measure_from_compare_result(&csv_result, left_csv, right_csv, false, mode.clone());
    assert!(verify_aggregate_matches_entries(&report));
    assert_eq!(report.entries[0].class, FileChangeClass::RuleEquivalent);
    assert!(report.entries[0].physical_bytes_differ);
    assert!(report.entries[0].logically_equivalent);
    let (added, removed, byte_delta, changed) = entry_sums(&report);
    assert_eq!(added, report.total_lines_added);
    assert_eq!(removed, report.total_lines_removed);
    assert_eq!(byte_delta, report.total_byte_delta);
    assert_eq!(changed, report.changed_file_count);
    assert_eq!(report.changed_file_count, 0);
    assert_eq!(report.total_lines_added, 1);
    assert_eq!(report.total_lines_removed, 1);
    assert_eq!(report.total_byte_delta, 0);

    // Binary input: byte metrics exist, line counts never do.
    let binary_input = FileMeasureInput {
        path: "blob.bin".to_string(),
        class: FileChangeClass::Modified,
        is_binary: true,
        left_bytes: Some(vec![0x00, 0x01, 0x02]),
        right_bytes: Some(vec![0x00, 0x01, 0x02, 0x03]),
        covered: true,
    };
    let report = measure_changes(&[binary_input], mode);
    assert!(verify_aggregate_matches_entries(&report));
    assert!(report.entries[0].line_counts.is_none());
    assert_eq!(report.entries[0].byte_delta, 1);
    assert_eq!(report.binary_files_changed, 1);
    assert_eq!(report.total_lines_added, 0);
    assert_eq!(report.total_lines_removed, 0);
    assert_eq!(report.changed_file_count, 1);
}

/// Consumer failure scenario: a locator pinned to the original revision must
/// be rejected when the underlying bytes are later replaced, including a
/// same-length replacement that a size-only check would silently accept.
#[test]
fn stale_locator_cannot_read_new_revision() {
    let original = b"alpha\nbeta\ngamma\n".to_vec();
    let report = locate_preview_vs_full(&original, &original, "doc.txt", 64);
    assert_eq!(report.verified_equal, Some(true));
    let locator = SourceLocator {
        input_revision: ContentRevision::of_bytes(&original),
        rel_path: "doc.txt".to_string(),
        byte_span: ByteSpan {
            start: 0,
            end: original.len() as u64,
        },
        line_span: None,
        record_key: None,
        scope: CoverageScope::FullObject,
    };
    assert_eq!(
        validate_locator_against_bytes(&locator, &original),
        LocatorCheckResult::ValidMatch
    );
    assert_eq!(
        extract_located_slice(&locator, &original).unwrap(),
        &original[..]
    );

    // Same-length replacement: `alpha` -> `zlphm`, 16 bytes in and out.
    let mut same_length = original.clone();
    same_length[0] = b'z';
    same_length[4] = b'm';
    assert_eq!(same_length.len(), original.len());
    assert_ne!(same_length, original);
    match validate_locator_against_bytes(&locator, &same_length) {
        LocatorCheckResult::StaleRevisionDrift { expected, actual } => {
            assert_eq!(expected, locator.input_revision);
            assert_ne!(actual, expected);
        }
        other => panic!("expected StaleRevisionDrift, got {other:?}"),
    }
    let err = extract_located_slice(&locator, &same_length).unwrap_err();
    assert!(matches!(err, LocatorCheckResult::StaleRevisionDrift { .. }));

    // Appended bytes: still a stale-revision failure, never new content.
    let mut extended = original.clone();
    extended.extend_from_slice(b"delta\n");
    match validate_locator_against_bytes(&locator, &extended) {
        LocatorCheckResult::StaleRevisionDrift { expected, actual } => {
            assert_eq!(expected, locator.input_revision);
            assert_ne!(actual, expected);
        }
        other => panic!("expected StaleRevisionDrift, got {other:?}"),
    }
    let err = extract_located_slice(&locator, &extended).unwrap_err();
    assert!(matches!(err, LocatorCheckResult::StaleRevisionDrift { .. }));
}

/// Consumer scenario: a file moved across paths with identical content is
/// counted once per the selected rename mode and never double-counted as an
/// addition plus a removal.
#[test]
fn manifest_move_counted_once() {
    let blob = b"payload\nshared\n";
    let revision = ContentRevision::of_bytes(blob);
    let file = |path: &str| DeltaEntry {
        path: path.to_string(),
        kind: DeltaEntryKind::File,
        size_bytes: Some(blob.len() as u64),
        revision: Some(revision.clone()),
        conflict_key: path.to_string(),
        reason: None,
    };
    let snapshot = |label: &str, entries: Vec<DeltaEntry>| ManifestSnapshot {
        revision_label: label.to_string(),
        entries,
        excluded_prefixes: Vec::new(),
        unreadable_prefixes: Vec::new(),
        incomplete_prefixes: Vec::new(),
    };
    let left = snapshot("left", vec![file("old/location.txt")]);
    let right = snapshot("right", vec![file("new/location.txt")]);
    let delta = compute_set_delta(&left, &right, CollectionMode::UniqueKey);
    assert!(delta.complete);
    let moves = analyze_moves(&delta, &left, &right);
    assert_eq!(moves.deterministic_moves.len(), 1);
    assert_eq!(moves.deterministic_moves[0].left_path, "old/location.txt");
    assert_eq!(moves.deterministic_moves[0].right_path, "new/location.txt");
    assert!(moves.candidates.is_empty());

    let mut left_blobs = BTreeMap::new();
    left_blobs.insert("old/location.txt".to_string(), blob.to_vec());
    let mut right_blobs = BTreeMap::new();
    right_blobs.insert("new/location.txt".to_string(), blob.to_vec());

    let one = measure_from_manifest_delta(
        &delta,
        Some(&moves),
        &left_blobs,
        &right_blobs,
        RenameCountMode::CountRenameAsOneChangedFile,
    );
    assert!(verify_aggregate_matches_entries(&one));
    assert_eq!(one.entries.len(), 1);
    assert_eq!(one.entries[0].class, FileChangeClass::Renamed);
    assert_eq!(one.changed_file_count, 1);

    let two = measure_from_manifest_delta(
        &delta,
        Some(&moves),
        &left_blobs,
        &right_blobs,
        RenameCountMode::CountRenameAsAddAndRemove,
    );
    assert!(verify_aggregate_matches_entries(&two));
    assert_eq!(two.changed_file_count, 2);

    let zero = measure_from_manifest_delta(
        &delta,
        Some(&moves),
        &left_blobs,
        &right_blobs,
        RenameCountMode::ExcludePureRenames,
    );
    assert!(verify_aggregate_matches_entries(&zero));
    assert_eq!(zero.changed_file_count, 0);
    // The identical-content move contributes no byte or line delta in any mode.
    for report in [&one, &two, &zero] {
        assert_eq!(report.total_byte_delta, 0);
        assert_eq!(report.total_lines_added, 0);
        assert_eq!(report.total_lines_removed, 0);
        assert!(report.partial_or_unknown_entries.is_empty());
    }
}

/// Build `count` numbered lines plus one unnumbered final line, so the last
/// line is line `count + 1` and the 65-line fixture differs only on line 65.
fn lines_with_tail(count: usize, tail: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 1..=count {
        out.extend_from_slice(format!("line {i}\n").as_bytes());
    }
    out.extend_from_slice(tail.as_bytes());
    out
}

/// Consumer scenario: a preview of the first 64 lines cannot claim equality
/// when both files have a 65th line, while the full comparison locates line
/// 65 and the extractor returns the exact original bytes on both sides.
#[test]
fn line_65_retrieves_real_source_bytes() {
    let left = lines_with_tail(64, "tail-original");
    let right = lines_with_tail(64, "tail-changed!");
    assert_eq!(left.len(), right.len());
    assert!(left.ends_with(b"tail-original"));
    assert!(right.ends_with(b"tail-changed!"));

    // Preview-only: the first 64 lines match but the tails are truncated, so
    // equality must stay unknown.
    let preview = locate_prefix_preview_only(&left, &right, "doc.txt", 64);
    assert_eq!(preview.verified_equal, None);
    assert_eq!(
        preview.coverage,
        CoverageScope::PreviewLines {
            limit_lines: 64,
            truncated_tail: true
        }
    );
    assert!(preview.diffs.is_empty());

    // Full byte-level comparison: line 65 is located and proven unequal, and
    // the extractor returns the exact original line-65 bytes on both sides.
    let full = locate_preview_vs_full(&left, &right, "doc.txt", 64);
    assert_eq!(full.verified_equal, Some(false));
    assert_eq!(full.coverage, CoverageScope::FullObject);
    let (left_loc, right_loc, description) = &full.diffs[0];
    let left_loc = left_loc.as_ref().expect("left locator");
    let right_loc = right_loc.as_ref().expect("right locator");
    assert_eq!(left_loc.line_span.as_ref().unwrap().start_line, 65);
    assert_eq!(right_loc.line_span.as_ref().unwrap().start_line, 65);
    assert!(description.contains("line 65"));
    assert_eq!(
        extract_located_slice(left_loc, &left).unwrap(),
        b"tail-original"
    );
    assert_eq!(
        extract_located_slice(right_loc, &right).unwrap(),
        b"tail-changed!"
    );

    // Semantic text comparison through the real SDK: the text layer reports
    // the whole line-65 span with a 1-based line number, and the locators are
    // revision-bound to each side's full digest.
    let semantic = completed_result(&inline_request(
        "line65-semantic",
        "doc.txt",
        CompareMode::Semantic,
        &left,
        &right,
    ));
    assert_eq!(semantic.semantic.verdict, SemanticVerdict::Different);
    let change = semantic
        .changes
        .iter()
        .find(|change| change.left.as_ref().is_some_and(|l| l.line == Some(65)))
        .expect("the text layer must locate the difference at line 65");
    let located = locators_from_compare_result(&semantic, Some(&left), Some(&right));
    assert!(!located.is_empty());
    let (sdk_left, sdk_right, _) = &located[0];
    let sdk_left = sdk_left.as_ref().expect("sdk left locator");
    let sdk_right = sdk_right.as_ref().expect("sdk right locator");
    assert_eq!(sdk_left.input_revision, ContentRevision::of_bytes(&left));
    assert_eq!(sdk_right.input_revision, ContentRevision::of_bytes(&right));
    let expected_left = change
        .left
        .as_ref()
        .expect("change carries a left location")
        .span;
    let expected_right = change
        .right
        .as_ref()
        .expect("change carries a right location")
        .span;
    assert_eq!(
        sdk_left.byte_span,
        ByteSpan {
            start: expected_left.start,
            end: expected_left.end
        }
    );
    assert_eq!(
        sdk_right.byte_span,
        ByteSpan {
            start: expected_right.start,
            end: expected_right.end
        }
    );
    assert_eq!(
        extract_located_slice(sdk_left, &left).unwrap(),
        &left[expected_left.start as usize..expected_left.end as usize],
        "located bytes are the exact original line-65 bytes on the left"
    );
    assert_eq!(
        extract_located_slice(sdk_right, &right).unwrap(),
        &right[expected_right.start as usize..expected_right.end as usize],
        "located bytes are the exact original line-65 bytes on the right"
    );

    // CSV comparison through the real SDK: row-keyed locators round-trip and
    // retrieve the exact original cell bytes from each side.
    let left_csv = b"id,score\nr1,1.00\n";
    let right_csv = b"id,score\nr1,1.01\n";
    let csv_request = SdkRequest {
        format: Some("csv".to_string()),
        request: CompareRequest::new(
            "csv-locator",
            "table.csv",
            CompareMode::Semantic,
            SourceInput::new("left/table.csv"),
            SourceInput::new("right/table.csv"),
        )
        .with_csv_rules(CsvRules::decimal_score("id", "score", "0.0")),
        input: CompareInput::Inline {
            left: ByteInput::utf8("id,score\nr1,1.00\n"),
            right: ByteInput::utf8("id,score\nr1,1.01\n"),
        },
    };
    let csv_result = completed_result(&csv_request);
    assert_eq!(csv_result.semantic.verdict, SemanticVerdict::Different);
    let located = locators_from_compare_result(&csv_result, Some(left_csv), Some(right_csv));
    let entry = located
        .iter()
        .find(|(l, _, _)| l.as_ref().and_then(|loc| loc.record_key.as_deref()) == Some("r1"))
        .expect("a row-keyed locator for r1 must be emitted");
    let (csv_left, csv_right, note) = entry;
    let csv_left = csv_left.as_ref().expect("csv left locator");
    let csv_right = csv_right.as_ref().expect("csv right locator");
    assert_eq!(csv_left.input_revision, ContentRevision::of_bytes(left_csv));
    assert_eq!(
        csv_right.input_revision,
        ContentRevision::of_bytes(right_csv)
    );
    assert_eq!(csv_left.record_key.as_deref(), Some("r1"));
    assert_eq!(csv_right.record_key.as_deref(), Some("r1"));
    assert_eq!(csv_left.rel_path, "left/table.csv");
    assert_eq!(csv_right.rel_path, "right/table.csv");
    assert!(!note.is_empty());
    assert_eq!(extract_located_slice(csv_left, left_csv).unwrap(), b"1.00");
    assert_eq!(
        extract_located_slice(csv_right, right_csv).unwrap(),
        b"1.01"
    );
}

/// Consumer failure scenario: a batch whose second request repeats the first
/// request id must be rejected structurally without executing either input.
#[test]
fn request_id_is_not_reusable_across_a_batch() {
    let req = inline_request(
        "reuse-1",
        "reuse.txt",
        CompareMode::Exact,
        b"alpha\n",
        b"beta\n",
    );
    let response = batch(&[req.clone(), req]);
    assert_eq!(response.total, 2);
    assert_eq!(response.succeeded, 0);
    assert_eq!(response.failed, 2);
    for item in &response.responses {
        assert_eq!(item.status, ResponseStatus::Failed);
        match &item.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::DuplicateRequestId);
                assert_eq!(error.field.as_deref(), Some("request_id"));
            }
            other => panic!("expected an error outcome, got {other:?}"),
        }
    }
}
