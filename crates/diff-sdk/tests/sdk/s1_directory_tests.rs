//! S1 directory/read-only coverage through the public SDK.
//!
//! Compiled only with `--features directory`.

use super::*;
use diff_sdk::scan::{
    AdapterCalls, AdapterKind, DirectoryReport, DirectorySnapshot, DirectoryState, PairOutcome,
    PairReport, SemanticSkip, SnapshotEntry, UnknownReason,
};

#[allow(clippy::too_many_arguments)]
fn request_with(
    id: &str,
    left_root: &Path,
    right_root: &Path,
    mode: CompareMode,
    csv: bool,
    configure: impl FnOnce(&mut CompareRequest),
    threshold: Option<u64>,
    quick_skip: Option<bool>,
) -> SdkRequest {
    let mut request = CompareRequest::new(
        id,
        "dir",
        mode,
        SourceInput::new("left/dir"),
        SourceInput::new("right/dir"),
    );
    if csv {
        request = request
            .with_csv_rules(csv_review_rules())
            .with_profile(ProfileRef::new("csv-score", "1"));
    } else {
        request = request
            .with_text_rules(TextRules::default())
            .with_profile(ProfileRef::new("text/review", "rev-7"));
    }
    configure(&mut request);
    SdkRequest {
        format: None,
        request,
        input: CompareInput::LocalDirectory {
            left_root: left_root.to_string_lossy().into_owned(),
            right_root: right_root.to_string_lossy().into_owned(),
            semantic_threshold_bytes: threshold,
            quick_skip_on_metadata_match: quick_skip,
        },
    }
}

fn report_of(response: &CompareResponse) -> &DirectoryReport {
    match &response.outcome {
        CompareOutcome::Directory { report } => report,
        other => panic!("expected Directory outcome, got {other:?}"),
    }
}

fn entry_of<'a>(report: &'a DirectoryReport, rel: &str) -> &'a PairReport {
    report
        .entries
        .iter()
        .find(|entry| entry.rel == rel)
        .unwrap_or_else(|| panic!("missing entry {rel} in {:?}", report.entries))
}

fn snapshot_row<'a>(snapshot: &'a DirectorySnapshot, rel: &str) -> &'a SnapshotEntry {
    snapshot
        .entries
        .iter()
        .find(|entry| entry.rel == rel)
        .unwrap_or_else(|| panic!("missing snapshot row {rel} in {:?}", snapshot.entries))
}

fn prepare_pair(
    label: &str,
    rel: &str,
    left_bytes: &[u8],
    right_bytes: &[u8],
) -> (TempDir, PathBuf, PathBuf) {
    let dir = TempDir::new(label);
    let left = dir.path().join("left");
    let right = dir.path().join("right");
    write_file_with_mtime(&left.join(rel), left_bytes, 1_700_000_000);
    write_file_with_mtime(&right.join(rel), right_bytes, 1_700_000_000);
    stabilize_directory_mtimes(&left);
    stabilize_directory_mtimes(&right);
    (dir, left, right)
}

#[test]
fn directory_read_bytes_preflight_skips_content_hash_exact_and_semantic() {
    for (label, mode) in [
        ("exact", CompareMode::Exact),
        ("semantic", CompareMode::Semantic),
    ] {
        let (_dir, left, right) = prepare_pair(
            &format!("s1-read-budget-{label}"),
            "sample.txt",
            b"alpha\n",
            b"beta\n",
        );
        let req = request_with(
            &format!("s1-read-budget-{label}"),
            &left,
            &right,
            mode,
            false,
            |request| {
                request.limits = Limits {
                    read_bytes: 1,
                    ..Limits::default()
                };
            },
            None,
            None,
        );
        let response = compare(&req);
        assert_response_invariants(&response);
        assert_eq!(response.status, ResponseStatus::Partial, "{label}");
        assert!(
            response.read_only,
            "{label}: outer response read_only is always true"
        );
        assert!(!response.applicable, "{label}");
        assert_eq!(response.format.as_deref(), Some("local_directory"));
        let report = report_of(&response);
        assert_eq!(report.state, DirectoryState::Partial, "{label}");
        assert!(report.results_valid, "{label}");
        assert!(
            !report.read_only,
            "{label}: content_hash_skipped forces DirectoryReport.read_only=false"
        );
        assert!(report.drift.is_none(), "{label}");
        assert!(report.request_errors.is_empty(), "{label}");
        assert_eq!(report.adapter_calls, AdapterCalls::default(), "{label}");
        for snapshot in [
            &report.left_before,
            &report.left_after,
            &report.right_before,
            &report.right_after,
        ] {
            let row = snapshot_row(snapshot, "sample.txt");
            assert!(
                row.content_hash_skipped,
                "{label}: content_hash_skipped true"
            );
            assert!(
                row.content_revision.is_none(),
                "{label}: content_revision null"
            );
            assert!(!row.is_dir, "{label}");
        }
        match &entry_of(report, "sample.txt").outcome {
            PairOutcome::Compared {
                result,
                adapter,
                quick,
                semantic_skip,
            } => {
                assert_eq!(result.validate(), Ok(()), "{label}");
                assert_eq!(result.state, RunState::Failed, "{label}");
                assert_eq!(result.mode, mode, "{label}");
                assert_eq!(result.bytes.verdict, BytesVerdict::Unknown, "{label}");
                assert_eq!(result.bytes.coverage, CoverageState::None, "{label}");
                assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown, "{label}");
                assert_eq!(result.coverage.state, CoverageState::None, "{label}");
                assert_eq!(
                    result.coverage.reason,
                    Some(GapReason::LimitExceeded),
                    "{label}"
                );
                assert!(
                    result.errors.iter().any(|error| {
                        error.code == ErrorCode::LimitExceeded
                            && error.limit == Some(LimitKind::ReadBytes)
                            && error.side == Some(Side::Left)
                    }),
                    "{label}: errors={:?}",
                    result.errors
                );
                assert!(!result.semantic_adapter_invoked, "{label}");
                assert!(!result.applicable, "{label}");
                assert!(result.changes.is_empty(), "{label}");
                assert_eq!(adapter, &AdapterKind::None, "{label}");
                assert!(semantic_skip.is_none(), "{label}");
                assert!(quick.is_some(), "{label}");
            }
            other => panic!("{label}: expected Compared, got {other:?}"),
        }
    }
}

#[test]
fn directory_time_ms_zero_skips_snapshot_hash_and_fails_limit_time() {
    for (label, mode) in [
        ("quick", CompareMode::Quick),
        ("exact", CompareMode::Exact),
        ("semantic", CompareMode::Semantic),
    ] {
        let (_dir, left, right) = prepare_pair(
            &format!("s1-time-zero-{label}"),
            "sample.txt",
            b"alpha\n",
            b"beta\n",
        );
        let req = request_with(
            &format!("s1-time-zero-{label}"),
            &left,
            &right,
            mode,
            false,
            |request| {
                request.limits = Limits {
                    time_ms: 0,
                    ..Limits::default()
                };
            },
            None,
            None,
        );
        let response = compare(&req);
        assert_response_invariants(&response);
        assert_eq!(response.status, ResponseStatus::Partial, "{label}");
        assert!(response.read_only, "{label}");
        assert!(!response.applicable, "{label}");
        let report = report_of(&response);
        assert_eq!(report.state, DirectoryState::Partial, "{label}");
        assert!(report.results_valid, "{label}");
        assert!(
            !report.read_only,
            "{label}: time_ms=0 skips snapshot content hashes -> read_only=false"
        );
        assert!(report.drift.is_none(), "{label}");
        assert_eq!(report.adapter_calls, AdapterCalls::default(), "{label}");
        for snapshot in [
            &report.left_before,
            &report.left_after,
            &report.right_before,
            &report.right_after,
        ] {
            let row = snapshot_row(snapshot, "sample.txt");
            assert!(
                row.content_hash_skipped,
                "{label}: content_hash_skipped true"
            );
            assert!(row.content_revision.is_none(), "{label}: revision null");
        }
        match &entry_of(report, "sample.txt").outcome {
            PairOutcome::Compared {
                result,
                adapter,
                quick,
                semantic_skip,
            } => {
                assert_eq!(result.validate(), Ok(()), "{label}");
                assert_eq!(result.state, RunState::Failed, "{label}");
                assert_eq!(result.mode, mode, "{label}");
                assert_eq!(result.bytes.verdict, BytesVerdict::Unknown, "{label}");
                assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown, "{label}");
                assert_ne!(
                    result.semantic.verdict,
                    SemanticVerdict::Equivalent,
                    "{label}"
                );
                assert_eq!(
                    result.coverage.reason,
                    Some(GapReason::LimitExceeded),
                    "{label}"
                );
                assert!(
                    result.errors.iter().any(|error| {
                        error.code == ErrorCode::LimitExceeded
                            && error.limit == Some(LimitKind::Time)
                    }),
                    "{label}: errors={:?}",
                    result.errors
                );
                assert!(!result.semantic_adapter_invoked, "{label}");
                assert!(!result.applicable, "{label}");
                assert_eq!(adapter, &AdapterKind::None, "{label}");
                assert!(semantic_skip.is_none(), "{label}");
                if mode == CompareMode::Quick {
                    assert!(
                        quick.is_none(),
                        "{label}: quick template has no separate quick proof"
                    );
                }
            }
            other => panic!("{label}: expected Compared, got {other:?}"),
        }
    }
}

#[test]
fn directory_quick_snapshot_hash_ignores_read_bytes() {
    // Snapshot hashing in Quick mode still stream-hashes regular files in
    // full: read_bytes does not bound Quick snapshot I/O (see capabilities
    // limitations.directory_quick_snapshot_io).
    let (_dir, left, right) = prepare_pair("s1-quick-read-bytes", "a.txt", b"aaaa", b"bbbb");
    let req = request_with(
        "s1-quick-read-bytes",
        &left,
        &right,
        CompareMode::Quick,
        false,
        |request| {
            request.limits = Limits {
                read_bytes: 1,
                ..Limits::default()
            };
        },
        None,
        None,
    );
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Completed);
    let report = report_of(&response);
    assert_eq!(report.state, DirectoryState::Complete);
    assert!(report.results_valid);
    assert!(
        report.read_only,
        "Quick snapshot hashing is complete despite read_bytes=1"
    );
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
    for snapshot in [&report.left_before, &report.right_before] {
        let row = snapshot_row(snapshot, "a.txt");
        assert!(
            !row.content_hash_skipped,
            "Quick snapshot still hashes files"
        );
        let revision = row
            .content_revision
            .as_deref()
            .expect("Quick snapshot records content revision");
        assert!(revision.starts_with("blake3:"), "{revision}");
    }
    match &entry_of(report, "a.txt").outcome {
        PairOutcome::Compared {
            result,
            adapter,
            quick,
            semantic_skip,
        } => {
            assert_eq!(result.validate(), Ok(()));
            assert_eq!(result.mode, CompareMode::Quick);
            assert_eq!(result.state, RunState::Completed);
            assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
            assert_eq!(result.bytes.basis, Basis::Metadata);
            assert_eq!(result.bytes.coverage, CoverageState::None);
            assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
            assert_eq!(result.semantic.basis, Basis::Metadata);
            assert_eq!(
                result.metadata.as_ref().map(|meta| meta.verdict),
                Some(diff_sdk::QuickVerdict::MetadataMatch)
            );
            assert_eq!(result.coverage.state, CoverageState::None);
            assert_eq!(result.coverage.reason, Some(GapReason::QuickMetadataOnly));
            assert!(!result.semantic_adapter_invoked);
            assert!(result.changes.is_empty());
            assert_eq!(adapter, &AdapterKind::None);
            assert!(semantic_skip.is_none());
            assert!(quick.is_none(), "quick template carries result directly");
        }
        other => panic!("expected Compared, got {other:?}"),
    }
}

#[test]
fn directory_threshold_zero_and_quick_skip_metadata_match() {
    // Part 1: semantic_threshold_bytes=0 skips the semantic adapter after a
    // completed byte check, preserving byte evidence and recording the reason.
    let (_dir, left, right) =
        prepare_pair("s1-threshold-zero", "sample.txt", b"alpha\n", b"beta\n");
    let req = request_with(
        "s1-threshold-zero",
        &left,
        &right,
        CompareMode::Semantic,
        false,
        |_| {},
        Some(0),
        None,
    );
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Partial);
    let report = report_of(&response);
    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(report.read_only, "files were hashed; snapshots match");
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    for snapshot in [&report.left_before, &report.right_before] {
        let row = snapshot_row(snapshot, "sample.txt");
        assert!(!row.content_hash_skipped);
        assert!(row.content_revision.is_some());
    }
    match &entry_of(report, "sample.txt").outcome {
        PairOutcome::Compared {
            result,
            adapter,
            quick,
            semantic_skip,
        } => {
            assert_eq!(result.validate(), Ok(()));
            assert_eq!(result.state, RunState::Completed);
            assert_eq!(result.mode, CompareMode::Semantic);
            assert_eq!(result.bytes.verdict, BytesVerdict::Different);
            assert_eq!(result.bytes.basis, Basis::Bytewise);
            assert_eq!(result.bytes.coverage, CoverageState::Complete);
            assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
            assert_eq!(result.semantic.basis, Basis::None);
            assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
            assert_ne!(result.semantic.verdict, SemanticVerdict::Different);
            assert_eq!(result.coverage.state, CoverageState::Partial);
            assert_eq!(result.coverage.bytes, CoverageState::Complete);
            assert_eq!(result.coverage.semantic, CoverageState::None);
            assert_eq!(
                result.coverage.reason,
                Some(GapReason::SemanticThresholdExceeded)
            );
            assert_eq!(result.errors.len(), 1);
            assert_eq!(result.errors[0].code, ErrorCode::LimitExceeded);
            assert_eq!(result.errors[0].side, Some(Side::Left));
            assert_eq!(result.errors[0].limit, None);
            assert!(
                result.errors[0].message.contains("threshold 0")
                    && result.errors[0]
                        .message
                        .contains("semantic adapter skipped"),
                "{}",
                result.errors[0].message
            );
            assert!(result.adapter_version.is_none());
            assert!(!result.semantic_adapter_invoked);
            assert!(!result.applicable);
            assert_eq!(adapter, &AdapterKind::None);
            assert!(quick.is_some());
            assert_eq!(
                semantic_skip,
                &Some(SemanticSkip::ThresholdExceeded {
                    threshold_bytes: 0,
                    left_size: 6,
                    right_size: 5,
                })
            );
        }
        other => panic!("expected Compared, got {other:?}"),
    }

    // Part 2: quick_skip_on_metadata_match=true with equal size+mtime completes
    // metadata-only (Quick), never claims semantic equivalence, adapter not run.
    let (_dir2, left2, right2) = prepare_pair("s1-quick-skip", "same.txt", b"aaaa", b"bbbb");
    let req2 = request_with(
        "s1-quick-skip",
        &left2,
        &right2,
        CompareMode::Semantic,
        false,
        |_| {},
        None,
        Some(true),
    );
    let response2 = compare(&req2);
    assert_response_invariants(&response2);
    assert_eq!(response2.status, ResponseStatus::Partial);
    let report2 = report_of(&response2);
    assert_eq!(report2.state, DirectoryState::Partial);
    assert!(report2.results_valid);
    assert!(report2.read_only);
    assert_eq!(report2.adapter_calls, AdapterCalls::default());
    for snapshot in [&report2.left_before, &report2.right_before] {
        let row = snapshot_row(snapshot, "same.txt");
        assert!(!row.content_hash_skipped);
        assert!(row.content_revision.is_some());
    }
    match &entry_of(report2, "same.txt").outcome {
        PairOutcome::Compared {
            result,
            adapter,
            quick,
            semantic_skip,
        } => {
            assert_eq!(result.validate(), Ok(()));
            assert_eq!(result.mode, CompareMode::Quick);
            assert_eq!(result.state, RunState::Completed);
            assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
            assert_eq!(result.bytes.basis, Basis::Metadata);
            assert_eq!(result.bytes.coverage, CoverageState::None);
            assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
            assert_eq!(result.semantic.basis, Basis::Metadata);
            assert_eq!(result.semantic.coverage, CoverageState::None);
            assert_eq!(
                result.metadata.as_ref().map(|meta| meta.verdict),
                Some(diff_sdk::QuickVerdict::MetadataMatch)
            );
            assert_eq!(result.coverage.state, CoverageState::None);
            assert_eq!(result.coverage.reason, Some(GapReason::QuickMetadataOnly));
            assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
            assert_ne!(result.semantic.verdict, SemanticVerdict::Different);
            assert_ne!(result.bytes.verdict, BytesVerdict::Same);
            assert!(!result.semantic_adapter_invoked);
            assert_eq!(result.adapter_version, None);
            assert_eq!(adapter, &AdapterKind::None);
            assert!(quick.is_some());
            assert_eq!(semantic_skip, &Some(SemanticSkip::QuickMetadataMatch));
        }
        other => panic!("expected Compared, got {other:?}"),
    }
}

#[test]
fn directory_threshold_zero_with_read_budget_preflight_precedence() {
    let (_dir, left, right) = prepare_pair(
        "s1-threshold0-preflight",
        "sample.txt",
        b"alpha\n",
        b"beta\n",
    );
    let req = request_with(
        "s1-threshold0-preflight",
        &left,
        &right,
        CompareMode::Semantic,
        false,
        |request| {
            request.limits = Limits {
                read_bytes: 1,
                ..Limits::default()
            };
        },
        Some(0),
        None,
    );
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Partial);
    let report = report_of(&response);
    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(!report.read_only);
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    for snapshot in [
        &report.left_before,
        &report.left_after,
        &report.right_before,
        &report.right_after,
    ] {
        let row = snapshot_row(snapshot, "sample.txt");
        assert!(row.content_hash_skipped);
        assert!(row.content_revision.is_none());
    }
    match &entry_of(report, "sample.txt").outcome {
        PairOutcome::Compared {
            result,
            adapter,
            quick,
            semantic_skip,
        } => {
            assert_eq!(result.validate(), Ok(()));
            assert_eq!(result.state, RunState::Failed);
            assert_eq!(result.mode, CompareMode::Semantic);
            assert_eq!(result.bytes.verdict, BytesVerdict::Unknown);
            assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
            assert_eq!(result.coverage.reason, Some(GapReason::LimitExceeded));
            assert!(result.errors.iter().any(|error| {
                error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::ReadBytes)
            }));
            assert!(!result
                .errors
                .iter()
                .any(|error| error.limit == Some(LimitKind::Time)));
            assert!(!result.semantic_adapter_invoked);
            assert!(result.adapter_version.is_none());
            assert_eq!(adapter, &AdapterKind::None);
            assert!(
                semantic_skip.is_none(),
                "read_bytes preflight failure must not report ThresholdExceeded: {semantic_skip:?}"
            );
            assert!(quick.is_some());
        }
        other => panic!("expected Compared, got {other:?}"),
    }
}

#[test]
fn directory_type_conflict_is_partial_without_orphan_children() {
    let dir = TempDir::new("s1-type-conflict");
    let left = dir.path().join("left");
    let right = dir.path().join("right");
    write_file_with_mtime(&left.join("conflict"), b"x", 1_700_000_000);
    write_file_with_mtime(
        &right.join("conflict").join("child.txt"),
        b"child\n",
        1_700_000_000,
    );
    stabilize_directory_mtimes(&left);
    stabilize_directory_mtimes(&right);
    let req = request_with(
        "s1-type-conflict",
        &left,
        &right,
        CompareMode::Semantic,
        false,
        |_| {},
        None,
        None,
    );
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Partial);
    let report = report_of(&response);
    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(report.read_only);
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].rel, "conflict");
    assert!(report
        .entries
        .iter()
        .all(|entry| !entry.rel.contains("child")));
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
}

fn try_create_dir_link(link: &Path, target: &Path) -> Result<(), String> {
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

#[test]
fn directory_junction_incomplete_subtree_is_unknown_not_deletion() {
    let dir = TempDir::new("s1-junction");
    let left = dir.path().join("left");
    let right = dir.path().join("right");
    let target = dir.path().join("target");
    std::fs::create_dir_all(&left).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    write_file_with_mtime(&target.join("inside_a.txt"), b"a", 1_700_000_000);
    write_file_with_mtime(&target.join("inside_b.txt"), b"b", 1_700_000_000);
    write_file_with_mtime(
        &right.join("link").join("inside_a.txt"),
        b"a",
        1_700_000_000,
    );
    write_file_with_mtime(
        &right.join("link").join("inside_b.txt"),
        b"b",
        1_700_000_000,
    );
    write_file_with_mtime(&left.join("orphan_left.txt"), b"orphan", 1_700_000_000);
    let link_path = left.join("link");
    if let Err(reason) = try_create_dir_link(&link_path, &target) {
        // Documented platform-gated skip: directory links could not be created
        // on this host; do not fake link results.
        eprintln!("SKIP directory junction test (platform cannot create junction): {reason}");
        assert!(!reason.is_empty());
        return;
    }
    stabilize_directory_mtimes(&left);
    stabilize_directory_mtimes(&right);

    let req = request_with(
        "s1-junction",
        &left,
        &right,
        CompareMode::Semantic,
        false,
        |_| {},
        None,
        None,
    );
    let response = compare(&req);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Partial);
    let report = report_of(&response);
    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(
        report.read_only,
        "incomplete subtree has no drift; Partial read_only=true"
    );
    assert!(report.drift.is_none());
    assert!(report
        .scan_issues
        .iter()
        .any(|issue| issue.side == Side::Left
            && issue.rel == "link"
            && issue.message.to_lowercase().contains("incomplete")));
    assert!(report.entries.iter().all(|entry| entry.rel != "link"));
    let rels: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel.as_str())
        .collect();
    assert_eq!(
        rels,
        vec!["link/inside_a.txt", "link/inside_b.txt", "orphan_left.txt"]
    );
    for rel in ["link/inside_a.txt", "link/inside_b.txt"] {
        match &entry_of(report, rel).outcome {
            PairOutcome::Unknown { reason, detail } => {
                assert_eq!(*reason, UnknownReason::IncompleteSubtree);
                assert!(!detail.is_empty());
            }
            other => panic!("expected Unknown(IncompleteSubtree) for {rel}, got {other:?}"),
        }
        assert!(!matches!(
            entry_of(report, rel).outcome,
            PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
        ));
    }
    assert_eq!(
        entry_of(report, "orphan_left.txt").outcome,
        PairOutcome::LeftOnly { is_dir: false }
    );
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    let junction_snapshot = snapshot_row(&report.left_before, "link");
    assert!(junction_snapshot.is_dir);
    assert!(junction_snapshot.is_link);
    assert!(junction_snapshot.listing_incomplete);
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
    let _ = std::fs::remove_dir(&link_path);
}

#[cfg(windows)]
#[test]
fn directory_exclusive_file_lock_is_unreadable_partial() {
    use std::os::windows::fs::OpenOptionsExt;

    let (_dir, left, right) = prepare_pair("s1-locked", "locked.txt", b"alpha\n", b"beta\n");
    let guard = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(left.join("locked.txt"))
        .expect("open exclusive handle");
    let req = request_with(
        "s1-locked",
        &left,
        &right,
        CompareMode::Semantic,
        false,
        |_| {},
        None,
        None,
    );
    let response = compare(&req);
    drop(guard);
    assert_response_invariants(&response);
    assert_eq!(response.status, ResponseStatus::Partial);
    let report = report_of(&response);
    assert_eq!(report.state, DirectoryState::Partial);
    assert!(report.results_valid);
    assert!(
        report.read_only,
        "locked Partial report has consistent snapshots without digest proof"
    );
    assert!(report.drift.is_none());
    assert_eq!(report.adapter_calls, AdapterCalls::default());
    match &entry_of(report, "locked.txt").outcome {
        PairOutcome::Unreadable { side, reason } => {
            assert_eq!(*side, Side::Left);
            assert!(!reason.is_empty());
        }
        other => panic!("expected Unreadable for locked.txt, got {other:?}"),
    }
    let left_row = snapshot_row(&report.left_before, "locked.txt");
    assert!(left_row.content_revision.is_none());
    assert!(left_row.error.is_some());
    assert_eq!(report.left_before, report.left_after);
    assert_eq!(report.right_before, report.right_after);
}

#[test]
fn directory_template_request_fields_are_overridden_from_snapshots() {
    let (_dir, left, right) =
        prepare_pair("s1-template-override", "note.txt", b"alpha\n", b"beta\n");
    let request = CompareRequest::new(
        "tpl",
        "caller-scope",
        CompareMode::Semantic,
        SourceInput {
            locator: "caller-left".to_owned(),
            expected_revision: Some(diff_sdk::ContentRevision("blake3:deadbeef".to_owned())),
            size_bytes: Some(999),
            modified_unix_seconds: Some(1),
        },
        SourceInput {
            locator: "caller-right".to_owned(),
            expected_revision: Some(diff_sdk::ContentRevision("blake3:cafebabe".to_owned())),
            size_bytes: Some(777),
            modified_unix_seconds: Some(2),
        },
    )
    .with_text_rules(TextRules::default())
    .with_profile(ProfileRef::new("text/review", "rev-7"));
    let sdk_request = SdkRequest {
        format: None,
        request,
        input: CompareInput::LocalDirectory {
            left_root: left.to_string_lossy().into_owned(),
            right_root: right.to_string_lossy().into_owned(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    };
    let response = compare(&sdk_request);
    assert_response_invariants(&response);
    assert_eq!(response.request_id.as_deref(), Some("tpl"));
    assert_eq!(response.format.as_deref(), Some("local_directory"));
    assert_eq!(response.status, ResponseStatus::Completed);
    let report = report_of(&response);
    assert_eq!(report.state, DirectoryState::Complete);
    let pair = entry_of(report, "note.txt");
    let result = match &pair.outcome {
        PairOutcome::Compared { result, .. } => result,
        other => panic!("expected Compared for note.txt, got {other:?}"),
    };
    assert_eq!(result.request_id, "tpl:note.txt");
    assert_eq!(result.scope, "note.txt");
    assert_eq!(result.profile_id, "text/review");
    assert_eq!(result.rule_revision, "rev-7");
    assert_eq!(result.left.locator, "left/note.txt");
    assert_eq!(result.right.locator, "right/note.txt");
    let left_row = snapshot_row(&report.left_before, "note.txt");
    let right_row = snapshot_row(&report.right_before, "note.txt");
    assert_eq!(
        result
            .left
            .revision
            .as_ref()
            .map(|revision| revision.0.as_str()),
        left_row.content_revision.as_deref()
    );
    assert_eq!(
        result
            .right
            .revision
            .as_ref()
            .map(|revision| revision.0.as_str()),
        right_row.content_revision.as_deref()
    );
    assert_eq!(result.left.size_bytes, Some(left_row.size));
    assert_eq!(result.right.size_bytes, Some(right_row.size));
    assert_eq!(
        result.left.modified_unix_seconds,
        left_row.mtime_unix_seconds
    );
    assert_eq!(
        result.right.modified_unix_seconds,
        right_row.mtime_unix_seconds
    );
    assert_ne!(
        result
            .left
            .revision
            .as_ref()
            .map(|revision| revision.0.as_str()),
        Some("blake3:deadbeef")
    );
    assert_ne!(
        result
            .right
            .revision
            .as_ref()
            .map(|revision| revision.0.as_str()),
        Some("blake3:cafebabe")
    );
    assert_eq!(result.validate(), Ok(()));
}
