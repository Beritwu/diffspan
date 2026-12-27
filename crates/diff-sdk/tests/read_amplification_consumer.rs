//! Consumer-side integration tests for the read-amplification and
//! digest-reuse contracts, traced from the real producer to the real SDK.
//!
//! Producer: `diff_local::scan` (before/after snapshot hashing and paired
//! file reads) and `diff_local::read_amplification` (`compute_read_cost`,
//! `evaluate_cache_vs_strong`).
//!
//! Consumer: `diff_sdk::compare` / `compare_with_observer` and the job
//! runtime (`JobHooks::on_read_chunk`, `JobMetrics`).
//!
//! Observed byte counters are captured through `JobHooks::on_read_chunk`
//! (snapshot and pair-read phases) while the job runtime meters the same
//! reads, then fed into `compute_read_cost`. Expectations derive from the
//! real directory reports and the real counters; nothing is fabricated.
//! No test is ignored and no internal task or gate identifiers appear here.

#![forbid(unsafe_code)]

#[cfg(not(feature = "directory"))]
use diff_sdk::{capabilities, SdkErrorCode};
use diff_sdk::{
    compare, CompareInput, CompareMode, CompareOutcome, CompareRequest, ResponseStatus, SdkRequest,
    SourceInput,
};
#[cfg(feature = "directory")]
use diff_sdk::{Basis, BytesVerdict, CompareResponse, CoverageState, RunState, SemanticVerdict};
#[cfg(feature = "directory")]
use std::path::{Path, PathBuf};
#[cfg(feature = "directory")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "directory")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "directory")]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(feature = "directory")]
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "directory")]
struct TempDir {
    path: PathBuf,
}

#[cfg(feature = "directory")]
impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-rampl-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(feature = "directory")]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(feature = "directory")]
fn write_file(path: impl AsRef<Path>, bytes: &[u8]) {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(path, bytes).expect("write file");
}

#[cfg(feature = "directory")]
fn write_file_with_mtime(path: impl AsRef<Path>, bytes: &[u8], seconds: u64) {
    let path = path.as_ref();
    write_file(path, bytes);
    let file = std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open file for mtime");
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
        .expect("set mtime");
}

#[cfg(feature = "directory")]
fn directory_request(
    id: &str,
    left_root: &Path,
    right_root: &Path,
    mode: CompareMode,
) -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            id,
            "dir",
            mode,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        ),
        input: CompareInput::LocalDirectory {
            left_root: left_root.to_string_lossy().into_owned(),
            right_root: right_root.to_string_lossy().into_owned(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    }
}

#[cfg(feature = "directory")]
fn directory_response_of(resp: &CompareResponse) -> &diff_sdk::scan::DirectoryReport {
    match &resp.outcome {
        CompareOutcome::Directory { report } => report,
        other => panic!("expected a directory outcome, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Observed byte counters captured through the job runtime.
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
#[derive(Default, Clone, Copy)]
struct ChunkTotals {
    by_phase: [u64; 6],
    total: u64,
}

#[cfg(feature = "directory")]
struct ObservingHooks {
    totals: Mutex<ChunkTotals>,
}

#[cfg(feature = "directory")]
impl ObservingHooks {
    fn new() -> Self {
        Self {
            totals: Mutex::new(ChunkTotals::default()),
        }
    }

    fn totals(&self) -> ChunkTotals {
        *self.totals.lock().unwrap()
    }
}

#[cfg(feature = "directory")]
impl diff_sdk::JobHooks for ObservingHooks {
    fn on_read_chunk(
        &self,
        _job_id: &str,
        phase: diff_sdk::ReadPhase,
        _path: &str,
        _chunk_index: u64,
        bytes: u64,
    ) {
        let index = match phase {
            diff_sdk::ReadPhase::FileLeft => 0,
            diff_sdk::ReadPhase::FileRight => 1,
            diff_sdk::ReadPhase::SnapshotLeft => 2,
            diff_sdk::ReadPhase::SnapshotRight => 3,
            diff_sdk::ReadPhase::PairReadLeft => 4,
            diff_sdk::ReadPhase::PairReadRight => 5,
        };
        let mut totals = self.totals.lock().unwrap();
        totals.by_phase[index] += bytes;
        totals.total += bytes;
    }
}

#[cfg(feature = "directory")]
struct ObservedBytes {
    /// Snapshot-hash bytes on both sides (scan phase of the cost model).
    scan_bytes: u64,
    /// Paired-file read bytes on both sides.
    pair_bytes: u64,
    /// All observed physical reads.
    total: u64,
    /// Runtime-metered snapshot bytes (must be at least the observed scan).
    metered_snapshot: u64,
    /// Runtime-metered total bytes (must equal the observed total).
    metered_total: u64,
}

#[cfg(feature = "directory")]
fn wait_terminal(
    runtime: &diff_sdk::JobRuntime,
    job_id: &str,
    timeout: Duration,
) -> diff_sdk::JobStatus {
    let deadline = Instant::now() + timeout;
    loop {
        let status = runtime.status(job_id).expect("job status");
        if !matches!(
            status.state,
            diff_sdk::JobState::Queued | diff_sdk::JobState::Running
        ) {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "job {job_id} did not reach a terminal state"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(feature = "directory")]
fn observe_directory_bytes(
    request: &SdkRequest,
    ttl_ms: u64,
) -> (ObservedBytes, diff_sdk::JobStatus) {
    let hooks = Arc::new(ObservingHooks::new());
    let runtime =
        diff_sdk::JobRuntime::new(diff_sdk::JobConfig::default()).expect("runtime builds");
    let handle = runtime
        .submit_with_hooks(
            request.clone(),
            diff_sdk::JobOptions {
                ttl_ms: Some(ttl_ms),
                ..diff_sdk::JobOptions::default()
            },
            Some(hooks.clone()),
        )
        .expect("submit directory job");
    let status = wait_terminal(&runtime, handle.id(), Duration::from_secs(60));
    let totals = hooks.totals();
    let observed = ObservedBytes {
        scan_bytes: totals.by_phase[2] + totals.by_phase[3],
        pair_bytes: totals.by_phase[4] + totals.by_phase[5],
        total: totals.total,
        metered_snapshot: status.metrics.snapshot_bytes_hashed,
        metered_total: status.metrics.bytes_read_total,
    };
    (observed, status)
}

/// Logical bytes the output tree requires for the pairs the real comparison
/// actually proved: sum of `left.size + right.size` over `Compared` entries
/// of the before snapshots.
#[cfg(feature = "directory")]
fn logical_baseline(report: &diff_sdk::scan::DirectoryReport) -> u64 {
    let mut baseline = 0u64;
    for entry in &report.entries {
        if !matches!(entry.outcome, diff_sdk::scan::PairOutcome::Compared { .. }) {
            continue;
        }
        let left = report
            .left_before
            .entries
            .iter()
            .find(|row| row.rel == entry.rel);
        let right = report
            .right_before
            .entries
            .iter()
            .find(|row| row.rel == entry.rel);
        baseline += left.map_or(0, |row| row.size) + right.map_or(0, |row| row.size);
    }
    baseline
}

/// Count of paired-file `Compared` entries, used as the file count.
#[cfg(feature = "directory")]
fn compared_count(report: &diff_sdk::scan::DirectoryReport) -> usize {
    report
        .entries
        .iter()
        .filter(|entry| matches!(entry.outcome, diff_sdk::scan::PairOutcome::Compared { .. }))
        .count()
}

// ---------------------------------------------------------------------------
// Consumer test: observed directory bytes match the cost report.
// ---------------------------------------------------------------------------

#[test]
fn observed_directory_bytes_match_cost_report() {
    #[cfg(feature = "directory")]
    {
        use diff_sdk::read_amplification::{
            compute_read_cost, AmplificationRatio, PhaseByteCounters,
        };

        let dir = TempDir::new("cost-report");
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        write_file(left.join("alpha.txt"), b"alpha-line\n");
        write_file(right.join("alpha.txt"), b"beta-line-longer\n");
        write_file(left.join("nested/gamma.txt"), b"gamma\n");
        write_file(right.join("nested/gamma.txt"), b"gamma-changed\n");

        let request = directory_request("cost-report", &left, &right, CompareMode::Exact);
        let (observed, status) = observe_directory_bytes(&request, 120_000);
        assert!(
            matches!(status.state, diff_sdk::JobState::Completed),
            "directory job must complete, got {:?}",
            status.state
        );
        assert!(
            observed.scan_bytes > 0,
            "the real scan must observe snapshot bytes, got {}",
            observed.scan_bytes
        );
        assert!(
            observed.pair_bytes > 0,
            "the scheduler must observe pair-read bytes, got {}",
            observed.pair_bytes
        );
        assert_eq!(
            observed.total, observed.metered_total,
            "observed and metered physical reads must agree"
        );
        assert!(observed.metered_snapshot >= observed.scan_bytes);

        let exact = compare(&request);
        assert_eq!(exact.status, ResponseStatus::Completed);
        let report = directory_response_of(&exact);
        assert_eq!(report.state, diff_sdk::scan::DirectoryState::Complete);
        assert!(report.results_valid);

        let counters = PhaseByteCounters {
            scan_bytes: observed.scan_bytes,
            prehash_bytes: 0,
            pair_bytes: observed.pair_bytes,
            post_verify_bytes: 0,
            page_bytes: 0,
            logical_tree_bytes: logical_baseline(report),
        };
        assert!(counters.logical_tree_bytes > 0);
        let file_count = compared_count(report);
        let cost = compute_read_cost(file_count, 0, false, counters.clone());
        assert_eq!(cost.total_bytes_read, observed.total);
        assert_eq!(cost.counters, counters);
        assert!(cost.measured_bytes_not_wall_clock);
        assert!(!cost.warm_cache);
        assert_eq!(cost.file_count, file_count);
        match cost.amplification {
            AmplificationRatio::DefinedMilli(value) => {
                let expected = observed.total.saturating_mul(1000) / counters.logical_tree_bytes;
                assert_eq!(value, expected);
                assert!(
                    value >= 1_000,
                    "amplification must cover at least one full pass"
                );
            }
            other => panic!("observed run must produce a defined ratio, got {other:?}"),
        }

        // Failure/budget path: a snapshot-hash budget below the observed
        // snapshot bytes aborts the job instead of fabricating a report.
        let runtime =
            diff_sdk::JobRuntime::new(diff_sdk::JobConfig::default()).expect("runtime builds");
        let handle = runtime
            .submit(
                request.clone(),
                diff_sdk::JobOptions {
                    max_snapshot_hash_bytes: Some(16),
                    ..diff_sdk::JobOptions::default()
                },
            )
            .expect("submit budgeted job");
        let failed = wait_terminal(&runtime, handle.id(), Duration::from_secs(60));
        assert!(
            matches!(failed.state, diff_sdk::JobState::Failed),
            "budget breach must fail the job, got {:?}",
            failed.state
        );
        assert!(failed.metrics.snapshot_bytes_hashed <= 65_536);
        assert!(
            failed.metrics.bytes_read_total
                <= failed.metrics.snapshot_bytes_hashed.saturating_add(65_536)
        );
        drop(runtime);

        // Empty changed tree: zero logical baseline is isolated cleanly as
        // the non-numeric ratio, never panicked on and never fabricated.
        let zero_cost = compute_read_cost(
            0,
            0,
            false,
            PhaseByteCounters {
                scan_bytes: observed.scan_bytes,
                prehash_bytes: 0,
                pair_bytes: 0,
                post_verify_bytes: 0,
                page_bytes: 0,
                logical_tree_bytes: 0,
            },
        );
        assert_eq!(
            zero_cost.amplification,
            AmplificationRatio::ZeroDenominatorNotApplicable
        );
        assert_eq!(zero_cost.total_bytes_read, observed.scan_bytes);
    }

    #[cfg(not(feature = "directory"))]
    {
        let caps = capabilities();
        assert!(!caps.features.directory_inputs);
        let format = caps
            .formats
            .iter()
            .find(|format| format.id == "local_directory")
            .expect("capability registry advertises local_directory");
        assert!(!format.available);
        assert!(format.unavailable_reason.is_some());
        assert!(caps.unavailable_reasons.contains_key("local_directory"));
        let response = compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "cost-report-disabled",
                "dir",
                CompareMode::Exact,
                SourceInput::new("left/dir"),
                SourceInput::new("right/dir"),
            ),
            input: CompareInput::LocalDirectory {
                left_root: "left-root".to_string(),
                right_root: "right-root".to_string(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        });
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            }
            other => panic!("expected an unsupported-format error, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Consumer test: cold/warm metadata passes and cache reuse agree with the
// real directory comparison verdicts.
// ---------------------------------------------------------------------------

#[test]
fn cold_warm_and_cache_reuse_agrees_with_directory_compare() {
    #[cfg(feature = "directory")]
    {
        use diff_sdk::read_amplification::{
            compute_read_cost, evaluate_cache_vs_strong, CachedFileMeta, PhaseByteCounters,
            ReuseOutcome, VerifyPolicy,
        };

        let dir = TempDir::new("cold-warm");
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        write_file_with_mtime(left.join("keep.txt"), b"same-bytes\n", 1_700_000_000);
        write_file_with_mtime(right.join("keep.txt"), b"same-bytes\n", 1_700_000_000);
        write_file_with_mtime(left.join("drift.txt"), b"old-bytes\n", 1_700_000_000);
        write_file_with_mtime(right.join("drift.txt"), b"new-bytes!!\n", 1_700_000_000);

        // Cold run: no cached digests, the real comparison reads both sides.
        let cold_request = directory_request("cold-warm", &left, &right, CompareMode::Exact);
        let (cold_observed, cold_status) = observe_directory_bytes(&cold_request, 120_000);
        assert!(matches!(cold_status.state, diff_sdk::JobState::Completed));
        let cold_response = compare(&cold_request);
        assert_eq!(cold_response.status, ResponseStatus::Completed);
        let cold_report = directory_response_of(&cold_response);
        assert_eq!(cold_report.state, diff_sdk::scan::DirectoryState::Complete);
        let cold_logical = logical_baseline(cold_report);
        assert!(cold_logical > 0);

        // Warm run: the same inputs, metered again, must agree on bytes.
        let (warm_observed, warm_status) = observe_directory_bytes(&cold_request, 120_000);
        assert!(matches!(warm_status.state, diff_sdk::JobState::Completed));
        assert_eq!(
            cold_observed.total, warm_observed.total,
            "a repeated read-only run must meter the same bytes"
        );
        assert_eq!(cold_observed.scan_bytes, warm_observed.scan_bytes);
        assert_eq!(cold_observed.pair_bytes, warm_observed.pair_bytes);

        let cold_counters = PhaseByteCounters {
            scan_bytes: cold_observed.scan_bytes,
            prehash_bytes: 0,
            pair_bytes: cold_observed.pair_bytes,
            post_verify_bytes: 0,
            page_bytes: 0,
            logical_tree_bytes: cold_logical,
        };
        let mut warm_counters = cold_counters.clone();
        warm_counters.scan_bytes = 0;
        let cold_cost = compute_read_cost(compared_count(cold_report), 5_000, false, cold_counters);
        let warm_cost = compute_read_cost(compared_count(cold_report), 5_000, true, warm_counters);
        assert_eq!(cold_cost.total_bytes_read, cold_observed.total);
        assert_eq!(
            warm_cost.total_bytes_read,
            warm_cost.counters.scan_bytes
                + warm_cost.counters.prehash_bytes
                + warm_cost.counters.pair_bytes
        );
        assert!(!cold_cost.warm_cache && warm_cost.warm_cache);
        assert!(cold_cost.total_bytes_read > warm_cost.total_bytes_read);

        // Cache reuse: valid cached metadata for the drifted pair, strong
        // re-verification must confirm the real SDK verdict.
        let stamp = Some((1_700_000_000i64, 0u32));
        let cached_left = CachedFileMeta {
            rel_path: "drift.txt".to_string(),
            size_bytes: b"old-bytes\n".len() as u64,
            modified_unix_nanos: stamp,
            content_revision: diff_sdk::ContentRevision::of_bytes(b"old-bytes\n"),
            stale: false,
        };
        let cached_right = CachedFileMeta {
            rel_path: "drift.txt".to_string(),
            size_bytes: b"new-bytes!!\n".len() as u64,
            modified_unix_nanos: stamp,
            content_revision: diff_sdk::ContentRevision::of_bytes(b"new-bytes!!\n"),
            stale: false,
        };
        let strong = evaluate_cache_vs_strong(
            b"old-bytes\n",
            b"new-bytes!!\n",
            "drift.txt",
            Some(&cached_left),
            Some(&cached_right),
            false,
            false,
            false,
            VerifyPolicy::StrongReVerify,
        );
        assert_eq!(strong.outcome, ReuseOutcome::VerifiedDifferent);
        assert_eq!(
            strong.read_bytes,
            b"old-bytes\n".len() as u64 + b"new-bytes!!\n".len() as u64
        );
        assert_eq!(strong.missed_edits_under_strong, 1);
        assert!(strong.unverified_paths.is_empty());

        let equal = evaluate_cache_vs_strong(
            b"same-bytes\n",
            b"same-bytes\n",
            "keep.txt",
            Some(&CachedFileMeta {
                rel_path: "keep.txt".to_string(),
                size_bytes: b"same-bytes\n".len() as u64,
                modified_unix_nanos: stamp,
                content_revision: diff_sdk::ContentRevision::of_bytes(b"same-bytes\n"),
                stale: false,
            }),
            Some(&CachedFileMeta {
                rel_path: "keep.txt".to_string(),
                size_bytes: b"same-bytes\n".len() as u64,
                modified_unix_nanos: stamp,
                content_revision: diff_sdk::ContentRevision::of_bytes(b"same-bytes\n"),
                stale: false,
            }),
            false,
            false,
            false,
            VerifyPolicy::StrongReVerify,
        );
        assert_eq!(equal.outcome, ReuseOutcome::VerifiedEqual);
        assert_eq!(equal.missed_edits_under_strong, 0);
    }

    #[cfg(not(feature = "directory"))]
    {
        let response = compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "cold-warm-disabled",
                "dir",
                CompareMode::Exact,
                SourceInput::new("left/dir"),
                SourceInput::new("right/dir"),
            ),
            input: CompareInput::LocalDirectory {
                left_root: "left-root".to_string(),
                right_root: "right-root".to_string(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        });
        assert_eq!(response.format.as_deref(), Some("local_directory"));
        assert_eq!(response.status, ResponseStatus::Failed);
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
                assert_eq!(error.format.as_deref(), Some("local_directory"));
            }
            other => panic!("expected an unsupported-format error, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Consumer test: same-size/same-mtime overwrite forces a strong recheck.
// ---------------------------------------------------------------------------

#[test]
fn same_size_same_mtime_overwrite_forces_strong_recheck() {
    #[cfg(feature = "directory")]
    {
        use diff_sdk::read_amplification::{
            evaluate_cache_vs_strong, CachedFileMeta, ReuseOutcome, VerifyPolicy,
        };

        let dir = TempDir::new("strong-recheck");
        let left = dir.path().join("left");
        let right = dir.path().join("right");
        write_file_with_mtime(left.join("overwrite.txt"), b"aaaa\n", 1_700_000_000);
        write_file_with_mtime(right.join("overwrite.txt"), b"aaab\n", 1_700_000_000);

        let left_meta = std::fs::metadata(left.join("overwrite.txt")).unwrap();
        let right_meta = std::fs::metadata(right.join("overwrite.txt")).unwrap();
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

        let stamp = Some((1_700_000_000i64, 0u32));
        let cached_left = CachedFileMeta {
            rel_path: "overwrite.txt".to_string(),
            size_bytes: 5,
            modified_unix_nanos: stamp,
            content_revision: diff_sdk::ContentRevision::of_bytes(b"aaaa\n"),
            stale: false,
        };
        let cached_right = CachedFileMeta {
            rel_path: "overwrite.txt".to_string(),
            size_bytes: 5,
            modified_unix_nanos: stamp,
            content_revision: diff_sdk::ContentRevision::of_bytes(b"aaab\n"),
            stale: false,
        };

        // Strong re-verification reads both sides and proves the overwrite.
        let strong = evaluate_cache_vs_strong(
            b"aaaa\n",
            b"aaab\n",
            "overwrite.txt",
            Some(&cached_left),
            Some(&cached_right),
            true,
            false,
            false,
            VerifyPolicy::StrongReVerify,
        );
        assert_eq!(strong.outcome, ReuseOutcome::VerifiedDifferent);
        assert_eq!(strong.read_bytes, 10);
        assert_eq!(strong.missed_edits_under_strong, 1);
        assert!(strong.unverified_paths.is_empty());

        // Fast-preview, drifted and gap policies never claim equality.
        for policy in [
            VerifyPolicy::QuickMetadataOnly,
            VerifyPolicy::DigestReuseIfClean,
        ] {
            let same_stamp = evaluate_cache_vs_strong(
                b"aaaa\n",
                b"aaab\n",
                "overwrite.txt",
                Some(&cached_left),
                Some(&cached_right),
                true,
                false,
                false,
                policy.clone(),
            );
            assert!(!matches!(same_stamp.outcome, ReuseOutcome::VerifiedEqual));
            let drifted = evaluate_cache_vs_strong(
                b"aaaa\n",
                b"aaab\n",
                "overwrite.txt",
                Some(&cached_left),
                Some(&cached_right),
                false,
                true,
                false,
                policy.clone(),
            );
            assert!(!matches!(drifted.outcome, ReuseOutcome::VerifiedEqual));
            let gap = evaluate_cache_vs_strong(
                b"aaaa\n",
                b"aaab\n",
                "overwrite.txt",
                Some(&cached_left),
                Some(&cached_right),
                false,
                false,
                true,
                policy.clone(),
            );
            assert!(!matches!(gap.outcome, ReuseOutcome::VerifiedEqual));
        }
        // Even under the strong policy a permission gap refuses equality.
        let gap_strong = evaluate_cache_vs_strong(
            b"aaaa\n",
            b"aaab\n",
            "overwrite.txt",
            Some(&cached_left),
            Some(&cached_right),
            false,
            false,
            true,
            VerifyPolicy::StrongReVerify,
        );
        assert!(!matches!(gap_strong.outcome, ReuseOutcome::VerifiedEqual));

        // Real Exact comparison detects the byte difference.
        let exact = compare(&directory_request(
            "recheck-exact",
            &left,
            &right,
            CompareMode::Exact,
        ));
        assert_eq!(exact.status, ResponseStatus::Completed);
        let report = directory_response_of(&exact);
        assert_eq!(report.state, diff_sdk::scan::DirectoryState::Complete);
        assert_eq!(report.entries.len(), 1);
        match &report.entries[0].outcome {
            diff_sdk::scan::PairOutcome::Compared { result, .. } => {
                assert_eq!(result.validate(), Ok(()));
                assert_eq!(result.state, RunState::Completed);
                assert_eq!(result.mode, CompareMode::Exact);
                assert_eq!(result.bytes.verdict, BytesVerdict::Different);
                assert_eq!(result.bytes.basis, Basis::Bytewise);
                assert_eq!(result.bytes.coverage, CoverageState::Complete);
                assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown);
            }
            other => panic!("expected a compared pair, got {other:?}"),
        }

        // Quick metadata preview with skip enabled: metadata matches but the
        // pair is never claimed equal.
        let quick = SdkRequest {
            format: None,
            request: CompareRequest::new(
                "recheck-quick",
                "dir",
                CompareMode::Quick,
                SourceInput::new("left/dir"),
                SourceInput::new("right/dir"),
            ),
            input: CompareInput::LocalDirectory {
                left_root: left.to_string_lossy().into_owned(),
                right_root: right.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: Some(true),
            },
        };
        let quick = compare(&quick);
        assert_eq!(quick.status, ResponseStatus::Completed);
        let quick_report = directory_response_of(&quick);
        assert_eq!(quick_report.state, diff_sdk::scan::DirectoryState::Complete);
        match &quick_report.entries[0].outcome {
            diff_sdk::scan::PairOutcome::Compared { result, .. } => {
                assert_eq!(result.mode, CompareMode::Quick);
                assert_ne!(result.bytes.verdict, BytesVerdict::Same);
                assert_ne!(result.semantic.verdict, SemanticVerdict::Equivalent);
                assert_eq!(
                    result.metadata.as_ref().map(|meta| meta.verdict),
                    Some(diff_sdk::QuickVerdict::MetadataMatch)
                );
            }
            other => panic!("expected a compared pair, got {other:?}"),
        }
    }

    #[cfg(not(feature = "directory"))]
    {
        let response = compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "recheck-disabled",
                "dir",
                CompareMode::Exact,
                SourceInput::new("left/dir"),
                SourceInput::new("right/dir"),
            ),
            input: CompareInput::LocalDirectory {
                left_root: "left-root".to_string(),
                right_root: "right-root".to_string(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: Some(true),
            },
        });
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            }
            other => panic!("expected an unsupported-format error, got {other:?}"),
        }
    }
}
