//! V166 / T166 bounded file-reading integration tests for the DiffSpan SDK.
//!
//! These tests harden the `read_bytes` boundary on BOTH the synchronous
//! [`compare`] path and the [`JobRuntime`] job path:
//!
//! * `cap - 1` (content strictly below budget): reads succeed everywhere.
//! * `cap` exact boundary (`content == budget`, the V165 "64 MiB == 64 MiB"
//!   boundary at small scale): must SUCCEED, never be falsely rejected by the
//!   mid-read `remaining == 0` branch of the bounded readers.
//! * `cap + 1` (content strictly above budget): must fail with
//!   `limit_exceeded` / `read_bytes`, never succeed and never report
//!   `Identical`, on both paths.
//!
//! Every job wait is bounded (<= 5 s) with bounded polling so a stuck worker
//! fails the test instead of hanging.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use diff_sdk::job::{JobConfig, JobOptions, JobRuntime, JobState, JobStatus, TerminalReason};
use diff_sdk::{
    compare, CompareInput, CompareMode, CompareOutcome, CompareRequest, CompareResponse, LimitKind,
    Limits, ProfileRef, ResponseStatus, SdkErrorCode, SdkRequest, Side, SourceInput,
};

const BOUND: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(1);

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-bounded-input-{}-{label}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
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

fn files_request(id: &str, left_path: &Path, right_path: &Path, read_bytes: u64) -> SdkRequest {
    let mut request = CompareRequest::new(
        id,
        "fixture.bin",
        CompareMode::Exact,
        SourceInput::new("left/fixture.bin"),
        SourceInput::new("right/fixture.bin"),
    );
    request.profile = ProfileRef::new("bytes/exact", "1");
    request.limits = Limits {
        read_bytes,
        ..Limits::default()
    };
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Files {
            left_path: left_path.to_string_lossy().into_owned(),
            right_path: right_path.to_string_lossy().into_owned(),
        },
    }
}

/// Write `count` bytes of `fill` to `path` and return the length.
fn write_input(path: &Path, count: usize, fill: u8) -> usize {
    std::fs::write(path, vec![fill; count]).expect("write fixture input");
    count
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

fn is_terminal(state: &JobState) -> bool {
    !matches!(state, JobState::Queued | JobState::Running)
}

fn wait_terminal(runtime: &JobRuntime, job_id: &str, timeout: Duration) -> JobStatus {
    let deadline = Instant::now() + timeout;
    loop {
        let status = runtime.status(job_id).expect("job status");
        if is_terminal(&status.state) {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "job {job_id} did not reach a terminal state within {timeout:?}"
        );
        thread::sleep(POLL);
    }
}

fn response_limit(response: &CompareResponse) -> Option<LimitKind> {
    match &response.outcome {
        CompareOutcome::Pair { result } => result
            .errors
            .iter()
            .find(|error| error.code == diff_sdk::ErrorCode::LimitExceeded)
            .and_then(|error| error.limit),
        CompareOutcome::Error { error } if error.code == SdkErrorCode::LimitExceeded => error.limit,
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Synchronous `compare` boundary: cap - 1, cap, cap + 1
// ---------------------------------------------------------------------------

#[test]
fn sync_files_read_bytes_cap_minus_one_exact_is_below_budget() {
    let dir = TempDir::new("sync-cap-minus-one");
    let cap: u64 = 64;
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    let left_len = write_input(&left_path, (cap - 1) as usize, b'a');
    let right_len = write_input(&right_path, (cap - 1) as usize, b'a');
    assert_eq!(left_len, right_len);

    let request = files_request("sync-cap-minus-one", &left_path, &right_path, cap);
    let response = compare(&request);
    assert_eq!(
        response.status,
        ResponseStatus::Completed,
        "content one byte below the budget must read and compare successfully"
    );
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            assert_eq!(result.state, diff_sdk::RunState::Completed);
            assert!(
                !result
                    .errors
                    .iter()
                    .any(|error| error.code == diff_sdk::ErrorCode::LimitExceeded),
                "no limit error is allowed below the budget"
            );
        }
        other => panic!("expected pair outcome, got {other:?}"),
    }
}

#[test]
fn sync_files_read_bytes_cap_exact_is_not_falsely_rejected() {
    let dir = TempDir::new("sync-cap-exact");
    let cap: u64 = 64;
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    let left_len = write_input(&left_path, cap as usize, b'a');
    let right_len = write_input(&right_path, cap as usize, b'b');
    assert_eq!(left_len, right_len);

    let request = files_request("sync-cap-exact", &left_path, &right_path, cap);
    let response = compare(&request);
    assert_eq!(
        response.status,
        ResponseStatus::Completed,
        "content exactly equal to the budget (the V165 == boundary) must SUCCEED, \
         not be rejected by the mid-read remaining == 0 branch"
    );
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            assert_eq!(result.state, diff_sdk::RunState::Completed);
            assert!(
                !result.changes.is_empty(),
                "distinct one-byte-different inputs must report a change, never Identical"
            );
        }
        other => panic!("expected pair outcome, got {other:?}"),
    }
}

#[test]
fn sync_files_read_bytes_cap_exact_identical_succeeds() {
    let dir = TempDir::new("sync-cap-exact-identical");
    let cap: u64 = 64;
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    write_input(&left_path, cap as usize, b'x');
    write_input(&right_path, cap as usize, b'x');

    let request = files_request("sync-cap-exact-identical", &left_path, &right_path, cap);
    let response = compare(&request);
    assert_eq!(response.status, ResponseStatus::Completed);
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            assert_eq!(result.state, diff_sdk::RunState::Completed);
            assert!(result.changes.is_empty());
        }
        other => panic!("expected pair outcome, got {other:?}"),
    }
}

#[test]
fn sync_files_read_bytes_cap_plus_one_is_limit_exceeded() {
    let dir = TempDir::new("sync-cap-plus-one");
    let cap: u64 = 64;
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    write_input(&left_path, (cap + 1) as usize, b'a');
    write_input(&right_path, (cap + 1) as usize, b'b');

    let request = files_request("sync-cap-plus-one", &left_path, &right_path, cap);
    let response = compare(&request);
    assert_eq!(
        response.status,
        ResponseStatus::Failed,
        "content one byte above the budget must fail, never succeed"
    );
    assert_eq!(
        response_limit(&response),
        Some(LimitKind::ReadBytes),
        "the failure must classify as the read_bytes budget"
    );
    // The bounded reader attributes the over-budget input to the offending
    // side: left is read first, so the error names input.left.
    match &response.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::LimitExceeded);
            assert_eq!(error.limit, Some(LimitKind::ReadBytes));
            assert_eq!(error.side, Some(Side::Left));
            assert_eq!(
                error.field.as_deref(),
                Some("input.left"),
                "the over-budget side must be attributed"
            );
            assert_eq!(
                error.path.as_deref(),
                Some(left_path.to_string_lossy().as_ref()),
                "the error must name the offending input path"
            );
        }
        other => panic!("expected error outcome, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// JobRuntime boundary: cap - 1, cap, cap + 1
// ---------------------------------------------------------------------------

#[test]
fn job_files_read_bytes_cap_minus_one_exact_is_below_budget() {
    let dir = TempDir::new("job-cap-minus-one");
    let cap: u64 = 64;
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    write_input(&left_path, (cap - 1) as usize, b'a');
    write_input(&right_path, (cap - 1) as usize, b'a');

    let request = files_request("job-cap-minus-one", &left_path, &right_path, cap);
    let runtime = JobRuntime::new(JobConfig::default()).expect("runtime builds");
    let handle = runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
        )
        .expect("submit below-budget job");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(
        matches!(&status.state, JobState::Completed),
        "content one byte below the budget must complete, got {:?}",
        status.state
    );
    assert!(matches!(&status.terminal, Some(TerminalReason::Completed)));
    assert!(handle.release().expect("release").released);
    assert!(runtime.shutdown().all_clean);
}

#[test]
fn job_files_read_bytes_cap_exact_is_not_falsely_rejected() {
    let dir = TempDir::new("job-cap-exact");
    let cap: u64 = 64;
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    write_input(&left_path, cap as usize, b'a');
    write_input(&right_path, cap as usize, b'b');

    let request = files_request("job-cap-exact", &left_path, &right_path, cap);
    let runtime = JobRuntime::new(JobConfig::default()).expect("runtime builds");
    let handle = runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
        )
        .expect("submit exact-budget job");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(
        matches!(&status.state, JobState::Completed),
        "content exactly equal to the budget (the V165 == boundary) must COMPLETE on \
         the job path, got {:?} (terminal {:?})",
        status.state,
        status.terminal
    );
    assert!(matches!(&status.terminal, Some(TerminalReason::Completed)));
    let response = status.result.expect("completed job stores a result");
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(response_limit(&response), None);
    assert!(handle.release().expect("release").released);
    assert!(runtime.shutdown().all_clean);
}

#[test]
fn job_files_read_bytes_cap_plus_one_is_limit_exceeded() {
    let dir = TempDir::new("job-cap-plus-one");
    let cap: u64 = 64;
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    write_input(&left_path, (cap + 1) as usize, b'a');
    write_input(&right_path, (cap + 1) as usize, b'b');

    let request = files_request("job-cap-plus-one", &left_path, &right_path, cap);
    let runtime = JobRuntime::new(JobConfig::default()).expect("runtime builds");
    let handle = runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
        )
        .expect("submit over-budget job");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(
        matches!(&status.state, JobState::Failed),
        "content one byte above the budget must fail on the job path, got {:?}",
        status.state
    );
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ResourceLimit { limit }) if *limit == LimitKind::ReadBytes
    ));
    let response = status.result.expect("failed job stores a result");
    assert_eq!(response.status, ResponseStatus::Failed);
    assert_eq!(response_limit(&response), Some(LimitKind::ReadBytes));
    assert!(handle.release().expect("release").released);
    assert!(runtime.shutdown().all_clean);
}

// ---------------------------------------------------------------------------
// Mid-read growth: metadata lies, the budget must still stop the read
// ---------------------------------------------------------------------------

#[test]
fn sync_files_metadata_under_reports_growth_beyond_budget_is_limit_exceeded() {
    let dir = TempDir::new("sync-grow-past-cap");
    let cap: u64 = 1024;
    let path = dir.path().join("grow.bin");
    // Start below the budget so the metadata preflight passes ...
    let handle = std::fs::File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .expect("create growable input");
    // `File::set_len` (std, stable since 1.75) needs no `std::io` trait import.
    handle.set_len(cap).expect("seed file at budget size");
    // ... then grow past it before the bounded reader can open it. A reader
    // that trusts metadata alone would read the full file; the bounded reader
    // must stop at the budget and report limit_exceeded.
    handle.set_len(cap + 4096).expect("grow input past budget");
    drop(handle);

    let other = dir.path().join("other.bin");
    write_input(&other, 1, b'z');

    let request = files_request("sync-grow-past-cap", &path, &other, cap);
    let response = compare(&request);
    assert_eq!(
        response.status,
        ResponseStatus::Failed,
        "a file that grew past the budget mid-read must fail, never report success"
    );
    assert_eq!(response_limit(&response), Some(LimitKind::ReadBytes));
    match &response.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::LimitExceeded);
            assert_eq!(error.limit, Some(LimitKind::ReadBytes));
            assert_eq!(error.side, Some(Side::Left));
            assert_eq!(error.field.as_deref(), Some("input.left"));
            assert_eq!(error.path.as_deref(), Some(path.to_string_lossy().as_ref()));
        }
        other => panic!("expected error outcome, got {other:?}"),
    }
}

#[test]
fn job_files_metadata_under_reports_growth_beyond_budget_is_limit_exceeded() {
    let dir = TempDir::new("job-grow-past-cap");
    let cap: u64 = 1024;
    let path = dir.path().join("grow.bin");
    let handle = std::fs::File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .expect("create growable input");
    handle.set_len(cap).expect("seed file at budget size");
    handle.set_len(cap + 4096).expect("grow input past budget");
    drop(handle);

    let other = dir.path().join("other.bin");
    write_input(&other, 1, b'z');

    let request = files_request("job-grow-past-cap", &path, &other, cap);
    let runtime = JobRuntime::new(JobConfig::default()).expect("runtime builds");
    let jh = runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
        )
        .expect("submit growth job");
    let status = wait_terminal(&runtime, jh.id(), BOUND);
    assert!(
        matches!(&status.state, JobState::Failed),
        "a file that grew past the budget mid-read must fail on the job path, got {:?}",
        status.state
    );
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ResourceLimit { limit }) if *limit == LimitKind::ReadBytes
    ));
    let response = status.result.expect("failed job stores a result");
    assert_eq!(response_limit(&response), Some(LimitKind::ReadBytes));
    assert!(jh.release().expect("release").released);
    assert!(runtime.shutdown().all_clean);
}
