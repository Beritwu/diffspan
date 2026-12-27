//! V12 / T12 budget and cancellation integration tests for the DiffSpan G2.2
//! job runtime (frozen contract section 5).
//!
//! Every wait is bounded (<= 5 s) using `Condvar::wait_timeout` or bounded
//! polling loops so a stuck worker fails the test instead of hanging.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use diff_sdk::job::{
    CancelOutcome, DeliveryState, JobClock, JobConfig, JobHandle, JobHooks, JobOptions, JobPhase,
    JobRuntime, JobState, JobStatus, ManualClock, ReadPhase, ReleaseReceipt, RuntimeSnapshot,
    ShutdownReport, StreamEvent, StreamOptions, StreamRecvError, TerminalReason,
};
use diff_sdk::page::{ConsumptionState, PageLimit, PageRequest, PageResponse};
use diff_sdk::{
    compare, ByteInput, CompareInput, CompareMode, CompareOutcome, CompareRequest, CompareResponse,
    ContentRevision, CsvRules, ErrorCode, LimitKind, Limits, ProfileRef, ResponseStatus, SdkError,
    SdkErrorCode, SdkRequest, Side, SourceInput, TextRules,
};

const CLOCK_START: u64 = 1_700_000_000_000;
const BOUND: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(1);

trait ResultSdkErrExt<T> {
    fn expect_err_no_debug(self, context: &str) -> SdkError;
}

impl<T> ResultSdkErrExt<T> for Result<T, SdkError> {
    fn expect_err_no_debug(self, context: &str) -> SdkError {
        match self {
            Ok(_) => panic!("{context}: expected error but operation succeeded"),
            Err(error) => error,
        }
    }
}

trait StreamRecvExt {
    fn expect_event(self, context: &str) -> StreamEvent;
}

impl StreamRecvExt for Result<StreamEvent, StreamRecvError> {
    fn expect_event(self, context: &str) -> StreamEvent {
        match self {
            Ok(event) => event,
            Err(_) => panic!("{context}: stream receive failed or closed before event"),
        }
    }
}

// ---------------------------------------------------------------------------
// Fixtures and request builders
// ---------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("diff-sdk-budgets-{}-{label}", std::process::id()));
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

fn csv_rules() -> CsvRules {
    CsvRules {
        key: "id".to_owned(),
        column: "score".to_owned(),
        absolute_tolerance: Some("0.05".to_owned()),
        ..CsvRules::default()
    }
}

fn csv_37_inputs() -> (String, String) {
    let mut left = String::from("id,score\n");
    let mut right = String::from("id,score\n");
    for index in 0..37 {
        left.push_str(&format!("k{index:02},0.00\n"));
        right.push_str(&format!("k{index:02},1.00\n"));
    }
    (left, right)
}

fn csv_37_request_scope(id: &str, scope: &str) -> SdkRequest {
    let (left, right) = csv_37_inputs();
    let mut request = CompareRequest::new(
        id,
        scope,
        CompareMode::Semantic,
        SourceInput::new(format!("left/{scope}")),
        SourceInput::new(format!("right/{scope}")),
    )
    .with_csv_rules(csv_rules());
    request.profile = ProfileRef::new("csv-score", "1");
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(&left),
            right: ByteInput::utf8(&right),
        },
    }
}

fn csv_37_request(id: &str) -> SdkRequest {
    csv_37_request_scope(id, "fixture.csv")
}

fn inline_request(id: &str, scope: &str, mode: CompareMode, left: &str, right: &str) -> SdkRequest {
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
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

fn tiny_request(id: &str) -> SdkRequest {
    inline_request(id, "tiny.txt", CompareMode::Exact, "alpha\n", "beta\n")
}

fn semantic_text_request(id: &str, scope: &str, left: &str, right: &str) -> SdkRequest {
    let mut request = CompareRequest::new(
        id,
        scope,
        CompareMode::Semantic,
        SourceInput::new(format!("left/{scope}")),
        SourceInput::new(format!("right/{scope}")),
    )
    .with_text_rules(TextRules::default());
    request.profile = ProfileRef::new("text/review", "1");
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

fn files_request(id: &str, left_path: &Path, right_path: &Path) -> SdkRequest {
    let mut request = CompareRequest::new(
        id,
        "fixture.bin",
        CompareMode::Exact,
        SourceInput::new("left/fixture.bin"),
        SourceInput::new("right/fixture.bin"),
    );
    request.profile = ProfileRef::new("bytes/exact", "1");
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Files {
            left_path: left_path.to_string_lossy().into_owned(),
            right_path: right_path.to_string_lossy().into_owned(),
        },
    }
}

fn large_text_pair(lines: usize) -> (String, String) {
    let mut left = String::with_capacity(lines * 40);
    let mut right = String::with_capacity(lines * 40);
    for index in 0..lines {
        left.push_str(&format!("line-{index:05}-aaaaaaaaaaaaaaaaaaaa\n"));
        right.push_str(&format!("line-{index:05}-bbbbbbbbbbbbbbbbbbbb\n"));
    }
    (left, right)
}

#[cfg(feature = "directory")]
fn directory_request(id: &str, left: &Path, right: &Path) -> SdkRequest {
    let mut request = CompareRequest::new(
        id,
        "dir",
        CompareMode::Exact,
        SourceInput::new("left/dir"),
        SourceInput::new("right/dir"),
    );
    request.profile = ProfileRef::new("bytes/exact", "1");
    SdkRequest {
        format: None,
        request,
        input: CompareInput::LocalDirectory {
            left_root: left.to_string_lossy().into_owned(),
            right_root: right.to_string_lossy().into_owned(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    }
}

fn page_request(job_id: &str, limit: Option<PageLimit>) -> PageRequest {
    PageRequest {
        job_id: job_id.to_string(),
        cursor: None,
        limit,
        wait_ms: 0,
    }
}

fn default_page_limit() -> PageLimit {
    PageLimit {
        max_items: 64,
        max_bytes: 1_048_576,
    }
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

fn pair_result(response: &CompareResponse) -> &diff_sdk::CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        _ => panic!("expected pair outcome"),
    }
}

fn response_limit(response: &CompareResponse) -> Option<LimitKind> {
    match &response.outcome {
        CompareOutcome::Pair { result } => result
            .errors
            .iter()
            .find(|error| error.code == ErrorCode::LimitExceeded)
            .and_then(|error| error.limit),
        CompareOutcome::Error { error } if error.code == SdkErrorCode::LimitExceeded => error.limit,
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { .. } => None,
        CompareOutcome::Error { .. } => None,
        _ => None,
    }
}

fn response_error_field(response: &CompareResponse) -> Option<&str> {
    match &response.outcome {
        CompareOutcome::Error { error } => error.field.as_deref(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Runtime helpers
// ---------------------------------------------------------------------------

fn runtime_with(config: JobConfig) -> (JobRuntime, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(CLOCK_START));
    let clock_dyn: Arc<dyn JobClock> = clock.clone();
    let runtime = JobRuntime::with_clock(config, clock_dyn).expect("runtime builds");
    (runtime, clock)
}

fn runtime_default() -> (JobRuntime, Arc<ManualClock>) {
    runtime_with(JobConfig::default())
}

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

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut condition: F) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(POLL);
    }
}

// ---------------------------------------------------------------------------
// Deterministic blocking hooks with bounded waits
// ---------------------------------------------------------------------------

fn job_phase_tag(phase: &JobPhase) -> u8 {
    match phase {
        JobPhase::Queued => 0,
        JobPhase::Running => 1,
        JobPhase::Reading => 2,
        JobPhase::Comparing => 3,
        JobPhase::DirectoryScanning => 4,
        JobPhase::SnapshotHashing => 5,
        JobPhase::Streaming => 6,
        JobPhase::Cancelled => 7,
        JobPhase::Completed => 8,
        JobPhase::Released => 9,
    }
}

fn job_phase_name(tag: u8) -> &'static str {
    match tag {
        0 => "queued",
        1 => "running",
        2 => "reading",
        3 => "comparing",
        4 => "directory_scanning",
        5 => "snapshot_hashing",
        6 => "streaming",
        7 => "cancelled",
        8 => "completed",
        _ => "released",
    }
}

fn read_phase_tag(phase: &ReadPhase) -> u8 {
    match phase {
        ReadPhase::FileLeft => 0,
        ReadPhase::FileRight => 1,
        ReadPhase::SnapshotLeft => 2,
        ReadPhase::SnapshotRight => 3,
        ReadPhase::PairReadLeft => 4,
        ReadPhase::PairReadRight => 5,
    }
}

fn read_phase_name(tag: u8) -> &'static str {
    match tag {
        0 => "file_left",
        1 => "file_right",
        2 => "snapshot_left",
        3 => "snapshot_right",
        4 => "pair_read_left",
        _ => "pair_read_right",
    }
}

struct Gate {
    entered: Mutex<bool>,
    entered_cv: Condvar,
    released: Mutex<bool>,
    released_cv: Condvar,
    limit: Duration,
    entered_count: AtomicU64,
}

impl Gate {
    fn new(limit: Duration) -> Self {
        Self {
            entered: Mutex::new(false),
            entered_cv: Condvar::new(),
            released: Mutex::new(false),
            released_cv: Condvar::new(),
            limit,
            entered_count: AtomicU64::new(0),
        }
    }

    fn block(&self) {
        self.entered_count.fetch_add(1, Ordering::SeqCst);
        {
            let mut entered = self.entered.lock().expect("entered lock");
            *entered = true;
            self.entered_cv.notify_all();
        }
        let deadline = Instant::now() + self.limit;
        let mut released = self.released.lock().expect("released lock");
        while !*released {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .released_cv
                .wait_timeout(released, deadline - now)
                .expect("released wait");
            released = guard;
        }
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut entered = self.entered.lock().expect("entered lock");
        while !*entered {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .entered_cv
                .wait_timeout(entered, deadline - now)
                .expect("entered wait");
            entered = guard;
        }
        true
    }

    fn release(&self) {
        let mut released = self.released.lock().expect("released lock");
        *released = true;
        self.released_cv.notify_all();
    }

    fn entered_count(&self) -> u64 {
        self.entered_count.load(Ordering::SeqCst)
    }
}

struct PhaseGateHook {
    target: u8,
    gate: Gate,
    seen: Mutex<Vec<u8>>,
}

impl PhaseGateHook {
    fn new(target: JobPhase, limit: Duration) -> Self {
        Self {
            target: job_phase_tag(&target),
            gate: Gate::new(limit),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn gate(&self) -> &Gate {
        &self.gate
    }

    fn seen_phases(&self) -> Vec<&'static str> {
        self.seen
            .lock()
            .expect("seen lock")
            .iter()
            .map(|tag| job_phase_name(*tag))
            .collect()
    }
}

impl JobHooks for PhaseGateHook {
    fn on_phase(&self, _job_id: &str, phase: JobPhase) {
        let tag = job_phase_tag(&phase);
        self.seen.lock().expect("seen lock").push(tag);
        if tag == self.target {
            self.gate.block();
        }
    }
}

#[derive(Clone)]
struct ChunkRecord {
    phase: &'static str,
    path: String,
    chunk_index: u64,
    bytes: u64,
}

struct ChunkGateHook {
    target: u8,
    gate: Gate,
    records: Mutex<Vec<ChunkRecord>>,
}

impl ChunkGateHook {
    fn new(target: ReadPhase, limit: Duration) -> Self {
        Self {
            target: read_phase_tag(&target),
            gate: Gate::new(limit),
            records: Mutex::new(Vec::new()),
        }
    }

    fn gate(&self) -> &Gate {
        &self.gate
    }

    fn records(&self) -> Vec<ChunkRecord> {
        self.records.lock().expect("records lock").clone()
    }
}

impl JobHooks for ChunkGateHook {
    fn on_read_chunk(
        &self,
        _job_id: &str,
        phase: ReadPhase,
        path: &str,
        chunk_index: u64,
        bytes: u64,
    ) {
        let tag = read_phase_tag(&phase);
        self.records
            .lock()
            .expect("records lock")
            .push(ChunkRecord {
                phase: read_phase_name(tag),
                path: path.to_string(),
                chunk_index,
                bytes,
            });
        if tag == self.target {
            self.gate.block();
        }
    }
}

struct PanicOnPhaseHook {
    target: u8,
    seen: Mutex<Vec<u8>>,
}

impl PanicOnPhaseHook {
    fn new(target: JobPhase) -> Self {
        Self {
            target: job_phase_tag(&target),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn seen_phases(&self) -> Vec<&'static str> {
        self.seen
            .lock()
            .expect("seen lock")
            .iter()
            .map(|tag| job_phase_name(*tag))
            .collect()
    }
}

impl JobHooks for PanicOnPhaseHook {
    fn on_phase(&self, _job_id: &str, phase: JobPhase) {
        let tag = job_phase_tag(&phase);
        self.seen.lock().expect("seen lock").push(tag);
        if tag == self.target {
            panic!("injected hook panic at {} phase", job_phase_name(tag));
        }
    }
}

/// Holds each worker at the `Running` phase until both workers have entered,
/// so two jobs are guaranteed to be admitted concurrently before either
/// finishes. Every wait is bounded by `limit`.
struct DoubleRunningGateHook {
    entered: Mutex<usize>,
    entered_cv: Condvar,
    limit: Duration,
}

impl DoubleRunningGateHook {
    fn new(limit: Duration) -> Self {
        Self {
            entered: Mutex::new(0),
            entered_cv: Condvar::new(),
            limit,
        }
    }

    fn entered_count(&self) -> usize {
        *self.entered.lock().expect("entered lock")
    }
}

impl JobHooks for DoubleRunningGateHook {
    fn on_phase(&self, _job_id: &str, phase: JobPhase) {
        if !matches!(phase, JobPhase::Running) {
            return;
        }
        let mut entered = self.entered.lock().expect("entered lock");
        *entered += 1;
        self.entered_cv.notify_all();
        let deadline = Instant::now() + self.limit;
        while *entered < 2 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .entered_cv
                .wait_timeout(entered, deadline - now)
                .expect("entered wait");
            entered = guard;
        }
    }
}

// ---------------------------------------------------------------------------
// V12: fixture baseline
// ---------------------------------------------------------------------------

#[test]
fn fixture_csv_37_and_basic_job_lifecycle() {
    let request = csv_37_request("baseline");
    let direct = compare(&request);
    let result = pair_result(&direct);
    assert_eq!(direct.status, ResponseStatus::Completed);
    assert_eq!(result.changes.len(), 37);
    assert_eq!(result.total_changes, Some(37));
    assert!(!result.changes_truncated);

    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(request, JobOptions::default())
        .expect("submit baseline");
    assert_eq!(handle.id(), "job-1");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert!(matches!(&status.terminal, Some(TerminalReason::Completed)));
    assert_eq!(status.total_changes, Some(37));
    assert_eq!(status.available_changes, 37);
    assert!(!status.changes_truncated);
    assert!(status.result_available);
    assert!(status.metrics.retained_bytes > 0);
    match &status.result {
        Some(response) => match &response.outcome {
            CompareOutcome::Pair { result } => {
                assert!(result.changes.is_empty());
                assert_eq!(result.total_changes, Some(37));
                assert!(!result.changes_truncated);
            }
            _ => panic!("expected pair summary"),
        },
        None => panic!("expected stored summary result"),
    }

    let page = handle
        .next_page(&page_request(handle.id(), None))
        .expect("page");
    assert_eq!(page.page.items.len(), 37);
    assert_eq!(page.total_changes, Some(37));
    assert_eq!(page.available_changes, 37);
    assert!(!page.page.has_more);
    assert_eq!(page.page.order_version, diff_sdk::page::PAGE_ORDER_VERSION);
    assert!(page.read_only && !page.applicable);

    let receipt = handle.release().expect("release");
    assert!(receipt.released);
    assert!(matches!(&receipt.previous_state, JobState::Completed));
    assert!(matches!(&receipt.terminal, Some(TerminalReason::Completed)));
    assert!(receipt.freed_bytes > 0);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.live_workers, 1);
    assert_eq!(snapshot.spawned_workers, 1);
    assert_eq!(snapshot.joined_workers, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

// ---------------------------------------------------------------------------
// Zero budgets (verified with direct compare + job runtime)
// ---------------------------------------------------------------------------

#[test]
fn zero_budget_time_ms() {
    let mut request = inline_request(
        "zero-time",
        "zero-time.txt",
        CompareMode::Exact,
        "alpha\n",
        "beta\n",
    );
    request.request.limits.time_ms = 0;
    let direct = compare(&request);
    assert_eq!(direct.status, ResponseStatus::Failed);
    assert_eq!(response_limit(&direct), Some(LimitKind::Time));
    assert!(pair_result(&direct).errors.iter().any(
        |error| error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::Time)
    ));

    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::TimedOut));
    assert!(matches!(&status.compute_state, JobState::TimedOut));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::TimeBudgetExhausted)
    ));
    assert_eq!(
        status.result.as_ref().map(|response| response.status),
        Some(ResponseStatus::Failed)
    );
    assert_eq!(
        status.result.as_ref().and_then(response_limit),
        Some(LimitKind::Time)
    );
    let error = runtime
        .next_page(&page_request(handle.id(), None))
        .expect_err_no_debug("timed out jobs cannot be paged");
    assert_eq!(error.code, SdkErrorCode::JobCancelled);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    assert!(handle.release().expect("release").released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn zero_budget_read_bytes() {
    let mut request = inline_request(
        "zero-read",
        "zero-read.txt",
        CompareMode::Exact,
        "alpha\n",
        "beta\n",
    );
    request.request.limits = Limits {
        read_bytes: 0,
        ..Limits::default()
    };
    let direct = compare(&request);
    assert_eq!(direct.status, ResponseStatus::Failed);
    assert_eq!(response_limit(&direct), Some(LimitKind::ReadBytes));

    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(request, JobOptions::default())
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Failed));
    assert!(matches!(&status.compute_state, JobState::Failed));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ResourceLimit { limit }) if *limit == LimitKind::ReadBytes
    ));
    assert_eq!(
        status.result.as_ref().map(|response| response.status),
        Some(ResponseStatus::Failed)
    );
    assert_eq!(
        status.result.as_ref().and_then(response_limit),
        Some(LimitKind::ReadBytes)
    );
    let page = runtime
        .next_page(&page_request(handle.id(), None))
        .expect("failed terminal yields empty page");
    assert_eq!(page.status, ResponseStatus::Failed);
    assert!(page.page.items.is_empty());
    assert!(!page.page.has_more);
    assert_eq!(page.available_changes, 0);
    assert!(handle.release().expect("release").released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn zero_budget_decode_item_bytes() {
    let mut request = semantic_text_request("zero-decode", "decode.txt", "abcdef\n", "abcdeg\n");
    request.request.limits = Limits {
        decode_item_bytes: 0,
        ..Limits::default()
    };
    let direct = compare(&request);
    assert_eq!(direct.status, ResponseStatus::Failed);
    assert_eq!(response_limit(&direct), Some(LimitKind::DecodeItemBytes));

    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(request, JobOptions::default())
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Failed));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ResourceLimit { limit }) if *limit == LimitKind::DecodeItemBytes
    ));
    assert_eq!(
        status.result.as_ref().and_then(response_limit),
        Some(LimitKind::DecodeItemBytes)
    );
    let page = runtime
        .next_page(&page_request(handle.id(), None))
        .expect("failed terminal yields empty page");
    assert_eq!(page.status, ResponseStatus::Failed);
    assert!(page.page.items.is_empty());
    assert!(!page.page.has_more);
    assert!(handle.release().expect("release").released);
    let report = runtime.shutdown();
    assert!(report.all_clean);
}

#[test]
fn zero_budget_max_changes() {
    let mut request = csv_37_request("zero-max-changes");
    request.request.limits = Limits {
        max_changes: 0,
        ..Limits::default()
    };
    let direct = compare(&request);
    assert_eq!(direct.status, ResponseStatus::Completed);
    let result = pair_result(&direct);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(37));
    assert!(result.changes_truncated);
    assert!(result.has_more);
    assert_eq!(result.limits_applied.max_changes, 0);

    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(request, JobOptions::default())
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert!(matches!(&status.terminal, Some(TerminalReason::Completed)));
    assert_eq!(status.total_changes, Some(37));
    assert_eq!(status.available_changes, 0);
    assert!(status.changes_truncated);
    assert!(status.result_available);
    match &status.result {
        Some(response) => match &response.outcome {
            CompareOutcome::Pair { result } => {
                assert!(result.changes.is_empty());
                assert_eq!(result.total_changes, Some(37));
                assert!(result.changes_truncated);
                assert_eq!(result.limits_applied.max_changes, 0);
            }
            _ => panic!("expected pair summary"),
        },
        None => panic!("expected summary"),
    }
    let page = runtime
        .next_page(&page_request(handle.id(), None))
        .expect("page");
    assert_eq!(page.status, ResponseStatus::Completed);
    assert!(page.page.items.is_empty());
    assert_eq!(page.total_changes, Some(37));
    assert_eq!(page.available_changes, 0);
    assert!(page.changes_truncated);
    assert!(!page.page.has_more);
    assert!(handle.release().expect("release").released);
    let report = runtime.shutdown();
    assert!(report.all_clean);
}

#[test]
fn zero_budget_return_bytes() {
    let mut request = csv_37_request("zero-return");
    request.request.limits = Limits {
        return_bytes: 0,
        ..Limits::default()
    };
    let direct = compare(&request);
    assert_eq!(direct.status, ResponseStatus::Completed);
    let result = pair_result(&direct);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(37));
    assert!(result.changes_truncated);
    assert_eq!(result.limits_applied.return_bytes, 0);

    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(request, JobOptions::default())
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert_eq!(status.total_changes, Some(37));
    assert_eq!(status.available_changes, 0);
    assert!(status.changes_truncated);
    match &status.result {
        Some(response) => match &response.outcome {
            CompareOutcome::Pair { result } => {
                assert!(result.changes.is_empty());
                assert_eq!(result.total_changes, Some(37));
                assert!(result.changes_truncated);
                assert_eq!(result.limits_applied.return_bytes, 0);
            }
            _ => panic!("expected pair summary"),
        },
        None => panic!("expected summary"),
    }
    let page = runtime
        .next_page(&page_request(handle.id(), None))
        .expect("page");
    assert!(page.page.items.is_empty());
    assert_eq!(page.total_changes, Some(37));
    assert!(page.changes_truncated);
    assert!(!page.page.has_more);
    assert!(handle.release().expect("release").released);
    let report = runtime.shutdown();
    assert!(report.all_clean);
}

// ---------------------------------------------------------------------------
// Tiny budgets
// ---------------------------------------------------------------------------

#[test]
fn tiny_read_and_decode_budgets() {
    let (runtime, _clock) = runtime_default();

    let mut read_req = inline_request(
        "tiny-read",
        "tiny-read.txt",
        CompareMode::Exact,
        "abcd",
        "abce",
    );
    read_req.request.limits = Limits {
        read_bytes: 1,
        ..Limits::default()
    };
    let direct = compare(&read_req);
    assert_eq!(direct.status, ResponseStatus::Failed);
    assert_eq!(response_limit(&direct), Some(LimitKind::ReadBytes));
    let handle = runtime
        .submit(read_req, JobOptions::default())
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ResourceLimit { limit }) if *limit == LimitKind::ReadBytes
    ));
    assert!(handle.release().expect("release").released);

    let mut decode_req = semantic_text_request("tiny-decode", "decode.txt", "abcdef\n", "abcdeg\n");
    decode_req.request.limits = Limits {
        decode_item_bytes: 3,
        ..Limits::default()
    };
    let direct = compare(&decode_req);
    assert_eq!(direct.status, ResponseStatus::Failed);
    assert_eq!(response_limit(&direct), Some(LimitKind::DecodeItemBytes));
    let handle = runtime
        .submit(decode_req, JobOptions::default())
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ResourceLimit { limit }) if *limit == LimitKind::DecodeItemBytes
    ));
    assert!(handle.release().expect("release").released);

    let report = runtime.shutdown();
    assert!(report.all_clean);
    assert_eq!(report.joined_workers, 1);
}

#[test]
fn files_total_read_budget_option() {
    let dir = TempDir::new("total-read-budget");
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    std::fs::write(&left_path, vec![b'a'; 256]).unwrap();
    std::fs::write(&right_path, vec![b'b'; 256]).unwrap();
    let request = files_request("files-budget", &left_path, &right_path);
    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(
            request,
            JobOptions {
                max_total_read_bytes: Some(64),
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Failed));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ResourceLimit { limit }) if *limit == LimitKind::ReadBytes
    ));
    let response = status.result.as_ref().expect("response");
    assert_eq!(response.status, ResponseStatus::Failed);
    assert_eq!(response_limit(response), Some(LimitKind::ReadBytes));
    assert_eq!(response_error_field(response), Some("job.total_read_bytes"));
    let page = runtime
        .next_page(&page_request(handle.id(), None))
        .expect("failed terminal page");
    assert_eq!(page.status, ResponseStatus::Failed);
    assert!(page.page.items.is_empty());
    assert!(handle.release().expect("release").released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    assert!(runtime.shutdown().all_clean);
}

#[test]
fn tiny_return_bytes_and_page_output_limits() {
    let (runtime, _clock) = runtime_default();

    let mut partial_req = csv_37_request("tiny-return");
    partial_req.request.limits = Limits {
        return_bytes: 64,
        ..Limits::default()
    };
    let direct = compare(&partial_req);
    let direct_result = pair_result(&direct);
    assert_eq!(direct.status, ResponseStatus::Completed);
    assert_eq!(direct_result.total_changes, Some(37));
    assert!(direct_result.changes_truncated);
    assert!(
        !direct_result.changes.is_empty() && direct_result.changes.len() < 37,
        "expected a partial non-empty change list, got {}",
        direct_result.changes.len()
    );
    let expected_kept = direct_result.changes.len() as u64;

    let handle = runtime
        .submit(partial_req, JobOptions::default())
        .expect("submit partial");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert_eq!(status.total_changes, Some(37));
    assert_eq!(status.available_changes, expected_kept);
    assert!(status.changes_truncated);
    let page = runtime
        .next_page(&page_request(handle.id(), Some(default_page_limit())))
        .expect("partial page");
    assert_eq!(page.page.items.len() as u64, expected_kept);
    assert_eq!(page.total_changes, Some(37));
    assert!(page.changes_truncated);
    assert!(!page.page.has_more);
    assert!(handle.release().expect("release").released);

    // Page byte budget too small for the first item.
    let handle = runtime
        .submit(csv_37_request("page-byte-limit"), JobOptions::default())
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    let error = runtime
        .next_page(&page_request(
            handle.id(),
            Some(PageLimit {
                max_items: 64,
                max_bytes: 1,
            }),
        ))
        .expect_err_no_debug("tiny page byte budget must fail");
    assert_eq!(error.code, SdkErrorCode::LimitExceeded);
    assert_eq!(error.limit, Some(LimitKind::ReturnBytes));
    assert_eq!(error.field.as_deref(), Some("limit.max_bytes"));

    let error = runtime
        .next_page(&page_request(
            handle.id(),
            Some(PageLimit {
                max_items: 0,
                max_bytes: 1_048_576,
            }),
        ))
        .expect_err_no_debug("zero max_items must fail");
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
    assert_eq!(error.field.as_deref(), Some("limit.max_items"));

    let page = runtime
        .next_page(&page_request(handle.id(), Some(default_page_limit())))
        .expect("valid page after rejected budget requests");
    assert_eq!(page.page.items.len(), 37);
    assert!(handle.release().expect("release").released);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn tiny_time_budget_bounded() {
    let (left, right) = large_text_pair(20_000);
    let mut request = semantic_text_request("tiny-time", "big.txt", &left, &right);
    request.request.limits = Limits {
        time_ms: 1,
        ..Limits::default()
    };
    let (runtime, _clock) = runtime_default();
    let start = Instant::now();
    let handle = runtime
        .submit(request, JobOptions::default())
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    let elapsed = start.elapsed();
    assert!(elapsed < BOUND, "tiny time budget job took {elapsed:?}");
    let timed_out = matches!(&status.state, JobState::TimedOut);
    let completed = matches!(&status.state, JobState::Completed);
    assert!(
        timed_out || completed,
        "unexpected tiny-time terminal state"
    );
    if timed_out {
        assert!(matches!(
            &status.terminal,
            Some(TerminalReason::TimeBudgetExhausted)
        ));
    } else {
        assert_eq!(
            status.result.as_ref().map(|response| response.status),
            Some(ResponseStatus::Completed)
        );
    }
    assert!(handle.release().expect("release").released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    assert!(runtime.shutdown().all_clean);
}

// ---------------------------------------------------------------------------
// Cancellation during phases
// ---------------------------------------------------------------------------

#[test]
fn cancel_during_files_read_with_hook() {
    let dir = TempDir::new("cancel-files");
    let size = 2 * 1024 * 1024usize;
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    std::fs::write(&left_path, vec![b'a'; size]).unwrap();
    std::fs::write(&right_path, vec![b'b'; size]).unwrap();

    let request = files_request("cancel-files", &left_path, &right_path);
    let hook = Arc::new(ChunkGateHook::new(ReadPhase::FileLeft, BOUND));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let handle = runtime
        .submit_with_hooks(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
            Some(hooks),
        )
        .expect("submit");
    assert!(
        hook.gate().wait_entered(BOUND),
        "hook must block in FileLeft read"
    );

    let live = runtime.status(handle.id()).expect("live status");
    assert!(matches!(&live.state, JobState::Running));
    assert!(!live.cancel_requested);

    let first = handle.cancel(0).expect("first cancel");
    assert!(matches!(&first.outcome, CancelOutcome::Requested));
    assert!(matches!(&first.state, JobState::Running));
    assert!(first.cancel_requested);
    assert!(first.terminal.is_none());

    let second = handle.cancel(0).expect("second cancel");
    assert!(matches!(&second.outcome, CancelOutcome::AlreadyCancelled));

    hook.gate().release();
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Cancelled));
    assert!(matches!(&status.compute_state, JobState::Cancelled));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::UserCancelled)
    ));
    assert!(matches!(&status.delivery_state, DeliveryState::NotStarted));
    assert!(status.metrics.cancel_latency_ns.is_some());
    assert!(status.metrics.bytes_read_total > 0);
    assert!(status.metrics.bytes_read_total <= (size as u64) * 2);

    let records = hook.records();
    assert!(records
        .iter()
        .any(|record| record.phase == "file_left" && record.chunk_index == 0 && record.bytes > 0));
    // AUD regression guard: the read-chunk hook must record the concrete file
    // path for the blocking FileLeft chunk, which exercises `ChunkRecord::path`.
    let file_left = records
        .iter()
        .find(|record| record.phase == "file_left" && record.chunk_index == 0)
        .expect("file_left chunk record");
    assert_eq!(
        file_left.path,
        left_path.to_string_lossy(),
        "read-chunk hook must report the concrete left file path"
    );

    let error = runtime
        .next_page(&page_request(handle.id(), None))
        .expect_err_no_debug("cancelled jobs cannot be paged");
    assert_eq!(error.code, SdkErrorCode::JobCancelled);
    assert_eq!(error.field.as_deref(), Some("job_id"));

    let receipt = handle.release().expect("release");
    assert!(receipt.released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.live_workers, 1);
    assert_eq!(snapshot.spawned_workers, 1);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

#[test]
fn cancel_during_compute_phase_gate() {
    let (left, right) = large_text_pair(10_000);
    let request = semantic_text_request("cancel-compute", "compute.txt", &left, &right);
    let hook = Arc::new(PhaseGateHook::new(JobPhase::Running, BOUND));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let handle = runtime
        .submit_with_hooks(request, JobOptions::default(), Some(hooks))
        .expect("submit");
    assert!(
        hook.gate().wait_entered(BOUND),
        "hook must block on Running phase"
    );

    let receipt = handle.cancel(0).expect("cancel");
    assert!(matches!(&receipt.outcome, CancelOutcome::Requested));
    assert!(matches!(&receipt.state, JobState::Running));
    hook.gate().release();

    // AUD regression guard: the gate's entered counter must reflect the single
    // blocking entry, which exercises `Gate::entered_count` directly.
    assert_eq!(
        hook.gate().entered_count(),
        1,
        "the Running-phase gate must have been entered exactly once"
    );

    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Cancelled));
    assert!(matches!(&status.compute_state, JobState::Cancelled));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::UserCancelled)
    ));
    assert!(hook.seen_phases().contains(&"running"));

    let error = runtime
        .next_page(&page_request(handle.id(), None))
        .expect_err_no_debug("cancelled compute job");
    assert_eq!(error.code, SdkErrorCode::JobCancelled);
    assert_eq!(error.field.as_deref(), Some("job_id"));

    let released = handle.release().expect("release");
    assert!(released.released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[cfg(feature = "directory")]
#[test]
fn cancel_during_directory_snapshot_hash() {
    let dir = TempDir::new("snapshot-cancel");
    let left_root = dir.path().join("left");
    let right_root = dir.path().join("right");
    std::fs::create_dir_all(&left_root).unwrap();
    std::fs::create_dir_all(&right_root).unwrap();
    let size = 200 * 1024usize;
    std::fs::write(left_root.join("a.bin"), vec![b'a'; size]).unwrap();
    std::fs::write(right_root.join("a.bin"), vec![b'b'; size]).unwrap();
    std::fs::write(left_root.join("b.bin"), vec![b'c'; 1024]).unwrap();
    std::fs::write(right_root.join("b.bin"), vec![b'd'; 1024]).unwrap();

    let request = directory_request("cancel-snapshot", &left_root, &right_root);
    let hook = Arc::new(ChunkGateHook::new(ReadPhase::SnapshotLeft, BOUND));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let handle = runtime
        .submit_with_hooks(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
            Some(hooks),
        )
        .expect("submit");
    assert!(
        hook.gate().wait_entered(BOUND),
        "hook must block during SnapshotLeft hashing"
    );
    let records = hook.records();
    assert!(records
        .iter()
        .any(|record| record.phase == "snapshot_left" && record.bytes > 0));

    let receipt = handle.cancel(0).expect("cancel snapshot hash");
    assert!(matches!(&receipt.outcome, CancelOutcome::Requested));
    hook.gate().release();

    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Cancelled));
    assert!(matches!(&status.compute_state, JobState::Cancelled));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::UserCancelled)
    ));

    let error = runtime
        .next_page(&page_request(handle.id(), None))
        .expect_err_no_debug("cancelled snapshot job");
    assert_eq!(error.code, SdkErrorCode::JobCancelled);
    assert_eq!(error.field.as_deref(), Some("job_id"));

    assert!(handle.release().expect("release").released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

// ---------------------------------------------------------------------------
// Queue bounds
// ---------------------------------------------------------------------------

#[test]
fn queue_full_workers_one_capacity_one() {
    let hook = Arc::new(PhaseGateHook::new(JobPhase::Running, BOUND));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 1,
        tombstones: 16,
        ..JobConfig::default()
    });
    let first = runtime
        .submit_with_hooks(tiny_request("queue-1"), JobOptions::default(), Some(hooks))
        .expect("submit first");
    assert!(
        hook.gate().wait_entered(BOUND),
        "first job must occupy worker"
    );

    let second = runtime
        .submit(tiny_request("queue-2"), JobOptions::default())
        .expect("submit second queued");
    assert_eq!(first.id(), "job-1");
    assert_eq!(second.id(), "job-2");

    let error = runtime
        .submit(tiny_request("queue-3"), JobOptions::default())
        .expect_err_no_debug("queue must be full");
    assert_eq!(error.code, SdkErrorCode::QueueFull);
    let field = error.field.as_deref().unwrap_or("");
    assert!(
        matches!(field, "queue" | "queue_capacity" | "workers"),
        "unexpected QueueFull field {field}"
    );

    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 2);
    assert_eq!(snapshot.queued, 1);
    assert_eq!(snapshot.queue_capacity, 1);
    assert_eq!(snapshot.queue_high_water, 1);
    assert!(snapshot.peak_queue_depth >= 1);
    assert_eq!(snapshot.live_workers, 1);
    assert_eq!(snapshot.spawned_workers, 1);

    hook.gate().release();
    let status_first = wait_terminal(&runtime, first.id(), BOUND);
    let status_second = wait_terminal(&runtime, second.id(), BOUND);
    assert!(matches!(&status_first.state, JobState::Completed));
    assert!(matches!(&status_second.state, JobState::Completed));
    assert!(first.release().expect("release first").released);
    assert!(second.release().expect("release second").released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.queued, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.cancelled, 0);
    assert_eq!(report.joined_workers, 1);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

#[test]
fn zero_capacity_and_zero_workers_rejected() {
    let clock = Arc::new(ManualClock::new(CLOCK_START));
    let clock_dyn: Arc<dyn JobClock> = clock.clone();
    let runtime = JobRuntime::with_clock(
        JobConfig {
            workers: 1,
            queue_capacity: 0,
            ..JobConfig::default()
        },
        clock_dyn.clone(),
    )
    .expect("runtime with zero queue capacity builds");
    let error = runtime
        .submit(tiny_request("zero-queue"), JobOptions::default())
        .expect_err_no_debug("zero queue capacity rejects submit");
    assert_eq!(error.code, SdkErrorCode::QueueFull);
    let field = error.field.as_deref().unwrap_or("");
    assert!(matches!(field, "queue" | "queue_capacity" | "workers"));
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.queued, 0);
    assert_eq!(snapshot.queue_capacity, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);

    let runtime = JobRuntime::with_clock(
        JobConfig {
            workers: 0,
            queue_capacity: 1,
            ..JobConfig::default()
        },
        clock_dyn,
    )
    .expect("runtime with zero workers builds");
    let error = runtime
        .submit(tiny_request("zero-workers"), JobOptions::default())
        .expect_err_no_debug("zero workers rejects submit");
    assert_eq!(error.code, SdkErrorCode::QueueFull);
    let field = error.field.as_deref().unwrap_or("");
    assert!(matches!(field, "queue" | "queue_capacity" | "workers"));
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.spawned_workers, 0);
    assert_eq!(snapshot.live_workers, 0);
    assert_eq!(snapshot.active_jobs, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 0);
    assert!(report.all_clean);
}

// ---------------------------------------------------------------------------
// Repeated cancel / release / unknown / released distinctions
// ---------------------------------------------------------------------------

#[test]
fn repeated_cancel_release_unknown_and_released_distinctions() {
    let (runtime, _clock) = runtime_default();

    for (label, error) in [
        (
            "status",
            runtime
                .status("job-missing")
                .expect_err_no_debug("unknown status"),
        ),
        (
            "cancel",
            runtime
                .cancel("job-missing", 0)
                .expect_err_no_debug("unknown cancel"),
        ),
        (
            "release",
            runtime
                .release("job-missing")
                .expect_err_no_debug("unknown release"),
        ),
        (
            "next_page",
            runtime
                .next_page(&page_request("job-missing", None))
                .expect_err_no_debug("unknown page"),
        ),
    ] {
        assert_eq!(error.code, SdkErrorCode::JobNotFound, "{label}");
        assert_eq!(error.field.as_deref(), Some("job_id"), "{label}");
    }

    let handle = runtime
        .submit(
            csv_37_request("lifecycle"),
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    assert_eq!(handle.id(), "job-1");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert!(matches!(&status.terminal, Some(TerminalReason::Completed)));
    assert_eq!(status.expires_at_unix_ms, CLOCK_START + 60_000);
    assert!(status.metrics.retained_bytes > 0);

    let cancel = handle.cancel(0).expect("cancel completed");
    assert!(matches!(
        &cancel.outcome,
        CancelOutcome::AlreadyTerminal {
            state: JobState::Completed
        }
    ));
    assert!(!cancel.cancel_requested);
    assert!(matches!(&cancel.state, JobState::Completed));

    let page = handle
        .next_page(&page_request(
            handle.id(),
            Some(PageLimit {
                max_items: 7,
                max_bytes: 1_048_576,
            }),
        ))
        .expect("first page");
    assert_eq!(page.page.items.len(), 7);
    assert_eq!(page.total_changes, Some(37));
    assert!(page.page.has_more);

    let receipt = handle.release().expect("release");
    assert!(receipt.released);
    assert!(matches!(&receipt.previous_state, JobState::Completed));
    assert!(matches!(&receipt.terminal, Some(TerminalReason::Completed)));
    assert!(receipt.freed_bytes > 0);

    let released = runtime.status("job-1").expect("released status visible");
    assert!(matches!(&released.state, JobState::Released));
    assert!(matches!(
        &released.previous_state,
        Some(JobState::Completed)
    ));
    assert!(released.result.is_none());
    assert!(!released.result_available);
    assert_eq!(released.metrics.retained_bytes, 0);
    assert!(matches!(
        &released.terminal,
        Some(TerminalReason::Completed)
    ));

    let error = runtime
        .cancel("job-1", 0)
        .expect_err_no_debug("cancel released");
    assert_eq!(error.code, SdkErrorCode::JobReleased);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    let error = runtime
        .next_page(&page_request("job-1", None))
        .expect_err_no_debug("page released");
    assert_eq!(error.code, SdkErrorCode::JobReleased);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    let error = runtime
        .release("job-1")
        .expect_err_no_debug("double release");
    assert_eq!(error.code, SdkErrorCode::AlreadyReleased);
    assert_eq!(error.field.as_deref(), Some("job_id"));

    // Repeated cancellation on a running job.
    let hook = Arc::new(PhaseGateHook::new(JobPhase::Running, BOUND));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let second = runtime
        .submit_with_hooks(
            tiny_request("cancel-me"),
            JobOptions::default(),
            Some(hooks),
        )
        .expect("submit second");
    assert_eq!(second.id(), "job-2");
    assert!(hook.gate().wait_entered(BOUND));
    let first = runtime.cancel(second.id(), 0).expect("cancel running");
    assert!(matches!(&first.outcome, CancelOutcome::Requested));
    let repeated = runtime.cancel(second.id(), 0).expect("cancel again");
    assert!(matches!(&repeated.outcome, CancelOutcome::AlreadyCancelled));
    hook.gate().release();
    let status = wait_terminal(&runtime, second.id(), BOUND);
    assert!(matches!(&status.state, JobState::Cancelled));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::UserCancelled)
    ));
    let after = runtime.cancel(second.id(), 0).expect("cancel terminal");
    assert!(matches!(&after.outcome, CancelOutcome::AlreadyCancelled));
    assert!(matches!(&after.state, JobState::Cancelled));
    let receipt = runtime.release(second.id()).expect("release cancelled");
    assert!(receipt.released);
    assert!(matches!(&receipt.previous_state, JobState::Cancelled));
    let error = runtime
        .cancel(second.id(), 0)
        .expect_err_no_debug("cancel after release");
    assert_eq!(error.code, SdkErrorCode::JobReleased);
    let error = runtime
        .release(second.id())
        .expect_err_no_debug("release after release");
    assert_eq!(error.code, SdkErrorCode::AlreadyReleased);
    let error = runtime
        .next_page(&page_request(second.id(), None))
        .expect_err_no_debug("page after release");
    assert_eq!(error.code, SdkErrorCode::JobReleased);

    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    assert_eq!(snapshot.tombstones, 2);
    assert_eq!(snapshot.live_workers, 1);
    assert_eq!(snapshot.spawned_workers, 1);
    assert_eq!(snapshot.joined_workers, 0);
    let report = runtime.shutdown();
    assert_eq!(report.cancelled, 0);
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn expiry_manual_clock_ttl() {
    let (runtime, clock) = runtime_default();
    let handle = runtime
        .submit(
            tiny_request("ttl-1"),
            JobOptions {
                ttl_ms: Some(1000),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert!(!status.expired);
    assert_eq!(status.expires_at_unix_ms, CLOCK_START + 1000);

    clock.advance_ms(999);
    assert!(!runtime.status(handle.id()).expect("status").expired);
    clock.set_unix_ms(CLOCK_START + 1000);
    assert!(runtime.status(handle.id()).expect("status").expired);
    let error = handle
        .next_page(&page_request(handle.id(), None))
        .expect_err_no_debug("expired job page");
    assert_eq!(error.code, SdkErrorCode::JobExpired);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    let receipt = handle.release().expect("expired release still works");
    assert!(receipt.released);

    let handle = runtime
        .submit(
            tiny_request("ttl-0"),
            JobOptions {
                ttl_ms: Some(0),
                ..JobOptions::default()
            },
        )
        .expect("submit ttl 0");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert!(status.expired);
    assert_eq!(status.expires_at_unix_ms, CLOCK_START + 1000);
    let error = runtime
        .next_page(&page_request(handle.id(), None))
        .expect_err_no_debug("ttl 0 expired job page");
    assert_eq!(error.code, SdkErrorCode::JobExpired);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    let receipt = runtime.release(handle.id()).expect("release ttl 0");
    assert!(receipt.released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

// ---------------------------------------------------------------------------
// Stale input (declared revision mismatch and runtime drift)
// ---------------------------------------------------------------------------

#[test]
fn stale_declared_and_runtime_drift() {
    let mut request = inline_request(
        "stale-declared",
        "stale.txt",
        CompareMode::Exact,
        "alpha\n",
        "beta\n",
    );
    request.request.left.expected_revision = Some(ContentRevision(
        "blake3:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
    ));
    let direct = compare(&request);
    assert_eq!(direct.status, ResponseStatus::Stale);

    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(request, JobOptions::default())
        .expect("submit stale declared");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Stale));
    assert!(matches!(&status.compute_state, JobState::Stale));
    assert!(matches!(&status.terminal, Some(TerminalReason::InputStale)));
    assert_eq!(
        status.result.as_ref().map(|response| response.status),
        Some(ResponseStatus::Stale)
    );
    let page = handle
        .next_page(&page_request(handle.id(), None))
        .expect("stale terminal yields empty page");
    assert_eq!(page.status, ResponseStatus::Stale);
    assert!(page.page.items.is_empty());
    assert!(!page.page.has_more);
    assert!(handle.release().expect("release").released);

    // Runtime drift: completed Files job whose input file is rewritten before paging.
    let dir = TempDir::new("stale-drift");
    let left_path = dir.path().join("left.txt");
    let right_path = dir.path().join("right.txt");
    let left_bytes = b"alpha\n";
    let right_bytes = b"beta\n";
    std::fs::write(&left_path, left_bytes).unwrap();
    std::fs::write(&right_path, right_bytes).unwrap();
    let mut compare_request = CompareRequest::new(
        "stale-drift",
        "drift.txt",
        CompareMode::Exact,
        SourceInput::new("left/drift.txt").with_revision(ContentRevision::of_bytes(left_bytes)),
        SourceInput::new("right/drift.txt").with_revision(ContentRevision::of_bytes(right_bytes)),
    );
    compare_request.profile = ProfileRef::new("bytes/exact", "1");
    let drift_request = SdkRequest {
        format: None,
        request: compare_request,
        input: CompareInput::Files {
            left_path: left_path.to_string_lossy().into_owned(),
            right_path: right_path.to_string_lossy().into_owned(),
        },
    };
    let drift = runtime
        .submit(drift_request, JobOptions::default())
        .expect("submit drift job");
    let before = wait_terminal(&runtime, drift.id(), BOUND);
    assert!(matches!(&before.state, JobState::Completed));
    assert!(before.result_available);

    std::fs::write(&left_path, b"drifted\n").unwrap();
    let error = drift
        .next_page(&page_request(drift.id(), None))
        .expect_err_no_debug("drift must be detected at page time");
    assert_eq!(error.code, SdkErrorCode::StaleRevision);
    let field = error.field.clone().unwrap_or_default();
    assert!(
        field == "binding.left_revision" || field == "binding.right_revision",
        "unexpected stale field {field}"
    );
    let after = runtime.status(drift.id()).expect("status after drift");
    assert!(matches!(&after.compute_state, JobState::Stale));
    assert!(matches!(&after.terminal, Some(TerminalReason::InputStale)));
    assert!(runtime.release(drift.id()).expect("release drift").released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

// ---------------------------------------------------------------------------
// Streaming: disconnect, slow consumer, output budget, cancel while streaming
// ---------------------------------------------------------------------------

fn stream_options(capacity: usize, output_budget_bytes: Option<u64>) -> StreamOptions {
    StreamOptions {
        page_limit: PageLimit {
            max_items: 1,
            max_bytes: 1_048_576,
        },
        capacity,
        output_budget_bytes,
    }
}

#[test]
fn consumer_disconnect_drop_stream() {
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let options = JobOptions {
        ttl_ms: Some(60_000),
        stream: Some(stream_options(1, None)),
        ..JobOptions::default()
    };
    let mut handle = runtime
        .submit(csv_37_request_scope("stream-drop", "fixture.csv"), options)
        .expect("submit");
    let stream = handle.take_stream().expect("stream receiver");
    let first = stream.recv_timeout(BOUND).expect_event("first page event");
    let (event_job, page) = match first {
        StreamEvent::Page { job_id, page } => (job_id, page),
        _ => panic!("expected Page event"),
    };
    assert_eq!(event_job, handle.id());
    assert_eq!(page.page.items.len(), 1);
    assert_eq!(page.page.items[0].ordinal, 0);

    drop(stream);
    let settled = wait_until(BOUND, || {
        let status = runtime.status(handle.id()).expect("status");
        let snapshot = runtime.snapshot();
        matches!(&status.delivery_state, DeliveryState::Disconnected)
            && status.terminal.is_some()
            && snapshot.streams_active == 0
            && snapshot.accounted_bytes == 0
    });
    assert!(settled, "disconnect must settle within bounded wait");
    let status = runtime
        .status(handle.id())
        .expect("status after disconnect");
    assert!(matches!(
        &status.delivery_state,
        DeliveryState::Disconnected
    ));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::CallerDisconnected)
    ));
    assert!(matches!(
        &status.state,
        JobState::Completed | JobState::Cancelled
    ));
    assert!(!status.result_available);
    assert_eq!(status.metrics.retained_bytes, 0);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    let receipt = handle.release().expect("release disconnected job");
    assert!(receipt.released);
    assert_eq!(runtime.snapshot().active_jobs, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn handle_disconnect_with_live_receiver_reports_disconnected_and_failed() {
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let options = JobOptions {
        ttl_ms: Some(60_000),
        stream: Some(stream_options(2, None)),
        ..JobOptions::default()
    };
    let mut handle = runtime
        .submit(
            csv_37_request_scope("stream-handle-drop", "fixture.csv"),
            options,
        )
        .expect("submit");
    let job_id = handle.id().to_string();
    let stream = handle.take_stream().expect("stream receiver");
    let first = stream.recv_timeout(BOUND).expect_event("first page");
    assert!(matches!(first, StreamEvent::Page { .. }));
    handle.disconnect();
    let status = wait_terminal(&runtime, &job_id, BOUND);
    assert!(matches!(&status.state, JobState::Cancelled));
    assert!(matches!(
        &status.delivery_state,
        DeliveryState::Disconnected
    ));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::CallerDisconnected)
    ));
    let mut saw_failed = false;
    for _ in 0..16 {
        match stream.recv_timeout(BOUND) {
            Ok(StreamEvent::Page { .. }) => continue,
            Ok(StreamEvent::Failed { error, .. }) => {
                assert_eq!(error.code, SdkErrorCode::JobCancelled);
                saw_failed = true;
                break;
            }
            Ok(StreamEvent::Completed { .. }) => panic!("unexpected Completed"),
            Err(StreamRecvError::Timeout) => continue,
            Err(StreamRecvError::Disconnected) => break,
        }
    }
    assert!(
        saw_failed,
        "a live receiver must still receive terminal Failed"
    );
    assert!(matches!(
        stream.recv_timeout(BOUND),
        Err(StreamRecvError::Disconnected)
    ));
    drop(stream);
    let receipt = runtime.release(&job_id).expect("release disconnected job");
    assert!(receipt.released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn slow_consumer_capacity_two_37_items() {
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let options = JobOptions {
        ttl_ms: Some(60_000),
        stream: Some(stream_options(2, None)),
        ..JobOptions::default()
    };
    let mut handle = runtime
        .submit(csv_37_request_scope("stream-slow", "fixture.csv"), options)
        .expect("submit");
    let stream = handle.take_stream().expect("stream");

    let blocked = wait_until(BOUND, || {
        let status = runtime.status(handle.id()).expect("status");
        status.metrics.blocked_stream_sends >= 1
    });
    assert!(
        blocked,
        "worker must block on a full capacity-2 stream channel"
    );
    let during = runtime.status(handle.id()).expect("status while blocked");
    assert!(during.metrics.blocked_stream_sends >= 1);
    assert!(during.metrics.stream_channel_high_water <= 2);

    let mut pages = 0u64;
    let mut delivered = 0u64;
    let mut total_items = 0u64;
    let mut returned_sum = 0u64;
    let mut ordinals: Vec<u64> = Vec::new();
    let mut path_ok = true;
    let mut completed = false;
    for _ in 0..100 {
        match stream.recv_timeout(BOUND).expect_event("stream event") {
            StreamEvent::Page { job_id, page } => {
                assert_eq!(job_id, handle.id());
                pages += 1;
                returned_sum = returned_sum.saturating_add(page.page.returned_bytes);
                assert_eq!(page.page.items.len(), 1);
                for item in &page.page.items {
                    ordinals.push(item.ordinal);
                    if item.path != "fixture.csv" {
                        path_ok = false;
                    }
                }
            }
            StreamEvent::Completed {
                job_id,
                delivered_items,
                total_items: total,
            } => {
                assert_eq!(job_id, handle.id());
                delivered = delivered_items;
                total_items = total;
                completed = true;
                break;
            }
            StreamEvent::Failed { .. } => panic!("unexpected Failed event"),
        }
        thread::sleep(POLL);
    }
    assert!(completed, "Completed event must arrive");
    assert_eq!(pages, 37);
    assert_eq!(delivered, 37);
    assert_eq!(total_items, 37);
    ordinals.sort_unstable();
    let expected_ordinals: Vec<u64> = (0..37).collect();
    assert_eq!(ordinals, expected_ordinals);
    assert!(path_ok);
    assert!(returned_sum > 0);
    drop(stream);

    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert!(matches!(&status.compute_state, JobState::Completed));
    assert!(matches!(&status.delivery_state, DeliveryState::Drained));
    assert!(status.metrics.blocked_stream_sends >= 1);
    assert!(status.metrics.stream_channel_high_water <= 2);
    assert!(status.metrics.stream_channel_high_water >= 1);
    let receipt = handle.release().expect("release drained stream job");
    assert!(receipt.released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn stream_output_budget_exceeded() {
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let options = JobOptions {
        ttl_ms: Some(60_000),
        stream: Some(stream_options(4, Some(1))),
        ..JobOptions::default()
    };
    let mut handle = runtime
        .submit(
            csv_37_request_scope("stream-budget", "fixture.csv"),
            options,
        )
        .expect("submit");
    let stream = handle.take_stream().expect("stream");

    let mut failed = None;
    let mut completed = false;
    let mut page_events = 0u64;
    for _ in 0..40 {
        match stream.recv_timeout(BOUND).expect_event("event") {
            StreamEvent::Page { .. } => page_events += 1,
            StreamEvent::Completed { .. } => {
                completed = true;
                break;
            }
            StreamEvent::Failed { error, .. } => {
                failed = Some(error);
                break;
            }
        }
    }
    let error = failed.expect("stream output budget must emit Failed event");
    assert_eq!(error.code, SdkErrorCode::LimitExceeded);
    assert_eq!(error.limit, Some(LimitKind::ReturnBytes));
    assert_eq!(error.field.as_deref(), Some("stream.output_budget_bytes"));
    assert!(!completed);

    let settled = wait_until(BOUND, || {
        matches!(
            &runtime.status(handle.id()).expect("status").delivery_state,
            DeliveryState::AbortedOutputBudget
        )
    });
    assert!(settled, "delivery_state must become AbortedOutputBudget");
    let status = runtime.status(handle.id()).expect("status");
    assert!(matches!(&status.compute_state, JobState::Completed));
    assert!(matches!(
        &status.delivery_state,
        DeliveryState::AbortedOutputBudget
    ));
    let _ = page_events;
    drop(stream);
    let receipt = handle.release().expect("release output-budget job");
    assert!(receipt.released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn cancel_while_streaming_blocked() {
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let options = JobOptions {
        ttl_ms: Some(60_000),
        stream: Some(stream_options(2, None)),
        ..JobOptions::default()
    };
    let mut handle = runtime
        .submit(
            csv_37_request_scope("stream-cancel", "fixture.csv"),
            options,
        )
        .expect("submit");
    let stream = handle.take_stream().expect("stream");
    let blocked = wait_until(BOUND, || {
        runtime
            .status(handle.id())
            .expect("status")
            .metrics
            .blocked_stream_sends
            >= 1
    });
    assert!(
        blocked,
        "streaming must block on full channel before cancel"
    );

    let receipt = runtime.cancel(handle.id(), 0).expect("cancel streaming");
    assert!(matches!(
        &receipt.outcome,
        CancelOutcome::Requested | CancelOutcome::Cancelled
    ));
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(
        &status.delivery_state,
        DeliveryState::AbortedCancelled
    ));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::UserCancelled)
    ));
    assert!(matches!(
        &status.state,
        JobState::Cancelled | JobState::Completed
    ));
    assert!(matches!(&status.compute_state, JobState::Completed));
    let mut queued_pages = 0u64;
    let mut failed = None;
    for _ in 0..8 {
        match stream
            .recv_timeout(BOUND)
            .expect_event("drain after cancel")
        {
            StreamEvent::Page { .. } => queued_pages += 1,
            StreamEvent::Failed { error, .. } => {
                failed = Some(error);
                break;
            }
            other => panic!("unexpected event after cancel: {other:?}"),
        }
    }
    let error =
        failed.expect("terminal Failed must be delivered even when the page queue was full");
    assert_eq!(error.code, SdkErrorCode::JobCancelled);
    assert!(
        (1..=2).contains(&queued_pages),
        "queued pages should drain before the reserved terminal event, got {queued_pages}"
    );
    assert!(
        matches!(
            stream.recv_timeout(BOUND),
            Err(StreamRecvError::Disconnected)
        ),
        "stream must close immediately after the terminal Failed"
    );
    drop(stream);
    let released = handle.release().expect("release cancelled stream");
    assert!(released.released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

// ---------------------------------------------------------------------------
// Concurrent job isolation
// ---------------------------------------------------------------------------

#[test]
fn concurrent_job_isolation() {
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 2,
        queue_capacity: 8,
        ..JobConfig::default()
    });

    let job_b_request = semantic_text_request(
        "concurrent-b",
        "beta.txt",
        "alpha\nbeta\ngamma\n",
        "alpha\nBETA\ngamma\ndelta\n",
    );
    let expected_b = {
        let direct = compare(&job_b_request);
        pair_result(&direct).changes.len() as u64
    };
    assert!(expected_b > 0);

    let runtime_a = runtime.clone();
    let runtime_b = runtime.clone();
    let job_a_request = csv_37_request_scope("concurrent-a", "alpha.csv");

    let (result_a, result_b) = thread::scope(|scope| {
        let thread_a = scope.spawn(move || {
            let handle = runtime_a
                .submit(
                    job_a_request,
                    JobOptions {
                        ttl_ms: Some(60_000),
                        ..JobOptions::default()
                    },
                )
                .expect("submit a");
            let job_id = handle.id().to_string();
            let mut cursor = None;
            let mut ordinals = Vec::new();
            let mut paths = Vec::new();
            let mut pages = 0u32;
            loop {
                let page = handle
                    .next_page(&PageRequest {
                        job_id: job_id.clone(),
                        cursor: cursor.clone(),
                        limit: Some(PageLimit {
                            max_items: 7,
                            max_bytes: 1_048_576,
                        }),
                        wait_ms: 5000,
                    })
                    .expect("page a");
                pages += 1;
                for item in &page.page.items {
                    ordinals.push(item.ordinal);
                    paths.push(item.path.clone());
                }
                if !page.page.has_more {
                    assert_eq!(page.total_changes, Some(37));
                    break;
                }
                cursor = page.page.next_cursor.clone();
                assert!(cursor.is_some());
                assert!(pages < 10);
            }
            let status = runtime_a.status(&job_id).expect("status a");
            let released = handle.release().expect("release a");
            (
                job_id,
                status.request_id.clone(),
                ordinals,
                paths,
                pages,
                released.released,
            )
        });
        let thread_b = scope.spawn(move || {
            let handle = runtime_b
                .submit(
                    job_b_request,
                    JobOptions {
                        ttl_ms: Some(60_000),
                        ..JobOptions::default()
                    },
                )
                .expect("submit b");
            let job_id = handle.id().to_string();
            let page = handle
                .next_page(&PageRequest {
                    job_id: job_id.clone(),
                    cursor: None,
                    limit: Some(default_page_limit()),
                    wait_ms: 5000,
                })
                .expect("page b");
            let ordinals: Vec<u64> = page.page.items.iter().map(|item| item.ordinal).collect();
            let paths: Vec<String> = page
                .page
                .items
                .iter()
                .map(|item| item.path.clone())
                .collect();
            let has_more = page.page.has_more;
            let total_changes = page.total_changes;
            let status = runtime_b.status(&job_id).expect("status b");
            let released = handle.release().expect("release b");
            (
                job_id,
                status.request_id.clone(),
                ordinals,
                paths,
                has_more,
                total_changes,
                released.released,
            )
        });
        (
            thread_a.join().expect("thread a"),
            thread_b.join().expect("thread b"),
        )
    });

    let (id_a, rid_a, ordinals_a, paths_a, pages_a, released_a) = result_a;
    assert!(released_a);
    assert_ne!(id_a, result_b.0);
    assert_eq!(rid_a.as_deref(), Some("concurrent-a"));
    assert_eq!(result_b.1.as_deref(), Some("concurrent-b"));
    assert_eq!(pages_a, 6);
    let mut sorted_a = ordinals_a.clone();
    sorted_a.sort_unstable();
    assert_eq!(sorted_a, (0..37u64).collect::<Vec<_>>());
    assert_eq!(paths_a.len(), 37);
    assert!(paths_a.iter().all(|path| path == "alpha.csv"));

    let (_id_b, _rid_b, ordinals_b, paths_b, has_more_b, total_b, released_b) = result_b;
    assert!(released_b);
    assert!(!has_more_b);
    assert_eq!(total_b, Some(expected_b));
    assert_eq!(ordinals_b.len() as u64, expected_b);
    assert_eq!(ordinals_b, (0..expected_b).collect::<Vec<_>>());
    assert!(paths_b.iter().all(|path| path == "beta.txt"));

    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.live_workers, 2);
    assert_eq!(snapshot.spawned_workers, 2);
    assert_eq!(snapshot.joined_workers, 0);
    let report = runtime.shutdown();
    assert_eq!(report.cancelled, 0);
    assert_eq!(report.joined_workers, 2);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

// ---------------------------------------------------------------------------
// Multi-round cleanup and shutdown
// ---------------------------------------------------------------------------

#[test]
fn multi_round_create_destroy_release_shutdown_200() {
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 2,
        queue_capacity: 8,
        tombstones: 8,
        ..JobConfig::default()
    });
    let mut total_freed = 0u64;
    for round in 0..200u32 {
        let request = inline_request(
            &format!("round-{round}"),
            "round.txt",
            CompareMode::Exact,
            "alpha\n",
            "beta\n",
        );
        let handle = runtime
            .submit(
                request,
                JobOptions {
                    ttl_ms: Some(60_000),
                    ..JobOptions::default()
                },
            )
            .expect("submit round");
        let job_id = handle.id().to_string();
        let page = handle
            .next_page(&PageRequest {
                job_id: job_id.clone(),
                cursor: None,
                limit: None,
                wait_ms: 5000,
            })
            .expect("next_page waits for terminal");
        assert_eq!(page.job_id, job_id);
        assert_eq!(page.page.items.len(), 1);
        let status = runtime.status(&job_id).expect("status round");
        assert!(matches!(&status.state, JobState::Completed));
        assert!(matches!(&status.terminal, Some(TerminalReason::Completed)));
        assert!(
            status.metrics.retained_bytes > 0,
            "round {round} expected retained bytes"
        );
        let receipt = runtime.release(&job_id).expect("release round");
        assert!(receipt.released);
        assert!(
            receipt.freed_bytes > 0,
            "round {round} expected freed bytes"
        );
        total_freed = total_freed.saturating_add(receipt.freed_bytes);
        let snapshot = runtime.snapshot();
        assert_eq!(snapshot.active_jobs, 0);
        assert_eq!(snapshot.queued, 0);
        assert_eq!(snapshot.accounted_bytes, 0);
        assert_eq!(snapshot.streams_active, 0);
        assert_eq!(snapshot.live_workers, 2);
        assert_eq!(snapshot.spawned_workers, 2);
        assert_eq!(snapshot.joined_workers, 0);
        assert!(snapshot.tombstones <= 8);
        assert!(snapshot.retained_jobs <= 8);
    }
    assert!(total_freed > 0);
    let last = runtime.status("job-200").expect("last tombstone");
    assert!(matches!(&last.state, JobState::Released));
    assert!(last.result.is_none());
    assert_eq!(last.metrics.retained_bytes, 0);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    assert!(snapshot.tombstones <= 8);
    assert!(snapshot.tombstones >= 1);
    assert_eq!(snapshot.live_workers, 2);
    assert_eq!(snapshot.spawned_workers, 2);
    assert_eq!(snapshot.joined_workers, 0);
    let report = runtime.shutdown();
    assert_eq!(report.cancelled, 0);
    assert_eq!(report.joined_workers, 2);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

#[test]
fn shutdown_cancels_running_job() {
    let hook = Arc::new(PhaseGateHook::new(
        JobPhase::Running,
        Duration::from_millis(300),
    ));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 2,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let handle = runtime
        .submit_with_hooks(
            tiny_request("shutdown-job"),
            JobOptions::default(),
            Some(hooks),
        )
        .expect("submit");
    assert!(hook.gate().wait_entered(BOUND));
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 1);
    assert_eq!(snapshot.live_workers, 2);
    assert_eq!(snapshot.spawned_workers, 2);
    assert_eq!(snapshot.joined_workers, 0);
    drop(handle);
    let start = Instant::now();
    let report = runtime.shutdown();
    let elapsed = start.elapsed();
    assert!(report.cancelled >= 1);
    assert_eq!(report.joined_workers, 2);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
    assert!(elapsed < BOUND, "shutdown took {elapsed:?}");
}

// ---------------------------------------------------------------------------
// G2.2 review regression coverage
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
#[test]
fn cancel_during_directory_enumeration_with_hook() {
    let dir = TempDir::new("cancel-dir-scan");
    let left_root = dir.path().join("left");
    let right_root = dir.path().join("right");
    std::fs::create_dir_all(&left_root).unwrap();
    std::fs::create_dir_all(&right_root).unwrap();
    for index in 0..8usize {
        let name = format!("file-{index:02}.bin");
        std::fs::write(left_root.join(&name), vec![b'a' + index as u8; 4096]).unwrap();
        std::fs::write(right_root.join(&name), vec![b'A' + index as u8; 4096]).unwrap();
    }
    std::fs::create_dir_all(left_root.join("nested")).unwrap();
    std::fs::create_dir_all(right_root.join("nested")).unwrap();
    std::fs::write(left_root.join("nested").join("note.txt"), b"left\n").unwrap();
    std::fs::write(right_root.join("nested").join("note.txt"), b"right\n").unwrap();

    let request = directory_request("cancel-dir-scan", &left_root, &right_root);
    let hook = Arc::new(PhaseGateHook::new(JobPhase::DirectoryScanning, BOUND));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let handle = runtime
        .submit_with_hooks(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
            Some(hooks),
        )
        .expect("submit");
    assert!(
        hook.gate().wait_entered(BOUND),
        "hook must block on the DirectoryScanning phase"
    );
    let live = runtime.status(handle.id()).expect("live status");
    assert!(matches!(&live.state, JobState::Running));
    assert!(!live.cancel_requested);

    let receipt = handle.cancel(0).expect("cancel directory scan");
    assert!(matches!(&receipt.outcome, CancelOutcome::Requested));
    assert!(matches!(&receipt.state, JobState::Running));
    assert!(receipt.cancel_requested);
    assert!(receipt.terminal.is_none());
    hook.gate().release();

    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Cancelled));
    assert!(matches!(&status.compute_state, JobState::Cancelled));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::UserCancelled)
    ));
    assert!(hook.seen_phases().contains(&"directory_scanning"));

    let error = runtime
        .next_page(&page_request(handle.id(), None))
        .expect_err_no_debug("cancelled directory scan job");
    assert_eq!(error.code, SdkErrorCode::JobCancelled);
    assert_eq!(error.field.as_deref(), Some("job_id"));

    let receipt = handle.release().expect("release");
    assert!(receipt.released);
    assert!(matches!(&receipt.previous_state, JobState::Cancelled));
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.live_workers, 1);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

#[test]
fn stream_attached_to_failed_job_emits_failed_then_disconnected() {
    let dir = TempDir::new("stream-failed-compute");
    let missing_left = dir.path().join("missing-left.bin");
    let missing_right = dir.path().join("missing-right.bin");
    let request = files_request("stream-failed", &missing_left, &missing_right);
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let mut handle = runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                stream: Some(stream_options(4, None)),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    let stream = handle.take_stream().expect("stream receiver");

    let first = stream.recv_timeout(BOUND);
    let second = stream.recv_timeout(BOUND);
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    let snapshot_after_terminal = runtime.snapshot();

    match first {
        Ok(StreamEvent::Failed {
            job_id,
            error,
            delivered_items,
            remaining_items,
        }) => {
            assert_eq!(job_id, handle.id());
            assert_eq!(error.code, SdkErrorCode::ReadError);
            assert_eq!(error.side, Some(Side::Left));
            let expected_path = missing_left.to_string_lossy().into_owned();
            assert_eq!(error.path.as_deref(), Some(expected_path.as_str()));
            assert_eq!(delivered_items, 0);
            assert_eq!(remaining_items, 0);
        }
        other => panic!("expected explicit StreamEvent::Failed, got {other:?}"),
    }
    assert!(
        matches!(second, Err(StreamRecvError::Disconnected)),
        "stream must close with Disconnected after Failed, got {second:?}"
    );

    assert!(matches!(&status.state, JobState::Failed));
    assert!(matches!(&status.compute_state, JobState::Failed));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ExecutionFailure { code }) if *code == SdkErrorCode::ReadError
    ));
    assert!(matches!(&status.delivery_state, DeliveryState::NotStarted));
    assert!(status.result_available);
    let response = status.result.as_ref().expect("stored failed response");
    assert_eq!(response.status, ResponseStatus::Failed);
    match &response.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::ReadError);
            assert_eq!(error.side, Some(Side::Left));
        }
        other => panic!("expected error outcome, got {other:?}"),
    }
    assert_eq!(snapshot_after_terminal.streams_active, 0);
    assert_eq!(snapshot_after_terminal.active_jobs, 0);

    drop(stream);
    let receipt = handle.release().expect("release failed stream job");
    assert!(receipt.released);
    assert!(matches!(&receipt.previous_state, JobState::Failed));
    assert!(matches!(
        &receipt.terminal,
        Some(TerminalReason::ExecutionFailure { code }) if *code == SdkErrorCode::ReadError
    ));
    assert!(receipt.freed_bytes > 0);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.accounted_bytes, 0);
    assert_eq!(snapshot.streams_active, 0);
    assert_eq!(snapshot.active_jobs, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

#[test]
fn job_options_page_default_applies_when_page_request_limit_none() {
    let request = csv_37_request("page-default");
    let configured_limit = PageLimit {
        max_items: 1,
        max_bytes: 1_048_576,
    };
    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                page: Some(configured_limit),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Completed));
    assert!(matches!(&status.terminal, Some(TerminalReason::Completed)));
    assert_eq!(status.total_changes, Some(37));

    let first = runtime
        .next_page(&page_request(handle.id(), None))
        .expect("first page must use JobOptions.page");
    assert_eq!(first.page.items.len(), 1);
    assert_eq!(first.page.items[0].ordinal, 0);
    assert!(first.page.has_more);
    assert!(first.page.next_cursor.is_some());
    assert_eq!(first.page.limit_applied, configured_limit);
    assert!(!first.page.budget_truncated);
    assert_eq!(first.total_changes, Some(37));

    let mut cursor = first.page.next_cursor.clone();
    let mut pages = 1u32;
    let mut ordinals: Vec<u64> = first.page.items.iter().map(|item| item.ordinal).collect();
    let mut last_has_more = first.page.has_more;
    while let Some(next_cursor) = cursor.clone() {
        assert!(pages < 50, "pagination must terminate within 50 pages");
        let page = runtime
            .next_page(&PageRequest {
                job_id: handle.id().to_string(),
                cursor: Some(next_cursor),
                limit: None,
                wait_ms: 0,
            })
            .expect("subsequent page");
        assert_eq!(page.page.limit_applied, configured_limit);
        assert_eq!(page.page.items.len(), 1);
        ordinals.extend(page.page.items.iter().map(|item| item.ordinal));
        pages += 1;
        last_has_more = page.page.has_more;
        cursor = page.page.next_cursor.clone();
    }
    assert_eq!(pages, 37);
    assert_eq!(ordinals, (0..37u64).collect::<Vec<_>>());
    assert!(!last_has_more);
    assert!(cursor.is_none());

    let receipt = handle.release().expect("release");
    assert!(receipt.released);
    assert_eq!(runtime.snapshot().accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

#[test]
fn hook_panic_on_running_and_streaming_recovers_runtime() {
    let hook = Arc::new(PanicOnPhaseHook::new(JobPhase::Running));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let first = runtime
        .submit_with_hooks(
            tiny_request("panic-running"),
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
            Some(hooks),
        )
        .expect("submit panicking job");
    let status = wait_terminal(&runtime, first.id(), BOUND);
    assert!(matches!(&status.state, JobState::Failed));
    assert!(matches!(&status.compute_state, JobState::Failed));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::WorkerPanicked)
    ));
    assert!(status.metrics.worker_panicked);
    assert!(!status.result_available);
    assert!(status.result.is_none());
    assert!(hook.seen_phases().contains(&"running"));
    let empty = runtime
        .next_page(&page_request(first.id(), None))
        .expect("panicked job terminal page");
    assert!(empty.page.items.is_empty());
    assert!(!empty.page.has_more);
    assert!(empty.page.next_cursor.is_none());
    assert_eq!(empty.progress.state, ConsumptionState::Drained);
    assert!(empty.progress.drained);
    assert_eq!(empty.progress.pages_served, 1);
    let empty_repeat = runtime
        .next_page(&page_request(first.id(), None))
        .expect("repeat terminal page");
    assert_eq!(empty_repeat.progress.pages_served, 1);
    assert_eq!(empty_repeat.page.items.len(), 0);
    let err = runtime
        .next_page(&page_request(
            first.id(),
            Some(PageLimit {
                max_items: 0,
                max_bytes: 1_048_576,
            }),
        ))
        .expect_err_no_debug("max_items=0 on terminal page");
    assert_eq!(err.code, SdkErrorCode::InvalidRequest);
    assert_eq!(err.field.as_deref(), Some("limit.max_items"));
    let err = runtime
        .next_page(&page_request(
            first.id(),
            Some(PageLimit {
                max_items: 1,
                max_bytes: 0,
            }),
        ))
        .expect_err_no_debug("max_bytes=0 on terminal page");
    assert_eq!(err.code, SdkErrorCode::LimitExceeded);
    assert_eq!(err.limit, Some(LimitKind::ReturnBytes));
    assert_eq!(err.field.as_deref(), Some("limit.max_bytes"));
    let err = runtime
        .next_page(&PageRequest {
            job_id: first.id().to_string(),
            cursor: Some("not-a-valid-cursor".to_string()),
            limit: None,
            wait_ms: 0,
        })
        .expect_err_no_debug("cursor on terminal page");
    assert_eq!(err.code, SdkErrorCode::InvalidCursor);
    assert_eq!(err.field.as_deref(), Some("cursor"));
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.live_workers, 1);
    assert_eq!(snapshot.spawned_workers, 1);
    assert_eq!(snapshot.active_jobs, 0);
    let receipt = first.release().expect("release panicked job");
    assert!(receipt.released);
    assert!(matches!(&receipt.previous_state, JobState::Failed));
    assert!(matches!(
        &receipt.terminal,
        Some(TerminalReason::WorkerPanicked)
    ));

    let second = runtime
        .submit(
            tiny_request("after-panic"),
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
        )
        .expect("submit second");
    let status_second = wait_terminal(&runtime, second.id(), BOUND);
    assert!(matches!(&status_second.state, JobState::Completed));
    assert!(matches!(
        &status_second.terminal,
        Some(TerminalReason::Completed)
    ));
    assert!(status_second.result_available);
    assert!(second.release().expect("release second").released);

    // Panic on the Streaming phase for a streaming job.
    let stream_hook = Arc::new(PanicOnPhaseHook::new(JobPhase::Streaming));
    let stream_hooks: Arc<dyn JobHooks> = stream_hook.clone();
    let mut streamed = runtime
        .submit_with_hooks(
            csv_37_request_scope("panic-streaming", "fixture.csv"),
            JobOptions {
                ttl_ms: Some(60_000),
                stream: Some(stream_options(4, None)),
                ..JobOptions::default()
            },
            Some(stream_hooks),
        )
        .expect("submit streaming panicking job");
    let stream_job_id = streamed.id().to_string();
    let stream = streamed.take_stream().expect("stream receiver");
    let first_event = stream.recv_timeout(BOUND);
    let follow_up = stream.recv_timeout(BOUND);
    let status_streamed = wait_terminal(&runtime, streamed.id(), BOUND);
    match first_event {
        Ok(StreamEvent::Failed {
            job_id,
            error,
            delivered_items,
            remaining_items,
        }) => {
            assert_eq!(job_id, stream_job_id);
            assert_eq!(error.code, SdkErrorCode::WorkerPanicked);
            assert_eq!(delivered_items, 0);
            assert_eq!(remaining_items, 37);
        }
        other => panic!("expected WorkerPanicked Failed event, got {other:?}"),
    }
    assert!(
        matches!(follow_up, Err(StreamRecvError::Disconnected)),
        "stream must disconnect after Failed event, got {follow_up:?}"
    );
    assert!(matches!(&status_streamed.state, JobState::Failed));
    assert!(matches!(
        &status_streamed.terminal,
        Some(TerminalReason::WorkerPanicked)
    ));
    assert!(status_streamed.metrics.worker_panicked);
    assert!(matches!(
        &status_streamed.delivery_state,
        DeliveryState::AbortedCancelled
    ));
    assert!(stream_hook.seen_phases().contains(&"streaming"));
    let snapshot_after_stream_panic = runtime.snapshot();
    assert_eq!(snapshot_after_stream_panic.streams_active, 0);
    assert_eq!(snapshot_after_stream_panic.accounted_bytes, 0);

    drop(stream);
    assert!(streamed.release().expect("release streaming job").released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

#[cfg(feature = "directory")]
#[test]
fn max_snapshot_hash_bytes_budget() {
    let dir = TempDir::new("snapshot-budget");
    let left_root = dir.path().join("left");
    let right_root = dir.path().join("right");
    std::fs::create_dir_all(&left_root).unwrap();
    std::fs::create_dir_all(&right_root).unwrap();
    let size = 200 * 1024usize;
    std::fs::write(left_root.join("a.bin"), vec![b'a'; size]).unwrap();
    std::fs::write(right_root.join("a.bin"), vec![b'b'; size]).unwrap();

    let request = directory_request("snapshot-budget", &left_root, &right_root);
    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(60_000),
                max_snapshot_hash_bytes: Some(65_536),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    assert!(matches!(&status.state, JobState::Failed));
    assert!(matches!(&status.compute_state, JobState::Failed));
    assert!(matches!(
        &status.terminal,
        Some(TerminalReason::ResourceLimit { limit }) if *limit == LimitKind::ReadBytes
    ));
    let response = status.result.as_ref().expect("stored failed response");
    assert_eq!(response.status, ResponseStatus::Failed);
    match &response.outcome {
        CompareOutcome::Directory { report } => {
            assert_eq!(report.state, diff_sdk::scan::DirectoryState::Failed);
            let error = report
                .request_errors
                .first()
                .expect("snapshot budget request error");
            assert_eq!(error.code, ErrorCode::LimitExceeded);
            assert_eq!(error.limit, Some(LimitKind::ReadBytes));
        }
        other => panic!("expected directory outcome, got {other:?}"),
    }
    assert!(
        status.metrics.snapshot_bytes_hashed >= 131_072,
        "expected at least two attempted 64 KiB snapshot chunks, got {}",
        status.metrics.snapshot_bytes_hashed
    );
    assert!(
        status.metrics.bytes_read_total >= 131_072,
        "expected snapshot chunks also metered in bytes_read_total, got {}",
        status.metrics.bytes_read_total
    );

    let page = runtime
        .next_page(&page_request(handle.id(), None))
        .expect("failed terminal directory job yields empty failed page");
    assert_eq!(page.status, ResponseStatus::Failed);
    assert!(page.page.items.is_empty());
    assert!(!page.page.has_more);

    let receipt = handle.release().expect("release");
    assert!(receipt.released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.active_jobs, 0);
    assert_eq!(snapshot.accounted_bytes, 0);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

#[test]
fn concurrent_peak_accounted_bytes_covers_two_retained_jobs() {
    let hook = Arc::new(DoubleRunningGateHook::new(BOUND));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 2,
        queue_capacity: 8,
        ..JobConfig::default()
    });
    let first = runtime
        .submit_with_hooks(
            csv_37_request_scope("peak-a", "a.csv"),
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
            Some(hooks.clone()),
        )
        .expect("submit a");
    let second = runtime
        .submit_with_hooks(
            csv_37_request_scope("peak-b", "b.csv"),
            JobOptions {
                ttl_ms: Some(60_000),
                ..JobOptions::default()
            },
            Some(hooks),
        )
        .expect("submit b");
    assert!(
        wait_until(BOUND, || hook.entered_count() >= 2),
        "both workers must reach the Running phase"
    );
    let status_a = wait_terminal(&runtime, first.id(), BOUND);
    let status_b = wait_terminal(&runtime, second.id(), BOUND);
    assert!(matches!(&status_a.state, JobState::Completed));
    assert!(matches!(&status_b.state, JobState::Completed));
    let retained_a = status_a.metrics.retained_bytes;
    let retained_b = status_b.metrics.retained_bytes;
    assert!(retained_a > 0 && retained_b > 0);
    let snapshot_both = runtime.snapshot();
    assert_eq!(
        snapshot_both.accounted_bytes,
        retained_a + retained_b,
        "both completed jobs must be retained simultaneously"
    );
    assert!(
        snapshot_both.peak_accounted_bytes >= snapshot_both.accounted_bytes,
        "runtime peak {} must cover combined retained bytes {}",
        snapshot_both.peak_accounted_bytes,
        snapshot_both.accounted_bytes
    );
    assert!(
        snapshot_both.peak_accounted_bytes > retained_a.max(retained_b),
        "runtime peak must exceed a single job's retained bytes"
    );

    let receipt_a = first.release().expect("release a");
    assert!(receipt_a.released);
    let snapshot_after_a = runtime.snapshot();
    assert_eq!(snapshot_after_a.accounted_bytes, retained_b);
    let receipt_b = second.release().expect("release b");
    assert!(receipt_b.released);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot.accounted_bytes, 0);
    assert!(snapshot.peak_accounted_bytes >= retained_a + retained_b);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 2);
    assert_eq!(report.remaining_jobs, 0);
    assert!(report.all_clean);
}

#[test]
fn stream_options_defaults_contract() {
    let defaults = StreamOptions::default();
    assert_eq!(defaults.capacity, 4);
    assert_eq!(
        defaults.page_limit,
        PageLimit {
            max_items: 64,
            max_bytes: 1_048_576,
        }
    );
    assert_eq!(defaults.page_limit, PageLimit::default());
    assert_eq!(defaults.output_budget_bytes, None);
    assert_eq!(
        serde_json::from_str::<StreamOptions>("{}").expect("serde defaults"),
        defaults
    );
    let config = JobConfig::default();
    assert_eq!(config.default_stream_capacity, 4);
    assert_eq!(config.default_page, PageLimit::default());
    assert_eq!(JobOptions::default().page, None);
    assert_eq!(
        serde_json::from_str::<JobOptions>("{}").expect("job options serde defaults"),
        JobOptions::default()
    );
}

// ---------------------------------------------------------------------------
// Unused helper type anchors (keeps imports honest if contract evolves)
// ---------------------------------------------------------------------------

#[allow(dead_code)]
fn type_anchors(
    _handle: Option<JobHandle>,
    _release: Option<ReleaseReceipt>,
    _snapshot: Option<RuntimeSnapshot>,
    _shutdown: Option<ShutdownReport>,
    _page: Option<PageResponse>,
) {
}

// ---------------------------------------------------------------------------
// AUD regression coverage (W5-CR02): implicit drop, Files read parity,
// bounded release, lazy TTL sweep, and shutdown terminal-event ordering.
// ---------------------------------------------------------------------------

/// AUD-001: creating and dropping a two-worker runtime 200 times without ever
/// calling `shutdown()` must never panic (notably never `join` a worker from
/// its own thread) or deadlock. Each round submits two tiny inline jobs and
/// drops the runtime immediately, exercising the worker self-join guard on the
/// `RuntimeOwner` drop path.
#[test]
fn aud001_concurrent_implicit_drop_200_rounds() {
    for round in 0..200u32 {
        let runtime = JobRuntime::new(JobConfig {
            workers: 2,
            ..JobConfig::default()
        })
        .expect("runtime builds each round");
        let left = runtime
            .submit(
                tiny_request(&format!("drop-left-{round}")),
                JobOptions::default(),
            )
            .expect("submit left job");
        let right = runtime
            .submit(
                tiny_request(&format!("drop-right-{round}")),
                JobOptions::default(),
            )
            .expect("submit right job");
        assert_ne!(left.id(), right.id(), "each round must get distinct ids");
        // Drop the runtime WITHOUT calling shutdown(); RuntimeOwner::drop stops
        // and joins the workers. No explicit wait, no release, no shutdown.
        drop(runtime);
    }
}

/// AUD-015: a synchronous `compare` of a `Files` pair whose inputs exceed
/// `limits.read_bytes` must fail with `LimitExceeded`/`ReadBytes`, and a
/// `CompareMode::Quick` `Files` comparison must produce identical
/// status/outcome whether run synchronously or through the async job runtime.
#[test]
fn aud015_sync_files_read_bytes_and_quick_parity() {
    let dir = TempDir::new("aud015-files-read");
    let left_path = dir.path().join("left.bin");
    let right_path = dir.path().join("right.bin");
    // 256 bytes each, comfortably above the read_bytes cap of 32.
    std::fs::write(&left_path, vec![b'a'; 256]).unwrap();
    std::fs::write(&right_path, vec![b'b'; 256]).unwrap();

    // Exact mode with a tiny read budget must exceed the read_bytes limit.
    let mut exact = files_request("aud015-exact", &left_path, &right_path);
    exact.request.limits = Limits {
        read_bytes: 32,
        ..Limits::default()
    };
    let exact_response = compare(&exact);
    assert_eq!(exact_response.status, ResponseStatus::Failed);
    assert_eq!(
        response_limit(&exact_response),
        Some(LimitKind::ReadBytes),
        "Exact mode over a 256-byte pair with read_bytes=32 must hit the read budget"
    );
    match &exact_response.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::LimitExceeded);
            assert_eq!(error.limit, Some(LimitKind::ReadBytes));
        }
        CompareOutcome::Pair { result } => {
            assert!(result.errors.iter().any(|error| {
                error.code == ErrorCode::LimitExceeded && error.limit == Some(LimitKind::ReadBytes)
            }));
        }
        other => panic!("expected Error or Pair outcome for read_bytes limit, got {other:?}"),
    }

    // Quick mode never reads content, so the same read_bytes cap must not
    // affect it. Sync and async must agree on status and outcome.
    let mut quick = files_request("aud015-quick", &left_path, &right_path);
    quick.request.mode = CompareMode::Quick;
    quick.request.limits = Limits {
        read_bytes: 32,
        ..Limits::default()
    };
    let quick_sync = compare(&quick);

    let (runtime, _clock) = runtime_default();
    let handle = runtime
        .submit(quick, JobOptions::default())
        .expect("submit quick job");
    let status = wait_terminal(&runtime, handle.id(), BOUND);
    let async_result = status.result.expect("quick job stores a summary result");

    assert_eq!(
        quick_sync.status, async_result.status,
        "Quick mode sync/async status must match"
    );
    assert_eq!(
        quick_sync.outcome, async_result.outcome,
        "Quick mode sync/async outcome must match"
    );

    assert!(handle.release().expect("release").released);
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

/// AUD-016: releasing a job whose worker is blocked at the `Running` phase must
/// return within the configured `default_cancel_wait_ms` window. The old
/// hardcoded 5000ms floor is gone, so a 50ms window must finish in well under
/// 2000ms even though the worker is still running when `release` returns.
#[test]
fn aud016_bounded_release_honors_short_cancel_wait() {
    let hook = Arc::new(PhaseGateHook::new(JobPhase::Running, BOUND));
    let hooks: Arc<dyn JobHooks> = hook.clone();
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        default_cancel_wait_ms: 50,
        ..JobConfig::default()
    });
    let handle = runtime
        .submit_with_hooks(tiny_request("aud016"), JobOptions::default(), Some(hooks))
        .expect("submit");
    assert!(
        hook.gate().wait_entered(BOUND),
        "worker must be blocked at the Running phase before release"
    );

    let start = Instant::now();
    let receipt = runtime.release(handle.id()).expect("bounded release");
    let elapsed = start.elapsed();

    assert!(receipt.released, "release must report released == true");
    assert!(
        elapsed < Duration::from_millis(2000),
        "release must honor the 50ms cancel wait, not a 5000ms floor; took {elapsed:?}"
    );

    // Let the blocked worker exit cleanly so shutdown is clean.
    hook.gate().release();
    let report = runtime.shutdown();
    assert_eq!(report.joined_workers, 1);
    assert!(report.all_clean);
}

/// AUD-017: with `max_retained_jobs: 2` and `default_ttl_ms: 1000`, a third
/// submission before expiry is rejected with `QueueFull`. After the clock is
/// advanced past expiry, the next submission lazily sweeps the two expired
/// jobs (freeing their retained bytes) so the third succeeds; the swept jobs
/// report `JobExpired` on paging and `expired == true` on status.
#[test]
fn aud017_ttl_lazy_sweep_frees_retained_bytes_and_caps_registry() {
    let (runtime, clock) = runtime_with(JobConfig {
        max_retained_jobs: 2,
        default_ttl_ms: 1_000,
        ..JobConfig::default()
    });
    let first = runtime
        .submit(tiny_request("aud017-1"), JobOptions::default())
        .expect("submit first");
    let second = runtime
        .submit(tiny_request("aud017-2"), JobOptions::default())
        .expect("submit second");
    let status_first = wait_terminal(&runtime, first.id(), BOUND);
    let status_second = wait_terminal(&runtime, second.id(), BOUND);
    assert!(matches!(&status_first.state, JobState::Completed));
    assert!(matches!(&status_second.state, JobState::Completed));

    let snapshot = runtime.snapshot();
    assert!(
        snapshot.accounted_bytes > 0,
        "two completed jobs must retain bytes"
    );
    assert_eq!(
        snapshot.retained_jobs, 2,
        "registry holds exactly the two retained jobs"
    );

    // Registry cap is reached; a third job before expiry must be rejected.
    let error = runtime
        .submit(tiny_request("aud017-3"), JobOptions::default())
        .expect_err_no_debug("third job before expiry must be rejected");
    assert_eq!(error.code, SdkErrorCode::QueueFull);
    let field = error.field.as_deref().unwrap_or("");
    assert!(
        matches!(field, "queue" | "max_retained_jobs" | "retained_jobs"),
        "unexpected QueueFull field for max_retained_jobs: {field}"
    );

    // Advance past the TTL without releasing; the next submit lazily sweeps.
    clock.advance_ms(2_000);
    let third = runtime
        .submit(tiny_request("aud017-3"), JobOptions::default())
        .expect("third job succeeds after lazy TTL sweep evicts the two expired jobs");
    let status_third = wait_terminal(&runtime, third.id(), BOUND);
    assert!(matches!(&status_third.state, JobState::Completed));

    // The swept jobs are gone from the live registry and report as expired.
    let error = runtime
        .next_page(&page_request(first.id(), None))
        .expect_err_no_debug("expired job cannot be paged");
    assert_eq!(error.code, SdkErrorCode::JobExpired);
    let error = runtime
        .next_page(&page_request(second.id(), None))
        .expect_err_no_debug("expired job cannot be paged");
    assert_eq!(error.code, SdkErrorCode::JobExpired);
    assert!(runtime.status(first.id()).expect("expired status").expired);
    assert!(runtime.status(second.id()).expect("expired status").expired);

    assert!(third.release().expect("release third").released);
    let report = runtime.shutdown();
    assert!(report.all_clean);
}

/// AUD-032: shutting down the runtime while a low-capacity stream is mid-flight
/// must still deliver a terminal `StreamEvent::Failed` (or `Completed`) to the
/// connected receiver before the channel disconnects, rather than silently
/// dropping the stream without a terminal event.
#[test]
fn aud032_shutdown_emits_terminal_failed_before_disconnect() {
    let (runtime, _clock) = runtime_with(JobConfig {
        workers: 1,
        queue_capacity: 4,
        ..JobConfig::default()
    });
    let options = JobOptions {
        ttl_ms: Some(60_000),
        stream: Some(stream_options(1, None)),
        ..JobOptions::default()
    };
    let mut handle = runtime
        .submit(csv_37_request_scope("aud032", "fixture.csv"), options)
        .expect("submit");
    let stream = handle.take_stream().expect("stream receiver");
    let first = stream.recv_timeout(BOUND).expect_event("first page event");
    assert!(matches!(first, StreamEvent::Page { .. }));

    // Shut down while the producer may be mid-stream / blocked on the channel.
    runtime.shutdown();

    // Drain the remaining events. Whatever the interleaving, a connected
    // receiver must observe a terminal event before Disconnected.
    let mut saw_terminal = false;
    for _ in 0..64 {
        match stream.recv_timeout(BOUND) {
            Ok(StreamEvent::Page { .. }) => continue,
            Ok(StreamEvent::Completed { .. }) => {
                saw_terminal = true;
                break;
            }
            Ok(StreamEvent::Failed { .. }) => {
                saw_terminal = true;
                break;
            }
            Err(StreamRecvError::Timeout) => continue,
            Err(StreamRecvError::Disconnected) => break,
        }
    }
    assert!(
        saw_terminal,
        "shutdown must deliver a terminal Failed/Completed event before disconnect"
    );
    drop(stream);
}
