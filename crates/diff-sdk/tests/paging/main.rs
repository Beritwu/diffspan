//! G2.2 T11 / V11 paging integration tests.
//!
//! All tests exercise only the public `diff_sdk` API (frozen G2.2 job/page
//! surface plus `compare`) with `std` and `serde_json`. The deterministic
//! 37-change CSV fixture is verified through `compare` before paging.
//!
//! Every wait is bounded: `next_page` calls carry a finite `wait_ms` and
//! retries are capped. Temporary directories live under
//! `std::env::temp_dir()` with unique names and are removed by `Drop`.

#![allow(clippy::result_large_err)]

use diff_sdk::{
    compare, Basis, ByteInput, BytesVerdict, ChangeKind, CompareInput, CompareMode, CompareOutcome,
    CompareRequest, CompareResponse, CompareResult, ConsumptionState, ContentRevision,
    CoverageState, CsvRules, Importance, JobClock, JobConfig, JobHandle, JobOptions, JobRuntime,
    JobState, JobStatus, LimitKind, Limits, ManualClock, PageItem, PageLimit, PageRequest,
    PageResponse, ProfileRef, ResponseStatus, RunState, SdkError, SdkErrorCode, SdkRequest,
    SemanticVerdict, Side, SourceInput, TerminalReason, SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const T0: u64 = 1_700_000_000_000;
const ROWS: usize = 37;
const DEFAULT_MAX_BYTES: u64 = 1_048_576;
const SCOPE: &str = "review/rows.csv";
const PROFILE_ID: &str = "csv-score";
const RULE_REVISION: &str = "1";
const ORDER_VERSION: &str = "path-then-ordinal-v1";

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Temp dir helpers
// ---------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-paging-{label}-{}-{nonce}-{seq}",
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

#[cfg(feature = "directory")]
fn write_file_with_mtime(path: &Path, bytes: &[u8], seconds: u64) {
    use std::time::UNIX_EPOCH;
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
    use std::time::UNIX_EPOCH;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(all(feature = "directory", not(windows)))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    use std::time::UNIX_EPOCH;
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

// ---------------------------------------------------------------------------
// Fixture and request helpers
// ---------------------------------------------------------------------------

fn csv_rules(tolerance: &str) -> CsvRules {
    CsvRules::decimal_score("id", "score", tolerance)
}

/// Deterministic CSV fixture with `count` changed rows: left `i.00`, right
/// `i.50`, difference 0.50 above the 0.05 tolerance, so every row is a major
/// semantic change in the `score` column.
fn csv_fixture_rows(count: usize) -> (String, String) {
    let mut left = String::from("id,score\n");
    let mut right = String::from("id,score\n");
    for index in 0..count {
        left.push_str(&format!("k{index:02},{index}.00\n"));
        right.push_str(&format!("k{index:02},{index}.50\n"));
    }
    (left, right)
}

fn fixture_csv() -> (String, String) {
    csv_fixture_rows(ROWS)
}

#[allow(clippy::too_many_arguments)]
fn fixture_request_with(
    id: &str,
    left: &str,
    right: &str,
    profile_id: &str,
    rule_revision: &str,
    tolerance: &str,
    max_changes: Option<u64>,
) -> SdkRequest {
    let mut request = CompareRequest::new(
        id,
        SCOPE,
        CompareMode::Semantic,
        SourceInput::new("left/review.csv"),
        SourceInput::new("right/review.csv"),
    )
    .with_csv_rules(csv_rules(tolerance))
    .with_profile(ProfileRef::new(profile_id, rule_revision));
    if let Some(max_changes) = max_changes {
        request = request.with_limits(Limits {
            max_changes,
            ..Limits::default()
        });
    }
    SdkRequest {
        format: None,
        request,
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

fn fixture_request(id: &str, left: &str, right: &str) -> SdkRequest {
    fixture_request_with(id, left, right, PROFILE_ID, RULE_REVISION, "0.05", None)
}

fn pair_result(response: &CompareResponse) -> &CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("expected pair outcome, got {other:?}"),
    }
}

fn json_value<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).expect("serialize value")
}

fn item_cost(item: &PageItem) -> u64 {
    serde_json::to_vec(item).expect("serialize item").len() as u64
}

fn reference_items(reference: &CompareResponse) -> Vec<PageItem> {
    let result = pair_result(reference);
    result
        .changes
        .iter()
        .enumerate()
        .map(|(index, change)| PageItem {
            ordinal: index as u64,
            path: SCOPE.to_string(),
            change_index: index as u64,
            change: change.clone(),
        })
        .collect()
}

fn assert_fixture_reference(reference: &CompareResponse) {
    assert_eq!(reference.schema_version, SCHEMA_VERSION);
    assert_eq!(reference.request_id.as_deref(), Some("v11-ref"));
    assert_eq!(reference.format.as_deref(), Some("csv"));
    assert_eq!(reference.status, ResponseStatus::Completed);
    assert!(reference.read_only);
    assert!(!reference.applicable);

    let result = pair_result(reference);
    assert_eq!(
        result.validate(),
        Ok(()),
        "reference result must satisfy safety invariants"
    );
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.bytes.verdict, BytesVerdict::Different);
    assert_eq!(result.semantic.verdict, SemanticVerdict::Different);
    assert_eq!(result.semantic.basis, Basis::CsvCells);
    assert_eq!(result.adapter_version.as_deref(), Some("csv-table/1"));
    assert_eq!(result.profile_id, PROFILE_ID);
    assert_eq!(result.rule_revision, RULE_REVISION);
    assert_eq!(result.coverage.state, CoverageState::Complete);
    assert_eq!(result.changes.len(), ROWS);
    assert_eq!(result.total_changes, Some(ROWS as u64));
    assert!(!result.changes_truncated);
    assert!(!result.has_more);

    let (left_text, right_text) = fixture_csv();
    let mut seen = [false; ROWS];
    for change in &result.changes {
        let key = change.row_key.as_deref().expect("row_key");
        let index: usize = key
            .strip_prefix('k')
            .expect("row key prefix")
            .parse()
            .expect("row key index");
        assert!(index < ROWS, "row key index {index} out of range");
        assert!(!seen[index], "duplicate row key {key}");
        seen[index] = true;
        let expected_left = format!("{index}.00");
        let expected_right = format!("{index}.50");
        assert_eq!(change.kind, ChangeKind::Changed);
        assert_eq!(change.importance, Importance::Major);
        assert_eq!(change.column.as_deref(), Some("score"));
        assert_eq!(change.left_value.as_deref(), Some(expected_left.as_str()));
        assert_eq!(change.right_value.as_deref(), Some(expected_right.as_str()));
        assert_eq!(change.left_record, Some(index as u64 + 1));
        assert_eq!(change.right_record, Some(index as u64 + 1));
        let left = change.left.as_ref().expect("left location");
        let right = change.right.as_ref().expect("right location");
        assert!(left.span.end > left.span.start);
        assert!(right.span.end > right.span.start);
        assert_eq!(
            &left_text[left.span.start as usize..left.span.end as usize],
            expected_left
        );
        assert_eq!(
            &right_text[right.span.start as usize..right.span.end as usize],
            expected_right
        );
    }
    assert!(seen.iter().all(|seen| *seen), "all 37 row keys present");
}

// ---------------------------------------------------------------------------
// Runtime helpers
// ---------------------------------------------------------------------------

struct Harness {
    runtime: JobRuntime,
    clock: Arc<ManualClock>,
}

impl Harness {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::new(T0));
        let dyn_clock: Arc<dyn JobClock> = clock.clone();
        let runtime =
            JobRuntime::with_clock(JobConfig::default(), dyn_clock).expect("create job runtime");
        Self { runtime, clock }
    }

    fn submit(&self, request: SdkRequest, ttl_ms: Option<u64>) -> JobHandle {
        self.runtime
            .submit(request, job_options(ttl_ms))
            .expect("submit job")
    }

    fn shutdown(self) {
        let _ = self.runtime.shutdown();
    }
}

fn job_options(ttl_ms: Option<u64>) -> JobOptions {
    JobOptions {
        ttl_ms,
        deadline_ms: None,
        max_total_read_bytes: None,
        max_snapshot_hash_bytes: None,
        page: None,
        stream: None,
    }
}

fn page_request(job_id: &str, cursor: Option<&str>, max_items: u32, max_bytes: u64) -> PageRequest {
    PageRequest {
        job_id: job_id.to_string(),
        cursor: cursor.map(str::to_string),
        limit: Some(PageLimit {
            max_items,
            max_bytes,
        }),
        wait_ms: 2_000,
    }
}

fn default_page_request(job_id: &str) -> PageRequest {
    PageRequest {
        job_id: job_id.to_string(),
        cursor: None,
        limit: None,
        wait_ms: 2_000,
    }
}

/// Bounded retry around `next_page`: a `job_not_ready` result is retried a
/// finite number of times (each call itself waits at most `wait_ms`).
fn retry_page<F>(mut call: F) -> Result<PageResponse, SdkError>
where
    F: FnMut() -> Result<PageResponse, SdkError>,
{
    for _ in 0..15 {
        match call() {
            Err(error) if error.code == SdkErrorCode::JobNotReady => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
    call()
}

fn next_page_ok(runtime: &JobRuntime, request: &PageRequest) -> PageResponse {
    retry_page(|| runtime.next_page(request))
        .unwrap_or_else(|error| panic!("next_page {request:?} failed: {error:?}"))
}

/// Bounded poll until the job leaves queued/running; fails the test instead of
/// hanging when the worker never reaches a terminal state.
fn wait_terminal_status(runtime: &JobRuntime, job_id: &str) -> JobStatus {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let status = runtime.status(job_id).expect("job status");
        if !matches!(status.state, JobState::Queued | JobState::Running) {
            return status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "job {job_id} did not reach a terminal state in time"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn collect_pages(
    runtime: &JobRuntime,
    job_id: &str,
    limit: &PageLimit,
    max_pages: usize,
) -> Vec<PageResponse> {
    let mut pages = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..max_pages {
        let request = PageRequest {
            job_id: job_id.to_string(),
            cursor: cursor.clone(),
            limit: Some(*limit),
            wait_ms: 2_000,
        };
        let response = next_page_ok(runtime, &request);
        let next_cursor = response.page.next_cursor.clone();
        let has_more = response.page.has_more;
        pages.push(response);
        if !has_more {
            return pages;
        }
        assert!(
            next_cursor.is_some(),
            "has_more page must carry next_cursor"
        );
        cursor = next_cursor;
    }
    panic!("pagination for {job_id} exceeded {max_pages} pages");
}

fn flatten_items(pages: &[PageResponse]) -> Vec<PageItem> {
    let mut items = Vec::new();
    for page in pages {
        items.extend(page.page.items.iter().cloned());
    }
    items
}

fn assert_items_match_reference(items: &[PageItem], expected: &[PageItem]) {
    assert_eq!(items.len(), expected.len(), "reassembled item count");
    for (index, (actual, want)) in items.iter().zip(expected.iter()).enumerate() {
        assert_eq!(actual.ordinal, index as u64, "ordinal at index {index}");
        assert_eq!(actual.ordinal, want.ordinal);
        assert_eq!(actual.path, want.path, "path at index {index}");
        assert_eq!(actual.change_index, want.change_index);
        assert_eq!(actual.change, want.change, "change at index {index}");
        assert_eq!(
            json_value(&actual.change),
            json_value(&want.change),
            "serialized change at index {index}"
        );
    }
}

fn assert_ordinals_complete(items: &[PageItem], expected_len: usize) {
    let mut ordinals: Vec<u64> = items.iter().map(|item| item.ordinal).collect();
    ordinals.sort_unstable();
    let unique: BTreeSet<u64> = ordinals.iter().copied().collect();
    assert_eq!(unique.len(), expected_len, "no duplicate ordinals");
    assert_eq!(ordinals, (0..expected_len as u64).collect::<Vec<_>>());
}

#[allow(clippy::too_many_arguments)]
fn assert_page_shape(
    response: &PageResponse,
    job_id: &str,
    request_id: &str,
    cursor_provided: bool,
    total: Option<u64>,
    available: u64,
    truncated: bool,
) {
    assert_eq!(response.schema_version, SCHEMA_VERSION);
    assert_eq!(response.job_id, job_id);
    assert_eq!(response.request_id.as_deref(), Some(request_id));
    assert_eq!(response.status, ResponseStatus::Completed);
    assert!(response.read_only);
    assert!(!response.applicable);
    assert_eq!(response.cursor_provided, cursor_provided);
    assert_eq!(response.page.order_version, ORDER_VERSION);
    assert_eq!(response.total_changes, total);
    assert_eq!(response.available_changes, available);
    assert_eq!(response.changes_truncated, truncated);
    assert_eq!(response.coverage_state, CoverageState::Complete);
    let page = &response.page;
    assert_eq!(
        page.items.len() as u64,
        page.end_ordinal_exclusive - page.start_ordinal
    );
    for (offset, item) in page.items.iter().enumerate() {
        assert_eq!(item.ordinal, page.start_ordinal + offset as u64);
    }
    let computed_bytes: u64 = page.items.iter().map(item_cost).sum();
    assert_eq!(page.returned_bytes, computed_bytes);
    assert_eq!(page.has_more, page.next_cursor.is_some());
}

fn tamper_cursor(cursor: &str) -> String {
    let mut chars: Vec<char> = cursor.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

// ---------------------------------------------------------------------------
// T11 / V11 tests
// ---------------------------------------------------------------------------

#[test]
fn v11_fixture_unpaged_reference_exactly_37_changes() {
    let (left, right) = fixture_csv();
    let reference = compare(&fixture_request("v11-ref", &left, &right));
    assert_fixture_reference(&reference);
}

#[test]
fn v11_page_lengths_1_7_64_reassemble_field_by_field() {
    let (left, right) = fixture_csv();
    let reference = compare(&fixture_request("v11-ref", &left, &right));
    assert_fixture_reference(&reference);
    let expected = reference_items(&reference);

    let harness = Harness::new();
    for len in [1u32, 7, 64] {
        let request_id = format!("v11-page-{len}");
        let handle = harness.submit(fixture_request(&request_id, &left, &right), Some(300_000));
        let job_id = handle.id().to_string();
        let limit = PageLimit {
            max_items: len,
            max_bytes: DEFAULT_MAX_BYTES,
        };
        let pages = collect_pages(&harness.runtime, &job_id, &limit, 100);
        let expected_pages = ROWS.div_ceil(len as usize);
        assert_eq!(pages.len(), expected_pages, "page count for len {len}");

        let mut next_start = 0u64;
        for (index, response) in pages.iter().enumerate() {
            let cursor_provided = index > 0;
            assert_page_shape(
                response,
                &job_id,
                &request_id,
                cursor_provided,
                Some(ROWS as u64),
                ROWS as u64,
                false,
            );
            assert_eq!(response.page.start_ordinal, next_start);
            let expected_len = if index + 1 == pages.len() {
                ROWS - (expected_pages - 1) * len as usize
            } else {
                len as usize
            };
            assert_eq!(response.page.items.len(), expected_len);
            assert_eq!(
                response.page.end_ordinal_exclusive,
                next_start + expected_len as u64
            );
            assert_eq!(response.page.limit_applied, limit);
            assert!(!response.page.budget_truncated);
            assert_eq!(response.page.has_more, index + 1 < pages.len());
            if response.page.has_more {
                assert!(response.page.next_cursor.is_some());
            } else {
                assert!(response.page.next_cursor.is_none());
            }
            let progress = &response.progress;
            assert_eq!(progress.pages_served, index as u64 + 1);
            assert_eq!(
                progress.items_emitted_total,
                next_start + expected_len as u64
            );
            assert_eq!(
                progress.highest_ordinal_served,
                Some(next_start + expected_len as u64 - 1)
            );
            assert_eq!(
                progress.next_ordinal_after_last_page,
                next_start + expected_len as u64
            );
            if index + 1 == pages.len() {
                assert_eq!(progress.state, ConsumptionState::Drained);
                assert!(progress.drained);
            } else {
                assert_eq!(progress.state, ConsumptionState::InProgress);
                assert!(!progress.drained);
            }
            next_start = response.page.end_ordinal_exclusive;
        }
        assert_eq!(next_start, ROWS as u64);

        let items = flatten_items(&pages);
        assert_items_match_reference(&items, &expected);
        for item in &items {
            assert_eq!(item.path, SCOPE);
            assert_eq!(item.change_index, item.ordinal);
        }
        assert_ordinals_complete(&items, ROWS);
    }
    harness.shutdown();
}

#[test]
fn v11_repeat_same_page_is_identical() {
    let (left, right) = fixture_csv();
    let harness = Harness::new();
    let handle = harness.submit(fixture_request("v11-repeat", &left, &right), Some(300_000));
    let job_id = handle.id().to_string();

    let first_request = page_request(&job_id, None, 7, DEFAULT_MAX_BYTES);
    let first = retry_page(|| harness.runtime.next_page(&first_request)).expect("first page");
    let first_again =
        retry_page(|| harness.runtime.next_page(&first_request)).expect("repeated first");
    assert_eq!(json_value(&first), json_value(&first_again));
    assert_eq!(first.page.items.len(), 7);
    assert_eq!(first.progress.pages_served, 1);
    assert_eq!(first.progress.items_emitted_total, 7);
    assert_eq!(first.progress.next_ordinal_after_last_page, 7);
    assert_eq!(first_again.progress, first.progress);

    let cursor = first.page.next_cursor.clone().expect("next cursor");
    let second_request = page_request(&job_id, Some(&cursor), 7, DEFAULT_MAX_BYTES);
    let second = retry_page(|| harness.runtime.next_page(&second_request)).expect("second page");
    let second_again =
        retry_page(|| harness.runtime.next_page(&second_request)).expect("repeated second");
    assert_eq!(json_value(&second), json_value(&second_again));
    assert!(second.cursor_provided);
    assert_eq!(second.page.start_ordinal, 7);
    assert_eq!(second.page.end_ordinal_exclusive, 14);
    assert_eq!(second.progress.pages_served, 2);
    assert_eq!(second.progress.items_emitted_total, 14);
    assert_eq!(second.progress.highest_ordinal_served, Some(13));
    assert_eq!(second.progress.next_ordinal_after_last_page, 14);
    assert_eq!(second_again.progress, second.progress);
    harness.shutdown();
}

#[test]
fn v11_empty_single_last_oversized_pages() {
    let (left, right) = fixture_csv();
    let reference = compare(&fixture_request("v11-ref", &left, &right));
    assert_fixture_reference(&reference);
    let expected = reference_items(&reference);

    let harness = Harness::new();

    // Empty result: identical inputs produce zero changes.
    let empty_request = fixture_request("v11-empty", &left, &left);
    let empty_reference = compare(&empty_request);
    assert_eq!(empty_reference.status, ResponseStatus::Completed);
    let empty_result = pair_result(&empty_reference);
    assert!(empty_result.changes.is_empty());
    assert_eq!(empty_result.total_changes, Some(0));
    assert!(!empty_result.changes_truncated);
    let empty_handle = harness.submit(empty_request, Some(300_000));
    let empty_job = empty_handle.id().to_string();
    let empty_page = next_page_ok(&harness.runtime, &default_page_request(&empty_job));
    assert_eq!(empty_page.schema_version, SCHEMA_VERSION);
    assert_eq!(empty_page.job_id, empty_job);
    assert_eq!(empty_page.request_id.as_deref(), Some("v11-empty"));
    assert_eq!(empty_page.status, ResponseStatus::Completed);
    assert!(empty_page.read_only);
    assert!(!empty_page.applicable);
    assert!(!empty_page.cursor_provided);
    assert_eq!(empty_page.page.order_version, ORDER_VERSION);
    assert_eq!(empty_page.page.start_ordinal, 0);
    assert_eq!(empty_page.page.end_ordinal_exclusive, 0);
    assert!(empty_page.page.items.is_empty());
    assert_eq!(empty_page.page.returned_bytes, 0);
    assert_eq!(empty_page.page.limit_applied, PageLimit::default());
    assert!(!empty_page.page.budget_truncated);
    assert_eq!(empty_page.page.next_cursor, None);
    assert!(!empty_page.page.has_more);
    assert_eq!(empty_page.total_changes, Some(0));
    assert_eq!(empty_page.available_changes, 0);
    assert!(!empty_page.changes_truncated);
    assert_eq!(empty_page.coverage_state, CoverageState::Complete);

    // Single change result.
    let (single_left, single_right) = csv_fixture_rows(1);
    let single_request = fixture_request("v11-single", &single_left, &single_right);
    let single_reference = compare(&single_request);
    assert_eq!(single_reference.status, ResponseStatus::Completed);
    let single_changes = &pair_result(&single_reference).changes;
    assert_eq!(single_changes.len(), 1);
    let single_expected = PageItem {
        ordinal: 0,
        path: SCOPE.to_string(),
        change_index: 0,
        change: single_changes[0].clone(),
    };
    let single_handle = harness.submit(single_request, Some(300_000));
    let single_job = single_handle.id().to_string();
    let single_page = next_page_ok(&harness.runtime, &default_page_request(&single_job));
    assert_page_shape(
        &single_page,
        &single_job,
        "v11-single",
        false,
        Some(1),
        1,
        false,
    );
    assert_eq!(single_page.page.start_ordinal, 0);
    assert_eq!(single_page.page.end_ordinal_exclusive, 1);
    assert_eq!(single_page.page.items.len(), 1);
    assert_eq!(
        json_value(&single_page.page.items[0]),
        json_value(&single_expected)
    );
    assert_eq!(
        single_page.page.returned_bytes,
        item_cost(&single_page.page.items[0])
    );
    assert_eq!(single_page.page.limit_applied, PageLimit::default());
    assert!(!single_page.page.budget_truncated);
    assert_eq!(single_page.page.next_cursor, None);
    assert!(!single_page.page.has_more);
    assert_eq!(single_page.progress.state, ConsumptionState::Drained);
    assert!(single_page.progress.drained);
    assert_eq!(single_page.progress.pages_served, 1);
    assert_eq!(single_page.progress.items_emitted_total, 1);
    assert_eq!(single_page.progress.highest_ordinal_served, Some(0));
    assert_eq!(single_page.progress.next_ordinal_after_last_page, 1);

    // Last page of a 7-item pagination: 37 = 5 * 7 + 2.
    let last_handle = harness.submit(fixture_request("v11-last", &left, &right), Some(300_000));
    let last_job = last_handle.id().to_string();
    let last_limit = PageLimit {
        max_items: 7,
        max_bytes: DEFAULT_MAX_BYTES,
    };
    let pages = collect_pages(&harness.runtime, &last_job, &last_limit, 20);
    assert_eq!(pages.len(), 6);
    let last = pages.last().expect("last page");
    assert_page_shape(
        last,
        &last_job,
        "v11-last",
        true,
        Some(ROWS as u64),
        ROWS as u64,
        false,
    );
    assert_eq!(last.page.start_ordinal, 35);
    assert_eq!(last.page.end_ordinal_exclusive, 37);
    assert_eq!(last.page.items.len(), 2);
    assert_eq!(last.page.items[0].ordinal, 35);
    assert_eq!(last.page.items[1].ordinal, 36);
    assert!(!last.page.has_more);
    assert_eq!(last.page.next_cursor, None);
    assert_eq!(last.page.limit_applied, last_limit);
    assert_eq!(last.progress.state, ConsumptionState::Drained);
    assert!(last.progress.drained);
    assert_eq!(last.progress.pages_served, 6);
    assert_eq!(last.progress.items_emitted_total, 37);
    assert_eq!(last.progress.highest_ordinal_served, Some(36));
    assert_eq!(last.progress.next_ordinal_after_last_page, 37);

    // Oversized page request (more capacity than items): one drained page.
    let big_handle = harness.submit(fixture_request("v11-big", &left, &right), Some(300_000));
    let big_job = big_handle.id().to_string();
    let big_limit = PageLimit {
        max_items: 1_000,
        max_bytes: 10_000_000,
    };
    let big_pages = collect_pages(&harness.runtime, &big_job, &big_limit, 2);
    assert_eq!(big_pages.len(), 1);
    let big = &big_pages[0];
    assert_page_shape(
        big,
        &big_job,
        "v11-big",
        false,
        Some(ROWS as u64),
        ROWS as u64,
        false,
    );
    assert_eq!(big.page.start_ordinal, 0);
    assert_eq!(big.page.end_ordinal_exclusive, 37);
    assert_eq!(big.page.items.len(), ROWS);
    assert_eq!(big.page.limit_applied, big_limit);
    assert!(!big.page.budget_truncated);
    assert!(!big.page.has_more);
    assert_eq!(big.page.next_cursor, None);
    let expected_bytes: u64 = expected.iter().map(item_cost).sum();
    assert_eq!(big.page.returned_bytes, expected_bytes);
    assert_items_match_reference(&big.page.items, &expected);
    assert_eq!(big.progress.state, ConsumptionState::Drained);
    assert!(big.progress.drained);
    assert_eq!(big.progress.pages_served, 1);
    assert_eq!(big.progress.items_emitted_total, 37);
    assert_eq!(big.progress.highest_ordinal_served, Some(36));
    assert_eq!(big.progress.next_ordinal_after_last_page, 37);
    harness.shutdown();
}

#[test]
fn v11_page_limits_max_items_zero_and_max_bytes() {
    let (left, right) = fixture_csv();
    let reference = compare(&fixture_request("v11-ref", &left, &right));
    assert_fixture_reference(&reference);
    let expected = reference_items(&reference);
    let costs: Vec<u64> = expected.iter().map(item_cost).collect();

    let harness = Harness::new();
    let handle = harness.submit(fixture_request("v11-limits", &left, &right), Some(300_000));
    let job_id = handle.id().to_string();
    // Wait for completion through one bounded page request.
    let _ready = next_page_ok(&harness.runtime, &default_page_request(&job_id));

    // max_items = 0.
    let error = harness
        .runtime
        .next_page(&page_request(&job_id, None, 0, DEFAULT_MAX_BYTES))
        .expect_err("max_items 0 must fail");
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
    assert_eq!(error.field.as_deref(), Some("limit.max_items"));

    // max_bytes = 0.
    let error = harness
        .runtime
        .next_page(&page_request(&job_id, None, 64, 0))
        .expect_err("max_bytes 0 must fail");
    assert_eq!(error.code, SdkErrorCode::LimitExceeded);
    assert_eq!(error.limit, Some(LimitKind::ReturnBytes));
    assert_eq!(error.field.as_deref(), Some("limit.max_bytes"));

    // max_bytes too small for the first item (cost of ordinal 0 is > 1).
    assert!(costs[0] > 1);
    let error = harness
        .runtime
        .next_page(&page_request(&job_id, None, 64, 1))
        .expect_err("max_bytes 1 must fail");
    assert_eq!(error.code, SdkErrorCode::LimitExceeded);
    assert_eq!(error.limit, Some(LimitKind::ReturnBytes));
    assert_eq!(error.field.as_deref(), Some("limit.max_bytes"));
    assert!(!error.message.is_empty());
    assert!(
        error.message.contains('0') && error.message.contains('1'),
        "message should mention ordinal/cost/budget: {}",
        error.message
    );

    // Partial fit: budget exactly fits the first three items, not the fourth.
    let budget = costs[0] + costs[1] + costs[2];
    assert!(costs[3] > 0);
    let partial_handle =
        harness.submit(fixture_request("v11-partial", &left, &right), Some(300_000));
    let partial_job = partial_handle.id().to_string();
    let limit = PageLimit {
        max_items: 64,
        max_bytes: budget,
    };
    let first_request = PageRequest {
        job_id: partial_job.clone(),
        cursor: None,
        limit: Some(limit),
        wait_ms: 2_000,
    };
    let first = next_page_ok(&harness.runtime, &first_request);
    assert_page_shape(
        &first,
        &partial_job,
        "v11-partial",
        false,
        Some(ROWS as u64),
        ROWS as u64,
        false,
    );
    assert_eq!(first.page.start_ordinal, 0);
    assert_eq!(first.page.end_ordinal_exclusive, 3);
    assert_eq!(first.page.items.len(), 3);
    assert_eq!(first.page.returned_bytes, budget);
    assert_eq!(first.page.limit_applied, limit);
    assert!(first.page.budget_truncated);
    assert!(first.page.has_more);
    assert!(first.page.next_cursor.is_some());
    assert_eq!(json_value(&first.page.items[0]), json_value(&expected[0]));
    assert_eq!(json_value(&first.page.items[1]), json_value(&expected[1]));
    assert_eq!(json_value(&first.page.items[2]), json_value(&expected[2]));
    assert_eq!(first.progress.state, ConsumptionState::InProgress);
    assert!(!first.progress.drained);
    assert_eq!(first.progress.pages_served, 1);
    assert_eq!(first.progress.items_emitted_total, 3);
    assert_eq!(first.progress.next_ordinal_after_last_page, 3);

    // Drain the remaining pages under the same byte budget.
    let mut items: Vec<PageItem> = first.page.items.clone();
    let mut cursor = first.page.next_cursor.clone();
    let mut guard = 0usize;
    loop {
        guard += 1;
        assert!(guard <= 40, "partial-fit pagination did not drain");
        let request = PageRequest {
            job_id: partial_job.clone(),
            cursor: cursor.clone(),
            limit: Some(limit),
            wait_ms: 2_000,
        };
        let page = next_page_ok(&harness.runtime, &request);
        assert_eq!(page.page.limit_applied, limit);
        assert!(page.page.returned_bytes <= budget);
        assert!(!page.page.items.is_empty());
        items.extend(page.page.items.iter().cloned());
        if !page.page.has_more {
            assert_eq!(page.page.next_cursor, None);
            assert_eq!(page.progress.state, ConsumptionState::Drained);
            assert!(page.progress.drained);
            assert_eq!(page.progress.items_emitted_total, ROWS as u64);
            assert_eq!(page.progress.next_ordinal_after_last_page, ROWS as u64);
            break;
        }
        assert!(page.page.next_cursor.is_some());
        cursor = page.page.next_cursor.clone();
    }
    assert_items_match_reference(&items, &expected);
    assert_ordinals_complete(&items, ROWS);
    harness.shutdown();
}

#[test]
fn v11_sequence_zero_one_two_cursor_positions() {
    let (left, right) = fixture_csv();
    let reference = compare(&fixture_request("v11-ref", &left, &right));
    assert_fixture_reference(&reference);
    let expected = reference_items(&reference);

    let harness = Harness::new();
    let handle = harness.submit(fixture_request("v11-seq", &left, &right), Some(300_000));
    let job_id = handle.id().to_string();

    // No cursor starts at ordinal 0; max_items = 1 yields just item 0.
    let first = next_page_ok(
        &harness.runtime,
        &page_request(&job_id, None, 1, DEFAULT_MAX_BYTES),
    );
    assert_page_shape(
        &first,
        &job_id,
        "v11-seq",
        false,
        Some(ROWS as u64),
        ROWS as u64,
        false,
    );
    assert_eq!(first.page.start_ordinal, 0);
    assert_eq!(first.page.end_ordinal_exclusive, 1);
    assert_eq!(first.page.items.len(), 1);
    assert_eq!(first.page.items[0].ordinal, 0);
    assert_eq!(json_value(&first.page.items[0]), json_value(&expected[0]));
    assert!(first.page.has_more);
    let cursor_after_item_zero = first.page.next_cursor.clone().expect("cursor after 0");

    // The cursor after item 0 with max_items = 2 returns items 1 and 2.
    let second = next_page_ok(
        &harness.runtime,
        &page_request(&job_id, Some(&cursor_after_item_zero), 2, DEFAULT_MAX_BYTES),
    );
    assert_page_shape(
        &second,
        &job_id,
        "v11-seq",
        true,
        Some(ROWS as u64),
        ROWS as u64,
        false,
    );
    assert_eq!(second.page.start_ordinal, 1);
    assert_eq!(second.page.end_ordinal_exclusive, 3);
    assert_eq!(second.page.items.len(), 2);
    assert_eq!(second.page.items[0].ordinal, 1);
    assert_eq!(second.page.items[1].ordinal, 2);
    assert_eq!(json_value(&second.page.items[0]), json_value(&expected[1]));
    assert_eq!(json_value(&second.page.items[1]), json_value(&expected[2]));
    assert!(second.page.has_more);
    let cursor_after_item_two = second.page.next_cursor.clone().expect("cursor after 2");

    // Following that cursor with max_items = 1 returns item 3.
    let third = next_page_ok(
        &harness.runtime,
        &page_request(&job_id, Some(&cursor_after_item_two), 1, DEFAULT_MAX_BYTES),
    );
    assert_eq!(third.page.start_ordinal, 3);
    assert_eq!(third.page.end_ordinal_exclusive, 4);
    assert_eq!(third.page.items[0].ordinal, 3);
    assert!(third.cursor_provided);

    // A fresh job with max_items = 2 and no cursor starts at 0 (items 0, 1).
    let fresh = harness.submit(fixture_request("v11-seq-two", &left, &right), Some(300_000));
    let fresh_job = fresh.id().to_string();
    let from_start = next_page_ok(
        &harness.runtime,
        &page_request(&fresh_job, None, 2, DEFAULT_MAX_BYTES),
    );
    assert!(!from_start.cursor_provided);
    assert_eq!(from_start.page.start_ordinal, 0);
    assert_eq!(from_start.page.end_ordinal_exclusive, 2);
    let ordinals: Vec<u64> = from_start.page.items.iter().map(|i| i.ordinal).collect();
    assert_eq!(ordinals, vec![0, 1]);
    harness.shutdown();
}

#[test]
fn v11_cross_job_and_binding_change_cursor_errors() {
    let (left, right) = fixture_csv();
    let harness = Harness::new();

    let handle_a = harness.submit(fixture_request("v11-bind-a", &left, &right), Some(300_000));
    let job_a = handle_a.id().to_string();
    let first_a = next_page_ok(
        &harness.runtime,
        &page_request(&job_a, None, 1, DEFAULT_MAX_BYTES),
    );
    let cursor_a = first_a.page.next_cursor.clone().expect("cursor a");

    // Same input and rules, different job: the cursor is bound to job A.
    let handle_b = harness.submit(fixture_request("v11-bind-b", &left, &right), Some(300_000));
    let job_b = handle_b.id().to_string();
    let _ready_b = next_page_ok(
        &harness.runtime,
        &page_request(&job_b, None, 1, DEFAULT_MAX_BYTES),
    );
    let error = harness
        .runtime
        .next_page(&page_request(&job_b, Some(&cursor_a), 1, DEFAULT_MAX_BYTES))
        .expect_err("cross-job cursor must fail");
    assert_eq!(error.code, SdkErrorCode::InvalidCursor);
    assert_eq!(error.field.as_deref(), Some("cursor"));

    // Same input, changed rule_revision: binding digest differs.
    let handle_c = harness.submit(
        fixture_request_with("v11-bind-c", &left, &right, PROFILE_ID, "2", "0.05", None),
        Some(300_000),
    );
    let job_c = handle_c.id().to_string();
    let _ready_c = next_page_ok(
        &harness.runtime,
        &page_request(&job_c, None, 1, DEFAULT_MAX_BYTES),
    );
    let error = harness
        .runtime
        .next_page(&page_request(&job_c, Some(&cursor_a), 1, DEFAULT_MAX_BYTES))
        .expect_err("rule_revision binding cursor must fail");
    assert_eq!(error.code, SdkErrorCode::InvalidCursor);
    assert_eq!(error.field.as_deref(), Some("cursor"));

    // Same input, changed profile id: binding digest differs.
    let handle_d = harness.submit(
        fixture_request_with(
            "v11-bind-d",
            &left,
            &right,
            "csv-score-alt",
            RULE_REVISION,
            "0.05",
            None,
        ),
        Some(300_000),
    );
    let job_d = handle_d.id().to_string();
    let _ready_d = next_page_ok(
        &harness.runtime,
        &page_request(&job_d, None, 1, DEFAULT_MAX_BYTES),
    );
    let error = harness
        .runtime
        .next_page(&page_request(&job_d, Some(&cursor_a), 1, DEFAULT_MAX_BYTES))
        .expect_err("profile binding cursor must fail");
    assert_eq!(error.code, SdkErrorCode::InvalidCursor);
    assert_eq!(error.field.as_deref(), Some("cursor"));

    // Same profile, changed rules (tolerance): rules_digest differs.
    let handle_e = harness.submit(
        fixture_request_with(
            "v11-bind-e",
            &left,
            &right,
            PROFILE_ID,
            RULE_REVISION,
            "0.01",
            None,
        ),
        Some(300_000),
    );
    let job_e = handle_e.id().to_string();
    let _ready_e = next_page_ok(
        &harness.runtime,
        &page_request(&job_e, None, 1, DEFAULT_MAX_BYTES),
    );
    let error = harness
        .runtime
        .next_page(&page_request(&job_e, Some(&cursor_a), 1, DEFAULT_MAX_BYTES))
        .expect_err("rules binding cursor must fail");
    assert_eq!(error.code, SdkErrorCode::InvalidCursor);
    assert_eq!(error.field.as_deref(), Some("cursor"));

    // Tampered token on the owning job fails the integrity tag.
    let tampered = tamper_cursor(&cursor_a);
    assert_ne!(tampered, cursor_a);
    let error = harness
        .runtime
        .next_page(&page_request(&job_a, Some(&tampered), 1, DEFAULT_MAX_BYTES))
        .expect_err("tampered cursor must fail");
    assert_eq!(error.code, SdkErrorCode::InvalidCursor);
    assert_eq!(error.field.as_deref(), Some("cursor"));

    // Malformed and empty cursor tokens.
    for bad in ["not-a-valid-cursor", ""] {
        let error = harness
            .runtime
            .next_page(&page_request(&job_a, Some(bad), 1, DEFAULT_MAX_BYTES))
            .expect_err("malformed cursor must fail");
        assert_eq!(error.code, SdkErrorCode::InvalidCursor);
        assert_eq!(error.field.as_deref(), Some("cursor"));
    }

    // The valid cursor still works on job A afterwards.
    let ok = next_page_ok(
        &harness.runtime,
        &page_request(&job_a, Some(&cursor_a), 1, DEFAULT_MAX_BYTES),
    );
    assert_eq!(ok.page.start_ordinal, 1);
    assert_eq!(ok.page.items[0].ordinal, 1);
    harness.shutdown();
}

#[test]
fn v11_expiry_with_manual_clock() {
    let (left, right) = fixture_csv();
    let harness = Harness::new();
    let ttl_ms = 60_000u64;
    let handle = harness.submit(fixture_request("v11-expiry", &left, &right), Some(ttl_ms));
    let job_id = handle.id().to_string();

    let first = next_page_ok(
        &harness.runtime,
        &page_request(&job_id, None, 7, DEFAULT_MAX_BYTES),
    );
    assert_eq!(first.page.items.len(), 7);
    let cursor = first.page.next_cursor.clone().expect("cursor");

    let before = serde_json::to_value(handle.status().expect("status before expiry"))
        .expect("status serializes");
    assert_eq!(before["expired"], json!(false));
    assert_eq!(before["expires_at_unix_ms"], json!(T0 + ttl_ms));
    assert_eq!(before["state"], json!("completed"));

    // One millisecond before expiry the cursor still works.
    harness.clock.advance_ms(ttl_ms - 1);
    let second = next_page_ok(
        &harness.runtime,
        &page_request(&job_id, Some(&cursor), 7, DEFAULT_MAX_BYTES),
    );
    assert!(second.cursor_provided);
    assert_eq!(second.page.start_ordinal, 7);
    assert_eq!(second.page.end_ordinal_exclusive, 14);
    assert_eq!(second.page.items.len(), 7);

    // Past expiry: cursor requests fail with cursor_expired, plain requests
    // fail with job_expired, and status still answers with expired = true.
    harness.clock.advance_ms(2);
    let error = harness
        .runtime
        .next_page(&page_request(&job_id, Some(&cursor), 7, DEFAULT_MAX_BYTES))
        .expect_err("expired cursor must fail");
    assert_eq!(error.code, SdkErrorCode::CursorExpired);
    assert_eq!(error.field.as_deref(), Some("cursor"));
    let error = harness
        .runtime
        .next_page(&page_request(&job_id, None, 7, DEFAULT_MAX_BYTES))
        .expect_err("expired job must fail");
    assert_eq!(error.code, SdkErrorCode::JobExpired);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    let after = serde_json::to_value(handle.status().expect("status after expiry"))
        .expect("status serializes");
    assert_eq!(after["expired"], json!(true));
    harness.shutdown();
}

#[test]
fn v11_files_input_change_reports_stale_revision() {
    let dir = TempDir::new("files-stale");
    let left_path = dir.path().join("left.csv");
    let right_path = dir.path().join("right.csv");
    let (left_rows, right_rows) = csv_fixture_rows(3);
    write_file(&left_path, left_rows.as_bytes());
    write_file(&right_path, right_rows.as_bytes());

    let make_request = |id: &str| -> SdkRequest {
        let request = CompareRequest::new(
            id,
            "files/review.csv",
            CompareMode::Semantic,
            SourceInput::new("left/review.csv"),
            SourceInput::new("right/review.csv"),
        )
        .with_csv_rules(csv_rules("0.05"))
        .with_profile(ProfileRef::new(PROFILE_ID, RULE_REVISION));
        SdkRequest {
            format: None,
            request,
            input: CompareInput::Files {
                left_path: left_path.to_string_lossy().into_owned(),
                right_path: right_path.to_string_lossy().into_owned(),
            },
        }
    };
    let reference = compare(&make_request("v11-files-ref"));
    assert_eq!(reference.status, ResponseStatus::Completed);
    assert_eq!(pair_result(&reference).changes.len(), 3);

    let harness = Harness::new();
    let handle = harness.submit(make_request("v11-files-stale"), Some(300_000));
    let job_id = handle.id().to_string();
    let first = next_page_ok(
        &harness.runtime,
        &page_request(&job_id, None, 1, DEFAULT_MAX_BYTES),
    );
    assert_eq!(first.page.items.len(), 1);
    assert_eq!(first.page.start_ordinal, 0);
    assert!(first.page.has_more);
    let cursor = first.page.next_cursor.clone().expect("cursor");

    // Rewrite the left input after the first page was served.
    write_file(&left_path, b"id,score\nk00,9.00\nk01,1.00\nk02,2.00\n");
    let error = harness
        .runtime
        .next_page(&page_request(&job_id, Some(&cursor), 1, DEFAULT_MAX_BYTES))
        .expect_err("changed file must report stale_revision");
    assert_eq!(error.code, SdkErrorCode::StaleRevision);
    assert_eq!(error.field.as_deref(), Some("binding.left_revision"));

    let status =
        serde_json::to_value(handle.status().expect("stale status")).expect("status serializes");
    assert_eq!(status["state"], json!("stale"));
    assert_eq!(status["terminal"]["kind"], json!("input_stale"));
    harness.shutdown();
}

fn files_exact_request(
    id: &str,
    left_path: &std::path::Path,
    right_path: &std::path::Path,
) -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            id,
            "files/drift.txt",
            CompareMode::Exact,
            SourceInput::new("left/drift.txt"),
            SourceInput::new("right/drift.txt"),
        ),
        input: CompareInput::Files {
            left_path: left_path.to_string_lossy().into_owned(),
            right_path: right_path.to_string_lossy().into_owned(),
        },
    }
}

#[test]
fn v11_files_drift_beyond_read_bytes_is_stale_revision() {
    let dir = TempDir::new("files-drift-cap");
    let left_path = dir.path().join("left.txt");
    let right_path = dir.path().join("right.txt");
    write_file(&left_path, b"abc\n");
    write_file(&right_path, b"abd\n");
    let mut request = files_exact_request("v11-drift-cap", &left_path, &right_path);
    request.request.limits.read_bytes = 16;
    let harness = Harness::new();
    let handle = harness
        .runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(300_000),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    let status = wait_terminal_status(&harness.runtime, handle.id());
    assert_eq!(status.state, JobState::Completed, "initial job: {status:?}");

    // Grow the bound input past the per-side read_bytes cap after the job
    // completed. This is real drift and must be reported as stale_revision
    // (not silently read unbounded or left Completed).
    write_file(&left_path, &[b'x'; 64]);
    let error = retry_page(|| {
        harness
            .runtime
            .next_page(&default_page_request(handle.id()))
    })
    .expect_err("grown input must be stale_revision");
    assert_eq!(error.code, SdkErrorCode::StaleRevision);
    assert_eq!(error.field.as_deref(), Some("binding.left_revision"));
    assert_eq!(error.side, Some(Side::Left));
    let status = wait_terminal_status(&harness.runtime, handle.id());
    assert_eq!(status.state, JobState::Stale);
    assert_eq!(status.terminal, Some(TerminalReason::InputStale));
    let error = harness
        .runtime
        .next_page(&default_page_request(handle.id()))
        .expect_err("stale job stays stale");
    assert_eq!(error.code, SdkErrorCode::StaleRevision);
    handle.release().expect("release");
    harness.shutdown();
}

#[test]
fn v11_files_drift_ignores_deadline_after_completion() {
    let dir = TempDir::new("files-drift-deadline");
    let left_path = dir.path().join("left.txt");
    let right_path = dir.path().join("right.txt");
    write_file(&left_path, b"abc\n");
    write_file(&right_path, b"abd\n");
    let request = files_exact_request("v11-drift-deadline", &left_path, &right_path);
    let harness = Harness::new();
    let handle = harness
        .runtime
        .submit(
            request,
            JobOptions {
                ttl_ms: Some(300_000),
                deadline_ms: Some(250),
                ..JobOptions::default()
            },
        )
        .expect("submit");
    let status = wait_terminal_status(&harness.runtime, handle.id());
    assert_eq!(status.state, JobState::Completed, "initial job: {status:?}");
    std::thread::sleep(Duration::from_millis(320));
    let page = retry_page(|| {
        harness
            .runtime
            .next_page(&default_page_request(handle.id()))
    })
    .expect("completed job next_page after deadline must not become stale");
    assert_eq!(page.status, ResponseStatus::Completed);
    assert_eq!(page.page.items.len(), 1);
    let status = wait_terminal_status(&harness.runtime, handle.id());
    assert_eq!(status.state, JobState::Completed);
    handle.release().expect("release");
    harness.shutdown();
}

#[test]
fn v11_released_job_read_error() {
    let (left, right) = fixture_csv();
    let harness = Harness::new();
    let handle = harness.submit(fixture_request("v11-release", &left, &right), Some(300_000));
    let job_id = handle.id().to_string();
    let first = next_page_ok(
        &harness.runtime,
        &page_request(&job_id, None, 7, DEFAULT_MAX_BYTES),
    );
    let cursor = first.page.next_cursor.clone().expect("cursor");

    let receipt = handle.release().expect("release completed job");
    let receipt_json = serde_json::to_value(&receipt).expect("release receipt serializes");
    assert_eq!(receipt_json["job_id"], json!(job_id));
    assert_eq!(receipt_json["released"], json!(true));
    assert_eq!(receipt_json["previous_state"], json!("completed"));
    assert_eq!(receipt_json["terminal"]["kind"], json!("completed"));
    assert!(receipt_json["freed_bytes"].as_u64().is_some());

    let error = harness
        .runtime
        .next_page(&page_request(&job_id, None, 7, DEFAULT_MAX_BYTES))
        .expect_err("released job page must fail");
    assert_eq!(error.code, SdkErrorCode::JobReleased);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    let error = harness
        .runtime
        .next_page(&page_request(&job_id, Some(&cursor), 7, DEFAULT_MAX_BYTES))
        .expect_err("released job cursor page must fail");
    assert_eq!(error.code, SdkErrorCode::JobReleased);
    assert_eq!(error.field.as_deref(), Some("job_id"));

    let status = serde_json::to_value(harness.runtime.status(&job_id).expect("released status"))
        .expect("status serializes");
    assert_eq!(status["state"], json!("released"));
    assert_eq!(status["previous_state"], json!("completed"));
    assert!(status["result"].is_null());

    let error = harness
        .runtime
        .next_page(&page_request("job-999", None, 7, DEFAULT_MAX_BYTES))
        .expect_err("unknown job must fail");
    assert_eq!(error.code, SdkErrorCode::JobNotFound);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    harness.shutdown();
}

#[test]
fn v11_changes_truncated_max_changes_5_serves_only_available_items_with_total_37() {
    let (left, right) = fixture_csv();
    let full_reference = compare(&fixture_request("v11-ref", &left, &right));
    assert_fixture_reference(&full_reference);
    let full_items = reference_items(&full_reference);

    let truncated_request = fixture_request_with(
        "v11-trunc",
        &left,
        &right,
        PROFILE_ID,
        RULE_REVISION,
        "0.05",
        Some(5),
    );
    let truncated_reference = compare(&truncated_request);
    assert_eq!(truncated_reference.status, ResponseStatus::Completed);
    let truncated_result = pair_result(&truncated_reference);
    assert_eq!(truncated_result.changes.len(), 5);
    assert_eq!(truncated_result.total_changes, Some(ROWS as u64));
    assert!(truncated_result.changes_truncated);
    assert!(truncated_result.has_more);

    let harness = Harness::new();
    let handle = harness.submit(truncated_request, Some(300_000));
    let job_id = handle.id().to_string();
    let limit = PageLimit {
        max_items: 3,
        max_bytes: DEFAULT_MAX_BYTES,
    };
    let pages = collect_pages(&harness.runtime, &job_id, &limit, 10);
    assert_eq!(pages.len(), 2, "5 available items in pages of max 3");
    let first = &pages[0];
    assert_page_shape(
        first,
        &job_id,
        "v11-trunc",
        false,
        Some(ROWS as u64),
        5,
        true,
    );
    assert_eq!(first.page.start_ordinal, 0);
    assert_eq!(first.page.end_ordinal_exclusive, 3);
    assert_eq!(first.page.items.len(), 3);
    assert!(first.page.has_more);
    assert!(first.page.next_cursor.is_some());
    let second = &pages[1];
    assert_page_shape(
        second,
        &job_id,
        "v11-trunc",
        true,
        Some(ROWS as u64),
        5,
        true,
    );
    assert_eq!(second.page.start_ordinal, 3);
    assert_eq!(second.page.end_ordinal_exclusive, 5);
    assert_eq!(second.page.items.len(), 2);
    assert!(!second.page.has_more);
    assert_eq!(second.page.next_cursor, None);
    assert_eq!(second.progress.state, ConsumptionState::Drained);
    assert!(second.progress.drained);
    assert_eq!(second.progress.pages_served, 2);
    assert_eq!(second.progress.items_emitted_total, 5);
    assert_eq!(second.progress.highest_ordinal_served, Some(4));
    assert_eq!(second.progress.next_ordinal_after_last_page, 5);

    let items = flatten_items(&pages);
    assert_eq!(items.len(), 5);
    assert_items_match_reference(&items, &full_items[..5]);

    let status = serde_json::to_value(handle.status().expect("truncated status"))
        .expect("status serializes");
    assert_eq!(status["total_changes"], json!(37));
    assert_eq!(status["available_changes"], json!(5));
    assert_eq!(status["changes_truncated"], json!(true));
    assert_eq!(status["result_available"], json!(true));
    assert_eq!(status["result"]["outcome"]["result"]["changes"], json!([]));
    assert_eq!(
        status["result"]["outcome"]["result"]["total_changes"],
        json!(37)
    );
    assert_eq!(
        status["result"]["outcome"]["result"]["changes_truncated"],
        json!(true)
    );
    harness.shutdown();
}

#[cfg(feature = "directory")]
#[test]
fn v11_directory_presence_entries_are_paged() {
    use diff_sdk::scan::PairOutcome;

    let dir = TempDir::new("dir-presence");
    let left_root = dir.path().join("left");
    let right_root = dir.path().join("right");
    write_file_with_mtime(
        &left_root.join("gone.csv"),
        b"id,score\nk00,1.00\n",
        1_700_000_000,
    );
    write_file_with_mtime(
        &right_root.join("new.csv"),
        b"id,score\nk00,1.00\n",
        1_700_000_000,
    );
    let (left_rows, right_rows) = csv_fixture_rows(2);
    write_file_with_mtime(
        &left_root.join("both.csv"),
        left_rows.as_bytes(),
        1_700_000_000,
    );
    write_file_with_mtime(
        &right_root.join("both.csv"),
        right_rows.as_bytes(),
        1_700_000_000,
    );
    stabilize_directory_mtimes(&left_root);
    stabilize_directory_mtimes(&right_root);

    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "v11-dir-presence",
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        )
        .with_csv_rules(csv_rules("0.05"))
        .with_profile(ProfileRef::new(PROFILE_ID, RULE_REVISION)),
        input: CompareInput::LocalDirectory {
            left_root: left_root.to_string_lossy().into_owned(),
            right_root: right_root.to_string_lossy().into_owned(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    };
    let reference = compare(&request);
    assert_eq!(reference.format.as_deref(), Some("local_directory"));
    let report = match &reference.outcome {
        CompareOutcome::Directory { report } => report,
        other => panic!("expected directory outcome, got {other:?}"),
    };
    let has_presence_entry = report.entries.iter().any(|entry| {
        matches!(
            entry.outcome,
            PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
        )
    });
    assert!(has_presence_entry, "fixture must produce a presence entry");

    let harness = Harness::new();
    let handle = harness.submit(request, Some(300_000));
    let job_id = handle.id().to_string();
    let limit = PageLimit {
        max_items: 3,
        max_bytes: DEFAULT_MAX_BYTES,
    };
    let pages = collect_pages(&harness.runtime, &job_id, &limit, 30);
    let items = flatten_items(&pages);

    // Presence entries surface as structural items and are never dropped.
    let presence: Vec<&PageItem> = items
        .iter()
        .filter(|item| {
            item.path == "gone.csv"
                || item.path == "new.csv"
                || matches!(
                    item.change.kind,
                    ChangeKind::LeftOnly | ChangeKind::RightOnly
                )
        })
        .collect();
    assert!(
        !presence.is_empty(),
        "presence entries must appear in pages"
    );
    for item in &presence {
        assert!(matches!(
            item.change.kind,
            ChangeKind::LeftOnly | ChangeKind::RightOnly
        ));
        assert_eq!(item.change.importance, Importance::Major);
        assert!(item.change.left.is_none());
        assert!(item.change.right.is_none());
    }
    // Self-consistency: emitted items never exceed the reported total.
    let first = &pages[0];
    assert_eq!(first.available_changes, items.len() as u64);
    assert!(items.len() as u64 <= first.total_changes.unwrap_or(u64::MAX));
    assert_ordinals_complete(&items, items.len());
    harness.shutdown();
}

#[test]
fn v11_expired_job_first_frame_returns_job_expired() {
    let (left, right) = fixture_csv();
    let harness = Harness::new();
    let ttl_ms = 60_000u64;
    let handle = harness.submit(
        fixture_request("v11-expiry-first", &left, &right),
        Some(ttl_ms),
    );
    let job_id = handle.id().to_string();

    // One millisecond before expiry the first frame still serves.
    harness.clock.advance_ms(ttl_ms - 1);
    let first = next_page_ok(
        &harness.runtime,
        &page_request(&job_id, None, 7, DEFAULT_MAX_BYTES),
    );
    assert_eq!(first.page.items.len(), 7);

    // Past expiry, a no-cursor (first-frame) request fails with job_expired
    // on `job_id` even though the item list is non-empty.
    harness.clock.advance_ms(2);
    let error = harness
        .runtime
        .next_page(&page_request(&job_id, None, 7, DEFAULT_MAX_BYTES))
        .expect_err("expired job first frame must fail");
    assert_eq!(error.code, SdkErrorCode::JobExpired);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    harness.shutdown();
}

#[test]
fn cr03_every_sdk_error_code_is_documented() {
    // Every `SdkErrorCode` wire name must appear in docs/protocol.md.
    let codes = [
        SdkErrorCode::UnsupportedFormat,
        SdkErrorCode::DecodeError,
        SdkErrorCode::AmbiguousKey,
        SdkErrorCode::LimitExceeded,
        SdkErrorCode::ReadError,
        SdkErrorCode::StaleRevision,
        SdkErrorCode::InvalidCursor,
        SdkErrorCode::InvalidRule,
        SdkErrorCode::InvalidRequest,
        SdkErrorCode::DuplicateRequestId,
        SdkErrorCode::InvalidJson,
        SdkErrorCode::IncompleteStream,
        SdkErrorCode::JobNotFound,
        SdkErrorCode::JobReleased,
        SdkErrorCode::AlreadyReleased,
        SdkErrorCode::JobExpired,
        SdkErrorCode::CursorExpired,
        SdkErrorCode::JobNotReady,
        SdkErrorCode::JobCancelled,
        SdkErrorCode::QueueFull,
        SdkErrorCode::WorkerPanicked,
    ];
    assert_eq!(codes.len(), 21, "SdkErrorCode must have 21 variants");
    let mut seen = BTreeSet::new();
    for code in codes {
        assert!(seen.insert(code.as_str()), "duplicate code {code}");
        assert!(!code.as_str().is_empty());
    }

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let protocol_path = manifest.join("../../docs/protocol.md");
    let docs = std::fs::read_to_string(&protocol_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", protocol_path.display()));
    for code in codes {
        let name = code.as_str();
        assert!(
            docs.contains(name),
            "docs/protocol.md must document error code `{name}`"
        );
    }
    // No stale claim about the code count, and invalid_cursor is documented
    // as actually produced by cursor validation.
    assert!(
        !docs.contains("the nine engine codes plus three"),
        "stale SdkErrorCode doc claim must not reappear"
    );
    assert!(
        docs.contains("共 21 个"),
        "docs must state the 21-code total"
    );
    assert!(
        docs.contains("`invalid_cursor` 由游标校验实际产生"),
        "docs must mark invalid_cursor as actually produced"
    );
}

#[cfg(feature = "directory")]
#[test]
fn v11_directory_path_ordering() {
    use diff_sdk::scan::{DirectoryState, PairOutcome};

    let dir = TempDir::new("dir-order");
    let left_root = dir.path().join("left");
    let right_root = dir.path().join("right");
    let files: [(&str, usize); 4] = [
        ("z/last.csv", 7),
        ("m/mid.csv", 10),
        ("a/late.csv", 11),
        ("a/early.csv", 9),
    ];
    for (rel, count) in files {
        let (left_rows, right_rows) = csv_fixture_rows(count);
        write_file_with_mtime(&left_root.join(rel), left_rows.as_bytes(), 1_700_000_000);
        write_file_with_mtime(&right_root.join(rel), right_rows.as_bytes(), 1_700_000_000);
    }
    stabilize_directory_mtimes(&left_root);
    stabilize_directory_mtimes(&right_root);

    let make_request = |id: &str| -> SdkRequest {
        let request = CompareRequest::new(
            id,
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        )
        .with_csv_rules(csv_rules("0.05"))
        .with_profile(ProfileRef::new(PROFILE_ID, RULE_REVISION));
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
    };
    let reference = compare(&make_request("v11-dir-ref"));
    assert_eq!(reference.format.as_deref(), Some("local_directory"));
    let report = match &reference.outcome {
        CompareOutcome::Directory { report } => report,
        other => panic!("expected directory outcome, got {other:?}"),
    };
    assert_eq!(report.state, DirectoryState::Complete);

    let mut expected: Vec<PageItem> = Vec::new();
    let mut counts: Vec<(String, usize)> = Vec::new();
    for entry in &report.entries {
        if let PairOutcome::Compared { result, .. } = &entry.outcome {
            counts.push((entry.rel.clone(), result.changes.len()));
            for (index, change) in result.changes.iter().enumerate() {
                expected.push(PageItem {
                    ordinal: expected.len() as u64,
                    path: entry.rel.clone(),
                    change_index: index as u64,
                    change: change.clone(),
                });
            }
        }
    }
    assert_eq!(
        counts,
        vec![
            ("a/early.csv".to_string(), 9),
            ("a/late.csv".to_string(), 11),
            ("m/mid.csv".to_string(), 10),
            ("z/last.csv".to_string(), 7),
        ]
    );
    assert_eq!(expected.len(), ROWS);

    let harness = Harness::new();
    let handle = harness.submit(make_request("v11-dir-page"), Some(300_000));
    let job_id = handle.id().to_string();
    let limit = PageLimit {
        max_items: 7,
        max_bytes: DEFAULT_MAX_BYTES,
    };
    let pages = collect_pages(&harness.runtime, &job_id, &limit, 30);
    assert_eq!(pages.len(), 6);
    let first = &pages[0];
    assert_eq!(first.schema_version, SCHEMA_VERSION);
    assert_eq!(first.status, ResponseStatus::Completed);
    assert!(first.read_only);
    assert!(!first.applicable);
    assert_eq!(first.total_changes, Some(ROWS as u64));
    assert_eq!(first.available_changes, ROWS as u64);
    assert!(!first.changes_truncated);
    assert_eq!(first.coverage_state, CoverageState::Complete);
    assert_eq!(first.page.order_version, ORDER_VERSION);

    let items = flatten_items(&pages);
    assert_items_match_reference(&items, &expected);
    assert_ordinals_complete(&items, ROWS);

    // Path order: a/early.csv (9), a/late.csv (11), m/mid.csv (10), z/last.csv (7).
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    let mut sorted_paths = paths.clone();
    sorted_paths.sort_unstable();
    assert_eq!(paths, sorted_paths);
    let mut base = 0usize;
    for (rel, count) in &counts {
        for offset in 0..*count {
            let item = &items[base + offset];
            assert_eq!(item.path.as_str(), rel.as_str());
            assert_eq!(item.ordinal, (base + offset) as u64);
            assert_eq!(item.change_index, offset as u64);
        }
        base += *count;
    }
    harness.shutdown();
}

// ---------------------------------------------------------------------------
// G2.2 review regressions: empty-page progress, failed/stale terminal pages
// ---------------------------------------------------------------------------

#[test]
fn v11_empty_page_progress_drained_and_idempotent() {
    let (left, _right) = fixture_csv();
    let request = fixture_request("v11-empty-stable", &left, &left);
    let reference = compare(&request);
    assert_eq!(reference.status, ResponseStatus::Completed);
    let result = pair_result(&reference);
    assert!(result.changes.is_empty());
    assert_eq!(result.total_changes, Some(0));
    assert!(!result.changes_truncated);

    let harness = Harness::new();
    let handle = harness.submit(request, Some(300_000));
    let job_id = handle.id().to_string();
    let page_request = default_page_request(&job_id);

    // Both calls use no cursor and the default limit; the first waits for the
    // job to complete through wait_ms = 2000.
    let first = next_page_ok(&harness.runtime, &page_request);
    let second = next_page_ok(&harness.runtime, &page_request);

    assert_eq!(
        json_value(&first),
        json_value(&second),
        "repeating the empty page must serialize identically"
    );
    assert_eq!(first, second);
    assert_eq!(first.progress, second.progress);

    assert_eq!(first.schema_version, SCHEMA_VERSION);
    assert_eq!(first.job_id, job_id);
    assert_eq!(first.request_id.as_deref(), Some("v11-empty-stable"));
    assert_eq!(first.status, ResponseStatus::Completed);
    assert!(first.read_only);
    assert!(!first.applicable);
    assert!(!first.cursor_provided);
    assert_eq!(first.page.order_version, ORDER_VERSION);
    assert_eq!(first.page.start_ordinal, 0);
    assert_eq!(first.page.end_ordinal_exclusive, 0);
    assert!(first.page.items.is_empty());
    assert_eq!(first.page.returned_bytes, 0);
    assert_eq!(first.page.limit_applied, PageLimit::default());
    assert!(!first.page.budget_truncated);
    assert_eq!(first.page.next_cursor, None);
    assert!(!first.page.has_more);
    assert_eq!(first.total_changes, Some(0));
    assert_eq!(first.available_changes, 0);
    assert!(!first.changes_truncated);
    assert_eq!(first.coverage_state, CoverageState::Complete);

    // First empty page drains immediately; repeating it leaves progress intact.
    assert_eq!(first.progress.state, ConsumptionState::Drained);
    assert!(first.progress.drained);
    assert_eq!(first.progress.pages_served, 1);
    assert_eq!(first.progress.items_emitted_total, 0);
    assert_eq!(first.progress.highest_ordinal_served, None);
    assert_eq!(first.progress.next_ordinal_after_last_page, 0);
    assert_eq!(second.progress.state, ConsumptionState::Drained);
    assert!(second.progress.drained);
    assert_eq!(second.progress.pages_served, 1);
    assert_eq!(second.progress.items_emitted_total, 0);
    assert_eq!(second.progress.highest_ordinal_served, None);
    assert_eq!(second.progress.next_ordinal_after_last_page, 0);

    // Job status mirrors the served page's progress exactly.
    let status = serde_json::to_value(handle.status().expect("status")).expect("status serializes");
    assert_eq!(status["state"], json!("completed"));
    assert_eq!(status["progress"], json_value(&first.progress));
    assert_eq!(status["progress"]["state"], json!("drained"));
    assert_eq!(status["progress"]["drained"], json!(true));
    assert_eq!(status["progress"]["pages_served"], json!(1));
    assert_eq!(status["total_changes"], json!(0));
    assert_eq!(status["available_changes"], json!(0));
    harness.shutdown();
}

#[test]
fn v11_failed_terminal_page_validation() {
    let dir = TempDir::new("failed-terminal");
    let left_path = dir.path().join("left.csv");
    let missing_right = dir.path().join("right-missing.csv");
    write_file(&left_path, b"id,score\nk00,0.00\n");
    assert!(!missing_right.exists());

    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "v11-failed-missing",
            "files/missing.csv",
            CompareMode::Semantic,
            SourceInput::new("left/missing.csv"),
            SourceInput::new("right/missing.csv"),
        )
        .with_csv_rules(csv_rules("0.05"))
        .with_profile(ProfileRef::new(PROFILE_ID, RULE_REVISION)),
        input: CompareInput::Files {
            left_path: left_path.to_string_lossy().into_owned(),
            right_path: missing_right.to_string_lossy().into_owned(),
        },
    };
    let reference = compare(&request);
    assert_eq!(reference.status, ResponseStatus::Failed);
    match &reference.outcome {
        CompareOutcome::Error { error } => assert_eq!(error.code, SdkErrorCode::ReadError),
        other => panic!("expected error outcome, got {other:?}"),
    }

    let harness = Harness::new();
    let handle = harness.submit(request, Some(300_000));
    let job_id = handle.id().to_string();
    let terminal = wait_terminal_status(&harness.runtime, &job_id);
    assert_eq!(terminal.state, JobState::Failed);
    assert_eq!(terminal.progress.state, ConsumptionState::NotStarted);
    assert_eq!(terminal.progress.pages_served, 0);

    // Garbage cursor on a failed terminal job is rejected before serving.
    let error = harness
        .runtime
        .next_page(&PageRequest {
            job_id: job_id.clone(),
            cursor: Some("garbage".to_string()),
            limit: None,
            wait_ms: 2_000,
        })
        .expect_err("garbage cursor must fail on failed terminal job");
    assert_eq!(error.code, SdkErrorCode::InvalidCursor);
    assert_eq!(error.field.as_deref(), Some("cursor"));

    // Zero max_items on a failed terminal job is rejected before serving.
    let error = harness
        .runtime
        .next_page(&PageRequest {
            job_id: job_id.clone(),
            cursor: None,
            limit: Some(PageLimit {
                max_items: 0,
                max_bytes: 1_048_576,
            }),
            wait_ms: 2_000,
        })
        .expect_err("max_items 0 must fail on failed terminal job");
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
    assert_eq!(error.field.as_deref(), Some("limit.max_items"));

    // Rejected requests must not advance consumption progress.
    let after_errors = harness.runtime.status(&job_id).expect("status");
    assert_eq!(after_errors.state, JobState::Failed);
    assert_eq!(after_errors.progress.state, ConsumptionState::NotStarted);
    assert_eq!(after_errors.progress.pages_served, 0);
    assert_eq!(after_errors.progress.items_emitted_total, 0);

    // A valid no-cursor default request serves the empty failed terminal page.
    let page_request = default_page_request(&job_id);
    let first = next_page_ok(&harness.runtime, &page_request);
    let second = next_page_ok(&harness.runtime, &page_request);
    assert_eq!(json_value(&first), json_value(&second));

    assert_eq!(first.schema_version, SCHEMA_VERSION);
    assert_eq!(first.job_id, job_id);
    assert_eq!(first.request_id.as_deref(), Some("v11-failed-missing"));
    assert_eq!(first.status, ResponseStatus::Failed);
    assert!(first.read_only);
    assert!(!first.applicable);
    assert!(!first.cursor_provided);
    assert_eq!(first.page.order_version, ORDER_VERSION);
    assert_eq!(first.page.start_ordinal, 0);
    assert_eq!(first.page.end_ordinal_exclusive, 0);
    assert!(first.page.items.is_empty());
    assert_eq!(first.page.returned_bytes, 0);
    assert_eq!(first.page.limit_applied, PageLimit::default());
    assert!(!first.page.budget_truncated);
    assert_eq!(first.page.next_cursor, None);
    assert!(!first.page.has_more);
    assert_eq!(first.total_changes, Some(0));
    assert_eq!(first.available_changes, 0);
    assert!(!first.changes_truncated);
    assert_eq!(first.coverage_state, CoverageState::None);
    assert_eq!(first.progress.state, ConsumptionState::Drained);
    assert!(first.progress.drained);
    assert_eq!(first.progress.pages_served, 1);
    assert_eq!(first.progress.items_emitted_total, 0);
    assert_eq!(first.progress.highest_ordinal_served, None);
    assert_eq!(first.progress.next_ordinal_after_last_page, 0);
    assert_eq!(second.progress, first.progress);

    let status = serde_json::to_value(handle.status().expect("status")).expect("status serializes");
    assert_eq!(status["state"], json!("failed"));
    assert_eq!(status["progress"], json_value(&first.progress));
    harness.shutdown();
}

#[test]
fn v11_stale_terminal_page_validation() {
    let stale_revision = ContentRevision(
        "blake3:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
    );
    let request = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "v11-stale-declared",
            "stale.txt",
            CompareMode::Exact,
            SourceInput::new("left/stale.txt").with_revision(stale_revision),
            SourceInput::new("right/stale.txt"),
        )
        .with_profile(ProfileRef::new("bytes/exact", "1")),
        input: CompareInput::Inline {
            left: ByteInput::utf8("alpha\n"),
            right: ByteInput::utf8("beta\n"),
        },
    };
    let reference = compare(&request);
    assert_eq!(reference.status, ResponseStatus::Stale);

    let harness = Harness::new();
    let handle = harness.submit(request, Some(300_000));
    let job_id = handle.id().to_string();
    let terminal = wait_terminal_status(&harness.runtime, &job_id);
    assert_eq!(terminal.state, JobState::Stale);
    assert_eq!(terminal.progress.state, ConsumptionState::NotStarted);
    assert_eq!(terminal.progress.pages_served, 0);

    let error = harness
        .runtime
        .next_page(&PageRequest {
            job_id: job_id.clone(),
            cursor: Some("garbage".to_string()),
            limit: None,
            wait_ms: 2_000,
        })
        .expect_err("garbage cursor must fail on stale terminal job");
    assert_eq!(error.code, SdkErrorCode::InvalidCursor);
    assert_eq!(error.field.as_deref(), Some("cursor"));

    let error = harness
        .runtime
        .next_page(&PageRequest {
            job_id: job_id.clone(),
            cursor: None,
            limit: Some(PageLimit {
                max_items: 0,
                max_bytes: 1_048_576,
            }),
            wait_ms: 2_000,
        })
        .expect_err("max_items 0 must fail on stale terminal job");
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
    assert_eq!(error.field.as_deref(), Some("limit.max_items"));

    let after_errors = harness.runtime.status(&job_id).expect("status");
    assert_eq!(after_errors.state, JobState::Stale);
    assert_eq!(after_errors.progress.state, ConsumptionState::NotStarted);
    assert_eq!(after_errors.progress.pages_served, 0);

    let page_request = default_page_request(&job_id);
    let first = next_page_ok(&harness.runtime, &page_request);
    let second = next_page_ok(&harness.runtime, &page_request);
    assert_eq!(json_value(&first), json_value(&second));

    assert_eq!(first.schema_version, SCHEMA_VERSION);
    assert_eq!(first.job_id, job_id);
    assert_eq!(first.request_id.as_deref(), Some("v11-stale-declared"));
    assert_eq!(first.status, ResponseStatus::Stale);
    assert!(first.read_only);
    assert!(!first.applicable);
    assert!(!first.cursor_provided);
    assert_eq!(first.page.order_version, ORDER_VERSION);
    assert_eq!(first.page.start_ordinal, 0);
    assert_eq!(first.page.end_ordinal_exclusive, 0);
    assert!(first.page.items.is_empty());
    assert_eq!(first.page.returned_bytes, 0);
    assert_eq!(first.page.limit_applied, PageLimit::default());
    assert!(!first.page.budget_truncated);
    assert_eq!(first.page.next_cursor, None);
    assert!(!first.page.has_more);
    assert_eq!(first.total_changes, Some(0));
    assert_eq!(first.available_changes, 0);
    assert!(!first.changes_truncated);
    assert_eq!(first.coverage_state, CoverageState::None);
    assert_eq!(first.progress.state, ConsumptionState::Drained);
    assert!(first.progress.drained);
    assert_eq!(first.progress.pages_served, 1);
    assert_eq!(first.progress.items_emitted_total, 0);
    assert_eq!(first.progress.highest_ordinal_served, None);
    assert_eq!(first.progress.next_ordinal_after_last_page, 0);
    assert_eq!(second.progress, first.progress);

    let status = serde_json::to_value(handle.status().expect("status")).expect("status serializes");
    assert_eq!(status["state"], json!("stale"));
    assert_eq!(status["terminal"]["kind"], json!("input_stale"));
    assert_eq!(status["progress"], json_value(&first.progress));
    harness.shutdown();
}
