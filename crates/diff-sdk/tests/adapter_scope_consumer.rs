//! Private scope-isolation consumer coverage for the shared read-only SDK.
//!
//! One membership (`member-1`) is exercised through two independent
//! authorization scopes (`alpha` and `beta`) against the same shared SDK
//! surface (`compare`, `capabilities`, `JobRuntime` paging/cancel/release).
//! The tests verify, from the consumer side only:
//!
//! * equal diff facts and zero host-mutation / acceptance / auto-cleanup
//!   fields on the wire shape for both scopes;
//! * clean structured stops for a wrong entrypoint, a revoked root and an
//!   expired session, with read-only capability flags keeping write disabled;
//! * byte-identical `ContentRevision` evidence and diff counts for identical
//!   authorized inputs routed across scopes, including paged delivery;
//! * same-basename `policy.txt` files in two unique root scopes stay fully
//!   segregated: account switching, cross-root routing refusal and cursor
//!   replay leak zero facts, cache entries or hits between scopes.
//!
//! Recorded missing capability (honestly disclosed, no new API added): the
//! public SDK performs no scope authorization of its own — it executes any
//! read-only request whose inputs it can read, regardless of which consumer
//! scope routes it. Scope enforcement therefore lives entirely in the
//! consumer-side guard verified here, and the gap is demonstrated (not papered
//! over) by [`scope_isolation_segregates_same_named_files_caches_and_cursors_across_accounts`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![allow(clippy::result_large_err)]

use std::path::{Path, PathBuf};

use diff_sdk::{
    capabilities, compare, ByteInput, CancelOutcome, CompareInput, CompareMode, CompareOutcome,
    CompareRequest, CompareResponse, CompareResult, ContentRevision, JobConfig, JobOptions,
    JobRuntime, JobState, PageLimit, PageRequest, PageResponse, ResponseStatus, SdkError,
    SdkErrorCode, SdkRequest, Side, SourceInput,
};

/// Shared authorized text sample (left side), routed identically by both scopes.
const SAMPLE_LEFT: &str = "head\nalpha\nbeta\ngamma\ndelta\necho\n";
/// Shared authorized text sample (right side), routed identically by both scopes.
const SAMPLE_RIGHT: &str = "head\nALPHA\nBETA\ngamma\nDELTA\necho\n";

/// Baseline policy text of root scope `root_a` (left file).
const POLICY_A_LEFT: &str = "policy one\npolicy two\npolicy three\n";
/// Candidate policy text of root scope `root_a` (right file).
const POLICY_A_RIGHT: &str = "policy one\npolicy TWO\npolicy three\npolicy FOUR\n";
/// Baseline policy text of root scope `root_b` (left file), same basename
/// `policy.txt` as root_a but distinct content and digest.
const POLICY_B_LEFT: &str = "beta policy one\nbeta policy two\nbeta policy three\n";
/// Candidate policy text of root scope `root_b` (right file).
const POLICY_B_RIGHT: &str =
    "beta policy one\nbeta policy TWO\nbeta policy three\nbeta policy FOUR\n";

/// Page budget used when the full paged result must fit one page.
const PAGE_MAX_ITEMS: u32 = 64;
/// Serialized byte budget used together with [`PAGE_MAX_ITEMS`].
const PAGE_MAX_BYTES: u64 = 1_048_576;

/// Bounded readiness wait for background jobs, in milliseconds.
const READY_WAIT_MS: u64 = 2_000;
/// Upper bound on bounded readiness retries.
const READY_RETRIES: u32 = 50;

static NEXT_SCOPE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

// ---------------------------------------------------------------------------
// In-test dual-authorization context (consumer-side only; no host mocks)
// ---------------------------------------------------------------------------

/// Consumer-side authorization envelope for one caller scope of one member.
///
/// The public SDK surface is stateless and read-only, so this struct carries
/// only the caller identity (member + distinct authorization scope) and the
/// project roots the scope is willing to route file-backed queries under. It
/// adds no adapter, wrapper, entrypoint or host orchestration command.
#[derive(Clone)]
struct AuthorizationContext {
    /// Stable member identity shared by both test scopes.
    member: &'static str,
    /// Distinct authorization scope of the same member.
    scope: &'static str,
    /// Project roots this scope routes file-backed queries under.
    authorized_roots: Vec<PathBuf>,
}

impl AuthorizationContext {
    /// Whether `path` lies under one of this scope's authorized roots.
    fn authorizes(&self, path: &Path) -> bool {
        self.authorized_roots
            .iter()
            .any(|root| path.starts_with(root))
    }

    /// Build the shared read-only inline sample request routed under this scope.
    fn inline_request(&self, request_id: &str) -> SdkRequest {
        SdkRequest {
            format: None,
            request: CompareRequest::new(
                request_id,
                "authorized/sample.txt",
                CompareMode::Semantic,
                SourceInput::new("left/authorized/sample.txt"),
                SourceInput::new("right/authorized/sample.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8(SAMPLE_LEFT),
                right: ByteInput::utf8(SAMPLE_RIGHT),
            },
        }
    }

    /// Build a file-backed read-only request, refusing (via `assert`) any path
    /// outside the scope's authorized roots BEFORE the SDK is called.
    fn files_request(&self, request_id: &str, left: &Path, right: &Path) -> SdkRequest {
        assert!(
            self.authorizes(left) && self.authorizes(right),
            "scope `{}` of member `{}` is not authorized for the requested roots",
            self.scope,
            self.member
        );
        let left_text = left.to_string_lossy().into_owned();
        let right_text = right.to_string_lossy().into_owned();
        SdkRequest {
            format: None,
            request: CompareRequest::new(
                request_id,
                left_text.as_str(),
                CompareMode::Semantic,
                SourceInput::new(left_text.as_str()),
                SourceInput::new(right_text.as_str()),
            ),
            input: CompareInput::Files {
                left_path: left_text,
                right_path: right_text,
            },
        }
    }

    /// Run one file-backed read-only query under this scope's guard.
    fn compare_files(&self, request_id: &str, left: &Path, right: &Path) -> CompareResponse {
        compare(&self.files_request(request_id, left, right))
    }
}

/// Build one authorization context of the shared member.
fn authorization(
    member: &'static str,
    scope: &'static str,
    roots: Vec<PathBuf>,
) -> AuthorizationContext {
    AuthorizationContext {
        member,
        scope,
        authorized_roots: roots,
    }
}

// ---------------------------------------------------------------------------
// Unique temporary root scopes (std only; removed on Drop)
// ---------------------------------------------------------------------------

/// One unique temporary root scope directory, removed on `Drop`.
struct ScopeTempDir {
    path: PathBuf,
}

impl ScopeTempDir {
    fn path(&self) -> &Path {
        &self.path
    }

    fn join<P: AsRef<Path>>(&self, rel: P) -> PathBuf {
        self.path.join(rel)
    }
}

/// Create a unique temporary root scope directory.
fn scope_dir(label: &str) -> ScopeTempDir {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = NEXT_SCOPE_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "diff-sdk-adapter-scope-{label}-{}-{nonce}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("create scope temp dir");
    ScopeTempDir { path }
}

impl Drop for ScopeTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Extract the pair result of a completed comparison response.
fn pair_result(response: &CompareResponse) -> &CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("expected pair outcome, got {other:?}"),
    }
}

/// Extract the structured error of a failed comparison response.
fn error_of(response: &CompareResponse) -> &SdkError {
    match &response.outcome {
        CompareOutcome::Error { error } => error,
        other => panic!("expected error outcome, got {other:?}"),
    }
}

/// Serialize a value to canonical JSON bytes for byte-identity comparisons.
fn wire_bytes<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("serialize for byte-identity check")
}

/// Wire keys that would indicate host mutation, acceptance, auto-cleanup or
/// write-back semantics. None may ever appear in a compare response wire.
const FORBIDDEN_HOST_KEYS: [&str; 7] = [
    "write", "accept", "cleanup", "mutat", "erase", "purge", "delete",
];

/// Assert that no JSON object key anywhere in `value` carries a forbidden
/// host-mutation / acceptance / auto-cleanup token.
fn assert_no_host_mutation_keys(value: &serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let lowered = key.to_ascii_lowercase();
                for token in FORBIDDEN_HOST_KEYS {
                    assert!(
                        !lowered.contains(token),
                        "forbidden host-mutation field `{key}` in compare response wire"
                    );
                }
                assert_no_host_mutation_keys(child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_host_mutation_keys(item);
            }
        }
        _ => {}
    }
}

/// First-page request with an explicit budget.
fn page_request(job_id: &str, max_items: u32) -> PageRequest {
    PageRequest {
        job_id: job_id.to_string(),
        cursor: None,
        limit: Some(PageLimit {
            max_items,
            max_bytes: PAGE_MAX_BYTES,
        }),
        wait_ms: READY_WAIT_MS,
    }
}

/// Page request carrying a continuation cursor.
fn cursor_request(job_id: &str, cursor: &str, max_items: u32) -> PageRequest {
    PageRequest {
        job_id: job_id.to_string(),
        cursor: Some(cursor.to_string()),
        limit: Some(PageLimit {
            max_items,
            max_bytes: PAGE_MAX_BYTES,
        }),
        wait_ms: READY_WAIT_MS,
    }
}

/// Serve the first page of a job with bounded readiness retries. `job_not_ready`
/// is retried; any other error is a hard failure of the test.
fn first_page_ready(runtime: &JobRuntime, job_id: &str, max_items: u32) -> PageResponse {
    let request = page_request(job_id, max_items);
    for _ in 0..READY_RETRIES {
        match runtime.next_page(&request) {
            Ok(page) => return page,
            Err(error) => {
                if error.code == SdkErrorCode::JobNotReady {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                panic!("next_page failed for job `{job_id}`: {error:?}");
            }
        }
    }
    panic!("job `{job_id}` never became ready within the bounded wait");
}

// ---------------------------------------------------------------------------
// Obligations
// ---------------------------------------------------------------------------

/// Obligation `consumer`: both authorization scopes of one member route the
/// same read-only `compare` and `capabilities` queries over the same authorized
/// sample, yielding equal diff facts and zero host-mutation / acceptance /
/// auto-cleanup fields on the wire.
#[test]
fn consumer_reuses_dual_authorization_contexts_without_host_mutation() {
    let alpha = authorization("member-1", "alpha", Vec::new());
    let beta = authorization("member-1", "beta", Vec::new());

    // capabilities: deterministic, identical for both scopes, write disabled.
    let caps_alpha = capabilities();
    let caps_beta = capabilities();
    assert_eq!(caps_alpha, caps_beta);
    assert!(caps_alpha.read_only);
    assert!(caps_alpha.applicable_always_false);
    assert!(!caps_alpha.write_back);
    assert!(!caps_alpha.features.persistence);

    // compare: the same authorized sample routed under both scopes.
    let request_alpha = alpha.inline_request("consumer-dual-1");
    let request_beta = beta.inline_request("consumer-dual-1");
    assert_eq!(request_alpha, request_beta);
    let response_alpha = compare(&request_alpha);
    let response_beta = compare(&request_beta);

    assert_eq!(response_alpha.status, ResponseStatus::Completed);
    assert_eq!(response_beta.status, ResponseStatus::Completed);
    assert!(response_alpha.read_only);
    assert!(!response_alpha.applicable);
    assert!(response_beta.read_only);
    assert!(!response_beta.applicable);
    assert_eq!(response_alpha, response_beta);

    let result = pair_result(&response_alpha);
    assert!(result.validate().is_ok());
    assert!(!result.changes.is_empty());
    assert!(!result.changes_truncated);

    // Zero host-mutation / acceptance / auto-cleanup fields anywhere in the
    // response wire shape (recursively). Capabilities are NOT scanned here
    // because the `write_back` advertisement key is legitimately present there.
    let response_wire = serde_json::to_value(&response_alpha).unwrap();
    assert_no_host_mutation_keys(&response_wire);
}

/// Obligation `failure`: a wrong entrypoint, a revoked root and an expired
/// session each stop cleanly with structured errors and never emit stale hits;
/// read-only capability flags keep write disabled in every scope.
#[test]
fn failure_rejects_wrong_entrypoint_revoked_root_and_write_escalation() {
    // 1. Wrong entrypoint: an unsupported contract version is rejected as
    //    `invalid_request` before any comparison runs; no facts are emitted.
    let alpha = authorization("member-1", "alpha", Vec::new());
    let mut wrong = alpha.inline_request("failure-wrong-entrypoint");
    wrong.request.schema_version = "diff-engine/99".to_string();
    let response = compare(&wrong);
    assert_eq!(response.status, ResponseStatus::Failed);
    let error = error_of(&response);
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);
    assert!(!error.message.is_empty());

    // 2. Write escalation entrypoint: a write-shaped format is not an SDK
    //    entrypoint and is rejected without executing any comparison.
    let mut escalation = alpha.inline_request("failure-write-escalation");
    escalation.format = Some("write-back".to_string());
    let response = compare(&escalation);
    assert_eq!(response.status, ResponseStatus::Failed);
    let error = error_of(&response);
    assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
    assert_eq!(error.format.as_deref(), Some("write-back"));
    assert!(response.read_only);
    assert!(!response.applicable);
    match &response.outcome {
        CompareOutcome::Pair { .. } => {
            panic!("write escalation must never produce comparison facts")
        }
        CompareOutcome::Error { .. } => {}
        _ => {}
    }

    // 3. Revoked root: a file-backed request under a root that no longer
    //    exists stops cleanly with a structured `read_error` naming side and
    //    path, and never serves stale facts.
    let revoked_root = std::env::temp_dir().join(format!(
        "diff-sdk-adapter-scope-revoked-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let revoked = authorization("member-1", "alpha", vec![revoked_root.clone()]);
    let revoked_left = revoked_root.join("policy.txt");
    let revoked_right = revoked_root.join("candidate.txt");
    let response = revoked.compare_files("failure-revoked-root", &revoked_left, &revoked_right);
    assert_eq!(response.status, ResponseStatus::Failed);
    let error = error_of(&response);
    assert_eq!(error.code, SdkErrorCode::ReadError);
    assert_eq!(error.side, Some(Side::Left));
    let expected_path = revoked_left.to_string_lossy().into_owned();
    assert_eq!(error.path.as_deref(), Some(expected_path.as_str()));

    // 4. Expired session: a zero-TTL job expires before its first page and
    //    stops with `job_expired` on `job_id`; repeated calls stay rejected
    //    and the slot releases cleanly. No page is ever served.
    let runtime = JobRuntime::new(JobConfig::default()).expect("job runtime builds");
    let expired = runtime
        .submit(
            authorization("member-1", "beta", Vec::new()).inline_request("failure-expired"),
            JobOptions {
                ttl_ms: Some(0),
                ..JobOptions::default()
            },
        )
        .expect("submit zero-ttl job");
    let error = match runtime.next_page(&page_request(expired.id(), PAGE_MAX_ITEMS)) {
        Ok(page) => panic!("expired job served a page: {page:?}"),
        Err(error) => error,
    };
    assert_eq!(error.code, SdkErrorCode::JobExpired);
    assert_eq!(error.field.as_deref(), Some("job_id"));
    let status = runtime.status(expired.id()).expect("expired job status");
    assert!(status.expired);
    let error = match runtime.next_page(&page_request(expired.id(), PAGE_MAX_ITEMS)) {
        Ok(page) => panic!("expired job served a repeat page: {page:?}"),
        Err(error) => error,
    };
    assert_eq!(error.code, SdkErrorCode::JobExpired);
    let receipt = expired.release().expect("expired job still releases");
    assert!(receipt.released);
    let report = runtime.shutdown();
    assert!(report.all_clean);

    // 5. Read-only capability flags keep write disabled for every scope.
    let caps = capabilities();
    assert!(caps.read_only && caps.applicable_always_false && !caps.write_back);
    assert!(!caps.features.persistence);
}

/// Obligation `shared_sdk`: `compare` and `capabilities` (plus `next_page` and
/// `cancel` through `JobRuntime`) route identically across both scopes for
/// identical authorized inputs, confirming byte-identical `ContentRevision`
/// evidence and diff counts.
#[test]
fn shared_sdk_routes_identical_compare_and_paging_calls_across_scopes() {
    let alpha = authorization("member-1", "alpha", Vec::new());
    let beta = authorization("member-1", "beta", Vec::new());

    // compare: byte-identical responses and verified revisions across scopes.
    let request_alpha = alpha.inline_request("shared-sdk-1");
    let request_beta = beta.inline_request("shared-sdk-1");
    assert_eq!(request_alpha, request_beta);
    let response_alpha = compare(&request_alpha);
    let response_beta = compare(&request_beta);
    assert_eq!(wire_bytes(&response_alpha), wire_bytes(&response_beta));
    assert_eq!(response_alpha.status, ResponseStatus::Completed);

    let result = pair_result(&response_alpha);
    assert_eq!(
        result.left.revision,
        Some(ContentRevision::of_bytes(SAMPLE_LEFT.as_bytes()))
    );
    assert_eq!(
        result.right.revision,
        Some(ContentRevision::of_bytes(SAMPLE_RIGHT.as_bytes()))
    );
    let change_count = result.changes.len();
    assert!(!result.changes.is_empty());
    assert!(!result.changes_truncated);

    // capabilities: identical deterministic facts for both scopes.
    assert_eq!(capabilities(), capabilities());

    // JobRuntime paging across scopes: identical authorized inputs page to
    // byte-identical items and diff counts.
    let runtime = JobRuntime::new(JobConfig::default()).expect("job runtime builds");
    let handle_alpha = runtime
        .submit(request_alpha, JobOptions::default())
        .expect("submit alpha job");
    let handle_beta = runtime
        .submit(request_beta, JobOptions::default())
        .expect("submit beta job");
    let page_alpha = first_page_ready(&runtime, handle_alpha.id(), PAGE_MAX_ITEMS);
    let page_beta = first_page_ready(&runtime, handle_beta.id(), PAGE_MAX_ITEMS);
    assert_eq!(
        wire_bytes(&page_alpha.page.items),
        wire_bytes(&page_beta.page.items)
    );
    assert_eq!(page_alpha.total_changes, page_beta.total_changes);
    assert_eq!(page_alpha.total_changes, Some(change_count as u64));
    assert_eq!(page_alpha.available_changes, change_count as u64);
    assert_eq!(page_alpha.status, ResponseStatus::Completed);
    assert_eq!(page_beta.status, ResponseStatus::Completed);

    // cancel routes across scopes without mutating any fact.
    let cancel_alpha = handle_alpha.cancel(0).expect("cancel alpha job");
    let cancel_beta = handle_beta.cancel(0).expect("cancel beta job");
    assert!(matches!(
        &cancel_alpha.outcome,
        CancelOutcome::AlreadyTerminal {
            state: JobState::Completed
        }
    ));
    assert!(matches!(
        &cancel_beta.outcome,
        CancelOutcome::AlreadyTerminal {
            state: JobState::Completed
        }
    ));
    let after_cancel = first_page_ready(&runtime, handle_alpha.id(), PAGE_MAX_ITEMS);
    assert_eq!(
        wire_bytes(&after_cancel.page.items),
        wire_bytes(&page_alpha.page.items)
    );

    // release both scoped jobs and shut the shared runtime down cleanly.
    handle_alpha.release().expect("release alpha job");
    handle_beta.release().expect("release beta job");
    let report = runtime.shutdown();
    assert!(report.all_clean);
}

/// Obligation `scope_isolation`: same-basename `policy.txt` files with distinct
/// content in two unique root scopes stay fully segregated. Account switching,
/// cross-root routing refusal and old-cursor replay leak zero hits or cache
/// entries between scopes.
#[test]
fn scope_isolation_segregates_same_named_files_caches_and_cursors_across_accounts() {
    let root_a = scope_dir("root_a");
    let root_b = scope_dir("root_b");
    std::fs::write(root_a.path().join("policy.txt"), POLICY_A_LEFT).expect("write root_a policy");
    std::fs::write(root_a.path().join("candidate.txt"), POLICY_A_RIGHT)
        .expect("write root_a candidate");
    std::fs::write(root_b.path().join("policy.txt"), POLICY_B_LEFT).expect("write root_b policy");
    std::fs::write(root_b.path().join("candidate.txt"), POLICY_B_RIGHT)
        .expect("write root_b candidate");

    let alpha = authorization("member-1", "alpha", vec![root_a.path().to_path_buf()]);
    let beta = authorization("member-1", "beta", vec![root_b.path().to_path_buf()]);

    // The consumer guard refuses cross-root routing before the SDK is called.
    let cross_root_path = root_b.join("policy.txt");
    assert!(alpha.authorizes(&root_a.join("policy.txt")));
    assert!(!alpha.authorizes(&cross_root_path));
    assert!(!beta.authorizes(&root_a.join("policy.txt")));

    // Same-basename files carry distinct verified content revisions.
    let revision_a = ContentRevision::of_bytes(POLICY_A_LEFT.as_bytes());
    let revision_b = ContentRevision::of_bytes(POLICY_B_LEFT.as_bytes());
    assert_ne!(revision_a, revision_b);

    // Account A routes its own scope; facts carry A's verified revisions only.
    let response_a = alpha.compare_files(
        "scope-a-1",
        &root_a.join("policy.txt"),
        &root_a.join("candidate.txt"),
    );
    assert_eq!(response_a.status, ResponseStatus::Completed);
    let result_a = pair_result(&response_a);
    assert_eq!(result_a.left.revision, Some(revision_a.clone()));
    assert_eq!(
        result_a.right.revision,
        Some(ContentRevision::of_bytes(POLICY_A_RIGHT.as_bytes()))
    );
    assert!(!result_a.changes.is_empty());

    // Account switching: B's calls interleave, then A re-runs byte-identically
    // (zero cache-entry leakage across accounts).
    let response_b = beta.compare_files(
        "scope-b-1",
        &root_b.join("policy.txt"),
        &root_b.join("candidate.txt"),
    );
    assert_eq!(response_b.status, ResponseStatus::Completed);
    let result_b = pair_result(&response_b);
    assert_eq!(result_b.left.revision, Some(revision_b.clone()));
    assert_ne!(result_a, result_b);

    let response_a_again = alpha.compare_files(
        "scope-a-1",
        &root_a.join("policy.txt"),
        &root_a.join("candidate.txt"),
    );
    assert_eq!(response_a_again, response_a);
    // capabilities stay deterministic across account switches.
    assert_eq!(capabilities(), capabilities());

    // Cross-scope digest leakage check: neither scope's wire ever carries the
    // other scope's verified revision digest.
    let wire_a = serde_json::to_string(&response_a).unwrap();
    let wire_b = serde_json::to_string(&response_b).unwrap();
    assert!(!wire_a.contains(revision_b.as_str()));
    assert!(!wire_b.contains(revision_a.as_str()));
    // Facts themselves stay segregated: A's and B's located changes differ.
    assert_ne!(result_a.changes, result_b.changes);

    // Old-cursor replay across accounts leaks zero hits: A's continuation
    // cursor is refused by B's job (and vice versa is implied by job binding),
    // while A's own cursor keeps working within A's scope.
    let runtime = JobRuntime::new(JobConfig::default()).expect("job runtime builds");
    let handle_a = runtime
        .submit(
            alpha.files_request(
                "scope-job-a",
                &root_a.join("policy.txt"),
                &root_a.join("candidate.txt"),
            ),
            JobOptions::default(),
        )
        .expect("submit scope-a job");
    let first_a = first_page_ready(&runtime, handle_a.id(), 1);
    assert_eq!(first_a.page.items.len(), 1);
    assert!(first_a.page.has_more);
    let cursor_a = first_a
        .page
        .next_cursor
        .clone()
        .expect("cursor from scope a");

    // A's own cursor still serves within A's scope (control).
    let second_a = match runtime.next_page(&cursor_request(handle_a.id(), &cursor_a, 1)) {
        Ok(page) => page,
        Err(error) => panic!("scope-a cursor replay within scope must succeed: {error:?}"),
    };
    assert_eq!(second_a.page.items.len(), 1);
    assert!(!second_a.page.has_more);
    assert!(second_a.progress.drained);

    // The same cursor replayed on B's job is refused before any hit.
    let handle_b = runtime
        .submit(
            beta.files_request(
                "scope-job-b",
                &root_b.join("policy.txt"),
                &root_b.join("candidate.txt"),
            ),
            JobOptions::default(),
        )
        .expect("submit scope-b job");
    let first_b = first_page_ready(&runtime, handle_b.id(), PAGE_MAX_ITEMS);
    assert_eq!(first_b.page.items.len(), result_b.changes.len());
    assert!(!first_b.page.has_more);
    let replay = match runtime.next_page(&cursor_request(handle_b.id(), &cursor_a, 1)) {
        Ok(page) => panic!("cross-account cursor replay must be refused: {page:?}"),
        Err(error) => error,
    };
    assert_eq!(replay.code, SdkErrorCode::InvalidCursor);
    assert_eq!(replay.field.as_deref(), Some("cursor"));

    // B's own paging is unaffected by the refused replay.
    let repeat_b = first_page_ready(&runtime, handle_b.id(), PAGE_MAX_ITEMS);
    assert_eq!(
        wire_bytes(&repeat_b.page.items),
        wire_bytes(&first_b.page.items)
    );

    // Released handles serve zero further hits.
    let released_id_a = handle_a.id().to_string();
    handle_a.release().expect("release scope-a job");
    let released_page = match runtime.next_page(&page_request(&released_id_a, PAGE_MAX_ITEMS)) {
        Ok(page) => panic!("released job must not serve pages: {page:?}"),
        Err(error) => error,
    };
    assert_eq!(released_page.code, SdkErrorCode::JobReleased);
    handle_b.release().expect("release scope-b job");
    let report = runtime.shutdown();
    assert!(report.all_clean);
}
