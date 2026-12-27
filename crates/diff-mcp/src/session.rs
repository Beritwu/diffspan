//! Per-session MCP runtime ownership, confinement and limit enforcement.
//!
//! Each [`McpSession`] owns one in-process [`JobRuntime`] for its entire
//! lifetime. Jobs submitted through [`McpSession::job_create`] are tracked in
//! a session-owned set with their expiry window; any [`McpSession::next_page`],
//! [`McpSession::cancel`] or [`McpSession::release`] call referencing a
//! foreign, unknown or expired `job_id` is rejected with `invalid_request`
//! *before* the runtime is touched. Dropping the session releases every owned
//! job and shuts the runtime down (cancelling anything left and joining
//! workers), so no worker thread or retained payload outlives the session.
//!
//! [`McpSession::compare`] runs one comparison synchronously through
//! [`diff_sdk::compare`] without creating a background job.
//!
//! Security policy:
//!
//! * [`McpSession::validate_path`] confines every filesystem input to the
//!   configured [`McpConfig::allowed_roots`]; when the allowlist is empty all
//!   filesystem inputs (`Files` and `LocalDirectory`) are rejected and only
//!   inline inputs are accepted. `..` escapes, relative paths, symlink
//!   targets resolving outside the allowlist and unresolvable paths are
//!   refused.
//! * Every serialized response is checked against
//!   [`McpConfig::max_response_bytes`]; an oversized result is rejected with
//!   `limit_exceeded` and [`LimitKind::ReturnBytes`].
//! * [`McpConfig::default_time_ms`] caps `request.limits.time_ms` and the
//!   job-level deadline, so one session can never outlast the configured
//!   per-session wall-clock budget.
//!
//! All operations are strictly read-only: the session never writes inputs and
//! never exposes write-back.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::{
    compare, CancelReceipt, CompareInput, JobConfig, JobOptions, JobRuntime, LimitKind, PageLimit,
    PageRequest, ReleaseReceipt, SdkError, SdkErrorCode, SdkRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default per-session response byte cap: 1 MiB of serialized JSON.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1_048_576;

/// Default per-session wall-clock budget in milliseconds: 30 s.
pub const DEFAULT_TIME_MS: u64 = 30_000;

/// Conservative byte reserve for the serialized `PageResponse` envelope when
/// choosing a page item budget under [`McpConfig::max_response_bytes`].
///
/// The envelope carries schema/version fields, progress counters and an opaque
/// continuation cursor; reserving this much keeps a full page of items from
/// exceeding the session cap solely because of framing overhead.
const NEXT_PAGE_ENVELOPE_RESERVE: usize = 1_536;

/// Session configuration carried by every [`McpSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConfig {
    /// Filesystem roots every path input must resolve inside. An empty list
    /// rejects all filesystem inputs (`Files` and `LocalDirectory`); inline
    /// inputs remain allowed.
    pub allowed_roots: Vec<PathBuf>,
    /// Maximum serialized JSON response size in bytes.
    pub max_response_bytes: usize,
    /// Maximum wall-clock budget (`request.limits.time_ms` and the job-level
    /// deadline) allowed for this session. Requests exceeding the cap are
    /// clamped to it.
    pub default_time_ms: u64,
    /// Stable identifier of this session, echoed in error context.
    pub session_id: String,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            allowed_roots: Vec::new(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_time_ms: DEFAULT_TIME_MS,
            session_id: "mcp-session-1".to_string(),
        }
    }
}

/// Owned per-session comparison runtime with confinement and limit
/// enforcement.
///
/// Create with [`McpSession::new`]; the session shuts down its runtime (and
/// releases every owned job) automatically when dropped.
pub struct McpSession {
    config: McpConfig,
    /// Session-owned job runtime; `None` only while [`Drop`] tears down.
    runtime: Option<JobRuntime>,
    /// Jobs this session created and has not released/expired yet.
    owned_jobs: BTreeSet<String>,
    /// Effective TTL expiry (Unix milliseconds) of each owned job, mirroring
    /// the runtime's clock so expired ids are rejected before any runtime
    /// call.
    expires_at: BTreeMap<String, u64>,
    /// Job ids already released or expired; keeps the rejection reason
    /// stable for repeat calls.
    retired_jobs: BTreeSet<String>,
    /// Effective cancel wait window for this session.
    cancel_wait_ms: u64,
    shutting_down: bool,
}

impl McpSession {
    /// Create a session that owns a fresh [`JobRuntime`] for its lifetime.
    ///
    /// # Panics
    ///
    /// Panics only when the job runtime's worker thread cannot be spawned at
    /// all (an OS-level resource failure); the session never silently accepts
    /// work it could not execute.
    pub fn new(config: McpConfig) -> Self {
        // Clamp job-level TTL and the cancel wait to the session wall-clock
        // budget so no job outlives the configured per-session time cap.
        let cancel_wait_ms = config.default_time_ms.min(5_000);
        let job_config = JobConfig {
            default_ttl_ms: config.default_time_ms,
            default_cancel_wait_ms: cancel_wait_ms,
            ..JobConfig::default()
        };
        let runtime = JobRuntime::new(job_config).unwrap_or_else(|error| {
            panic!(
                "failed to create MCP session job runtime: {}",
                error.message
            );
        });
        Self {
            config,
            runtime: Some(runtime),
            owned_jobs: BTreeSet::new(),
            expires_at: BTreeMap::new(),
            retired_jobs: BTreeSet::new(),
            cancel_wait_ms,
            shutting_down: false,
        }
    }

    /// Immutable view of the session configuration.
    pub fn config(&self) -> &McpConfig {
        &self.config
    }

    /// Number of jobs this session owns that have not been released or
    /// expired yet.
    pub fn live_job_count(&self) -> usize {
        self.owned_jobs.len()
    }

    /// Validate one filesystem path against [`McpConfig::allowed_roots`].
    ///
    /// * With an empty allowlist every filesystem path input is rejected with
    ///   `invalid_request` (inline inputs stay allowed and never reach this
    ///   function).
    /// * With a non-empty allowlist the path must be absolute, must not
    ///   contain `..` components, must canonicalize (resolving symlinks), and
    ///   the canonicalized target must sit inside at least one allowed root.
    ///
    /// # Errors
    ///
    /// Returns `invalid_request` with the offending `path` field for any
    /// violation described above.
    pub fn validate_path(&self, raw_path: &Path) -> Result<PathBuf, SdkError> {
        if self.config.allowed_roots.is_empty() {
            return Err(path_error(
                "no allowed_roots configured; filesystem inputs are rejected by this session",
                raw_path,
            ));
        }
        if raw_path.as_os_str().is_empty() {
            return Err(
                SdkError::new(SdkErrorCode::InvalidRequest, "path must not be empty")
                    .with_field("path"),
            );
        }
        // Syntactic `..` rejection: refuse any parent-component traversal
        // before touching the filesystem.
        if raw_path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(path_error(
                "path escapes allowed roots via a `..` component",
                raw_path,
            ));
        }
        if !raw_path.is_absolute() {
            return Err(path_error("path must be absolute", raw_path));
        }
        // Canonicalize to resolve symlinks and `.`/prefix noise, then require
        // the resolved target to live inside at least one allowed root.
        let canonical = raw_path.canonicalize().map_err(|error| {
            path_error(
                &format!("path could not be resolved against allowed roots: {error}"),
                raw_path,
            )
        })?;
        if !self.path_within_allowed_roots(&canonical) {
            return Err(path_error(
                "path is outside allowed_roots after resolution",
                raw_path,
            ));
        }
        Ok(canonical)
    }

    /// Run one comparison synchronously and return its serialized response.
    ///
    /// The request is deserialized as a [`SdkRequest`]; every path inside
    /// `Files`/`LocalDirectory` inputs is validated against
    /// [`McpConfig::allowed_roots`]; `request.limits.time_ms` is clamped to
    /// [`McpConfig::default_time_ms`]; the comparison then runs through
    /// [`diff_sdk::compare`] (no background job is created) and the
    /// serialized response is checked against
    /// [`McpConfig::max_response_bytes`].
    ///
    /// # Errors
    ///
    /// Returns `invalid_json` for malformed input, `invalid_request` for
    /// structural/confinement violations and `limit_exceeded`
    /// (`LimitKind::ReturnBytes`) when the response is oversized.
    pub fn compare(&mut self, req_value: Value) -> Result<Value, SdkError> {
        if self.shutting_down {
            return Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                "session is shutting down",
            ));
        }
        let request: SdkRequest = serde_json::from_value(req_value)
            .map_err(|error| invalid_json_error("compare", &error.to_string()))?;
        self.validate_request_confinement(&request)?;
        let request = self.apply_time_cap(request);
        let response = compare(&request);
        let value = serde_json::to_value(&response).map_err(|error| {
            invalid_request_error("compare", &format!("failed to serialize response: {error}"))
        })?;
        self.enforce_response_cap("compare", value)
    }

    /// Build a [`diff_sdk::CompareResponse`] JSON skeleton for a completed
    /// session-owned job without failing when its full inline changes exceed
    /// `max_response_bytes`.
    ///
    /// The skeleton clones the job's completed summary result and clears every
    /// inline `changes` array so obtaining the base response structure never
    /// trips the session response cap solely because of full unpaginated
    /// changes. Callers can then re-attach page items incrementally while
    /// tracking their own budget against [`McpConfig::max_response_bytes`].
    ///
    /// # Errors
    ///
    /// Returns `invalid_request` when the job is foreign, unknown, expired or
    /// not yet completed with a result; otherwise propagates runtime errors.
    pub fn job_response_skeleton(&mut self, job_id: &str) -> Result<Value, SdkError> {
        self.require_owned_job("compare", job_id)?;
        let status = self.runtime_ref().status(job_id)?;
        let response = status.result.ok_or_else(|| {
            invalid_request_error(
                "compare",
                &format!("job `{job_id}` has no completed result available"),
            )
        })?;
        let mut value = serde_json::to_value(&response).map_err(|error| {
            invalid_request_error("compare", &format!("failed to serialize response: {error}"))
        })?;
        clear_inline_changes(&mut value);
        Ok(value)
    }

    /// Enforce [`McpConfig::max_response_bytes`] on one assembled response.
    ///
    /// Exposes the session's exact response-cap check so callers assembling a
    /// response outside a single session operation can validate the final
    /// value with the same error type and `return_bytes` limit details.
    ///
    /// # Errors
    ///
    /// Returns `limit_exceeded` (`LimitKind::ReturnBytes`) when the serialized
    /// value exceeds the configured cap.
    pub fn check_response_cap(&self, op: &str, value: Value) -> Result<Value, SdkError> {
        self.enforce_response_cap(op, value)
    }

    /// Submit a `job.create` command, owning the resulting background job.
    ///
    /// Accepts the JSONL-style envelope `{"request": <SdkRequest>,
    /// "options": <JobOptions>?}`; bare [`SdkRequest`] values are also
    /// accepted. The same path confinement and [`McpConfig::default_time_ms`]
    /// cap (request `limits.time_ms` and `options.deadline_ms`) apply as in
    /// [`McpSession::compare`]. `options.stream` is rejected because the
    /// session exposes no stream receiver.
    ///
    /// Returns the serialized [`JobStatus`] of the submitted job.
    ///
    /// # Errors
    ///
    /// Same error classes as [`McpSession::compare`], plus `queue_full` when
    /// the session runtime cannot accept the job.
    pub fn job_create(&mut self, cmd_value: Value) -> Result<Value, SdkError> {
        if self.shutting_down {
            return Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                "session is shutting down",
            ));
        }
        let (mut request, mut options) = parse_create_payload(&cmd_value)?;
        if options.stream.is_some() {
            return Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                "McpSession does not expose a JobStream receiver; omit options.stream and use \
                 next_page"
                    .to_string(),
            )
            .with_field("options.stream"));
        }
        self.validate_request_confinement(&request)?;
        request = self.apply_time_cap(request);
        // Session wall-clock enforcement: cap the job-level deadline so a job
        // can never outlive `default_time_ms`.
        options.deadline_ms = Some(
            options
                .deadline_ms
                .map_or(self.config.default_time_ms, |deadline| {
                    deadline.min(self.config.default_time_ms)
                }),
        );
        let (job_id, ttl_ms) = {
            let runtime = self.runtime_ref();
            let handle = runtime
                .submit(request, options.clone())
                .map_err(|error| error.with_field("job_id"))?;
            (
                handle.id().to_string(),
                options.ttl_ms.unwrap_or(self.config.default_time_ms),
            )
        };
        // Mirror the runtime's effective TTL so session-side expiry checks
        // stay aligned with the runtime's own clock/sweep behaviour. The
        // session clamps `default_ttl_ms` to `default_time_ms` at creation,
        // so this is the same value the runtime would apply.
        self.owned_jobs.insert(job_id.clone());
        self.expires_at
            .insert(job_id.clone(), now_unix_ms().saturating_add(ttl_ms));
        let status = self
            .runtime_ref()
            .status(&job_id)
            .map_err(|error| error.with_field("job_id"))?;
        let value = serde_json::to_value(&status).map_err(|error| {
            invalid_request_error(
                "job_create",
                &format!("failed to serialize job status: {error}"),
            )
        })?;
        self.enforce_response_cap("job_create", value)
    }

    /// Serve one page of a session-owned job.
    ///
    /// Accepts `{"job_id", "cursor"?, "limit"? {"max_items", "max_bytes"}?,
    /// "wait_ms"?, "max_bytes"?}`; the top-level `max_bytes` overrides the
    /// nested limit's byte budget. Foreign, unknown or expired `job_id`s are
    /// rejected with `invalid_request` before the runtime is touched. Byte
    /// budgets are clamped to [`McpConfig::max_response_bytes`] and the
    /// serialized page is re-checked against the same cap.
    ///
    /// # Errors
    ///
    /// `invalid_request` for framing or ownership violations; runtime domain
    /// errors (`job_not_ready`, `invalid_cursor`, ...) otherwise;
    /// `limit_exceeded` (`LimitKind::ReturnBytes`) when the served page is
    /// oversized.
    pub fn next_page(&mut self, cmd_value: Value) -> Result<Value, SdkError> {
        if self.shutting_down {
            return Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                "session is shutting down",
            ));
        }
        let payload: NextPagePayload = serde_json::from_value(cmd_value).map_err(|error| {
            invalid_request_error("next_page", &format!("invalid fields: {error}"))
        })?;
        self.require_owned_job("next_page", &payload.job_id)?;
        let mut limit = payload.limit.unwrap_or_default();
        // Top-level `max_bytes` (MCP command form) overrides the nested
        // limit's byte budget when present.
        if let Some(max_bytes) = payload.max_bytes {
            limit.max_bytes = max_bytes;
        }
        if limit.max_items == 0 {
            limit.max_items = PageLimit::default().max_items;
        }
        if limit.max_bytes == 0 || limit.max_bytes > self.config.max_response_bytes as u64 {
            limit.max_bytes = self.config.max_response_bytes as u64;
        }
        let requested_budget = limit.max_bytes;
        // Keep room for the PageResponse envelope (including cursor token) so
        // a full page of items does not trip the session response cap solely
        // because of framing overhead.
        let reserved_budget = self
            .config
            .max_response_bytes
            .saturating_sub(NEXT_PAGE_ENVELOPE_RESERVE)
            .max(1) as u64;
        let mut effective_budget = requested_budget.min(reserved_budget).max(1);
        let mut attempts = 0usize;
        loop {
            attempts += 1;
            let request = PageRequest {
                job_id: payload.job_id.clone(),
                cursor: payload.cursor.clone(),
                limit: Some(PageLimit {
                    max_items: limit.max_items,
                    max_bytes: effective_budget,
                }),
                wait_ms: payload.wait_ms.unwrap_or(0),
            };
            match self.runtime_ref().next_page(&request) {
                Ok(page) => {
                    let value = serde_json::to_value(&page).map_err(|error| {
                        invalid_request_error(
                            "next_page",
                            &format!("failed to serialize page: {error}"),
                        )
                    })?;
                    let bytes = serde_json::to_vec(&value)
                        .map_err(|error| {
                            invalid_request_error(
                                "next_page",
                                &format!("failed to measure size: {error}"),
                            )
                        })?
                        .len();
                    if bytes <= self.config.max_response_bytes {
                        return Ok(value);
                    }
                    if attempts >= 6 || effective_budget <= 1 {
                        return self.enforce_response_cap("next_page", value);
                    }
                    // Retry at the same cursor with a smaller item budget so
                    // the envelope plus items fits inside the session cap.
                    let overflow = (bytes - self.config.max_response_bytes) as u64;
                    let next_budget = effective_budget
                        .saturating_sub(overflow.saturating_add(64))
                        .max(1);
                    if next_budget >= effective_budget {
                        return self.enforce_response_cap("next_page", value);
                    }
                    effective_budget = next_budget;
                }
                Err(error)
                    if error.code == SdkErrorCode::LimitExceeded
                        && effective_budget < requested_budget
                        && attempts < 6 =>
                {
                    // The first item is larger than the reserved item budget;
                    // retry at the caller-allowed maximum budget.
                    effective_budget = requested_budget;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Cancel one session-owned job.
    ///
    /// Accepts `{"job_id", "wait_ms"?}`; `wait_ms` defaults to the session's
    /// cancel wait window. Foreign, unknown or expired `job_id`s are rejected
    /// with `invalid_request` before the runtime is touched.
    ///
    /// # Errors
    ///
    /// `invalid_request` for framing or ownership violations; runtime domain
    /// errors (`job_released`, ...) otherwise.
    pub fn cancel(&mut self, cmd_value: Value) -> Result<Value, SdkError> {
        if self.shutting_down {
            return Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                "session is shutting down",
            ));
        }
        let payload: JobIdPayload = parse_job_payload(&cmd_value, "cancel")?;
        let wait_ms = payload.wait_ms.unwrap_or(self.cancel_wait_ms);
        self.require_owned_job("cancel", &payload.job_id)?;
        let receipt: CancelReceipt = self.runtime_ref().cancel(&payload.job_id, wait_ms)?;
        let value = serde_json::to_value(&receipt).map_err(|error| {
            invalid_request_error("cancel", &format!("failed to serialize receipt: {error}"))
        })?;
        self.enforce_response_cap("cancel", value)
    }

    /// Release one session-owned job, freeing its retained resources.
    ///
    /// Accepts `{"job_id"}`. Foreign, unknown or expired `job_id`s are
    /// rejected with `invalid_request` before the runtime is touched.
    ///
    /// # Errors
    ///
    /// `invalid_request` for framing or ownership violations; runtime domain
    /// errors (`already_released`, ...) otherwise.
    pub fn release(&mut self, cmd_value: Value) -> Result<Value, SdkError> {
        if self.shutting_down {
            return Err(SdkError::new(
                SdkErrorCode::InvalidRequest,
                "session is shutting down",
            ));
        }
        let payload: JobIdPayload = parse_job_payload(&cmd_value, "release")?;
        self.require_owned_job("release", &payload.job_id)?;
        let receipt: ReleaseReceipt = self.runtime_ref().release(&payload.job_id)?;
        self.retire_job(&payload.job_id);
        let value = serde_json::to_value(&receipt).map_err(|error| {
            invalid_request_error("release", &format!("failed to serialize receipt: {error}"))
        })?;
        self.enforce_response_cap("release", value)
    }

    /// Borrow the session runtime; every public entry point guards on
    /// `shutting_down` first, so this is only `None` mid-teardown.
    fn runtime_ref(&self) -> &JobRuntime {
        self.runtime
            .as_ref()
            .expect("session runtime is live outside teardown")
    }

    /// Check a request's filesystem inputs against the allowlist.
    fn validate_request_confinement(&self, request: &SdkRequest) -> Result<(), SdkError> {
        match &request.input {
            CompareInput::Inline { .. } => Ok(()),
            CompareInput::Files {
                left_path,
                right_path,
            } => {
                self.validate_path_str(left_path, "input.left_path")?;
                self.validate_path_str(right_path, "input.right_path")
            }
            CompareInput::LocalDirectory {
                left_root,
                right_root,
                ..
            } => {
                self.validate_path_str(left_root, "input.left_root")?;
                self.validate_path_str(right_root, "input.right_root")
            }
        }
    }

    /// Validate one raw path string coming from a request payload.
    fn validate_path_str(&self, raw: &str, field: &str) -> Result<(), SdkError> {
        match self.validate_path(Path::new(raw)) {
            Ok(_) => Ok(()),
            Err(mut error) => {
                error.field = Some(field.to_string());
                if error.path.is_none() {
                    error.path = Some(raw.to_string());
                }
                Err(error)
            }
        }
    }

    /// Whether a canonicalized path sits inside (or equals) any allowed root.
    fn path_within_allowed_roots(&self, canonical: &Path) -> bool {
        self.config.allowed_roots.iter().any(|root| {
            let root = match root.canonicalize() {
                Ok(root) => root,
                Err(_) => return false,
            };
            canonical == root || canonical.starts_with(root)
        })
    }

    /// Clamp `request.limits.time_ms` to [`McpConfig::default_time_ms`].
    fn apply_time_cap(&self, mut request: SdkRequest) -> SdkRequest {
        if request.request.limits.time_ms > self.config.default_time_ms {
            request.request.limits.time_ms = self.config.default_time_ms;
        }
        request
    }

    /// Reject a command whose `job_id` is not owned, has expired, or was
    /// released by this session.
    ///
    /// Ownership and expiry are checked *before* any runtime call so foreign,
    /// unknown and expired ids never touch the job runtime.
    fn require_owned_job(&mut self, op: &str, job_id: &str) -> Result<(), SdkError> {
        if self.owned_jobs.contains(job_id) {
            if let Some(expires_at) = self.expires_at.get(job_id).copied() {
                if now_unix_ms() >= expires_at {
                    self.retire_job(job_id);
                    return Err(invalid_request_error(
                        op,
                        &format!(
                            "job `{job_id}` expired in session `{}`",
                            self.config.session_id
                        ),
                    ));
                }
            }
            return Ok(());
        }
        if self.retired_jobs.contains(job_id) {
            return Err(invalid_request_error(
                op,
                &format!(
                    "job `{job_id}` is no longer live in session `{}`",
                    self.config.session_id
                ),
            ));
        }
        Err(invalid_request_error(
            op,
            &format!(
                "job `{job_id}` is not owned by session `{}`",
                self.config.session_id
            ),
        ))
    }

    /// Mark a job as retired after a successful release or expiry.
    fn retire_job(&mut self, job_id: &str) {
        self.owned_jobs.remove(job_id);
        self.expires_at.remove(job_id);
        self.retired_jobs.insert(job_id.to_string());
    }

    /// Enforce [`McpConfig::max_response_bytes`] on one serialized result.
    fn enforce_response_cap(&self, op: &str, value: Value) -> Result<Value, SdkError> {
        let bytes = serde_json::to_vec(&value)
            .map_err(|error| {
                invalid_request_error(op, &format!("failed to measure size: {error}"))
            })?
            .len();
        if bytes > self.config.max_response_bytes {
            let mut error = SdkError::new(
                SdkErrorCode::LimitExceeded,
                format!(
                    "{op} response of {bytes} bytes exceeds max_response_bytes {}",
                    self.config.max_response_bytes
                ),
            )
            .with_field("max_response_bytes");
            error.limit = Some(LimitKind::ReturnBytes);
            return Err(error);
        }
        Ok(value)
    }
}

impl Drop for McpSession {
    fn drop(&mut self) {
        self.shutting_down = true;
        // Disconnect cleanly: release every still-owned job so retained
        // payloads are freed, then shut the runtime down explicitly
        // (cancels anything left and joins worker threads).
        let owned: Vec<String> = self.owned_jobs.iter().cloned().collect();
        if let Some(runtime) = self.runtime.as_ref() {
            for job_id in owned {
                let _ = runtime.release(&job_id);
            }
        }
        self.owned_jobs.clear();
        self.expires_at.clear();
        if let Some(runtime) = self.runtime.take() {
            let _ = runtime.shutdown();
        }
    }
}

/// Current wall-clock time in Unix milliseconds.
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Parse a `{"job_id", "wait_ms"?}` command payload.
fn parse_job_payload(value: &Value, op: &str) -> Result<JobIdPayload, SdkError> {
    serde_json::from_value::<JobIdPayload>(value.clone())
        .map_err(|error| invalid_request_error(op, &format!("invalid fields: {error}")))
}

/// `job_id` plus optional wait window, shared by `cancel`/`release`.
#[derive(Deserialize)]
struct JobIdPayload {
    job_id: String,
    #[serde(default)]
    wait_ms: Option<u64>,
}

/// `next_page` command payload: the SDK [`PageRequest`] fields plus the
/// MCP-level top-level `max_bytes` byte budget.
#[derive(Deserialize)]
struct NextPagePayload {
    job_id: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<PageLimit>,
    #[serde(default)]
    wait_ms: Option<u64>,
    #[serde(default)]
    max_bytes: Option<u64>,
}

/// `job.create` command payload.
#[derive(Deserialize)]
struct CreatePayload {
    request: SdkRequest,
    #[serde(default)]
    options: JobOptions,
}

/// Parse a `job.create` command envelope: `{"request": ..., "options": ...}`
/// or a bare [`SdkRequest`].
fn parse_create_payload(value: &Value) -> Result<(SdkRequest, JobOptions), SdkError> {
    if let Ok(payload) = serde_json::from_value::<CreatePayload>(value.clone()) {
        return Ok((payload.request, payload.options));
    }
    let request: SdkRequest = serde_json::from_value(value.clone()).map_err(|error| {
        invalid_request_error("job_create", &format!("invalid fields: {error}"))
    })?;
    Ok((request, JobOptions::default()))
}

/// Clear every inline `changes` array in a serialized `CompareResponse`
/// skeleton (pair result or directory report entries).
fn clear_inline_changes(value: &mut Value) {
    if let Some(result) = value
        .get_mut("outcome")
        .and_then(|outcome| outcome.get_mut("result"))
    {
        if let Some(changes) = result.get_mut("changes") {
            *changes = Value::Array(Vec::new());
        }
    }
    if let Some(entries) = value
        .get_mut("outcome")
        .and_then(|outcome| outcome.get_mut("report"))
        .and_then(|report| report.get_mut("entries"))
        .and_then(Value::as_array_mut)
    {
        for entry in entries {
            if let Some(changes) = entry
                .get_mut("outcome")
                .and_then(|outcome| outcome.get_mut("result"))
                .and_then(|result| result.get_mut("changes"))
            {
                *changes = Value::Array(Vec::new());
            }
        }
    }
}

/// Build a structured `invalid_json` error.
fn invalid_json_error(context: &str, detail: &str) -> SdkError {
    SdkError::new(
        SdkErrorCode::InvalidJson,
        format!("{context}: invalid JSON payload: {detail}"),
    )
}

/// Build a structured `invalid_request` error.
fn invalid_request_error(context: &str, detail: &str) -> SdkError {
    SdkError::new(SdkErrorCode::InvalidRequest, format!("{context}: {detail}"))
}

/// Build a confinement error for one offending filesystem path.
fn path_error(message: &str, raw_path: &Path) -> SdkError {
    let mut error = SdkError::new(SdkErrorCode::InvalidRequest, message).with_field("path");
    error.path = Some(raw_path.display().to_string());
    error
}
