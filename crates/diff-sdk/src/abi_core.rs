//! 100% safe ABI core for the C ABI bindings.
//!
//! The crate-level `#![forbid(unsafe_code)]` (see `lib.rs`) applies here: this
//! module implements the handle and version state machine that sits between
//! the C ABI surface and the read-only [`crate::job::JobRuntime`]. Every entry
//! point is pure Rust and safe; the unsafe `extern "C"` wrappers live in a
//! separate crate and only translate raw pointers and statuses around this
//! layer.
//!
//! Design rules:
//!
//! * Version negotiation rejects a mismatched major (`!= 1`) or a minor newer
//!   than this build (`> 0`) before any job is created.
//! * Jobs and buffers are referenced only by opaque `u64` handles. A handle
//!   that was never issued, already freed or already released resolves to
//!   [`AbiStatus::InvalidHandle`]; a second `job_release` of the same handle
//!   is an error, never a second receipt.
//! * Job payloads cross the boundary as JSON strings; failures always carry a
//!   `(status, message)` pair so the C side can render diagnostics without
//!   inspecting internals.
//!
//! [`AbiContext`] is single-threaded and `!Send`/`!Sync` on purpose: C hosts
//! pin one context per boundary thread.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::job::{JobConfig, JobOptions, JobRuntime};
use crate::page::PageRequest;
use crate::types::{CompareResponse, SdkError, SdkErrorCode, SdkRequest};
use crate::{capabilities, compare};

/// Major ABI version of this build (must equal the client major).
pub const ABI_VERSION_MAJOR: u32 = 1;

/// Minor ABI version of this build (client minors above 0 are rejected).
pub const ABI_VERSION_MINOR: u32 = 0;

/// ABI-level status code returned across the C boundary.
///
/// The discriminants are part of the ABI contract (`#[repr(i32)]`): values
/// `0..=6` must keep their numeric meaning for the lifetime of ABI v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum AbiStatus {
    /// The operation succeeded.
    Ok = 0,
    /// The client ABI version is incompatible with this build.
    IncompatibleVersion = 1,
    /// The handle does not refer to a live job or buffer.
    InvalidHandle = 2,
    /// Input bytes were not valid UTF-8.
    InvalidUtf8 = 3,
    /// The request JSON was structurally or semantically invalid.
    InvalidRequest = 4,
    /// The supplied buffer is too small for the requested payload.
    BufferTooSmall = 5,
    /// An internal error occurred that is not attributable to the request.
    InternalError = 6,
}

impl AbiStatus {
    /// Numeric value of this status as exchanged across the C boundary.
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Map an [`SdkErrorCode`] to the ABI-level status.
    const fn from_sdk_code(code: SdkErrorCode) -> Self {
        match code {
            SdkErrorCode::InvalidJson => Self::InvalidRequest,
            SdkErrorCode::InvalidRequest
            | SdkErrorCode::InvalidRule
            | SdkErrorCode::UnsupportedFormat
            | SdkErrorCode::AmbiguousKey
            | SdkErrorCode::LimitExceeded
            | SdkErrorCode::StaleRevision
            | SdkErrorCode::DuplicateRequestId
            | SdkErrorCode::IncompleteStream => Self::InvalidRequest,
            SdkErrorCode::DecodeError => Self::InvalidUtf8,
            SdkErrorCode::JobNotFound
            | SdkErrorCode::JobReleased
            | SdkErrorCode::AlreadyReleased
            | SdkErrorCode::JobExpired
            | SdkErrorCode::CursorExpired
            | SdkErrorCode::JobNotReady
            | SdkErrorCode::JobCancelled => Self::InvalidHandle,
            SdkErrorCode::InvalidCursor => Self::InvalidRequest,
            SdkErrorCode::ReadError | SdkErrorCode::QueueFull | SdkErrorCode::WorkerPanicked => {
                Self::InternalError
            }
        }
    }
}

/// One live job created through [`AbiContext::job_create`].
#[allow(dead_code)]
struct LiveJob {
    request: SdkRequest,
    options: JobOptions,
    job_id: String,
}

/// A live job detached from its context so the caller can call the runtime
/// without holding the context lock, reattaching it only if the runtime call
/// fails.
pub(crate) struct DetachedJob {
    handle: u64,
    job: LiveJob,
}

impl DetachedJob {
    /// Runtime job id of the detached job.
    pub(crate) fn job_id(&self) -> &str {
        &self.job.job_id
    }
}

/// Opaque buffer handle bookkeeping.
struct AbiBuffer {
    bytes: Vec<u8>,
}

/// Error alias: `(status, message)` pairs returned by every fallible entry
/// point.
type AbiError = (AbiStatus, String);

/// Build a structured `(status, message)` error.
fn abi_err(status: AbiStatus, message: impl Into<String>) -> AbiError {
    (status, message.into())
}

/// Build an [`AbiError`] from an [`SdkError`] and a fixed ABI status.
fn sdk_err(error: &SdkError, status: AbiStatus) -> AbiError {
    (status, error.message.clone())
}

/// Map an [`SdkError`] returned by a runtime call to its ABI status and
/// message pair.
pub(crate) fn runtime_error(error: &SdkError) -> AbiError {
    sdk_err(error, AbiStatus::from_sdk_code(error.code))
}

/// Validate an ABI version pair against this build.
fn check_version(client_major: u32, client_minor: u32) -> Result<(), AbiError> {
    if client_major != ABI_VERSION_MAJOR {
        return Err(abi_err(
            AbiStatus::IncompatibleVersion,
            format!(
                "client ABI major {client_major} is incompatible; expected {major}",
                major = ABI_VERSION_MAJOR
            ),
        ));
    }
    if client_minor > ABI_VERSION_MINOR {
        return Err(abi_err(
            AbiStatus::IncompatibleVersion,
            format!(
                "client ABI minor {client_minor} is newer than this build's minor {minor}",
                minor = ABI_VERSION_MINOR
            ),
        ));
    }
    Ok(())
}

/// Map the first structured error of a failed [`CompareResponse`] onto an ABI
/// status and message.
fn response_failure(response: &CompareResponse) -> AbiError {
    let code = match &response.outcome {
        crate::types::CompareOutcome::Error { error } => Some(error.code),
        crate::types::CompareOutcome::Pair { result } => result
            .errors
            .first()
            .map(|error| SdkErrorCode::from(error.code)),
        #[cfg(feature = "directory")]
        crate::types::CompareOutcome::Directory { report } => report
            .request_errors
            .first()
            .map(|error| SdkErrorCode::from(error.code)),
    };
    match code {
        Some(code) => {
            let status = AbiStatus::from_sdk_code(code);
            (status, code.as_str().to_string())
        }
        None => abi_err(
            AbiStatus::InternalError,
            "comparison failed without a structured error",
        ),
    }
}

/// Safe handle/version state machine backing the DiffSpan C ABI bindings.
///
/// One context owns one [`JobRuntime`] and its buffer table. It is created
/// with [`AbiContext::new`], used through the `job_*` / `*_buffer` methods and
/// dropped to shut the runtime down (worker threads are joined and live jobs
/// cancelled by `JobRuntime::shutdown` via `Drop`).
pub struct AbiContext {
    runtime: JobRuntime,
    live_jobs: BTreeMap<u64, LiveJob>,
    next_job_handle: u64,
    buffers: BTreeMap<u64, AbiBuffer>,
    next_buffer_handle: u64,
}

impl std::fmt::Debug for AbiContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbiContext")
            .field("live_jobs", &self.live_jobs.len())
            .field("next_job_handle", &self.next_job_handle)
            .field("buffers", &self.buffers.len())
            .field("next_buffer_handle", &self.next_buffer_handle)
            .finish()
    }
}

impl Default for AbiContext {
    fn default() -> Self {
        Self::new()
    }
}

impl AbiContext {
    /// Create a new ABI context with a default [`JobConfig`] runtime.
    pub fn new() -> Self {
        let runtime = JobRuntime::new(JobConfig::default())
            .expect("default JobRuntime must construct with default config");
        Self {
            runtime,
            live_jobs: BTreeMap::new(),
            next_job_handle: 1,
            buffers: BTreeMap::new(),
            next_buffer_handle: 1,
        }
    }

    /// Negotiate a client ABI version pair against this build.
    ///
    /// Returns `Ok(())` only when `client_major == [`ABI_VERSION_MAJOR`]` and
    /// `client_minor <= [`ABI_VERSION_MINOR`]; otherwise
    /// `Err((AbiStatus::IncompatibleVersion, message))`.
    pub fn negotiate_version(
        client_major: u32,
        client_minor: u32,
    ) -> Result<(), (AbiStatus, String)> {
        check_version(client_major, client_minor)
    }

    /// Serialize the deterministic [`crate::capabilities`] description to
    /// JSON.
    pub fn capabilities_json(&self) -> Result<String, (AbiStatus, String)> {
        serde_json::to_string(&capabilities()).map_err(|error| {
            abi_err(
                AbiStatus::InternalError,
                format!("failed to serialize capabilities: {error}"),
            )
        })
    }

    /// Execute one JSON [`SdkRequest`] document synchronously.
    ///
    /// Framing problems (invalid JSON, non-object documents, unknown fields)
    /// fail with [`AbiStatus::InvalidRequest`]; engine-level failures carry
    /// the ABI status mapped from the response's first structured error code.
    pub fn compare_json(&self, req_json: &str) -> Result<String, (AbiStatus, String)> {
        let value: Value = serde_json::from_str(req_json).map_err(|error| {
            abi_err(AbiStatus::InvalidRequest, format!("invalid JSON: {error}"))
        })?;
        let request: SdkRequest = serde_json::from_value(value).map_err(|error| {
            abi_err(
                AbiStatus::InvalidRequest,
                format!("invalid request: {error}"),
            )
        })?;
        let response = compare(&request);
        if !response.status.is_success() {
            return Err(response_failure(&response));
        }
        serde_json::to_string(&response).map_err(|error| {
            abi_err(
                AbiStatus::InternalError,
                format!("failed to serialize compare response: {error}"),
            )
        })
    }

    /// Create a background job and return its opaque ABI handle.
    ///
    /// The version pair is negotiated first: an incompatible client is
    /// rejected with [`AbiStatus::IncompatibleVersion`] before any runtime
    /// work happens. `req_json` must be a JSON [`SdkRequest`] document;
    /// optional `"options"` (a [`JobOptions`]) and `"wait_ms"` (the initial
    /// readiness wait for the first page) may accompany it.
    pub fn job_create(
        &mut self,
        client_major: u32,
        client_minor: u32,
        req_json: &str,
    ) -> Result<u64, (AbiStatus, String)> {
        self.job_create_inner(client_major, client_minor, req_json, None)
    }

    /// Test-only variant of [`AbiContext::job_create`] that attaches runtime
    /// hooks so tests can hold a job queued/running deterministically.
    #[cfg(test)]
    pub(crate) fn job_create_with_hooks(
        &mut self,
        client_major: u32,
        client_minor: u32,
        req_json: &str,
        hooks: Option<std::sync::Arc<dyn crate::job::JobHooks>>,
    ) -> Result<u64, (AbiStatus, String)> {
        self.job_create_inner(client_major, client_minor, req_json, hooks)
    }

    /// Shared implementation of [`AbiContext::job_create`].
    fn job_create_inner(
        &mut self,
        client_major: u32,
        client_minor: u32,
        req_json: &str,
        hooks: Option<std::sync::Arc<dyn crate::job::JobHooks>>,
    ) -> Result<u64, (AbiStatus, String)> {
        check_version(client_major, client_minor)?;

        let envelope: Value = serde_json::from_str(req_json).map_err(|error| {
            abi_err(AbiStatus::InvalidRequest, format!("invalid JSON: {error}"))
        })?;
        let object = envelope.as_object().ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidRequest,
                "job_create request must be a JSON object",
            )
        })?;

        let request: SdkRequest = serde_json::from_value(envelope.clone()).map_err(|error| {
            abi_err(
                AbiStatus::InvalidRequest,
                format!("invalid job request: {error}"),
            )
        })?;
        let options: JobOptions = match object.get("options") {
            Some(Value::Null) | None => JobOptions::default(),
            Some(_) => {
                serde_json::from_value(object.get("options").cloned().unwrap_or(Value::Null))
                    .map_err(|error| {
                        abi_err(
                            AbiStatus::InvalidRequest,
                            format!("invalid job options: {error}"),
                        )
                    })?
            }
        };

        let handle = self
            .runtime
            .submit_with_hooks(request.clone(), options.clone(), hooks)
            .map_err(|error| runtime_error(&error))?;
        let job_id = handle.id().to_string();
        let abi_handle = self.next_job_handle;
        self.next_job_handle = self.next_job_handle.saturating_add(1);
        self.live_jobs.insert(
            abi_handle,
            LiveJob {
                request,
                options,
                job_id,
            },
        );
        Ok(abi_handle)
    }

    /// Serve one page of a live job's result as JSON.
    ///
    /// `page_req_json` is a JSON [`PageRequest`] object; its `job_id` field is
    /// always overridden with the job bound to `handle` so a forged or stale
    /// id can never address another job. An unknown or already released
    /// handle fails with [`AbiStatus::InvalidHandle`].
    pub fn job_next_page_json(
        &mut self,
        handle: u64,
        page_req_json: &str,
    ) -> Result<String, (AbiStatus, String)> {
        let job = self.live_jobs.get(&handle).ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidHandle,
                format!("unknown job handle {handle}"),
            )
        })?;
        let mut value: Value = serde_json::from_str(page_req_json).map_err(|error| {
            abi_err(
                AbiStatus::InvalidRequest,
                format!("invalid page request JSON: {error}"),
            )
        })?;
        let object = value.as_object_mut().ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidRequest,
                "page request must be a JSON object",
            )
        })?;
        // The ABI handle is authoritative: never trust or require a caller-supplied id.
        object.insert("job_id".to_string(), Value::String(job.job_id.clone()));
        let request: PageRequest = serde_json::from_value(value).map_err(|error| {
            abi_err(
                AbiStatus::InvalidRequest,
                format!("invalid page request JSON: {error}"),
            )
        })?;
        let page = self
            .runtime
            .next_page(&request)
            .map_err(|error| sdk_err(&error, AbiStatus::from_sdk_code(error.code)))?;
        serde_json::to_string(&page).map_err(|error| {
            abi_err(
                AbiStatus::InternalError,
                format!("failed to serialize page response: {error}"),
            )
        })
    }

    /// Prepare a pagination call for `handle` without touching the runtime.
    ///
    /// Validates `page_req_json` and overrides its `job_id` with the job bound
    /// to `handle`, returning a cloned [`JobRuntime`] and the parsed
    /// [`PageRequest`] so the caller can drop its context lock before
    /// [`JobRuntime::next_page`] potentially waits.
    pub(crate) fn prepare_next_page(
        &self,
        handle: u64,
        page_req_json: &str,
    ) -> Result<(JobRuntime, PageRequest), (AbiStatus, String)> {
        let job = self.live_jobs.get(&handle).ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidHandle,
                format!("unknown job handle {handle}"),
            )
        })?;
        let mut value: Value = serde_json::from_str(page_req_json).map_err(|error| {
            abi_err(
                AbiStatus::InvalidRequest,
                format!("invalid page request JSON: {error}"),
            )
        })?;
        let object = value.as_object_mut().ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidRequest,
                "page request must be a JSON object",
            )
        })?;
        object.insert("job_id".to_string(), Value::String(job.job_id.clone()));
        let request: PageRequest = serde_json::from_value(value).map_err(|error| {
            abi_err(
                AbiStatus::InvalidRequest,
                format!("invalid page request JSON: {error}"),
            )
        })?;
        Ok((self.runtime.clone(), request))
    }

    /// Prepare cancellation for `handle`, returning a cloned [`JobRuntime`]
    /// and the bound runtime job id so the caller can drop its context lock
    /// before [`JobRuntime::cancel`] waits.
    pub(crate) fn prepare_cancel(
        &self,
        handle: u64,
    ) -> Result<(JobRuntime, String), (AbiStatus, String)> {
        let job = self.live_jobs.get(&handle).ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidHandle,
                format!("unknown job handle {handle}"),
            )
        })?;
        Ok((self.runtime.clone(), job.job_id.clone()))
    }

    /// Whether `handle` still refers to a live job in this context.
    pub(crate) fn has_live_job(&self, handle: u64) -> bool {
        self.live_jobs.contains_key(&handle)
    }

    /// Detach a live job from this context for a lock-free runtime release.
    pub(crate) fn detach_job(
        &mut self,
        handle: u64,
    ) -> Result<(JobRuntime, DetachedJob), (AbiStatus, String)> {
        let job = self.live_jobs.remove(&handle).ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidHandle,
                format!("unknown or already released job handle {handle}"),
            )
        })?;
        Ok((self.runtime.clone(), DetachedJob { handle, job }))
    }

    /// Reattach a job whose lock-free release failed, restoring the handle.
    pub(crate) fn reattach_job(&mut self, detached: DetachedJob) {
        self.live_jobs.insert(detached.handle, detached.job);
    }

    /// Request cancellation of a live job. Returns the JSON
    /// [`crate::job::CancelReceipt`] of the cancellation.
    pub fn job_cancel(&mut self, handle: u64) -> Result<String, (AbiStatus, String)> {
        let job = self.live_jobs.get(&handle).ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidHandle,
                format!("unknown job handle {handle}"),
            )
        })?;
        let receipt = self
            .runtime
            .cancel(&job.job_id, JobConfig::default().default_cancel_wait_ms)
            .map_err(|error| sdk_err(&error, AbiStatus::from_sdk_code(error.code)))?;
        serde_json::to_string(&receipt).map_err(|error| {
            abi_err(
                AbiStatus::InternalError,
                format!("failed to serialize cancel receipt: {error}"),
            )
        })
    }

    /// Release a live job and free its retained resources.
    ///
    /// The handle entry is removed on success, so a second
    /// `job_release(handle)` fails with [`AbiStatus::InvalidHandle`].
    pub fn job_release(&mut self, handle: u64) -> Result<String, (AbiStatus, String)> {
        let job = self.live_jobs.remove(&handle).ok_or_else(|| {
            abi_err(
                AbiStatus::InvalidHandle,
                format!("unknown or already released job handle {handle}"),
            )
        })?;
        let receipt = self.runtime.release(&job.job_id).map_err(|error| {
            // Restore the entry when the runtime rejected the release so
            // the caller can retry against the same live job.
            self.live_jobs.insert(handle, job);
            sdk_err(&error, AbiStatus::from_sdk_code(error.code))
        })?;
        serde_json::to_string(&receipt).map_err(|error| {
            abi_err(
                AbiStatus::InternalError,
                format!("failed to serialize release receipt: {error}"),
            )
        })
    }

    /// Number of live (unreleased) jobs held by this context.
    pub fn live_job_count(&self) -> usize {
        self.live_jobs.len()
    }

    /// Register raw bytes and return their opaque buffer handle.
    pub fn alloc_buffer(&mut self, bytes: Vec<u8>) -> u64 {
        let handle = self.next_buffer_handle;
        self.next_buffer_handle = self.next_buffer_handle.saturating_add(1);
        self.buffers.insert(handle, AbiBuffer { bytes });
        handle
    }

    /// Borrow the bytes of a live buffer for reading.
    pub fn read_buffer(&self, buf_id: u64) -> Option<&[u8]> {
        self.buffers
            .get(&buf_id)
            .map(|buffer| buffer.bytes.as_slice())
    }

    /// Free a buffer. Returns `false` when `buf_id` was never issued or is
    /// already freed.
    pub fn free_buffer(&mut self, buf_id: u64) -> bool {
        self.buffers.remove(&buf_id).is_some()
    }

    /// Number of live buffers held by this context.
    pub fn live_buffer_count(&self) -> usize {
        self.buffers.len()
    }
}

impl Drop for AbiContext {
    fn drop(&mut self) {
        // Cancel and join worker threads, releasing every live job slot.
        let _ = self.runtime.clone().shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn inline_request_json(id: &str) -> Value {
        json!({
            "request": {
                "schema_version": "diff-engine/1",
                "request_id": id,
                "scope": "demo.txt",
                "left": {"locator": "left/demo.txt"},
                "right": {"locator": "right/demo.txt"},
                "mode": "exact",
                "profile": {"id": "text/default", "rule_revision": "1"},
                "rules": {},
                "limits": {
                    "read_bytes": 1_048_576,
                    "decode_item_bytes": 1_048_576,
                    "return_bytes": 1_048_576,
                    "max_changes": 1_024,
                    "time_ms": 30_000,
                },
            },
            "input": {
                "kind": "inline",
                "left": {"encoding": "utf8", "data": "alpha\nbeta\n"},
                "right": {"encoding": "utf8", "data": "alpha\ngamma\n"},
            },
        })
    }

    #[test]
    fn version_negotiation_accepts_compatible_and_rejects_others() {
        assert!(AbiContext::negotiate_version(1, 0).is_ok());
        for (major, minor) in [(0, 0), (2, 0), (1, 1), (1, 7)] {
            let err = AbiContext::negotiate_version(major, minor).unwrap_err();
            assert_eq!(err.0, AbiStatus::IncompatibleVersion);
        }
    }

    #[test]
    fn status_codes_are_stable() {
        assert_eq!(AbiStatus::Ok.as_i32(), 0);
        assert_eq!(AbiStatus::IncompatibleVersion.as_i32(), 1);
        assert_eq!(AbiStatus::InvalidHandle.as_i32(), 2);
        assert_eq!(AbiStatus::InvalidUtf8.as_i32(), 3);
        assert_eq!(AbiStatus::InvalidRequest.as_i32(), 4);
        assert_eq!(AbiStatus::BufferTooSmall.as_i32(), 5);
        assert_eq!(AbiStatus::InternalError.as_i32(), 6);
    }

    #[test]
    fn capabilities_json_roundtrips() {
        let context = AbiContext::new();
        let json_text = context.capabilities_json().expect("capabilities");
        let value: Value = serde_json::from_str(&json_text).expect("valid JSON");
        assert_eq!(value["sdk_version"], env!("CARGO_PKG_VERSION"));
        assert!(value["read_only"].as_bool().unwrap());
    }

    #[test]
    fn compare_json_success_and_framing_errors() {
        let context = AbiContext::new();
        let ok = context
            .compare_json(&inline_request_json("abi-1").to_string())
            .expect("valid compare");
        let value: Value = serde_json::from_str(&ok).unwrap();
        assert_eq!(value["status"], "completed");
        assert!(value["read_only"].as_bool().unwrap());

        let bad = context.compare_json("{not json").unwrap_err();
        assert_eq!(bad.0, AbiStatus::InvalidRequest);
        let non_object = context.compare_json("5").unwrap_err();
        assert_eq!(non_object.0, AbiStatus::InvalidRequest);
    }

    #[test]
    fn compare_json_engine_failure_maps_to_status() {
        let context = AbiContext::new();
        // Invalid hex encoding -> InvalidRequest.
        let mut bad_hex = inline_request_json("abi-2-hex");
        bad_hex["input"]["left"]["encoding"] = json!("hex");
        bad_hex["input"]["left"]["data"] = json!("zzz");
        let err = context.compare_json(&bad_hex.to_string()).unwrap_err();
        assert_eq!(err.0, AbiStatus::InvalidRequest);

        // Valid hex carrying invalid UTF-8 in semantic JSON mode -> DecodeError -> InvalidUtf8.
        let mut bad_utf8 = inline_request_json("abi-2-utf8");
        bad_utf8["format"] = json!("json");
        bad_utf8["request"]["mode"] = json!("semantic");
        bad_utf8["request"]["profile"]["id"] = json!("json/default");
        bad_utf8["input"]["left"]["encoding"] = json!("hex");
        bad_utf8["input"]["left"]["data"] = json!("fffe");
        let err = context.compare_json(&bad_utf8.to_string()).unwrap_err();
        assert_eq!(err.0, AbiStatus::InvalidUtf8);
    }

    #[test]
    fn job_create_rejects_incompatible_versions_before_creating_jobs() {
        let mut context = AbiContext::new();
        for (major, minor) in [(0, 0), (2, 0), (1, 1)] {
            let err = context
                .job_create(major, minor, &inline_request_json("abi-3").to_string())
                .unwrap_err();
            assert_eq!(err.0, AbiStatus::IncompatibleVersion);
        }
        assert_eq!(context.live_job_count(), 0);
    }

    #[test]
    fn job_full_lifecycle_with_paging_cancel_and_release() {
        let mut context = AbiContext::new();
        let handle = context
            .job_create(1, 0, &inline_request_json("abi-4").to_string())
            .expect("job create");
        assert_eq!(context.live_job_count(), 1);

        // Page through the whole result (2 changed lines in the fixture).
        let mut cursor: Option<String> = None;
        let mut served = 0u64;
        loop {
            let request = json!({
                "cursor": cursor,
                "limit": {"max_items": 1, "max_bytes": 1_048_576},
                "wait_ms": 5_000,
            });
            let page_text = context
                .job_next_page_json(handle, &request.to_string())
                .expect("page");
            let page: Value = serde_json::from_str(&page_text).unwrap();
            served += page["page"]["items"].as_array().map(Vec::len).unwrap_or(0) as u64;
            let has_more = page["page"]["has_more"].as_bool().unwrap_or(false);
            cursor = page["page"]["next_cursor"].as_str().map(str::to_string);
            if !has_more {
                break;
            }
        }
        assert!(served >= 1, "fixture must produce items");

        // Cancel the (completed) job: receipt is serialized JSON.
        let cancel_text = context.job_cancel(handle).expect("cancel");
        let receipt: Value = serde_json::from_str(&cancel_text).unwrap();
        assert!(receipt["released"].is_null());
        assert!(
            receipt["outcome"].is_string() || receipt["outcome"]["already_terminal"].is_object(),
            "unexpected cancel outcome: {receipt}"
        );

        // Release frees the handle.
        let release_text = context.job_release(handle).expect("release");
        let receipt: Value = serde_json::from_str(&release_text).unwrap();
        assert_eq!(receipt["released"], true);
        assert_eq!(context.live_job_count(), 0);

        // Second release / page / cancel on the freed handle all fail.
        for result in [
            context.job_release(handle),
            context.job_next_page_json(handle, "{}"),
            context.job_cancel(handle),
        ] {
            let err = result.unwrap_err();
            assert_eq!(err.0, AbiStatus::InvalidHandle);
        }
    }

    #[test]
    fn job_next_page_rejects_forged_job_id() {
        let mut context = AbiContext::new();
        let handle = context
            .job_create(1, 0, &inline_request_json("abi-5").to_string())
            .expect("job create");
        // A page request naming a different job id must be overridden with the
        // handle's own job and still resolve against this job only.
        let request = json!({"job_id": "job-9999", "wait_ms": 5_000});
        let page_text = context
            .job_next_page_json(handle, &request.to_string())
            .expect("page overrides id");
        let page: Value = serde_json::from_str(&page_text).unwrap();
        let job_id = page["job_id"].as_str().unwrap_or_default();
        assert_eq!(job_id, "job-1");
    }

    #[test]
    fn buffers_roundtrip_and_double_free() {
        let mut context = AbiContext::default();
        assert_eq!(context.live_buffer_count(), 0);
        let first = context.alloc_buffer(vec![1, 2, 3]);
        let second = context.alloc_buffer(Vec::new());
        assert_ne!(first, second);
        assert_eq!(context.live_buffer_count(), 2);
        assert_eq!(context.read_buffer(first), Some(&[1u8, 2, 3][..]));
        assert_eq!(context.read_buffer(second), Some(&[][..]));
        assert!(context.free_buffer(first));
        assert!(!context.free_buffer(first));
        assert_eq!(context.live_buffer_count(), 1);
        assert!(context.read_buffer(first).is_none());
        assert!(context.free_buffer(second));
        assert_eq!(context.live_buffer_count(), 0);
    }

    #[test]
    fn job_create_rejects_bad_request_json() {
        let mut context = AbiContext::new();
        let err = context.job_create(1, 0, "").unwrap_err();
        assert_eq!(err.0, AbiStatus::InvalidRequest);
        let err = context.job_create(1, 0, "[]").unwrap_err();
        assert_eq!(err.0, AbiStatus::InvalidRequest);
        assert_eq!(context.live_job_count(), 0);
    }
}
