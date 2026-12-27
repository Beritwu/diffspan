//! Safe `extern "C"` ABI exports backed by [`crate::abi_core::AbiContext`].
//!
//! Every exported entry point operates exclusively on opaque `u64` handles and
//! fixed-size [`DiffAbiChunk`] structs passed via `Option<&DiffAbiChunk>` /
//! `Option<&mut DiffAbiChunk>` (mapped by Rust's non-null reference ABI to
//! nullable C pointers). The crate-level `#![forbid(unsafe_code)]` applies to
//! this entire module: no raw pointers or `unsafe` blocks are used.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use crate::abi_core::{runtime_error, AbiContext, AbiStatus, ABI_VERSION_MAJOR, ABI_VERSION_MINOR};
use crate::job::{JobConfig, JobRuntime};
use crate::page::{PageLimit, PageRequest};

/// Fixed capacity in bytes for a single [`DiffAbiChunk`] transfer slice.
pub const DIFF_ABI_CHUNK_CAP: usize = 4096;

/// Fixed-capacity C-compatible chunk buffer for moving UTF-8/JSON payloads
/// across the C ABI without raw pointer arithmetic.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffAbiChunk {
    /// Zero-based byte offset within the underlying payload.
    pub offset: u32,
    /// Number of valid bytes stored in `bytes` (`<= DIFF_ABI_CHUNK_CAP`).
    pub len: u32,
    /// Total byte length of the underlying payload (populated on reads).
    pub total_len: u32,
    /// Inline byte slice storage.
    pub bytes: [u8; DIFF_ABI_CHUNK_CAP],
}

impl Default for DiffAbiChunk {
    fn default() -> Self {
        Self {
            offset: 0,
            len: 0,
            total_len: 0,
            bytes: [0u8; DIFF_ABI_CHUNK_CAP],
        }
    }
}

/// Explicit per-job pagination state. Once a page reports EOF the job is
/// terminal (`Exhausted`) so a later `diff_job_next_page` call can never
/// rewind to page 1 by passing a `None` cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
enum JobCursorState {
    /// No page has been served yet; the next call starts from page 1.
    Initial,
    /// Continue with the cursor produced by the previous page.
    Next(String),
    /// EOF was reached; subsequent calls serve a final empty EOF page.
    Exhausted { last_page_json: String },
}

/// Next-step decision for [`diff_job_next_page`] after releasing the context
/// lock: serve a prebuilt JSON payload or wait for a runtime page call.
enum NextPagePlan {
    /// Serve the already-built JSON payload without touching the runtime.
    Ready(String),
    /// Call `JobRuntime::next_page` with the prepared request outside the lock.
    Wait(JobRuntime, PageRequest),
}

/// Derive the next pagination state from one serialized `PageResponse` JSON.
fn next_job_cursor_state(page_json: &str) -> JobCursorState {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(page_json) {
        let has_more = value
            .pointer("/page/has_more")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let next_cursor = if has_more {
            value
                .pointer("/page/next_cursor")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        } else {
            None
        };
        if let Some(cursor) = next_cursor {
            return JobCursorState::Next(cursor);
        }
    }
    JobCursorState::Exhausted {
        last_page_json: page_json.to_string(),
    }
}

/// Build a terminal empty EOF page from the last served page JSON, preserving
/// envelope metadata while returning zero items and `has_more = false`.
fn build_eof_page_json(last_page_json: &str) -> Result<String, String> {
    let mut value: serde_json::Value = serde_json::from_str(last_page_json)
        .map_err(|error| format!("failed to parse last page JSON: {error}"))?;
    let end_ordinal = value
        .pointer("/page/end_ordinal_exclusive")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    {
        let page = value
            .get_mut("page")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| "last page JSON is missing its page object".to_string())?;
        page.insert("items".to_string(), serde_json::Value::Array(Vec::new()));
        page.insert("returned_bytes".to_string(), serde_json::Value::from(0u64));
        page.insert(
            "budget_truncated".to_string(),
            serde_json::Value::Bool(false),
        );
        page.insert(
            "start_ordinal".to_string(),
            serde_json::Value::from(end_ordinal),
        );
        page.insert(
            "end_ordinal_exclusive".to_string(),
            serde_json::Value::from(end_ordinal),
        );
        page.insert("next_cursor".to_string(), serde_json::Value::Null);
        page.insert("has_more".to_string(), serde_json::Value::Bool(false));
    }
    if let Some(object) = value.as_object_mut() {
        object.insert("cursor_provided".to_string(), serde_json::Value::Bool(true));
    }
    serde_json::to_string(&value)
        .map_err(|error| format!("failed to serialize EOF page response: {error}"))
}

struct ContextSlot {
    inner: AbiContext,
    client_major: u32,
    client_minor: u32,
    last_error: String,
    job_cursors: BTreeMap<u64, JobCursorState>,
}

struct AbiRegistry {
    next_ctx_id: AtomicU64,
    next_buf_id: AtomicU64,
    contexts: Mutex<BTreeMap<u64, Arc<Mutex<ContextSlot>>>>,
    buffers: Mutex<BTreeMap<u64, Vec<u8>>>,
}

impl AbiRegistry {
    fn new() -> Self {
        Self {
            next_ctx_id: AtomicU64::new(1),
            next_buf_id: AtomicU64::new(1),
            contexts: Mutex::new(BTreeMap::new()),
            buffers: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn alloc_ctx(&self, slot: ContextSlot) -> u64 {
        let id = self.next_ctx_id.fetch_add(1, Ordering::Relaxed);
        let mut contexts = Self::lock_unpoisoned(&self.contexts);
        contexts.insert(id, Arc::new(Mutex::new(slot)));
        id
    }

    fn get_ctx(&self, ctx: u64) -> Option<Arc<Mutex<ContextSlot>>> {
        let contexts = Self::lock_unpoisoned(&self.contexts);
        contexts.get(&ctx).cloned()
    }

    fn remove_ctx(&self, ctx: u64) -> bool {
        let mut contexts = Self::lock_unpoisoned(&self.contexts);
        contexts.remove(&ctx).is_some()
    }

    fn alloc_buf(&self, bytes: Vec<u8>) -> u64 {
        let id = self.next_buf_id.fetch_add(1, Ordering::Relaxed);
        let mut buffers = Self::lock_unpoisoned(&self.buffers);
        buffers.insert(id, bytes);
        id
    }

    fn append_buf(&self, buf: u64, slice: &[u8]) -> Result<(), AbiStatus> {
        let mut buffers = Self::lock_unpoisoned(&self.buffers);
        let Some(entry) = buffers.get_mut(&buf) else {
            return Err(AbiStatus::InvalidHandle);
        };
        entry.extend_from_slice(slice);
        Ok(())
    }

    fn clone_buf(&self, buf: u64) -> Result<Vec<u8>, AbiStatus> {
        let buffers = Self::lock_unpoisoned(&self.buffers);
        buffers.get(&buf).cloned().ok_or(AbiStatus::InvalidHandle)
    }

    fn read_buf(&self, buf: u64, offset: u32, out: &mut DiffAbiChunk) -> i32 {
        let buffers = Self::lock_unpoisoned(&self.buffers);
        let Some(entry) = buffers.get(&buf) else {
            return AbiStatus::InvalidHandle.as_i32();
        };
        write_chunk(entry, offset, out)
    }

    fn free_buf(&self, buf: u64) -> bool {
        let mut buffers = Self::lock_unpoisoned(&self.buffers);
        buffers.remove(&buf).is_some()
    }
}

fn registry() -> &'static AbiRegistry {
    static REGISTRY: OnceLock<AbiRegistry> = OnceLock::new();
    REGISTRY.get_or_init(AbiRegistry::new)
}

fn extract_chunk_slice(chunk: &DiffAbiChunk) -> Result<&[u8], AbiStatus> {
    let len = chunk.len as usize;
    if len > DIFF_ABI_CHUNK_CAP {
        return Err(AbiStatus::InvalidRequest);
    }
    Ok(&chunk.bytes[..len])
}

fn write_chunk(bytes: &[u8], offset: u32, out: &mut DiffAbiChunk) -> i32 {
    let total_len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    let start = offset as usize;
    if start >= bytes.len() {
        out.offset = offset;
        out.len = 0;
        out.total_len = total_len;
        return AbiStatus::Ok.as_i32();
    }
    let remaining = &bytes[start..];
    let copy_len = remaining.len().min(DIFF_ABI_CHUNK_CAP);
    out.bytes[..copy_len].copy_from_slice(&remaining[..copy_len]);
    out.offset = offset;
    out.len = copy_len as u32;
    out.total_len = total_len;
    AbiStatus::Ok.as_i32()
}

fn format_error_json(status: AbiStatus, message: &str) -> String {
    serde_json::json!({
        "status": status.as_i32(),
        "message": message,
    })
    .to_string()
}

fn record_slot_error(slot: &mut ContextSlot, status: AbiStatus, message: &str) -> i32 {
    slot.last_error = format_error_json(status, message);
    status.as_i32()
}

/// Write the compiled ABI major and minor version numbers to `major_out` and
/// `minor_out` (either pointer may be null).
pub extern "C" fn diff_abi_version(
    major_out: Option<&mut u32>,
    minor_out: Option<&mut u32>,
) -> i32 {
    if let Some(major) = major_out {
        *major = ABI_VERSION_MAJOR;
    }
    if let Some(minor) = minor_out {
        *minor = ABI_VERSION_MINOR;
    }
    AbiStatus::Ok.as_i32()
}

/// Negotiate the client ABI version and create a new opaque context handle.
///
/// Returns `0` (`Ok`) on success and writes the new handle to `out_ctx`;
/// incompatible client versions return `1` (`IncompatibleVersion`) with
/// `*out_ctx = 0`.
pub extern "C" fn diff_ctx_create(
    client_major: u32,
    client_minor: u32,
    out_ctx: Option<&mut u64>,
) -> i32 {
    let Some(out) = out_ctx else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    *out = 0;
    if let Err((status, _)) = AbiContext::negotiate_version(client_major, client_minor) {
        return status.as_i32();
    }
    let handle = registry().alloc_ctx(ContextSlot {
        inner: AbiContext::new(),
        client_major,
        client_minor,
        last_error: String::new(),
        job_cursors: BTreeMap::new(),
    });
    *out = handle;
    AbiStatus::Ok.as_i32()
}

/// Destroy a context handle, shutting down its runtime and cancelling active jobs.
pub extern "C" fn diff_ctx_destroy(ctx: u64) -> i32 {
    if registry().remove_ctx(ctx) {
        AbiStatus::Ok.as_i32()
    } else {
        AbiStatus::InvalidHandle.as_i32()
    }
}

/// Read the context's last structured error JSON starting at `out_chunk.offset`.
pub extern "C" fn diff_last_error(ctx: u64, out_chunk: Option<&mut DiffAbiChunk>) -> i32 {
    let Some(out) = out_chunk else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    let Some(slot_arc) = registry().get_ctx(ctx) else {
        return AbiStatus::InvalidHandle.as_i32();
    };
    let slot = AbiRegistry::lock_unpoisoned(&slot_arc);
    let offset = out.offset;
    write_chunk(slot.last_error.as_bytes(), offset, out)
}

/// Execute a synchronous JSON comparison request contained in `req_chunk` and
/// return an opaque response buffer handle in `out_buf`.
pub extern "C" fn diff_compare_sync(
    ctx: u64,
    req_chunk: Option<&DiffAbiChunk>,
    out_buf: Option<&mut u64>,
) -> i32 {
    let Some(out) = out_buf else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    *out = 0;
    let Some(chunk) = req_chunk else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    let Ok(bytes) = extract_chunk_slice(chunk) else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    let Some(slot_arc) = registry().get_ctx(ctx) else {
        return AbiStatus::InvalidHandle.as_i32();
    };
    let Ok(req_json) = std::str::from_utf8(bytes) else {
        let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
        return record_slot_error(
            &mut slot,
            AbiStatus::InvalidUtf8,
            "request is not valid UTF-8",
        );
    };

    let result = {
        let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
        match slot.inner.compare_json(req_json) {
            Ok(json) => {
                slot.last_error.clear();
                Ok(json)
            }
            Err((status, msg)) => Err(record_slot_error(&mut slot, status, &msg)),
        }
    };

    match result {
        Ok(json) => {
            *out = registry().alloc_buf(json.into_bytes());
            AbiStatus::Ok.as_i32()
        }
        Err(code) => code,
    }
}

/// Submit an asynchronous job using the JSON request stored in `req_buf` and
/// return an opaque job handle in `out_job`.
pub extern "C" fn diff_job_create(ctx: u64, req_buf: u64, out_job: Option<&mut u64>) -> i32 {
    let Some(out) = out_job else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    *out = 0;
    let Some(slot_arc) = registry().get_ctx(ctx) else {
        return AbiStatus::InvalidHandle.as_i32();
    };
    let req_bytes = match registry().clone_buf(req_buf) {
        Ok(bytes) => bytes,
        Err(status) => {
            let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
            return record_slot_error(&mut slot, status, "unknown request buffer handle");
        }
    };
    let Ok(req_json) = std::str::from_utf8(&req_bytes) else {
        let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
        return record_slot_error(
            &mut slot,
            AbiStatus::InvalidUtf8,
            "request buffer is not valid UTF-8",
        );
    };

    let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
    let major = slot.client_major;
    let minor = slot.client_minor;
    match slot.inner.job_create(major, minor, req_json) {
        Ok(job_handle) => {
            slot.last_error.clear();
            slot.job_cursors.insert(job_handle, JobCursorState::Initial);
            *out = job_handle;
            AbiStatus::Ok.as_i32()
        }
        Err((status, msg)) => record_slot_error(&mut slot, status, &msg),
    }
}

/// Fetch the next page of `job` (up to `limit` items; `0` uses the SDK default)
/// and return its serialized `PageResponse` JSON in `out_buf`.
pub extern "C" fn diff_job_next_page(
    ctx: u64,
    job: u64,
    limit: u32,
    out_buf: Option<&mut u64>,
) -> i32 {
    let Some(out) = out_buf else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    *out = 0;
    let Some(slot_arc) = registry().get_ctx(ctx) else {
        return AbiStatus::InvalidHandle.as_i32();
    };

    // Inspect per-job cursor state under the slot lock, then drop the lock
    // before any runtime call that may block for up to `wait_ms`.
    let plan = {
        let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
        let state = slot
            .job_cursors
            .get(&job)
            .cloned()
            .unwrap_or(JobCursorState::Initial);
        match state {
            JobCursorState::Exhausted { last_page_json } => {
                if !slot.inner.has_live_job(job) {
                    let message = format!("unknown or released job handle {job}");
                    return record_slot_error(&mut slot, AbiStatus::InvalidHandle, &message);
                }
                let eof_json = match build_eof_page_json(&last_page_json) {
                    Ok(json) => json,
                    Err(msg) => {
                        return record_slot_error(&mut slot, AbiStatus::InternalError, &msg);
                    }
                };
                slot.last_error.clear();
                NextPagePlan::Ready(eof_json)
            }
            other => {
                let cursor = match other {
                    JobCursorState::Next(cursor) => Some(cursor),
                    _ => None,
                };
                let page_limit = if limit == 0 {
                    None
                } else {
                    Some(PageLimit {
                        max_items: limit,
                        max_bytes: PageLimit::default().max_bytes,
                    })
                };
                let page_req = PageRequest {
                    job_id: String::new(),
                    cursor,
                    limit: page_limit,
                    wait_ms: 5_000,
                };
                let Ok(page_req_json) = serde_json::to_string(&page_req) else {
                    return record_slot_error(
                        &mut slot,
                        AbiStatus::InternalError,
                        "failed to serialize page request",
                    );
                };
                match slot.inner.prepare_next_page(job, &page_req_json) {
                    Ok((runtime, request)) => NextPagePlan::Wait(runtime, request),
                    Err((status, msg)) => return record_slot_error(&mut slot, status, &msg),
                }
            }
        }
    };

    let page_json = match plan {
        NextPagePlan::Ready(json) => json,
        NextPagePlan::Wait(runtime, request) => {
            let outcome: Result<String, (AbiStatus, String)> = match runtime.next_page(&request) {
                Ok(page) => serde_json::to_string(&page).map_err(|error| {
                    (
                        AbiStatus::InternalError,
                        format!("failed to serialize page response: {error}"),
                    )
                }),
                Err(error) => Err(runtime_error(&error)),
            };
            let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
            if !slot.inner.has_live_job(job) {
                // The handle was released (or detached for release) while the
                // runtime waited: never clobber its released state.
                return AbiStatus::InvalidHandle.as_i32();
            }
            match outcome {
                Ok(json) => {
                    let next_state = next_job_cursor_state(&json);
                    slot.job_cursors.insert(job, next_state);
                    slot.last_error.clear();
                    json
                }
                Err((status, msg)) => return record_slot_error(&mut slot, status, &msg),
            }
        }
    };

    *out = registry().alloc_buf(page_json.into_bytes());
    AbiStatus::Ok.as_i32()
}

/// Request cooperative cancellation of a live job handle.
pub extern "C" fn diff_job_cancel(ctx: u64, job: u64) -> i32 {
    let Some(slot_arc) = registry().get_ctx(ctx) else {
        return AbiStatus::InvalidHandle.as_i32();
    };
    let (runtime, job_id) = {
        let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
        match slot.inner.prepare_cancel(job) {
            Ok(prepared) => prepared,
            Err((status, msg)) => return record_slot_error(&mut slot, status, &msg),
        }
    };
    let result = runtime.cancel(&job_id, JobConfig::default().default_cancel_wait_ms);
    let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
    match result {
        Ok(receipt) => match serde_json::to_string(&receipt) {
            Ok(_) => {
                slot.last_error.clear();
                AbiStatus::Ok.as_i32()
            }
            Err(error) => record_slot_error(
                &mut slot,
                AbiStatus::InternalError,
                &format!("failed to serialize cancel receipt: {error}"),
            ),
        },
        Err(error) => {
            let (status, msg) = runtime_error(&error);
            record_slot_error(&mut slot, status, &msg)
        }
    }
}

/// Release a live job handle and free its retained job state.
///
/// Releasing an already released or unknown handle fails with `2` (`InvalidHandle`).
pub extern "C" fn diff_job_release(ctx: u64, job: u64) -> i32 {
    let Some(slot_arc) = registry().get_ctx(ctx) else {
        return AbiStatus::InvalidHandle.as_i32();
    };
    let (runtime, detached) = {
        let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
        match slot.inner.detach_job(job) {
            Ok(prepared) => prepared,
            Err((status, msg)) => return record_slot_error(&mut slot, status, &msg),
        }
    };
    let release_result = runtime.release(detached.job_id());
    let mut slot = AbiRegistry::lock_unpoisoned(&slot_arc);
    match release_result {
        Ok(_) => {
            slot.job_cursors.remove(&job);
            slot.last_error.clear();
            AbiStatus::Ok.as_i32()
        }
        Err(error) => {
            slot.inner.reattach_job(detached);
            let (status, msg) = runtime_error(&error);
            record_slot_error(&mut slot, status, &msg)
        }
    }
}

/// Allocate a new opaque buffer initialized with `chunk` (or empty when `chunk` is null).
pub extern "C" fn diff_buf_new_from_chunk(
    chunk: Option<&DiffAbiChunk>,
    out_buf: Option<&mut u64>,
) -> i32 {
    let Some(out) = out_buf else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    *out = 0;
    let bytes = match chunk {
        Some(c) => match extract_chunk_slice(c) {
            Ok(slice) => slice.to_vec(),
            Err(status) => return status.as_i32(),
        },
        None => Vec::new(),
    };
    *out = registry().alloc_buf(bytes);
    AbiStatus::Ok.as_i32()
}

/// Append bytes from `chunk` onto an existing opaque buffer handle.
pub extern "C" fn diff_buf_append_chunk(buf: u64, chunk: Option<&DiffAbiChunk>) -> i32 {
    let Some(c) = chunk else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    let Ok(slice) = extract_chunk_slice(c) else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    match registry().append_buf(buf, slice) {
        Ok(()) => AbiStatus::Ok.as_i32(),
        Err(status) => status.as_i32(),
    }
}

/// Copy up to `DIFF_ABI_CHUNK_CAP` bytes from `buf` starting at `offset` into `out_chunk`.
pub extern "C" fn diff_buf_read(
    buf: u64,
    offset: u32,
    out_chunk: Option<&mut DiffAbiChunk>,
) -> i32 {
    let Some(out) = out_chunk else {
        return AbiStatus::InvalidRequest.as_i32();
    };
    registry().read_buf(buf, offset, out)
}

/// Free an opaque buffer handle.
pub extern "C" fn diff_buf_free(buf: u64) -> i32 {
    if registry().free_buf(buf) {
        AbiStatus::Ok.as_i32()
    } else {
        AbiStatus::InvalidHandle.as_i32()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_chunk(bytes: &[u8]) -> DiffAbiChunk {
        let mut chunk = DiffAbiChunk {
            len: bytes.len() as u32,
            total_len: bytes.len() as u32,
            ..Default::default()
        };
        chunk.bytes[..bytes.len()].copy_from_slice(bytes);
        chunk
    }

    fn read_all_buffer(buf: u64) -> String {
        let mut all = Vec::new();
        let mut offset = 0u32;
        loop {
            let mut chunk = DiffAbiChunk::default();
            assert_eq!(diff_buf_read(buf, offset, Some(&mut chunk)), 0);
            let len = chunk.len as usize;
            all.extend_from_slice(&chunk.bytes[..len]);
            if (offset as usize + len) >= chunk.total_len as usize || len == 0 {
                break;
            }
            offset += chunk.len;
        }
        String::from_utf8(all).expect("UTF-8 buffer")
    }

    fn sample_req_bytes_with_data(request_id: &str, left: &str, right: &str) -> Vec<u8> {
        json!({
            "request": {
                "schema_version": "diff-engine/1",
                "request_id": request_id,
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
                "left": {"encoding": "utf8", "data": left},
                "right": {"encoding": "utf8", "data": right},
            },
        })
        .to_string()
        .into_bytes()
    }

    fn sample_req_bytes() -> Vec<u8> {
        sample_req_bytes_with_data("cabi-test-1", "alpha\nbeta\n", "alpha\ngamma\n")
    }

    fn next_page_value(ctx: u64, job: u64, limit: u32) -> serde_json::Value {
        let mut buf = 0u64;
        assert_eq!(diff_job_next_page(ctx, job, limit, Some(&mut buf)), 0);
        let text = read_all_buffer(buf);
        assert_eq!(diff_buf_free(buf), 0);
        serde_json::from_str(&text).expect("page JSON parses")
    }

    #[test]
    fn cabi_version_and_context_lifecycle() {
        let mut major = 0u32;
        let mut minor = 99u32;
        assert_eq!(diff_abi_version(Some(&mut major), Some(&mut minor)), 0);
        assert_eq!(major, ABI_VERSION_MAJOR);
        assert_eq!(minor, ABI_VERSION_MINOR);

        let mut bad_ctx = 999u64;
        assert_eq!(diff_ctx_create(2, 0, Some(&mut bad_ctx)), 1);
        assert_eq!(bad_ctx, 0);

        let mut ctx = 0u64;
        assert_eq!(diff_ctx_create(major, minor, Some(&mut ctx)), 0);
        assert_ne!(ctx, 0);
        assert_eq!(diff_ctx_destroy(ctx), 0);
        assert_eq!(diff_ctx_destroy(ctx), 2);
    }

    #[test]
    fn cabi_sync_and_job_roundtrip_with_double_release_rejection() {
        let mut ctx = 0u64;
        assert_eq!(diff_ctx_create(1, 0, Some(&mut ctx)), 0);

        let req = sample_req_bytes();
        let req_chunk = make_chunk(&req);
        let mut sync_buf = 0u64;
        assert_eq!(
            diff_compare_sync(ctx, Some(&req_chunk), Some(&mut sync_buf)),
            0
        );
        let sync_json = read_all_buffer(sync_buf);
        let sync_val: serde_json::Value = serde_json::from_str(&sync_json).unwrap();
        assert_eq!(sync_val["status"], "completed");
        assert_eq!(diff_buf_free(sync_buf), 0);
        assert_eq!(diff_buf_free(sync_buf), 2);

        // Split request across two chunks via diff_buf_new_from_chunk + diff_buf_append_chunk.
        let split = req.len() / 2;
        let c1 = make_chunk(&req[..split]);
        let c2 = make_chunk(&req[split..]);
        let mut req_buf = 0u64;
        assert_eq!(diff_buf_new_from_chunk(Some(&c1), Some(&mut req_buf)), 0);
        assert_eq!(diff_buf_append_chunk(req_buf, Some(&c2)), 0);

        let mut job = 0u64;
        assert_eq!(diff_job_create(ctx, req_buf, Some(&mut job)), 0);
        assert_ne!(job, 0);

        let mut page_buf = 0u64;
        assert_eq!(diff_job_next_page(ctx, job, 1, Some(&mut page_buf)), 0);
        let page_json = read_all_buffer(page_buf);
        let page_val: serde_json::Value = serde_json::from_str(&page_json).unwrap();
        assert_eq!(page_val["read_only"], true);
        assert_eq!(diff_buf_free(page_buf), 0);

        assert_eq!(diff_job_cancel(ctx, job), 0);
        assert_eq!(diff_job_release(ctx, job), 0);
        assert_eq!(diff_job_release(ctx, job), 2);

        let mut err_chunk = DiffAbiChunk::default();
        assert_eq!(diff_last_error(ctx, Some(&mut err_chunk)), 0);
        assert!(err_chunk.len > 0);

        assert_eq!(diff_buf_free(req_buf), 0);
        assert_eq!(diff_ctx_destroy(ctx), 0);
    }

    #[test]
    fn cabi_job_next_page_past_eof_never_replays_first_page() {
        let mut ctx = 0u64;
        assert_eq!(diff_ctx_create(1, 0, Some(&mut ctx)), 0);
        let req = sample_req_bytes_with_data(
            "cabi-multipage-1",
            "row-a\nrow-b\nrow-c\nrow-d\n",
            "row-A\nrow-B\nrow-C\nrow-D\n",
        );
        let req_chunk = make_chunk(&req);
        let mut req_buf = 0u64;
        assert_eq!(
            diff_buf_new_from_chunk(Some(&req_chunk), Some(&mut req_buf)),
            0
        );
        let mut job = 0u64;
        assert_eq!(diff_job_create(ctx, req_buf, Some(&mut job)), 0);

        let first = next_page_value(ctx, job, 1);
        let first_items = first["page"]["items"].clone();
        assert!(
            !first_items.as_array().expect("items array").is_empty(),
            "first page must serve at least one item: {first}"
        );
        let mut page = first.clone();
        let mut guard = 0usize;
        while page["page"]["has_more"] == serde_json::json!(true) {
            guard += 1;
            assert!(guard < 64, "pagination failed to drain");
            page = next_page_value(ctx, job, 1);
        }
        assert_eq!(page["page"]["next_cursor"], serde_json::json!(null));
        assert_eq!(page["page"]["has_more"], serde_json::json!(false));

        // Calling again after EOF must not rewind to page 1.
        let after_eof = next_page_value(ctx, job, 1);
        assert_eq!(after_eof["page"]["has_more"], serde_json::json!(false));
        assert_eq!(after_eof["page"]["next_cursor"], serde_json::json!(null));
        assert!(
            after_eof["page"]["items"]
                .as_array()
                .expect("items array")
                .is_empty(),
            "post-EOF call must serve an empty final page, got {after_eof}"
        );
        assert_ne!(
            after_eof["page"]["items"], first_items,
            "post-EOF call must never replay page 1"
        );

        assert_eq!(diff_job_release(ctx, job), 0);
        assert_eq!(diff_buf_free(req_buf), 0);
        assert_eq!(diff_ctx_destroy(ctx), 0);
    }

    struct BlockOnRunningHook {
        entered: Mutex<Option<std::sync::mpsc::Sender<u8>>>,
        release: Arc<(Mutex<bool>, std::sync::Condvar)>,
    }

    impl crate::job::JobHooks for BlockOnRunningHook {
        fn on_phase(&self, _job_id: &str, phase: crate::job::JobPhase) {
            if phase == crate::job::JobPhase::Running {
                if let Some(sender) = self
                    .entered
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    let _ = sender.send(1);
                }
                let (lock, condvar) = &*self.release;
                let mut released = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                while !*released {
                    released = condvar
                        .wait(released)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
        }
    }

    fn request_json_with_data(request_id: &str, left: &str, right: &str) -> String {
        String::from_utf8(sample_req_bytes_with_data(request_id, left, right))
            .expect("fixture request is UTF-8")
    }

    #[test]
    fn cabi_cancel_is_non_blocking_while_next_page_waits() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let hook = BlockOnRunningHook {
            entered: Mutex::new(Some(entered_tx)),
            release: release.clone(),
        };

        let mut inner = AbiContext::new();
        let job_a = inner
            .job_create_with_hooks(
                1,
                0,
                &request_json_with_data("cabi-block-a", "alpha\n", "alpha-changed\n"),
                Some(Arc::new(hook)),
            )
            .expect("create blocking job");

        // Wait until the single worker is parked inside job A so job B stays
        // queued and `diff_job_next_page` must wait for it.
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("job A must reach Running");
        let job_b = inner
            .job_create(
                1,
                0,
                &request_json_with_data("cabi-block-b", "beta\n", "beta-changed\n"),
            )
            .expect("create queued job");

        let mut cursors = BTreeMap::new();
        cursors.insert(job_b, JobCursorState::Initial);
        let ctx = registry().alloc_ctx(ContextSlot {
            inner,
            client_major: 1,
            client_minor: 0,
            last_error: String::new(),
            job_cursors: cursors,
        });
        assert_ne!(ctx, 0);
        assert_ne!(job_a, 0);

        let wait_thread = std::thread::spawn(move || {
            let mut buf = 0u64;
            let code = diff_job_next_page(ctx, job_b, 1, Some(&mut buf));
            if code == 0 {
                let _ = diff_buf_free(buf);
            }
            code
        });
        std::thread::sleep(std::time::Duration::from_millis(150));

        let cancel_started = std::time::Instant::now();
        let cancel_code = diff_job_cancel(ctx, job_b);
        let cancel_elapsed = cancel_started.elapsed();
        assert_eq!(cancel_code, 0, "cancel of a queued job must succeed");
        assert!(
            cancel_elapsed < std::time::Duration::from_millis(500),
            "diff_job_cancel blocked for {cancel_elapsed:?} behind next_page wait_ms=5000"
        );

        let page_code = wait_thread.join().expect("next_page thread joined");
        assert_eq!(
            page_code,
            AbiStatus::InvalidHandle.as_i32(),
            "cancelled job must fail next_page cleanly"
        );

        // Unblock job A so the context can shut down and join its worker.
        {
            let (lock, condvar) = &*release;
            *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = true;
            condvar.notify_all();
        }
        assert_eq!(diff_ctx_destroy(ctx), 0);
    }
}
