//! C ABI shared/static library entry points forwarding safely to
//! [`diff_sdk::cabi_exports`].
//!
//! Zero `unsafe` blocks or raw pointer dereferences appear in this crate;
//! `#[allow(unsafe_code)]` is scoped exclusively to the `#[no_mangle]` linker
//! symbol attributes.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub use diff_sdk::cabi_exports::{DiffAbiChunk, DIFF_ABI_CHUNK_CAP};

/// Write the compiled ABI major and minor version numbers to `major_out` and
/// `minor_out`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_abi_version(
    major_out: Option<&mut u32>,
    minor_out: Option<&mut u32>,
) -> i32 {
    diff_sdk::cabi_exports::diff_abi_version(major_out, minor_out)
}

/// Negotiate the client ABI version and create a new opaque context handle.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_ctx_create(
    client_major: u32,
    client_minor: u32,
    out_ctx: Option<&mut u64>,
) -> i32 {
    diff_sdk::cabi_exports::diff_ctx_create(client_major, client_minor, out_ctx)
}

/// Destroy a context handle, shutting down its runtime and cancelling active jobs.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_ctx_destroy(ctx: u64) -> i32 {
    diff_sdk::cabi_exports::diff_ctx_destroy(ctx)
}

/// Read the context's last structured error JSON starting at `out_chunk.offset`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_last_error(ctx: u64, out_chunk: Option<&mut DiffAbiChunk>) -> i32 {
    diff_sdk::cabi_exports::diff_last_error(ctx, out_chunk)
}

/// Execute a synchronous JSON comparison request contained in `req_chunk`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_compare_sync(
    ctx: u64,
    req_chunk: Option<&DiffAbiChunk>,
    out_buf: Option<&mut u64>,
) -> i32 {
    diff_sdk::cabi_exports::diff_compare_sync(ctx, req_chunk, out_buf)
}

/// Submit an asynchronous job using the JSON request stored in `req_buf`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_job_create(
    ctx: u64,
    req_buf: u64,
    out_job: Option<&mut u64>,
) -> i32 {
    diff_sdk::cabi_exports::diff_job_create(ctx, req_buf, out_job)
}

/// Fetch the next page of `job` into a new response buffer handle.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_job_next_page(
    ctx: u64,
    job: u64,
    limit: u32,
    out_buf: Option<&mut u64>,
) -> i32 {
    diff_sdk::cabi_exports::diff_job_next_page(ctx, job, limit, out_buf)
}

/// Request cooperative cancellation of a live job handle.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_job_cancel(ctx: u64, job: u64) -> i32 {
    diff_sdk::cabi_exports::diff_job_cancel(ctx, job)
}

/// Release a live job handle and free its retained job state.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_job_release(ctx: u64, job: u64) -> i32 {
    diff_sdk::cabi_exports::diff_job_release(ctx, job)
}

/// Allocate a new opaque buffer initialized with `chunk` (or empty when null).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_buf_new_from_chunk(
    chunk: Option<&DiffAbiChunk>,
    out_buf: Option<&mut u64>,
) -> i32 {
    diff_sdk::cabi_exports::diff_buf_new_from_chunk(chunk, out_buf)
}

/// Append bytes from `chunk` onto an existing opaque buffer handle.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_buf_append_chunk(buf: u64, chunk: Option<&DiffAbiChunk>) -> i32 {
    diff_sdk::cabi_exports::diff_buf_append_chunk(buf, chunk)
}

/// Read up to `DIFF_ABI_CHUNK_CAP` bytes starting at `offset` from `buf`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_buf_read(
    buf: u64,
    offset: u32,
    out_chunk: Option<&mut DiffAbiChunk>,
) -> i32 {
    diff_sdk::cabi_exports::diff_buf_read(buf, offset, out_chunk)
}

/// Free an opaque buffer handle.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn diff_buf_free(buf: u64) -> i32 {
    diff_sdk::cabi_exports::diff_buf_free(buf)
}
