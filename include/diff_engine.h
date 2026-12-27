#ifndef DIFF_ENGINE_H
#define DIFF_ENGINE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Fixed capacity of a single DiffAbiChunk byte slice. */
#define DIFF_ABI_CHUNK_CAP 4096U

/** Stable ABI status codes matching Rust AbiStatus discriminants (0..=6). */
typedef enum DiffAbiStatus {
    DIFF_STATUS_OK = 0,
    DIFF_STATUS_INCOMPATIBLE_VERSION = 1,
    DIFF_STATUS_INVALID_HANDLE = 2,
    DIFF_STATUS_INVALID_UTF8 = 3,
    DIFF_STATUS_INVALID_REQUEST = 4,
    DIFF_STATUS_BUFFER_TOO_SMALL = 5,
    DIFF_STATUS_INTERNAL_ERROR = 6
} DiffAbiStatus;

/** Fixed-capacity C chunk used to transfer UTF-8/JSON payloads across the ABI. */
typedef struct DiffAbiChunk {
    uint32_t offset;
    uint32_t len;
    uint32_t total_len;
    uint8_t bytes[DIFF_ABI_CHUNK_CAP];
} DiffAbiChunk;

/** Query the compiled ABI major and minor version numbers. */
int32_t diff_abi_version(uint32_t *major_out, uint32_t *minor_out);

/** Negotiate client version and allocate an opaque ABI context handle. */
int32_t diff_ctx_create(uint32_t client_major, uint32_t client_minor, uint64_t *out_ctx);

/** Destroy an ABI context handle and shut down its runtime. */
int32_t diff_ctx_destroy(uint64_t ctx);

/** Read the context's last structured error JSON starting at out_chunk->offset. */
int32_t diff_last_error(uint64_t ctx, DiffAbiChunk *out_chunk);

/** Run a synchronous compare request in req_chunk and return a response buffer handle. */
int32_t diff_compare_sync(uint64_t ctx, const DiffAbiChunk *req_chunk, uint64_t *out_buf);

/** Create an async job from a request JSON buffer handle and return a job handle. */
int32_t diff_job_create(uint64_t ctx, uint64_t req_buf, uint64_t *out_job);

/** Fetch the next page (up to limit items; 0 = default) into a new response buffer handle. */
int32_t diff_job_next_page(uint64_t ctx, uint64_t job, uint32_t limit, uint64_t *out_buf);

/** Request cooperative cancellation of a live job handle. */
int32_t diff_job_cancel(uint64_t ctx, uint64_t job);

/** Release a live job handle; a second release returns DIFF_STATUS_INVALID_HANDLE (2). */
int32_t diff_job_release(uint64_t ctx, uint64_t job);

/** Allocate a new opaque buffer initialized with chunk (or empty when chunk is NULL). */
int32_t diff_buf_new_from_chunk(const DiffAbiChunk *chunk, uint64_t *out_buf);

/** Append bytes from chunk onto an existing opaque buffer handle. */
int32_t diff_buf_append_chunk(uint64_t buf, const DiffAbiChunk *chunk);

/** Read up to DIFF_ABI_CHUNK_CAP bytes starting at offset from buf into out_chunk. */
int32_t diff_buf_read(uint64_t buf, uint32_t offset, DiffAbiChunk *out_chunk);

/** Free an opaque buffer handle. */
int32_t diff_buf_free(uint64_t buf);

#ifdef __cplusplus
}
#endif

#endif /* DIFF_ENGINE_H */
