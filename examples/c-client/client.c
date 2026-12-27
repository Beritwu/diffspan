#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "diff_engine.h"

static int read_buffer_utf8(uint64_t buf, char **out_str, size_t *out_len) {
    DiffAbiChunk chunk;
    size_t cap = 0;
    size_t total = 0;
    char *text = NULL;
    uint32_t offset = 0;

    for (;;) {
        memset(&chunk, 0, sizeof(chunk));
        int32_t rc = diff_buf_read(buf, offset, &chunk);
        if (rc != DIFF_STATUS_OK) {
            free(text);
            return rc;
        }
        if (text == NULL) {
            cap = (size_t)chunk.total_len + 1U;
            text = (char *)malloc(cap);
            if (text == NULL) {
                return DIFF_STATUS_INTERNAL_ERROR;
            }
        }
        if (chunk.len > 0) {
            if (total + (size_t)chunk.len >= cap) {
                free(text);
                return DIFF_STATUS_BUFFER_TOO_SMALL;
            }
            memcpy(text + total, chunk.bytes, (size_t)chunk.len);
            total += (size_t)chunk.len;
        }
        if (total >= (size_t)chunk.total_len || chunk.len == 0) {
            break;
        }
        offset += chunk.len;
    }

    if (text == NULL) {
        text = (char *)calloc(1, 1);
        if (text == NULL) {
            return DIFF_STATUS_INTERNAL_ERROR;
        }
    } else {
        text[total] = '\0';
    }
    *out_str = text;
    *out_len = total;
    return DIFF_STATUS_OK;
}

int main(void) {
    const char *req_json =
        "{"
        "\"request\":{"
        "\"schema_version\":\"diff-engine/1\","
        "\"request_id\":\"c-client-1\","
        "\"scope\":\"demo.txt\","
        "\"left\":{\"locator\":\"left/demo.txt\"},"
        "\"right\":{\"locator\":\"right/demo.txt\"},"
        "\"mode\":\"exact\","
        "\"profile\":{\"id\":\"text/default\",\"rule_revision\":\"1\"},"
        "\"rules\":{},"
        "\"limits\":{"
        "\"read_bytes\":1048576,"
        "\"decode_item_bytes\":1048576,"
        "\"return_bytes\":1048576,"
        "\"max_changes\":1024,"
        "\"time_ms\":30000"
        "}"
        "},"
        "\"input\":{"
        "\"kind\":\"inline\","
        "\"left\":{\"encoding\":\"utf8\",\"data\":\"alpha\\nbeta\\n\"},"
        "\"right\":{\"encoding\":\"utf8\",\"data\":\"alpha\\ngamma\\n\"}"
        "}"
        "}";

    uint32_t major = 0;
    uint32_t minor = 0;
    if (diff_abi_version(&major, &minor) != DIFF_STATUS_OK) {
        fprintf(stderr, "diff_abi_version failed\n");
        return 1;
    }

    uint64_t bad_ctx = 999U;
    int32_t incompatible_rc = diff_ctx_create(2U, 0U, &bad_ctx);
    if (incompatible_rc != DIFF_STATUS_INCOMPATIBLE_VERSION || bad_ctx != 0U) {
        fprintf(stderr, "expected incompatible version status 1, got %d\n", incompatible_rc);
        return 2;
    }

    uint64_t ctx = 0U;
    if (diff_ctx_create(major, minor, &ctx) != DIFF_STATUS_OK || ctx == 0U) {
        fprintf(stderr, "diff_ctx_create failed\n");
        return 3;
    }

    size_t req_len = strlen(req_json);
    if (req_len > DIFF_ABI_CHUNK_CAP) {
        diff_ctx_destroy(ctx);
        return 4;
    }

    DiffAbiChunk req_chunk;
    memset(&req_chunk, 0, sizeof(req_chunk));
    req_chunk.offset = 0U;
    req_chunk.len = (uint32_t)req_len;
    req_chunk.total_len = (uint32_t)req_len;
    memcpy(req_chunk.bytes, req_json, req_len);

    uint64_t sync_buf = 0U;
    if (diff_compare_sync(ctx, &req_chunk, &sync_buf) != DIFF_STATUS_OK || sync_buf == 0U) {
        fprintf(stderr, "diff_compare_sync failed\n");
        diff_ctx_destroy(ctx);
        return 5;
    }

    char *sync_str = NULL;
    size_t sync_len = 0U;
    if (read_buffer_utf8(sync_buf, &sync_str, &sync_len) != DIFF_STATUS_OK) {
        diff_buf_free(sync_buf);
        diff_ctx_destroy(ctx);
        return 6;
    }

    size_t half = req_len / 2U;
    DiffAbiChunk c1;
    DiffAbiChunk c2;
    memset(&c1, 0, sizeof(c1));
    memset(&c2, 0, sizeof(c2));
    c1.len = (uint32_t)half;
    c1.total_len = (uint32_t)req_len;
    memcpy(c1.bytes, req_json, half);
    c2.offset = (uint32_t)half;
    c2.len = (uint32_t)(req_len - half);
    c2.total_len = (uint32_t)req_len;
    memcpy(c2.bytes, req_json + half, req_len - half);

    uint64_t req_buf = 0U;
    if (diff_buf_new_from_chunk(&c1, &req_buf) != DIFF_STATUS_OK ||
        diff_buf_append_chunk(req_buf, &c2) != DIFF_STATUS_OK) {
        free(sync_str);
        diff_buf_free(sync_buf);
        diff_ctx_destroy(ctx);
        return 7;
    }

    uint64_t job = 0U;
    if (diff_job_create(ctx, req_buf, &job) != DIFF_STATUS_OK || job == 0U) {
        free(sync_str);
        diff_buf_free(req_buf);
        diff_buf_free(sync_buf);
        diff_ctx_destroy(ctx);
        return 8;
    }

    uint64_t page_buf = 0U;
    if (diff_job_next_page(ctx, job, 1U, &page_buf) != DIFF_STATUS_OK || page_buf == 0U) {
        diff_job_release(ctx, job);
        free(sync_str);
        diff_buf_free(req_buf);
        diff_buf_free(sync_buf);
        diff_ctx_destroy(ctx);
        return 9;
    }

    char *page_str = NULL;
    size_t page_len = 0U;
    if (read_buffer_utf8(page_buf, &page_str, &page_len) != DIFF_STATUS_OK) {
        diff_buf_free(page_buf);
        diff_job_release(ctx, job);
        free(sync_str);
        diff_buf_free(req_buf);
        diff_buf_free(sync_buf);
        diff_ctx_destroy(ctx);
        return 10;
    }

    if (diff_job_cancel(ctx, job) != DIFF_STATUS_OK) {
        free(page_str);
        diff_buf_free(page_buf);
        diff_job_release(ctx, job);
        free(sync_str);
        diff_buf_free(req_buf);
        diff_buf_free(sync_buf);
        diff_ctx_destroy(ctx);
        return 11;
    }

    if (diff_job_release(ctx, job) != DIFF_STATUS_OK) {
        free(page_str);
        diff_buf_free(page_buf);
        free(sync_str);
        diff_buf_free(req_buf);
        diff_buf_free(sync_buf);
        diff_ctx_destroy(ctx);
        return 12;
    }

    int32_t double_release_rc = diff_job_release(ctx, job);
    if (double_release_rc != DIFF_STATUS_INVALID_HANDLE) {
        fprintf(stderr, "expected InvalidHandle (2) on second release, got %d\n", double_release_rc);
        free(page_str);
        diff_buf_free(page_buf);
        free(sync_str);
        diff_buf_free(req_buf);
        diff_buf_free(sync_buf);
        diff_ctx_destroy(ctx);
        return 13;
    }

    printf(
        "{\"abi_major\":%u,\"abi_minor\":%u,\"incompatible_rc\":%d,"
        "\"double_release_rc\":%d,\"sync_bytes\":%zu,\"page_bytes\":%zu,"
        "\"sync_response\":%s,\"job_page\":%s}\n",
        major,
        minor,
        incompatible_rc,
        double_release_rc,
        sync_len,
        page_len,
        sync_str,
        page_str);

    free(page_str);
    free(sync_str);
    diff_buf_free(page_buf);
    diff_buf_free(req_buf);
    diff_buf_free(sync_buf);
    diff_ctx_destroy(ctx);
    return 0;
}
