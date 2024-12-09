/*
 * fixed/npr.c - Patched parser.
 *
 * Same format and API as ../vuln/npr.c, with every attacker-controlled
 * field validated before use:
 *   BLOB     capacity must cover the data, else the record is rejected
 *   INDEX    index must be < data_len
 *   LIFETIME buffer is read before it is freed, on every path
 *   ALLOC    count range-checked; size computed with overflow-checked
 *            multiplication in size_t
 * Framing (magic, version, record headers, payload bounds) is validated
 * before any handler runs, and allocation failure is handled everywhere.
 */
#include "npr.h"

#include <stdlib.h>
#include <string.h>

static volatile uint32_t g_sink;

/* Upper bound on ALLOC element count: 1M elements * 64 B = 64 MiB max. */
#define NPR_MAX_ALLOC_COUNT (1 << 20)

static uint16_t read_u16le(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static int32_t read_i32le(const uint8_t *p) {
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                 ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    int32_t out;
    memcpy(&out, &v, sizeof(out));
    return out;
}

__attribute__((noinline)) static int handle_text(const uint8_t *payload,
                                                  size_t len) {
    uint8_t *buf = (uint8_t *)malloc(len + 1);
    if (!buf) return NPR_ERR_NOMEM;
    memcpy(buf, payload, len);
    buf[len] = '\0';
    for (size_t i = 0; i < len; i++) g_sink += buf[i];
    free(buf);
    return NPR_OK;
}

__attribute__((noinline)) static int handle_blob(const uint8_t *payload,
                                                  size_t len) {
    if (len < 1) return NPR_ERR_FORMAT;
    uint8_t capacity = payload[0];
    const uint8_t *data = payload + 1;
    size_t data_len = len - 1;

    /* FIX: reject records whose declared capacity cannot hold the data,
     * instead of copying past the allocation. */
    if (data_len > capacity) return NPR_ERR_FORMAT;

    uint8_t *buf = (uint8_t *)malloc(capacity ? capacity : 1);
    if (!buf) return NPR_ERR_NOMEM;
    memcpy(buf, data, data_len);
    if (data_len > 0) g_sink += buf[0];
    free(buf);
    return NPR_OK;
}

__attribute__((noinline)) static int handle_index(const uint8_t *payload,
                                                   size_t len) {
    if (len < 2) return NPR_ERR_FORMAT;
    uint8_t index = payload[0];
    const uint8_t *data = payload + 1;
    size_t data_len = len - 1;

    /* FIX: bounds-check the attacker-controlled index before reading. */
    if (index >= data_len) return NPR_ERR_FORMAT;

    uint8_t *buf = (uint8_t *)malloc(data_len);
    if (!buf) return NPR_ERR_NOMEM;
    memcpy(buf, data, data_len);
    g_sink += buf[index];
    free(buf);
    return NPR_OK;
}

__attribute__((noinline)) static int handle_lifetime(const uint8_t *payload,
                                                      size_t len) {
    if (len < 2) return NPR_ERR_FORMAT;
    /* flags bit0 ("release early") is accepted for format compatibility
     * but no longer changes the order of use vs free. */
    const uint8_t *data = payload + 1;
    size_t data_len = len - 1;

    uint8_t *buf = (uint8_t *)malloc(data_len);
    if (!buf) return NPR_ERR_NOMEM;
    memcpy(buf, data, data_len);
    /* FIX: read the buffer before freeing it, on every path. */
    g_sink += buf[0];
    free(buf);
    return NPR_OK;
}

__attribute__((noinline)) static int handle_alloc(const uint8_t *payload,
                                                   size_t len) {
    if (len < 4) return NPR_ERR_FORMAT;
    int32_t count = read_i32le(payload);

    /* FIX: range-check the count, then compute the allocation size with
     * overflow-checked multiplication in size_t. */
    if (count <= 0 || count > NPR_MAX_ALLOC_COUNT) return NPR_ERR_FORMAT;
    size_t total;
    if (__builtin_mul_overflow((size_t)count, (size_t)NPR_ALLOC_ELEM_SIZE,
                               &total)) {
        return NPR_ERR_FORMAT;
    }

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return NPR_ERR_NOMEM;
    size_t copy_len = len - 4;
    if (copy_len > total) copy_len = total;
    memcpy(buf, payload + 4, copy_len);
    if (copy_len > 0) g_sink += buf[0];
    free(buf);
    return NPR_OK;
}

int npr_parse(const uint8_t *data, size_t len) {
    if (!data || len < NPR_HEADER_LEN) return NPR_ERR_FORMAT;
    if (memcmp(data, NPR_MAGIC, 4) != 0) return NPR_ERR_FORMAT;
    if (data[4] != NPR_VERSION) return NPR_ERR_FORMAT;
    uint16_t record_count = read_u16le(data + 6);

    size_t off = NPR_HEADER_LEN;
    for (uint16_t i = 0; i < record_count; i++) {
        if (len - off < NPR_RECORD_HEADER_LEN) return NPR_ERR_FORMAT;
        uint8_t type = data[off];
        uint16_t payload_len = read_u16le(data + off + 1);
        off += NPR_RECORD_HEADER_LEN;
        if (len - off < payload_len) return NPR_ERR_FORMAT;
        const uint8_t *payload = data + off;
        off += payload_len;

        int rc;
        switch (type) {
            case NPR_TYPE_TEXT:
                rc = handle_text(payload, payload_len);
                break;
            case NPR_TYPE_BLOB:
                rc = handle_blob(payload, payload_len);
                break;
            case NPR_TYPE_INDEX:
                rc = handle_index(payload, payload_len);
                break;
            case NPR_TYPE_LIFETIME:
                rc = handle_lifetime(payload, payload_len);
                break;
            case NPR_TYPE_ALLOC:
                rc = handle_alloc(payload, payload_len);
                break;
            default:
                rc = NPR_OK; /* unknown record type: skip payload */
                break;
        }
        if (rc != NPR_OK) return rc;
    }
    return NPR_OK;
}
