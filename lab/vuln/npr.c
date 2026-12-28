/*
 * vuln/npr.c - INTENTIONALLY VULNERABLE parser. TRAINING TARGET ONLY.
 *
 * Each handler for record types 0x10-0x13 contains one clearly labelled
 * PLANTED bug of a classic memory-safety class:
 *
 *   0x10 BLOB     heap buffer overflow (write past a heap allocation)
 *   0x11 INDEX    out-of-bounds read (unchecked attacker-controlled index)
 *   0x12 LIFETIME use-after-free (read after free on a flag-controlled path)
 *   0x13 ALLOC    signed integer overflow in an allocation-size computation
 *
 * These bugs were planted for this lab. They are not discoveries in any
 * real product. Do not reuse this code anywhere else.
 * The patched implementation lives in ../fixed/npr.c.
 */
#include "npr.h"

#include <stdlib.h>
#include <string.h>

/* Checksum sink: keeps handler results observable so the compiler cannot
 * optimise the buggy accesses away. */
static volatile uint32_t g_sink;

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

    uint8_t *buf = (uint8_t *)malloc(capacity ? capacity : 1);
    if (!buf) return NPR_ERR_NOMEM;
    /* PLANTED BUG (heap buffer overflow): copies data_len bytes into a
     * buffer of `capacity` bytes without checking data_len <= capacity.
     * Both values are attacker-controlled, so data_len > capacity writes
     * past the heap allocation. */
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

    uint8_t *buf = (uint8_t *)malloc(data_len);
    if (!buf) return NPR_ERR_NOMEM;
    memcpy(buf, data, data_len);
    /* PLANTED BUG (out-of-bounds read): `index` is attacker-controlled
     * (0-255) and is used to read buf[index] with no bounds check against
     * data_len. */
    g_sink += buf[index];
    free(buf);
    return NPR_OK;
}

__attribute__((noinline)) static int handle_lifetime(const uint8_t *payload,
                                                      size_t len) {
    if (len < 2) return NPR_ERR_FORMAT;
    uint8_t flags = payload[0];
    const uint8_t *data = payload + 1;
    size_t data_len = len - 1;

    uint8_t *buf = (uint8_t *)malloc(data_len);
    if (!buf) return NPR_ERR_NOMEM;
    memcpy(buf, data, data_len);
    if (flags & 0x01) {
        free(buf);
        /* PLANTED BUG (use-after-free): when the attacker sets flags bit0,
         * the buffer is freed and then read. */
        g_sink += buf[0];
    } else {
        g_sink += buf[0];
        free(buf);
    }
    return NPR_OK;
}

__attribute__((noinline)) static int handle_alloc(const uint8_t *payload,
                                                   size_t len) {
    if (len < 4) return NPR_ERR_FORMAT;
    int32_t count = read_i32le(payload);
    /* PLANTED BUG (signed integer overflow): count is attacker-controlled
     * and multiplied in int32 without any range or overflow check.
     * count > INT32_MAX / 64 overflows signed int (undefined behaviour,
     * caught by UBSan) and can wrap to a small/negative allocation size. */
    int32_t total = count * NPR_ALLOC_ELEM_SIZE;
    if (total <= 0) return NPR_ERR_FORMAT;

    uint8_t *buf = (uint8_t *)malloc((size_t)total);
    if (!buf) return NPR_ERR_NOMEM;
    size_t copy_len = len - 4;
    if (copy_len > (size_t)total) copy_len = (size_t)total;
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
