/*
 * npr.h - Native Parser Lab record format ("NPR1").
 *
 * This is a deliberately small binary format that stands in for the kind of
 * untrusted-input parsing done by OS/platform components: a fixed header
 * followed by typed, length-prefixed records. It exists so that fuzzing,
 * crash triage, variant analysis, and patching can be practised end to end
 * on native C code.
 *
 * Wire format (all integers little-endian):
 *
 *   Header (8 bytes)
 *     offset 0: char[4]  magic, always "NPR1"
 *     offset 4: uint8    version, must be 1
 *     offset 5: uint8    reserved, ignored
 *     offset 6: uint16   record_count
 *
 *   Record (repeated record_count times)
 *     uint8    type
 *     uint16   payload_len
 *     uint8[payload_len] payload
 *
 * Record types:
 *   0x01 TEXT     payload = raw bytes; copied to a heap buffer and checksummed
 *   0x10 BLOB     payload = [uint8 capacity][data...]
 *   0x11 INDEX    payload = [uint8 index][data...]
 *   0x12 LIFETIME payload = [uint8 flags][data...]   (flags bit0 = release early)
 *   0x13 ALLOC    payload = [int32 element_count][data...]
 *   other         unknown type, payload skipped
 *
 * The vuln/ implementation contains clearly labelled PLANTED bugs in the
 * 0x10-0x13 handlers (training targets, not real-world discoveries).
 * The fixed/ implementation validates every field before use.
 */
#ifndef NPR_H
#define NPR_H

#include <stddef.h>
#include <stdint.h>

#define NPR_MAGIC "NPR1"
#define NPR_VERSION 1
#define NPR_HEADER_LEN 8
#define NPR_RECORD_HEADER_LEN 3

#define NPR_TYPE_TEXT 0x01
#define NPR_TYPE_BLOB 0x10
#define NPR_TYPE_INDEX 0x11
#define NPR_TYPE_LIFETIME 0x12
#define NPR_TYPE_ALLOC 0x13

/* Element size used by the ALLOC record handler. */
#define NPR_ALLOC_ELEM_SIZE 64

/* Return codes for npr_parse(). */
#define NPR_OK 0
#define NPR_ERR_FORMAT (-1) /* malformed input, rejected safely */
#define NPR_ERR_NOMEM (-2)  /* allocation failure */

/*
 * Parse a complete NPR1 buffer.
 * Returns NPR_OK on success, a negative NPR_ERR_* code on rejection.
 * The fixed implementation never reads or writes out of bounds for any
 * input. The vuln implementation intentionally does, in labelled places.
 */
int npr_parse(const uint8_t *data, size_t len);

#endif /* NPR_H */
