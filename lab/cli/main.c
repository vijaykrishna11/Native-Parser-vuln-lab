/*
 * cli/main.c - Standalone driver: parse a file (or stdin with "-").
 * Exit codes: 0 = parsed OK, 2 = rejected as malformed, 1 = usage/IO error.
 * A sanitizer abort in the vuln build exits non-zero with a report on
 * stderr, which is exactly the signal the fuzz campaign looks for.
 */
#include "npr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INPUT_BYTES (16u * 1024u * 1024u)

static uint8_t *read_all(FILE *fp, size_t *out_len) {
    size_t cap = 8192, len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return NULL;
    for (;;) {
        if (len == cap) {
            if (cap >= MAX_INPUT_BYTES) {
                free(buf);
                return NULL;
            }
            cap *= 2;
            uint8_t *grown = (uint8_t *)realloc(buf, cap);
            if (!grown) {
                free(buf);
                return NULL;
            }
            buf = grown;
        }
        size_t n = fread(buf + len, 1, cap - len, fp);
        len += n;
        if (n == 0) break;
    }
    *out_len = len;
    return buf;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <file|->\n", argv[0]);
        return 1;
    }
    FILE *fp = stdin;
    if (strcmp(argv[1], "-") != 0) {
        fp = fopen(argv[1], "rb");
        if (!fp) {
            perror(argv[1]);
            return 1;
        }
    }
    size_t len = 0;
    uint8_t *data = read_all(fp, &len);
    if (fp != stdin) fclose(fp);
    if (!data) {
        fprintf(stderr, "failed to read input\n");
        return 1;
    }
    int rc = npr_parse(data, len);
    free(data);
    if (rc == NPR_OK) {
        printf("OK\n");
        return 0;
    }
    printf("REJECT %d\n", rc);
    return 2;
}
