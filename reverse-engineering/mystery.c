/* mystery.c - own-code "unknown binary" for reverse-engineering practice.
 * Built stripped; the analyst is not supposed to read this source first
 * (it is kept in-repo for reproducibility, and the report states that).
 * Format: u32 magic | u8 type | u16 len | payload | u32 checksum
 * checksum = FNV-1a32(payload) XOR 0xA5A5A5A5. Exit 0=OK, 2=REJECT. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) return 1;
    uint8_t buf[8192]; size_t n = fread(buf, 1, sizeof buf, fp); fclose(fp);
    if (n < 11) { puts("REJECT"); return 2; }
    uint32_t magic; memcpy(&magic, buf, 4);
    if (magic != 0x5453594du) { puts("REJECT"); return 2; }   /* "MYST" LE */
    if (buf[4] != 0x42) { puts("REJECT"); return 2; }
    uint16_t len = (uint16_t)(buf[5] | (buf[6] << 8));
    if (n != 7u + len + 4u) { puts("REJECT"); return 2; }
    uint32_t h = 0x811c9dc5u;
    for (uint16_t i = 0; i < len; i++) { h ^= buf[7 + i]; h *= 0x01000193u; }
    uint32_t want; memcpy(&want, buf + 7 + len, 4);
    if ((h ^ 0xA5A5A5A5u) != want) { puts("REJECT"); return 2; }
    puts("OK"); return 0;
}
