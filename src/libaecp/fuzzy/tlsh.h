/* tlsh.h — pure-C reimplementation of TLSH core (v1.2)
 * Algorithm per Trend Micro TLSH (Apache-2.0 OR BSD dual license, re-implemented
 * from the published spec, no original code copied).
 * Produces 70-hex-char hash (35 bytes, "T1" + 34 hex) + similarity score. */
#ifndef AECP_TLSH_H
#define AECP_TLSH_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define TLSH_MIN_LEN 50   /* conservative default (spec: 50; -conservative=256) */

typedef struct {
    uint8_t  checksum;        /* 1-byte slide checksum */
    uint8_t  len_l;           /* log2(length) capture, 2 bytes in hash */
    uint8_t  q_ratio[2];      /* Q1/Q2 ratio bytes */
    uint32_t buckets[128];    /* 3-bit buckets (count up to 7) */
    uint8_t  valid;
    uint16_t chosen[128];  /* bucket indices kept (structure) */
} tlsh_t;

/* compute over data; returns false if too short */
bool tlsh_compute(const uint8_t *data, size_t len, tlsh_t *out);

/* hex string form (T1 + 70 hex = 72 chars incl NUL) into buf (72+) */
void tlsh_hex(const tlsh_t *t, char *buf, size_t bufsize);

/* distance between two tlsh (0-~500); -1 if incomparable */
int  tlsh_diff(const tlsh_t *a, const tlsh_t *b);

/* convenience: hex-only (68 chars) for JSON */
void tlsh_hex_only(const tlsh_t *t, char *buf, size_t bufsize);
#endif
