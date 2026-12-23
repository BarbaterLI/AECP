/* bdna.h — behavior DNA: normalized event-sequence fingerprint (v1.1 ★)
 * Forrest et al. 1996 n-gram lineage; no productized prior art found (F3). */
#ifndef AECP_BDNA_H
#define AECP_BDNA_H
#include "util.h"

typedef struct {
    uint64_t seq_hash;      /* FNV over normalized cat:op sequence */
    uint64_t ngram_hash;    /* FNV over sorted 4-gram multiset */
    uint32_t events;        /* total events counted */
    uint32_t uniq_tokens;   /* distinct cat:op tokens */
    uint64_t counts[EC_COUNT]; /* per-category counts */
} bdna_t;

/* accumulate one token (cat+op) */
void bdna_init(bdna_t *b);
void bdna_feed(bdna_t *b, uint8_t cat, const char *op);
void bdna_final(bdna_t *b);

/* compare two finalized DNAs: similarity 0..1, plus top differing categories */
typedef struct {
    double similarity;         /* 1 - normalized symmetric difference */
    double ngram_jaccard;     /* 4-gram set Jaccard (needs token lists; see bdna_diff_json) */
    uint64_t cat_delta[EC_COUNT];
} bdna_cmp;

/* streaming capture with token memory (for exact Jaccard) */
typedef struct bdna_cap bdna_cap;
bdna_cap *bdna_cap_new(void);
void      bdna_cap_free(bdna_cap *c);
void      bdna_cap_feed(bdna_cap *c, uint8_t cat, const char *op);
/* finalize: writes DNA + exact 4-gram Jaccard vs other capture */
void bdna_cap_cmp(bdna_cap *a, bdna_cap *b, bdna_t *dna_a, bdna_t *dna_b,
                  double *jaccard);
void bdna_finalize(bdna_cap *c, bdna_t *out);
/* dump DNA as json fragment */
void bdna_json(const bdna_t *b, sbuf *out);
#endif
