/* report.h — static report assembly (JSON + self-contained HTML) */
#ifndef AECP_REPORT_H
#define AECP_REPORT_H
#include "../../aecp.h"
#include "../pe/pe.h"
#include "../depend/depend.h"

typedef struct {
    char *signer;       /* authenticode, windows-only live data */
    char *ts;
    int sig_state;      /* -1 unknown, 0 unsigned, 1 valid, 2 tampered, 3 catalog-unsigned */
} sig_info;

typedef struct {
    const pe_obj *pe;
    const dep_graph *dg;
    sig_info sig;
    bool redact;        /* mask sensitive strings */
} report_ctx;

void report_json(const report_ctx *rc, sbuf *out);
void report_html(const report_ctx *rc, sbuf *out);
void report_image_embed(const pe_obj *p, sbuf *html);
void report_scatter_embed(const char *const *paths, size_t n, sbuf *html);
const char *report_sev_name(int sev);
int  report_risk_score(const report_ctx *rc);   /* 0..100 */
#endif
