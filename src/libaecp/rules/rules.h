/* rules.h — compact rule engine (yara_lite semantics: pe fields, strings, entropy) */
#ifndef AECP_RULES_H
#define AECP_RULES_H
#include "../../aecp.h"
#include "../pe/pe.h"

typedef struct {
    const char *id;        /* rule id */
    int sev;               /* 0..3 */
    const char *zh, *en;
    /* predicates: all present must match (AND) */
    const char *section_name;   /* any section name equals (up to 8 chars) */
    double min_entropy;          /* any section entropy >= */
    int entry_last_sec;          /* 1 = entry in last section */
    int max_imports;              /* total imported functions <= */
    const char *import_fn;       /* import contains this function */
    const char *any_string;      /* ascii/wide string present */
    const char *byte_magic;      /* hex ascii magic present in first 1KB */
    int64_t min_filesize; int64_t max_filesize;
    int is_managed;
} aecp_rule;

int rules_scan(const pe_obj *p, void (*hit)(const aecp_rule *r, void *ctx), void *ctx);
#endif
