/* pe.h — PE parser structures and API (platform-independent) */
#ifndef AECP_PE_H
#define AECP_PE_H
#include "../../aecp.h"
#include "../util/util.h"

#define PE_MAXSECTIONS 96
#define PE_MAXIMPORTS_DLL 512
#define PE_MAXIMPORTS_FN 8192
#define PE_MAXERRORS 32
#define PE_MAXSTRINGS 200000

typedef struct {
    char name[9];
    uint32_t vsize, vaddr, rsize, raddr, chars;
    double entropy;
} pe_section;

typedef struct {
    char *name;
    uint16_t ord;
    bool by_ord;
} pe_import_fn;

typedef struct {
    char *dll;
    pe_import_fn *fns; size_t nf;
    bool delayed;
} pe_import_dll;

typedef struct {
    char *name;
    char *forwarder;   /* NULL if not a forwarder */
} pe_export;

typedef struct {
    char *s;
    uint8_t cls;      /* 0 plain 1 url 2 reg 3 mutex 4 pdb 5 suspicious 6 sensitive */
    bool wide;        /* extracted from UTF-16 */
} pe_string;

typedef struct {
    uint16_t prod, build;   /* decoded rich tool id */
    uint32_t count;
} pe_rich_tool;


typedef struct {
    /* file */
    char *path;
    unsigned char *data; size_t size;
    char err[PE_MAXERRORS][160]; int nerr;

    /* headers */
    uint32_t e_lfanew;
    uint16_t machine, nsec, optchars, n_coff_chars;
    uint32_t timestamp;
    bool plus;                 /* PE32+ */
    uint32_t ep_rva, image_base, sec_align, file_align, subsys, dllchars;
    uint64_t image_base64;
    uint32_t stack_res, heap_res;
    struct { uint32_t rva, size; } dirs[16];
    pe_section *secs;

    /* hashes */
    char md5[33], sha256[65], imphash[33];

    /* parsed detail */
    pe_import_dll *imports; size_t nimp;
    pe_export *exports; size_t nexp;
    uint64_t *tls_cbs; size_t ntls;
    char *pdb_path; bool repro;
    pe_rich_tool *rich; size_t nrich; bool rich_valid;
    uint64_t overlay_off, overlay_size;
    char *manifest_uac;       /* "asInvoker"/"requireAdministrator"/... or NULL */
    char *product, *fileversion;
    bool is_managed; uint32_t clr_flags, entry_token;
    char **asmrefs; size_t nasmref;
    char **pinvokes; size_t npinvoke;
    pe_string *strings; size_t nstr;
    double file_entropy;
    char tlsh_hash[160];         /* v1.2: fuzzy hash (empty if too short) */
    /* packer evidence */
    char *packer_names[8]; int packer_nnames, packer_score;
} pe_obj;

/* ---- v1.1 check support types ---- */
typedef struct {
    bool dep, aslr, aslr_he, cfg, gs, ci, nx_compat, wx_sections;
} pe_defense_t;
typedef struct {
    uint32_t coff, dbg, pdb_stamp;
    bool coff_future, coff_zero, coff_dosepoch;
    bool dbg_present, dbg_future, dbg_zero, pdb_present, res_present;
    bool conflict;
} pe_ts_t;
typedef struct { char *dll, *fn; } pe_depr_t;
typedef struct {
    bool valid, dup_prodid, rich_import_mismatch;
    uint32_t linker_hdr;
} pe_richchk_t;
typedef struct {
    char *tool; uint16_t prod, build; uint32_t count;
} pe_rich_dec;
bool pe_defense(const pe_obj *p, pe_defense_t *out);
void pe_timestamps(const pe_obj *p, pe_ts_t *out);
bool pe_checksum_valid(const pe_obj *p);
bool pe_dos_stub_std(const pe_obj *p);
size_t pe_deprecated_imports(const pe_obj *p, pe_depr_t *out, size_t max);
bool pe_rich_crosscheck(const pe_obj *p, pe_richchk_t *out);
const char *pe_rich_tool_name(uint16_t prod, uint16_t build);

pe_obj *pe_load(const char *path);
void     pe_free(pe_obj *p);
/* parse everything (safe: adds to err[] rather than crashing) */
void     pe_parse_all(pe_obj *p);
void     pe_parse_strings(pe_obj *p);
void     pe_parse_dotnet(pe_obj *p);
void     pe_parse_packer(pe_obj *p);
void     pe_calc_imphash(pe_obj *p);
/* indicator callback emit(id, severity 0..3, desc_zh, desc_en, ctx) */
int      pe_indicators(const pe_obj *p,
            void (*emit)(const char *id,int sev,const char *zh,const char *en,void *ctx),
            void *ctx);

/* helpers */
const unsigned char *pe_rptr(const pe_obj *p, uint32_t rva, size_t max, size_t *avail);
uint32_t pe_rva_to_off(const pe_obj *p, uint32_t rva);
static inline bool pe_sec_exec(const pe_section *s){ return s->chars&0x20000000; }
static inline bool pe_sec_write(const pe_section *s){ return s->chars&0x80000000; }
static inline bool pe_sec_read(const pe_section *s){ return s->chars&0x40000000; }

/* subsystem / machine names */
const char *pe_machine_name(uint16_t m);
const char *pe_subsys_name(uint16_t s);
const char *pe_dllchars_str(uint32_t dc);   /* static rot buffer */
double     entropy_buf(const unsigned char *d, size_t n);
#endif
