/* util.h — arena, strbuf, hashmap, fs, utf, log, jsonw, hashes, redact, evq */
#ifndef AECP_UTIL_H
#define AECP_UTIL_H
#include "../../aecp.h"

/* ---- arena ---- */
typedef struct { unsigned char *buf; size_t cap, used; } arena;
void     ar_init(arena *a, void *buf, size_t cap);
void    *ar_alloc(arena *a, size_t n);
char    *ar_strdup(arena *a, const char *s);
/* convenience: heap-backed arena */
typedef struct { arena a; } *arena_h; /* not used; keep simple API below */
arena   *ar_new(size_t cap);
void     ar_free(arena *a);

/* ---- strbuf ---- */
typedef struct { char *s; size_t len, cap; } sbuf;
void sb_init(sbuf *b);
void sb_free(sbuf *b);
void sb_putc(sbuf *b, char c);
void sb_puts(sbuf *b, const char *s);
void sb_putn(sbuf *b, const char *s, size_t n);
void sb_printf(sbuf *b, const char *fmt, ...);
void sb_utf16(sbuf *b, const uint16_t *ws, size_t wlen); /* append as utf8 */

/* ---- hashmap: string key -> uint64 value ---- */
typedef struct { char *k; uint64_t v; uint8_t used; } hm_slot;
typedef struct { hm_slot *slots; size_t cap, count; } hmap;
void    hm_init(hmap *m, size_t cap_bits);
void    hm_free(hmap *m);
bool    hm_put(hmap *m, const char *k, uint64_t v);   /* false if exists */
bool    hm_get(const hmap *m, const char *k, uint64_t *v);
bool    hm_del(hmap *m, const char *k);
size_t  hm_count(const hmap *m);
/* iterate: for(i=0;i<m->cap;i++) if(m->slots[i].used) {...} */

/* ---- fs ---- */
int  fs_read_file(const char *path, unsigned char **buf, size_t *len); /* AECP_OK or error */
int  fs_write_file(const char *path, const void *buf, size_t len);
int64_t fs_size(const char *path);   /* -1 if missing */
bool fs_is_dir(const char *path);
bool fs_exists(const char *path);
/* list dir entries (utf8 names, caller frees each with free()) */
int  fs_list_dir(const char *path, char ***names, size_t *count);
char *fs_join(const char *a, const char *b); /* malloc'd */
/* lowercase basename of path (malloc'd); also fs_stem for name w/o ext */
char *fs_basename(const char *path);
bool fs_ci_equal(const char *a, const char *b); /* case-insensitive equal */
/* case-insensitive lookup of name inside dir; returns malloc'd full path or NULL */
char *fs_find_ci(const char *dir, const char *name);

/* ---- utf ---- */
uint16_t *u8_to_u16(const char *s, size_t *wlen);  /* malloc'd */
char     *u16_to_u8(const uint16_t *ws, size_t wlen); /* malloc'd */

/* ---- portable string helpers (mingw-safe) ---- */
char *aecp_strndup(const char *s, size_t n);
const char *aecp_strcasestr(const char *hay, const char *needle);
int  aecp_strncasecmp(const char *a, const char *b, size_t n);
const void *aecp_memmem(const void *hay, size_t hn, const void *ne, size_t nn);

/* ---- log ---- */
enum { LOG_ERROR=0, LOG_WARN=1, LOG_INFO=2, LOG_DEBUG=3 };
extern int g_loglevel;
void log_msg(int lvl, const char *fmt, ...);
#define LOGE(...) log_msg(LOG_ERROR, __VA_ARGS__)
#define LOGW(...) log_msg(LOG_WARN,  __VA_ARGS__)
#define LOGI(...) log_msg(LOG_INFO,  __VA_ARGS__)
#define LOGD(...) log_msg(LOG_DEBUG, __VA_ARGS__)

/* ---- json writer (into sbuf) ---- */
typedef struct { sbuf *b; int depth; bool need_comma[32]; } jw;
void  jw_init(jw *j, sbuf *out);
void  jw_obj_begin(jw *j);
void  jw_obj_end(jw *j);
void  jw_arr_begin(jw *j);
void  jw_arr_end(jw *j);
void  jw_key(jw *j, const char *name);        /* "name": ... */
void  jw_str(jw *j, const char *v);
void  jw_int(jw *j, long long v);
void  jw_bool(jw *j, bool v);
void  jw_dbl(jw *j, double v);
void  jw_null(jw *j);
void  jw_raw(jw *j, const char *rawjson);

/* ---- hashes ---- */
void md5_buf(const unsigned char *d, size_t n, unsigned char out[16]);
void md5_hex(const unsigned char *d, size_t n, char out[33]);
void sha1_buf(const unsigned char *d, size_t n, unsigned char out[20]);
void sha1_base64(const unsigned char *d, size_t n, char out[29]); /* for WS */
void sha256_buf(const unsigned char *d, size_t n, unsigned char out[32]);
void sha256_hex(const unsigned char *d, size_t n, char out[65]);

/* ---- redaction ---- */
bool redact_is_sensitive(const char *s);
/* returns malloc'd masked copy (or strdup if not sensitive) */
char *redact_mask(const char *s);

/* ---- event queue + backpressure (platform independent) ---- */
typedef enum {
    EC_FILE=0, EC_REG, EC_PROC, EC_THRD, EC_IMG, EC_NET, EC_DNS,
    EC_API, EC_MEM, EC_ENV, EC_SYS, EC_COUNT
} ev_cat;
typedef struct {
    int64_t ts_us;        /* microseconds since session start */
    uint32_t pid, tid;
    uint8_t  cat;         /* ev_cat */
    uint8_t  attr;        /* 0=direct, 1=inferred */
    char    *op;          /* interned short op name */
    char    *path;        /* subject (file path, key, dest) */
    char    *detail;      /* extra json or NULL */
    int64_t seq;
} ev_t;
typedef struct evq evq;
#define EVQ_CAP 65536
#define EVQ_L1_RATE 5000    /* events/sec -> merge */
#define EVQ_L2_RATE 20000   /* events/sec -> sample */
evq  *evq_new(size_t cap);
void  evq_free(evq *q);
/* push one event (ownership of strings given to queue) */
void  evq_push(evq *q, ev_t *e);
/* pop batch into out[] (array of struct copies, max n); returns count */
size_t evq_pop(evq *q, ev_t *out, size_t n);
/* drain policy metrics */
size_t evq_dropped_total(const evq *q);
void   evq_dropped_by_cat(const evq *q, uint64_t out[EC_COUNT]);
void   evq_level(const evq *q, int *lvl); /* 0 normal,1 merged,2 sampled */
void   evq_pause(evq *q, bool paused);
/* serialize one event as NDJSON line into sbuf */
void  ev_to_json(const ev_t *e, sbuf *out);
#endif
