/* dyn.h — dynamic monitoring engine (Windows-only) */
#ifndef AECP_DYN_H
#define AECP_DYN_H
#ifdef _WIN32
#include "../../aecp.h"
#include "../util/util.h"
#include "../pe/pe.h"

/* monitor session handle */
typedef struct mon_session mon_session;

mon_session *mon_open(void);
void mon_close(mon_session *m);

/* attach ETW filters to target pid(s) (enhanced mode; requires admin) */
int mon_etw_target(mon_session *m, uint32_t pid);

/* launch child suspended + job, add to ETW filter, then resume.
 * Returns pid, sets out_exit_code after wait. */
typedef struct {
    const char *exe;
    const char *args;        /* may be NULL */
    const char *workdir;     /* may be NULL */
    const char *extra_env;   /* may be NULL (KEY=VAL;... appended) */
    bool etw;                /* try ETW (needs admin) */
    bool baseline;           /* record persistence baseline before/after (AUD-01) */
    uint32_t timeout_ms;     /* 0 = infinite */
} mon_launch_opts;
int32_t mon_launch(mon_session *m, const mon_launch_opts *o);  /* pid or <0 err */

/* attach to running pid (snapshot polling + etw if admin) */
int mon_attach(mon_session *m, uint32_t pid);

/* consume up to n events; blocks up to timeout_ms; returns count */
size_t mon_poll(mon_session *m, ev_t *out, size_t n, uint32_t timeout_ms);

/* true when target tree exited */
bool mon_done(mon_session *m, uint32_t *exit_code);

/* baseline diff result (html/json section) */
void mon_baseline_json(mon_session *m, sbuf *out);
void mon_dropped_json(mon_session *m, sbuf *out);

/* degraded-mode poller (no admin): toolhelp + tcp tables diff */
void mon_degraded_start(mon_session *m);
void mon_degraded_stop(mon_session *m);
/* shared event emitter */
void dyn_push_ev(mon_session *m, uint8_t cat, const char *op, const char *path,
                 uint32_t pid, uint32_t tid, const char *detail, bool inferred);
#endif
#endif
