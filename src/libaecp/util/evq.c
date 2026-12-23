/* evq.c — bounded event queue + L1/L2 backpressure (AUD-03), NDJSON output */
#include "util.h"
#include <string.h>
#include <stdlib.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif

struct evq {
    ev_t *ring; size_t cap, head, tail, held;
    uint64_t dropped[EC_COUNT]; uint64_t pushed, popped, skipped_paused;
    bool paused;
    int level;             /* 0 normal 1 merged 2 sampled */
    int64_t t_start;
    int64_t last_t; uint64_t last_pushed;
    uint32_t l1_rate, l2_rate;
};
static int64_t now_us(void){
#ifdef _WIN32
    LARGE_INTEGER f,c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    return (int64_t)(c.QuadPart*1000000/f.QuadPart);
#else
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts);
    return (int64_t)ts.tv_sec*1000000+ts.tv_nsec/1000;
#endif
}
evq *evq_new(size_t cap){
    evq *q=calloc(1,sizeof(evq)); if(!q) return NULL;
    q->cap=cap?cap:EVQ_CAP; q->ring=calloc(q->cap,sizeof(ev_t));
    q->l1_rate=EVQ_L1_RATE; q->l2_rate=EVQ_L2_RATE;
    q->t_start=now_us();
    return q;
}
void evq_free(evq *q){ if(!q) return; free(q->ring); free(q); }
void evq_pause(evq *q, bool p){ q->paused=p; }
size_t evq_dropped_total(const evq *q){ uint64_t t=0;
    for(int i=0;i<EC_COUNT;i++){ t+=q->dropped[i]; }
    return (size_t)t; }
void evq_dropped_by_cat(const evq *q, uint64_t out[EC_COUNT]){
    for(int i=0;i<EC_COUNT;i++) out[i]=q->dropped[i]; }
void evq_level(const evq *q, int *lvl){ *lvl=q->level; }

void evq_push(evq *q, ev_t *e){
    q->pushed++;
    e->ts_us=now_us()-q->t_start;
    if(q->paused){ /* L3: not retained while paused */
        q->skipped_paused++;
        free(e->op); free(e->path); free(e->detail); return;
    }
    size_t next=(q->tail+1)%q->cap;
    if(next==q->head){ /* overflow: drop oldest, count by cat, free its strings */
        ev_t *old=&q->ring[q->head];
        q->dropped[old->cat<EC_COUNT?old->cat:EC_SYS]++;
        free(old->op); free(old->path); free(old->detail);
        old->op=old->path=old->detail=NULL;
        q->head=(q->head+1)%q->cap; q->held--;
    }
    q->ring[q->tail]=*e; q->tail=next; q->held++;
}

/* pop batch with L2 sampling policy: rate measured over last second */
size_t evq_pop(evq *q, ev_t *out, size_t n){
    if(!q->held) return 0;
    int64_t t=now_us(); int64_t dt=t-q->last_t;
    if(dt>=1000000){
        double rate=(double)(q->pushed-q->last_pushed)/(dt/1000000.0);
        q->level = rate>q->l2_rate?2 : rate>q->l1_rate?1 : 0;
        q->last_t=t; q->last_pushed=q->pushed;
    }
    size_t cnt=0;
    for(size_t i=0;i<n&&q->held;i++){
        ev_t e=q->ring[q->head]; q->head=(q->head+1)%q->cap; q->held--;
        if(q->level==2 && e.cat!=EC_NET && e.cat!=EC_DNS && e.cat!=EC_PROC
            && (q->popped&3)){ /* sample out 3 of 4 */
            q->dropped[e.cat<EC_COUNT?e.cat:EC_SYS]++;
            free(e.op); free(e.path); free(e.detail);
        } else out[cnt++]=e;
        q->popped++;
    }
    return cnt;
}

/* Sysmon event-tag vocabulary (research F2): map our cat+op to Sysmon IDs */
static int sysmon_tag(uint8_t cat, const char *op){
    if(cat==EC_PROC){
        if(!strcmp(op,"create")) return 1;
        if(!strcmp(op,"exit")) return 5;
        if(!strcmp(op,"poll-see")) return 1;
    }
    if(cat==EC_NET){ if(!strcmp(op,"connect")||!strcmp(op,"estab")) return 3; }
    if(cat==EC_IMG) return 7;
    if(cat==EC_FILE){
        if(!strcmp(op,"create")) return 11;
        if(!strcmp(op,"delete")) return 26;
        return 11;
    }
    if(cat==EC_REG) return 12;
    if(cat==EC_DNS) return 22;
    return 0;
}
void ev_to_json(const ev_t *e, sbuf *out){
    jw j; jw_init(&j,out);
    jw_obj_begin(&j);
    jw_key(&j,"sysmon_tag"); jw_int(&j,sysmon_tag(e->cat,e->op?e->op:""));
    jw_key(&j,"seq"); jw_int(&j,e->seq);
    jw_key(&j,"ts");  sb_printf(out,"%lld.%03lld",
        (long long)(e->ts_us/1000000),(long long)((e->ts_us%1000000)/1000));
    jw_key(&j,"pid"); jw_int(&j,e->pid);
    jw_key(&j,"tid"); jw_int(&j,e->tid);
    const char *catnames[EC_COUNT]={"file","registry","process","thread","image",
        "net","dns","api","mem","env","sys"};
    jw_key(&j,"cat"); jw_str(&j,catnames[e->cat<EC_COUNT?e->cat:EC_SYS]);
    jw_key(&j,"op"); jw_str(&j,e->op);
    jw_key(&j,"path"); jw_str(&j,e->path);
    if(e->detail){ jw_key(&j,"detail"); jw_raw(&j,e->detail); }
    jw_key(&j,"attribution"); jw_str(&j,e->attr?"inferred":"direct");
    jw_obj_end(&j);
}
