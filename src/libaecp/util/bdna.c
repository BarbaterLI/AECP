/* bdna.c — behavior DNA fingerprint: sequence hash + 4-gram multiset hash */
#include "bdna.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define FNV_OFF 1469598103934665603ULL
#define FNV_PRIME 1099511628211ULL
static uint64_t fnv_add(uint64_t h, const char *s){
    for(const unsigned char *p=(const unsigned char*)s;*p;p++){ h^=*p; h*=FNV_PRIME; }
    return h;
}
void bdna_init(bdna_t *b){ memset(b,0,sizeof*b); }
void bdna_final(bdna_t *b){ (void)b; }

/* token cache for n-gram hashing (bounded) */
#define TOKMAX 65536
void bdna_feed(bdna_t *b, uint8_t cat, const char *op){
    char tok[64];
    static const char *cats[EC_COUNT]={"file","registry","process","thread","image",
        "net","dns","api","mem","env","sys"};
    snprintf(tok,sizeof tok,"%s:%s",cats[cat<EC_COUNT?cat:EC_SYS],op?op:"");
    b->seq_hash=fnv_add(b->seq_hash,tok);
    b->seq_hash=fnv_add(b->seq_hash,"|");
    b->events++;
    if(cat<EC_COUNT) b->counts[cat]++;
    (void)tok;
}

/* ---- capture with exact n-gram sets ---- */
struct bdna_cap {
    char (*toks)[64];
    size_t n, cap;
    bdna_t dna;
    uint64_t *grams4;      /* hash of each 4-gram, insertion order */
    size_t gn, gcap;
};
bdna_cap *bdna_cap_new(void){
    bdna_cap *c=calloc(1,sizeof*c);
    c->cap=1024; c->toks=malloc(c->cap*64);
    c->gcap=1024; c->grams4=malloc(c->gcap*sizeof(uint64_t));
    bdna_init(&c->dna);
    return c;
}
void bdna_cap_free(bdna_cap *c){
    if(!c) return;
    free(c->toks); free(c->grams4); free(c);
}
void bdna_cap_feed(bdna_cap *c, uint8_t cat, const char *op){
    bdna_feed(&c->dna,cat,op);
    if(c->n>=c->cap){ c->cap*=2; c->toks=realloc(c->toks,c->cap*64); }
    static const char *cats[EC_COUNT]={"file","registry","process","thread","image",
        "net","dns","api","mem","env","sys"};
    snprintf(c->toks[c->n],64,"%s:%s",cats[cat<EC_COUNT?cat:EC_SYS],op?op:"");
    c->n++;
    /* rolling 4-gram hash when window fills */
    if(c->n>=4){
        uint64_t h=FNV_OFF;
        for(int k=4;k>0;k--) h=fnv_add(h,c->toks[c->n-k]);
        if(c->gn>=c->gcap){ c->gcap*=2; c->grams4=realloc(c->grams4,c->gcap*sizeof(uint64_t)); }
        c->grams4[c->gn++]=h;
    }
}
static int u64cmp(const void *a,const void *b){
    uint64_t x=*(const uint64_t*)a, y=*(const uint64_t*)b;
    return x<y?-1:x>y?1:0;
}
static void bdna_ngram_hash(bdna_cap *c){
    /* sort 4-gram hashes, fold */
    qsort(c->grams4,c->gn,sizeof(uint64_t),u64cmp);
    uint64_t h=FNV_OFF;
    for(size_t i=0;i<c->gn;i++){ h^=c->grams4[i]; h*=FNV_PRIME; }
    c->dna.ngram_hash=h;
}
static int str64cmp(const void *x,const void *y){
    return strcmp((const char*)x,(const char*)y);
}
static double token_jaccard(bdna_cap *a, bdna_cap *b){
    /* 1-gram fallback for short streams */
    qsort(a->toks,a->n,64,str64cmp);
    qsort(b->toks,b->n,64,str64cmp);
    size_t i=0,j=0,inter=0,uni=0;
    while(i<a->n&&j<b->n){
        int c=strcmp(a->toks[i],b->toks[j]);
        if(c<0){ i++; uni++; }
        else if(c>0){ j++; uni++; }
        else { inter++; uni++; i++; j++; }
    }
    uni+=(a->n-i)+(b->n-j);
    return uni? (double)inter/(double)uni : 1.0;
}
void bdna_cap_cmp(bdna_cap *a, bdna_cap *b, bdna_t *da, bdna_t *db, double *jaccard){
    bdna_ngram_hash(a); bdna_ngram_hash(b);
    *da=a->dna; *db=b->dna;
    if(a->gn<4||b->gn<4){
        /* too short for 4-grams: token-set fallback */
        *jaccard=token_jaccard(a,b);
        return;
    }
    /* exact 4-gram set Jaccard via merge over sorted arrays */
    size_t i=0,j=0,inter=0,uni=0;
    while(i<a->gn&&j<b->gn){
        if(a->grams4[i]<b->grams4[j]){ i++; uni++; }
        else if(a->grams4[i]>b->grams4[j]){ j++; uni++; }
        else { inter++; uni++; i++; j++; }
    }
    uni+=(a->gn-i)+(b->gn-j);
    *jaccard=uni? (double)inter/(double)uni : 1.0;
}
void bdna_finalize(bdna_cap *c, bdna_t *out){
    /* fold 4-gram hashes into final ngram_hash; return snapshot by value */
    bdna_ngram_hash(c);
    if(out) *out=c->dna;
}
void bdna_json(const bdna_t *b, sbuf *out){
    jw j; jw_init(&j,out);
    jw_obj_begin(&j);
    jw_key(&j,"seq_hash"); jw_int(&j,(long long)b->seq_hash);
    jw_key(&j,"ngram_hash"); jw_int(&j,(long long)b->ngram_hash);
    jw_key(&j,"events"); jw_int(&j,b->events);
    jw_key(&j,"counts"); jw_obj_begin(&j);
    static const char *cats[EC_COUNT]={"file","registry","process","thread","image",
        "net","dns","api","mem","env","sys"};
    for(int k=0;k<EC_COUNT;k++) if(b->counts[k]){ jw_key(&j,cats[k]); jw_int(&j,(long long)b->counts[k]); }
    jw_obj_end(&j);
    jw_obj_end(&j);
}
