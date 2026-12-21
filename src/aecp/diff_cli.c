/* diff_cli.c — `aecp diff <dump1> <dump2>`: behavior-DNA comparison of two .aecp dumps */
#include "../aecp.h"
#include "../libaecp/util/util.h"
#include "../libaecp/util/bdna.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void feed_dump(const char *path, bdna_cap **out){
    unsigned char *buf; size_t len;
    if(fs_read_file(path,&buf,&len)!=AECP_OK){ *out=NULL; return; }
    bdna_cap *c=bdna_cap_new();
    /* per line: extract "cat" and "op" from NDJSON (cheap scan, no JSON parser) */
    char *p=(char*)buf;
    while(p&&*p){
        char *nl=strchr(p,'\n');
        if(nl) *nl=0;
        char *cq=strstr(p,"\"cat\":\"");
        char *oq=strstr(p,"\"op\":\"");
        if(cq&&oq){
            char cat[16]={0},op[32]={0};
            sscanf(cq+7,"%15[^\"]",cat);
            sscanf(oq+6,"%31[^\"]",op);
            static const char *cats[EC_COUNT]={"file","registry","process","thread","image",
                "net","dns","api","mem","env","sys"};
            for(int i=0;i<EC_COUNT;i++) if(!strcmp(cat,cats[i])){ bdna_cap_feed(c,(uint8_t)i,op); break; }
        }
        if(!nl) break;
        p=nl+1;
    }
    free(buf);
    *out=c;
}
int aecp_do_diff(const char *a, const char *b){
    bdna_cap *ca,*cb; bdna_t da,db; double jac=0;
    feed_dump(a,&ca);
    feed_dump(b,&cb);
    if(!ca||!cb){ fprintf(stderr,"cannot read dumps\n"); return 2; }
    bdna_cap_cmp(ca,cb,&da,&db,&jac);
    int64_t tot_a=0,tot_b=0;
    for(int i=0;i<EC_COUNT;i++){ tot_a+=da.counts[i]; tot_b+=db.counts[i]; }
    printf("behavior-DNA diff: %s vs %s\n",a,b);
    printf("  events:            %lld vs %lld\n",(long long)da.events,(long long)db.events);
    printf("  seq_hash:           %016llx vs %016llx  %s\n",
        (unsigned long long)da.seq_hash,(unsigned long long)db.seq_hash,
        da.seq_hash==db.seq_hash?"IDENTICAL":"DIFFERENT");
    printf("  4-gram jaccard:     %.3f  (%s)\n",jac,
        jac>0.9?"same behavior":jac>0.5?"similar":"divergent behavior");
    static const char *cats[EC_COUNT]={"file","registry","process","thread","image",
        "net","dns","api","mem","env","sys"};
    printf("  per-category delta:\n");
    for(int i=0;i<EC_COUNT;i++){
        int64_t d=(int64_t)da.counts[i]-(int64_t)db.counts[i];
        if(da.counts[i]||db.counts[i])
            printf("    %-9s %+lld  (%llu vs %llu)\n",cats[i],(long long)d,
                (unsigned long long)da.counts[i],(unsigned long long)db.counts[i]);
    }
    bdna_cap_free(ca); bdna_cap_free(cb);
    return 0;
}
