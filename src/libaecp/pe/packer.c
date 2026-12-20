/* packer.c — packer/obfuscation heuristics (verified thresholds, research notes) */
#include "pe.h"
#include <string.h>
#include <stdlib.h>

static void add_name(pe_obj *p, const char *n){
    if(p->packer_nnames>=8) return;
    for(int i=0;i<p->packer_nnames;i++)
        if(p->packer_names[i]&&!strcmp(p->packer_names[i],n)) return;
    p->packer_names[p->packer_nnames++]=strdup(n);
}
static const char *known_secnames[]={
    "UPX0","UPX1","UPX2","upx0","upx1",".aspack","ASPack",".adata",
    ".themida","Themida",".vmp0",".vmp1","VMProtect",".enigma1",".enigma2",
    "UPX!","nsp0","nsp1","nsp2",".pelock","PELock",".mpress","MPRESS",
    ".pecompact","PEC2",".svkp",".petite","Petite","RLPack",".rmn","rmn0"};

void pe_parse_packer(pe_obj *p){
    p->packer_nnames=0;
    int hi=0;
    /* 1. high entropy sections (>=0x1000 raw bytes), >7.4 = compressed (DIE rule) */
    for(int i=0;i<p->nsec;i++){
        const pe_section *s=&p->secs[i];
        if(s->rsize>=0x1000&&s->entropy>7.4) hi++;
    }
    if(hi) add_name(p,"high-entropy-section");
    /* 2. known section names */
    for(int i=0;i<p->nsec;i++)
        for(size_t k=0;k<sizeof known_secnames/sizeof*known_secnames;k++)
            if(!strncmp(p->secs[i].name,known_secnames[k],8)){ add_name(p,"packed-section-name"); k=999; break; }
    /* 3. entry point in last section */
    if(p->nsec>1){
        const pe_section *last=&p->secs[p->nsec-1];
        if(p->ep_rva>=last->vaddr&&p->ep_rva<last->vaddr+(last->vsize?last->vsize:1))
            add_name(p,"entry-in-last-section");
    }
    /* 4. UPX! magic in first 1024 bytes */
    if(p->size>1024&&aecp_memmem(p->data,1024,"UPX!",4)) add_name(p,"UPX-magic");
    /* 5. reduced import set (classic unpacker stub) */
    static const char *set[]={"LoadLibraryA","LoadLibraryW","GetProcAddress",
        "VirtualAlloc","VirtualProtect","VirtualFree","ExitProcess"};
    size_t total=0, in_set=0;
    for(size_t i=0;i<p->nimp;i++) for(size_t j=0;j<p->imports[i].nf;j++){
        total++;
        const char *fn=p->imports[i].fns[j].name;
        if(fn) for(size_t k=0;k<7;k++) if(!strcmp(fn,set[k])){ in_set++; break; }
    }
    if(total>=1&&total<=7&&in_set==total) add_name(p,"reduced-imports");
    /* 6. notable overlay */
    if(p->overlay_size>0x10000) add_name(p,"large-overlay");
    p->packer_score = p->packer_nnames + (hi>=2?1:0);
}
