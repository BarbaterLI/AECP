/* pe.c — core PE parsing: DOS/NT headers, sections, rva mapping */
#include "pe.h"
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>

static void perr(pe_obj *p, const char *fmt, ...){
    if(p->nerr>=PE_MAXERRORS) return;
    va_list ap; va_start(ap,fmt);
    vsnprintf(p->err[p->nerr++],160,fmt,ap); va_end(ap);
}
static inline uint16_t rd16(const unsigned char *d){ return (uint16_t)(d[0]|d[1]<<8); }
static inline uint32_t rd32(const unsigned char *d){
    return d[0]|d[1]<<8|d[2]<<16|(uint32_t)d[3]<<24; }
static inline uint64_t rd64(const unsigned char *d){
    return rd32(d)|(uint64_t)rd32(d+4)<<32; }

pe_obj *pe_load(const char *path){
    unsigned char *buf; size_t len;
    if(fs_read_file(path,&buf,&len)!=AECP_OK) return NULL;
    pe_obj *p=calloc(1,sizeof(pe_obj));
    p->path=strdup(path); p->data=buf; p->size=len;
    if(len<64||rd16(buf)!=0x5A4D){ perr(p,"no MZ signature (not a PE file)"); return p; }
    p->e_lfanew=rd32(buf+0x3C);
    if(p->e_lfanew==0||p->e_lfanew+24>len){ perr(p,"bad e_lfanew"); return p; }
    if(rd32(buf+p->e_lfanew)!=0x00004550){ perr(p,"no PE signature"); return p; }
    const unsigned char *fh=buf+p->e_lfanew+4;
    p->machine=rd16(fh); p->nsec=rd16(fh+2); p->timestamp=rd32(fh+4);
    uint32_t optsz=rd16(fh+16); p->n_coff_chars=rd16(fh+18);
    const unsigned char *oh=fh+20;
    if((size_t)((size_t)(oh-buf)+optsz)>len){ perr(p,"optional header out of file"); return p; }
    uint16_t magic=rd16(oh);
    if(magic!=0x10B&&magic!=0x20B){ perr(p,"unknown optional-header magic 0x%x",magic); return p; }
    p->plus=(magic==0x20B);
    p->ep_rva=rd32(oh+16);
    if(p->plus) p->image_base64=rd64(oh+24); else p->image_base64=rd32(oh+28);
    p->sec_align=rd32(oh+32); p->file_align=rd32(oh+36);
    p->subsys=rd16(oh+68); p->dllchars=rd16(oh+70);
    p->stack_res=p->plus?(uint32_t)rd64(oh+72):rd32(oh+72);
    uint32_t n_dirs=rd32(oh+(p->plus?108:92));
    if(n_dirs>16) n_dirs=16;
    const unsigned char *dd=oh+(p->plus?112:96);
    for(uint32_t i=0;i<n_dirs;i++){
        p->dirs[i].rva=rd32(dd+i*8); p->dirs[i].size=rd32(dd+i*8+4);
    }
    /* sections */
    if(p->nsec>PE_MAXSECTIONS){ perr(p,"section count %u truncated to %d",p->nsec,PE_MAXSECTIONS); p->nsec=PE_MAXSECTIONS; }
    p->secs=calloc(p->nsec? p->nsec:1,sizeof(pe_section));
    const unsigned char *sh=oh+optsz;
    for(int i=0;i<p->nsec;i++){
        const unsigned char *s=sh+i*40;
        if((size_t)((s+40)-buf)>len){ perr(p,"section %d header out of file",i); p->nsec=i; break; }
        pe_section *sec=&p->secs[i];
        memcpy(sec->name,s,8); sec->name[8]=0;
        sec->vsize=rd32(s+8); sec->vaddr=rd32(s+12);
        sec->rsize=rd32(s+16); sec->raddr=rd32(s+20);
        sec->chars=rd32(s+36);
    }
    return p;
}
void pe_free(pe_obj *p){
    if(!p) return;
    for(size_t i=0;i<p->nimp;i++){ free(p->imports[i].dll);
        for(size_t j=0;j<p->imports[i].nf;j++) free(p->imports[i].fns[j].name);
        free(p->imports[i].fns); }
    free(p->imports);
    for(size_t i=0;i<p->nexp;i++){ free(p->exports[i].name); free(p->exports[i].forwarder); }
    free(p->exports);
    free(p->tls_cbs); free(p->pdb_path); free(p->rich);
    free(p->manifest_uac); free(p->product); free(p->fileversion);
    for(size_t i=0;i<p->nasmref;i++){ free(p->asmrefs[i]); }
    free(p->asmrefs);
    for(size_t i=0;i<p->npinvoke;i++){ free(p->pinvokes[i]); }
    free(p->pinvokes);
    for(size_t i=0;i<p->nstr;i++){ free(p->strings[i].s); }
    free(p->strings);
    for(int i=0;i<p->packer_nnames&&i<8;i++) free(p->packer_names[i]);
    free(p->secs); free(p->data); free(p->path); free(p);
}
uint32_t pe_rva_to_off(const pe_obj *p, uint32_t rva){
    for(int i=0;i<p->nsec;i++){
        const pe_section *s=&p->secs[i];
        uint32_t span=s->vsize?s->vsize:s->rsize;
        if(rva>=s->vaddr&&rva<s->vaddr+span){
            uint32_t d=rva-s->vaddr;
            if(d<s->rsize) return s->raddr+d;
            return UINT32_MAX; /* virtual-only part */
        }
    }
    /* headers region */
    if(rva<p->file_align) return rva;
    return UINT32_MAX;
}
const unsigned char *pe_rptr(const pe_obj *p, uint32_t rva, size_t max, size_t *avail){
    uint32_t off=pe_rva_to_off(p,rva);
    if(off==UINT32_MAX||off>=p->size){ if(avail)*avail=0; return NULL; }
    size_t a=p->size-off; if(a>max) a=max;
    if(avail)*avail=a;
    return p->data+off;
}
const char *pe_machine_name(uint16_t m){
    switch(m){
    case 0x014c: return "i386"; case 0x8664: return "x86_64"; case 0x01c0: return "arm";
    case 0xaa64: return "arm64"; case 0x01c4: return "armnt"; case 0x0200: return "ia64";
    default: return "unknown";
    }
}
const char *pe_subsys_name(uint16_t s){
    switch(s){
    case 1: return "native"; case 2: return "windows-gui"; case 3: return "windows-console";
    case 5: return "os2"; case 7: return "posix"; case 9: return "wince";
    case 10: return "efi-app"; case 16: return "windows-boot";
    default: return "other";
    }
}
double entropy_buf(const unsigned char *d, size_t n){
    if(!n) return 0;
    size_t cnt[256]={0};
    for(size_t i=0;i<n;i++) cnt[d[i]]++;
    double e=0;
    for(int i=0;i<256;i++) if(cnt[i]){
        double pr=(double)cnt[i]/(double)n;
        e-=pr*log2(pr);
    }
    return e;
}
