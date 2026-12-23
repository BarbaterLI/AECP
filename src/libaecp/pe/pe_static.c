/* pe_static.c — imports/exports/TLS/debug/Rich/overlay/resources parsing */
#include "pe.h"
#include "../fuzzy/tlsh.h"
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>
#include <wchar.h>

static inline uint16_t rd16(const unsigned char *d){ return (uint16_t)(d[0]|d[1]<<8); }
static inline uint32_t rd32(const unsigned char *d){
    return d[0]|d[1]<<8|d[2]<<16|(uint32_t)d[3]<<24; }
static inline uint64_t rd64(const unsigned char *d){ return rd32(d)|(uint64_t)rd32(d+4)<<32; }
static void perr(pe_obj *p, const char *fmt, ...){
    if(p->nerr>=PE_MAXERRORS) return;
    va_list ap; va_start(ap,fmt);
    vsnprintf(p->err[p->nerr++],160,fmt,ap); va_end(ap);
}
static char *cstr_at(const pe_obj *p, uint32_t rva, size_t maxlen){
    size_t avail=0; const unsigned char *q=pe_rptr(p,rva,maxlen,&avail);
    if(!q||avail==0) return NULL;
    size_t n=0; while(n<avail&&q[n]) n++;
    if(n==0||n>avail) return NULL;
    return aecp_strndup((const char*)q,n);
}

/* ---------- imports (dir 1 + delay dir 13) ---------- */
static void parse_delay_dir(pe_obj *p, uint32_t rva, uint32_t size){
    /* IMAGE_DELAYLOAD_DESCRIPTOR (32 bytes): grAttrs, szName, phmod, pIAT,
     * pINT, pBoundIAT, pUnloadIAT, dwTimeStamp. szName is RVA when !(grAttrs&1). */
    (void)size;
    for(unsigned i=0;i<512;i++){
        size_t avail=0;
        const unsigned char *d=pe_rptr(p,rva+i*32,32,&avail);
        if(!d||avail<32) break;
        uint32_t attrs=rd32(d), namerva=rd32(d+4), iat=rd32(d+12);
        if(!attrs&&!namerva&&!iat) break;
        char *dll=NULL;
        if(!(attrs&1)&&namerva) dll=cstr_at(p,namerva,64);
        else if((attrs&1)&&namerva){ /* VA form: subtract image base */ 
            uint32_t r=(uint32_t)(namerva-(uint32_t)p->image_base64);
            dll=r?cstr_at(p,r,64):NULL;
        }
        if(!dll) continue;
        pe_import_dll *slot=NULL;
        if(p->nimp<PE_MAXIMPORTS_DLL){
            p->imports=realloc(p->imports,(p->nimp+1)*sizeof(pe_import_dll));
            slot=&p->imports[p->nimp++];
            memset(slot,0,sizeof *slot);
            slot->dll=dll; slot->delayed=true;
        } else { free(dll); return; }
        size_t tavail=0; uint32_t ti=0;
        uint32_t int_rva=rd32(d+16);       /* pINT */
        uint32_t tva=int_rva?int_rva:iat;
        if(attrs&2){ /* INT is VA form */ tva=(uint32_t)(tva-(uint32_t)p->image_base64); }
        for(unsigned k=0;k<PE_MAXIMPORTS_FN;k++){
            size_t el=p->plus?8:4;
            const unsigned char *t=pe_rptr(p,tva+k*el,el,&tavail);
            if(!t||tavail<el) break;
            uint64_t v=p->plus?rd64(t):rd32(t);
            if(!v) break;
            pe_import_fn f={0};
            if(p->plus? (v>>63)==1 : (v>>31)==1){ f.by_ord=true; f.ord=(uint16_t)v; }
            else{
                const unsigned char *iby=pe_rptr(p,(uint32_t)v,2+128,NULL);
                if(iby) f.name=aecp_strndup((const char*)iby+2,64);
                if(!f.name){ f.by_ord=true; f.ord=0; }
            }
            slot->fns=realloc(slot->fns,(slot->nf+1)*sizeof(pe_import_fn));
            slot->fns[slot->nf++]=f;
            ti++;
        }
    }
}

static void parse_import_dir(pe_obj *p, uint32_t rva, uint32_t size, bool delayed){
    if(!rva) return;
    size_t avail=0;
    for(unsigned i=0;i<512;i++){
        const unsigned char *d=pe_rptr(p,rva+i*20,20,&avail);
        if(!d||avail<20) break;
        uint32_t oft=rd32(d), namerva=rd32(d+12), ft=rd32(d+16);
        if(!oft&&!namerva&&!ft) break; /* terminator */
        char *dll=cstr_at(p,namerva,64);
        if(!dll){ perr(p,"import %u: unreadable name rva 0x%x",i,namerva); break; }
        /* thunk array: prefer OFT, fall back FT */
        uint32_t tva=oft?oft:ft;
        pe_import_dll *slot=NULL;
        if(p->nimp<PE_MAXIMPORTS_DLL){
            p->imports=realloc(p->imports,(p->nimp+1)*sizeof(pe_import_dll));
            slot=&p->imports[p->nimp++];
            memset(slot,0,sizeof *slot);
            slot->dll=dll; slot->delayed=delayed;
        } else { free(dll); return; }
        size_t tavail=0; uint32_t ti=0;
        for(unsigned k=0;k<PE_MAXIMPORTS_FN;k++){
            size_t el=p->plus?8:4;
            const unsigned char *t=pe_rptr(p,tva+k*el,el,&tavail);
            if(!t||tavail<el) break;
            uint64_t v=p->plus?rd64(t):rd32(t);
            if(!v) break;
            pe_import_fn f={0};
            if(p->plus? (v>>63)==1 : (v>>31)==1){ f.by_ord=true; f.ord=p->plus?(uint16_t)(v&0xFFFF):(uint16_t)(v&0xFFFF); }
            else{
                uint32_t nm=(uint32_t)v;
                const unsigned char *iby=pe_rptr(p,nm,2+128,NULL);
                if(iby) f.name=aecp_strndup((const char*)iby+2,64); /* skip hint */
                if(!f.name){ f.by_ord=true; f.ord=0; }
            }
            slot->fns=realloc(slot->fns,(slot->nf+1)*sizeof(pe_import_fn));
            slot->fns[slot->nf++]=f;
            ti++;
        }
        if(!delayed&&i*20>size) break;
    }
}

/* ---------- exports (dir 0) ---------- */
static void parse_exports(pe_obj *p){
    uint32_t rva=p->dirs[0].rva; if(!rva) return;
    size_t a=0; const unsigned char *d=pe_rptr(p,rva,40,&a);
    if(!d||a<40) return;
    uint32_t nnames=rd32(d+24), eat=rd32(d+20);
    uint32_t namerv=rd32(d+32), ordt=rd32(d+36);
    const unsigned char *npt=pe_rptr(p,namerv,4*8192,&a);
    if(!npt) return;
    uint32_t ordbase=rd32(d+16);
    for(uint32_t i=0;i<nnames&&i<8192;i++){
        uint32_t nprva=rd32(npt+i*4);
        char *nm=cstr_at(p,nprva,256);
        if(!nm) continue;
        uint32_t ord=0;
        const unsigned char *ot=pe_rptr(p,ordt+i*2,2,&a);
        if(ot) ord=rd16(ot);
        if(ord<ordbase) continue;              /* underflow guard (audit P2) */
        uint32_t aidx=ord-ordbase;
        char *fwd=NULL;
        const unsigned char *ae=pe_rptr(p,eat+aidx*4,4,&a);
        if(ae&&a>=4){
            uint32_t frva=rd32(ae);
            if(frva>=rva&&frva<rva+p->dirs[0].size)  /* forwarder: inside export dir */
                fwd=cstr_at(p,frva,256);
        }
        p->exports=realloc(p->exports,(p->nexp+1)*sizeof(pe_export));
        p->exports[p->nexp++]=(pe_export){nm,fwd};
    }
}

/* ---------- TLS callbacks (dir 9) ---------- */
static void parse_tls(pe_obj *p){
    uint32_t rva=p->dirs[9].rva; if(!rva) return;
    size_t a=0;
    const unsigned char *d=pe_rptr(p,rva,p->plus?32:24,&a);
    if(!d||a<(p->plus?(size_t)32:(size_t)24)) return;
    uint32_t cbva = p->plus ? (uint32_t)rd64(d+24) : rd32(d+12);
    if(!cbva) return;
    for(unsigned i=0;i<64;i++){
        size_t el=p->plus?8:4;
        const unsigned char *t=pe_rptr(p,cbva+i*el,el,&a);
        if(!t||a<el) break;
        uint64_t v=p->plus?rd64(t):rd32(t);
        if(!v) break;
        p->tls_cbs=realloc(p->tls_cbs,(p->ntls+1)*sizeof(uint64_t));
        p->tls_cbs[p->ntls++]=v;
    }
}

/* ---------- debug dir (dir 6): PDB path ---------- */
static void parse_debug(pe_obj *p){
    uint32_t rva=p->dirs[6].rva; if(!rva) return;
    for(unsigned i=0;i<32;i++){
        size_t a=0;
        const unsigned char *e=pe_rptr(p,rva+i*28,28,&a);
        if(!e||a<28) break;
        uint32_t type=rd32(e+12), fptr=rd32(e+24), sz=rd32(e+16);
        if(type==2&&fptr&&sz>24){ /* CODEVIEW */
            if(fptr+sz>p->size) continue;
            const unsigned char *cv=p->data+fptr;
            if(memcmp(cv,"RSDS",4)==0){
                const char *s=(const char*)cv+24;
                size_t n=strnlen(s,sz-24);
                if(n){ free(p->pdb_path); p->pdb_path=aecp_strndup(s,n); }
            }
        } else if(type==16){ p->repro=true; }
    }
}

/* ---------- Rich header ---------- */
static void parse_rich(pe_obj *p){
    if(p->e_lfanew<=0x48) return;
    /* find ASCII "Rich" in DOS stub area */
    const unsigned char *b=p->data;
    for(uint32_t o=0x40;o+8<=p->e_lfanew;o+=4){
        if(memcmp(b+o,"Rich",4)==0){
            uint32_t key=rd32(b+o+4);
            /* walk back decoding 8-byte pairs until DanS */
            uint32_t start=o;
            for(uint32_t j=o-8;;j-=8){
                if((int64_t)j<0x40) { start=0; break; }
                uint32_t a=rd32(b+j)^key, cc=rd32(b+j+4)^key;
                if(a==0x536E6144){ start=j+8; break; } /* "DanS" */
                (void)cc;
                if((j-8)<0x40){ start=0; break; }
            }
            if(!start) return;
            /* checksum: sum of dwords [0, o+4) == key */
            uint32_t sum=0;
            for(uint32_t q=0;q<o+4;q+=4) sum+=rd32(b+q);
            p->rich_valid=(sum==key);
            for(uint32_t j=start;j+8<=o;j+=8){
                uint32_t comp=rd32(b+j)^key, cnt=rd32(b+j+4)^key;
                p->rich=realloc(p->rich,(p->nrich+1)*sizeof(pe_rich_tool));
                pe_rich_tool *t=&p->rich[p->nrich++];
                t->prod=(uint16_t)(comp>>16); t->build=(uint16_t)(comp&0xFFFF);
                t->count=cnt;
            }
            return;
        }
    }
}

/* ---------- overlay ---------- */
static void parse_overlay(pe_obj *p){
    uint64_t end=0;
    for(int i=0;i<p->nsec;i++){
        const pe_section *s=&p->secs[i];
        uint64_t e=(uint64_t)s->raddr+s->rsize;
        if(e>end) end=e;
    }
    /* headers end */
    /* certificate table (dir 4) is a FILE pointer */
    if(p->dirs[4].size){
        uint64_t cend=(uint64_t)p->dirs[4].rva+p->dirs[4].size;
        if(cend>end) end=cend;
    }
    if((uint64_t)p->size>end){ p->overlay_off=end; p->overlay_size=p->size-end; }
}

/* ---------- resources: manifest + version ---------- */
static bool res_walk(pe_obj *p, uint32_t dirrva, int level, uint16_t want_type,
                     uint32_t *out_rva, uint32_t *out_size, int *consumed){
    size_t a=0;
    const unsigned char *dir=pe_rptr(p,dirrva,16,&a);
    if(!dir||a<16) return false;
    uint16_t nnamed=rd16(dir+12), nid=rd16(dir+14);
    for(int e=0;e<nnamed+nid&&e<1024;e++){
        const unsigned char *ent=pe_rptr(p,dirrva+16+e*8,8,&a);
        if(!ent||a<8) break;
        uint32_t name_or_id=rd32(ent);
        uint32_t off=rd32(ent+4)&0x7FFFFFFF;
        if(rd32(ent+4)&0x80000000){ continue; } /* string-named: skip for our needs */
        if(level==0){ /* type level */
            if((uint16_t)name_or_id!=want_type) continue;
            if(res_walk(p,dirrva+off,1,want_type,out_rva,out_size,consumed)) return true;
        } else if(level==1){ /* name level -> recurse to lang */
            if(res_walk(p,dirrva+off,2,want_type,out_rva,out_size,consumed)) return true;
        } else { /* lang level: leaf data entry */
            if(off==0) continue;
            const unsigned char *de=pe_rptr(p,dirrva+off,16,&a);
            if(!de||a<16) continue;
            if(out_rva)*out_rva=rd32(de);
            if(out_size)*out_size=rd32(de+4);
            (*consumed)++;
            return true;
        }
    }
    return false;
}
static void parse_resources(pe_obj *p){
    uint32_t root=p->dirs[2].rva; if(!root) return;
    int used=0; uint32_t mrva=0,msz=0;
    if(res_walk(p,root,0,24,&mrva,&msz,&used)&&msz&&msz<0x100000){
        size_t a=0; const unsigned char *m=pe_rptr(p,mrva,msz,&a);
        if(m&&a>=msz){
            char *txt=malloc(msz+1); memcpy(txt,m,msz); txt[msz]=0;
            if(strstr(txt,"requireAdministrator")) p->manifest_uac=strdup("requireAdministrator");
            else if(strstr(txt,"highestAvailable")) p->manifest_uac=strdup("highestAvailable");
            else if(strstr(txt,"asInvoker")) p->manifest_uac=strdup("asInvoker");
            free(txt);
        }
    }
    /* version info: type 16 */
    used=0; uint32_t vrva=0,vsz=0;
    if(res_walk(p,root,0,16,&vrva,&vsz,&used)&&vsz&&vsz<0x400000){
        size_t a=0; const unsigned char *v=pe_rptr(p,vrva,vsz,&a);
        if(v&&a>=vsz){
            /* scan UTF-16 keys ProductName / FileVersion; value = next aligned wstr */
            const uint16_t *w=(const uint16_t*)v; size_t wn=vsz/2;
            for(size_t i=0;i+16<wn;i++){
                const uint16_t *key=&w[i];
                static const uint16_t P[]={'P','r','o','d','u','c','t','N','a','m','e',0};
                static const uint16_t F[]={'F','i','l','e','V','e','r','s','i','o','n',0};
                for(int which=0;which<2;which++){
                    const uint16_t *pat=which?F:P; size_t pl=which?11:11;
                    bool pat_match=true;
                    for(size_t z=0;z<pl;z++){ if(key[z]!=pat[z]){ pat_match=false; break; } }
                    if(pat_match){
                        /* after key: pad to 4-byte then value string */
                        size_t j=i+pl+1; while(j<wn&&w[j]==0) j++;
                        /* value: 2 length + 2 zero + wchars */
                        if(j+2<wn){
                            size_t vlen=w[j]; j+=2;
                            if(vlen&&vlen<200&&j+vlen<=wn){
                                char *u=u16_to_u8(&w[j],vlen<wn-j?vlen:wn-j);
                                if(u){ if(which) {free(p->fileversion); p->fileversion=u;}
                                       else {free(p->product); p->product=u;} }
                            }
                        }
                        i=(size_t)(key-w); break;
                    }
                }
            }
        }
    }
}

void pe_parse_all(pe_obj *p){
    if(!p->data) return;
    md5_hex(p->data,p->size,p->md5);
    sha256_hex(p->data,p->size,p->sha256);
    parse_import_dir(p,p->dirs[1].rva,p->dirs[1].size,false);
    if(p->dirs[13].rva) parse_delay_dir(p,p->dirs[13].rva,p->dirs[13].size);
    parse_exports(p);
    parse_tls(p);
    parse_debug(p);
    parse_rich(p);
    parse_overlay(p);
    parse_resources(p);
    /* section entropies + file entropy */
    double esum=0; size_t esz=0;
    for(int i=0;i<p->nsec;i++){
        pe_section *s=&p->secs[i];
        if(s->raddr<p->size&&s->rsize){
            size_t n=s->raddr+s->rsize>p->size?p->size-s->raddr:s->rsize;
            s->entropy=entropy_buf(p->data+s->raddr,n);
            if(n>=0x1000){ esum+=s->entropy*n; esz+=n; }
        }
    }
    p->file_entropy=esz?esum/esz:entropy_buf(p->data,p->size);
    {
        tlsh_t th;
        if(tlsh_compute(p->data,p->size,&th))
            tlsh_hex(&th,p->tlsh_hash,sizeof p->tlsh_hash);
        else p->tlsh_hash[0]=0;
    }
    pe_parse_strings(p);
    pe_parse_dotnet(p);
    pe_parse_packer(p);
    pe_calc_imphash(p);
}
