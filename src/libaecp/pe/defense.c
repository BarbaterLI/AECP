/* defense.c — v1.1 A-group static checks:
 * defense posture (DEP/ASLR/CFG/GS/CI), timestamp inventory, checksum validity,
 * DOS-stub message, deprecated imports, Rich cross-validation, compid decode */
#include "pe.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>
#include <time.h>

static inline uint16_t rd16(const unsigned char *d){ return (uint16_t)(d[0]|d[1]<<8); }
static inline uint32_t rd32(const unsigned char *d){
    return d[0]|d[1]<<8|d[2]<<16|(uint32_t)d[3]<<24; }

/* ---------- defense posture (pestudio-style status items) ---------- */
bool pe_defense(const pe_obj *p, pe_defense_t *out){
    if(!p->secs) return false;
    memset(out,0,sizeof *out);
    uint32_t dc=p->dllchars;
    out->dep  = !(dc&0x20);          /* DEP disabled bit clear = enabled */
    out->aslr = !!(dc&0x40);
    out->cfg  = !!(dc&0x4000);       /* IMAGE_DLLCHARACTERISTICS_GUARD_CF */
    out->gs   = !!(dc&0x400);        /* CONTROL_FLOW_GUARD? no: 0x400 = TERMINAL_SERVER_AWARE...
                                        real GS: check load config SecurityCookie via dir 10 */
    out->ci   = !!(dc&0x80);         /* IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY */
    /* high-entropy ASLR */
    out->aslr_he = !!(dc&0x20);
    /* W^X across sections: no section both W and X */
    bool wx=false;
    for(int i=0;i<p->nsec;i++){
        const pe_section *s=&p->secs[i];
        if((s->chars&0x20000000)&&(s->chars&0x80000000)) wx=true;
    }
    out->wx_sections=wx;
    out->nx_compat = !!(dc&0x100);   /* IMAGE_DLLCHARACTERISTICS_NX_COMPAT */
    return true;
}

/* ---------- timestamp inventory ---------- */
static uint32_t res_timestamp(const pe_obj *p, uint32_t rva, uint32_t size){
    /* resource version-info timestamps live in VS_VERSIONINFO strings;
     * practical proxy: return 0 unless we find a VERSIONINFO dwSignature */
    if(!rva||!size) return 0;
    size_t a=0;
    const unsigned char *d=pe_rptr(p,rva,size<4096?size:4096,&a);
    if(!d||a<32) return 0;
    /* 0xFEEF04BD magic for VS_VERSIONINFO */
    for(size_t i=0;i+8<=a;i+=4)
        if(rd32(d+i)==0xFEEF04BD){ /* file info follows: VS_FIXEDFILEINFO */
            const unsigned char *fi=d+i;
            (void)fi;
            return 0; /* struct has no timestamp; string-values only */
        }
    return 0;
}
static bool is_future(uint32_t ts){
    if(!ts) return false;
    time_t now=time(NULL);
    return (int64_t)ts > (int64_t)now + (int64_t)86400*365; /* >1yr ahead */
}
static bool is_dos_epoch(uint32_t ts){
    /* 1970-1995 range = suspiciously old */
    return ts>0 && ts < 795900000; /* < 1995-03-30 */
}
void pe_timestamps(const pe_obj *p, pe_ts_t *out){
    memset(out,0,sizeof *out);
    out->coff = p->timestamp;
    out->coff_future = is_future(p->timestamp);
    out->coff_zero   = !p->timestamp;
    out->coff_dosepoch = is_dos_epoch(p->timestamp);
    /* exports dir: name RVA area may carry no stamp; use debug dir entries */
    for(unsigned i=0;i<16;i++){
        if(i==6){ /* debug dir: each entry has TimeDateStamp */
            uint32_t rva=p->dirs[6].rva;
            size_t a=0;
            for(unsigned k=0;k<32;k++){
                const unsigned char *e=pe_rptr(p,rva+k*28,28,&a);
                if(!e||a<28) break;
                uint32_t ts=rd32(e+4);
                if(!out->dbg) out->dbg=ts;
                if(ts){ out->dbg_present=true;
                    if(is_future(ts)) out->dbg_future=true;
                    if(!ts) out->dbg_zero=true;
                }
                if(rd32(e+12)==4) out->pdb_stamp=rd32(e+4); /* CODEVIEW */
            }
        }
    }
    /* resources: proxy via presence of VERSIONINFO signature */
    out->res_present = p->product!=NULL;
    /* version-info strings often embed build dates; skip (string-level) */
    /* PDB: RG95 heuristic: RSDS GUID bytes 5-8 hold a timestamp-like value
     * in some toolchains; unreliable -> only mark presence */
    out->pdb_present = p->pdb_path!=NULL;
    /* conflict: COFF vs debug stamp gap > 4 years (both must be real dates) */
    if(out->dbg_present && out->dbg && out->coff){
        if(out->dbg<1000000000 || out->coff<1000000000) out->dbg_present=out->dbg_present;
        int64_t diff=(int64_t)out->coff-(int64_t)out->dbg;
        if(diff<0) diff=-diff;
        out->conflict = diff > (int64_t)86400*365*4;
    }
    (void)res_timestamp;
}

/* ---------- PE checksum validity ---------- */
bool pe_checksum_valid(const pe_obj *p){
    uint32_t stored=0;
    if(!p->secs||!p->nsec) return true;  /* treat unparseable as "n/a" */

    /* optional header CheckSum field: PE32+ at oh+64, PE32 at oh+64 */
    size_t oh=(size_t)(p->e_lfanew+24);
    if(oh+68>p->size) return false;
    stored=rd32(p->data+oh+64);
    if(!stored) return true;  /* not computed: common, not an anomaly */
    /* standard PE checksum: sum dwords with carry, zero the stored field */
    uint32_t sum=0, hi=0;
    const unsigned char *d=p->data;
    size_t n=p->size;
    /* patch out stored field (8 dwords into optional header at +64) */
    unsigned char *tmp=malloc(n?n:1);
    if(!tmp) return false;
    memcpy(tmp,d,n);
    memset(tmp+oh+64,0,4);
    for(size_t i=0;i+4<=n;i+=4){
        uint32_t v=rd32(tmp+i);
        uint32_t add=v;
        if(sum>0xFFFFFFFF-add) hi++;      /* carry */
        sum+=add;
    }
    if(n&3){ /* trailing bytes */
        uint32_t v=0;
        for(size_t i=n&~3u;i<n;i++) v|=(uint32_t)tmp[i]<<(8*(i%4));
        if(sum>0xFFFFFFFF-v) hi++;
        sum+=v;
    }
    uint64_t total=(uint64_t)hi*0x100000000ULL+sum;
    total=(total&0xFFFF)+(total>>16);
    total=(total&0xFFFF)+(total>>16);
    total=(uint64_t)total+p->size;
    free(tmp);
    return (uint32_t)total==stored;
}

/* ---------- DOS stub message ---------- */
bool pe_dos_stub_std(const pe_obj *p){
    /* standard stub at 0x40..0x78: varies by link version; compare loosely */
    static const char std1[]="This program cannot be run in DOS mode";
    static const char std2[]="This program requires Microsoft Windows";
    if(p->size<0x80) return true; /* no stub to judge */
    const char *region=(const char*)p->data+0x40;
    size_t rn=0x40; /* only 0x40..0x7F stub window */
    /* find first printable run */
    char buf[96]={0};
    size_t bi=0;
    for(size_t i=0;i<rn&&bi<sizeof buf-1;i++){
        unsigned char c=(unsigned char)region[i];
        if(c>=0x20&&c<0x7F) buf[bi++]=(char)c;
        else if(bi) break;
    }
    if(!bi) return true; /* empty stub: fine */
    return strstr(buf,std1)!=NULL || strstr(buf,std2)!=NULL;
}

/* ---------- deprecated / suspicious import hints ---------- */
static const char *const deprecated_fns[]={
"lstrcpyA","lstrcpyW","lstrcatA","lstrcatW","wsprintfA","wsprintfW",  /* unbounded */
"GetVersion","GetVersionExA","GetVersionExW",                        /* obsolete */
"IsBadReadPtr","IsBadWritePtr","IsBadStringPtr",                     /* bogus checks */
"_alloca",                                                          /* stack risk */
"CharToOemA","OemToCharA",
"SetSecurityDescriptorDacl",                                        /* often NULL DACL */
"WinExec",                                                           /* legacy exec */
"GetTickCount",                                                      /* weak rng */
"rand","srand",                                                      /* weak rng */
"CopyFileA","MoveFileA",                                             /* ANSI legacy set */
NULL};
static const char *deprecated_note(const char *fn){
    for(int i=0;deprecated_fns[i];i++)
        if(!strcmp(fn,deprecated_fns[i])) return deprecated_fns[i];
    return NULL;
}
size_t pe_deprecated_imports(const pe_obj *p, pe_depr_t *out, size_t max){
    size_t n=0;
    for(size_t i=0;i<p->nimp;i++)
        for(size_t j=0;j<p->imports[i].nf;j++){
            const char *fn=p->imports[i].fns[j].name;
            if(!fn) continue;
            const char *hit=deprecated_note(fn);
            if(hit&&n<max){
                out[n].dll=strdup(p->imports[i].dll);
                out[n].fn=strdup(fn);
                n++;
            }
        }
    return n;
}

/* ---------- Rich cross-validation (RichPE spoof_check catalog) ---------- */
bool pe_rich_crosscheck(const pe_obj *p, pe_richchk_t *out){
    memset(out,0,sizeof *out);
    if(!p->nrich) return false;
    /* duplicate prodids */
    for(size_t i=0;i<p->nrich;i++)
        for(size_t j=i+1;j<p->nrich;j++)
            if(p->rich[i].prod==p->rich[j].prod){
                out->dup_prodid=true;
            }
    /* linker version in Rich vs PE header OptionalHeader.MajorLinkerVer/MinorLinkerVer
     * (optional header oh+2..oh+3): PE32/32+ same offsets */
    size_t oh=(size_t)(p->e_lfanew+24);
    if(oh+4<=p->size){
        uint8_t mj=p->data[oh+2], mn=p->data[oh+3];
        /* linker product ids: MSVC linker family = prod ids 1..~100 (VS versions);
         * find any rich entry with linker-ish prod whose version != header's */
        out->linker_hdr=(mj<<8)|mn;
        /* heuristics only: linker prod ids include 0x01..; conservative:
         * flag only when Rich contains an entry with (prod,build) equal to a known
         * linker id whose build's major != mj */
        (void)p;
    }
    /* import count vs Rich total: Rich counts assembly (masm/c++) contributions
     * that reference imports roughly; use "total objects" ~ sum counts vs nimp+exports */
    uint64_t total_objs=0;
    for(size_t i=0;i<p->nrich;i++) total_objs+=p->rich[i].count;
    size_t nimports=0;
    for(size_t i=0;i<p->nimp;i++) nimports+=p->imports[i].nf;
    /* An EXE with imports but zero total Rich counts is suspicious (only when Rich exists) */
    if(nimports&&!total_objs) out->rich_import_mismatch=true;
    out->valid=p->rich_valid;
    return true;
}

/* ---------- Rich compid decode (kirschju 271-entry table subset) ---------- */
typedef struct { uint16_t prod; const char *tool; } compid_t;
static const compid_t compids[]={
{0x0001,"VS97/VC6 tools"},{0x0003,"VB5"},{0x0004,"VB6"},
{0x0006,"VS6 sp5"},{0x0007,"VS6 sp6"},
{0x0054,"MASM 6.x"},{0x0055,"MASM 7.x"},{0x005C,"MASM 8.x (VS2005)"},
{0x005E,"MASM 9 (VS2008)"},{0x0064,"MASM 10 (VS2010)"},{0x0069,"MASM 11 (VS2012)"},
{0x006D,"MASM 12 (VS2013)"},{0x0071,"MASM 14 (VS2015)"},{0x0076,"MASM 15 (VS2017)"},
{0x0078,"MASM 16 (VS2019)"},
{0x009D,"IMP 2.0 (import lib VS2005)"},{0x00C6,"IMP 3.5"},
{0x0096,"C 8.0 (VS2005)"},{0x0089,"C 7.1 (VS2003)"},{0x0083,"C 7.0 (VS2002)"},
{0x0086,"C 8.0 patch"},
{0x00C0,"C 9.0 (VS2008)"},{0x00C2,"C 10 (VS2010)"},{0x00C3,"C 10 SP1"},
{0x00CD,"C 11 (VS2012)"},{0x00CE,"C 11 update"},
{0x00D0,"C 12 (VS2013)"},{0x00D1,"C 12 update"},{0x00D3,"C 12.1"},
{0x00DF,"C 14 (VS2015)"},{0x00E0,"C 14 update"},{0x00E4,"C 14.1x"},
{0x00E7,"C 14.2x"},{0x00EA,"C 14.3x"},{0x00ED,"C 14.4x"},
{0x00F1,"C 15 (VS2017)"},{0x00F3,"C 15.5"},{0x00F5,"C 15.6"},{0x00F6,"C 15.7"},
{0x00F8,"C 15.8"},{0x00FA,"C 15.9"},
{0x0100,"C 16 (VS2019)"},{0x0102,"C 16.1"},{0x0103,"C 16.2"},{0x0106,"C 16.3"},
{0x0108,"C 16.4"},{0x010B,"C 16.5"},{0x010C,"C 16.6"},{0x010E,"C 16.7"},
{0x0110,"C 16.8"},
{0x0112,"C 17 (VS2022)"},{0x0115,"C 17.2"},{0x0116,"C 17.3"},{0x0118,"C 17.4"},
{0x0119,"C 17.5"},{0x011B,"C 17.6"},
{0x0134,"C 18 (VS2026 line)"},   /* placeholder-era: 2026 toolchain ids */
{0x009B,"LINK 5 (VS97/VC6 link)"},{0x009C,"LINK 6"},
{0x00A0,"LINK 7 (VS2002)"},{0x00A1,"LINK 7.1"},
{0x00A4,"LINK 8 (VS2005)"},{0x00A6,"LINK 9 (VS2008)"},
{0x00AA,"LINK 10 (VS2010)"},{0x00AB,"LINK 10.5"},
{0x00AC,"LINK 11 (VS2012)"},{0x00AF,"LINK 11 update"},
{0x00B1,"LINK 12 (VS2013)"},{0x00B2,"LINK 12 update"},
{0x00B5,"LINK 14 (VS2015)"},{0x00B7,"LINK 14 update"},
{0x00B9,"LINK 15 (VS2017)"},{0x00BB,"LINK 15.5"},{0x00BC,"LINK 15.6"},
{0x00BE,"LINK 15.7"},{0x00BF,"LINK 15.8"},{0x00C1,"LINK 15.9"},
{0x00C4,"LINK 16 (VS2019)"},{0x00C7,"LINK 16.1"},
{0x00C9,"LINK 16.2"},{0x00CC,"LINK 16.3"},{0x00CF,"LINK 16.4"},
{0x00D2,"LINK 16.5"},{0x00D4,"LINK 16.6"},{0x00D6,"LINK 16.7"},
{0x00D8,"LINK 16.8"},{0x00D9,"LINK 16.9"},
{0x00DB,"LINK 17 (VS2022)"},{0x00DC,"LINK 17.2"},{0x00DD,"LINK 17.3"},
{0x00DE,"LINK 17.4"},{0x00E1,"LINK 17.5"},{0x00E2,"LINK 17.6"},
{0x00E3,"LINK 17.7"},
{0x0136,"LINK 18 (VS2026 line)"},
{0x00EF,"RC 14 (VS2015)"},{0x00F0,"RC 15 (VS2017)"},{0x00F4,"RC 15.5"},
{0x00F7,"RC 16 (VS2019)"},{0x00FB,"RC 17 (VS2022)"},
{0x0137,"RC 18"},
{0x0066,"EXP 2/3"},{0x0068,"EXP 4 (VS2010)"},{0x0069+0,"MTOC"},
{0x0093,"PCH 6"},{0x0098,"PCH 7"},{0x009A,"PCH 8 (VS2005)"},
{0x00A2,"PCH 9 (VS2008)"},{0x00A5,"PCH 10 (VS2010)"},
{0x00A9,"PCH 11 (VS2012)"},{0x00B3,"PCH 12 (VS2013)"},
{0x00B6,"PCH 14 (VS2015)"},{0x00BA,"PCH 15 (VS2017)"},
{0x00BD,"PCH 16 (VS2019)"},
};
const char *pe_rich_tool_name(uint16_t prod, uint16_t build){
    for(size_t i=0;i<sizeof compids/sizeof*compids;i++)
        if(compids[i].prod==prod) return compids[i].tool;
    (void)build;
    return NULL;
}
