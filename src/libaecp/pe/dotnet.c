/* dotnet.c — .NET basics without CLR hosting: COR20 + #~ metadata tables
 * (ECMA-335 v2+ numbering: Assembly=0x20, AssemblyRef=0x23, ImplMap=0x1C) */
#include "pe.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static inline uint16_t rd16(const unsigned char *d){ return (uint16_t)(d[0]|d[1]<<8); }
static inline uint32_t rd32(const unsigned char *d){
    return d[0]|d[1]<<8|d[2]<<16|(uint32_t)d[3]<<24; }

/* ---- schema encoding ----
 * byte 0x01..0x06: F_U2=1,F_S=2,F_G=3,F_B=4,F_U1=5,F_U4=6
 * 0x40|table      : simple index into that table
 * 0x80|group      : coded index of group #group (codedgroups[]) */
enum { F_U2=1, F_S=2, F_G=3, F_B=4, F_U1=5, F_U4=6 };

static const uint8_t cg_typedeforref[]  ={0x02,0x01,0x1B};
static const uint8_t cg_hasconstant[]   ={0x04,0x08,0x17};
static const uint8_t cg_hasca[]         ={0x06,0x04,0x01,0x02,0x08,0x09,0x0A,0x00,0x14,0x17,
                                          0x1A,0x1B,0x20,0x23,0x26,0x27,0x28,0x2A,0x2B,0x0B,
                                          0x0C,0x0D,0x0E,0x0F,0x10,0x11,0x12,0x15,0x18,0x19,
                                          0x1C,0x29};
static const uint8_t cg_catype[]        ={0x06,0x0A};
static const uint8_t cg_hasfieldmarshal[]={0x04,0x08};
static const uint8_t cg_hasdeclsec[]    ={0x02,0x06,0x1A};
static const uint8_t cg_memberrefparent[]={0x02,0x01,0x1B,0x0A,0x20,0x23,0x26};
static const uint8_t cg_hassemantics[]  ={0x14,0x17};
static const uint8_t cg_methoddeforref[] ={0x06,0x0A};
static const uint8_t cg_memberforwarded[]={0x06,0x04};
static const uint8_t cg_resolutionscope[]={0x00,0x1A,0x23,0x01};
static const struct { const uint8_t *tabs; int n, tagbits; } cg[]={
    {cg_typedeforref,3,2},{cg_hasconstant,3,2},{cg_hasca,32,5},
    {cg_catype,2,3},
    {cg_hasfieldmarshal,2,1},{cg_hasdeclsec,3,2},{cg_memberrefparent,7,3},
    {cg_hassemantics,2,1},{cg_methoddeforref,2,1},{cg_memberforwarded,2,1},
    {cg_resolutionscope,4,2},
};
#define IDX(tab)  (0x40u|(tab))
#define CODED(g)  (0x80u|(g))
#define G_TYPEDEFORREF 0
#define G_HASCONSTANT  1
#define G_HASCA        2
#define G_CATYPE       3
#define G_HASFIELDMAR 4
#define G_HASDECLSEC   5
#define G_MEMBERREFPAR 6
#define G_HASSEMANTICS 7
#define G_METHODDEFORR 8
#define G_MEMFWD       9
#define G_RESSCOPE     10

static const uint8_t S_MODULE[]      ={F_U2,F_S,F_G,F_G,F_G};
static const uint8_t S_TYPEREF[]     ={CODED(G_RESSCOPE),F_S,F_S};
static const uint8_t S_TYPEDEF[]     ={F_U4,F_S,F_S,IDX(0),IDX(4),IDX(6)};
static const uint8_t S_FIELDPTR[]    ={IDX(4)};
static const uint8_t S_FIELD[]       ={F_U2,F_S,F_B};
static const uint8_t S_METHODPTR[]   ={IDX(6)};
static const uint8_t S_METHODDEF[]   ={F_U4,F_U2,F_U2,F_S,F_B,IDX(8)};
static const uint8_t S_PARAMPTR[]    ={IDX(8)};
static const uint8_t S_PARAM[]       ={F_U2,F_U2,F_S};
static const uint8_t S_IFACEIMPL[]   ={IDX(2),CODED(G_TYPEDEFORREF)};
static const uint8_t S_MEMBERREF[]   ={CODED(G_MEMBERREFPAR),F_S,F_B};
static const uint8_t S_CONSTANT[]    ={F_U1,CODED(G_HASCONSTANT),F_B};
static const uint8_t S_CUSTOMATTR[]  ={CODED(G_HASCA),CODED(G_CATYPE),F_B};
static const uint8_t S_FIELDMARSHAL[]={CODED(G_HASFIELDMAR),F_B};
static const uint8_t S_DECLSEC[]    ={F_U2,CODED(G_HASDECLSEC),F_B};
static const uint8_t S_CLASSLAYOUT[]={F_U2,F_U4,IDX(2)};
static const uint8_t S_FIELDLAYOUT[]={F_U4,IDX(4)};
static const uint8_t S_STANDALONE[] ={F_B};
static const uint8_t S_EVENTMAP[]   ={IDX(2),IDX(0x14)};
static const uint8_t S_EVENTPTR[]   ={IDX(0x14)};
static const uint8_t S_EVENT[]      ={F_U2,F_S,CODED(G_TYPEDEFORREF)};
static const uint8_t S_PROMAP[]     ={IDX(2),IDX(0x17)};
static const uint8_t S_PROPTR[]     ={IDX(0x17)};
static const uint8_t S_PROPERTY[]   ={F_U2,F_S,F_B};
static const uint8_t S_METHODSEM[]  ={F_U2,IDX(6),CODED(G_HASSEMANTICS)};
static const uint8_t S_METHODIMPL[]={IDX(2),CODED(G_METHODDEFORR),CODED(G_METHODDEFORR)};
static const uint8_t S_MODULEREF[]  ={F_S};
static const uint8_t S_TYPESPEC[]   ={F_B};
static const uint8_t S_IMPLMAP[]    ={F_U2,CODED(G_MEMFWD),F_S,IDX(0x1A)};
static const uint8_t S_ASSEMBLY[]   ={F_U2,F_U2,F_U2,F_U2,F_U4,F_B,F_S,F_S};
static const uint8_t S_ASSEMBLYREF[]={F_U2,F_U2,F_U2,F_U2,F_U4,F_B,F_S,F_S,F_B};
static const uint8_t S_FILE[]       ={F_U4,F_S,F_B};
static const uint8_t S_EXPORTED[]   ={F_U4,F_S,F_B,IDX(2)};
static const uint8_t S_MANIFEST[]   ={F_U4,F_S,F_B,IDX(2)};
static const uint8_t S_NESTED[]     ={IDX(2),IDX(2)};
static const uint8_t S_GENPARAM[]   ={F_U2,CODED(G_TYPEDEFORREF),F_S,IDX(6)};
static const uint8_t S_METHODSPEC[]={CODED(G_METHODDEFORR),F_B};
static const uint8_t S_GENPC[]     ={IDX(2),CODED(G_TYPEDEFORREF)};

static const uint8_t *schemas[0x2D];
static bool schemas_ready=false;
static void schemas_init(void){
    if(schemas_ready) return;
    schemas[0x00]=S_MODULE;      schemas[0x01]=S_TYPEREF;   schemas[0x02]=S_TYPEDEF;
    schemas[0x03]=S_FIELDPTR;   schemas[0x04]=S_FIELD;     schemas[0x05]=S_METHODPTR;
    schemas[0x06]=S_METHODDEF;  schemas[0x07]=S_PARAMPTR;  schemas[0x08]=S_PARAM;
    schemas[0x09]=S_IFACEIMPL;  schemas[0x0A]=S_MEMBERREF;  schemas[0x0B]=S_CONSTANT;
    schemas[0x0C]=S_CUSTOMATTR;  schemas[0x0D]=S_FIELDMARSHAL; schemas[0x0E]=S_DECLSEC;
    schemas[0x0F]=S_CLASSLAYOUT;schemas[0x10]=S_FIELDLAYOUT;schemas[0x11]=S_STANDALONE;
    schemas[0x12]=S_EVENTMAP;   schemas[0x13]=S_EVENTPTR;  schemas[0x14]=S_EVENT;
    schemas[0x15]=S_PROMAP;    schemas[0x16]=S_PROPTR;    schemas[0x17]=S_PROPERTY;
    schemas[0x18]=S_METHODSEM; schemas[0x19]=S_METHODIMPL;schemas[0x1A]=S_MODULEREF;
    schemas[0x1B]=S_TYPESPEC;  schemas[0x1C]=S_IMPLMAP;
    schemas[0x20]=S_ASSEMBLY;  schemas[0x23]=S_ASSEMBLYREF;
    schemas[0x26]=S_FILE;      schemas[0x27]=S_EXPORTED;  schemas[0x28]=S_MANIFEST;
    schemas[0x29]=S_NESTED;    schemas[0x2A]=S_GENPARAM;  schemas[0x2B]=S_METHODSPEC;
    schemas[0x2C]=S_GENPC;
    schemas_ready=true;
}
static size_t idx_size(uint32_t rowcount){ return rowcount<0x10000?2:4; }
static size_t coded_size(int group, const uint32_t *rows){
    uint32_t maxr=0;
    for(int i=0;i<cg[group].n;i++){
        uint8_t tab=cg[group].tabs[i];
        if(rows[tab]>maxr) maxr=rows[tab];
    }
    return maxr < ((uint32_t)1<<(16-cg[group].tagbits)) ? 2 : 4;
}
static size_t row_size(const uint8_t *sc, const uint32_t *rows,
                       size_t ssz,size_t gsz,size_t bsz){
    size_t s=0;
    for(const uint8_t *f=sc;*f;f++){
        uint8_t b=*f;
        if(b==F_U1) s+=1;
        else if(b==F_U2) s+=2;
        else if(b==F_U4) s+=4;
        else if(b==F_S) s+=ssz;
        else if(b==F_G) s+=gsz;
        else if(b==F_B) s+=bsz;
        else if(b&0x40) s+=idx_size(rows[b&0x3F]);
        else if(b&0x80) s+=coded_size(b&0x7F,rows);
    }
    return s;
}

void pe_parse_dotnet(pe_obj *p){
    schemas_init();
    uint32_t clr_rva=p->dirs[14].rva;
    if(!clr_rva) return;
    size_t a=0;
    const unsigned char *cor=pe_rptr(p,clr_rva,72,&a);
    if(!cor||a<72) return;
    p->is_managed=true;
    uint32_t md_rva=rd32(cor+8);
    p->clr_flags=rd32(cor+16);
    p->entry_token=rd32(cor+20);
    if(!md_rva) return;
    const unsigned char *md=pe_rptr(p,md_rva,16+4,&a);
    if(!md||a<20||rd32(md)!=0x424A5342) return; /* "BSJB" */
    uint32_t verlen=rd32(md+16);
    const unsigned char *q=md+20+((verlen+3)&~3u);
    uint16_t nstreams=rd16(q+2);
    q+=4;
    const unsigned char *strh=NULL,*tilde=NULL; size_t strsz=0;
    for(uint16_t s=0;s<nstreams&&s<16;s++){
        if((size_t)(q-md)+8>a+16){ break; }
        uint32_t off=rd32(q); uint32_t ssz=rd32(q+4); q+=8;
        const char *nm=(const char*)q;
        size_t nl=strnlen(nm,32)+1; q+=(nl+3)&~(size_t)3;
        if(!strcmp(nm,"#Strings")){ strh=md+off; strsz=ssz; }
        else if(!strcmp(nm,"#~")){ tilde=md+off; }
    }
    if(!strh||!tilde) return;
    size_t tavail=0; const unsigned char *tend=pe_rptr(p,md_rva,0x7FFFFFFF,&tavail);
    (void)tend; (void)tavail;
    /* #~ header */
    uint8_t heapsizes=tilde[6];
    size_t ssz=(heapsizes&1)?4:2, gsz=(heapsizes&2)?4:2, bsz=(heapsizes&4)?4:2;
    uint64_t mask=((uint64_t)rd32(tilde+12)<<32)|rd32(tilde+8);
    static uint32_t rows[0x2D]; static uint64_t offs[0x2D];
    memset(rows,0,sizeof rows); memset(offs,0,sizeof offs);
    const unsigned char *rc=tilde+24;
    for(int i=0;i<0x2D;i++)
        if(mask&((uint64_t)1<<i)){ rows[i]=rd32(rc); rc+=4; }
    uint64_t cur=(uint64_t)(rc-tilde);
    for(int i=0;i<0x2D;i++){
        if(!(mask&((uint64_t)1<<i)||rows[i])) continue;
        if(!schemas[i]) continue; /* unknown table: stop collecting */
        offs[i]=cur;
        cur+=(uint64_t)rows[i]*row_size(schemas[i],rows,ssz,gsz,bsz);
    }
    /* ---- ModuleRef names (for P/Invoke dll resolution) ---- */
    char **modrefs=calloc(512,sizeof(char*)); size_t nmodref=0;
    if(rows[0x1A]&&offs[0x1A]){
        size_t rs=row_size(schemas[0x1A],rows,ssz,gsz,bsz);
        for(uint32_t r=0;r<rows[0x1A]&&r<512;r++){
            const unsigned char *row=tilde+offs[0x1A]+(uint64_t)r*rs;
            uint32_t si = ssz==4?rd32(row):rd16(row);
            if(si<strsz){ const char *nm=(const char*)strh+si;
                if(nm&&*nm) modrefs[nmodref++]=strdup(nm); }
        }
    }
    /* ---- AssemblyRef (0x23): Name is 1st string field (offset 8+bsz) ---- */
    if(rows[0x23]&&offs[0x23]){
        size_t rs=row_size(schemas[0x23],rows,ssz,gsz,bsz);
        size_t name_off=2+2+2+2+4+bsz; /* 4 u16 vers + u4 flags + blob */
        for(uint32_t r=0;r<rows[0x23]&&r<256;r++){
            const unsigned char *row=tilde+offs[0x23]+(uint64_t)r*rs;
            uint32_t si = ssz==4?rd32(row+name_off):rd16(row+name_off);
            if(si<strsz){ const char *nm=(const char*)strh+si;
                if(nm&&*nm){ p->asmrefs=realloc(p->asmrefs,(p->nasmref+1)*sizeof(char*));
                    p->asmrefs[p->nasmref++]=strdup(nm); } }
        }
    }
    /* ---- ImplMap (0x1C): P/Invoke entries ---- */
    if(rows[0x1C]&&offs[0x1C]){
        size_t rs=row_size(schemas[0x1C],rows,ssz,gsz,bsz);
        size_t off_fwd=2;
        size_t cfsz=coded_size(G_MEMFWD,rows);
        size_t off_name=off_fwd+cfsz;
        size_t off_scope=off_name+ssz;
        for(uint32_t r=0;r<rows[0x1C]&&r<1024;r++){
            const unsigned char *row=tilde+offs[0x1C]+(uint64_t)r*rs;
            uint32_t si = ssz==4?rd32(row+off_name):rd16(row+off_name);
            uint32_t mi = idx_size(rows[0x1A])==4?rd32(row+off_scope):rd16(row+off_scope);
            if(si>=0x100000) continue;
            if(si>=strsz) continue;
            const char *fn=(const char*)strh+si;
            const char *dll=(mi>=1&&mi<=nmodref)?modrefs[mi-1]:"";
            if(*fn&&*dll){
                char *buf=malloc(strlen(fn)+strlen(dll)+4);
                sprintf(buf,"%s!%s",dll,fn);
                p->pinvokes=realloc(p->pinvokes,(p->npinvoke+1)*sizeof(char*));
                p->pinvokes[p->npinvoke++]=buf;
            }
        }
    }
    for(size_t i=0;i<nmodref;i++) free(modrefs[i]);
    free(modrefs);
}
