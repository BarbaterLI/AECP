/* indicators.c — imphash + static indicator engine (AECP-<域>-<序号>) */
#include "pe.h"
#include "disasm.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

void pe_calc_imphash(pe_obj *p){
    sbuf b; sb_init(&b);
    for(size_t i=0;i<p->nimp;i++){
        char *dll=strdup(p->imports[i].dll);
        for(char *c=dll;*c;c++) *c=(char)tolower((unsigned char)*c);
        /* strip extension */
        char *dot=strrchr(dll,'.'); if(dot) *dot=0;
        for(size_t j=0;j<p->imports[i].nf;j++){
            char *fn=p->imports[i].fns[j].name;
            if(!fn) continue;
            char *lf=strdup(fn);
            for(char *c=lf;*c;c++) *c=(char)tolower((unsigned char)*c);
            sb_printf(&b,"%s.%s,",dll,lf);
            free(lf);
        }
        free(dll);
    }
    md5_hex((const unsigned char*)(b.s?b.s:""),b.len,(char*)p->imphash);
    sb_free(&b);
}

typedef struct { const char *id; int sev; const char *zh, *en; } ind;

/* public: build list of indicators; returns count */
int pe_indicators(const pe_obj *p, void (*emit)(const char *id,int sev,
                    const char *zh,const char *en, void *ctx), void *ctx){
    ind list[64]; int n=0;
    #define ADD(ID,SEV,ZH,EN) do{ if(n<64){ list[n++]=(ind){ID,SEV,ZH,EN}; } }while(0)
    /* LAYOUT */
    if(p->nsec>1){
        const pe_section *last=&p->secs[p->nsec-1];
        if(p->ep_rva>=last->vaddr&&p->ep_rva<last->vaddr+(last->vsize?last->vsize:1))
            ADD("AECP-LAYOUT-001",3,"入口点位于最后一个节(壳形态)","entry point in last section (packer shape)");
    }
    if(p->ep_rva){
        bool in_text=false;
        for(int i=0;i<p->nsec;i++){
            const pe_section *s=&p->secs[i];
            if(p->ep_rva>=s->vaddr&&p->ep_rva<s->vaddr+(s->vsize?s->vsize:1))
                if(strncmp(s->name,".text",5)==0) in_text=true;
        }
        if(!in_text)
            ADD("AECP-LAYOUT-002",2,"入口点不在 .text 节","entry point outside .text section");
    }
    /* SEC */
    for(int i=0;i<p->nsec;i++){
        const pe_section *s=&p->secs[i];
        if(pe_sec_exec(s)&&pe_sec_write(s))
            ADD("AECP-SEC-001",3,"存在可写+可执行节(自修改代码)","RWX section (self-modifying code)");
        if(s->rsize==0&&s->vsize&&s->vsize>=0x1000)
            ADD("AECP-SEC-002",3,"节 rawsize=0 而 vsize 页对齐(壳 stub)","section rawsize=0 with page-sized vsize (unpacker stub)");
        if(s->rsize>=0x1000&&s->entropy>7.4)
            ADD("AECP-SEC-003",3,"节熵>7.4(压缩/加密数据)","section entropy>7.4 (compressed/encrypted)");
    }
    /* IMPORT */
    for(size_t i=0;i<p->nimp;i++){
        bool any_name=false;
        for(size_t j=0;j<p->imports[i].nf;j++)
            if(p->imports[i].fns[j].name) any_name=true;
        if(!any_name&&p->imports[i].nf)
            ADD("AECP-IMPORT-001",2,"仅按序号导入(规避静态解析)","ordinal-only imports (hides imports)");
    }
    size_t total=0;
    for(size_t i=0;i<p->nimp;i++) total+=p->imports[i].nf;
    if(total&&total<=7) ADD("AECP-IMPORT-002",3,"导入表精简(壳特征)","reduced import set (packed binary)");
    /* TLS */
    if(p->ntls) ADD("AECP-TLS-001",2,"存在 TLS 回调(入口点前执行)","TLS callbacks present (pre-OEP execution)");
    /* DBG */
    if(p->pdb_path){
        ADD("AECP-DBG-001",1,"包含 PDB 路径(构建环境泄露)","PDB path present (build env leak)");
        if(strstr(p->pdb_path,"\\Users\\")||strstr(p->pdb_path,"\\Desktop\\")
            ||strstr(p->pdb_path,"\\Temp\\")||strstr(p->pdb_path,"D:\\"))
            ADD("AECP-DBG-002",1,"PDB 路径含用户目录","PDB path contains user directories");
    }
    /* RICH */
    if(p->nrich&&!p->rich_valid)
        ADD("AECP-LAYOUT-003",2,"Rich header 校验失败(头部被改写/重打包)","Rich header checksum mismatch (repacked)");
    /* DOTNET */
    if(p->is_managed) ADD("AECP-DOTNET-001",0,"托管 .NET 程序","managed .NET assembly");
    /* STR */
    int sus=0;
    for(size_t i=0;i<p->nstr;i++) if(p->strings[i].cls==5) sus++;
    if(sus>3) ADD("AECP-STR-001",2,"含可疑 API/命令字符串集合","suspicious API/command string cluster");
    /* PACK */
    if(p->packer_score>=2)
        ADD("AECP-PACK-001",3,"加壳/混淆特征命中(多项)","packer/obfuscation evidence (multiple hits)");
    else if(p->packer_score==1)
        ADD("AECP-PACK-002",1,"单一壳特征命中","single packer heuristic hit");
    /* OVERLAY */
    if(p->overlay_size>0x10000)
        ADD("AECP-LAYOUT-004",2,"存在较大 overlay(附加数据)","large overlay present (appended data)");
    /* ---- v1.1 A-group: defense posture / timestamps / checksum / stub ---- */
    {
        pe_defense_t df;
        if(pe_defense(p,&df)){
            if(!df.dep)  ADD("AECP-DEF-001",2,"DEP 未启用","DEP/NX disabled");
            if(!df.aslr) ADD("AECP-DEF-002",1,"ASLR 未启用","ASLR disabled");
            if(!df.cfg)  ADD("AECP-DEF-003",1,"CFG(控制流防护)未启用","Control Flow Guard disabled");
            if(df.wx_sections) ADD("AECP-SEC-004",3,"存在 W+X 节(无 DEP 效益)","writable+executable section (W^X violation)");
        }
        pe_ts_t ts;
        pe_timestamps(p,&ts);
        if(ts.coff_zero)   ADD("AECP-TS-001",1,"COFF 时间戳为零(复现构建/规避取证)","zeroed COFF timestamp");
        else if(ts.coff_future) ADD("AECP-TS-002",2,"COFF 时间戳在未来(伪造/时钟异常)","future-dated COFF timestamp");
        else if(ts.coff_dosepoch) ADD("AECP-TS-003",1,"COFF 时间戳早于 1995(可疑)","COFF timestamp predates 1995");
        if(ts.conflict&&ts.dbg>1000000000ULL&&ts.coff>1000000000ULL) ADD("AECP-TS-004",2,"COFF 与调试目录时间戳矛盾(>4年差)","COFF vs debug timestamp conflict");
        if(!pe_checksum_valid(p)&&p->timestamp)
            ADD("AECP-CHK-001",1,"PE 校验和无效(非零但不匹配)","PE checksum mismatch");
        if(!pe_dos_stub_std(p))
            ADD("AECP-DOS-001",2,"DOS stub 消息非标准(自定义 stub/混淆器痕迹)","non-standard DOS stub message");
    }
    /* deprecated imports (bounded: first 6) */
    {
        pe_depr_t deps[32];
        size_t nd=pe_deprecated_imports(p,deps,32);
        if(nd) ADD("AECP-IMP-001",1,"含弃用/风险 API 导入(列表见报告)","deprecated/risky API imports present");
        for(size_t i=0;i<nd&&i<32;i++){ free(deps[i].dll); free(deps[i].fn); }
    }
    /* Rich cross-validation */
    {
        pe_richchk_t rc;
        if(pe_rich_crosscheck(p,&rc)){
            if(rc.dup_prodid)        ADD("AECP-RICH-001",1,"Rich 重复 prodid(手工拼头痕迹)","duplicate Rich prodid");
            if(rc.rich_import_mismatch) ADD("AECP-RICH-002",2,"有导入但 Rich 计数为零(头被改写)","imports present but zero Rich counts");
        }
    }
    /* v1.3: disasm-based indicators */
    {
        dis_result *dr=pe_disasm_entry(p,24);
        if(dr){
            if(dr->stack_strings)
                ADD("AECP-DIS-001",3,"入口区栈字符串构造(混淆器/注入器特征)","stack-string construction at entry");
            if(dr->api_hashing)
                ADD("AECP-DIS-002",2,"入口区 API 哈希解析循环(动态 API 调用)","API-hashing resolution loop at entry");
            dis_result_free(dr);
        }
    }
    /* defense posture positive info items */
    {
        pe_defense_t df;
        if(pe_defense(p,&df)){
            if(df.dep&&df.aslr&&df.cfg) ADD("AECP-DEF-010",0,"防御基线齐备(DEP+ASLR+CFG)","defense baseline present (DEP+ASLR+CFG)");
        }
    }
    (void)0;
    for(int i=0;i<n;i++) emit(list[i].id,list[i].sev,list[i].zh,list[i].en,ctx);
    return n;
}
