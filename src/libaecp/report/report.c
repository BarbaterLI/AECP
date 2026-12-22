/* report.c — JSON report assembly (schema aecp-report/1) */
#include "report.h"
#include "../pe/disasm.h"
#include "../rules/rules.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

const char *report_sev_name(int s){
    static const char *n[4]={"info","low","medium","high"};
    return n[s<0||s>3?0:s];
}
static void emit_ind(const char *id,int sev,const char *zh,const char *en,void *ctx){
    jw *j=ctx;
    jw_obj_begin(j);
    jw_key(j,"id");  jw_str(j,id);
    jw_key(j,"severity"); jw_str(j,report_sev_name(sev));
    jw_key(j,"desc_zh"); jw_str(j,zh);
    jw_key(j,"desc_en"); jw_str(j,en);
    jw_obj_end(j);
}
static void emit_rule(const aecp_rule *r,void *ctx);
static void emit_sig(const char *name,int sev,void *ctx){
    jw *j=ctx;
    jw_obj_begin(j);
    jw_key(j,"name"); jw_str(j,name);
    jw_key(j,"severity"); jw_str(j,report_sev_name(sev));
    jw_obj_end(j);
}
struct hitsref { const aecp_rule *h[64]; int n; };
static void collect_rule_ref(const aecp_rule *r,void *ctx){
    struct hitsref *hr=ctx;
    if(hr->n<64) hr->h[hr->n++]=r;
}
static void emit_rule(const aecp_rule *r,void *ctx){
    jw *j=ctx;
    jw_obj_begin(j);
    jw_key(j,"id"); jw_str(j,r->id);
    jw_key(j,"severity"); jw_str(j,report_sev_name(r->sev));
    jw_key(j,"desc_zh"); jw_str(j,r->zh);
    jw_key(j,"desc_en"); jw_str(j,r->en);
    jw_obj_end(j);
}
static void count_sev(const char *id,int sev,const char *zh,const char *en,void *ctx){
    (void)id;(void)zh;(void)en;
    int *c=ctx; if(sev>=0&&sev<4) c[sev]++;
}
static void count_rule(const aecp_rule *r,void *ctx){
    int *c=ctx; if(r->sev>=0&&r->sev<4) c[r->sev]++;
}
int report_risk_score(const report_ctx *rc){
    int c[4]={0,0,0,0};
    pe_indicators(rc->pe,count_sev,c);
    rules_scan(rc->pe,count_rule,c);
    int score = c[0]*0 + c[1]*2 + c[2]*8 + c[3]*18;
    if(rc->pe->packer_score>=3) score+=10;
    if(score>100) score=100;
    return score;
}

void report_json(const report_ctx *rc, sbuf *out){
    const pe_obj *p=rc->pe;
    jw j; jw_init(&j,out);
    jw_obj_begin(&j);    jw_key(&j,"schema"); jw_str(&j,"aecp-report/1");
    /* file */
    jw_key(&j,"file"); jw_obj_begin(&j);
    jw_key(&j,"path"); jw_str(&j,p->path);
    jw_key(&j,"size"); jw_int(&j,(long long)p->size);
    jw_key(&j,"md5"); jw_str(&j,p->md5);
    jw_key(&j,"sha256"); jw_str(&j,p->sha256);
    jw_key(&j,"imphash"); jw_str(&j,p->imphash);
    if(p->tlsh_hash[0]){ jw_key(&j,"tlsh"); jw_str(&j,p->tlsh_hash); }
    jw_obj_end(&j);    /* pe (authoritative) */
    jw_key(&j,"pe"); jw_obj_begin(&j);    jw_key(&j,"machine"); jw_str(&j,pe_machine_name(p->machine));
    jw_key(&j,"bitness"); jw_str(&j,p->plus?"64":"32");
    jw_key(&j,"subsystem"); jw_str(&j,pe_subsys_name(p->subsys));
    jw_key(&j,"timestamp"); jw_int(&j,p->timestamp);
    jw_key(&j,"entry_rva"); jw_int(&j,p->ep_rva);
    jw_key(&j,"dllchars"); jw_int(&j,p->dllchars);
    jw_key(&j,"image_base"); jw_int(&j,(long long)p->image_base64);
    jw_key(&j,"managed"); jw_bool(&j,p->is_managed);
    if(p->is_managed){
        jw_key(&j,"clr_flags"); jw_int(&j,p->clr_flags);
        jw_key(&j,"entry_token"); jw_int(&j,p->entry_token);
        jw_key(&j,"assembly_refs"); jw_arr_begin(&j);
        for(size_t i=0;i<p->nasmref;i++) jw_str(&j,p->asmrefs[i]);
        jw_arr_end(&j);
        jw_key(&j,"pinvokes"); jw_arr_begin(&j);
        for(size_t i=0;i<p->npinvoke;i++) jw_str(&j,p->pinvokes[i]);
        jw_arr_end(&j);
    }    jw_key(&j,"sections"); jw_arr_begin(&j);
    for(int i=0;i<p->nsec;i++){
        const pe_section *s=&p->secs[i];
        jw_obj_begin(&j);
        jw_key(&j,"name"); jw_str(&j,s->name);
        jw_key(&j,"vaddr"); jw_int(&j,s->vaddr);
        jw_key(&j,"vsize"); jw_int(&j,s->vsize);
        jw_key(&j,"rsize"); jw_int(&j,s->rsize);
        jw_key(&j,"entropy"); jw_dbl(&j,s->entropy);
        jw_key(&j,"flags"); jw_int(&j,s->chars);
        jw_key(&j,"rwx"); jw_bool(&j,pe_sec_exec(s)&&pe_sec_write(s));
        jw_obj_end(&j);
    }
    jw_arr_end(&j);
    /* imports nested in pe (authoritative source) */    jw_key(&j,"imports"); jw_arr_begin(&j);
    for(size_t i=0;i<p->nimp;i++){
        jw_obj_begin(&j);
        jw_key(&j,"dll"); jw_str(&j,p->imports[i].dll);
        jw_key(&j,"delayed"); jw_bool(&j,p->imports[i].delayed);
        jw_key(&j,"functions"); jw_arr_begin(&j);
        for(size_t k=0;k<p->imports[i].nf;k++){
            if(p->imports[i].fns[k].name) jw_str(&j,p->imports[i].fns[k].name);
            else { char o[32]; snprintf(o,sizeof o,"#%u",p->imports[i].fns[k].ord); jw_str(&j,o); }
        }
        jw_arr_end(&j);
        jw_obj_end(&j);
    }
    jw_arr_end(&j);
    jw_key(&j,"exports_count"); jw_int(&j,(long long)p->nexp);
    jw_key(&j,"forwarders"); jw_arr_begin(&j);
    for(size_t i=0;i<p->nexp;i++)
        if(p->exports[i].forwarder) jw_str(&j,p->exports[i].forwarder);
    jw_arr_end(&j);
    jw_key(&j,"tls_callbacks"); jw_int(&j,(long long)p->ntls);
    jw_key(&j,"pdb_path"); jw_str(&j,p->pdb_path);
    jw_key(&j,"rich_valid"); jw_bool(&j,p->rich_valid);
    jw_key(&j,"rich_tools"); jw_arr_begin(&j);
    for(size_t i=0;i<p->nrich;i++)
        jw_int(&j,(int64_t)(((uint32_t)p->rich[i].prod<<16)|p->rich[i].build));
    jw_arr_end(&j);
    jw_key(&j,"overlay_size"); jw_int(&j,(long long)p->overlay_size);
    jw_key(&j,"manifest_uac"); jw_str(&j,p->manifest_uac);
    jw_key(&j,"product"); jw_str(&j,p->product);
    jw_key(&j,"file_version"); jw_str(&j,p->fileversion);
    jw_key(&j,"file_entropy"); jw_dbl(&j,p->file_entropy);
    /* v1.1: granular hashes (pev pehash style) */
    jw_key(&j,"hashes_granular"); jw_obj_begin(&j);
    {
        /* headers hash: [0, e_lfanew+24+optsz) */
        size_t hlen=(size_t)p->e_lfanew+24+0xF0;
        if(hlen<p->size){
            char h[65]; sha256_hex(p->data,hlen,h);
            jw_key(&j,"headers_sha256"); jw_str(&j,h);
        }
        /* no-overlay hash: [0, size-overlay) */
        if(p->overlay_size){
            char h[65]; sha256_hex(p->data,p->size-(size_t)p->overlay_size,h);
            jw_key(&j,"no_overlay_sha256"); jw_str(&j,h);
        }    jw_key(&j,"sections"); jw_arr_begin(&j);
        for(int i=0;i<p->nsec;i++){
            const pe_section *sc=&p->secs[i];
            if(sc->raddr>=p->size||!sc->rsize) continue;
            size_t n=sc->raddr+sc->rsize>p->size?p->size-sc->raddr:sc->rsize;
            char h[65]; sha256_hex(p->data+sc->raddr,n,h);
            jw_obj_begin(&j);
            jw_key(&j,"name"); jw_str(&j,sc->name);
            jw_key(&j,"sha256"); jw_str(&j,h);
            jw_obj_end(&j);
        }
        jw_arr_end(&j);
    }
    jw_obj_end(&j);
    /* v1.1: defense posture + timestamps + rich decode */
    {
        pe_defense_t df;
        if(pe_defense(p,&df)){
            jw_key(&j,"defense"); jw_obj_begin(&j);
            jw_key(&j,"dep");  jw_bool(&j,df.dep);
            jw_key(&j,"aslr"); jw_bool(&j,df.aslr);
            jw_key(&j,"cfg");  jw_bool(&j,df.cfg);
            jw_key(&j,"ci");   jw_bool(&j,df.ci);
            jw_obj_end(&j);
        }
        pe_ts_t ts;
        pe_timestamps(p,&ts);
        jw_key(&j,"timestamps"); jw_obj_begin(&j);
        jw_key(&j,"coff"); jw_int(&j,ts.coff);
        jw_key(&j,"coff_zero"); jw_bool(&j,ts.coff_zero);
        jw_key(&j,"coff_future"); jw_bool(&j,ts.coff_future);
        jw_key(&j,"debug"); jw_int(&j,ts.dbg);
        jw_obj_end(&j);
        if(p->nrich){
            jw_key(&j,"rich_tools_decoded"); jw_arr_begin(&j);
            for(size_t i=0;i<p->nrich;i++){
                const char *nm=pe_rich_tool_name(p->rich[i].prod,p->rich[i].build);
                jw_obj_begin(&j);
                jw_key(&j,"prod"); jw_int(&j,p->rich[i].prod);
                jw_key(&j,"tool"); jw_str(&j,nm?nm:"unknown");
                jw_key(&j,"count"); jw_int(&j,p->rich[i].count);
                jw_obj_end(&j);
            }
            jw_arr_end(&j);
        }
    }
    jw_key(&j,"packer"); jw_obj_begin(&j);
    jw_key(&j,"names"); jw_arr_begin(&j);
    for(int i=0;i<p->packer_score&&i<8;i++) if(p->packer_names[i]) jw_str(&j,p->packer_names[i]);
    jw_arr_end(&j);
    jw_key(&j,"score"); jw_int(&j,p->packer_score);
    jw_obj_end(&j);    jw_key(&j,"strings"); jw_arr_begin(&j);
    size_t lim=p->nstr<400?p->nstr:400;
    for(size_t i=0;i<lim;i++){
        const pe_string *s=&p->strings[i];
        if(s->cls==0&&i%8) continue; /* thin out plain strings 7/8 */
        jw_obj_begin(&j);
        jw_key(&j,"s");
        if(rc->redact&&s->cls==6){ char *m=redact_mask(s->s); jw_str(&j,m?m:s->s); free(m); }
        else jw_str(&j,s->s);
        jw_key(&j,"cls"); jw_int(&j,s->cls);
        jw_key(&j,"wide"); jw_bool(&j,s->wide);
        jw_obj_end(&j);
    }
    jw_arr_end(&j);
    /* v1.3: entry disassembly + call targets + stack-string pattern */
    {
        dis_result *dr=pe_disasm_entry(p,24);
        if(dr){
            jw_key(&j,"entry_disasm"); jw_arr_begin(&j);
            for(size_t i=0;i<dr->n&&i<16;i++){
                jw_obj_begin(&j);
                jw_key(&j,"addr"); jw_int(&j,(long long)dr->insns[i].addr);
                jw_key(&j,"text"); jw_str(&j,dr->insns[i].text);
                jw_obj_end(&j);
            }
            jw_arr_end(&j);
            if(dr->n_call_targets){
                jw_key(&j,"entry_calls"); jw_arr_begin(&j);
                for(size_t i=0;i<dr->n_call_targets&&i<16;i++) jw_str(&j,dr->call_targets[i]);
                jw_arr_end(&j);
            }
            if(dr->stack_strings||dr->api_hashing){
                jw_key(&j,"disasm_flags"); jw_obj_begin(&j);
                jw_key(&j,"stack_string_writes"); jw_int(&j,(long long)dr->stack_strings);
                jw_key(&j,"api_hashing_pattern"); jw_bool(&j,dr->api_hashing);
                jw_obj_end(&j);
            }
            dis_result_free(dr);
        }
    }

    jw_obj_end(&j); /* end pe */    /* dlls (dependency inference) */
    if(rc->dg){
        jw_key(&j,"dlls"); jw_arr_begin(&j);
        for(size_t i=0;i<rc->dg->n;i++){
            const dep_node *d=&rc->dg->nodes[i];
            jw_obj_begin(&j);
            jw_key(&j,"name"); jw_str(&j,d->name);
            jw_key(&j,"resolved"); jw_str(&j,d->resolved);
            jw_key(&j,"confidence"); jw_dbl(&j,d->confidence);
            jw_key(&j,"hijackable"); jw_bool(&j,d->hijackable);
            jw_key(&j,"missing"); jw_bool(&j,d->missing);
            jw_key(&j,"known"); jw_bool(&j,d->known);
            jw_key(&j,"note"); jw_str(&j,d->note);
            jw_obj_end(&j);
        }
        jw_arr_end(&j);
    }    /* signature (windows live data) */
    jw_key(&j,"signature"); jw_obj_begin(&j);
    jw_key(&j,"state");
    switch(rc->sig.sig_state){
    case 1: jw_str(&j,"valid"); break;
    case 2: jw_str(&j,"tampered"); break;
    case 3: jw_str(&j,"catalog-signed (unverified)"); break;
    case -1: jw_str(&j,"unknown"); break;
    default: jw_str(&j,"unsigned"); break;
    }
    jw_key(&j,"signer"); jw_str(&j,rc->sig.signer);
    jw_key(&j,"timestamp"); jw_str(&j,rc->sig.ts);
    jw_obj_end(&j);
    /* indicators */    jw_key(&j,"indicators"); jw_arr_begin(&j);
    pe_indicators(p,emit_ind,&j);
    jw_arr_end(&j);
    /* rules */
    jw_key(&j,"rules"); jw_arr_begin(&j);
    rules_scan(p,emit_rule,&j);
    jw_arr_end(&j);
    /* capa-style ATT&CK mapping (inline technique ids aggregated + names) */
    {
        jw_key(&j,"attck"); jw_arr_begin(&j);
        struct hitsref hr={0};
        rules_scan(p,collect_rule_ref,&hr);
        const aecp_rule *const *hits=hr.h; int nh=hr.n;
        for(int i=0;i<nh;i++){
            if(!hits[i]->attck) continue;
            bool seen=false;
            for(int k=0;k<i;k++)
                if(hits[k]->attck&&!strcmp(hits[k]->attck,hits[i]->attck)) seen=true;
            if(seen) continue;
            jw_obj_begin(&j);
            jw_key(&j,"id"); jw_str(&j,hits[i]->attck);
            jw_key(&j,"name"); jw_str(&j,attck_name(hits[i]->attck));
            jw_key(&j,"rules"); jw_arr_begin(&j);
            for(int k=0;k<nh;k++)
                if(hits[k]->attck&&!strcmp(hits[k]->attck,hits[i]->attck)) jw_str(&j,hits[k]->id);
            jw_arr_end(&j);
            jw_obj_end(&j);
        }
        jw_arr_end(&j);
        /* namespace summary */
        jw_key(&j,"namespaces"); jw_arr_begin(&j);
        for(int i=0;i<nh;i++){
            if(!hits[i]->ns) continue;
            bool seen=false;
            for(int k=0;k<i;k++) if(hits[k]->ns&&!strcmp(hits[k]->ns,hits[i]->ns)) seen=true;
            if(seen) continue;
            jw_obj_begin(&j);
            jw_key(&j,"ns"); jw_str(&j,hits[i]->ns);
            jw_key(&j,"rules"); jw_arr_begin(&j);
            for(int k=0;k<nh;k++) if(hits[k]->ns&&!strcmp(hits[k]->ns,hits[i]->ns)) jw_str(&j,hits[k]->id);
            jw_arr_end(&j);
            jw_obj_end(&j);
        }
        jw_arr_end(&j);
    }
    /* byte signatures (DIE-style) */
    jw_key(&j,"signatures"); jw_arr_begin(&j);
    sigs_scan(p,emit_sig,&j);
    jw_arr_end(&j);
    /* errors */
    jw_key(&j,"errors"); jw_arr_begin(&j);
    for(int i=0;i<p->nerr;i++) jw_str(&j,p->err[i]);
    jw_arr_end(&j);
    jw_obj_end(&j);
}
