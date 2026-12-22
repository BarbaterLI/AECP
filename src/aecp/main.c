/* main.c — aecp CLI: check / depend / monitor / attach / serve / batch */
#include "../aecp.h"
#include "../libaecp/util/util.h"
#include "../libaecp/pe/pe.h"
#include "../libaecp/depend/depend.h"
#include "../libaecp/rules/rules.h"
#include "../libaecp/report/report.h"
#include "../libaecp/pe/disasm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(void){
    printf(
"AECP v%s — analyze exe called-files & program-behavior (defensive analyzer)\n"
"usage: aecp <command> [args]\n"
"  check <file> [--json out.json] [--html out.html] [--full-strings]\n"
"  depend <file> [--dot]\n"
"  batch <file...> [--jsonl out.jsonl]\n"
  "  cluster <file...>                        (family grouping: TLSH+imphash+imports)\n"
"  monitor|watch <file> [args...] [--web]     (Windows; --web = live WebUI)\n"
"  attach <pid>                                (Windows only)\n"
"  serve [--port 17731]                        (Windows only; WebUI)\n"
"  version\n"
"安全边界：AECP 是分析器不是沙箱；伴随运行=真实执行，未知样本请在隔离环境运行。\n",
    AECP_VERSION);
}

static int do_check(const char *path, const char *json_out, const char *html_out, bool redact); /* fwd */
static int do_check(const char *path, const char *json_out, const char *html_out, bool redact){
    pe_obj *p=pe_load(path);
    if(!p){ fprintf(stderr,"cannot read %s\n",path); return 2; }
    if(p->nerr&&!p->secs){ fprintf(stderr,"not a PE: %s\n",p->err[0]); pe_free(p); return 2; }
    pe_parse_all(p);
    dep_ctx *c=dep_ctx_new(path);
    dep_graph *dg=dep_build(p,c,3);
    report_ctx rc={p,dg,{NULL,NULL,-1},redact};
    sbuf out; sb_init(&out);
    report_json(&rc,&out);
    if(json_out) fs_write_file(json_out,out.s,out.len);
    else fwrite(out.s,1,out.len,stdout), putchar('\n');
    if(html_out){
        sbuf h; sb_init(&h);
        report_html(&rc,&h);
        const char *pv[1]={path};
        report_scatter_embed(pv,1,&h);
        fs_write_file(html_out,h.s,h.len);
        fprintf(stderr,"html report: %s\n",html_out);
        sb_free(&h);
    }
    fprintf(stderr,"risk score: %d/100\n",report_risk_score(&rc));
    /* v1.3: entry disassembly summary */
    {
        dis_result *dr=pe_disasm_entry(p,24);
        if(dr){
            fprintf(stderr,"entry disasm (%zu insns):\n",dr->n);
            for(size_t i=0;i<dr->n&&i<12;i++)
                fprintf(stderr,"  %016llx  %s\n",(unsigned long long)dr->insns[i].addr,dr->insns[i].text);
            if(dr->n_call_targets){
                fprintf(stderr,"  calls:");
                for(size_t i=0;i<dr->n_call_targets&&i<8;i++)
                    fprintf(stderr," %s",dr->call_targets[i]);
                fprintf(stderr,"\n");
            }
            if(dr->stack_strings) fprintf(stderr,"  stack-string pattern: %zu write(s)\n",dr->stack_strings);
            dis_result_free(dr);
        }
    }
    {
        extern int aecp_hist_append(const char*,const char*,const char*,const char*,const char*,int,const char*);
        aecp_hist_append(path,p->sha256,p->md5,p->imphash,p->tlsh_hash,
            report_risk_score(&rc),"");
    }
    /* v1.1 human summary: defense + timestamps + rich tools */
    {
        pe_defense_t df; pe_defense(p,&df);
        fprintf(stderr,"defense: DEP=%s ASLR=%s CFG=%s%s\n",
            df.dep?"on":"OFF",df.aslr?"on":"OFF",df.cfg?"on":"OFF",
            df.wx_sections?"  [W+X sections!]":"");
        pe_ts_t ts; pe_timestamps(p,&ts);
        if(ts.coff) fprintf(stderr,"timestamp: coff=%u%s%s\n",ts.coff,
            ts.coff_future?" (FUTURE-DATED!)":"", ts.coff_zero?" (zero)":"");
        if(p->nrich&&p->rich_valid){
            fprintf(stderr,"rich: valid, %zu tools:",p->nrich);
            for(size_t i=0;i<p->nrich&&i<5;i++){
                const char *nm=pe_rich_tool_name(p->rich[i].prod,p->rich[i].build);
                fprintf(stderr," %s",nm?nm:"?");
            }
            fprintf(stderr,"\n");
        }
        if(p->nrich&&!p->rich_valid)
            fprintf(stderr,"rich: INVALID CHECKSUM (repacked/tampered)\n");
    }
    sb_free(&out);
    dep_graph_free(dg); dep_ctx_free(c); pe_free(p);
    return 0;
}

int aecp_do_check_to(const char *path){
    return do_check(path,"report.json","report.html",true);
}
static int do_depend(const char *path, bool dot){
    pe_obj *p=pe_load(path);
    if(!p||!p->secs){ fprintf(stderr,"not a PE: %s\n",path); pe_free(p); return 2; }
    pe_parse_all(p);
    dep_ctx *c=dep_ctx_new(path);
    dep_graph *dg=dep_build(p,c,3);
    if(dot){
        sbuf d; sb_init(&d);
        dep_graph_dot(dg,&d);
        fwrite(d.s,1,d.len,stdout);
        sb_free(&d);
    } else {
        printf("called files of %s (static inference):\n",path);
        for(size_t i=0;i<dg->n;i++){
            const dep_node *n=&dg->nodes[i];
            printf("  %-24s %-40s conf=%.2f%s%s\n",n->name,
                n->resolved?n->resolved:"(not found)",n->confidence,
                n->hijackable?"  [HIJACK RISK-heuristic]":"",
                n->missing?"  [missing]":"");
        }
    }
    dep_graph_free(dg); dep_ctx_free(c); pe_free(p);
    return 0;
}

int main(int argc, char **argv){
    if(argc<2){ usage(); return 1; }
    const char *cmd=argv[1];
    if(!strcmp(cmd,"version")){ printf("aecp %s\n",AECP_VERSION); return 0; }
    if(!strcmp(cmd,"check")){
        if(argc<3){ usage(); return 1; }
        const char *jo=NULL,*ho=NULL; bool full=false;
        for(int i=3;i<argc;i++){
            if(!strcmp(argv[i],"--json")&&i+1<argc) jo=argv[++i];
            else if(!strcmp(argv[i],"--html")&&i+1<argc) ho=argv[++i];
            else if(!strcmp(argv[i],"--full-strings")) full=true;
        }
        return do_check(argv[2],jo,ho,!full);
    }
    if(!strcmp(cmd,"depend")){
        bool dot=false;
        for(int i=3;i<argc;i++) if(!strcmp(argv[i],"--dot")) dot=true;
        return do_depend(argv[2],dot);
    }
    if(!strcmp(cmd,"batch")){
        const char *jl=NULL;
        for(int i=3;i<argc;i++) if(!strcmp(argv[i],"--jsonl")&&i+1<argc) jl=argv[++i];
        sbuf all; sb_init(&all);
        for(int i=2;i<argc&&strcmp(argv[i],"--jsonl");i++){
            pe_obj *p=pe_load(argv[i]);
            if(!p||!p->secs){ sb_printf(&all,"{\"file\":\"%s\",\"error\":\"not a PE\"}\n",argv[i]); pe_free(p); continue; }
            pe_parse_all(p);
            dep_ctx *c=dep_ctx_new(argv[i]);
            dep_graph *dg=dep_build(p,c,3);
            report_ctx rc={p,dg,{NULL,NULL,-1},true};
            sbuf one; sb_init(&one);
            report_json(&rc,&one);
            sb_putn(&all,one.s,one.len); sb_putc(&all,'\n');
            sb_free(&one);
            dep_graph_free(dg); dep_ctx_free(c); pe_free(p);
        }
        if(jl) fs_write_file(jl,all.s,all.len);
        else fwrite(all.s,1,all.len,stdout);
        sb_free(&all);
        /* batch scatter html */
        const char **paths=malloc((size_t)argc*sizeof(char*));
        size_t np=0;
        for(int i=2;i<argc&&strcmp(argv[i],"--jsonl");i++) paths[np++]=argv[i];
        sbuf sh; sb_init(&sh);
        sb_puts(&sh,"<!doctype html><meta charset=utf-8><title>AECP scatter</title>"
            "<body style='background:#111418'>");
        report_scatter_embed(paths,np,&sh);
        fs_write_file("scatter.html",sh.s,sh.len);
        fprintf(stderr,"scatter: scatter.html (%zu files)\n",np);
        sb_free(&sh); free(paths);
        return 0;
    }
    if(!strcmp(cmd,"history")){
        extern int aecp_do_history(int argc, char **argv);
        return aecp_do_history(argc-1,argv+1);
    }
    if(!strcmp(cmd,"cluster")){
        extern int aecp_do_cluster(int argc, char **argv);
        return aecp_do_cluster(argc-1,argv+1);
    }
    if(!strcmp(cmd,"diff")){
        if(argc<4){ fprintf(stderr,"usage: aecp diff <dump1.aecp> <dump2.aecp>\n"); return 1; }
        extern int aecp_do_diff(const char *a,const char *b);
        return aecp_do_diff(argv[2],argv[3]);
    }
    #ifdef _WIN32
    extern int aecp_monitor_main(int argc, char **argv);
    extern int aecp_serve_main(int argc, char **argv);
    if(!strcmp(cmd,"monitor")||!strcmp(cmd,"watch")) return aecp_monitor_main(argc-2,argv+2);
    if(!strcmp(cmd,"attach")){
        if(argc<3){ fprintf(stderr,"usage: aecp attach <pid> [--web]\n"); return 1; }
        char *a[3]; a[0]=(char*)"attach"; a[1]=argv[2]; a[2]=NULL;
        return aecp_monitor_main(2,a);
    }
    if(!strcmp(cmd,"serve"))   return aecp_serve_main(argc-2,argv+2);
    #else
    if(!strcmp(cmd,"monitor")||!strcmp(cmd,"attach")||!strcmp(cmd,"serve")){
        fprintf(stderr,"'%s' is only available on Windows (ETW/launcher require Win32).\n",cmd);
        return 3;
    }
    #endif
    usage();
    return 1;
}
