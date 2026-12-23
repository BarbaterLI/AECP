/* monitor_cli.c — `aecp monitor` / `aecp attach` command (Windows) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "../libaecp/dyn/dyn.h"
#include "../libaecp/dyn/dyn_internal.h"
#include "../libaecp/util/bdna.h"
#include "../libaecp/dyn/dyn.h"
#include "../libaecp/web/web.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int aecp_monitor_main(int argc, char **argv){
    if(argc<1){ fprintf(stderr,"usage: aecp monitor <file> [args...] [--web] / attach <pid> [--web]\n"); return 1; }
    const char *what=argv[0];
    int32_t pid=-1;
    bool web=false, agent=false;
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"--web")){ web=true; argv[i]=(char*)""; }
        if(!strcmp(argv[i],"--agent")){ agent=true; argv[i]=(char*)""; }
    }
    mon_session *m=mon_open();
    bdna_cap *dna=bdna_cap_new();
    fprintf(stderr,"⚠ AECP 是分析器不是沙箱：伴随运行 = 真实执行（真实文件/注册表/网络副作用）。\n"
        "⚠ 未知样本请在隔离环境运行。\n");
    if(!strcmp(what,"attach")){
        if(argc<2){ fprintf(stderr,"usage: aecp attach <pid>\n"); return 1; }
        uint32_t pid=(uint32_t)strtoul(argv[1],NULL,10);
        if(mon_attach(m,pid)<0){ fprintf(stderr,"attach failed\n"); return 2; }
    } else {
        if(agent)
            fprintf(stderr,"⚠ agent 模式实验性：注入是敏感操作，可能触发 EDR 告警（plan §6 红色警示）\n");
        mon_launch_opts o={0};
        o.exe=what; o.args=argc>1?argv[1]:NULL;
        o.etw=true; o.baseline=true; o.timeout_ms=0;
        pid=mon_launch(m,&o);
        if(pid<0){ fprintf(stderr,"launch failed\n"); mon_close(m); return 2; }
        fprintf(stderr,"target pid=%d (etw=%s baseline=on)\n",pid,m->etw_on?"on, admin":"off -> degraded");
    }
    if(agent&&pid>0){
        extern bool agent_host_attach(mon_session*,DWORD);
        extern bool agent_host_inject(DWORD,const char*);
        extern void agent_host_drain(mon_session*);
        extern void agent_host_close(void);
        if(agent_host_attach(m,(DWORD)pid)){
            char dllpath[512];
            GetModuleFileNameA(NULL,dllpath,sizeof dllpath);
            char *sl=strrchr(dllpath,'\\');
            if(sl){ strcpy(sl+1,"aecp-agent.dll"); }
            if(agent_host_inject((DWORD)pid,dllpath))
                fprintf(stderr,"agent: injected (experimental)\n");
            else
                fprintf(stderr,"agent: inject FAILED (integrity/policy)\n");
        }
    }
    if(web){
        if(!strcmp(what,"attach")){   /* attach mode: no file to check */
            web_start_bg(17731,"report.json","report.html");
        } else {
            extern int aecp_do_check_to(const char *path);
            aecp_do_check_to(what);
            web_start_bg(17731,"report.json","report.html");
        }
    }
    /* stream NDJSON to stdout + .aecp dump */
    char dumppath[256]; snprintf(dumppath,sizeof dumppath,"session-%u.aecp",m->target_pid);
    FILE *df=fopen(dumppath,"wb");
    if(!df) df=NULL;  /* dump optional; events still stream */
    sbuf hdr; sb_init(&hdr);
    sb_printf(&hdr,"{\"aecp-dump\":\"1\",\"target_pid\":%u,\"note\":\"NDJSON events follow\"}\n",m->target_pid);
    fwrite(hdr.s,1,hdr.len,df); sb_free(&hdr);
    ev_t evs[256];
    for(;;){
        size_t n=mon_poll(m,evs,256,200);
        { extern void agent_host_drain(mon_session*); agent_host_drain(m); }
        for(size_t i=0;i<n;i++){
            sbuf line; sb_init(&line);
            ev_t *e=&evs[i];
            static int64_t seq=0; e->seq=++seq;
            ev_to_json(e,&line);
            fwrite(line.s,1,line.len,stdout); putchar('\n');
            if(df){ fwrite(line.s,1,line.len,df); fputc('\n',df); }
            if(web) web_ws_broadcast(line.s,line.len);
            bdna_cap_feed(dna,e->cat,e->op);
            sb_free(&line);
            free(e->op); free(e->path); free(e->detail);
        }
        fflush(stdout);
        uint32_t ec;
        if(mon_done(m,&ec)){
            fprintf(stderr,"target exited, code=%u\n",ec);
            /* finalize in place: fold capture into its dna */
            {
                extern void bdna_finalize(bdna_cap *c);
                bdna_finalize(dna);
            }
            sbuf dj; sb_init(&dj);
            bdna_json(&dna->dna,&dj);
            fprintf(stderr,"behavior-DNA: %.*s\n",(int)dj.len,dj.s);
            if(df){ fputs("\"dna\":",df); fwrite(dj.s,1,dj.len,df); fputs("\n",df); }
            if(web){ sbuf b; sb_init(&b); sb_puts(&b,"{\"dna\":"); sb_putn(&b,dj.s,dj.len);
                sb_puts(&b,"}"); web_ws_broadcast(b.s,b.len); sb_free(&b); }
            sb_free(&dj);
            fprintf(stderr,"dump: %s\n",dumppath);
            break;
        }
    }
    if(df) fclose(df);
    bdna_cap_free(dna);
    mon_close(m);
    return 0;
}
