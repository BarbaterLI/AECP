/* monitor_cli.c — `aecp monitor` / `aecp attach` command (Windows) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "../libaecp/dyn/dyn.h"
#include "../libaecp/dyn/dyn_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int aecp_monitor_main(int argc, char **argv){
    if(argc<1){ fprintf(stderr,"usage: aecp monitor <file> [args...] / attach <pid>\n"); return 1; }
    const char *what=argv[0];
    mon_session *m=mon_open();
    fprintf(stderr,"⚠ AECP 是分析器不是沙箱：伴随运行 = 真实执行（真实文件/注册表/网络副作用）。\n"
        "⚠ 未知样本请在隔离环境运行。\n");
    if(!strcmp(what,"attach")){
        if(argc<2){ fprintf(stderr,"usage: aecp attach <pid>\n"); return 1; }
        uint32_t pid=(uint32_t)strtoul(argv[1],NULL,10);
        if(mon_attach(m,pid)<0){ fprintf(stderr,"attach failed\n"); return 2; }
    } else {
        mon_launch_opts o={0};
        o.exe=what; o.args=argc>1?argv[1]:NULL;
        o.etw=true; o.baseline=true; o.timeout_ms=0;
        int32_t pid=mon_launch(m,&o);
        if(pid<0){ fprintf(stderr,"launch failed\n"); mon_close(m); return 2; }
        fprintf(stderr,"target pid=%d (etw=%s baseline=on)\n",pid,m->etw_on?"on, admin":"off -> degraded");
    }
    /* stream NDJSON to stdout + .aecp dump */
    char dumppath[256]; snprintf(dumppath,sizeof dumppath,"session-%u.aecp",m->target_pid);
    FILE *df=fopen(dumppath,"wb");
    sbuf hdr; sb_init(&hdr);
    sb_printf(&hdr,"{\"aecp-dump\":\"1\",\"target_pid\":%u,\"note\":\"NDJSON events follow\"}\n",m->target_pid);
    fwrite(hdr.s,1,hdr.len,df); sb_free(&hdr);
    ev_t evs[256];
    for(;;){
        size_t n=mon_poll(m,evs,256,200);
        for(size_t i=0;i<n;i++){
            sbuf line; sb_init(&line);
            ev_t *e=&evs[i];
            static int64_t seq=0; e->seq=++seq;
            ev_to_json(e,&line);
            fwrite(line.s,1,line.len,stdout); putchar('\n');
            if(df){ fwrite(line.s,1,line.len,df); fputc('\n',df); }
            sb_free(&line);
            free(e->op); free(e->path); free(e->detail);
        }
        fflush(stdout);
        uint32_t ec;
        if(mon_done(m,&ec)){
            fprintf(stderr,"target exited, code=%u\n",ec);
            fprintf(stderr,"dump: %s\n",dumppath);
            break;
        }
    }
    if(df) fclose(df);
    mon_close(m);
    return 0;
}
