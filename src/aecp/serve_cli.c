/* serve_cli.c — `aecp serve`: static check + WebUI on 127.0.0.1 (Windows) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "../aecp.h"
#include "../libaecp/util/util.h"
#include "../libaecp/pe/pe.h"
#include "../libaecp/depend/depend.h"
#include "../libaecp/report/report.h"
#include "../libaecp/web/web.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int aecp_serve_main(int argc, char **argv){
    if(argc<1){ fprintf(stderr,"usage: aecp serve <file.exe> [--port 17731]\n"); return 1; }
    const char *path=argv[0];
    uint16_t port=17731;
    for(int i=1;i<argc-1;i++) if(!strcmp(argv[i],"--port")) port=(uint16_t)atoi(argv[i+1]);
    pe_obj *p=pe_load(path);
    if(!p||!p->secs){ fprintf(stderr,"not a PE: %s\n",path); pe_free(p); return 2; }
    pe_parse_all(p);
    dep_ctx *c=dep_ctx_new(path);
    dep_graph *dg=dep_build(p,c,3);
    report_ctx rc={p,dg,{NULL,NULL,-1},true};
    sbuf js; sb_init(&js);
    report_json(&rc,&js);
    fs_write_file("report.json",js.s,js.len);
    sbuf hb; sb_init(&hb);
    report_html(&rc,&hb);
    fs_write_file("report.html",hb.s,hb.len);
    fprintf(stderr,"risk score: %d/100\n",report_risk_score(&rc));
    dep_graph_free(dg); dep_ctx_free(c); pe_free(p);
    return web_run("report.json","report.html",port);
}
