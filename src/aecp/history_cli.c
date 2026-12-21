/* history_cli.c — `aecp history` over local scan index (history.jsonl, v1.2)
 * Each line: {ts, path, sha256, md5, imphash, tlsh, risk, indicators:[ids]}
 * Query by file (match sha256) or list recent. */
#include "../aecp.h"
#include "../libaecp/util/util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *HIST(void){ return "history.jsonl"; }

int aecp_hist_append(const char *path, const char *sha256, const char *md5,
                     const char *imphash, const char *tlsh, int risk,
                     const char *indicator_ids_csv){
    FILE *f=fopen(HIST(),"a");
    if(!f) return -1;
    time_t now=time(NULL);
    fprintf(f,"{\"ts\":%lld,\"path\":\"%s\",\"sha256\":\"%s\",\"md5\":\"%s\","
        "\"imphash\":\"%s\",\"tlsh\":\"%s\",\"risk\":%d,\"indicators\":\"%s\"}\n",
        (long long)now,path,sha256,md5,imphash,tlsh?tlsh:"",risk,indicator_ids_csv);
    fclose(f);
    return 0;
}

int aecp_do_history(int argc, char **argv){
    /* usage: aecp history            -> last 20 scans
     *        aecp history <file>     -> all scans of this file (by sha256) + risk trend */
    unsigned char *buf; size_t len;
    if(fs_read_file(HIST(),&buf,&len)!=AECP_OK){
        printf("(no scan history yet — run `aecp check <file>` first)\n");
        return 0;
    }
    char *txt=(char*)buf;
    /* query sha256 if file given */
    char qsha[65]={0};
    if(argc>1){
        unsigned char *fb; size_t fl;
        if(fs_read_file(argv[1],&fb,&fl)==AECP_OK){
            sha256_hex(fb,fl,qsha);
            free(fb);
        }
        if(!qsha[0]){ printf("cannot read %s\n",argv[1]); return 2; }
    }
    int shown=0;
    char *line=strtok(txt,"\n");
    typedef struct { long long ts; int risk; char path[512]; } row_t;
    row_t rows[64]; int nrow=0;
    while(line){
        if(!qsha[0] || strstr(line,qsha)){
            long long ts=0; int risk=0; char path[512]={0};
            char *p;
            if((p=strstr(line,"\"ts\":"))) sscanf(p+5,"%lld",&ts);
            if((p=strstr(line,"\"risk\":"))) sscanf(p+7,"%d",&risk);
            if((p=strstr(line,"\"path\":\""))) sscanf(p+8,"%511[^\"]",path);
            if(!qsha[0]){
                if(nrow<64){ rows[nrow].ts=ts; rows[nrow].risk=risk; memcpy(rows[nrow].path,path,512); nrow++; }
            } else {
                char tbuf[32]={0};
                time_t t=(time_t)ts; struct tm *tm=localtime(&t);
                if(tm) strftime(tbuf,sizeof tbuf,"%Y-%m-%d %H:%M",tm);
                printf("%s  risk=%3d  %s\n",tbuf,risk,path);
                shown++;
            }
        }
        line=strtok(NULL,"\n");
    }
    if(!qsha[0]){
        printf("recent scans (newest first):\n");
        for(int i=nrow-1;i>=0&&shown<20;i--,shown++){
            char tbuf[32]={0};
            time_t t=(time_t)rows[i].ts; struct tm *tm=localtime(&t);
            if(tm) strftime(tbuf,sizeof tbuf,"%Y-%m-%d %H:%M",tm);
            printf("  %s  risk=%3d  %s\n",tbuf,rows[i].risk,rows[i].path);
        }
        if(!shown) printf("  (empty)\n");
    } else if(!shown){
        printf("no history for sha256 %s\n",qsha);
    } else {
        printf("— %d scan(s) of this file\n",shown);
    }
    free(buf);
    return 0;
}
