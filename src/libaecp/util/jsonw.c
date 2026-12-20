/* jsonw.c — streaming JSON writer */
#include "util.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void jw_init(jw *j, sbuf *out){ j->b=out; j->depth=0; memset(j->need_comma,0,sizeof j->need_comma); }
static void jw_pre(jw *j){
    if(j->need_comma[j->depth]) sb_putc(j->b,',');
    j->need_comma[j->depth]=true;
}
static void jw_esc(sbuf *b, const char *s){
    sb_putc(b,'"');
    for(const unsigned char *p=(const unsigned char*)s;*p;p++){
        switch(*p){
        case '"': sb_putn(b,"\\\"",2); break;
        case '\\': sb_putn(b,"\\\\",2); break;
        case '\n': sb_putn(b,"\\n",2); break;
        case '\r': sb_putn(b,"\\r",2); break;
        case '\t': sb_putn(b,"\\t",2); break;
        default:
            if(*p<0x20) sb_printf(b,"\\u%04x",*p); else sb_putc(b,(char)*p);
        }
    }
    sb_putc(b,'"');
}
void jw_obj_begin(jw *j){ jw_pre(j); sb_putc(j->b,'{'); j->depth++; j->need_comma[j->depth]=false; }
void jw_obj_end(jw *j){ sb_putc(j->b,'}'); j->depth--; }
void jw_arr_begin(jw *j){ jw_pre(j); sb_putc(j->b,'['); j->depth++; j->need_comma[j->depth]=false; }
void jw_arr_end(jw *j){ sb_putc(j->b,']'); j->depth--; }
void jw_key(jw *j, const char *name){ jw_pre(j); jw_esc(j->b,name); sb_putc(j->b,':');
    j->need_comma[j->depth]=false; }
void jw_str(jw *j, const char *v){ jw_pre(j); if(v) jw_esc(j->b,v); else sb_putn(j->b,"null",4); }
void jw_int(jw *j, long long v){ jw_pre(j); sb_printf(j->b,"%lld",v); }
void jw_bool(jw *j, bool v){ jw_pre(j); sb_puts(j->b,v?"true":"false"); }
void jw_dbl(jw *j, double v){ jw_pre(j);
    if(v==(double)(long long)v) sb_printf(j->b,"%lld",(long long)v);
    else sb_printf(j->b,"%.3f",v); }
void jw_null(jw *j){ jw_pre(j); sb_putn(j->b,"null",4); }
void jw_raw(jw *j, const char *raw){ jw_pre(j); sb_puts(j->b,raw); }
