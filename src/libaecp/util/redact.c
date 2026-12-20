/* redact.c — sensitive-string detection + masking (AUD-09) */
#include "util.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

enum { STR_O=0, STR_UW=1 }; /* offsets */

static bool ci_starts(const char *s, const char *pre){
    size_t n=strlen(pre);
    return strlen(s)>=n && aecp_strncasecmp(s,pre,n)==0;
}
bool redact_is_sensitive(const char *s){
    /* URLs carrying query/fragment (may embed tokens) */
    if(ci_starts(s,"http://")||ci_starts(s,"https://")||ci_starts(s,"ftp://"))
        if(strpbrk(s,"?&=#")) return true;
    /* user profile paths */
    if(ci_starts(s,"c:\\users\\")||ci_starts(s,"/home/")||ci_starts(s,"/users/"))
        return true;
    /* credential-looking args */
    if(ci_starts(s,"--password")||ci_starts(s,"-p=")||ci_starts(s,"--token")
        ||ci_starts(s,"--secret")||ci_starts(s,"--apikey")||ci_starts(s,"--key="))
        return true;
    if(strstr(s,"password=")||strstr(s,"pass=")||strstr(s,"token=")||strstr(s,"secret="))
        return true;
    return false;
}
static char *mask_word(const char *s, size_t a, size_t b){ /* keep first 3 chars */
    char *r=malloc(b-a+8); if(!r) return NULL;
    size_t n=b-a, keep=n>6?3:0, o=0;
    for(size_t i=0;i<keep;i++) r[o++]=s[a+i];
    for(size_t i=keep;i<n;i++) r[o++]='*';
    r[o]=0; return r;
}
char *redact_mask(const char *s){
    if(!redact_is_sensitive(s)) return strdup(s);
    /* mask the tail after scheme/path prefix, keep first segment legible */
    const char *cut=NULL;
    if(ci_starts(s,"http://")) cut=s+7;
    else if(ci_starts(s,"https://")) cut=s+8;
    if(cut){ const char *slash=strchr(cut,'/'); if(!slash) slash=cut+strlen(cut);
        size_t keep=(size_t)(slash-s)+1; /* keep "host/" */
        char *r=malloc(strlen(s)+8); size_t o=0;
        memcpy(r,s,keep); o=keep;
        for(size_t i=keep;i<strlen(s);i++) r[o++]='*';
        r[o]=0; return r;
    }
    if(ci_starts(s,"c:\\users\\")||ci_starts(s,"/home/")){
        /* keep prefix + mask next path segment (the username) */
        const char *p=ci_starts(s,"c:\\users\\")?s+9:s+6;
        const char *q=p; while(*q&&*q!='\\'&&*q!='/') q++;
        size_t plen=ci_starts(s,"c:\\users\\")?9:6;
        char *r=malloc(strlen(s)+8); size_t o=0;
        memcpy(r,s,plen); o=plen;
        for(size_t i=0;i<(size_t)(q-p);i++) r[o++]='*';
        strcpy(r+o,q); return r;
    }
    /* k=v style: mask value */
    const char *eq=strpbrk(s,"=:");
    if(eq){ char *r=malloc(strlen(s)+8);
        size_t n=(size_t)(eq+1-s); memcpy(r,s,n);
        for(size_t i=n;i<strlen(s);i++) r[i]='*';
        r[strlen(s)]=0; return r;
    }
    char *r=mask_word(s,0,strlen(s)); return r?r:strdup("");
}
