/* util.c — arena, strbuf, hashmap, fs, utf, log implementations */
#define _GNU_SOURCE
#include "util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>
#endif

/* ----------------- errors ----------------- */
const char *aecp_strerr(aecp_rc rc){
    static const char *t[]={"ok","bad argument","io error","bad format","out of memory",
        "value out of range","not a PE file","truncated data","internal error",
        "not found","win32 api error"};
    return t[rc];
}

/* ----------------- arena ----------------- */
void ar_init(arena *a, void *buf, size_t cap){ a->buf=buf; a->cap=cap; a->used=0; }
void *ar_alloc(arena *a, size_t n){
    n=(n+7)&~(size_t)7;
    if(a->used+n>a->cap) return NULL;
    void *p=a->buf+a->used; a->used+=n; return p;
}
char *ar_strdup(arena *a, const char *s){
    size_t n=strlen(s)+1; char *p=ar_alloc(a,n);
    if(p){ memcpy(p,s,n); }
    return p;
}
arena *ar_new(size_t cap){ arena *a=malloc(sizeof(arena)); unsigned char *b=malloc(cap);
    if(!a||!b){free(a);free(b);return NULL;} ar_init(a,b,cap); return a; }
void ar_free(arena *a){ if(!a)return; free(a->buf); free(a); }

/* ----------------- strbuf ----------------- */
static void sb_grow(sbuf *b, size_t need){
    if(b->len+need+1<=b->cap) return;
    size_t nc=b->cap?b->cap*2:64;
    while(nc<b->len+need+1) nc*=2;
    b->s=realloc(b->s,nc); b->cap=nc;
    if(!b->s){b->cap=0;b->len=0;}
}
void sb_init(sbuf *b){ b->s=NULL; b->len=0; b->cap=0; }
void sb_free(sbuf *b){ free(b->s); b->s=NULL; b->len=b->cap=0; }
void sb_putc(sbuf *b, char c){ sb_grow(b,1); if(!b->s)return; b->s[b->len++]=c; b->s[b->len]=0; }
void sb_putn(sbuf *b, const char *s, size_t n){ sb_grow(b,n); if(!b->s)return;
    memcpy(b->s+b->len,s,n); b->len+=n; b->s[b->len]=0; }
void sb_puts(sbuf *b, const char *s){ sb_putn(b,s,strlen(s)); }
void sb_printf(sbuf *b, const char *fmt, ...){
    va_list ap; va_start(ap,fmt);
    char tmp[256]; int n=vsnprintf(tmp,sizeof tmp,fmt,ap); va_end(ap);
    if(n<0) return;
    if((size_t)n<sizeof tmp){ sb_putn(b,tmp,(size_t)n); return; }
    char *big=malloc((size_t)n+1); va_start(ap,fmt);
    vsnprintf(big,(size_t)n+1,fmt,ap); va_end(ap);
    sb_putn(b,big,(size_t)n); free(big);
}
void sb_utf16(sbuf *b, const uint16_t *ws, size_t wlen){
    for(size_t i=0;i<wlen;i++){
        uint32_t c=ws[i];
        if(c>=0xD800&&c<0xDC00&&i+1<wlen&&ws[i+1]>=0xDC00&&ws[i+1]<0xE000){
            c=0x10000+((c-0xD800)<<10)+(ws[i+1]-0xDC00); i++;
        } else if(c>=0xD800&&c<0xE000) c=0xFFFD;
        if(c<0x80) sb_putc(b,(char)c);
        else if(c<0x800){ sb_putc(b,(char)(0xC0|c>>6)); sb_putc(b,(char)(0x80|(c&0x3F))); }
        else if(c<0x10000){ sb_putc(b,(char)(0xE0|c>>12)); sb_putc(b,(char)(0x80|((c>>6)&0x3F)));
            sb_putc(b,(char)(0x80|(c&0x3F))); }
        else { sb_putc(b,(char)(0xF0|c>>18)); sb_putc(b,(char)(0x80|((c>>12)&0x3F)));
            sb_putc(b,(char)(0x80|((c>>6)&0x3F))); sb_putc(b,(char)(0x80|(c&0x3F))); }
    }
}

/* ----------------- hashmap (string->u64) ----------------- */
static uint64_t fnv1a(const char *s){ uint64_t h=1469598103934665603ULL;
    for(;*s;s++){ h^=(unsigned char)*s; h*=1099511628211ULL; } return h; }
void hm_init(hmap *m, size_t cap_bits){
    m->cap=(size_t)1<<cap_bits; m->count=0;
    m->slots=calloc(m->cap,sizeof(hm_slot)); }
void hm_free(hmap *m){ for(size_t i=0;i<m->cap;i++) free(m->slots[i].k);
    free(m->slots); m->slots=NULL; m->cap=0; }
static size_t hm_probe(const hmap *m, const char *k, bool *found){
    size_t i=(size_t)(fnv1a(k)&(m->cap-1));
    for(size_t t=0;t<m->cap;t++){
        size_t j=(i+t)&(m->cap-1);
        hm_slot *s=&m->slots[j];
        if(!s->used){ *found=false; return j; }
        if(strcmp(s->k,k)==0){ *found=true; return j; }
    }
    *found=false; return m->cap; /* full */
}
bool hm_put(hmap *m, const char *k, uint64_t v){
    if(m->count*4>=m->cap*3) return false; /* load <=75%; treat full */
    bool f; size_t j=hm_probe(m,k,&f);
    if(f){ m->slots[j].v=v; return true; } /* update */
    if(j>=m->cap) return false;
    m->slots[j].k=strdup(k); m->slots[j].v=v; m->slots[j].used=1; m->count++;
    return true;
}
bool hm_get(const hmap *m, const char *k, uint64_t *v){
    bool f; size_t j=hm_probe(m,k,&f);
    if(!f){ return false; }
    *v=m->slots[j].v; return true; }
bool hm_del(hmap *m, const char *k){
    /* simple tombstone-free: swap-with-last-cluster trick is omitted; mark empty
       by leaving used=1 with key "@" (rare op in our flows) */
    bool f; size_t j=hm_probe(m,k,&f);
    if(!f) return false;
    free(m->slots[j].k); m->slots[j].k=strdup("@"); m->count--; return true;
}
size_t hm_count(const hmap *m){ return m->count; }

/* ----------------- fs ----------------- */
#ifdef _WIN32
static wchar_t *wpath(const char *p, size_t *wl){ return (wchar_t*)u8_to_u16(p,wl); }
int fs_read_file(const char *path, unsigned char **buf, size_t *len){
    size_t wl; wchar_t *w=wpath(path,&wl); if(!w) return AECP_E_MEM;
    HANDLE h=CreateFileW(w,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL); free(w);
    if(h==INVALID_HANDLE_VALUE) return AECP_E_IO;
    LARGE_INTEGER sz; GetFileSizeEx(h,&sz);
    unsigned char *b=malloc((size_t)sz.QuadPart?(size_t)sz.QuadPart:1);
    if(!b){ CloseHandle(h); return AECP_E_MEM; }
    size_t off=0, total=(size_t)sz.QuadPart; DWORD rd;
    while(off<total && ReadFile(h,b+off,(DWORD)(total-off>0x40000000?0x40000000:total-off),&rd,NULL) && rd){
        off+=rd; }
    CloseHandle(h);
    if(off!=total){ free(b); return AECP_E_IO; }
    *buf=b; *len=total; return AECP_OK;
}
int fs_write_file(const char *path, const void *buf, size_t len){
    size_t wl; wchar_t *w=wpath(path,&wl); if(!w) return AECP_E_MEM;
    HANDLE h=CreateFileW(w,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    free(w);
    if(h==INVALID_HANDLE_VALUE) return AECP_E_IO;
    DWORD wr; BOOL ok=WriteFile(h,buf,(DWORD)len,&wr,NULL); CloseHandle(h);
    return (ok&&wr==len)?AECP_OK:AECP_E_IO;
}
int64_t fs_size(const char *path){
    size_t wl; wchar_t *w=wpath(path,&wl); if(!w) return -1;
    WIN32_FILE_ATTRIBUTE_DATA fa; BOOL ok=GetFileAttributesExW(w,GetFileExInfoStandard,&fa);
    free(w);
    if(!ok) return -1;
    if(fa.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) return -1;
    return (int64_t)fa.nFileSizeHigh<<32|fa.nFileSizeLow;
}
bool fs_is_dir(const char *path){
    size_t wl; wchar_t *w=wpath(path,&wl); if(!w) return false;
    DWORD a=GetFileAttributesW(w); free(w);
    return a!=INVALID_FILE_ATTRIBUTES && (a&FILE_ATTRIBUTE_DIRECTORY);
}
int fs_list_dir(const char *path, char ***names, size_t *count){
    char *pat=fs_join(path,"*");
    size_t wl; wchar_t *w=wpath(pat,&wl); free(pat);
    if(!w) return AECP_E_MEM;
    WIN32_FIND_DATAW fd; HANDLE h=FindFirstFileW(w,&fd); free(w);
    if(h==INVALID_HANDLE_VALUE){ *names=NULL; *count=0; return AECP_OK; }
    char **arr=malloc(4096*sizeof(char*)); size_t n=0;
    do{
        if(wcscmp(fd.cFileName,L".")==0||wcscmp(fd.cFileName,L"..")==0) continue;
        char *u=u16_to_u8((const uint16_t*)fd.cFileName,wcslen(fd.cFileName));
        if(u) arr[n++]=u;
    }while(FindNextFileW(h,&fd));
    FindClose(h);
    *names=arr; *count=n; return AECP_OK;
}
#else /* POSIX */
int fs_read_file(const char *path, unsigned char **buf, size_t *len){
    FILE *f=fopen(path,"rb"); if(!f) return AECP_E_IO;
    fseek(f,0,SEEK_END); long sz=ftell(f); fseek(f,0,SEEK_SET);
    if(sz<0){ fclose(f); return AECP_E_IO; }
    unsigned char *b=malloc(sz?sz:1); if(!b){ fclose(f); return AECP_E_MEM; }
    size_t rd=fread(b,1,(size_t)sz,f); fclose(f);
    if(rd!=(size_t)sz){ free(b); return AECP_E_IO; }
    *buf=b; *len=(size_t)sz; return AECP_OK;
}
int fs_write_file(const char *path, const void *buf, size_t len){
    FILE *f=fopen(path,"wb"); if(!f) return AECP_E_IO;
    size_t wr=fwrite(buf,1,len,f); fclose(f);
    return wr==len?AECP_OK:AECP_E_IO;
}
int64_t fs_size(const char *path){ struct stat st;
    if(stat(path,&st)||!S_ISREG(st.st_mode)){ return -1; }
    return st.st_size; }
bool fs_is_dir(const char *path){ struct stat st; return stat(path,&st)==0&&S_ISDIR(st.st_mode); }
int fs_list_dir(const char *path, char ***names, size_t *count){
    DIR *d=opendir(path); if(!d){ *names=NULL; *count=0; return AECP_OK; }
    char **arr=malloc(4096*sizeof(char*)); size_t n=0; struct dirent *e;
    while((e=readdir(d))){
        if(strcmp(e->d_name,".")==0||strcmp(e->d_name,"..")==0) continue;
        if(n<4096) arr[n++]=strdup(e->d_name);
    }
    closedir(d); *names=arr; *count=n; return AECP_OK;
}
#endif
bool fs_exists(const char *path){ return fs_size(path)>=0 || fs_is_dir(path); }
char *fs_find_ci(const char *dir, const char *name){
    char **names=NULL; size_t n=0;
    fs_list_dir(dir,&names,&n);
    for(size_t i=0;i<n;i++){
        if(fs_ci_equal(names[i],name)){
            char *full=fs_join(dir,names[i]);
            for(size_t j=0;j<n;j++) free(names[j]);
            free(names);
            return full;
        }
    }
    for(size_t j=0;j<n;j++) free(names[j]);
    free(names);
    return NULL;
}
char *fs_join(const char *a, const char *b){
    size_t la=strlen(a); const char *sep=(la&&a[la-1]=='/' )||\
        (la&&a[la-1]=='\\')?"":"/";
    char *r=malloc(la+strlen(sep)+strlen(b)+1);
    if(r){ sprintf(r,"%s%s%s",a,sep,b); }
    return r; }
char *fs_basename(const char *path){
    const char *p1=strrchr(path,'/'), *p2=strrchr(path,'\\');
    const char *p=p1>p2?p1:p2; if(!p) p=path; else p++;
    char *r=strdup(p); for(char*c=r;*c;c++) *c=(char)tolower((unsigned char)*c); return r; }
bool fs_ci_equal(const char *a, const char *b){
    while(*a&&*b){ if(tolower((unsigned char)*a)!=tolower((unsigned char)*b)) return false; a++;b++; }
    return *a==*b; }

/* ----------------- utf ----------------- */
uint16_t *u8_to_u16(const char *s, size_t *wlen){
    size_t n=0; for(const unsigned char *p=(const unsigned char*)s;*p;){
        unsigned c=*p;
        if(c<0x80) p+=1; else if((c&0xE0)==0xC0) p+=2;
        else if((c&0xF0)==0xE0) p+=3; else if((c&0xF8)==0xF0) p+=4; else p+=1;
        n++; }
    uint16_t *w=malloc((n+1)*2); if(!w) return NULL;
    size_t o=0; for(const unsigned char *p=(const unsigned char*)s;*p;){
        unsigned c=*p, len; uint32_t cp;
        if(c<0x80){cp=c;len=1;}
        else if((c&0xE0)==0xC0){cp=c&0x1F;len=2;}
        else if((c&0xF0)==0xE0){cp=c&0x0F;len=3;}
        else if((c&0xF8)==0xF0){cp=c&0x07;len=4;}
        else {cp=0xFFFD;len=1;}
        for(unsigned k=1;k<len&&p[k];k++) cp=(cp<<6)|(p[k]&0x3F);
        p+=len;
        if(cp>0xFFFF) cp=0xFFFD;
        w[o++]=(uint16_t)cp;
    }
    w[o]=0; if(wlen)*wlen=o; return w;
}
char *u16_to_u8(const uint16_t *ws, size_t wlen){
    sbuf b; sb_init(&b); sb_utf16(&b,ws,wlen);
    if(!b.s){ sb_free(&b); return NULL; }
    return b.s; /* transfer ownership */
}

/* ----------------- portable string helpers ----------------- */
char *aecp_strndup(const char *s, size_t n){
    size_t l=strnlen(s,n);
    char *r=malloc(l+1);
    if(r){ memcpy(r,s,l); r[l]=0; }
    return r;
}
int aecp_strncasecmp(const char *a, const char *b, size_t n){
    while(n--){
        unsigned char x=tolower((unsigned char)*a), y=tolower((unsigned char)*b);
        if(x!=y){ return (int)x-(int)y; }
        if(!*a){ return 0; }
        a++; b++;
    }
    return 0;
}
const char *aecp_strcasestr(const char *hay, const char *needle){
    size_t nn=strlen(needle);
    if(!nn) return hay;
    for(const char *p=hay;*p;p++)
        if(!aecp_strncasecmp(p,needle,nn)) return p;
    return NULL;
}
const void *aecp_memmem(const void *hay, size_t hn, const void *ne, size_t nn){
    if(!nn) return hay;
    if(hn<nn) return NULL;
    const unsigned char *h=(const unsigned char*)hay;
    const unsigned char *n=(const unsigned char*)ne;
    for(size_t i=0;i+nn<=hn;i++)
        if(h[i]==n[0]&&!memcmp(h+i,n,nn)) return h+i;
    return NULL;
}

/* ----------------- log ----------------- */
int g_loglevel=LOG_WARN;
void log_msg(int lvl, const char *fmt, ...){
    if(lvl>g_loglevel) return;
    static const char *pre[]={"ERR","WRN","INF","DBG"};
    fprintf(stderr,"[%s] ",pre[lvl]);
    va_list ap; va_start(ap,fmt); vfprintf(stderr,fmt,ap); va_end(ap);
    fputc('\n',stderr);
}
