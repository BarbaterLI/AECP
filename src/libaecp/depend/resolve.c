/* resolve.c — DLL search-order simulation + hijack audit (heuristic, AUD-07) */
#include "depend.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* KnownDLLs snapshot (research S1; representative set) */
static const char *knowndlls[]={
"kernel32.dll","user32.dll","gdi32.dll","advapi32.dll","ole32.dll","oleaut32.dll",
"ntdll.dll","ws2_32.dll","shell32.dll","comctl32.dll","comdlg32.dll","shlwapi.dll",
"msvcrt.dll","ucrtbase.dll","msvcrt20.dll","rpcrt4.dll","winmm.dll","winspool.drv",
"imm32.dll","version.dll","setupapi.dll","crypt32.dll","secur32.dll","userenv.dll",
"samcli.dll","wintrust.dll","msimg32.dll","opengl32.dll","glu32.dll","d3d9.dll",
"uxtheme.dll","dwmapi.dll","wsock32.dll","iphlpapi.dll","psapi.dll","dbghelp.dll",
"gdiplus.dll","netapi32.dll","user32","kernel32"};
/* api-set names (prefix match "api-ms-*"/"ext-ms-*") resolve via apiset schema */
bool dep_is_apiset(const char *d){
    return !strncasecmp(d,"api-ms-",7)||!strncasecmp(d,"ext-ms-",7);
}
const char *dep_apiset_host(const char *d){
    (void)d; return "api-set (host resolved at runtime)"; }
bool dep_is_known(const char *d){
    for(size_t i=0;i<sizeof knowndlls/sizeof*knowndlls;i++)
        if(!strcasecmp(d,knowndlls[i])) return true;
    return false;
}

dep_ctx *dep_ctx_new(const char *exepath){
    dep_ctx *c=calloc(1,sizeof(dep_ctx));
    char *dir=strdup(exepath);
    char *sl=strrchr(dir,'/');
    if(!sl) sl=strrchr(dir,'\\');
    if(sl) *sl=0;
    c->app_dir=dir;
    c->sys_dir=strdup("C:\\Windows\\System32");
    c->win_dir=strdup("C:\\Windows");
    c->cwd=strdup(".");
    return c;
}
void dep_ctx_free(dep_ctx *c){
    if(!c) return;
    free(c->app_dir); free(c->sys_dir); free(c->win_dir); free(c->cwd);
    for(size_t i=0;i<c->npath;i++) free(c->path_dirs[i]);
    free(c->path_dirs); free(c);
}

static bool dir_has(const char *dir, const char *name){
    char *p=fs_find_ci(dir,name);
    if(p){ free(p); return true; }
    return fs_is_dir(dir)&&fs_exists(p=fs_join(dir,name));
}

dep_node dep_resolve(const char *dllname, const dep_ctx *c, pe_obj *pdll){
    dep_node n; memset(&n,0,sizeof n);
    n.name=strdup(dllname);
    if(dep_is_apiset(dllname)){
        n.known=true; n.confidence=0.9;
        n.resolved=strdup("api-set -> runtime host");
        return n;
    }
    if(dep_is_known(dllname)){
        n.known=true; n.confidence=0.95;
        n.resolved=malloc(strlen(c->sys_dir)+strlen(dllname)+2);
        sprintf(n.resolved,"%s\\%s",c->sys_dir,dllname);
        return n;
    }
    /* documented order (safe search): app dir -> system32 -> windows -> cwd -> PATH */
    static const struct { const char *key; double conf; } steps[]={
        {"app",0.85},{"sys",0.9},{"win",0.9},{"cwd",0.4},{"path",0.5}};
    const char *dirs[5]; dirs[0]=c->app_dir; dirs[1]=c->sys_dir;
    dirs[2]=c->win_dir; dirs[3]=c->cwd; dirs[4]=NULL;
    for(int s=0;s<5;s++){
        const char *dir = s<4? dirs[s] : NULL;
        (void)dirs;
        if(s==4){ /* PATH entries (user-writable heuristic) */
            n.note=strdup("assumes safe DLL search mode; PATH/cwd hits are heuristics");
            n.hijackable=true; n.confidence=steps[4].conf;
            n.resolved=strdup("PATH or current dir (user-writable)");
            break;
        }
        if(dir&&dir_has(dir,dllname)){
            char *real=fs_find_ci(dir,dllname);
            char *r=strdup(real?real:dllname);
            if(real) free(real);
            n.resolved=r; n.confidence=steps[s].conf;
            if(s==0&&pdll==NULL){ /* exe dir itself: hijackable if writable; unknown here */
                n.hijackable=true; n.note=strdup("app dir hit: binary planting candidate");
            }
            if(s==3){ n.hijackable=true; n.note=strdup("current dir hit: classic preloading");
                free(n.resolved); n.resolved=strdup("current directory (user-writable)"); }
            break;
        }
    }
    if(!n.resolved){ n.missing=true; n.confidence=0.6;
        n.note=strdup("not found in simulated path; may load via SxS/manifest at runtime"); }
    return n;
}
