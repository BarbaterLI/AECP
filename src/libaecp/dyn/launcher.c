/* launcher.c — process launcher (CREATE_SUSPENDED + Job kill-on-close) +
 * degraded-mode polling (Toolhelp + TCP tables) + persistence baseline (AUD-01) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include "dyn.h"
#include "dyn_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- baseline: autorun registry keys ---- */
static void snapshot_runkeys(char ***out, size_t *n){
    static const char *keys[]={
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"};
    size_t cnt=0; char **arr=malloc(4096*sizeof(char*));
    for(int k=0;k<2;k++){
        HKEY hk;
        if(RegOpenKeyExA(HKEY_CURRENT_USER,keys[k],0,KEY_READ,&hk)==ERROR_SUCCESS||
           RegOpenKeyExA(HKEY_LOCAL_MACHINE,keys[k],0,KEY_READ,&hk)==ERROR_SUCCESS){
            DWORD idx=0, type, nlen=512; char name[512]; BYTE data[1024]; DWORD dlen=sizeof data;
            while(RegEnumValueA(hk,idx,name,&nlen,NULL,&type,data,&dlen)==ERROR_SUCCESS&&cnt<4000){
                char *row=malloc(nlen+dlen+8);
                memcpy(row,name,nlen); row[nlen]=0;
                strcat(row," = "); strncat(row,(char*)data,dlen);
                arr[cnt++]=row;
                idx++; nlen=512; dlen=sizeof data;
            }
            RegCloseKey(hk);
        }
    }
    *out=arr; *n=cnt;
}

/* ---- degraded poller: module/proc/tcp diff ---- */
struct dp_ctx { mon_session *m; uint32_t pid; };
static DWORD WINAPI degraded_thread(LPVOID arg){
    struct dp_ctx *c=arg;
    mon_session *m=c->m;
    uint32_t pid=c->pid;
    hmap seen; hm_init(&seen,10);
    while(m->poll_run){
        /* process existence + modules via toolhelp */
        HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS|TH32CS_SNAPMODULE,pid);
        if(snap!=INVALID_HANDLE_VALUE){
            PROCESSENTRY32W pe; memset(&pe,0,sizeof pe); pe.dwSize=sizeof pe;
            if(Process32FirstW(snap,&pe)){
                uint64_t dummy;
                char pn[64]; wcstombs(pn,pe.szExeFile,63);
                if(!hm_get(&seen,pn,&dummy)){
                    hm_put(&seen,pn,1);
                    char path[300]; wcstombs(path,pe.szExeFile,299);
                    dyn_push_ev(m,EC_PROC,"poll-see",path,pid,0,NULL,false);
                }
            }
            MODULEENTRY32W me; memset(&me,0,sizeof me); me.dwSize=sizeof me;
            if(Module32FirstW(snap,&me)){
                do{
                    char nm[64]; wcstombs(nm,me.szModule,63);
                    uint64_t dummy;
                    if(!hm_get(&seen,nm,&dummy)){
                        hm_put(&seen,nm,1);
                        char full[300]; wcstombs(full,me.szExePath,299);
                        dyn_push_ev(m,EC_IMG,"load",full,pid,0,NULL,false);
                    }
                }while(Module32NextW(snap,&me));
            }
            CloseHandle(snap);
        }
        /* tcp endpoints owned by pid */
        ULONG sz=0;
        GetExtendedTcpTable(NULL,&sz,FALSE,AF_INET,TCP_TABLE_OWNER_PID_ALL,0);
        void *t=malloc(sz);
        if(t&&GetExtendedTcpTable(t,&sz,FALSE,AF_INET,TCP_TABLE_OWNER_PID_ALL,0)==NO_ERROR){
            PMIB_TCPTABLE_OWNER_PID tt=t;
            for(DWORD i=0;i<tt->dwNumEntries;i++){
                if(tt->table[i].dwOwningPid!=pid) continue;
                if(tt->table[i].dwState!=MIB_TCP_STATE_ESTAB) continue;
                char buf[80];
                DWORD a=tt->table[i].dwRemoteAddr;
                sprintf(buf,"%u.%u.%u.%u:%u",(unsigned)((a)&255),(unsigned)((a>>8)&255),(unsigned)((a>>16)&255),(unsigned)((a>>24)&255),
                    ntohs((u_short)tt->table[i].dwRemotePort));
                uint64_t dummy;
                if(!hm_get(&seen,buf,&dummy)){ hm_put(&seen,buf,1);
                    dyn_push_ev(m,EC_NET,"estab",buf,pid,0,NULL,false); }
            }
        }
        free(t);
        Sleep(500);
    }
    hm_free(&seen);
    free(c);
    return 0;
}
void mon_degraded_stop(mon_session *m){
    m->poll_run=0;
    if(m->poll_thread){ WaitForSingleObject(m->poll_thread,1000); m->poll_thread=NULL; }
}
void mon_degraded_start(mon_session *m){
    if(m->poll_thread) return;
    m->poll_run=1;
    struct dp_ctx *c=malloc(sizeof*c);
    c->m=m; c->pid=m->target_pid;
    m->poll_thread=CreateThread(NULL,0,degraded_thread,c,0,NULL);
}

/* ---- launch ---- */
int32_t mon_launch(mon_session *m, const mon_launch_opts *o){
    wchar_t *wexe=u8_to_u16(o->exe,NULL);
    wchar_t wcmd[1024]; _snwprintf(wcmd,1024,L"\"%ws\"",wexe);
    if(o->args&&*o->args){
        wchar_t *warg=u8_to_u16(o->args,NULL);
        _snwprintf(wcmd,1024,L"\"%ws\" %ws",wexe,warg?warg:L"");
        free(warg);
    }
    free(wexe);
    STARTUPINFOW si; memset(&si,0,sizeof si); si.cb=sizeof si;
    PROCESS_INFORMATION pi={0};
    wchar_t *wcwd=o->workdir?u8_to_u16(o->workdir,NULL):NULL;
    BOOL ok=CreateProcessW(NULL,wcmd,NULL,NULL,FALSE,
        CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT, NULL, wcwd?wcwd:NULL, &si,&pi);
    free(wcwd);
    if(!ok){ LOGW("CreateProcessW failed %lu",GetLastError()); return -1; }
    m->hProcess=pi.hProcess; m->hThread=pi.hThread;
    m->child_pid=pi.dwProcessId; m->target_pid=pi.dwProcessId;
    /* job kill-on-close */
    m->hJob=CreateJobObjectW(NULL,NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jl={0};
    jl.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(m->hJob,JobObjectExtendedLimitInformation,&jl,sizeof jl);
    AssignProcessToJobObject(m->hJob,pi.hProcess);
    /* baseline snapshot (AUD-01) */
    if(o->baseline) snapshot_runkeys(&m->base_run,&m->nbase);
    /* ETW filter before resume */
    if(o->etw) mon_etw_target(m,pi.dwProcessId);
    else mon_degraded_start(m);
    ResumeThread(pi.hThread);
    return (int32_t)pi.dwProcessId;
}
int mon_attach(mon_session *m, uint32_t pid){
    m->target_pid=pid;
    m->hProcess=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);
    if(!m->hProcess){ LOGW("OpenProcess %u failed",pid); return -1; }
    if(mon_etw_target(m,pid)!=0) mon_degraded_start(m);
    return 0;
}
size_t mon_poll(mon_session *m, ev_t *out, size_t n, uint32_t timeout_ms){
    /* wait for child or timeout while draining queue */
    ULONGLONG t0=GetTickCount64();
    for(;;){
        size_t got=evq_pop(m->q,out,n);
        if(got) return got;
        if(m->hProcess){
            DWORD w=WaitForSingleObject(m->hProcess,50);
            if(w==WAIT_OBJECT_0){
                m->done=true;
                DWORD ec=0; GetExitCodeProcess(m->hProcess,&ec);
                m->exit_code=ec;
                mon_degraded_stop(m);
            }
        }
        if(GetTickCount64()-t0>=timeout_ms) return evq_pop(m->q,out,n);
    }
}
bool mon_done(mon_session *m, uint32_t *exit_code){
    if(exit_code) *exit_code=m->exit_code;
    return m->done;
}
void mon_baseline_json(mon_session *m, sbuf *out){
    jw j; jw_init(&j,out);
    jw_arr_begin(&j);
    for(size_t i=0;i<m->nbase;i++) jw_str(&j,m->base_run[i]);
    jw_arr_end(&j);
}
void mon_dropped_json(mon_session *m, sbuf *out){
    uint64_t d[EC_COUNT]; evq_dropped_by_cat(m->q,d);
    jw j; jw_init(&j,out);
    jw_obj_begin(&j);
    static const char *cat[EC_COUNT]={"file","registry","process","thread","image",
        "net","dns","api","mem","env","sys"};
    for(int i=0;i<EC_COUNT;i++) if(d[i]){ jw_key(&j,cat[i]); jw_int(&j,(long long)d[i]); }
    jw_obj_end(&j);
}
