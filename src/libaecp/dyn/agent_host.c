/* agent_host.c — host side of aecp-agent.dll channel (v1.3-b)
 * - creates shared ring "Local\aecp-agent-<pid>" while child is suspended
 * - injects agent dll via CreateRemoteThread+LoadLibraryW (plan §6.1 standard route)
 * - drains ring into evq as cat=api/mem events */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "dyn.h"
#include "agent_if.h"
#include <stdio.h>
#include <string.h>

static HANDLE g_map;
static void *g_view;
static DWORD g_target;

bool agent_host_attach(mon_session *m, DWORD pid){
    char name[64];
    snprintf(name,sizeof name,"Local\\aecp-agent-%lu",(unsigned long)pid);
    /* size: header + 4096 slots */
    const SIZE_T sz=sizeof(agent_hdr)+4096*sizeof(agent_ev);
    g_map=CreateFileMappingA(INVALID_HANDLE_VALUE,NULL,PAGE_READWRITE,0,(DWORD)sz,name);
    if(!g_map) return false;
    g_view=MapViewOfFile(g_map,FILE_MAP_ALL_ACCESS,0,0,0);
    if(!g_view) return false;
    agent_hdr *h=g_view;
    h->magic=AGENT_MAGIC; h->cap=4096; h->pid=pid; h->head=0; h->tail=0; h->dropped=0;
    g_target=pid;
    (void)m;
    return true;
}

bool agent_host_inject(DWORD pid, const char *dllpath){
    HANDLE proc=OpenProcess(PROCESS_CREATE_THREAD|PROCESS_QUERY_INFORMATION|
                            PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ,
                            FALSE,pid);
    if(!proc) return false;
    SIZE_T n=strlen(dllpath)+1;
    void *mem=VirtualAllocEx(proc,NULL,n,MEM_COMMIT,PAGE_READWRITE);
    if(!mem){ CloseHandle(proc); return false; }
    if(!WriteProcessMemory(proc,mem,dllpath,n,NULL)){ VirtualFreeEx(proc,mem,0,MEM_RELEASE); CloseHandle(proc); return false; }
    wchar_t w[512];
    MultiByteToWideChar(CP_UTF8,0,dllpath,-1,w,512);
    VirtualFreeEx(proc,mem,0,MEM_RELEASE);
    n=wcslen(w)*2+2;
    mem=VirtualAllocEx(proc,NULL,n,MEM_COMMIT,PAGE_READWRITE);
    if(!mem){ CloseHandle(proc); return false; }
    if(!WriteProcessMemory(proc,mem,w,n,NULL)){ VirtualFreeEx(proc,mem,0,MEM_RELEASE); CloseHandle(proc); return false; }
    FARPROC llw=(FARPROC)(void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"LoadLibraryW");
    HANDLE th=CreateRemoteThread(proc,NULL,0,(LPTHREAD_START_ROUTINE)(void*)llw,mem,0,NULL);
    if(!th){ VirtualFreeEx(proc,mem,0,MEM_RELEASE); CloseHandle(proc); return false; }
    WaitForSingleObject(th,10000);
    CloseHandle(th); CloseHandle(proc);
    return true;
}

void agent_host_drain(mon_session *m){
    if(!g_view) return;
    agent_hdr *h=g_view;
    agent_ev *ring=(agent_ev*)((char*)g_view+sizeof(agent_hdr));
    while(h->tail!=h->head){
        agent_ev *e=&ring[h->tail];
        const char *op=NULL;
        switch(e->kind){
        case 0: op="module-load"; break;
        case 1: op="api-call"; break;
        case 2: op="mem-scan"; break;
        case 3: op="agent-attached"; break;
        case 4: op="iat-armed"; break;
        default: op="agent";
        }
        char detail[256]={0};
        snprintf(detail,sizeof detail,"{\"tid\":%lu,\"k\":%u}",e->tid,e->kind);
        dyn_push_ev(m, e->kind==2?EC_MEM:EC_API, op, e->text, g_target, e->tid,
            e->text[0]?e->text:NULL, false);
        h->tail=(h->tail+1)%h->cap;
    }
}

void agent_host_close(void){
    if(g_view) UnmapViewOfFile(g_view);
    if(g_map) CloseHandle(g_map);
    g_view=NULL; g_map=NULL;
}
