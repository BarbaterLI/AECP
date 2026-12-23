/* agent.c — aecp-agent.dll: in-process analysis agent (v1.3-b, experimental-off by default)
 * S1: IAT PAGE_GUARD one-shot alarm + VEH re-arm (no code patches)
 * S3: LdrRegisterDllNotification manual-declared (mingw headers lack it)
 * S5: RWX+MZ memory scan (pe-sieve blueprint, own-process only)
 * Channel: shared ring "Local\\aecp-agent-<pid>"; agent only writes. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#ifndef _NTSTATUS_DEFINED
typedef LONG NTSTATUS;   /* LEAN windows.h omits NTSTATUS (mingw) */
#define _NTSTATUS_DEFINED
#endif
#include "agent.h"
#include "../libaecp/dyn/agent_if.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct _UNICODE_STRING_NT { WORD Length, MaximumLength; PWSTR Buffer; } UNS;
typedef struct _LDR_DLL_LOADED_NOTIFICATION_DATA {
    ULONG Flags; UNS FullDllName; UNS BaseDllName; PVOID DllBase; ULONG SizeOfImage;
} LDRN_DATA;
typedef union _LDR_DLL_NOTIFICATION_DATA {
    LDRN_DATA Loaded; struct { ULONG Flags; PVOID DllBase; } Unloaded;
} LDRN_UNION;
typedef VOID (WINAPI *PLDR_DLL_NOTIFICATION)(ULONG Reason, const LDRN_UNION *Data, PVOID Context);
typedef NTSTATUS (WINAPI *PLDR_REG)(ULONG, PLDR_DLL_NOTIFICATION, PVOID, PVOID*);
typedef NTSTATUS (WINAPI *PLDR_UNREG)(PVOID);


static BOOL EnumProcessModules_(HANDLE proc, HMODULE *mods, DWORD bytes, DWORD *needed){
    /* avoid psapi link: NtQueryInformationProcess(ProcessBasicInformation)->PEB->Ldr is
     * heavier; use EnumProcessModules from kernel32 on win8+? It's psapi/kernel32
     * forwarding. Use K32 alias: */
    typedef BOOL (WINAPI *EPM)(HANDLE, HMODULE*, DWORD, DWORD*);
    EPM epm=(EPM)(void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"K32EnumProcessModules");
    return epm?epm(proc,mods,bytes,needed):FALSE;
}

static HANDLE g_map;
static agent_hdr *g_hdr;
static agent_ev *g_ring;
static DWORD g_pid;

static void ev_push(BYTE kind, const char *op, const char *detail, DWORD tid){
    if(!g_hdr){ return; }
    LONG head=g_hdr->head;
    LONG next=(head+1)%g_hdr->cap;
    if(next==g_hdr->tail){ InterlockedIncrement(&g_hdr->dropped); return; } /* full: drop */
    agent_ev *e=&g_ring[head];
    LARGE_INTEGER qpc; QueryPerformanceCounter(&qpc); e->ts[0]=qpc.QuadPart; e->ts[1]=0;
    e->tid=tid;
    e->kind=kind;
    e->flags=0;
    snprintf(e->text,sizeof e->text,"%s%s%s",op?op:"",detail?"|":"",detail?detail:"");
    /* release-store head */
    InterlockedExchange(&g_hdr->head,next);
}

/* ---- S3: LdrRegisterDllNotification (manual declaration; loader-lock-safe minimal work) ---- */
static void WINAPI on_ldr_notify(ULONG reason, const LDRN_UNION *data, PVOID ctx){
    /* loader lock held: do minimal work only — format then push */
    char name[96];
    if(reason==1){ /* LDR_DLL_NOTIFICATION_REASON_LOADED */
        UNS *u=(UNS*)&data->Loaded.BaseDllName;
        int n=WideCharToMultiByte(CP_UTF8,0,u->Buffer,u->Length/2,name,sizeof name-1,NULL,NULL);
        if(n>0) name[n]=0; else name[0]=0;
        char det[64];
        snprintf(det,sizeof det,"%p",data->Loaded.DllBase);
        ev_push(0,"load",det,GetCurrentThreadId());
        (void)name;
        (void)ctx;
    } else if(reason==2){
        ev_push(0,"unload",NULL,GetCurrentThreadId());
    }
}

/* ---- S1: IAT page-guard ---- */
static LONG WINAPI veh_handler(PEXCEPTION_POINTERS ep){
    if(ep->ExceptionRecord->ExceptionCode==STATUS_GUARD_PAGE_VIOLATION){
        /* first touch on a guarded IAT page: rip is AT the call/jmp using IAT.
         * we record rip; then re-arm the guard (one-shot semantics). */
        char det[64];
        snprintf(det,sizeof det,"rip=%p",ep->ExceptionRecord->ExceptionInformation[0]?
            (void*)0:(void*)ep->ContextRecord->Rip);
        ev_push(4,"iat-arms",det,GetCurrentThreadId());
        /* mark to single-step so the access completes then re-arm via continue */
        ep->ContextRecord->EFlags|=0x100;  /* TF: single-step trap next */
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if(ep->ExceptionRecord->ExceptionCode==STATUS_SINGLE_STEP){
        /* instruction after the guard hit: re-arm PAGE_GUARD on the IAT page */
        extern void agent_rearm_iat(void);
        agent_rearm_iat();
        ep->ContextRecord->EFlags&=~(DWORD)0x100;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* guarded page registry (max 32 pages) */
static PVOID g_pages[32]; static DWORD g_pages_prot[32]; static int g_npages;

static void arm_page(int idx){
    DWORD old;
    VirtualProtect(g_pages[idx],0x1000,g_pages_prot[idx]|PAGE_GUARD,&old);
}
void agent_rearm_iat(void){
    for(int i=0;i<g_npages;i++) arm_page(i);
}

/* ---- S5: RWX+MZ scan (own process; pe-sieve-lite) ---- */
static void scan_rwx_mz(void){
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char *p=NULL;
    char det[96];
    while(VirtualQuery(p,&mbi,sizeof mbi)){
        if(mbi.State==MEM_COMMIT&&
           (mbi.Protect&(PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY|PAGE_EXECUTE_READ))&&
           (mbi.Protect&(PAGE_READWRITE|PAGE_WRITECOPY))){
            /* executable+readable/writable region: scan for MZ/PE in first bytes */
            SIZE_T n=mbi.RegionSize;
            if(n>0x10000) n=0x10000;
            unsigned char *q=(unsigned char*)mbi.BaseAddress;
            for(SIZE_T i=0;i+0x40<n;i+=0x10){
                if(q[i]=='M'&&q[i+1]=='Z'&&(SIZE_T)(q[i+0x3C]+q[i+0x3D]*256)<n){
                    snprintf(det,sizeof det,"addr=%p size=%zx",q+i,n);
                    ev_push(2,"rwx-pe",det,GetCurrentThreadId());
                }
            }
        }
        p=(unsigned char*)mbi.BaseAddress+mbi.RegionSize;
        if((uintptr_t)p<0x7FFFFFFFFFFF00ULL) break;
    }
}

/* ---- entry ---- */
static DWORD WINAPI init_thread(LPVOID _unused){
    (void)_unused;
    scan_rwx_mz();
    ev_push(2,"scan-done",NULL,GetCurrentThreadId());
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    (void)hinst; (void)reserved;
    if(reason==DLL_PROCESS_ATTACH){
        g_pid=GetCurrentProcessId();
        char name[64];
        snprintf(name,sizeof name,"Local\\aecp-agent-%lu",(unsigned long)g_pid);
        g_map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,name);
        if(!g_map) return TRUE;   /* host not watching: stay passive */
        g_hdr=(agent_hdr*)MapViewOfFile(g_map,FILE_MAP_ALL_ACCESS,0,0,0);
        if(!g_hdr||g_hdr->magic!=AGENT_MAGIC){ g_hdr=NULL; return TRUE; }
        g_ring=(agent_ev*)((char*)g_hdr+sizeof(agent_hdr));
        DisableThreadLibraryCalls((HMODULE)hinst);
        /* S3: loader notifications */
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt){
            PLDR_REG reg=(PLDR_REG)(void*)GetProcAddress(nt,"LdrRegisterDllNotification");
            PVOID cookie=NULL;
            if(reg) reg(0,on_ldr_notify,NULL,&cookie);
        }
        /* S1: guard IAT pages of already-loaded modules (bounded) */
        AddVectoredExceptionHandler(1,veh_handler);
        HMODULE mods[128]; DWORD needed=0;
        if(EnumProcessModules_(GetCurrentProcess(),mods,sizeof mods,&needed)){
            DWORD n=needed/sizeof(HMODULE);
            for(DWORD i=0;i<n&&i<96;i++){
                /* locate IAT via import directory of loaded image */
                IMAGE_DOS_HEADER *dos=(IMAGE_DOS_HEADER*)mods[i];
                {
                    IMAGE_NT_HEADERS *nt2=(IMAGE_NT_HEADERS*)((char*)dos+dos->e_lfanew);
                    DWORD rva=nt2->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress;
                    DWORD sz=nt2->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size;
                    if(rva&&sz&&g_npages<32){
                        PVOID page=(char*)dos+rva;
                        DWORD old;
                        if(VirtualProtect(page,0x1000,PAGE_READONLY|PAGE_GUARD,&old)){
                            g_pages[g_npages]=page;
                            g_pages_prot[g_npages]=old&~PAGE_GUARD;
                            g_npages++;
                        }
                    }
                }
            }
        }
        /* S5 in background thread */
        CreateThread(NULL,0,init_thread,NULL,0,NULL);
        ev_push(3,"agent-attached",NULL,0);
    }
    return TRUE;
}
DWORD WINAPI agent_GetVersion(void){ return 0x1003; }
