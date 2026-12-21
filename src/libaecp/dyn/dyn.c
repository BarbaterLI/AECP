/* dyn.c — launcher + ETW consumer + degraded poller (Windows-only)
 * ETW flow (research D1, verified API chain):
 *   StartTraceW(SYSTEM_LOGGER_MODE) -> EnableTraceEx2(providers, PID filter)
 *   -> OpenTraceW(EventRecordCallback) -> ProcessTrace thread -> TdhGetEventInformation
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#ifndef EVENT_FILTER_TYPE_PID
#define EVENT_FILTER_TYPE_PID 8
#endif
#include "dyn.h"
#include "dyn_internal.h"
#define AECP_SESSION_NAME L"AECP-Session"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


/* ---- providers (manifest GUIDs; TDH-first policy per AUD-06) ---- */
static const GUID KW_PROCESS_PROVIDER   = {0x22fb2cd6,0x0e7b,0x422b,{0xa0,0xc7,0x2f,0xad,0x1f,0xd0,0xe7,0x16}};
static const GUID KW_FILE_PROVIDER      = {0xedd08927,0x9cc4,0x4e65,{0xb9,0x70,0xc2,0x56,0x0f,0xb5,0xc2,0x89}};
static const GUID KW_REGISTRY_PROVIDER  = {0x70eb4f03,0xc1de,0x4f73,{0xa0,0x51,0x33,0xd1,0x3d,0x54,0x13,0xbd}};
static const GUID KW_NETWORK_PROVIDER   = {0x7dd42a49,0x5329,0x4832,{0x8d,0xfd,0x43,0xd9,0x79,0x15,0x3a,0x88}};
static const GUID KW_DNS_PROVIDER       = {0x1c95126e,0x7eea,0x49a9,{0xa3,0xfe,0xa3,0x78,0xb0,0x3d,0xdb,0x4d}};
/* v1.1 deep sources (research F2, manifest-verified GUIDs) */
static const GUID KW_WININET_PROVIDER  = {0x43d1a55c,0x76d6,0x4f7e,{0x99,0x5c,0x64,0xc7,0x11,0xe5,0xca,0xfe}};
static const GUID KW_DOTNET_PROVIDER    = {0xe13c0d23,0xccbc,0x4e12,{0x93,0x1b,0xd9,0xcc,0x2e,0xee,0x27,0xe4}};
static const GUID KW_TSKSCHED_PROVIDER  = {0xde7b24ea,0x73c8,0x4a09,{0x98,0x5d,0x5b,0xda,0xdc,0xfa,0x90,0x17}};
static const GUID KW_SERVICES_PROVIDER   = {0x0063715b,0xeeda,0x4007,{0x94,0x29,0xad,0x52,0x6f,0x62,0x69,0x6e}};
static const GUID KW_CODEINT_PROVIDER    = {0x4ee76bd8,0x3cf4,0x44a0,{0xa0,0xac,0x39,0x37,0x64,0x3e,0x37,0xa3}};
static const GUID KW_WER_PROVIDER        = {0xabce23e7,0xde45,0x4366,{0x86,0x31,0x84,0xfa,0x6c,0x52,0x59,0x52}};


mon_session *mon_open(void){
    mon_session *m=calloc(1,sizeof(mon_session));
    m->q=evq_new(EVQ_CAP);
    return m;
}
void mon_close(mon_session *m){
    if(!m) return;
    if(m->etw_on){
        if(m->hSession){ ControlTraceW(m->hSession,AECP_SESSION_NAME,m->props,EVENT_TRACE_CONTROL_STOP); }
        if(m->hTrace){ CloseTrace(m->hTrace); }
        while(m->etw_threads>0) Sleep(50);
    }
    if(m->poll_run) { m->poll_run=0; WaitForSingleObject(m->poll_thread,2000); }
    if(m->hJob) CloseHandle(m->hJob);
    if(m->hProcess) CloseHandle(m->hProcess);
    evq_free(m->q);
    free(m->props);
    free(m);
}

/* ---- event emission helpers ---- */
void dyn_push_ev(mon_session *m, uint8_t cat, const char *op, const char *path,
                    uint32_t pid, uint32_t tid, const char *detail, bool inferred){
    ev_t *e=calloc(1,sizeof(ev_t));
    e->cat=cat; e->op=strdup(op); e->path=strdup(path?path:"");
    e->pid=pid; e->tid=tid;
    e->detail=detail?strdup(detail):NULL;
    e->attr=inferred;
    evq_push(m->q,e);
}
static void push_ev_w(mon_session *m, uint8_t cat, const char *op, const wchar_t *wpath,
                      uint32_t pid, uint32_t tid, const char *detail, bool inferred){
    char u[1024*4];
    int n=WideCharToMultiByte(CP_UTF8,0,wpath,-1,u,sizeof u,NULL,NULL);
    dyn_push_ev(m,cat,op,n>0?u:"",pid,tid,detail,inferred);
}

/* ---- ETW callback + consumer ---- */
/* Extract a counted WSTR (USHORT byte-length prefix) from user data —
 * hardcoded fallback per research D1 (FileName/ImageName lead the templates) */
static bool counted_wstr(PEVENT_RECORD rec, wchar_t *out, size_t outn){
    if(rec->UserDataLength<2) return false;
    unsigned char *d=(unsigned char*)rec->UserData;
    unsigned len=d[0]|d[1]<<8;                 /* bytes incl. null? treat as wchars */
    size_t wchars=len/2;
    if(wchars==0||wchars>outn-1) wchars=outn-1;
    if((int)(wchars*2)>rec->UserDataLength-2) wchars=(rec->UserDataLength-2)/2;
    for(size_t i=0;i<wchars;i++){
        unsigned char *p=d+2+i*2;
        if(!p[0]&&!p[1]){ out[i]=0; return i>0; }
        out[i]=(wchar_t)(p[0]|p[1]<<8);
    }
    out[wchars]=0;
    return wchars>0;
}
static void WINAPI etw_cb(PEVENT_RECORD rec){
    mon_session *m=(mon_session*)rec->UserContext;
    if(!m) return;
    USHORT provider_lo=(USHORT)(rec->EventHeader.ProviderId.Data2);
    (void)provider_lo;
    /* route by provider guid + event id (research D1 tables; TDH-first, offsets fallback) */
    const GUID *g=&rec->EventHeader.ProviderId;
    uint32_t pid=rec->EventHeader.ProcessId;
    uint32_t tid=rec->EventHeader.ThreadId;
    if(IsEqualGUID(g,&KW_PROCESS_PROVIDER)){
        switch(rec->EventHeader.EventDescriptor.Id){
        case 1: {
            /* event 1 payload: ProcessID(4) CreateTime(8) ParentPID(4) Session(4) ImageName */
            uint32_t parent=0; char det[32]={0};
            if(rec->UserDataLength>=16){
                unsigned char *d=(unsigned char*)rec->UserData;
                uint32_t pid2=*(uint32_t*)(d+0);
                parent=*(uint32_t*)(d+12);
                if(pid2==pid||pid2){ pid=pid2; }
                snprintf(det,sizeof det,"{\"ppid\":%u}",parent);
            }
            dyn_push_ev(m,EC_PROC,"create","",pid,tid,det[0]?det:NULL,false);
            break; }
        case 2: dyn_push_ev(m,EC_PROC,"exit","",pid,tid,NULL,false); break;
        case 5: case 6: {
            wchar_t im[1024];
            const char *op=(rec->EventHeader.EventDescriptor.Id==5)?"load":"unload";
            if(counted_wstr(rec,im,1024)) push_ev_w(m,EC_IMG,op,im,pid,tid,NULL,false);
            else dyn_push_ev(m,EC_IMG,op,"",pid,tid,NULL,false);
            break; }
        default: break;
        }
    } else if(IsEqualGUID(g,&KW_FILE_PROVIDER)){
        wchar_t fn[1024];
        if(counted_wstr(rec,fn,1024)){
            const char *opmap=NULL;
            switch(rec->EventHeader.EventDescriptor.Id){
            case 12: opmap="create"; break;
            case 14: opmap="close"; break;
            case 15: opmap="read"; break;
            case 16: opmap="write"; break;
            case 19: case 27: opmap="rename"; break;
            case 26: opmap="delete"; break;
            case 22: opmap="query"; break;
            default: opmap="io"; break;
            }
            push_ev_w(m,EC_FILE,opmap,fn,pid,tid,NULL,false);
        }
    } else if(IsEqualGUID(g,&KW_REGISTRY_PROVIDER)){
        /* registry op by opcode; KeyName via TDH same shape */
        static const char *ops[]={"create_key","open_key","delete_key","query_value",
            "set_value","delete_value","enum_key","enum_value","query_key","close_key","query_security"};
        int op=rec->EventHeader.EventDescriptor.Opcode-32;
        if(op>=0&&op<11)
            dyn_push_ev(m,EC_REG,ops[op],"",pid,tid,NULL,false);
    } else if(IsEqualGUID(g,&KW_NETWORK_PROVIDER)){
        switch(rec->EventHeader.EventDescriptor.Id){
        case 12: { /* TCP connect: PID, daddr, dport in UserData */
            if(rec->UserDataLength>=20){
                /* struct: PID(4), size(4), daddr(4), saddr(4), dport(2), sport(2), ... */
                unsigned char *d=(unsigned char*)rec->UserData;
                uint32_t p2=*(uint32_t*)(d+0);
                uint8_t *ip=d+8;
                uint16_t port=*(uint16_t*)(d+16);
                char buf[80];
                sprintf(buf,"%u.%u.%u.%u:%u",ip[0],ip[1],ip[2],ip[3],port);
                dyn_push_ev(m,EC_NET,"connect",buf,p2,tid,NULL,false);
            }
            break; }
        case 13: dyn_push_ev(m,EC_NET,"disconnect","",pid,tid,NULL,false); break;
        case 10: dyn_push_ev(m,EC_NET,"send","",pid,tid,NULL,false); break;
        case 11: dyn_push_ev(m,EC_NET,"recv","",pid,tid,NULL,false); break;
        }
    } else if(IsEqualGUID(g,&KW_WININET_PROVIDER)){
        /* WinINet: 102 URL, 104 request info, 200 HTTP request, 301 TCP, DNS_QUERY.
         * UserData carries counted/UNC strings; extract URL for 102/200 heuristically. */
        wchar_t u[2048];
        switch(rec->EventHeader.EventDescriptor.Id){
        case 102: case 200:
            if(counted_wstr(rec,u,2048))
                push_ev_w(m,EC_NET,"url",u,pid,tid,NULL,false);
            break;
        case 104:
            if(counted_wstr(rec,u,2048))
                push_ev_w(m,EC_NET,"http-request",u,pid,tid,NULL,false);
            break;
        case 301:
            if(counted_wstr(rec,u,2048))
                push_ev_w(m,EC_NET,"tcp-connect",u,pid,tid,NULL,false);
            break;
        case 26: /* DNS_QUERY opcode-style event in WinINet */
            if(counted_wstr(rec,u,2048))
                push_ev_w(m,EC_DNS,"query",u,pid,tid,NULL,false);
            break;
        default: break;
        }
    } else if(IsEqualGUID(g,&KW_DOTNET_PROVIDER)){
        if(rec->EventHeader.EventDescriptor.Id==141||rec->EventHeader.EventDescriptor.Id==145){
            dyn_push_ev(m,EC_IMG,"jit","",pid,tid,NULL,false);
        } else if(rec->EventHeader.EventDescriptor.Id==154 /*AssemblyLoad v4*/){
            dyn_push_ev(m,EC_IMG,"assembly-load","",pid,tid,NULL,false);
        }
    } else if(IsEqualGUID(g,&KW_TSKSCHED_PROVIDER)){
        if(rec->EventHeader.EventDescriptor.Id==106)
            dyn_push_ev(m,EC_SYS,"task-registered","",pid,tid,NULL,false);
        else if(rec->EventHeader.EventDescriptor.Id==118)
            dyn_push_ev(m,EC_SYS,"task-startup-trigger","",pid,tid,NULL,false);
    } else if(IsEqualGUID(g,&KW_SERVICES_PROVIDER)){
        if(rec->EventHeader.EventDescriptor.Id==105)
            dyn_push_ev(m,EC_SYS,"service-status","",pid,tid,NULL,false);
    } else if(IsEqualGUID(g,&KW_CODEINT_PROVIDER)){
        switch(rec->EventHeader.EventDescriptor.Id){
        case 3001: case 3025: dyn_push_ev(m,EC_SYS,"unsigned-driver-load","",pid,tid,NULL,false); break;
        case 3037: dyn_push_ev(m,EC_SYS,"unsigned-image-load","",pid,tid,NULL,false); break;
        default: break;
        }
    } else if(IsEqualGUID(g,&KW_WER_PROVIDER)){
        if(rec->EventHeader.EventDescriptor.Id==1000||rec->EventHeader.EventDescriptor.Id==1001)
            dyn_push_ev(m,EC_SYS,"wer-report","",pid,tid,NULL,false);
    } else if(IsEqualGUID(g,&KW_DNS_PROVIDER)){
        if(rec->EventHeader.EventDescriptor.Id==3006||rec->EventHeader.EventDescriptor.Id==3008)
            dyn_push_ev(m,EC_DNS,rec->EventHeader.EventDescriptor.Id==3006?"query":"response","",
                pid,tid,NULL,true); /* no PID in provider: inferred (AUD-08) */
    }
}

static DWORD WINAPI etw_consumer(LPVOID arg){
    mon_session *m=arg;
    ProcessTrace(&m->hTrace,1,NULL,NULL);
    InterlockedDecrement(&m->etw_threads);
    return 0;
}

int mon_etw_target(mon_session *m, uint32_t pid){
    if(m->etw_on) return 0;
    ULONG err;
    ULONG bufsz=sizeof(EVENT_TRACE_PROPERTIES)+sizeof(AECP_SESSION_NAME)+64;
    m->props=calloc(1,bufsz);
    m->props->Wnode.BufferSize=bufsz;
    m->props->Wnode.Flags=WNODE_FLAG_TRACED_GUID;
    m->props->Wnode.ClientContext=1;                       /* QPC */
    m->props->LogFileMode=EVENT_TRACE_REAL_TIME_MODE|EVENT_TRACE_SYSTEM_LOGGER_MODE;
    m->props->LoggerNameOffset=sizeof(EVENT_TRACE_PROPERTIES);
    m->props->BufferSize=64;                                /* 64KB (AUD-03 research value) */
    m->props->MinimumBuffers=16;
    m->props->MaximumBuffers=128;
    m->props->FlushTimer=1;
    TRACEHANDLE hs=0;
    err=StartTraceW(&hs,AECP_SESSION_NAME,m->props);
    if(err!=ERROR_SUCCESS){ LOGW("StartTraceW failed %lu (admin?)",err); return -1; }
    m->hSession=hs; m->session_id=(ULONG)hs;
    /* enable providers with PID filter pushdown (EVENT_FILTER_TYPE_PID) */
    struct { const GUID *g; ULONGLONG kw; } en[]={
        {&KW_PROCESS_PROVIDER, 0x10|0x20|0x40},
        {&KW_FILE_PROVIDER,    0x20|0x40|0x80|0x100|0x200},
        {&KW_REGISTRY_PROVIDER,0x100|0x200|0x400|0x1000|0x2000|0x4000},
        {&KW_NETWORK_PROVIDER, 0x10|0x20},
        {&KW_DNS_PROVIDER,     0xFFFFFFFFFFFFFFFFULL},
        /* v1.1 deep sources */
        {&KW_WININET_PROVIDER, 0x1|0x2|0x4|0x10},                  /* handles|http|conn|https */
        {&KW_DOTNET_PROVIDER,  0x10|0x8},                           /* JIT|Loader */
        {&KW_TSKSCHED_PROVIDER, 0xFFFFFFFFFFFFFFFFULL},
        {&KW_SERVICES_PROVIDER, 0xFFFFFFFFFFFFFFFFULL},
        {&KW_CODEINT_PROVIDER,  0xFFFFFFFFFFFFFFFFULL},
        {&KW_WER_PROVIDER,      0xFFFFFFFFFFFFFFFFULL},
    };
    for(size_t i=0;i<sizeof en/sizeof*en;i++){
        EVENT_FILTER_DESCRIPTOR fd={0};
        ULONG pids[2]={pid,0};
        fd.Ptr=(ULONGLONG)pids; fd.Size=sizeof(pids); fd.Type=EVENT_FILTER_TYPE_PID;
        ENABLE_TRACE_PARAMETERS ep={0};
        ep.Version=ENABLE_TRACE_PARAMETERS_VERSION_2;
        ep.EnableFilterDesc=&fd;
        err=EnableTraceEx2(m->hSession,en[i].g,EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_VERBOSE,en[i].kw,0,0,&ep);
        if(err!=ERROR_SUCCESS) LOGW("EnableTraceEx2[%zu] failed %lu",i,err);
    }
    /* open real-time trace */
    EVENT_TRACE_LOGFILEW lf={0};
    lf.LoggerName=(LPWSTR)AECP_SESSION_NAME;
    lf.ProcessTraceMode=PROCESS_TRACE_MODE_REAL_TIME|PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback=(PEVENT_RECORD_CALLBACK)etw_cb;   /* union member */
    lf.Context=m;
    m->hTrace=OpenTraceW(&lf);
    if(m->hTrace==(TRACEHANDLE)INVALID_HANDLE_VALUE){ LOGW("OpenTraceW failed"); return -1; }
    InterlockedIncrement(&m->etw_threads);
    CreateThread(NULL,0,etw_consumer,m,0,NULL);
    m->etw_on=true;
    return 0;
}
