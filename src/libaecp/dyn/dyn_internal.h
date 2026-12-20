#ifndef AECP_DYN_INT
#define AECP_DYN_INT
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
struct mon_session {
    evq *q;
    uint32_t target_pid;
    HANDLE hProcess, hJob, hThread;
    DWORD child_pid;
    bool etw_on;
    TRACEHANDLE hSession, hTrace;
    ULONG session_id;
    EVENT_TRACE_PROPERTIES *props;
    volatile LONG etw_threads;
    bool done; uint32_t exit_code;
    HANDLE poll_thread; volatile LONG poll_run;
    char **base_run; size_t nbase;
};
#endif
