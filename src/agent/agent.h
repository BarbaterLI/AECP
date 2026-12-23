/* agent.h — aecp-agent.dll: in-process analysis agent (v1.3-b)
 * S1 IAT PAGE_GUARD tracing / S3 LdrDllNotification / S5 RWX+MZ scan.
 * Defensive design: default OFF; loader warns; no code-page writes. */
#ifndef AECP_AGENT_H
#define AECP_AGENT_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

/* event ring shared with host (aecp.exe) via anonymous file mapping.
 * name: "Local\\aecp-agent-<pid>"; host creates+maps before launch. */
#if 0
#pragma pack(push,1)
typedef struct {
    volatile LONG   head;          /* agent writes; host reads */
    volatile LONG   tail;          /* host writes; agent reads */
    volatile LONG   dropped;
    volatile LONG   overflow;
    DWORD           pid;
    DWORD           magic;         /* 'AECA' */
    DWORD           cap;          /* number of slots */
} agent_hdr;

typedef struct {
    LARGE_INTEGER ts;             /* QPC at capture */
    DWORD  tid;
    BYTE   kind;                  /* 0 module 1 api-call 2 mem-find 3 tls 4 guard-hit */
    BYTE   flags;                 /* bit0: inferred */
    WORD   reserved;
    char   text[192];             /* "op|detail" nul-terminated */
} agent_ev;

#pragma pack(pop)
#endif

#define AGENT_MAGIC 0x41454341u   /* 'AECA' */

/* hook spec (JSON-driven, frida-trace-style minus JS):
 * aecp.exe reads hooks.json entries: {"module":"KERNEL32","func":"CreateFileW",
 * "arg0":"wstring","arg2":"dword",...} and passes count to agent; agent decodes
 * top-N per call via its builtin decoders. */
typedef struct {
    char module[32];
    char func[64];
    BYTE argfmt[8];               /* 'w'=wide str, 'a'=ansi, 'd'=dword, 'q'=qword, 'h'=handle, 0=end */
} agent_hookspec;

/* implemented in agent.c; exported for host pre-load queries */
DWORD WINAPI agent_GetVersion(void);
#endif
