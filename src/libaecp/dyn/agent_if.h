/* agent_if.h — shared definitions between host and agent dll */
#ifndef AGENT_IF_H
#define AGENT_IF_H
#pragma pack(push,1)
typedef struct {
    volatile LONG head, tail, dropped, overflow;
    unsigned long pid;
    unsigned long magic;
    unsigned long cap;
} agent_hdr;
typedef struct {
    long long ts[2];          /* LARGE_INTEGER */
    unsigned long tid;
    unsigned char kind, flags;
    short reserved;
    char text[192];
} agent_ev;
#pragma pack(pop)
#define AGENT_MAGIC 0x41454341u
#endif
