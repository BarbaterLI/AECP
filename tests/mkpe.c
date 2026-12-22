/* mkpe.c — deterministic minimal PE32+ generator for tests (platform independent) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static unsigned char b[0x2000];
static void w16(unsigned o,uint16_t v){ b[o]=v&0xFF; b[o+1]=v>>8; }
static void w32(unsigned o,uint32_t v){ b[o]=v; b[o+1]=v>>8; b[o+2]=v>>16; b[o+3]=v>>24; }
static uint32_t r32(unsigned o){ return b[o]|b[o+1]<<8|b[o+2]<<16|(uint32_t)b[o+3]<<24; }

/* layout: e_lfanew=0x80; opt header 0xF0; 2 sections; .text raw 0x400 sz 0x200;
 * .data raw 0x600 sz 0x400 (vaddr 0x2000); file end 0xA00 */
#define OH    0x98
#define DD    (OH+112)
#define SH    (OH+0xF0)
int main(int argc, char **argv){
    if(argc<3) return 1;
    const char *v=argv[2];
    memset(b,0,sizeof b);
    b[0]='M'; b[1]='Z'; w32(0x3C,0x80);
    b[0x80]='P'; b[1+0x80]='E'; b[2+0x80]=0; b[3+0x80]=0;
    w16(0x84,0x8664);              /* machine x64 */
    w16(0x86,2);                    /* nsec */
    w32(0x88,0x5AFE1234);           /* timestamp */
    w16(0x94,0xF0);                 /* optsz */
    w16(0x96,0x0002);               /* chars: EXECUTABLE_IMAGE */
    /* optional header */
    w16(OH,0x20B);                  /* PE32+ */
    w32(OH+16,0x1000);              /* entry rva -> .text */
    w32(OH+24,0x00400000);         /* image base (fits u32 slot) */
    w32(OH+32,0x1000); w32(OH+36,0x200);
    w16(OH+68,3);                   /* console */
    w16(OH+70,0x8160);              /* dllchars */
    w32(OH+108,16);                  /* numdirs */
    /* sections */
    strcpy((char*)b+SH,  ".text");
    w32(SH+8,0x200); w32(SH+12,0x1000); w32(SH+16,0x200); w32(SH+20,0x400);
    w32(SH+36,0x60000020);
    strcpy((char*)b+SH+40,".data");
    w32(SH+48,0x400); w32(SH+52,0x2000); w32(SH+56,0x400); w32(SH+60,0x600);
    w32(SH+76,0xC0000040);
    unsigned fileend=0xA00;
    /* entry code (x64): classic stack-string demo */
    b[0x400]=0x48; b[0x401]=0x31; b[0x402]=0xc0;                 /* xor rax,rax */
    b[0x403]=0x50;                                                  /* push rax */
    b[0x404]=0x48; b[0x405]=0xbb;                                   /* movabs rbx, imm64 */
    const char *sc="//bin/sh";
    for(int k=0;k<8;k++) b[0x406+k]=(unsigned char)sc[k];
    b[0x40E]=0x53;                                                  /* push rbx */
    b[0x40F]=0xff; b[0x410]=0x15; b[0x411]=0x32; b[0x412]=0x01;   /* call [rip+0x132] */
    /* ---- imports (dir1): 3 descriptors + terminator ---- */
    w32(0x600,0x20C0); w32(0x600+12,0x2060); w32(0x600+16,0x20C0);
    w32(0x614,0x20F8); w32(0x614+12,0x2080); w32(0x614+16,0x20F8);
    w32(0x628,0x2108); w32(0x628+12,0x20A0); w32(0x628+16,0x2108);
    strcpy((char*)b+0x660,"KERNEL32.dll");
    strcpy((char*)b+0x680,"USER32.dll");
    strcpy((char*)b+0x6A0,"ODD.dll");
    /* KERNEL32 OFT (5+term) */
    w32(0x6C0,0x2118); w32(0x6C4,0);
    w32(0x6C8,0x2138); w32(0x6CC,0);
    w32(0x6D0,0x2158); w32(0x6D4,0);
    w32(0x6D8,0x2178); w32(0x6DC,0);
    w32(0x6E0,0x2198); w32(0x6E4,0);
    w32(0x6E8,0); w32(0x6EC,0);
    /* USER32 OFT (1+term) */
    w32(0x6F8,0x21B8); w32(0x6FC,0);
    w32(0x700,0); w32(0x704,0);
    /* ODD OFT (1+term) */
    w32(0x708,0x21D8); w32(0x70C,0);
    w32(0x710,0); w32(0x714,0);
    /* IBNs */
    w32(0x718,0); strcpy((char*)b+0x71A,"ExitProcess");
    w32(0x738,0); strcpy((char*)b+0x73A,"WriteFile");
    w32(0x758,0); strcpy((char*)b+0x75A,"CreateFileA");
    w32(0x778,0); strcpy((char*)b+0x77A,"SetFileTime");
    w32(0x798,0); strcpy((char*)b+0x79A,"DeleteFileA");
    w32(0x7B8,0); strcpy((char*)b+0x7BA,"MessageBoxA");
    w32(0x7D8,0); strcpy((char*)b+0x7DA,"DoThing");
    w32(DD+8,0x2000); w32(DD+12,80);
    /* ---- variants ---- */
    if(!strcmp(v,"tls")){
        w32(DD+72,0x2100); w32(DD+76,24);     /* dir9 */
        w32(0x700,0); w32(0x704,0);           /* start/end */
        w32(0x708,0);                          /* idx */
        w32(0x718,0x2120); w32(0x71C,0);       /* callbacks rva (PE32+ +24) */
        w32(0x720,0x00400040); w32(0x724,0);  /* callback #1 */
    }
    if(!strcmp(v,"upxlike")){
        strcpy((char*)b+SH,"UPX0");
        strcpy((char*)b+SH+40,"UPX1");
        w32(SH+8,0); w32(SH+16,0);           /* UPX0 vsize=0 raw=0 */
        w32(OH+16,0x2000);                    /* entry into UPX1(last) */
        uint32_t seed=0x12345;
        for(unsigned i=0x800;i<0xA00;i++){ seed^=seed<<13; seed^=seed>>17; seed^=seed<<5; b[i]=(unsigned char)(seed>>24); }
        b[0x8F]='U';b[0x90]='P';b[0x91]='X';b[0x92]='!';
        strcpy((char*)b+0x71A,"LoadLibraryA");
        strcpy((char*)b+0x73A,"GetProcAddress");
        strcpy((char*)b+0x75A,"VirtualAlloc");
    }
    if(!strcmp(v,"overlay")) fileend+=0x1000;
    if(!strcmp(v,"rich")){
        /* algebraic: T = A + e1 + e2 + 0 + 0 = K  (parser sums [0,K_pos)) */
        unsigned richoff=0x50;
        uint32_t K=0xC0FFEE11;
        b[0x50]='R';b[0x51]='i';b[0x52]='c';b[0x53]='h';
        uint32_t A=0;
        for(unsigned q=0;q<richoff;q+=4) A+=r32(q);   /* [0,0x50): zeros + entries */
        A+=r32(0x50);                                   /* + "Rich" dword */
        /* entries region [0x40,0x50) currently zero; A above counted them as 0 */
        uint32_t e1=0x536E6144u^K;
        uint32_t e2=K-A-e1;
        w32(0x40,e1); w32(0x44,e2);
        w32(0x48,0); w32(0x4C,0);   /* tool=K,count=K xor to 0 */
        w32(0x54,K);
    }
    FILE *f=fopen(argv[1],"wb");
    if(!f) return 2;
    fwrite(b,1,fileend,f);
    fclose(f);
    return 0;
}
