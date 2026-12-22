/* sigs.c — DIE-style byte-signature database (v1.2)
 * Format per entry: {name, sev, start_offset, max_scan, hex pattern with ?? wildcards}
 * Pattern chars: hex pairs or "??" for wildcard. Matching per DIE/PEiD semantics. */
#include "rules.h"
#include <string.h>
#include <stdlib.h>

typedef struct {
    const char *name;       /* detected tool/packer */
    int sev;
    uint32_t at;            /* anchor offset (or 0=scan window from 0) */
    uint32_t window;        /* scan window size from anchor */
    const char *pat;         /* hex with ?? wildcards */
} aecp_sig;

static const aecp_sig SIGS[]={
{"UPX",3,0,1024,"555058"},
{"Nullsoft NSIS",1,0,4096,"efbeadde"},
{"Inno Setup",1,0,65536,"496e6e6f"},
{".NET",0,0,8192,"42534a42"},
{"Enigma",3,0,262144,"456e69676d61"},
{"MPRESS",3,0,1024,"4d5052455353"},
{"PECompact2",3,0,1024,"50454332"},
{"Themida",3,0,1024,"2e7468656d696461"},
{"VMProtect",3,0,1024,"2e766d70"},
{"PyInstaller",1,0,1048576,"4d4549"},
{"Go build",1,0,1048576,"676f312e"},
{"7-Zip SFX",1,0,131072,"377a5afbc8"},
{"RAR SFX",1,0,131072,"52617221"},
{"AutoIt",2,0,262144,"41335432"},
{"ASPack",3,0,1024,"2e61737061636b"},
{"Nullsoft",1,0,4096,"4e756c6c736f6674"},
{"UPX2",3,0,1024,"5550588121"},
{"WinRAR SFX",1,0,131072,"57696e524152"},
{"InstallShield",1,0,131072,"494e5354414c4c53"},
{"WinZip SFX",1,0,131072,"504b576170"},
{"Zip",0,0,131072,"504b03"},
{"GCC/MinGW",0,0,65536,"474343"},
{"MSVC Rich",0,0,1024,"44616e53"},
{"Nullsoft2",1,0,4096,"4e756c6c"},
};
#define NSIG2 ((int)(sizeof SIGS/sizeof*SIGS))

static int hexval(char c){
    if(c>='0'&&c<='9') return c-'0';
    if(c>='a'&&c<='f') return c-'a'+10;
    if(c>='A'&&c<='F') return c-'A'+10;
    return -1;
}
/* match pattern at data+off; pat pairs of hex or ?? */
static bool pat_match(const unsigned char *d, size_t dlen, size_t off, const char *pat){
    size_t po=0;
    while(pat[po]){
        if(pat[po]=='?'&&pat[po+1]=='?'){ po+=2; off++; continue; }
        int h=hexval(pat[po]), l=hexval(pat[po+1]);
        if(h<0||l<0) return false;
        if(off>=dlen) return false;
        if((d[off]>>4)!=h||(d[off]&0xF)!=l) return false;
        po+=2; off++;
    }
    return true;
}
int sigs_scan(const pe_obj *p, void (*hit)(const char *name,int sev,void *ctx), void *ctx){
    int n=0;
    for(int i=0;i<NSIG2;i++){
        const aecp_sig *s=&SIGS[i];
        size_t w=(size_t)s->at+s->window;
        if(w>p->size) w=p->size;
        bool found=false;
        for(size_t off=s->at;off+1<w&&!found;off++){
            /* stride 1; anchor-dot patterns could stride 4 but keep exact */
            if(pat_match(p->data,p->size,off,s->pat)) found=true;
        }
        if(found){ hit(s->name,s->sev,ctx); n++; }
    }
    return n;
}
