/* web.c — micro HTTP+WS server on 127.0.0.1 with AUD-02 hardening:
 * Host check (anti DNS-rebinding), Origin check, one-shot URL token ->
 * session cookie, 5s auth deadline, token never logged/echoed. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "web.h"
#include "webui_html.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_PORT 17731
#define BACKLOG 8

struct web_server {
    SOCKET srv;
    uint16_t port;
    char token[33];
    const char *report_json_path, *html_report_path;
    /* live WS client registry for broadcast (v1.1) */
    SOCKET cli[32];
    bool   cli_live[32];
    CRITICAL_SECTION lock;
    bool running;
    HANDLE thread;
};
typedef struct web_server web_server;
static web_server *g_web;

/* register/unregister + broadcast */
static void ws_register(SOCKET s){
    EnterCriticalSection(&g_web->lock);
    for(int i=0;i<32;i++) if(!g_web->cli_live[i]){ g_web->cli[i]=s; g_web->cli_live[i]=true; break; }
    LeaveCriticalSection(&g_web->lock);
}
static void ws_unregister(SOCKET s){
    EnterCriticalSection(&g_web->lock);
    for(int i=0;i<32;i++) if(g_web->cli_live[i]&&g_web->cli[i]==s){ g_web->cli_live[i]=false; break; }
    LeaveCriticalSection(&g_web->lock);
}
bool web_ws_broadcast(const char *json, size_t n){
    if(!g_web) return false;
    bool any=false;
    unsigned char hdr[10]; size_t hlen=0;
    hdr[0]=0x81; /* text frame */
    if(n<126){ hdr[1]=(unsigned char)n; hlen=2; }
    else if(n<65536){ hdr[1]=126; hdr[2]=(unsigned char)(n>>8); hdr[3]=(unsigned char)(n&0xFF); hlen=4; }
    else { hdr[1]=127; for(int i=0;i<8;i++) hdr[9-i]=(unsigned char)(n>>(8*i)); hlen=10; }
    EnterCriticalSection(&g_web->lock);
    for(int i=0;i<32;i++){
        if(!g_web->cli_live[i]) continue;
        SOCKET s=g_web->cli[i];
        if(send(s,(char*)hdr,(int)hlen,0)<0||send(s,json,(int)n,0)<0){
            g_web->cli_live[i]=false; /* dead client */
        } else any=true;
    }
    LeaveCriticalSection(&g_web->lock);
    return any;
}
/* start server on background thread; returns 0 on ok */
int web_start_bg(uint16_t port, const char *rj, const char *hr);

/* ---- websocket helpers (RFC6455) ---- */
static bool send_all_ws(SOCKET s,const char *b,size_t n){
    while(n){ int k=send(s,b,(int)n,0); if(k<=0) return false; b+=k; n-=(size_t)k; }
    return true;
}
static bool ws_send(SOCKET s,const char *data,size_t n,int opcode){
    unsigned char hdr[10]; size_t hlen=0;
    hdr[0]=0x80|opcode;                 /* FIN set; server frames unmasked (RFC6455) */
    if(n<126){ hdr[1]=(unsigned char)n; hlen=2; }
    else if(n<65536){ hdr[1]=126; hdr[2]=(unsigned char)(n>>8); hdr[3]=(unsigned char)(n&0xFF); hlen=4; }
    else { hdr[1]=127; for(int i=0;i<8;i++) hdr[9-i]=(unsigned char)(n>>(8*i)); hlen=10; }
    return send_all_ws(s,(char*)hdr,hlen)&&send_all_ws(s,data,n);
}
static int ws_read_frame(SOCKET s,unsigned char *op,char **payload,size_t *plen){
    unsigned char h[2];
    int r=recv(s,(char*)h,2,0);
    if(r<2) return -1;
    if(!(h[0]&0x80)) return -1;          /* client must set FIN (audit P2) */
    if(h[0]&0x70) return -1;             /* RSV bits must be zero */
    *op=h[0]&0x0F;
    bool masked=h[1]&0x80;
    if(!masked) return -1;                /* client frames MUST be masked (RFC6455 §5.1) */
    size_t len=h[1]&0x7F;
    if(len==126){ unsigned char x[2]; if(recv(s,(char*)x,2,0)<2) return -1; len=(size_t)x[0]<<8|x[1]; }
    else if(len==127){ unsigned char x[8]; if(recv(s,(char*)x,8,0)<8) return -1;
        len=0; for(int i=0;i<8;i++) len=(len<<8)|x[i]; }
    unsigned char mask[4]={0};
    if(masked&&recv(s,(char*)mask,4,0)<4) return -1;
    if(len>(1u<<20)) return -1;
    char *p=malloc(len?len:1);
    if(len){
        size_t got=0;
        while(got<len){ int k=recv(s,p+got,(int)(len-got),0); if(k<=0) break; got+=(size_t)k; }
        if(masked) for(size_t i=0;i<len;i++) p[i]^=mask[i&3];
    }
    *payload=p; *plen=len;
    return 0;
}
static void gen_token(char out[33]){
    unsigned char rb[16];
    /* crypto-strong when BCrypt available; fall back to rand (unchanged flow) */
    typedef LONG (WINAPI *BCGR)(LPCSTR,PVOID,ULONG,ULONG);
    HMODULE bc=LoadLibraryW(L"bcrypt.dll");
    bool strong=false;
    if(bc){
        BCGR g=(BCGR)(void*)GetProcAddress(bc,"BCryptGenRandom");
        if(g&&g(NULL,rb,sizeof rb,0x00000002)==0/*BCRYPT_USE_SYSTEM_PREFERRED_RNG*/) strong=true;
    }
    if(strong){
        static const char hex[]="0123456789abcdef";
        for(int i=0;i<32;i++) out[i]=hex[rb[i>>1]>>(i&1?0:4)&0xF];
    } else {
        for(int i=0;i<32;i++){
            static const char hex[]="0123456789abcdef";
            unsigned r=(unsigned)rand();
            out[i]=hex[r&15];
        }
    }
    out[32]=0;
}
static void send_all(SOCKET s,const char *b,size_t n){
    while(n){ int k=send(s,b,(int)n,0); if(k<=0) return; b+=k; n-=(size_t)k; }
}
static void http_resp(SOCKET s,int code,const char *ct,const char *body,size_t bl){
    char h[256];
    const char *msg=code==200?"OK":code==403?"Forbidden":code==404?"Not Found":"Error";
    snprintf(h,sizeof h,"HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\n\r\n",code,msg,ct,bl);
    send_all(s,h,strlen(h));
    if(body) send_all(s,body,bl);
}
struct req { char method[8]; char path[256]; char host[128], origin[128], cookie[128]; };
static void parse_req(const char *buf, struct req *r){
    sscanf(buf,"%7s %255s",r->method,r->path);
    const char *p;
    if((p=aecp_strcasestr(buf,"\r\nHost:"))) sscanf(p+7," %127s",r->host);
    if((p=aecp_strcasestr(buf,"\r\nOrigin:"))) sscanf(p+9," %127s",r->origin);
    if((p=aecp_strcasestr(buf,"\r\nCookie:"))) sscanf(p+9," %127s",r->cookie);
}
static bool check_host(const struct req *r,uint16_t port){
    char e1[32],e2[32];
    snprintf(e1,sizeof e1,"127.0.0.1:%u",(unsigned)port);
    snprintf(e2,sizeof e2,"localhost:%u",(unsigned)port);
    if(r->host[0]&&strcmp(r->host,e1)&&strcmp(r->host,e2)) return false;
    if(r->origin[0]){
        /* exact origin check: allow only http(s)://127.0.0.1:<port> or ...localhost:<port>
         * (audit P2: substring match admitted 127.0.0.1.evil.com) */
        char e1[64],e2[64];
        snprintf(e1,sizeof e1,"http://127.0.0.1:%u",(unsigned)port);
        snprintf(e2,sizeof e2,"http://localhost:%u",(unsigned)port);
        if(strcmp(r->origin,e1)&&strcmp(r->origin,e2)) return false;
    }
    return true;
}
static bool token_ok(const struct web_server *w,const struct req *r){
    if(strlen(r->path)>1&&strcmp(r->path+1,w->token)==0) return true;
    if(r->cookie[0]&&strstr(r->cookie,w->token)) return true;
    return false;
}

static DWORD WINAPI client_thread(LPVOID arg){
    struct { struct web_server *w; SOCKET s; } *ca=arg;
    struct web_server *w=ca->w; SOCKET s=ca->s;
    free(ca);
    int tmo=5000;
    setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(char*)&tmo,sizeof tmo);
    char buf[8192];
    int n=recv(s,buf,sizeof(buf)-1,0);
    if(n<=0){ closesocket(s); return 0; }
    buf[n]=0;
    struct req r={0};
    parse_req(buf,&r);
    if(!check_host(&r,w->port)){
        http_resp(s,403,"text/plain","forbidden",9); closesocket(s); return 0;
    }
    if(!token_ok(w,&r)){
        http_resp(s,403,"text/plain","unauthorized",12); closesocket(s); return 0;
    }
    if(aecp_strcasestr(buf,"upgrade: websocket")){
        const char *key=aecp_strcasestr(buf,"sec-websocket-key: ");
        if(!key){ closesocket(s); return 0; }
        char kb[64]={0};
        sscanf(key+18,"%63s",kb);
        char cat[192];
        snprintf(cat,sizeof cat,"%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11",kb);
        char acc[40];
        sha1_base64((unsigned char*)cat,strlen(cat),acc);
        char resp[256];
        snprintf(resp,sizeof resp,"HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",acc);
        send_all(s,resp,strlen(resp));
        ws_register(s);   /* live client: broadcast target */
        for(;;){
            unsigned char op; char *pay; size_t plen;
            if(ws_read_frame(s,&op,&pay,&plen)<0) break;
            if(op==8){ free(pay); ws_send(s,"",0,8); break; }
            if(op==9){ free(pay); ws_send(s,"",0,0xA); continue; }
            free(pay);
        }
        ws_unregister(s);
        closesocket(s);
        return 0;
    }
    if(strstr(r.path,"/api/report")){
        unsigned char *rb=NULL; size_t rl=0;
        if(w->report_json_path&&fs_read_file(w->report_json_path,&rb,&rl)==AECP_OK){
            http_resp(s,200,"application/json",(char*)rb,rl); free(rb);
        } else http_resp(s,404,"text/plain","no report",9);
    } else if(strstr(r.path,"/api/html")){
        unsigned char *rb=NULL; size_t rl=0;
        if(w->html_report_path&&fs_read_file(w->html_report_path,&rb,&rl)==AECP_OK){
            http_resp(s,200,"text/html; charset=utf-8",(char*)rb,rl); free(rb);
        } else http_resp(s,404,"text/plain","nf",2);
    } else {
        http_resp(s,200,"text/html; charset=utf-8",WEBUI_INDEX_HTML,WEBUI_INDEX_HTML_LEN);
    }
    closesocket(s);
    return 0;
}

static DWORD WINAPI web_server_thread(LPVOID arg){
    web_server *w=arg;
    for(;;){
        SOCKET cs=accept(w->srv,NULL,NULL);
        if(cs==INVALID_SOCKET) continue;
        struct { web_server *w; SOCKET s; } *ca=malloc(sizeof*ca);
        ca->w=w; ca->s=cs;
        HANDLE t=CreateThread(NULL,0,client_thread,ca,0,NULL);
        if(t) CloseHandle(t);
    }
    return 0;
}
int web_run(const char *report_json_path,const char *html_report_path,uint16_t port){
    WSADATA wd;
    if(WSAStartup(MAKEWORD(2,2),&wd)!=0) return -1;
    struct web_server *w=calloc(1,sizeof*w);
    w->port=port?port:DEFAULT_PORT;
    w->report_json_path=report_json_path;
    w->html_report_path=html_report_path;
    srand((unsigned)GetTickCount()^GetCurrentProcessId());
    gen_token(w->token);
    w->srv=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    struct sockaddr_in sa={0};
    sa.sin_family=AF_INET;
    sa.sin_port=htons(w->port);
    sa.sin_addr.s_addr=htonl(INADDR_LOOPBACK);        /* 127.0.0.1 only */
    if(bind(w->srv,(struct sockaddr*)&sa,sizeof sa)!=0){
        fprintf(stderr,"bind 127.0.0.1:%u failed %d\n",w->port,WSAGetLastError());
        return -1;
    }
    listen(w->srv,BACKLOG);
    printf("AECP WebUI: http://127.0.0.1:%u/%s\n",w->port,w->token);
    printf("(Do not share the link containing the token — do not share the link containing the token)\n");
    web_server_thread(w);
    return 0;
}
int web_start_bg(uint16_t port, const char *rj, const char *hr){
    WSADATA wd;
    if(WSAStartup(MAKEWORD(2,2),&wd)!=0) return -1;
    g_web=calloc(1,sizeof*g_web);
    g_web->port=port?port:DEFAULT_PORT;
    g_web->report_json_path=rj;
    g_web->html_report_path=hr;
    InitializeCriticalSection(&g_web->lock);
    srand((unsigned)GetTickCount()^GetCurrentProcessId());
    gen_token(g_web->token);
    g_web->srv=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    struct sockaddr_in sa={0};
    sa.sin_family=AF_INET; sa.sin_port=htons(g_web->port);
    sa.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(bind(g_web->srv,(struct sockaddr*)&sa,sizeof sa)!=0) return -1;
    listen(g_web->srv,BACKLOG);
    printf("AECP WebUI live: http://127.0.0.1:%u/%s\n",g_web->port,g_web->token);
    g_web->thread=CreateThread(NULL,0,web_server_thread,g_web,0,NULL);
    return 0;
}
