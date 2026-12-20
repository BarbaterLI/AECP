/* hashes.c — MD5, SHA-1, SHA-256 (standard public-domain style implementations) */
#include "util.h"
#include <string.h>
#include <stdio.h>
#include <math.h>

/* ============ MD5 ============ */
/* K[i] = floor(2^32 * |sin(i+1)|) per RFC 1321 — computed, exact */
static uint32_t md5_k[64];
static void md5_k_init(void){
    static bool done=false; if(done) return;
    for(int i=0;i<64;i++){
        double v=floor(4294967296.0*fabs(sin((double)(i+1))));
        md5_k[i]=(uint32_t)v;
    }
    done=true;
}
static const uint32_t md5_sh[64]={
7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
5, 9,14,20,5, 9,14,20,5, 9,14,20,5, 9,14,20,
4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
#define ROL(x,c) (((x)<<(c))|((x)>>(32-(c))))
typedef struct { uint32_t h[4]; uint64_t len; unsigned char buf[64]; size_t bl; } md5c;
static void md5_block(md5c *c, const unsigned char *p){
    uint32_t a=c->h[0],b=c->h[1],d=c->h[2],e=c->h[3],m[16],f,g,t;
    for(int i=0;i<16;i++)
        m[i]=p[i*4]|(p[i*4+1]<<8)|(p[i*4+2]<<16)|((uint32_t)p[i*4+3]<<24);
    for(int i=0;i<64;i++){
        if(i<16){ f=(b&d)|(~b&e); g=(uint32_t)i; }
        else if(i<32){ f=(b&e)|(d&~e); g=(5u*(uint32_t)i+1)&15; }
        else if(i<48){ f=b^d^e; g=(3u*(uint32_t)i+5)&15; }
        else { f=d^(b|~e); g=(7u*(uint32_t)i)&15; }
        t=e; e=d; d=b;
        b=b+ROL(a+f+md5_k[i]+m[g],md5_sh[i]);
        a=t;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=d; c->h[3]+=e;
}
static void md5_update(md5c *c, const unsigned char *p, size_t n){
    c->len+=n;
    if(c->bl){ size_t take=64-c->bl< n?64-c->bl:n;
        memcpy(c->buf+c->bl,p,take); c->bl+=take; p+=take; n-=take;
        if(c->bl==64){ md5_block(c,c->buf); c->bl=0; } }
    while(n>=64){ md5_block(c,p); p+=64; n-=64; }
    if(n){ memcpy(c->buf,p,n); c->bl=n; }
}
static void md5_final(md5c *c, unsigned char out[16]){
    uint64_t bits=c->len*8;
    unsigned char pad[72]; size_t padlen=(c->bl<56)?56-c->bl:120-c->bl;
    memset(pad,0,sizeof pad); pad[0]=0x80;
    md5_update(c,pad,padlen);
    unsigned char lb[8]; for(int i=0;i<8;i++) lb[i]=(unsigned char)(bits>>(8*i));
    md5_update(c,lb,8);
    for(int i=0;i<4;i++){ out[i*4]=c->h[i]; out[i*4+1]=c->h[i]>>8;
        out[i*4+2]=c->h[i]>>16; out[i*4+3]=c->h[i]>>24; }
}
void md5_buf(const unsigned char *d, size_t n, unsigned char out[16]){
    md5_k_init();
    md5c c; c.h[0]=0x67452301;c.h[1]=0xefcdab89;c.h[2]=0x98badcfe;c.h[3]=0x10325476;
    c.len=0;c.bl=0; md5_update(&c,d,n); md5_final(&c,out);
}
static void hex(const unsigned char *p, size_t n, char *out){
    for(size_t i=0;i<n;i++){ sprintf(out+i*2,"%02x",p[i]); }
    out[n*2]=0;
}
void md5_hex(const unsigned char *d, size_t n, char out[33]){
    unsigned char h[16]; md5_buf(d,n,h); hex(h,16,out); }

/* ============ SHA-1 ============ */
typedef struct { uint32_t h[5]; uint64_t len; unsigned char buf[64]; size_t bl; } sha1c;
static void sha1_block(sha1c *c, const unsigned char *p){
    uint32_t w[80],a,b,d,e,t;
    for(int i=0;i<16;i++)
        w[i]=(p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
    for(int i=16;i<80;i++){
        t=w[i-3]^w[i-8]^w[i-14]^w[i-16];
        w[i]=ROL(t,1);
    }
    a=c->h[0];b=c->h[1];d=c->h[2];e=c->h[3];t=c->h[4];
    for(int i=0;i<80;i++){
        uint32_t f,k;
        if(i<20){ f=(b&d)|(~b&e); k=0x5a827999; }
        else if(i<40){ f=b^d^e; k=0x6ed9eba1; }
        else if(i<60){ f=(b&d)|(b&e)|(d&e); k=0x8f1bbcdc; }
        else { f=b^d^e; k=0xca62c1d6; }
        uint32_t tmp=t+ROL(a,5)+f+k+w[i];
        t=e; e=d; d=ROL(b,30); b=a; a=tmp;
    }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=d;c->h[3]+=e;c->h[4]+=t;
}
static void sha1_update(sha1c *c, const unsigned char *p, size_t n){
    c->len+=n;
    if(c->bl){ size_t take=64-c->bl<n?64-c->bl:n;
        memcpy(c->buf+c->bl,p,take); c->bl+=take; p+=take; n-=take;
        if(c->bl==64){ sha1_block(c,c->buf); c->bl=0; } }
    while(n>=64){ sha1_block(c,p); p+=64; n-=64; }
    if(n){ memcpy(c->buf,p,n); c->bl=n; }
}
static void sha1_final(sha1c *c, unsigned char out[20]){
    uint64_t bits=c->len*8;
    unsigned char pad[72]; size_t padlen=(c->bl<56)?56-c->bl:120-c->bl;
    memset(pad,0,sizeof pad); pad[0]=0x80;
    sha1_update(c,pad,padlen);
    unsigned char lb[8]; for(int i=0;i<8;i++) lb[i]=(unsigned char)(bits>>(8*(7-i)));
    sha1_update(c,lb,8);
    for(int i=0;i<5;i++){ out[i*4]=c->h[i]>>24; out[i*4+1]=c->h[i]>>16;
        out[i*4+2]=c->h[i]>>8; out[i*4+3]=c->h[i]; }
}
void sha1_buf(const unsigned char *d, size_t n, unsigned char out[20]){
    sha1c c; c.h[0]=0x67452301;c.h[1]=0xefcdab89;c.h[2]=0x98badcfe;
    c.h[3]=0x10325476;c.h[4]=0xc3d2e1f0; c.len=0;c.bl=0;
    sha1_update(&c,d,n); sha1_final(&c,out);
}
static const char b64t[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64(const unsigned char *p, size_t n, char *out){
    size_t o=0,i;
    for(i=0;i+3<=n;i+=3){
        out[o++]=b64t[p[i]>>2]; out[o++]=b64t[(p[i]&3)<<4|p[i+1]>>4];
        out[o++]=b64t[(p[i+1]&15)<<2|p[i+2]>>6]; out[o++]=b64t[p[i+2]&63]; }
    if(n-i==1){ out[o++]=b64t[p[i]>>2]; out[o++]=b64t[(p[i]&3)<<4]; out[o++]='='; out[o++]='='; }
    else if(n-i==2){ out[o++]=b64t[p[i]>>2]; out[o++]=b64t[(p[i]&3)<<4|p[i+1]>>4];
        out[o++]=b64t[(p[i+1]&15)<<2]; out[o++]='='; }
    out[o]=0;
}
void sha1_base64(const unsigned char *d, size_t n, char out[29]){
    unsigned char h[20]; sha1_buf(d,n,h); b64(h,20,out); }

/* ============ SHA-256 ============ */
static const uint32_t sha256_k[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t bl; } sha2c;
#define ROR(x,c) (((x)>>(c))|((x)<<(32-(c))))
static void sha256_block(sha2c *st, const unsigned char *p){
    uint32_t w[64],a,b,c,d,e,f,g,h,t1,t2;
    for(int i=0;i<16;i++)
        w[i]=(p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
    for(int i=16;i<64;i++){
        uint32_t s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    a=st->h[0];b=st->h[1];c=st->h[2];d=st->h[3];e=st->h[4];f=st->h[5];
    g=st->h[6];h=st->h[7];
    for(int i=0;i<64;i++){
        uint32_t S1=ROR(e,6)^ROR(e,11)^ROR(e,25);
        uint32_t ch=(e&f)^(~e&g);
        t1=h+S1+ch+sha256_k[i]+w[i];
        uint32_t S0=ROR(a,2)^ROR(a,13)^ROR(a,22);
        uint32_t maj=(a&b)^(a&c)^(b&c);
        t2=S0+maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st->h[0]+=a;st->h[1]+=b;st->h[2]+=c;st->h[3]+=d;
    st->h[4]+=e;st->h[5]+=f;st->h[6]+=g;st->h[7]+=h;
}
static void sha256_update(sha2c *c, const unsigned char *p, size_t n){
    c->len+=n;
    if(c->bl){ size_t take=64-c->bl<n?64-c->bl:n;
        memcpy(c->buf+c->bl,p,take); c->bl+=take; p+=take; n-=take;
        if(c->bl==64){ sha256_block(c,c->buf); c->bl=0; } }
    while(n>=64){ sha256_block(c,p); p+=64; n-=64; }
    if(n){ memcpy(c->buf,p,n); c->bl=n; }
}
static void sha256_final(sha2c *c, unsigned char out[32]){
    uint64_t bits=c->len*8;
    unsigned char pad[72]; size_t padlen=(c->bl<56)?56-c->bl:120-c->bl;
    memset(pad,0,sizeof pad); pad[0]=0x80;
    sha256_update(c,pad,padlen);
    unsigned char lb[8]; for(int i=0;i<8;i++) lb[i]=(unsigned char)(bits>>(8*(7-i)));
    sha256_update(c,lb,8);
    for(int i=0;i<8;i++){ out[i*4]=c->h[i]>>24; out[i*4+1]=c->h[i]>>16;
        out[i*4+2]=c->h[i]>>8; out[i*4+3]=c->h[i]; }
}
void sha256_buf(const unsigned char *d, size_t n, unsigned char out[32]){
    sha2c c; static const uint32_t iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c.h,iv,32); c.len=0;c.bl=0;
    sha256_update(&c,d,n); sha256_final(&c,out);
}
void sha256_hex(const unsigned char *d, size_t n, char out[65]){
    unsigned char h[32]; sha256_buf(d,n,h); hex(h,32,out); }
