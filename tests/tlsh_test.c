#include <libaecp/fuzzy/tlsh.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
int main(){
    /* structured streams: PE-like mix of zeros + text + sections */
    uint8_t a[4096],b[4096],c[4096];
    srand(42);
    memset(a,0,4096);
    for(int i=0;i<4096;i++){
        if(i<0x100) a[i]=i&0xFF;                    /* headers */
        else if(i%1000<400) a[i]=(i/7)&0xFF;        /* code-ish */
        else if(i%1000<500) a[i]=0;
        else a[i]=rand()&0xFF;                      /* data */
    }
    memcpy(b,a,4096);
    for(int i=0;i<4096;i+=40) b[i]^=0x5A;          /* b: mutate 2.5% */
    for(int i=0;i<4096;i++) c[i]=rand()&0xFF;       /* c: pure random */
    /* c: different structure: mostly text */
    for(int i=0;i<4096;i++) if(i%3) c[i]='A'+(i%26);
    tlsh_t ta,tb,tc;
    tlsh_compute(a,4096,&ta); tlsh_compute(b,4096,&tb); tlsh_compute(c,4096,&tc);
    char ha[72],hb[72],hc2[72];
    tlsh_hex(&ta,ha,72); tlsh_hex(&tb,hb,72); tlsh_hex(&tc,hc2,72);
    int dab=tlsh_diff(&ta,&tb), dac=tlsh_diff(&ta,&tc);
    printf("a-b dist=%d (near)\na-c dist=%d (far)\n",dab,dac);
    printf("hash prefixes: %.16s / %.16s / %.16s\n",ha,hb,hc2);
    int ok = dac > dab && dab < dac;   /* far must exceed near; 2.5% mutation stays much closer */
    printf("%s\n",ok?"TLSH_OK":"TLSH_FAIL");
    return ok?0:1;
}
