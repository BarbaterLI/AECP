#include <libaecp/util/bdna.h>
#include <stdio.h>
#include <string.h>
int main(){
    /* two similar streams, one divergent */
    bdna_cap *a=bdna_cap_new(), *b=bdna_cap_new(), *d=bdna_cap_new();
    const char *ops[6]={"create","write","write","close","connect","query"};
    uint8_t cats[6]={EC_FILE,EC_FILE,EC_FILE,EC_FILE,EC_NET,EC_DNS};
    for(int i=0;i<6;i++){ bdna_cap_feed(a,cats[i],ops[i]); bdna_cap_feed(b,cats[i],ops[i]); }
    bdna_cap_feed(d,EC_REG,"set"); bdna_cap_feed(d,EC_REG,"set");
    bdna_cap_feed(d,EC_FILE,"create"); bdna_cap_feed(d,EC_FILE,"delete");
    bdna_t da,db,dd; double jac_ab,jac_ad;
    bdna_cap_cmp(a,b,&da,&db,&jac_ab);
    bdna_cap_cmp(a,d,&da,&dd,&jac_ad);
    printf("A-B jaccard=%.3f (expect 1.0)\n",jac_ab);
    printf("A-D jaccard=%.3f (expect low)\n",jac_ad);
    printf("seq_hash a=%llx b=%llx (equal=%d)\n",
        (unsigned long long)da.seq_hash,(unsigned long long)db.seq_hash,
        da.seq_hash==db.seq_hash);
    int ok = jac_ab>0.999 && jac_ad<0.5 && da.seq_hash==db.seq_hash && da.seq_hash!=dd.seq_hash;
    printf("%s\n",ok?"BDNA_OK":"BDNA_FAIL");
    bdna_cap_free(a);bdna_cap_free(b);bdna_cap_free(d);
    return ok?0:1;
}
