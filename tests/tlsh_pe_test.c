#include <libaecp/fuzzy/tlsh.h>
#include <libaecp/util/util.h>
#include <stdio.h>
#include <string.h>
int main(int argc,char**argv){
    if(argc<3) return 2;
    unsigned char *a,*b; size_t na,nb;
    if(fs_read_file(argv[1],&a,&na)!=AECP_OK||fs_read_file(argv[2],&b,&nb)!=AECP_OK) return 2;
    tlsh_t ta,tb;
    tlsh_compute(a,na,&ta); tlsh_compute(b,nb,&tb);
    printf("%s vs %s: dist=%d\n",argv[1],argv[2],tlsh_diff(&ta,&tb));
    return 0;
}
