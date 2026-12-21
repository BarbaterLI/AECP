#include <libaecp/fuzzy/tlsh.h>
#include <libaecp/util/util.h>
#include <stdio.h>
int main(){
    unsigned char *a; size_t n;
    fs_read_file("build/samples/plain.exe",&a,&n);
    tlsh_t x,y;
    tlsh_compute(a,n,&x); tlsh_compute(a,n,&y);
    printf("checksum %u/%u len %u/%u\n",x.checksum,y.checksum,x.len_l,y.len_l);
    printf("q %u,%u / %u,%u\n",x.q_ratio[0],x.q_ratio[1],y.q_ratio[0],y.q_ratio[1]);
    int nb=0,nc=0;
    for(int i=0;i<128;i++){
        if(x.buckets[i]!=y.buckets[i]) nb++;
        if(x.chosen[i]!=y.chosen[i]) nc++;
    }
    printf("bucket diffs=%d chosen diffs=%d\n",nb,nc);
    return 0;
}
