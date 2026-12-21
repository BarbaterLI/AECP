#include <libaecp/fuzzy/tlsh.h>
#include <libaecp/util/util.h>
#include <stdio.h>
int main(){
    unsigned char *a; size_t n;
    fs_read_file("build/samples/plain.exe",&a,&n);
    tlsh_t x,y;
    tlsh_compute(a,n,&x); tlsh_compute(a,n,&y);
    printf("dist same-call: %d\n", tlsh_diff(&x,&y));
    printf("valid %d %d\n", x.valid,y.valid);
    return 0;
}
