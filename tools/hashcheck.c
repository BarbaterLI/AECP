#include <aecp.h>
#include <libaecp/util/util.h>
#include <stdio.h>
#include <string.h>
int main(){
    char m[33],s[65];
    md5_hex((const unsigned char*)"abc",3,m);
    printf("md5(abc)=%s %s\n",m,!strcmp(m,"900150983cd24fb0d6963f7d28e17f72")?"OK":"FAIL");
    sha256_hex((const unsigned char*)"abc",3,s);
    printf("sha256(abc)=%s %s\n",s,
      !strcmp(s,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")?"OK":"FAIL");
    md5_hex((const unsigned char*)"",0,m);
    printf("md5(empty)=%s %s\n",m,!strcmp(m,"d41d8cd98f00b204e9800998ecf8427e")?"OK":"FAIL");
    return 0;
}
