/* bin2h.c — embed a binary file as a C array (host-compiled build tool) */
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv){
    if(argc<4){ fprintf(stderr,"usage: bin2h <file> <sym> <out.h>\n"); return 1; }
    FILE *f=fopen(argv[1],"rb");
    if(!f){ perror(argv[1]); return 1; }
    FILE *o=fopen(argv[3],"wb");
    fprintf(o,"/* generated from %s — do not edit */\n",argv[1]);
    fprintf(o,"static const char %s[] = {\n",argv[2]);
    int c, n=0;
    while((c=fgetc(f))!=EOF){ fprintf(o,"%d,",c); if(++n%32==0) fprintf(o,"\n"); }
    fprintf(o,"0};\n#define %s_LEN ((unsigned)(sizeof(%s)-1))\n",argv[2],argv[2]);
    fclose(f); fclose(o);
    return 0;
}
