/* cluster_cli.c — `aecp cluster <files...>`: TLSH + imphash + import-set clustering
 * (v1.2 family grouping: VT-style similarity clustering over our own scans) */
#include "../aecp.h"
#include "../libaecp/util/util.h"
#include "../libaecp/fuzzy/tlsh.h"
#include "../libaecp/pe/pe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

typedef struct {
    char *path;
    tlsh_t th;
    char imphash[33];
    char **imports; size_t ni;
    int cluster;      /* assigned group */
} fentry;

static int jaccard_str(char **a, size_t na, char **b, size_t nb){
    if(!na&&!nb) return 1;
    int inter=0,uni=0;
    for(size_t i=0;i<na;i++){
        bool inb=false;
        for(size_t j=0;j<nb;j++) if(!strcmp(a[i],b[j])){ inb=true; break; }
        if(inb) inter++; else uni++;
    }
    uni= (int)na+(int)nb-inter;
    return uni? (int)(100*inter/uni) : 100;
}

static int find_root(int *parent, int x){
    while(parent[x]!=x) x=parent[x];
    return x;
}
int aecp_do_cluster(int argc, char **argv){
    /* argv[0]=="cluster"; files from argv[1] */
    if(argc<2){ fprintf(stderr,"usage: aecp cluster <file...>\n"); return 1; }
    size_t n=(size_t)argc-1;
    fentry *e=calloc(n,sizeof(fentry));
    size_t loaded=0;
    for(size_t i=0;i<n;i++){
        pe_obj *p=pe_load(argv[i+1]);
        if(!p||!p->secs){ fprintf(stderr,"skip (not PE): %s\n",argv[i+1]); pe_free(p); continue; }
        pe_parse_all(p);
        e[loaded].path=strdup(argv[i+1]);
        tlsh_compute(p->data,p->size,&e[loaded].th);
        strcpy(e[loaded].imphash,p->imphash);
        e[loaded].ni=0;
        e[loaded].imports=calloc(p->nimp?p->nimp:1,sizeof(char*));
        for(size_t k=0;k<p->nimp;k++){
            char *dll=strdup(p->imports[k].dll);
            for(char *c=dll;*c;c++) *c=(char)tolower((unsigned char)*c);
            e[loaded].imports[e[loaded].ni++]=dll;
        }
        pe_free(p);
        loaded++;
    }
    if(loaded<2){ fprintf(stderr,"need >=2 valid PEs\n"); return 2; }
    /* clustering: union-find on pairwise similarity
     * same cluster if: tlsh dist < 300 OR imphash equal OR import jaccard >= 70% */
    int *parent=malloc(loaded*sizeof(int));
    for(size_t i=0;i<loaded;i++) parent[i]=(int)i;
    /* find/union helpers via macros */
    #define FIND(x_) find_root(parent,(x_))
    /* helper */
    for(size_t i=0;i<loaded;i++)
        for(size_t j=i+1;j<loaded;j++){
            int tl_d=tlsh_diff(&e[i].th,&e[j].th);
            bool same_imp=!strcmp(e[i].imphash,e[j].imphash) && e[i].imphash[0];
            int jac=jaccard_str(e[i].imports,e[i].ni,e[j].imports,e[j].ni);
            bool jac_ok = (e[i].ni>=4&&e[j].ni>=4&&jac>=70);
            bool same = (tl_d>=0&&tl_d<300)||same_imp||jac_ok;
            if(same){
                int a=FIND((int)i), b=FIND((int)j);
                if(a!=b) parent[a>b?b:a]= a>b?a:b;
            }
        }
    /* group and print */
    printf("family clustering of %zu files (TLSH<300 / imphash== / imports-Jaccard>=70%%):\n\n",loaded);
    int grp=0;
    bool *done=calloc(loaded,sizeof(bool));
    for(size_t i=0;i<loaded;i++){
        if(done[i]) continue;
        int root=FIND((int)i);
        printf("── family %d ",grp);
        {
            int members=0;
            for(size_t k=0;k<loaded;k++) if(FIND((int)k)==root) members++;
            printf("(%d members):\n",members);
        }
        for(size_t k=i;k<loaded;k++){
            if(done[k]||FIND((int)k)!=root) continue;
            done[k]=true;
            printf("   %s\n",e[k].path);
            if(k!=i&&tlsh_diff(&e[i].th,&e[k].th)>=0)
                printf("      tlsh-dist=%d imphash=%.8s imp-J=%.0f%%\n",
                    tlsh_diff(&e[i].th,&e[k].th),e[k].imphash,
                    jaccard_str(e[i].imports,e[i].ni,e[k].imports,e[k].ni)*1.0);
        }
        grp++;
        printf("\n");
    }
    printf("%d families from %zu files\n",grp,loaded);
    for(size_t i=0;i<loaded;i++){
        for(size_t k=0;k<e[i].ni;k++) free(e[i].imports[k]);
        free(e[i].imports); free(e[i].path);
    }
    free(e); free(parent); free(done);
    return 0;
}
