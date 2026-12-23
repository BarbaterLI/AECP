/* graph.c — recursive dependency graph build + DOT export */
#include "depend.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

static void add_node(dep_graph *g, dep_node n){ g->nodes=realloc(g->nodes,(g->n+1)*sizeof(dep_node));
    g->nodes[g->n++]=n; }
static void add_edge(dep_graph *g, int f, int t){
    g->edges=realloc(g->edges,(g->ne+1)*sizeof(dep_edge));
    g->edges[g->ne].from=f; g->edges[g->ne].to=t; g->ne++; }

static int g_parent=0;   /* node index of the current walker root */
static void walk(dep_graph *g, pe_obj *pe, dep_ctx *c, int depth, int maxdepth, hmap *seen){
    if(depth>maxdepth) return;
    for(size_t i=0;i<pe->nimp;i++){
        const char *dll=pe->imports[i].dll;
        uint64_t idx=0;
        if(hm_get(seen,dll,&idx)){
            add_edge(g,g_parent,(int)idx);   /* edge from current parent to seen node */
            continue;
        }
        /* resolve and try parse the dll file if found locally */
        char *cand=NULL;
        for(int d=0;d<4;d++){
            const char *dir = d==0?c->app_dir : d==1?c->sys_dir : d==2?c->win_dir : c->cwd;
            char *p=fs_find_ci(dir,dll);
            if(p){ cand=p; break; }
        }
        pe_obj *sub=NULL;
        if(cand){ sub=pe_load(cand); if(sub&&!sub->nerr) pe_parse_all(sub); else { pe_free(sub); sub=NULL; } }
        dep_node n=dep_resolve(dll,c,sub);
        add_node(g,n);
        hm_put(seen,dll,(uint64_t)g->n-1);
        add_edge(g,g_parent,(int)g->n-1);
        int saved=g_parent; g_parent=(int)g->n-1;
        if(sub){ walk(g,sub,c,depth+1,maxdepth,seen); pe_free(sub); }
        g_parent=saved;
        if(cand) free(cand);
    }
}

dep_graph *dep_build(pe_obj *root, dep_ctx *c, int maxdepth){
    dep_graph *g=calloc(1,sizeof(dep_graph));
    g->root=strdup(root->path);
    hmap seen; hm_init(&seen,10);
    hm_put(&seen,"<root>",0);
    walk(g,root,c,0,maxdepth,&seen);
    hm_free(&seen);
    return g;
}
void dep_graph_free(dep_graph *g){
    if(!g) return;
    for(size_t i=0;i<g->n;i++){ free(g->nodes[i].name); free(g->nodes[i].resolved); free(g->nodes[i].note); }
    free(g->nodes); free(g->edges); free(g->root); free(g);
}
void dep_graph_dot(const dep_graph *g, sbuf *out){
    sb_puts(out,"digraph deps {\n  node [shape=box];\n  \"ROOT\" [label=\"");
    sb_puts(out,g->root); sb_puts(out,"\"];\n");
    for(size_t i=0;i<g->n;i++){
        sb_printf(out,"  n%zu [label=\"%s\"",i,g->nodes[i].name);
        if(g->nodes[i].hijackable) sb_puts(out,",color=red");
        if(g->nodes[i].missing)    sb_puts(out,",style=dashed");
        sb_puts(out,"];\n");
    }
    for(size_t e=0;e<g->ne;e++)
        sb_printf(out,"  n%d -> n%d;\n",g->edges[e].from,g->edges[e].to);
    sb_puts(out,"}\n");
}
