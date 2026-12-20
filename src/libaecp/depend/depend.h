/* depend.h — called-file resolution + hijack audit + dependency graph */
#ifndef AECP_DEPEND_H
#define AECP_DEPEND_H
#include "../../aecp.h"
#include "../pe/pe.h"

typedef struct { int from, to; } dep_edge;

typedef struct {
    char *name;            /* import dll name as in import table */
    char *resolved;        /* inferred resolution (NULL if not found) */
    double confidence;     /* 0..1 static inference (AUD-07) */
    bool hijackable;       /* heuristic: user-writable hit */
    bool missing;          /* no candidate found */
    bool known;            /* KnownDLLs / api-set */
    char *note;            /* assumptions note */
} dep_node;

typedef struct {
    dep_node *nodes; size_t n;
    /* edges: (from_idx,to_idx) pairs; from=root exe=0 */
    dep_edge *edges; size_t ne;
    char *root;            /* exe path */
} dep_graph;

/* context for resolution; dirs override for testability */
typedef struct {
    char *app_dir;         /* exe dir */
    char *sys_dir;         /* system32 */
    char *win_dir;         /* windows dir */
    char *cwd;             /* current dir */
    char **path_dirs; size_t npath;
} dep_ctx;

dep_ctx *dep_ctx_new(const char *exepath);   /* builds realistic windows ctx */
void      dep_ctx_free(dep_ctx *c);

/* resolve one dll name -> static inference */
dep_node  dep_resolve(const char *dllname, const dep_ctx *c, pe_obj *pdll);

/* build graph by recursive import parse (depth-limited) */
dep_graph *dep_build(pe_obj *root, dep_ctx *c, int maxdepth);
void       dep_graph_free(dep_graph *g);
void       dep_graph_dot(const dep_graph *g, sbuf *out);   /* DOT export */

bool dep_is_known(const char *dllname);      /* KnownDLLs table */
bool dep_is_apiset(const char *dllname);     /* api-set stub name */
const char *dep_apiset_host(const char *dllname); /* host or NULL */
#endif
