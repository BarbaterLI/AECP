#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <stdarg.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdlib.h>
static const char *newroot(void){ return getenv("AECP_WINE_ROOT"); }
static const char *redir(const char *p, char *buf, size_t n) {
    if (!p) return p;
    if (strncmp(p, "/usr/lib/wine", 14) == 0 || strncmp(p, "/usr/lib/x86_64-linux-gnu/wine", 29) == 0 || strncmp(p, "/usr/share/wine", 15) == 0) {
        snprintf(buf, n, "%s%s", newroot(), p);
        return buf;
    }
    return p;
}
static __thread char b1[4096], b2[4096];
int open(const char *p, int flags, ...) {
    static int (*r)(const char*, int, ...);
    if (!r) r = dlsym(RTLD_NEXT, "open");
    mode_t m = 0; if (flags & (O_CREAT|O_TMPFILE)) { va_list ap; va_start(ap, flags); m = va_arg(ap, int); va_end(ap); }
    return r(redir(p, b1, sizeof b1), flags, m);
}
int open64(const char *p, int flags, ...) __attribute__((alias("open")));
int openat(int dirfd, const char *p, int flags, ...) {
    static int (*r)(int, const char*, int, ...);
    if (!r) r = dlsym(RTLD_NEXT, "openat");
    mode_t m = 0; if (flags & (O_CREAT|O_TMPFILE)) { va_list ap; va_start(ap, flags); m = va_arg(ap, int); va_end(ap); }
    return r(dirfd, redir(p, b2, sizeof b2), flags, m);
}
