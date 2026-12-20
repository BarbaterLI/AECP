/* aecp.h — common types and error codes (platform-independent) */
#ifndef AECP_H
#define AECP_H
#define _POSIX_C_SOURCE 200809L
#ifndef _WIN32
#define _DEFAULT_SOURCE 1
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define AECP_VERSION "1.0.0"
#define AECP_NAME    "AECP"

typedef enum {
    AECP_OK = 0,
    AECP_E_ARG, AECP_E_IO, AECP_E_FORMAT, AECP_E_MEM, AECP_E_RANGE,
    AECP_E_NOTPE, AECP_E_TRUNCTD, AECP_E_INTERNAL, AECP_E_NOENT, AECP_E_WINAPI
} aecp_rc;

const char *aecp_strerr(aecp_rc rc);
#endif
