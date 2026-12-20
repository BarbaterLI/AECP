/* web.h — local WebUI server (Windows-only, AUD-02 security requirements) */
#ifndef AECP_WEB_H
#define AECP_WEB_H
#ifdef _WIN32
#include "../../aecp.h"
#include "../util/util.h"

typedef struct web_server web_server;

/* run server (blocking); serves snapshot json + ws stream.
 * port 0 = default 17731. Token generated internally and printed. */
int web_run(const char *report_json_path, const char *html_report_path, uint16_t port);
#endif
#endif
