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
/* live mode: background server + event broadcast to WS clients (v1.1) */
int  web_start_bg(uint16_t port, const char *report_json_path, const char *html_report_path);
bool web_ws_broadcast(const char *json, size_t n);
#endif
#endif
