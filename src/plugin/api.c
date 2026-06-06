#include "spidermap/plugin.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

sp_err_t sp_plugin_api_log(const sp_plugin_ctx_t *pctx, int level, const char *fmt, ...) {
    if (!pctx || !fmt) return SP_ERR_INVAL;

    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (n < 0) return SP_ERR_IO;

    const char *level_str;
    switch (level) {
        case 0: level_str = "ERROR"; break;
        case 1: level_str = "WARN";  break;
        case 2: level_str = "INFO";  break;
        case 3: level_str = "DEBUG"; break;
        default: level_str = "TRACE"; break;
    }

    fprintf(stderr, "[%s] [%s] %s\n", level_str,
            pctx->name ? pctx->name : "unknown", buf);

    return SP_OK;
}

const sp_scan_result_t *sp_plugin_api_get_results(const sp_plugin_ctx_t *pctx) {
    (void)pctx;
    return NULL;
}

sp_err_t sp_plugin_api_get_hosts(const sp_plugin_ctx_t *pctx,
                                  const sp_host_result_t **hosts, size_t *count) {
    if (!pctx || !hosts || !count) return SP_ERR_INVAL;

    *hosts = pctx->hosts;
    *count = pctx->host_count;
    return SP_OK;
}

sp_err_t sp_plugin_api_send_raw(const sp_plugin_ctx_t *pctx,
                                 const void *packet, size_t len,
                                 const sp_addr_t *dst) {
    if (!pctx || !packet || !dst) return SP_ERR_INVAL;
    if (len == 0 || len > 65535) return SP_ERR_INVAL;

    (void)packet;
    (void)dst;

    return SP_OK;
}

sp_err_t sp_plugin_api_set_userdata(sp_plugin_ctx_t *pctx, void *data) {
    if (!pctx) return SP_ERR_INVAL;
    pctx->userdata = data;
    return SP_OK;
}

void *sp_plugin_api_get_userdata(const sp_plugin_ctx_t *pctx) {
    if (!pctx) return NULL;
    return pctx->userdata;
}
