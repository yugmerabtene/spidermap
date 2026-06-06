#include "spidermap/plugin.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

static sp_err_t example_init(sp_plugin_ctx_t *pctx) {
    sp_plugin_api_log(pctx, 2, "example plugin initialized");
    return SP_OK;
}

static sp_err_t example_run(sp_plugin_ctx_t *pctx) {
    const sp_host_result_t *hosts = NULL;
    size_t host_count = 0;

    sp_err_t err = sp_plugin_api_get_hosts(pctx, &hosts, &host_count);
    if (err != SP_OK) {
        sp_plugin_api_log(pctx, 0, "failed to get hosts: %s", sp_err_str(err));
        return err;
    }

    sp_plugin_api_log(pctx, 2, "scanning %zu hosts for open ports", host_count);

    for (size_t i = 0; i < host_count; i++) {
        const sp_host_result_t *host = &hosts[i];
        if (!host->is_up) continue;

        char addr_buf[64] = "unknown";
        if (host->addr.family == AF_INET) {
            struct in_addr a;
            a.s_addr = host->addr.sa.v4.sin_addr.s_addr;
            inet_ntop(AF_INET, &a, addr_buf, sizeof(addr_buf));
        }

        for (size_t p = 0; p < host->port_count; p++) {
            const sp_port_result_t *port = &host->ports[p];
            if (port->state == SP_PORT_OPEN) {
                sp_plugin_api_log(pctx, 2, "  %s:%u/%s %s %s",
                                  addr_buf,
                                  port->port,
                                  sp_proto_str(port->proto),
                                  port->service,
                                  sp_port_state_str(port->state));
            }
        }
    }

    sp_plugin_api_log(pctx, 2, "example plugin finished");
    return SP_OK;
}

static sp_err_t example_cleanup(sp_plugin_ctx_t *pctx) {
    sp_plugin_api_log(pctx, 2, "example plugin cleaned up");
    return SP_OK;
}

sp_err_t spidermap_plugin_init(sp_plugin_info_t *info) {
    if (!info) return SP_ERR_INVAL;

    memset(info, 0, sizeof(*info));
    info->magic = SP_PLUGIN_MAGIC;
    info->api_version = SP_PLUGIN_API_VERSION;
    info->name = "example";
    info->version = "1.0.0";
    info->description = "Example plugin that logs all open ports";
    info->author = "SpiderMap Team";
    info->category = SP_PLUGIN_CAT_ENUM;
    info->depend_count = 0;
    info->init = example_init;
    info->run = example_run;
    info->cleanup = example_cleanup;

    return SP_OK;
}
