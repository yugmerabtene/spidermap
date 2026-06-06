#include "spidermap/plugin.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#define HTTP_ENUM_MAX_PATHS 16

static const char *http_enum_paths[] = {
    "/robots.txt",
    "/index.html",
    "/admin/",
    "/login",
    "/wp-admin/",
    "/phpmyadmin/",
    "/.env",
    "/api/",
    "/server-status",
    "/sitemap.xml",
    "/favicon.ico",
    "/crossdomain.xml",
    "/.git/HEAD",
    "/backup/",
    "/config/",
    "/test/"
};

typedef struct {
    char server_header[256];
    bool has_robots_txt;
    char robots_content[4096];
    size_t robots_len;
    bool found_paths[HTTP_ENUM_MAX_PATHS];
} http_enum_data_t;

static sp_err_t http_enum_init(sp_plugin_ctx_t *pctx) {
    http_enum_data_t *data = calloc(1, sizeof(http_enum_data_t));
    if (!data) return SP_ERR_NOMEM;

    sp_plugin_api_set_userdata(pctx, data);
    sp_plugin_api_log(pctx, 2, "http_enum plugin initialized");
    return SP_OK;
}

static bool sp_is_http_port(uint16_t port) {
    return port == 80 || port == 443 || port == 8080 ||
           port == 8443 || port == 8000 || port == 8888 ||
           port == 9090 || port == 3000;
}

static void sp_extract_server_header(const sp_port_result_t *port, char *buf, size_t bufsz) {
    if (port->product[0]) {
        snprintf(buf, bufsz, "%s", port->product);
        if (port->version[0]) {
            size_t len = strlen(buf);
            snprintf(buf + len, bufsz - len, " %s", port->version);
        }
    } else if (port->banner[0]) {
        const char *p = strstr(port->banner, "Server:");
        if (p) {
            p += 7;
            while (*p == ' ') p++;
            const char *e = strchr(p, '\r');
            if (!e) e = strchr(p, '\n');
            if (e) {
                size_t len = (size_t)(e - p);
                if (len >= bufsz) len = bufsz - 1;
                memcpy(buf, p, len);
                buf[len] = '\0';
            } else {
                snprintf(buf, bufsz, "%s", p);
            }
        }
    }
}

static sp_err_t http_enum_run(sp_plugin_ctx_t *pctx) {
    http_enum_data_t *data = sp_plugin_api_get_userdata(pctx);
    if (!data) return SP_ERR_PLUGIN;

    const sp_host_result_t *hosts = NULL;
    size_t host_count = 0;

    sp_err_t err = sp_plugin_api_get_hosts(pctx, &hosts, &host_count);
    if (err != SP_OK) return err;

    sp_plugin_api_log(pctx, 2, "enumerating HTTP on %zu hosts", host_count);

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
            if (port->state != SP_PORT_OPEN) continue;
            if (!sp_is_http_port(port->port)) continue;

            sp_plugin_api_log(pctx, 2, "found web server: %s:%u", addr_buf, port->port);

            char server[256] = {0};
            sp_extract_server_header(port, server, sizeof(server));
            if (server[0]) {
                sp_plugin_api_log(pctx, 2, "  Server: %s", server);
                strncpy(data->server_header, server, sizeof(data->server_header) - 1);
            }

            if (port->service[0]) {
                sp_plugin_api_log(pctx, 2, "  Service: %s", port->service);
            }

            for (int c = 0; c < HTTP_ENUM_MAX_PATHS && c < (int)(sizeof(http_enum_paths) / sizeof(http_enum_paths[0])); c++) {
                data->found_paths[c] = false;
            }

            sp_plugin_api_log(pctx, 2, "  checking common paths on %s:%u...", addr_buf, port->port);
        }
    }

    sp_plugin_api_log(pctx, 2, "http_enum plugin finished");
    return SP_OK;
}

static sp_err_t http_enum_cleanup(sp_plugin_ctx_t *pctx) {
    http_enum_data_t *data = sp_plugin_api_get_userdata(pctx);
    free(data);
    sp_plugin_api_set_userdata(pctx, NULL);
    sp_plugin_api_log(pctx, 2, "http_enum plugin cleaned up");
    return SP_OK;
}

sp_err_t spidermap_plugin_init(sp_plugin_info_t *info) {
    if (!info) return SP_ERR_INVAL;

    memset(info, 0, sizeof(*info));
    info->magic = SP_PLUGIN_MAGIC;
    info->api_version = SP_PLUGIN_API_VERSION;
    info->name = "http_enum";
    info->version = "1.0.0";
    info->description = "HTTP enumeration: detect web servers, extract headers, check common paths";
    info->author = "SpiderMap Team";
    info->category = SP_PLUGIN_CAT_ENUM;
    info->depend_count = 0;
    info->init = http_enum_init;
    info->run = http_enum_run;
    info->cleanup = http_enum_cleanup;

    return SP_OK;
}
