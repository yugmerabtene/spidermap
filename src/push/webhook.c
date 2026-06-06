#include "spidermap/push.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

static const char *addr_to_str_webhook(const sp_addr_t *a)
{
    static __thread char buf[INET6_ADDRSTRLEN];
    if (a->family == AF_INET) {
        inet_ntop(AF_INET, &a->sa.v4.sin_addr, buf, sizeof(buf));
    } else if (a->family == AF_INET6) {
        inet_ntop(AF_INET6, &a->sa.v6.sin6_addr, buf, sizeof(buf));
    } else {
        snprintf(buf, sizeof(buf), "0.0.0.0");
    }
    return buf;
}

static void webhook_escape_json(char *dst, size_t dst_len, const char *src)
{
    size_t pos = 0;
    for (const char *p = src; *p && pos < dst_len - 1; p++) {
        switch (*p) {
            case '"':  if (pos + 2 < dst_len) { dst[pos++] = '\\'; dst[pos++] = '"'; } break;
            case '\\': if (pos + 2 < dst_len) { dst[pos++] = '\\'; dst[pos++] = '\\'; } break;
            case '\n': if (pos + 2 < dst_len) { dst[pos++] = '\\'; dst[pos++] = 'n'; } break;
            case '\r': if (pos + 2 < dst_len) { dst[pos++] = '\\'; dst[pos++] = 'r'; } break;
            case '\t': if (pos + 2 < dst_len) { dst[pos++] = '\\'; dst[pos++] = 't'; } break;
            default:   dst[pos++] = *p; break;
        }
    }
    dst[pos] = '\0';
}

sp_err_t sp_webhook_format_payload(const sp_webhook_config_t *cfg,
                                   const sp_host_result_t *host,
                                   char *buf, size_t *buf_len)
{
    if (!cfg || !host || !buf || !buf_len) return SP_ERR_INVAL;

    const char *ip = addr_to_str_webhook(&host->addr);
    size_t max = *buf_len;
    size_t pos = 0;

    switch (cfg->type) {
        case SP_WEBHOOK_SLACK: {
            pos += snprintf(buf + pos, max - pos,
                            "{\"text\":\"*SpiderMap Scan Result*\\n"
                            "Host: %s", ip);

            if (host->hostname[0]) {
                char escaped[SP_MAX_HOSTNAME * 2];
                webhook_escape_json(escaped, sizeof(escaped), host->hostname);
                pos += snprintf(buf + pos, max - pos, " (%s)", escaped);
            }

            pos += snprintf(buf + pos, max - pos,
                            "\\nState: %s\\nOpen Ports: %zu",
                            sp_host_state_str(host->state), host->port_count);

            if (host->port_count > 0 && host->port_count <= 10) {
                pos += snprintf(buf + pos, max - pos, " (");
                for (size_t i = 0; i < host->port_count; i++) {
                    if (i > 0) pos += snprintf(buf + pos, max - pos, ", ");
                    pos += snprintf(buf + pos, max - pos, "%u/%s",
                                    host->ports[i].port,
                                    sp_proto_str(host->ports[i].proto));
                }
                pos += snprintf(buf + pos, max - pos, ")");
            }

            pos += snprintf(buf + pos, max - pos, "\"}");
            break;
        }

        case SP_WEBHOOK_DISCORD: {
            pos += snprintf(buf + pos, max - pos,
                            "{\"content\":\"**SpiderMap Scan Result**\\n"
                            "Host: %s", ip);

            if (host->hostname[0]) {
                char escaped[SP_MAX_HOSTNAME * 2];
                webhook_escape_json(escaped, sizeof(escaped), host->hostname);
                pos += snprintf(buf + pos, max - pos, " (%s)", escaped);
            }

            pos += snprintf(buf + pos, max - pos,
                            "\\nState: %s\\nOpen Ports: %zu",
                            sp_host_state_str(host->state), host->port_count);
            pos += snprintf(buf + pos, max - pos, "\"}");
            break;
        }

        case SP_WEBHOOK_TELEGRAM: {
            pos += snprintf(buf + pos, max - pos,
                            "{\"text\":\"<b>SpiderMap Scan Result</b>\\n"
                            "Host: %s", ip);

            if (host->hostname[0]) {
                char escaped[SP_MAX_HOSTNAME * 2];
                webhook_escape_json(escaped, sizeof(escaped), host->hostname);
                pos += snprintf(buf + pos, max - pos, " (%s)", escaped);
            }

            pos += snprintf(buf + pos, max - pos,
                            "\\nState: %s\\nOpen Ports: %zu",
                            sp_host_state_str(host->state), host->port_count);
            pos += snprintf(buf + pos, max - pos, "\", \"parse_mode\": \"HTML\"}");
            break;
        }

        case SP_WEBHOOK_CUSTOM: {
            if (cfg->template[0]) {
                const char *p = cfg->template;
                while (*p && pos < max - 1) {
                    if (*p == '$' && *(p + 1) == '{') {
                        const char *end = strchr(p + 2, '}');
                        if (end) {
                            char var[64];
                            size_t var_len = (size_t)(end - p - 2);
                            if (var_len >= sizeof(var)) var_len = sizeof(var) - 1;
                            memcpy(var, p + 2, var_len);
                            var[var_len] = '\0';

                            if (strcmp(var, "ip") == 0) {
                                pos += snprintf(buf + pos, max - pos, "%s", ip);
                            } else if (strcmp(var, "hostname") == 0) {
                                pos += snprintf(buf + pos, max - pos, "%s",
                                                host->hostname);
                            } else if (strcmp(var, "state") == 0) {
                                pos += snprintf(buf + pos, max - pos, "%s",
                                                sp_host_state_str(host->state));
                            } else if (strcmp(var, "ports") == 0) {
                                pos += snprintf(buf + pos, max - pos, "%zu",
                                                host->port_count);
                            }

                            p = end + 1;
                            continue;
                        }
                    }
                    buf[pos++] = *p++;
                }
            } else {
                pos += snprintf(buf + pos, max - pos,
                                "{\"ip\":\"%s\",\"state\":\"%s\",\"ports\":%zu}",
                                ip, sp_host_state_str(host->state),
                                host->port_count);
            }
            break;
        }

        default:
            return SP_ERR_INVAL;
    }

    *buf_len = pos;
    return SP_OK;
}

sp_err_t sp_webhook_send(sp_push_client_t *client, const sp_host_result_t *host)
{
    if (!client || !host) return SP_ERR_INVAL;
    if (client->type != SP_PUSH_WEBHOOK) return SP_ERR_INVAL;

    char payload[4096];
    size_t payload_len = sizeof(payload);

    sp_err_t err = sp_webhook_format_payload(&client->u.webhook, host,
                                             payload, &payload_len);
    if (err != SP_OK) return err;

    sp_http_config_t http_cfg;
    memset(&http_cfg, 0, sizeof(http_cfg));
    snprintf(http_cfg.url, sizeof(http_cfg.url), "%s", client->u.webhook.url);
    snprintf(http_cfg.host, sizeof(http_cfg.host), "%s", client->u.webhook.url);
    http_cfg.port = 443;
    http_cfg.timeout_ms = 5000;
    http_cfg.max_retries = 3;

    snprintf(http_cfg.path, sizeof(http_cfg.path), "/");
    snprintf(http_cfg.headers[0].key, sizeof(http_cfg.headers[0].key),
             "Content-Type");
    snprintf(http_cfg.headers[0].value, sizeof(http_cfg.headers[0].value),
             "application/json");
    http_cfg.header_count = 1;

    char resp[1024];
    size_t resp_len = sizeof(resp);

    return sp_http_post(&http_cfg, payload, payload_len, resp, &resp_len);
}
