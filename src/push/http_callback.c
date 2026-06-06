#include "spidermap/push.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <sys/select.h>

static sp_err_t http_connect(const char *host, uint16_t port, int timeout_ms)
{
    struct addrinfo hints, *res, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", port);

    int err = getaddrinfo(host, port_str, &hints, &res);
    if (err != 0) return SP_ERR_DNS;

    int fd = -1;
    int saved_flags = 0;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;

        int flags = fcntl(fd, F_GETFL, 0);
        saved_flags = flags;
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        int ret = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (ret == 0) {
            break;
        } else if (errno == EINPROGRESS) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(fd, &wfds);

            struct timeval tv;
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;

            ret = select(fd + 1, NULL, &wfds, NULL, &tv);
            if (ret > 0) {
                int sock_err;
                socklen_t err_len = sizeof(sock_err);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &sock_err, &err_len);
                if (sock_err == 0) {
                    break;
                }
            }
        }

        close(fd);
        fd = -1;
    }

    freeaddrinfo(res);

    if (fd < 0) return SP_ERR_CONNECT;

    fcntl(fd, F_SETFL, saved_flags);
    return (sp_err_t)fd;
}

sp_err_t sp_http_build_request(char *buf, size_t *buf_len, const char *method,
                               const sp_http_config_t *cfg, const char *body,
                               size_t body_len)
{
    if (!buf || !buf_len || !method || !cfg) return SP_ERR_INVAL;

    size_t pos = 0;
    size_t max = *buf_len;

    pos += snprintf(buf + pos, max - pos, "%s %s HTTP/1.1\r\n",
                    method, cfg->path);
    pos += snprintf(buf + pos, max - pos, "Host: %s\r\n", cfg->host);

    for (size_t i = 0; i < cfg->header_count; i++) {
        pos += snprintf(buf + pos, max - pos, "%s: %s\r\n",
                        cfg->headers[i].key, cfg->headers[i].value);
    }

    if (body && body_len > 0) {
        pos += snprintf(buf + pos, max - pos, "Content-Length: %zu\r\n",
                        body_len);
    }

    pos += snprintf(buf + pos, max - pos, "\r\n");

    if (body && body_len > 0 && pos + body_len < max) {
        memcpy(buf + pos, body, body_len);
        pos += body_len;
    }

    *buf_len = pos;
    return SP_OK;
}

sp_err_t sp_http_parse_status(const char *resp, int *status_code)
{
    if (!resp || !status_code) return SP_ERR_INVAL;

    if (strncmp(resp, "HTTP/", 5) != 0) return SP_ERR_IO;

    const char *p = strchr(resp, ' ');
    if (!p) return SP_ERR_IO;
    p++;

    *status_code = atoi(p);
    return SP_OK;
}

sp_err_t sp_http_post(const sp_http_config_t *cfg, const char *body,
                      size_t body_len, char *resp_buf, size_t *resp_len)
{
    if (!cfg || !body) return SP_ERR_INVAL;

    int fd = (int)http_connect(cfg->host, cfg->port, cfg->timeout_ms);
    if (fd < 0) return (sp_err_t)fd;

    char req_buf[SP_PUSH_SEND_BUF];
    size_t req_len = sizeof(req_buf);

    sp_err_t err = sp_http_build_request(req_buf, &req_len, "POST", cfg,
                                         body, body_len);
    if (err != SP_OK) {
        close(fd);
        return err;
    }

    ssize_t sent = write(fd, req_buf, req_len);
    if (sent < 0 || (size_t)sent != req_len) {
        close(fd);
        return SP_ERR_IO;
    }

    if (resp_buf && resp_len && *resp_len > 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);

        struct timeval tv;
        tv.tv_sec = cfg->timeout_ms / 1000;
        tv.tv_usec = (cfg->timeout_ms % 1000) * 1000;

        int ret = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (ret > 0) {
            ssize_t n = read(fd, resp_buf, *resp_len - 1);
            if (n > 0) {
                resp_buf[n] = '\0';
                *resp_len = (size_t)n;
            }
        }
    }

    close(fd);
    return SP_OK;
}

sp_err_t sp_push_create(sp_push_client_t **client, sp_push_type_t type)
{
    if (!client || type >= SP_PUSH_COUNT) return SP_ERR_INVAL;

    sp_push_client_t *c = calloc(1, sizeof(sp_push_client_t));
    if (!c) return SP_ERR_NOMEM;

    c->type = type;
    c->max_retries = SP_PUSH_MAX_RETRIES;
    c->retry_delay_ms = 1000;
    pthread_mutex_init(&c->lock, NULL);

    *client = c;
    return SP_OK;
}

sp_err_t sp_push_configure_websocket(sp_push_client_t *client, uint16_t port)
{
    if (!client || client->type != SP_PUSH_WEBSOCKET) return SP_ERR_INVAL;
    client->u.ws.port = port;
    return SP_OK;
}

sp_err_t sp_push_configure_http(sp_push_client_t *client, const char *url,
                                int timeout_ms, int max_retries)
{
    if (!client || !url || client->type != SP_PUSH_HTTP) return SP_ERR_INVAL;

    snprintf(client->u.http.url, sizeof(client->u.http.url), "%s", url);
    snprintf(client->u.http.host, sizeof(client->u.http.host), "%s", url);
    client->u.http.port = 80;
    client->u.http.timeout_ms = timeout_ms > 0 ? timeout_ms : 5000;
    client->u.http.max_retries = max_retries > 0 ? max_retries : 3;
    snprintf(client->u.http.path, sizeof(client->u.http.path), "/");

    return SP_OK;
}

sp_err_t sp_push_configure_tcp(sp_push_client_t *client, const char *host,
                               uint16_t port)
{
    if (!client || !host || client->type != SP_PUSH_TCP) return SP_ERR_INVAL;

    snprintf(client->u.tcp.host, sizeof(client->u.tcp.host), "%s", host);
    client->u.tcp.port = port;
    client->u.tcp.fd = -1;
    return SP_OK;
}

sp_err_t sp_push_configure_webhook(sp_push_client_t *client,
                                   sp_webhook_type_t type, const char *url)
{
    if (!client || !url || client->type != SP_PUSH_WEBHOOK) return SP_ERR_INVAL;

    client->u.webhook.type = type;
    snprintf(client->u.webhook.url, sizeof(client->u.webhook.url), "%s", url);
    return SP_OK;
}

sp_err_t sp_push_add_header(sp_push_client_t *client, const char *key,
                            const char *value)
{
    if (!client || !key || !value) return SP_ERR_INVAL;
    if (client->type != SP_PUSH_HTTP) return SP_ERR_INVAL;

    if (client->u.http.header_count >= SP_PUSH_MAX_HEADERS)
        return SP_ERR_OVERFLOW;

    size_t idx = client->u.http.header_count;
    snprintf(client->u.http.headers[idx].key,
             sizeof(client->u.http.headers[idx].key), "%s", key);
    snprintf(client->u.http.headers[idx].value,
             sizeof(client->u.http.headers[idx].value), "%s", value);
    client->u.http.header_count++;

    return SP_OK;
}

sp_err_t sp_push_connect(sp_push_client_t *client)
{
    if (!client) return SP_ERR_INVAL;

    switch (client->type) {
        case SP_PUSH_WEBSOCKET:
            return sp_ws_server_init(&client->u.ws, client->u.ws.port);
        case SP_PUSH_TCP:
            return sp_tcp_stream_connect(client);
        case SP_PUSH_HTTP:
        case SP_PUSH_WEBHOOK:
            client->connected = true;
            return SP_OK;
        default:
            return SP_ERR_INVAL;
    }
}

sp_err_t sp_push_send_host(sp_push_client_t *client,
                           const sp_host_result_t *host)
{
    if (!client || !host) return SP_ERR_INVAL;

    char json_buf[8192];
    size_t json_len = 0;

    int pos = 0;
    pos += snprintf(json_buf + pos, sizeof(json_buf) - pos,
                    "{\"type\":\"host\",\"address\":\"");

    char ip_buf[INET6_ADDRSTRLEN];
    if (host->addr.family == AF_INET) {
        inet_ntop(AF_INET, &host->addr.sa.v4.sin_addr, ip_buf, sizeof(ip_buf));
    } else {
        snprintf(ip_buf, sizeof(ip_buf), "0.0.0.0");
    }

    pos += snprintf(json_buf + pos, sizeof(json_buf) - pos,
                    "%s\",\"state\":\"%s\",\"ports\":%zu}",
                    ip_buf, sp_host_state_str(host->state), host->port_count);
    json_len = (size_t)pos;

    switch (client->type) {
        case SP_PUSH_WEBSOCKET:
            return sp_ws_server_broadcast(&client->u.ws, json_buf, json_len);
        case SP_PUSH_TCP:
            return sp_tcp_stream_send(client, json_buf, json_len);
        case SP_PUSH_HTTP: {
            char resp[1024];
            size_t resp_len = sizeof(resp);
            return sp_http_post(&client->u.http, json_buf, json_len,
                                resp, &resp_len);
        }
        case SP_PUSH_WEBHOOK:
            return sp_webhook_send(client, host);
        default:
            return SP_ERR_INVAL;
    }
}

sp_err_t sp_push_send_result(sp_push_client_t *client,
                             const sp_scan_result_t *result)
{
    if (!client || !result) return SP_ERR_INVAL;

    for (size_t i = 0; i < result->host_count; i++) {
        sp_err_t err = sp_push_send_host(client, &result->hosts[i]);
        if (err != SP_OK) return err;
    }

    return SP_OK;
}

sp_err_t sp_push_flush(sp_push_client_t *client)
{
    if (!client) return SP_ERR_INVAL;
    (void)client;
    return SP_OK;
}

void sp_push_destroy(sp_push_client_t *client)
{
    if (!client) return;

    switch (client->type) {
        case SP_PUSH_WEBSOCKET:
            sp_ws_server_destroy(&client->u.ws);
            break;
        case SP_PUSH_TCP:
            sp_tcp_stream_close(client);
            break;
        default:
            break;
    }

    pthread_mutex_destroy(&client->lock);
    free(client);
}
