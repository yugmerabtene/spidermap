#include "spidermap/banner.h"
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static const char *sp_http_probe = "GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: SpiderMap/1.0\r\n\r\n";
static const char *sp_https_probe = "\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";
static const char *sp_ssh_probe = "";
static const char *sp_ftp_probe = "";
static const char *sp_smtp_probe = "QUIT\r\n";
static const char *sp_pop3_probe = "QUIT\r\n";
static const char *sp_imap_probe = "a001 LOGOUT\r\n";
static const char *sp_dns_probe = "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                                  "\x07example\x03com\x00\x00\x01\x00\x01";
static const char *sp_tls_probe = "\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";
static const char *sp_generic_probe = "";

static const sp_banner_probe_t sp_probes[] = {
    {SP_PROBE_NONE,    NULL,          0},
    {SP_PROBE_HTTP,    NULL,          0},
    {SP_PROBE_HTTPS,   NULL,          0},
    {SP_PROBE_SSH,     NULL,          0},
    {SP_PROBE_FTP,     NULL,          0},
    {SP_PROBE_SMTP,    NULL,          0},
    {SP_PROBE_POP3,    NULL,          0},
    {SP_PROBE_IMAP,    NULL,          0},
    {SP_PROBE_DNS,     NULL,          0},
    {SP_PROBE_TLS,     NULL,          0},
    {SP_PROBE_GENERIC, NULL,          0},
};

sp_probe_type_t sp_banner_guess_probe(uint16_t port) {
    switch (port) {
        case 80: case 8080: case 8000: case 8443: case 8888:
        case 9090: case 3000: case 5601: case 8086: case 9200:
            return SP_PROBE_HTTP;
        case 443: case 8443:
            return SP_PROBE_TLS;
        case 22:
            return SP_PROBE_SSH;
        case 21:
            return SP_PROBE_FTP;
        case 25: case 587:
            return SP_PROBE_SMTP;
        case 110: case 995:
            return SP_PROBE_POP3;
        case 143: case 993:
            return SP_PROBE_IMAP;
        case 53:
            return SP_PROBE_DNS;
        default:
            return SP_PROBE_GENERIC;
    }
}

static const char *sp_probe_request(sp_probe_type_t type, size_t *len) {
    const char *req = NULL;
    switch (type) {
        case SP_PROBE_HTTP:    req = sp_http_probe;  break;
        case SP_PROBE_HTTPS:   req = sp_https_probe;  break;
        case SP_PROBE_SSH:     req = sp_ssh_probe;    break;
        case SP_PROBE_FTP:     req = sp_ftp_probe;    break;
        case SP_PROBE_SMTP:    req = sp_smtp_probe;   break;
        case SP_PROBE_POP3:    req = sp_pop3_probe;   break;
        case SP_PROBE_IMAP:    req = sp_imap_probe;   break;
        case SP_PROBE_DNS:     req = sp_dns_probe;    break;
        case SP_PROBE_TLS:     req = sp_tls_probe;    break;
        case SP_PROBE_GENERIC: req = sp_generic_probe;break;
        default: break;
    }
    if (req && len) *len = strlen(req);
    return req;
}

static sp_err_t sp_set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return SP_ERR_IO;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ? SP_ERR_IO : SP_OK;
}

static sp_err_t sp_banner_connect(uint32_t ip, uint16_t port,
                                  int timeout_ms, int *out_fd) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return SP_ERR_SOCKET;

    sp_set_nonblocking(fd);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ip);

    int ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (ret < 0 && errno != EINPROGRESS) {
        close(fd);
        return SP_ERR_CONNECT;
    }

    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(fd, &wfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    ret = select(fd + 1, NULL, &wfds, NULL, &tv);
    if (ret <= 0) {
        close(fd);
        return ret == 0 ? SP_ERR_TIMEOUT : SP_ERR_CONNECT;
    }

    int err = 0;
    socklen_t errlen = sizeof(err);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen);
    if (err != 0) {
        close(fd);
        return SP_ERR_CONNECT;
    }

    *out_fd = fd;
    return SP_OK;
}

static sp_err_t sp_banner_recv(int fd, char *buf, size_t buf_sz,
                               int timeout_ms, size_t *received) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    size_t total = 0;
    while (total < buf_sz - 1) {
        int ret = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (ret <= 0) {
            if (total > 0) break;
            return ret == 0 ? SP_ERR_TIMEOUT : SP_ERR_IO;
        }

        ssize_t n = recv(fd, buf + total, buf_sz - 1 - total, 0);
        if (n <= 0) {
            if (total > 0) break;
            return n == 0 ? SP_ERR_EOF : SP_ERR_IO;
        }
        total += (size_t)n;
    }

    buf[total] = '\0';
    if (received) *received = total;
    return SP_OK;
}

sp_err_t sp_banner_grab(uint32_t ip, uint16_t port,
                        int timeout_ms,
                        sp_banner_result_t *result) {
    if (!result) return SP_ERR_INVAL;
    memset(result, 0, sizeof(*result));
    result->fd = -1;

    if (timeout_ms <= 0) timeout_ms = SP_BANNER_DEFAULT_TIMEOUT_MS;

    int64_t start = 0;
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        start = (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
    }

    int fd = -1;
    sp_err_t err = sp_banner_connect(ip, port, timeout_ms, &fd);
    if (err != SP_OK) return err;
    result->fd = fd;

    sp_probe_type_t probe = sp_banner_guess_probe(port);
    size_t probe_len = 0;
    const char *probe_data = sp_probe_request(probe, &probe_len);

    if (probe_data && probe_len > 0) {
        ssize_t sent = send(fd, probe_data, probe_len, MSG_NOSIGNAL);
        if (sent < 0) {
            close(fd);
            return SP_ERR_IO;
        }
    }

    size_t received = 0;
    err = sp_banner_recv(fd, result->data, sizeof(result->data),
                         timeout_ms, &received);

    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        int64_t end = (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
        result->elapsed_us = end - start;
    }

    result->len = received;
    result->complete = (err == SP_OK || err == SP_ERR_EOF);

    close(fd);
    result->fd = -1;

    if (received > 0) return SP_OK;
    return err;
}

sp_err_t sp_banner_probe(uint32_t ip, uint16_t port,
                         sp_probe_type_t probe_type,
                         int timeout_ms,
                         sp_banner_result_t *result) {
    (void)probe_type;
    return sp_banner_grab(ip, port, timeout_ms, result);
}

void sp_banner_parse_http(const char *raw, size_t len,
                          char *server, size_t server_sz,
                          char *content_type, size_t ct_sz) {
    if (server && server_sz > 0) server[0] = '\0';
    if (content_type && ct_sz > 0) content_type[0] = '\0';
    if (!raw || len == 0) return;

    const char *p = raw;
    const char *end = raw + len;

    while (p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        if (!eol) break;
        size_t line_len = (size_t)(eol - p);

        if (line_len > 8 && strncasecmp(p, "Server: ", 8) == 0) {
            if (server && server_sz > 0) {
                size_t val_len = line_len - 8;
                if (val_len >= server_sz) val_len = server_sz - 1;
                memcpy(server, p + 8, val_len);
                server[val_len] = '\0';
                while (val_len > 0 && (server[val_len - 1] == '\r' ||
                       server[val_len - 1] == ' ')) {
                    server[--val_len] = '\0';
                }
            }
        } else if (line_len > 14 && strncasecmp(p, "Content-Type: ", 14) == 0) {
            if (content_type && ct_sz > 0) {
                size_t val_len = line_len - 14;
                if (val_len >= ct_sz) val_len = ct_sz - 1;
                memcpy(content_type, p + 14, val_len);
                content_type[val_len] = '\0';
                while (val_len > 0 && (content_type[val_len - 1] == '\r' ||
                       content_type[val_len - 1] == ' ')) {
                    content_type[--val_len] = '\0';
                }
            }
        }

        p = eol + 1;
    }
}

sp_err_t sp_banner_parse_ssh(const char *raw, size_t len,
                             char *version, size_t ver_sz) {
    if (!raw || !version || ver_sz == 0) return SP_ERR_INVAL;
    version[0] = '\0';

    if (len < 4 || strncmp(raw, "SSH-", 4) != 0) return SP_ERR_NOTFOUND;

    const char *eol = memchr(raw, '\n', len);
    size_t line_len = eol ? (size_t)(eol - raw) : len;
    while (line_len > 0 && (raw[line_len - 1] == '\r' || raw[line_len - 1] == '\n'))
        line_len--;

    size_t copy = line_len < ver_sz - 1 ? line_len : ver_sz - 1;
    memcpy(version, raw, copy);
    version[copy] = '\0';
    return SP_OK;
}

void sp_banner_trim_crlf(char *banner) {
    if (!banner) return;
    size_t len = strlen(banner);
    while (len > 0 && (banner[len - 1] == '\r' || banner[len - 1] == '\n')) {
        banner[--len] = '\0';
    }
}
