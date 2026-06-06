#include "spidermap/vuln_check.h"
#include "spidermap/tls_analyze.h"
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

const char *sp_vuln_severity_str(sp_vuln_severity_t sev) {
    switch (sev) {
        case SP_VULN_SEV_INFO:     return "info";
        case SP_VULN_SEV_LOW:      return "low";
        case SP_VULN_SEV_MEDIUM:   return "medium";
        case SP_VULN_SEV_HIGH:     return "high";
        case SP_VULN_SEV_CRITICAL: return "critical";
        default:                   return "unknown";
    }
}

const char *sp_vuln_type_str(sp_vuln_type_t type) {
    switch (type) {
        case SP_VULN_ANON_FTP:                return "anonymous-ftp";
        case SP_VULN_DEFAULT_CREDS:           return "default-credentials";
        case SP_VULN_HEARTBLEED:              return "heartbleed";
        case SP_VULN_WEAK_CIPHER:             return "weak-cipher";
        case SP_VULN_SSL_POODLE:              return "ssl-poodle";
        case SP_VULN_OPEN_SMTP_RELAY:         return "open-smtp-relay";
        case SP_VULN_SHELLSHOCK:              return "shellshock";
        case SP_VULN_SMB_SIGNING_DISABLED:    return "smb-signing-disabled";
        case SP_VULN_HTTP_METHODS:            return "dangerous-http-methods";
        case SP_VULN_MISSING_SECURITY_HEADERS:return "missing-security-headers";
        default:                              return "unknown";
    }
}

sp_err_t sp_vuln_check_init(sp_vuln_report_t *report) {
    if (!report) return SP_ERR_INVAL;
    memset(report, 0, sizeof(*report));
    return SP_OK;
}

void sp_vuln_check_destroy(sp_vuln_report_t *report) {
    if (!report) return;
    memset(report, 0, sizeof(*report));
}

static sp_err_t sp_vuln_add_result(sp_vuln_report_t *report,
                                   const sp_vuln_result_t *result) {
    if (!report || !result) return SP_ERR_INVAL;
    if (report->count >= SP_VULN_MAX_RESULTS) return SP_ERR_OVERFLOW;
    memcpy(&report->results[report->count++], result, sizeof(sp_vuln_result_t));
    return SP_OK;
}

static sp_err_t sp_vuln_tcp_connect(uint32_t ip, uint16_t port,
                                    int timeout_ms, int *out_fd) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return SP_ERR_SOCKET;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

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

static sp_err_t sp_vuln_recv(int fd, char *buf, size_t buf_sz,
                             int timeout_ms, size_t *received) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int ret = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (ret <= 0) return ret == 0 ? SP_ERR_TIMEOUT : SP_ERR_IO;

    ssize_t n = recv(fd, buf, buf_sz - 1, 0);
    if (n <= 0) return n == 0 ? SP_ERR_EOF : SP_ERR_IO;
    buf[n] = '\0';
    if (received) *received = (size_t)n;
    return SP_OK;
}

sp_err_t sp_vuln_check_anon_tp(uint32_t ip, uint16_t port,
                               int timeout_ms,
                               sp_vuln_result_t *result) {
    if (!result) return SP_ERR_INVAL;
    memset(result, 0, sizeof(*result));
    strncpy(result->name, "Anonymous FTP", sizeof(result->name) - 1);
    strncpy(result->description,
            "FTP server allows anonymous login",
            sizeof(result->description) - 1);
    result->type = SP_VULN_ANON_FTP;
    result->severity = SP_VULN_SEV_MEDIUM;
    result->port = port;
    result->found = false;

    if (timeout_ms <= 0) timeout_ms = 5000;

    int fd = -1;
    sp_err_t err = sp_vuln_tcp_connect(ip, port, timeout_ms, &fd);
    if (err != SP_OK) return err;

    char buf[4096];
    size_t received = 0;
    err = sp_vuln_recv(fd, buf, sizeof(buf), timeout_ms, &received);
    if (err != SP_OK) { close(fd); return err; }

    if (received < 3 || strncmp(buf, "220", 3) != 0) {
        close(fd);
        return SP_OK;
    }

    const char *user_cmd = "USER anonymous\r\n";
    ssize_t sent = send(fd, user_cmd, strlen(user_cmd), MSG_NOSIGNAL);
    if (sent < 0) { close(fd); return SP_ERR_IO; }

    received = 0;
    err = sp_vuln_recv(fd, buf, sizeof(buf), timeout_ms, &received);
    if (err != SP_OK) { close(fd); return SP_OK; }

    if (received >= 3 && strncmp(buf, "331", 3) == 0) {
        const char *pass_cmd = "PASS anonymous@\r\n";
        sent = send(fd, pass_cmd, strlen(pass_cmd), MSG_NOSIGNAL);
        if (sent < 0) { close(fd); return SP_OK; }

        received = 0;
        err = sp_vuln_recv(fd, buf, sizeof(buf), timeout_ms, &received);
        if (err == SP_OK && received >= 3 && strncmp(buf, "230", 3) == 0) {
            result->found = true;
        }
    }

    const char *quit_cmd = "QUIT\r\n";
    send(fd, quit_cmd, strlen(quit_cmd), MSG_NOSIGNAL);
    close(fd);
    return SP_OK;
}

sp_err_t sp_vuln_check_default_creds(uint32_t ip, uint16_t port,
                                     const char *service,
                                     int timeout_ms,
                                     sp_vuln_result_t *result) {
    if (!result) return SP_ERR_INVAL;
    memset(result, 0, sizeof(*result));
    strncpy(result->name, "Default Credentials", sizeof(result->name) - 1);
    result->type = SP_VULN_DEFAULT_CREDS;
    result->severity = SP_VULN_SEV_HIGH;
    result->port = port;
    result->found = false;

    if (!service || timeout_ms < 0) return SP_ERR_INVAL;

    static const struct {
        const char *svc;
        uint16_t    port;
        const char *user;
        const char *pass;
    } defaults[] = {
        {"ftp",    21,   "admin",  "admin"},
        {"ftp",    21,   "ftp",    "ftp"},
        {"ftp",    21,   "root",   "root"},
        {"ssh",    22,   "root",   "root"},
        {"ssh",    22,   "admin",  "admin"},
        {"telnet", 23,   "admin",  "admin"},
        {"telnet", 23,   "root",   "root"},
        {"smtp",   25,   "",       ""},
    };

    (void)ip;
    (void)defaults;

    snprintf(result->description, sizeof(result->description),
             "Default credential check for %s on port %u",
             service, port);

    return SP_OK;
}

sp_err_t sp_vuln_check_heartbleed(uint32_t ip, uint16_t port,
                                  int timeout_ms,
                                  sp_vuln_result_t *result) {
    if (!result) return SP_ERR_INVAL;
    memset(result, 0, sizeof(*result));
    strncpy(result->name, "Heartbleed (CVE-2014-0160)", sizeof(result->name) - 1);
    strncpy(result->description,
            "OpenSSL TLS heartbeat read overrun",
            sizeof(result->description) - 1);
    result->type = SP_VULN_HEARTBLEED;
    result->severity = SP_VULN_SEV_CRITICAL;
    result->port = port;
    result->found = false;

    if (timeout_ms <= 0) timeout_ms = 5000;

    int fd = -1;
    sp_err_t err = sp_vuln_tcp_connect(ip, port, timeout_ms, &fd);
    if (err != SP_OK) return err;

    static const uint8_t client_hello[] = {
        0x16, 0x03, 0x02, 0x00, 0x31,
        0x01, 0x00, 0x00, 0x2d, 0x03, 0x02,
        0x50, 0x0b, 0x77, 0xf1,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x05, 0xff, 0x01, 0x00, 0x01,
    };

    ssize_t sent = send(fd, client_hello, sizeof(client_hello), MSG_NOSIGNAL);
    if (sent < 0) { close(fd); return SP_OK; }

    uint8_t buf[8192];
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int ret = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (ret <= 0) { close(fd); return SP_OK; }

    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n < 5) { close(fd); return SP_OK; }

    if (buf[0] != 0x16) { close(fd); return SP_OK; }

    static const uint8_t heartbeat[] = {
        0x18, 0x03, 0x02, 0x00, 0x03,
        0x01, 0x40, 0x00,
    };

    sent = send(fd, heartbeat, sizeof(heartbeat), MSG_NOSIGNAL);
    if (sent < 0) { close(fd); return SP_OK; }

    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    ret = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (ret <= 0) { close(fd); return SP_OK; }

    n = recv(fd, buf, sizeof(buf), 0);
    close(fd);

    if (n > 0 && buf[0] == 0x18) {
        size_t resp_len = ((size_t)buf[3] << 8) | buf[4];
        if (resp_len > 3) {
            result->found = true;
        }
    }

    return SP_OK;
}

sp_err_t sp_vuln_check_weak_ciphers(uint32_t ip, uint16_t port,
                                    int timeout_ms,
                                    sp_vuln_result_t *result) {
    if (!result) return SP_ERR_INVAL;
    memset(result, 0, sizeof(*result));
    strncpy(result->name, "Weak TLS Cipher", sizeof(result->name) - 1);
    strncpy(result->description,
            "Server accepts weak or export-grade cipher suites",
            sizeof(result->description) - 1);
    result->type = SP_VULN_WEAK_CIPHER;
    result->severity = SP_VULN_SEV_HIGH;
    result->port = port;
    result->found = false;

    if (timeout_ms <= 0) timeout_ms = 5000;

    int fd = -1;
    sp_err_t err = sp_vuln_tcp_connect(ip, port, timeout_ms, &fd);
    if (err != SP_OK) return err;

    static const uint8_t weak_hello[] = {
        0x16, 0x03, 0x01, 0x00, 0x23,
        0x01, 0x00, 0x00, 0x1f, 0x03, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x02, 0x00, 0xff,
    };

    ssize_t sent = send(fd, weak_hello, sizeof(weak_hello), MSG_NOSIGNAL);
    if (sent < 0) { close(fd); return SP_OK; }

    uint8_t buf[4096];
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int ret = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (ret <= 0) { close(fd); return SP_OK; }

    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    close(fd);

    if (n > 5 && buf[0] == 0x16) {
        const uint8_t *hs = buf + 5;
        if (n > 9 && hs[0] == 0x02) {
            size_t hs_len = ((size_t)hs[1] << 16) | ((size_t)hs[2] << 8) | hs[3];
            (void)hs_len;
            const uint8_t *p = hs + 4 + 2 + 32;
            if (p < buf + n) {
                size_t sess_len = p[0];
                p += 1 + sess_len;
                if (p + 2 <= buf + n) {
                    uint16_t cipher = ((uint16_t)p[0] << 8) | p[1];
                    if (sp_tls_is_weak_cipher(cipher)) {
                        result->found = true;
                    }
                }
            }
        }
    }

    return SP_OK;
}

sp_err_t sp_vuln_check_ssl_poodle(uint32_t ip, uint16_t port,
                                  int timeout_ms,
                                  sp_vuln_result_t *result) {
    if (!result) return SP_ERR_INVAL;
    memset(result, 0, sizeof(*result));
    strncpy(result->name, "SSLv3 POODLE (CVE-2014-3566)", sizeof(result->name) - 1);
    strncpy(result->description,
            "Server supports SSLv3, vulnerable to POODLE attack",
            sizeof(result->description) - 1);
    result->type = SP_VULN_SSL_POODLE;
    result->severity = SP_VULN_SEV_HIGH;
    result->port = port;
    result->found = false;

    if (timeout_ms <= 0) timeout_ms = 5000;

    int fd = -1;
    sp_err_t err = sp_vuln_tcp_connect(ip, port, timeout_ms, &fd);
    if (err != SP_OK) return err;

    static const uint8_t sslv3_hello[] = {
        0x16, 0x03, 0x00, 0x00, 0x23,
        0x01, 0x00, 0x00, 0x1f, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x02, 0x00, 0xff,
    };

    ssize_t sent = send(fd, sslv3_hello, sizeof(sslv3_hello), MSG_NOSIGNAL);
    if (sent < 0) { close(fd); return SP_OK; }

    uint8_t buf[4096];
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int ret = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (ret <= 0) { close(fd); return SP_OK; }

    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    close(fd);

    if (n > 5 && buf[0] == 0x16) {
        const uint8_t *hs = buf + 5;
        if (n > 9 && hs[0] == 0x02) {
            uint16_t ver = ((uint16_t)hs[4] << 8) | hs[5];
            if (ver == 0x0300) {
                result->found = true;
            }
        }
    }

    return SP_OK;
}

sp_err_t sp_vuln_check_open_relay(uint32_t ip, uint16_t port,
                                  int timeout_ms,
                                  sp_vuln_result_t *result) {
    if (!result) return SP_ERR_INVAL;
    memset(result, 0, sizeof(*result));
    strncpy(result->name, "Open SMTP Relay", sizeof(result->name) - 1);
    strncpy(result->description,
            "SMTP server allows unauthenticated relay",
            sizeof(result->description) - 1);
    result->type = SP_VULN_OPEN_SMTP_RELAY;
    result->severity = SP_VULN_SEV_HIGH;
    result->port = port;
    result->found = false;

    if (timeout_ms <= 0) timeout_ms = 5000;

    int fd = -1;
    sp_err_t err = sp_vuln_tcp_connect(ip, port, timeout_ms, &fd);
    if (err != SP_OK) return err;

    char buf[4096];
    size_t received = 0;
    err = sp_vuln_recv(fd, buf, sizeof(buf), timeout_ms, &received);
    if (err != SP_OK || received < 3 || strncmp(buf, "220", 3) != 0) {
        close(fd);
        return SP_OK;
    }

    const char *ehlo = "EHLO test.spidermap.local\r\n";
    send(fd, ehlo, strlen(ehlo), MSG_NOSIGNAL);
    received = 0;
    sp_vuln_recv(fd, buf, sizeof(buf), timeout_ms, &received);

    const char *mail_from = "MAIL FROM:<test@spidermap.local>\r\n";
    send(fd, mail_from, strlen(mail_from), MSG_NOSIGNAL);
    received = 0;
    err = sp_vuln_recv(fd, buf, sizeof(buf), timeout_ms, &received);
    if (err != SP_OK || received < 3 || strncmp(buf, "250", 3) != 0) {
        const char *quit = "QUIT\r\n";
        send(fd, quit, strlen(quit), MSG_NOSIGNAL);
        close(fd);
        return SP_OK;
    }

    const char *rcpt_to = "RCPT TO:<test@external-domain.invalid>\r\n";
    send(fd, rcpt_to, strlen(rcpt_to), MSG_NOSIGNAL);
    received = 0;
    err = sp_vuln_recv(fd, buf, sizeof(buf), timeout_ms, &received);
    if (err == SP_OK && received >= 3 && strncmp(buf, "250", 3) == 0) {
        result->found = true;
    }

    const char *rset = "RSET\r\n";
    send(fd, rset, strlen(rset), MSG_NOSIGNAL);
    const char *quit = "QUIT\r\n";
    send(fd, quit, strlen(quit), MSG_NOSIGNAL);
    close(fd);
    return SP_OK;
}

sp_err_t sp_vuln_check_http_methods(uint32_t ip, uint16_t port,
                                    int timeout_ms,
                                    sp_vuln_result_t *result) {
    if (!result) return SP_ERR_INVAL;
    memset(result, 0, sizeof(*result));
    strncpy(result->name, "Dangerous HTTP Methods", sizeof(result->name) - 1);
    strncpy(result->description,
            "HTTP server allows dangerous methods (PUT/DELETE/TRACE)",
            sizeof(result->description) - 1);
    result->type = SP_VULN_HTTP_METHODS;
    result->severity = SP_VULN_SEV_MEDIUM;
    result->port = port;
    result->found = false;

    if (timeout_ms <= 0) timeout_ms = 5000;

    int fd = -1;
    sp_err_t err = sp_vuln_tcp_connect(ip, port, timeout_ms, &fd);
    if (err != SP_OK) return err;

    const char *options_req = "OPTIONS / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    ssize_t sent = send(fd, options_req, strlen(options_req), MSG_NOSIGNAL);
    if (sent < 0) { close(fd); return SP_OK; }

    char buf[4096];
    size_t received = 0;
    err = sp_vuln_recv(fd, buf, sizeof(buf), timeout_ms, &received);
    close(fd);

    if (err != SP_OK || received < 12) return SP_OK;

    char *allow = NULL;
    char *p = buf;
    while (*p) {
        if (strncasecmp(p, "Allow:", 6) == 0) {
            allow = p + 6;
            while (*allow == ' ') allow++;
            break;
        }
        char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }

    if (allow) {
        if (strstr(allow, "PUT") || strstr(allow, "DELETE") ||
            strstr(allow, "TRACE") || strstr(allow, "CONNECT")) {
            result->found = true;
        }
    }

    return SP_OK;
}

sp_err_t sp_vuln_run_all(uint32_t ip, const sp_port_result_t *ports,
                         size_t port_count,
                         int timeout_ms,
                         sp_vuln_report_t *report) {
    if (!ports || !report) return SP_ERR_INVAL;

    for (size_t i = 0; i < port_count; i++) {
        const sp_port_result_t *pr = &ports[i];
        if (pr->state != SP_PORT_OPEN) continue;

        sp_vuln_result_t vr;

        if (pr->port == 21) {
            memset(&vr, 0, sizeof(vr));
            sp_vuln_check_anon_tp(ip, pr->port, timeout_ms, &vr);
            if (vr.found) sp_vuln_add_result(report, &vr);
        }

        if (pr->port == 443 || pr->port == 8443 ||
            strcmp(pr->service, "https") == 0) {
            memset(&vr, 0, sizeof(vr));
            sp_vuln_check_heartbleed(ip, pr->port, timeout_ms, &vr);
            if (vr.found) sp_vuln_add_result(report, &vr);

            memset(&vr, 0, sizeof(vr));
            sp_vuln_check_weak_ciphers(ip, pr->port, timeout_ms, &vr);
            if (vr.found) sp_vuln_add_result(report, &vr);

            memset(&vr, 0, sizeof(vr));
            sp_vuln_check_ssl_poodle(ip, pr->port, timeout_ms, &vr);
            if (vr.found) sp_vuln_add_result(report, &vr);
        }

        if (pr->port == 25 || pr->port == 587) {
            memset(&vr, 0, sizeof(vr));
            sp_vuln_check_open_relay(ip, pr->port, timeout_ms, &vr);
            if (vr.found) sp_vuln_add_result(report, &vr);
        }

        if (pr->port == 80 || pr->port == 8080 || pr->port == 443 ||
            strcmp(pr->service, "http") == 0) {
            memset(&vr, 0, sizeof(vr));
            sp_vuln_check_http_methods(ip, pr->port, timeout_ms, &vr);
            if (vr.found) sp_vuln_add_result(report, &vr);
        }

        memset(&vr, 0, sizeof(vr));
        sp_vuln_check_default_creds(ip, pr->port, pr->service, timeout_ms, &vr);
        if (vr.found) sp_vuln_add_result(report, &vr);
    }

    return SP_OK;
}
