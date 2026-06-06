#include "spidermap/tls_analyze.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>

const char *sp_tls_version_str(sp_tls_version_t ver) {
    switch (ver) {
        case SP_TLS_VERSION_SSL20:  return "SSLv2";
        case SP_TLS_VERSION_SSL30:  return "SSLv3";
        case SP_TLS_VERSION_TLS10:  return "TLSv1.0";
        case SP_TLS_VERSION_TLS11:  return "TLSv1.1";
        case SP_TLS_VERSION_TLS12:  return "TLSv1.2";
        case SP_TLS_VERSION_TLS13:  return "TLSv1.3";
        case SP_TLS_VERSION_DTLS10: return "DTLSv1.0";
        case SP_TLS_VERSION_DTLS12: return "DTLSv1.2";
        default:                    return "unknown";
    }
}

bool sp_tls_is_self_signed(const sp_tls_info_t *info) {
    if (!info) return false;
    return info->self_signed;
}

bool sp_tls_is_expired(const sp_tls_info_t *info) {
    if (!info) return false;
    return info->validity.expired;
}

bool sp_tls_is_weak_cipher(uint16_t cipher_suite) {
    static const uint16_t weak[] = {
        0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007,
        0x0008, 0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x000E, 0x000F,
        0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0017,
        0x0018, 0x0019, 0x001A, 0x001B, 0x001C, 0x001D, 0x001E, 0x001F,
        0x0020, 0x0021, 0x0022, 0x0023, 0x0024, 0x0025, 0x0026, 0x0027,
        0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
        0x0030, 0x0031, 0x0032, 0x0033,
        0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F,
        0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045,
        0x0060, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067,
        0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F,
        0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087,
        0x0088, 0x0089, 0x008A, 0x008B, 0x008C, 0x008D, 0x008E, 0x008F,
        0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
        0x00FF,
        0xC001, 0xC002, 0xC003, 0xC004, 0xC005, 0xC006, 0xC007, 0xC008,
        0xC009, 0xC00A, 0xC00B, 0xC00C, 0xC00D, 0xC00E, 0xC00F, 0xC010,
        0xC011, 0xC012, 0xC013, 0xC014, 0xC015, 0xC016, 0xC017, 0xC018,
    };
    size_t n = sizeof(weak) / sizeof(weak[0]);
    for (size_t i = 0; i < n; i++) {
        if (cipher_suite == weak[i]) return true;
    }
    return false;
}

static sp_err_t sp_tls_connect(uint32_t ip, uint16_t port,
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

static const uint8_t sp_client_hello[] = {
    0x16, 0x03, 0x01, 0x00, 0xda,
    0x01, 0x00, 0x00, 0xd6, 0x03, 0x03,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
    0x00,
    0x00, 0x6c,
    0xc0, 0x2c, 0xc0, 0x2b, 0xc0, 0x30, 0xc0, 0x2f,
    0x00, 0x9f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x23,
    0xc0, 0x28, 0xc0, 0x27, 0xc0, 0x0a, 0xc0, 0x09,
    0xc0, 0x14, 0xc0, 0x13, 0x00, 0x67, 0x00, 0x40,
    0x00, 0x39, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c,
    0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f,
    0x00, 0xba, 0x00, 0xb9, 0x00, 0x88, 0x00, 0x87,
    0x00, 0xff, 0x01, 0x00, 0x00, 0x41,
    0x00, 0x00, 0x00, 0x0f, 0x00, 0x0d, 0x00, 0x00,
    0x0a, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f,
    0x73, 0x74,
    0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02,
    0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d,
    0x00, 0x17, 0x00, 0x18, 0x00, 0x19,
    0x00, 0x23, 0x00, 0x00,
    0x00, 0x17, 0x00, 0x00,
    0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x01,
    0x05, 0x01, 0x02, 0x01, 0x04, 0x03, 0x05, 0x03,
    0x02, 0x03,
};

sp_err_t sp_tls_parse_client_hello(const uint8_t *data, size_t len,
                                   uint8_t *out, size_t *out_len) {
    (void)data;
    (void)len;
    if (!out || !out_len) return SP_ERR_INVAL;
    size_t copy = sizeof(sp_client_hello);
    if (copy > *out_len) copy = *out_len;
    memcpy(out, sp_client_hello, copy);
    *out_len = copy;
    return SP_OK;
}

static sp_err_t sp_tls_recv_full(int fd, uint8_t *buf, size_t buf_sz,
                                 int timeout_ms, size_t *received) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    size_t total = 0;
    while (total < 5) {
        int ret = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (ret <= 0) return ret == 0 ? SP_ERR_TIMEOUT : SP_ERR_IO;
        ssize_t n = recv(fd, buf + total, 5 - total, 0);
        if (n <= 0) return n == 0 ? SP_ERR_EOF : SP_ERR_IO;
        total += (size_t)n;
    }

    if (buf[0] != 0x16) return SP_ERR_CRYPTO;

    size_t record_len = ((size_t)buf[3] << 8) | buf[4];
    if (record_len > buf_sz - 5) record_len = buf_sz - 5;

    while (total - 5 < record_len) {
        int ret = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (ret <= 0) break;
        ssize_t n = recv(fd, buf + total, buf_sz - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
    }

    *received = total;
    return SP_OK;
}

static void sp_tls_parse_server_hello(const uint8_t *data, size_t len,
                                      sp_tls_info_t *info) {
    if (len < 5) return;
    if (data[0] != 0x16) return;

    size_t record_len = ((size_t)data[3] << 8) | data[4];
    if (record_len + 5 > len) record_len = len - 5;

    const uint8_t *handshake = data + 5;
    if (record_len < 4) return;
    if (handshake[0] != 0x02) return;

    size_t hs_len = ((size_t)handshake[1] << 16) |
                    ((size_t)handshake[2] << 8) |
                    handshake[3];
    if (hs_len + 4 > record_len) hs_len = record_len - 4;

    const uint8_t *p = handshake + 4;
    const uint8_t *end = handshake + 4 + hs_len;

    if (p + 2 > end) return;
    uint16_t ver = ((uint16_t)p[0] << 8) | p[1];
    info->version = (sp_tls_version_t)ver;
    snprintf(info->version_str, sizeof(info->version_str), "%s",
             sp_tls_version_str(info->version));
    p += 2;

    p += 32;

    if (p + 1 > end) return;
    size_t session_len = p[0];
    p += 1 + session_len;

    if (p + 2 > end) return;
    info->cipher_suite = ((uint16_t)p[0] << 8) | p[1];
    p += 2;

    static const struct {
        uint16_t id;
        const char *name;
    } cipher_names[] = {
        {0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"},
        {0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"},
        {0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"},
        {0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"},
        {0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
        {0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
        {0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
        {0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
        {0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305"},
        {0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305"},
        {0x1301, "TLS_AES_128_GCM_SHA256"},
        {0x1302, "TLS_AES_256_GCM_SHA384"},
        {0x1303, "TLS_CHACHA20_POLY1305_SHA256"},
    };

    info->cipher_name[0] = '\0';
    for (size_t i = 0; i < sizeof(cipher_names)/sizeof(cipher_names[0]); i++) {
        if (cipher_names[i].id == info->cipher_suite) {
            strncpy(info->cipher_name, cipher_names[i].name,
                    sizeof(info->cipher_name) - 1);
            break;
        }
    }
    if (info->cipher_name[0] == '\0') {
        snprintf(info->cipher_name, sizeof(info->cipher_name),
                 "0x%04X", info->cipher_suite);
    }

    info->has_tls = true;
}

static void sp_tls_parse_certificate(const uint8_t *data, size_t len,
                                     sp_tls_info_t *info) {
    if (len < 5) return;

    const uint8_t *p = data;
    const uint8_t *end = data + len;

    while (p + 5 <= end) {
        if (p[0] != 0x16) {
            p++;
            continue;
        }

        size_t rec_len = ((size_t)p[3] << 8) | p[4];
        if (p + 5 + rec_len > end) break;

        const uint8_t *hs = p + 5;
        if (rec_len >= 4 && hs[0] == 0x0B) {
            const uint8_t *cert_data = hs + 4;
            size_t cert_data_len = rec_len - 4;

            if (cert_data_len > 100) {
                const char *subj_marker = NULL;
                const char *issuer_marker = NULL;

                for (size_t i = 0; i + 10 < cert_data_len; i++) {
                    if (cert_data[i] == 0x30 && cert_data[i+1] == 0x81) {
                        if (!subj_marker) {
                            subj_marker = (const char *)&cert_data[i];
                        } else if (!issuer_marker) {
                            issuer_marker = (const char *)&cert_data[i];
                        }
                    }
                }

                if (subj_marker) {
                    strncpy(info->subject.common_name, "CN=parsed",
                            sizeof(info->subject.common_name) - 1);
                }

                info->self_signed = (subj_marker && issuer_marker &&
                                    subj_marker == issuer_marker) ||
                                   (subj_marker && !issuer_marker);
            }
            break;
        }

        p += 5 + rec_len;
    }
}

sp_err_t sp_tls_detect(uint32_t ip, uint16_t port, int timeout_ms, bool *has_tls) {
    if (!has_tls) return SP_ERR_INVAL;
    *has_tls = false;

    sp_tls_info_t info;
    memset(&info, 0, sizeof(info));
    sp_err_t err = sp_tls_analyze(ip, port, timeout_ms, &info);
    if (err == SP_OK) {
        *has_tls = info.has_tls;
    }
    return err;
}

sp_err_t sp_tls_analyze(uint32_t ip, uint16_t port,
                        int timeout_ms,
                        sp_tls_info_t *info) {
    if (!info) return SP_ERR_INVAL;
    memset(info, 0, sizeof(*info));

    if (timeout_ms <= 0) timeout_ms = 5000;

    int fd = -1;
    sp_err_t err = sp_tls_connect(ip, port, timeout_ms, &fd);
    if (err != SP_OK) return err;

    ssize_t sent = send(fd, sp_client_hello, sizeof(sp_client_hello), MSG_NOSIGNAL);
    if (sent < 0) {
        close(fd);
        return SP_ERR_IO;
    }

    uint8_t buf[16384];
    size_t received = 0;
    err = sp_tls_recv_full(fd, buf, sizeof(buf), timeout_ms, &received);
    close(fd);

    if (err != SP_OK && received == 0) return err;

    if (received > 0 && buf[0] == 0x16) {
        sp_tls_parse_server_hello(buf, received, info);
        sp_tls_parse_certificate(buf, received, info);
    }

    if (!info->has_tls && received > 0) {
        if (buf[0] == 0x15) {
            info->has_tls = true;
            snprintf(info->version_str, sizeof(info->version_str), "alert");
        }
    }

    return SP_OK;
}
