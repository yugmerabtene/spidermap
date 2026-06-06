#ifndef SPIDERMAP_BANNER_H
#define SPIDERMAP_BANNER_H

#include "types.h"

#define SP_BANNER_DEFAULT_TIMEOUT_MS  5000
#define SP_BANNER_MAX_PROBES          16
#define SP_BANNER_RECV_SIZE           8192

typedef enum {
    SP_PROBE_NONE = 0,
    SP_PROBE_HTTP,
    SP_PROBE_HTTPS,
    SP_PROBE_SSH,
    SP_PROBE_FTP,
    SP_PROBE_SMTP,
    SP_PROBE_POP3,
    SP_PROBE_IMAP,
    SP_PROBE_DNS,
    SP_PROBE_TLS,
    SP_PROBE_GENERIC
} sp_probe_type_t;

typedef struct {
    sp_probe_type_t type;
    const char     *request;
    size_t          request_len;
} sp_banner_probe_t;

typedef struct {
    char    data[SP_MAX_BANNER];
    size_t  len;
    int     fd;
    bool    complete;
    int64_t elapsed_us;
} sp_banner_result_t;

sp_err_t sp_banner_grab(uint32_t ip, uint16_t port,
                        int timeout_ms,
                        sp_banner_result_t *result);

sp_err_t sp_banner_probe(uint32_t ip, uint16_t port,
                         sp_probe_type_t probe_type,
                         int timeout_ms,
                         sp_banner_result_t *result);

sp_probe_type_t sp_banner_guess_probe(uint16_t port);

void     sp_banner_parse_http(const char *raw, size_t len,
                              char *server, size_t server_sz,
                              char *content_type, size_t ct_sz);

sp_err_t sp_banner_parse_ssh(const char *raw, size_t len,
                             char *version, size_t ver_sz);

void     sp_banner_trim_crlf(char *banner);

#endif
