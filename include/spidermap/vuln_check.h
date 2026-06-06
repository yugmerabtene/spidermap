#ifndef SPIDERMAP_VULN_CHECK_H
#define SPIDERMAP_VULN_CHECK_H

#include "types.h"

#define SP_VULN_MAX_NAME     128
#define SP_VULN_MAX_DESC     512
#define SP_VULN_MAX_RESULTS  64

typedef enum {
    SP_VULN_SEV_INFO = 0,
    SP_VULN_SEV_LOW,
    SP_VULN_SEV_MEDIUM,
    SP_VULN_SEV_HIGH,
    SP_VULN_SEV_CRITICAL
} sp_vuln_severity_t;

typedef enum {
    SP_VULN_ANON_FTP = 0,
    SP_VULN_DEFAULT_CREDS,
    SP_VULN_HEARTBLEED,
    SP_VULN_WEAK_CIPHER,
    SP_VULN_SSL_POODLE,
    SP_VULN_OPEN_SMTP_RELAY,
    SP_VULN_SHELLSHOCK,
    SP_VULN_SMB_SIGNING_DISABLED,
    SP_VULN_HTTP_METHODS,
    SP_VULN_MISSING_SECURITY_HEADERS,
    SP_VULN_TYPE_COUNT
} sp_vuln_type_t;

typedef struct {
    char              name[SP_VULN_MAX_NAME];
    char              description[SP_VULN_MAX_DESC];
    sp_vuln_type_t    type;
    sp_vuln_severity_t severity;
    uint16_t          port;
    bool              found;
} sp_vuln_result_t;

typedef struct {
    sp_vuln_result_t results[SP_VULN_MAX_RESULTS];
    size_t           count;
} sp_vuln_report_t;

sp_err_t sp_vuln_check_init(sp_vuln_report_t *report);
void     sp_vuln_check_destroy(sp_vuln_report_t *report);

sp_err_t sp_vuln_check_anon_tp(uint32_t ip, uint16_t port,
                               int timeout_ms,
                               sp_vuln_result_t *result);

sp_err_t sp_vuln_check_default_creds(uint32_t ip, uint16_t port,
                                     const char *service,
                                     int timeout_ms,
                                     sp_vuln_result_t *result);

sp_err_t sp_vuln_check_heartbleed(uint32_t ip, uint16_t port,
                                  int timeout_ms,
                                  sp_vuln_result_t *result);

sp_err_t sp_vuln_check_weak_ciphers(uint32_t ip, uint16_t port,
                                    int timeout_ms,
                                    sp_vuln_result_t *result);

sp_err_t sp_vuln_check_ssl_poodle(uint32_t ip, uint16_t port,
                                  int timeout_ms,
                                  sp_vuln_result_t *result);

sp_err_t sp_vuln_check_open_relay(uint32_t ip, uint16_t port,
                                  int timeout_ms,
                                  sp_vuln_result_t *result);

sp_err_t sp_vuln_check_http_methods(uint32_t ip, uint16_t port,
                                    int timeout_ms,
                                    sp_vuln_result_t *result);

sp_err_t sp_vuln_run_all(uint32_t ip, const sp_port_result_t *ports,
                         size_t port_count,
                         int timeout_ms,
                         sp_vuln_report_t *report);

const char *sp_vuln_severity_str(sp_vuln_severity_t sev);
const char *sp_vuln_type_str(sp_vuln_type_t type);

#endif
