#ifndef SPIDERMAP_TLS_ANALYZE_H
#define SPIDERMAP_TLS_ANALYZE_H

#include "types.h"

#define SP_TLS_MAX_SUBJECT    512
#define SP_TLS_MAX_ISSUER     512
#define SP_TLS_MAX_SAN        256
#define SP_TLS_MAX_SAN_COUNT  32
#define SP_TLS_MAX_VERSION    32
#define SP_TLS_MAX_CIPHER     128
#define SP_TLS_MAX_SIGALG     128

typedef enum {
    SP_TLS_VERSION_UNKNOWN = 0,
    SP_TLS_VERSION_SSL20   = 0x0200,
    SP_TLS_VERSION_SSL30   = 0x0300,
    SP_TLS_VERSION_TLS10   = 0x0301,
    SP_TLS_VERSION_TLS11   = 0x0302,
    SP_TLS_VERSION_TLS12   = 0x0303,
    SP_TLS_VERSION_TLS13   = 0x0304,
    SP_TLS_VERSION_DTLS10  = 0xFEFF,
    SP_TLS_VERSION_DTLS12  = 0xFEFD
} sp_tls_version_t;

typedef struct {
    char name[SP_TLS_MAX_SUBJECT];
    char common_name[SP_TLS_MAX_SUBJECT];
    char org[SP_TLS_MAX_SUBJECT];
    char country[8];
    char state[SP_TLS_MAX_SUBJECT];
    char locality[SP_TLS_MAX_SUBJECT];
} sp_tls_name_t;

typedef struct {
    int64_t not_before;
    int64_t not_after;
    bool    expired;
    bool    not_yet_valid;
} sp_tls_validity_t;

typedef struct {
    sp_tls_version_t  version;
    char              version_str[SP_TLS_MAX_VERSION];
    uint16_t          cipher_suite;
    char              cipher_name[SP_TLS_MAX_CIPHER];
    sp_tls_name_t     subject;
    sp_tls_name_t     issuer;
    sp_tls_validity_t validity;
    bool              self_signed;
    char              sans[SP_TLS_MAX_SAN_COUNT][SP_TLS_MAX_SAN];
    size_t            san_count;
    uint16_t          key_bits;
    char              sig_algorithm[SP_TLS_MAX_SIGALG];
    bool              has_tls;
} sp_tls_info_t;

sp_err_t sp_tls_detect(uint32_t ip, uint16_t port, int timeout_ms, bool *has_tls);

sp_err_t sp_tls_analyze(uint32_t ip, uint16_t port,
                        int timeout_ms,
                        sp_tls_info_t *info);

const char *sp_tls_version_str(sp_tls_version_t ver);

bool     sp_tls_is_self_signed(const sp_tls_info_t *info);
bool     sp_tls_is_expired(const sp_tls_info_t *info);
bool     sp_tls_is_weak_cipher(uint16_t cipher_suite);

sp_err_t sp_tls_parse_client_hello(const uint8_t *data, size_t len,
                                   uint8_t *out, size_t *out_len);

#endif
