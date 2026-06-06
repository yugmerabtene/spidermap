#ifndef SPIDERMAP_FINGERPRINT_H
#define SPIDERMAP_FINGERPRINT_H

#include "types.h"

#define SP_FP_MAX_ENTRIES    256
#define SP_FP_MAX_OPTIONS    64
#define SP_FP_MAX_LINE       512

typedef struct {
    uint8_t  kind;
    uint8_t  length;
    uint32_t value;
} sp_tcp_opt_t;

typedef struct {
    uint8_t    ttl;
    uint16_t   window_size;
    bool       dont_fragment;
    uint8_t    tos;
    uint16_t   ip_id;
    uint16_t   mss;
    bool       sack_ok;
    uint8_t    window_scale;
    bool       timestamps;
    sp_tcp_opt_t tcp_options[SP_FP_MAX_OPTIONS];
    size_t     tcp_option_count;
} sp_tcp_fingerprint_t;

typedef struct {
    char     os_name[SP_MAX_OS_NAME];
    char     vendor[SP_MAX_OS_NAME];
    uint8_t  ttl_min;
    uint8_t  ttl_max;
    uint16_t window_sizes[8];
    size_t   window_count;
    char     tcp_options_str[SP_FP_MAX_OPTIONS];
} sp_os_entry_t;

typedef struct {
    sp_os_entry_t entries[SP_FP_MAX_ENTRIES];
    size_t        count;
    bool          loaded;
} sp_os_db_t;

typedef struct {
    char   os_name[SP_MAX_OS_NAME];
    char   vendor[SP_MAX_OS_NAME];
    float  accuracy;
} sp_os_match_t;

sp_err_t sp_os_db_init(sp_os_db_t *db);
void     sp_os_db_destroy(sp_os_db_t *db);
sp_err_t sp_os_db_load(sp_os_db_t *db, const char *path);
void     sp_os_db_load_builtin(sp_os_db_t *db);

void     sp_fingerprint_from_packet(const void *ip_hdr, const void *tcp_hdr,
                                    size_t pkt_len,
                                    sp_tcp_fingerprint_t *fp);

sp_err_t sp_os_fingerprint_match(const sp_os_db_t *db,
                                 const sp_tcp_fingerprint_t *fp,
                                 sp_os_match_t *matches,
                                 size_t max_matches,
                                 size_t *match_count);

#endif
