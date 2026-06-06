#ifndef SPIDERMAP_SERVICE_H
#define SPIDERMAP_SERVICE_H

#include "types.h"

#define SP_SERVICE_MAX_SIGNATURES  512
#define SP_SERVICE_MAX_PATTERN     256
#define SP_SERVICE_MAX_PRODUCT     128
#define SP_SERVICE_MAX_VERSION     128
#define SP_SERVICE_MAX_EXTRA       512
#define SP_SERVICE_MAX_LINE        1024
#define SP_SERVICE_CONFIDENCE_MAX  10

typedef struct {
    char service[SP_MAX_SERVICE_NAME];
    uint16_t port;
    char pattern[SP_SERVICE_MAX_PATTERN];
    char product_pattern[SP_SERVICE_MAX_PRODUCT];
    char version_pattern[SP_SERVICE_MAX_VERSION];
} sp_service_sig_t;

typedef struct {
    sp_service_sig_t *sigs;
    size_t count;
    size_t capacity;
    bool loaded;
} sp_service_db_t;

typedef struct {
    char service[SP_MAX_SERVICE_NAME];
    char product[SP_SERVICE_MAX_PRODUCT];
    char version[SP_SERVICE_MAX_VERSION];
    char extra[SP_SERVICE_MAX_EXTRA];
    int  confidence;
} sp_service_match_t;

sp_err_t sp_service_db_init(sp_service_db_t *db);
void     sp_service_db_destroy(sp_service_db_t *db);
sp_err_t sp_service_db_load(sp_service_db_t *db, const char *path);
void     sp_service_db_load_builtin(sp_service_db_t *db);

sp_err_t sp_service_detect(const sp_service_db_t *db,
                           uint16_t port,
                           const char *banner,
                           sp_service_match_t *match);

int      sp_service_match_pattern(const char *pattern, const char *text);
sp_err_t sp_service_extract_field(const char *pattern, const char *text,
                                 char *out, size_t out_sz);

#endif
