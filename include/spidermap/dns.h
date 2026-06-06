#ifndef SPIDERMAP_DNS_H
#define SPIDERMAP_DNS_H

#include "types.h"
#include <pthread.h>

#define SP_DNS_PORT          53
#define SP_DNS_MAX_NAME      256
#define SP_DNS_MAX_ANSWERS   32
#define SP_DNS_CACHE_SIZE    4096
#define SP_DNS_MAX_SERVERS   8

#define SP_DNS_QR_QUERY    0
#define SP_DNS_QR_RESPONSE 1

#define SP_DNS_TYPE_A     1
#define SP_DNS_TYPE_AAAA  28
#define SP_DNS_TYPE_CNAME 5
#define SP_DNS_TYPE_MX    15
#define SP_DNS_TYPE_NS    2
#define SP_DNS_TYPE_PTR   12
#define SP_DNS_TYPE_SOA   6
#define SP_DNS_TYPE_TXT   16
#define SP_DNS_TYPE_SRV   33

#define SP_DNS_CLASS_IN   1

typedef struct {
    uint16_t id;
    uint8_t  qr;
    uint8_t  opcode;
    bool     aa;
    bool     tc;
    bool     rd;
    bool     ra;
    uint8_t  rcode;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} sp_dns_header_t;

typedef struct {
    char     name[SP_DNS_MAX_NAME];
    uint16_t type;
    uint16_t class_;
} sp_dns_question_t;

typedef struct {
    char     name[SP_DNS_MAX_NAME];
    uint16_t type;
    uint16_t class_;
    uint32_t ttl;
    uint16_t rdlength;
    uint8_t  rdata[SP_DNS_MAX_NAME];
} sp_dns_answer_t;

typedef struct {
    char     name[SP_DNS_MAX_NAME];
    uint32_t addr;
    int64_t  timestamp;
    bool     valid;
} sp_dns_cache_entry_t;

typedef struct {
    sp_dns_cache_entry_t entries[SP_DNS_CACHE_SIZE];
    size_t               count;
    pthread_mutex_t      lock;
} sp_dns_cache_t;

typedef struct {
    int              fd;
    struct sockaddr_in servers[SP_DNS_MAX_SERVERS];
    size_t           server_count;
    sp_dns_cache_t   cache;
    uint16_t         next_id;
    bool             initialized;
} sp_dns_resolver_t;

sp_err_t sp_dns_resolver_init(sp_dns_resolver_t *res);
sp_err_t sp_dns_resolver_close(sp_dns_resolver_t *res);
sp_err_t sp_dns_add_server(sp_dns_resolver_t *res, const char *addr);
sp_err_t sp_dns_resolve_sync(sp_dns_resolver_t *res, const char *name,
                             uint16_t type, uint32_t *addr, int timeout_ms);
sp_err_t sp_dns_resolve_async(sp_dns_resolver_t *res, const char *name,
                              uint16_t type, uint32_t *addr, int timeout_ms);

sp_err_t sp_dns_build_query(uint8_t *buf, size_t *out_len, uint16_t id,
                            const char *name, uint16_t type);
sp_err_t sp_dns_parse_header(const uint8_t *buf, size_t len, sp_dns_header_t *hdr);
sp_err_t sp_dns_parse_answer(const uint8_t *buf, size_t len,
                             const sp_dns_header_t *hdr,
                             sp_dns_answer_t *answers, size_t *count);

sp_err_t sp_dns_cache_init(sp_dns_cache_t *cache);
void     sp_dns_cache_destroy(sp_dns_cache_t *cache);
sp_err_t sp_dns_cache_add(sp_dns_cache_t *cache, const char *name, uint32_t addr, uint32_t ttl);
sp_err_t sp_dns_cache_lookup(const sp_dns_cache_t *cache, const char *name, uint32_t *addr);
void     sp_dns_cache_flush(sp_dns_cache_t *cache);

#endif
