#ifndef SPIDERMAP_TARGET_H
#define SPIDERMAP_TARGET_H

#include "types.h"
#include "config.h"

#define SP_TARGET_MAX_RANGES  4096
#define SP_TARGET_MAX_EXCLUDE 1024
#define SP_TARGET_MAX_PORTS   65536

typedef struct {
    uint32_t start_ip;
    uint32_t end_ip;
} sp_ip_span_t;

typedef struct {
    uint16_t start_port;
    uint16_t end_port;
} sp_port_span_t;

typedef struct {
    sp_ip_span_t   ip_spans[SP_TARGET_MAX_RANGES];
    size_t         ip_span_count;
    sp_port_span_t port_spans[SP_TARGET_MAX_RANGES];
    size_t         port_span_count;
    sp_ip_span_t   exclude_spans[SP_TARGET_MAX_EXCLUDE];
    size_t         exclude_count;
    uint64_t       total_targets;
    uint64_t       total_ports;
    bool           randomized;
    uint32_t       seed;
} sp_target_set_t;

typedef struct {
    const sp_target_set_t *set;
    uint64_t  index;
    uint64_t  total;
    uint32_t  seed;
    bool      shuffled;
} sp_target_iter_t;

sp_err_t sp_target_create(sp_target_set_t **ts);
void     sp_target_destroy(sp_target_set_t *ts);
sp_err_t sp_target_add_cidr(sp_target_set_t *ts, const char *cidr);
sp_err_t sp_target_add_range(sp_target_set_t *ts, const char *range_str);
sp_err_t sp_target_add_host(sp_target_set_t *ts, const char *hostname);
sp_err_t sp_target_add_port_spec(sp_target_set_t *ts, const char *portspec);
sp_err_t sp_target_exclude_cidr(sp_target_set_t *ts, const char *cidr);
sp_err_t sp_target_exclude_range(sp_target_set_t *ts, const char *range_str);
sp_err_t sp_target_randomize(sp_target_set_t *ts, uint32_t seed);
sp_err_t sp_target_finalize(sp_target_set_t *ts);
uint64_t sp_target_count(const sp_target_set_t *ts);
uint64_t sp_target_port_count(const sp_target_set_t *ts);

sp_err_t sp_target_iter_init(sp_target_iter_t *it, const sp_target_set_t *ts, uint32_t seed);
bool     sp_target_iter_next(sp_target_iter_t *it, uint32_t *ip, uint16_t *port);
void     sp_target_iter_reset(sp_target_iter_t *it);
uint64_t sp_target_iter_index(const sp_target_iter_t *it);
sp_err_t sp_target_iter_save(const sp_target_iter_t *it, const char *path);
sp_err_t sp_target_iter_restore(sp_target_iter_t *it, const char *path);

sp_err_t sp_target_parse_cidr(const char *cidr, uint32_t *start_ip, uint32_t *end_ip);
sp_err_t sp_target_parse_range(const char *range_str, uint32_t *start_ip, uint32_t *end_ip);
sp_err_t sp_target_parse_ports(const char *portspec, uint16_t *ports, size_t max_ports, size_t *count);
sp_err_t sp_target_resolve(const char *hostname, uint32_t *ip);

static inline uint32_t sp_ip_make(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
}

static inline void sp_ip_unpack(uint32_t ip, uint8_t *a, uint8_t *b, uint8_t *c, uint8_t *d) {
    *a = (uint8_t)(ip >> 24);
    *b = (uint8_t)(ip >> 16);
    *c = (uint8_t)(ip >> 8);
    *d = (uint8_t)(ip);
}

#endif
