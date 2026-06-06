#include "spidermap/target.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <netdb.h>

sp_err_t sp_target_create(sp_target_set_t **ts) {
    if (!ts) return SP_ERR_INVAL;
    sp_target_set_t *t = calloc(1, sizeof(sp_target_set_t));
    if (!t) return SP_ERR_NOMEM;
    *ts = t;
    return SP_OK;
}

void sp_target_destroy(sp_target_set_t *ts) { free(ts); }

sp_err_t sp_target_parse_cidr(const char *cidr, uint32_t *start_ip, uint32_t *end_ip) {
    if (!cidr || !start_ip || !end_ip) return SP_ERR_INVAL;
    char buf[64];
    strncpy(buf, cidr, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *slash = strchr(buf, '/');
    if (!slash) return SP_ERR_TARGET;
    *slash = '\0';
    int prefix = atoi(slash + 1);
    if (prefix < 0 || prefix > 32) return SP_ERR_TARGET;
    struct in_addr addr;
    if (inet_pton(AF_INET, buf, &addr) != 1) return SP_ERR_TARGET;
    uint32_t ip = ntohl(addr.s_addr);
    uint32_t mask = prefix == 0 ? 0 : (~0U << (32 - prefix));
    *start_ip = ip & mask;
    *end_ip = *start_ip | (~mask);
    return SP_OK;
}

sp_err_t sp_target_parse_range(const char *range_str, uint32_t *start_ip, uint32_t *end_ip) {
    if (!range_str || !start_ip || !end_ip) return SP_ERR_INVAL;
    char buf[128];
    strncpy(buf, range_str, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *dash = strchr(buf, '-');
    if (!dash) return SP_ERR_TARGET;
    *dash = '\0';
    struct in_addr sa, ea;
    if (inet_pton(AF_INET, buf, &sa) != 1) return SP_ERR_TARGET;
    if (inet_pton(AF_INET, dash + 1, &ea) != 1) return SP_ERR_TARGET;
    *start_ip = ntohl(sa.s_addr);
    *end_ip = ntohl(ea.s_addr);
    if (*start_ip > *end_ip) return SP_ERR_TARGET;
    return SP_OK;
}

sp_err_t sp_target_parse_ports(const char *portspec, uint16_t *ports, size_t max_ports, size_t *count) {
    if (!portspec || !count) return SP_ERR_INVAL;
    *count = 0;
    char buf[4096];
    strncpy(buf, portspec, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *saveptr = NULL;
    char *tok = strtok_r(buf, ",", &saveptr);
    while (tok) {
        char *dash = strchr(tok, '-');
        if (dash) {
            *dash = '\0';
            int start = atoi(tok);
            int end = atoi(dash + 1);
            if (start < 0 || start > 65535 || end < 0 || end > 65535 || start > end) return SP_ERR_TARGET;
            for (int p = start; p <= end; p++) {
                if (*count >= max_ports) return SP_ERR_OVERFLOW;
                ports[(*count)++] = (uint16_t)p;
            }
        } else {
            int p = atoi(tok);
            if (p < 0 || p > 65535) return SP_ERR_TARGET;
            if (*count >= max_ports) return SP_ERR_OVERFLOW;
            ports[(*count)++] = (uint16_t)p;
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
    return SP_OK;
}

sp_err_t sp_target_resolve(const char *hostname, uint32_t *ip) {
    if (!hostname || !ip) return SP_ERR_INVAL;
    struct in_addr addr;
    if (inet_pton(AF_INET, hostname, &addr) == 1) { *ip = ntohl(addr.s_addr); return SP_OK; }
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int ret = getaddrinfo(hostname, NULL, &hints, &res);
    if (ret != 0) return SP_ERR_DNS;
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    *ip = ntohl(sin->sin_addr.s_addr);
    freeaddrinfo(res);
    return SP_OK;
}

sp_err_t sp_target_add_cidr(sp_target_set_t *ts, const char *cidr) {
    if (!ts || !cidr) return SP_ERR_INVAL;
    if (ts->ip_span_count >= SP_TARGET_MAX_RANGES) return SP_ERR_OVERFLOW;
    uint32_t start, end;
    sp_err_t err = sp_target_parse_cidr(cidr, &start, &end);
    if (err != SP_OK) return err;
    ts->ip_spans[ts->ip_span_count].start_ip = start;
    ts->ip_spans[ts->ip_span_count].end_ip = end;
    ts->ip_span_count++;
    return SP_OK;
}

sp_err_t sp_target_add_range(sp_target_set_t *ts, const char *range_str) {
    if (!ts || !range_str) return SP_ERR_INVAL;
    if (ts->ip_span_count >= SP_TARGET_MAX_RANGES) return SP_ERR_OVERFLOW;
    uint32_t start, end;
    sp_err_t err = sp_target_parse_range(range_str, &start, &end);
    if (err != SP_OK) return err;
    ts->ip_spans[ts->ip_span_count].start_ip = start;
    ts->ip_spans[ts->ip_span_count].end_ip = end;
    ts->ip_span_count++;
    return SP_OK;
}

sp_err_t sp_target_add_host(sp_target_set_t *ts, const char *hostname) {
    if (!ts || !hostname) return SP_ERR_INVAL;
    uint32_t ip;
    sp_err_t err = sp_target_resolve(hostname, &ip);
    if (err != SP_OK) return err;
    if (ts->ip_span_count >= SP_TARGET_MAX_RANGES) return SP_ERR_OVERFLOW;
    ts->ip_spans[ts->ip_span_count].start_ip = ip;
    ts->ip_spans[ts->ip_span_count].end_ip = ip;
    ts->ip_span_count++;
    return SP_OK;
}

sp_err_t sp_target_add_port_spec(sp_target_set_t *ts, const char *portspec) {
    if (!ts || !portspec) return SP_ERR_INVAL;
    char buf[4096];
    strncpy(buf, portspec, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *saveptr = NULL;
    char *tok = strtok_r(buf, ",", &saveptr);
    while (tok) {
        if (ts->port_span_count >= SP_TARGET_MAX_RANGES) return SP_ERR_OVERFLOW;
        char *dash = strchr(tok, '-');
        sp_port_span_t *span = &ts->port_spans[ts->port_span_count];
        if (dash) {
            *dash = '\0';
            int s = atoi(tok), e = atoi(dash + 1);
            if (s < 0 || s > 65535 || e < 0 || e > 65535 || s > e) return SP_ERR_TARGET;
            span->start_port = (uint16_t)s;
            span->end_port = (uint16_t)e;
        } else {
            int p = atoi(tok);
            if (p < 0 || p > 65535) return SP_ERR_TARGET;
            span->start_port = (uint16_t)p;
            span->end_port = (uint16_t)p;
        }
        ts->port_span_count++;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    return SP_OK;
}

sp_err_t sp_target_exclude_cidr(sp_target_set_t *ts, const char *cidr) {
    if (!ts || !cidr) return SP_ERR_INVAL;
    if (ts->exclude_count >= SP_TARGET_MAX_EXCLUDE) return SP_ERR_OVERFLOW;
    uint32_t start, end;
    sp_err_t err = sp_target_parse_cidr(cidr, &start, &end);
    if (err != SP_OK) return err;
    ts->exclude_spans[ts->exclude_count].start_ip = start;
    ts->exclude_spans[ts->exclude_count].end_ip = end;
    ts->exclude_count++;
    return SP_OK;
}

sp_err_t sp_target_exclude_range(sp_target_set_t *ts, const char *range_str) {
    if (!ts || !range_str) return SP_ERR_INVAL;
    if (ts->exclude_count >= SP_TARGET_MAX_EXCLUDE) return SP_ERR_OVERFLOW;
    uint32_t start, end;
    sp_err_t err = sp_target_parse_range(range_str, &start, &end);
    if (err != SP_OK) return err;
    ts->exclude_spans[ts->exclude_count].start_ip = start;
    ts->exclude_spans[ts->exclude_count].end_ip = end;
    ts->exclude_count++;
    return SP_OK;
}

static bool sp_ip_excluded(const sp_target_set_t *ts, uint32_t ip) {
    for (size_t i = 0; i < ts->exclude_count; i++) {
        if (ip >= ts->exclude_spans[i].start_ip && ip <= ts->exclude_spans[i].end_ip) return true;
    }
    return false;
}

sp_err_t sp_target_finalize(sp_target_set_t *ts) {
    if (!ts) return SP_ERR_INVAL;
    if (ts->port_span_count == 0) {
        ts->port_spans[0].start_port = 80;
        ts->port_spans[0].end_port = 80;
        ts->port_span_count = 1;
    }
    ts->total_targets = 0;
    for (size_t i = 0; i < ts->ip_span_count; i++) {
        uint32_t s = ts->ip_spans[i].start_ip, e = ts->ip_spans[i].end_ip;
        for (uint32_t ip = s; ip <= e; ip++) {
            if (!sp_ip_excluded(ts, ip)) ts->total_targets++;
            if (ip == UINT32_MAX) break;
        }
    }
    ts->total_ports = 0;
    for (size_t i = 0; i < ts->port_span_count; i++)
        ts->total_ports += (uint64_t)(ts->port_spans[i].end_port - ts->port_spans[i].start_port + 1);
    return SP_OK;
}

sp_err_t sp_target_randomize(sp_target_set_t *ts, uint32_t seed) {
    if (!ts) return SP_ERR_INVAL;
    ts->randomized = true;
    ts->seed = seed;
    return SP_OK;
}

uint64_t sp_target_count(const sp_target_set_t *ts) { return ts ? ts->total_targets : 0; }
uint64_t sp_target_port_count(const sp_target_set_t *ts) { return ts ? ts->total_ports : 0; }

static uint64_t sp_target_ip_at(const sp_target_set_t *ts, uint64_t idx, uint32_t *ip_out) {
    uint64_t count = 0;
    for (size_t i = 0; i < ts->ip_span_count; i++) {
        uint32_t s = ts->ip_spans[i].start_ip, e = ts->ip_spans[i].end_ip;
        for (uint32_t ip = s; ip <= e; ip++) {
            if (!sp_ip_excluded(ts, ip)) {
                if (count == idx) { *ip_out = ip; return count; }
                count++;
            }
            if (ip == UINT32_MAX) break;
        }
    }
    return UINT64_MAX;
}

static uint16_t sp_target_port_at(const sp_target_set_t *ts, uint64_t idx) {
    uint64_t count = 0;
    for (size_t i = 0; i < ts->port_span_count; i++) {
        uint16_t s = ts->port_spans[i].start_port, e = ts->port_spans[i].end_port;
        for (uint32_t p = s; p <= e; p++) {
            if (count == idx) return (uint16_t)p;
            count++;
        }
    }
    return 0;
}

sp_err_t sp_target_iter_init(sp_target_iter_t *it, const sp_target_set_t *ts, uint32_t seed) {
    if (!it || !ts) return SP_ERR_INVAL;
    it->set = ts;
    it->index = 0;
    it->total = ts->total_targets * ts->total_ports;
    it->seed = seed;
    it->shuffled = ts->randomized;
    return SP_OK;
}

static uint32_t sp_fast_hash(uint32_t x) {
    x = ((x >> 16) ^ x) * 0x45d9f3bU;
    x = ((x >> 16) ^ x) * 0x45d9f3bU;
    x = (x >> 16) ^ x;
    return x;
}

bool sp_target_iter_next(sp_target_iter_t *it, uint32_t *ip, uint16_t *port) {
    if (!it || !ip || !port) return false;
    while (it->index < it->total) {
        uint64_t idx = it->index++;
        uint64_t effective = idx;
        if (it->shuffled) effective = sp_fast_hash((uint32_t)(idx ^ it->seed)) % it->total;
        uint64_t pt = it->set->total_ports;
        if (pt == 0) return false;
        uint64_t ip_idx = effective / pt;
        uint64_t port_idx = effective % pt;
        uint32_t resolved_ip;
        if (sp_target_ip_at(it->set, ip_idx, &resolved_ip) == UINT64_MAX) continue;
        *ip = resolved_ip;
        *port = sp_target_port_at(it->set, port_idx);
        return true;
    }
    return false;
}

void sp_target_iter_reset(sp_target_iter_t *it) { if (it) it->index = 0; }
uint64_t sp_target_iter_index(const sp_target_iter_t *it) { return it ? it->index : 0; }

sp_err_t sp_target_iter_save(const sp_target_iter_t *it, const char *path) {
    if (!it || !path) return SP_ERR_INVAL;
    FILE *f = fopen(path, "w");
    if (!f) return SP_ERR_IO;
    fprintf(f, "%llu\n%u\n", (unsigned long long)it->index, it->seed);
    fclose(f);
    return SP_OK;
}

sp_err_t sp_target_iter_restore(sp_target_iter_t *it, const char *path) {
    if (!it || !path) return SP_ERR_INVAL;
    FILE *f = fopen(path, "r");
    if (!f) return SP_ERR_IO;
    unsigned long long idx; unsigned int seed;
    if (fscanf(f, "%llu\n%u\n", &idx, &seed) != 2) { fclose(f); return SP_ERR_IO; }
    fclose(f);
    it->index = (uint64_t)idx;
    it->seed = seed;
    return SP_OK;
}
