#include "spidermap/dns.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <pthread.h>

static int64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
}

sp_err_t sp_dns_cache_init(sp_dns_cache_t *cache)
{
    if (!cache) return SP_ERR_INVAL;
    memset(cache, 0, sizeof(*cache));
    pthread_mutex_init(&cache->lock, NULL);
    return SP_OK;
}

void sp_dns_cache_destroy(sp_dns_cache_t *cache)
{
    if (cache) pthread_mutex_destroy(&cache->lock);
}

sp_err_t sp_dns_cache_add(sp_dns_cache_t *cache, const char *name, uint32_t addr, uint32_t ttl)
{
    if (!cache || !name) return SP_ERR_INVAL;
    (void)ttl;

    pthread_mutex_lock(&cache->lock);

    for (size_t i = 0; i < SP_DNS_CACHE_SIZE; i++) {
        if (cache->entries[i].valid && strcmp(cache->entries[i].name, name) == 0) {
            cache->entries[i].addr = addr;
            cache->entries[i].timestamp = now_us();
            pthread_mutex_unlock(&cache->lock);
            return SP_OK;
        }
    }

    for (size_t i = 0; i < SP_DNS_CACHE_SIZE; i++) {
        if (!cache->entries[i].valid) {
            strncpy(cache->entries[i].name, name, SP_DNS_MAX_NAME - 1);
            cache->entries[i].addr = addr;
            cache->entries[i].timestamp = now_us();
            cache->entries[i].valid = true;
            cache->count++;
            pthread_mutex_unlock(&cache->lock);
            return SP_OK;
        }
    }

    size_t oldest = 0;
    int64_t oldest_ts = cache->entries[0].timestamp;
    for (size_t i = 1; i < SP_DNS_CACHE_SIZE; i++) {
        if (cache->entries[i].timestamp < oldest_ts) {
            oldest_ts = cache->entries[i].timestamp;
            oldest = i;
        }
    }
    strncpy(cache->entries[oldest].name, name, SP_DNS_MAX_NAME - 1);
    cache->entries[oldest].addr = addr;
    cache->entries[oldest].timestamp = now_us();
    cache->entries[oldest].valid = true;

    pthread_mutex_unlock(&cache->lock);
    return SP_OK;
}

sp_err_t sp_dns_cache_lookup(const sp_dns_cache_t *cache, const char *name, uint32_t *addr)
{
    if (!cache || !name || !addr) return SP_ERR_INVAL;

    for (size_t i = 0; i < SP_DNS_CACHE_SIZE; i++) {
        if (cache->entries[i].valid && strcmp(cache->entries[i].name, name) == 0) {
            *addr = cache->entries[i].addr;
            return SP_OK;
        }
    }
    return SP_ERR_NOTFOUND;
}

void sp_dns_cache_flush(sp_dns_cache_t *cache)
{
    if (!cache) return;
    pthread_mutex_lock(&cache->lock);
    memset(cache->entries, 0, sizeof(cache->entries));
    cache->count = 0;
    pthread_mutex_unlock(&cache->lock);
}

static size_t dns_encode_name(const char *name, uint8_t *buf)
{
    size_t pos = 0;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t label_len = dot ? (size_t)(dot - p) : strlen(p);
        buf[pos++] = (uint8_t)label_len;
        memcpy(&buf[pos], p, label_len);
        pos += label_len;
        p += label_len;
        if (*p == '.') p++;
    }
    buf[pos++] = 0;
    return pos;
}

sp_err_t sp_dns_build_query(uint8_t *buf, size_t *out_len, uint16_t id,
                            const char *name, uint16_t type)
{
    if (!buf || !out_len || !name) return SP_ERR_INVAL;

    memset(buf, 0, 512);

    uint16_t id_net = htons(id);
    memcpy(&buf[0], &id_net, 2);
    buf[2] = 0x01;
    buf[3] = 0x00;
    memset(&buf[4], 0, 8);
    uint16_t qdcount_net = htons(1);
    memcpy(&buf[4], &qdcount_net, 2);

    size_t pos = 12;
    pos += dns_encode_name(name, &buf[pos]);

    uint16_t type_net = htons(type);
    memcpy(&buf[pos], &type_net, 2);
    pos += 2;
    uint16_t class_net = htons(SP_DNS_CLASS_IN);
    memcpy(&buf[pos], &class_net, 2);
    pos += 2;

    *out_len = pos;
    return SP_OK;
}

sp_err_t sp_dns_parse_header(const uint8_t *buf, size_t len, sp_dns_header_t *hdr)
{
    if (!buf || !hdr || len < 12) return SP_ERR_INVAL;

    memcpy(&hdr->id, &buf[0], 2);
    hdr->id = ntohs(hdr->id);
    hdr->qr = (buf[2] >> 7) & 0x01;
    hdr->opcode = (buf[2] >> 3) & 0x0F;
    hdr->aa = (buf[2] >> 2) & 0x01;
    hdr->tc = (buf[2] >> 1) & 0x01;
    hdr->rd = buf[2] & 0x01;
    hdr->ra = (buf[3] >> 7) & 0x01;
    hdr->rcode = buf[3] & 0x0F;
    memcpy(&hdr->qdcount, &buf[4], 2);
    hdr->qdcount = ntohs(hdr->qdcount);
    memcpy(&hdr->ancount, &buf[6], 2);
    hdr->ancount = ntohs(hdr->ancount);
    memcpy(&hdr->nscount, &buf[8], 2);
    hdr->nscount = ntohs(hdr->nscount);
    memcpy(&hdr->arcount, &buf[10], 2);
    hdr->arcount = ntohs(hdr->arcount);

    return SP_OK;
}

static size_t dns_decode_name(const uint8_t *buf, size_t buflen, size_t offset,
                              char *name, size_t name_len)
{
    size_t pos = offset;
    size_t npos = 0;
    bool jumped = false;
    size_t return_pos = 0;
    size_t max_jumps = 16;

    while (pos < buflen && max_jumps > 0) {
        uint8_t label_len = buf[pos];
        if (label_len == 0) { pos++; break; }

        if ((label_len & 0xC0) == 0xC0) {
            if (pos + 1 >= buflen) break;
            if (!jumped) return_pos = pos + 2;
            uint16_t ptr = (uint16_t)(((label_len & 0x3F) << 8) | buf[pos + 1]);
            pos = ptr;
            jumped = true;
            max_jumps--;
            continue;
        }

        pos++;
        if (pos + label_len > buflen) break;
        if (npos > 0 && npos < name_len - 1) name[npos++] = '.';
        size_t copy = label_len;
        if (npos + copy >= name_len - 1) copy = name_len - 1 - npos;
        memcpy(&name[npos], &buf[pos], copy);
        npos += copy;
        pos += label_len;
    }
    name[npos] = '\0';
    return jumped ? return_pos : pos;
}

sp_err_t sp_dns_parse_answer(const uint8_t *buf, size_t len,
                             const sp_dns_header_t *hdr,
                             sp_dns_answer_t *answers, size_t *count)
{
    if (!buf || !hdr || !answers || !count) return SP_ERR_INVAL;
    *count = 0;

    size_t pos = 12;
    for (uint16_t i = 0; i < hdr->qdcount && pos < len; i++) {
        char qname[SP_DNS_MAX_NAME];
        pos = dns_decode_name(buf, len, pos, qname, sizeof(qname));
        pos += 4;
    }

    size_t max_answers = hdr->ancount;
    if (max_answers > SP_DNS_MAX_ANSWERS) max_answers = SP_DNS_MAX_ANSWERS;

    for (uint16_t i = 0; i < max_answers && pos < len; i++) {
        sp_dns_answer_t *ans = &answers[*count];
        memset(ans, 0, sizeof(*ans));
        pos = dns_decode_name(buf, len, pos, ans->name, sizeof(ans->name));
        if (pos + 10 > len) break;

        memcpy(&ans->type, &buf[pos], 2);
        ans->type = ntohs(ans->type);
        pos += 2;
        memcpy(&ans->class_, &buf[pos], 2);
        ans->class_ = ntohs(ans->class_);
        pos += 2;
        memcpy(&ans->ttl, &buf[pos], 4);
        ans->ttl = ntohl(ans->ttl);
        pos += 4;
        memcpy(&ans->rdlength, &buf[pos], 2);
        ans->rdlength = ntohs(ans->rdlength);
        pos += 2;

        if (pos + ans->rdlength > len) break;
        size_t copy = ans->rdlength;
        if (copy > sizeof(ans->rdata)) copy = sizeof(ans->rdata);
        memcpy(ans->rdata, &buf[pos], copy);
        pos += ans->rdlength;
        (*count)++;
    }

    return SP_OK;
}

sp_err_t sp_dns_resolver_init(sp_dns_resolver_t *res)
{
    if (!res) return SP_ERR_INVAL;
    memset(res, 0, sizeof(*res));
    res->fd = -1;
    res->next_id = 1;

    sp_err_t err = sp_dns_cache_init(&res->cache);
    if (err != SP_OK) return err;

    res->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (res->fd < 0) return SP_ERR_SOCKET;

    int flags = fcntl(res->fd, F_GETFL, 0);
    fcntl(res->fd, F_SETFL, flags | O_NONBLOCK);

    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp) && res->server_count < SP_DNS_MAX_SERVERS) {
            if (strncmp(line, "nameserver", 10) == 0) {
                char *addr = line + 11;
                while (*addr == ' ' || *addr == '\t') addr++;
                char *nl = strchr(addr, '\n');
                if (nl) *nl = '\0';
                sp_dns_add_server(res, addr);
            }
        }
        fclose(fp);
    }

    if (res->server_count == 0) sp_dns_add_server(res, "8.8.8.8");

    res->initialized = true;
    return SP_OK;
}

sp_err_t sp_dns_resolver_close(sp_dns_resolver_t *res)
{
    if (!res) return SP_ERR_INVAL;
    if (res->fd >= 0) { close(res->fd); res->fd = -1; }
    sp_dns_cache_destroy(&res->cache);
    res->initialized = false;
    return SP_OK;
}

sp_err_t sp_dns_add_server(sp_dns_resolver_t *res, const char *addr)
{
    if (!res || !addr) return SP_ERR_INVAL;
    if (res->server_count >= SP_DNS_MAX_SERVERS) return SP_ERR_OVERFLOW;

    struct sockaddr_in *srv = &res->servers[res->server_count];
    memset(srv, 0, sizeof(*srv));
    srv->sin_family = AF_INET;
    srv->sin_port = htons(SP_DNS_PORT);
    if (inet_pton(AF_INET, addr, &srv->sin_addr) != 1) return SP_ERR_INVAL;
    res->server_count++;
    return SP_OK;
}

sp_err_t sp_dns_resolve_sync(sp_dns_resolver_t *res, const char *name,
                             uint16_t type, uint32_t *addr, int timeout_ms)
{
    if (!res || !name || !addr || !res->initialized) return SP_ERR_INVAL;

    uint32_t cached;
    if (sp_dns_cache_lookup(&res->cache, name, &cached) == SP_OK) {
        *addr = cached;
        return SP_OK;
    }

    uint16_t id = res->next_id++;
    uint8_t query[512];
    size_t query_len = 0;
    sp_err_t err = sp_dns_build_query(query, &query_len, id, name, type);
    if (err != SP_OK) return err;

    for (size_t s = 0; s < res->server_count; s++) {
        ssize_t sent = sendto(res->fd, query, query_len, 0,
                              (struct sockaddr *)&res->servers[s], sizeof(res->servers[s]));
        if (sent < 0) continue;

        struct pollfd pfd;
        pfd.fd = res->fd;
        pfd.events = POLLIN;
        int ret = poll(&pfd, 1, timeout_ms);
        if (ret <= 0) continue;

        uint8_t resp[4096];
        ssize_t n = recvfrom(res->fd, resp, sizeof(resp), 0, NULL, NULL);
        if (n < 12) continue;

        sp_dns_header_t hdr;
        if (sp_dns_parse_header(resp, (size_t)n, &hdr) != SP_OK) continue;
        if (hdr.id != id || hdr.qr != SP_DNS_QR_RESPONSE || hdr.rcode != 0 || hdr.ancount == 0) continue;

        sp_dns_answer_t answers[SP_DNS_MAX_ANSWERS];
        size_t ans_count = 0;
        if (sp_dns_parse_answer(resp, (size_t)n, &hdr, answers, &ans_count) != SP_OK) continue;

        for (size_t i = 0; i < ans_count; i++) {
            if (answers[i].type == SP_DNS_TYPE_A && answers[i].rdlength == 4) {
                uint32_t result;
                memcpy(&result, answers[i].rdata, 4);
                *addr = ntohl(result);
                sp_dns_cache_add(&res->cache, name, *addr, answers[i].ttl);
                return SP_OK;
            }
        }
    }

    return SP_ERR_DNS;
}

sp_err_t sp_dns_resolve_async(sp_dns_resolver_t *res, const char *name,
                              uint16_t type, uint32_t *addr, int timeout_ms)
{
    return sp_dns_resolve_sync(res, name, type, addr, timeout_ms);
}
