#include "spidermap/arp.h"
#include "spidermap/packet.h"

#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>

static int64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
}

sp_err_t sp_arp_cache_init(sp_arp_cache_t *cache)
{
    if (!cache) return SP_ERR_INVAL;
    memset(cache, 0, sizeof(*cache));
    pthread_mutex_init(&cache->lock, NULL);
    return SP_OK;
}

void sp_arp_cache_destroy(sp_arp_cache_t *cache)
{
    if (cache) pthread_mutex_destroy(&cache->lock);
}

sp_err_t sp_arp_cache_add(sp_arp_cache_t *cache, uint32_t ip, const uint8_t mac[6])
{
    if (!cache || !mac) return SP_ERR_INVAL;

    pthread_mutex_lock(&cache->lock);

    for (size_t i = 0; i < SP_ARP_CACHE_SIZE; i++) {
        if (cache->entries[i].valid && cache->entries[i].ip == ip) {
            memcpy(cache->entries[i].mac, mac, 6);
            cache->entries[i].timestamp = now_us();
            pthread_mutex_unlock(&cache->lock);
            return SP_OK;
        }
    }

    for (size_t i = 0; i < SP_ARP_CACHE_SIZE; i++) {
        if (!cache->entries[i].valid) {
            cache->entries[i].ip = ip;
            memcpy(cache->entries[i].mac, mac, 6);
            cache->entries[i].timestamp = now_us();
            cache->entries[i].valid = true;
            cache->count++;
            pthread_mutex_unlock(&cache->lock);
            return SP_OK;
        }
    }

    size_t oldest = 0;
    int64_t oldest_ts = cache->entries[0].timestamp;
    for (size_t i = 1; i < SP_ARP_CACHE_SIZE; i++) {
        if (cache->entries[i].timestamp < oldest_ts) {
            oldest_ts = cache->entries[i].timestamp;
            oldest = i;
        }
    }
    cache->entries[oldest].ip = ip;
    memcpy(cache->entries[oldest].mac, mac, 6);
    cache->entries[oldest].timestamp = now_us();
    cache->entries[oldest].valid = true;

    pthread_mutex_unlock(&cache->lock);
    return SP_OK;
}

sp_err_t sp_arp_cache_lookup(const sp_arp_cache_t *cache, uint32_t ip, uint8_t mac[6])
{
    if (!cache || !mac) return SP_ERR_INVAL;

    for (size_t i = 0; i < SP_ARP_CACHE_SIZE; i++) {
        if (cache->entries[i].valid && cache->entries[i].ip == ip) {
            memcpy(mac, cache->entries[i].mac, 6);
            return SP_OK;
        }
    }
    return SP_ERR_NOTFOUND;
}

sp_err_t sp_arp_cache_remove(sp_arp_cache_t *cache, uint32_t ip)
{
    if (!cache) return SP_ERR_INVAL;

    pthread_mutex_lock(&cache->lock);
    for (size_t i = 0; i < SP_ARP_CACHE_SIZE; i++) {
        if (cache->entries[i].valid && cache->entries[i].ip == ip) {
            cache->entries[i].valid = false;
            cache->count--;
            pthread_mutex_unlock(&cache->lock);
            return SP_OK;
        }
    }
    pthread_mutex_unlock(&cache->lock);
    return SP_ERR_NOTFOUND;
}

void sp_arp_cache_flush(sp_arp_cache_t *cache)
{
    if (!cache) return;
    pthread_mutex_lock(&cache->lock);
    memset(cache->entries, 0, sizeof(cache->entries));
    cache->count = 0;
    pthread_mutex_unlock(&cache->lock);
}

sp_err_t sp_arp_build_request(uint8_t *buf, size_t *out_len,
                              const uint8_t sender_mac[6], uint32_t sender_ip,
                              uint32_t target_ip)
{
    if (!buf || !out_len || !sender_mac) return SP_ERR_INVAL;

    sp_arp_build_t arp;
    memset(&arp, 0, sizeof(arp));
    arp.hw_type = SP_ARP_HW_ETHER;
    arp.proto_type = SP_ARP_PROTO_IPV4;
    arp.hw_len = 6;
    arp.proto_len = 4;
    arp.opcode = SP_ARP_OP_REQUEST;
    memcpy(arp.sender_mac, sender_mac, 6);
    arp.sender_ip = sender_ip;
    memset(arp.target_mac, 0xFF, 6);
    arp.target_ip = target_ip;

    sp_err_t err = sp_build_arp(buf, &arp);
    if (err != SP_OK) return err;
    *out_len = 28;
    return SP_OK;
}

sp_err_t sp_arp_build_reply(uint8_t *buf, size_t *out_len,
                            const uint8_t sender_mac[6], uint32_t sender_ip,
                            const uint8_t target_mac[6], uint32_t target_ip)
{
    if (!buf || !out_len || !sender_mac || !target_mac) return SP_ERR_INVAL;

    sp_arp_build_t arp;
    memset(&arp, 0, sizeof(arp));
    arp.hw_type = SP_ARP_HW_ETHER;
    arp.proto_type = SP_ARP_PROTO_IPV4;
    arp.hw_len = 6;
    arp.proto_len = 4;
    arp.opcode = SP_ARP_OP_REPLY;
    memcpy(arp.sender_mac, sender_mac, 6);
    arp.sender_ip = sender_ip;
    memcpy(arp.target_mac, target_mac, 6);
    arp.target_ip = target_ip;

    sp_err_t err = sp_build_arp(buf, &arp);
    if (err != SP_OK) return err;
    *out_len = 28;
    return SP_OK;
}

sp_err_t sp_arp_parse(const uint8_t *buf, size_t len, sp_arp_packet_t *out)
{
    if (!buf || !out || len < 28) return SP_ERR_INVAL;

    memcpy(&out->hw_type, &buf[0], 2);
    out->hw_type = ntohs(out->hw_type);
    memcpy(&out->proto_type, &buf[2], 2);
    out->proto_type = ntohs(out->proto_type);
    out->hw_len = buf[4];
    out->proto_len = buf[5];
    memcpy(&out->opcode, &buf[6], 2);
    out->opcode = ntohs(out->opcode);
    memcpy(out->sender_mac, &buf[8], 6);
    memcpy(&out->sender_ip, &buf[14], 4);
    out->sender_ip = ntohl(out->sender_ip);
    memcpy(out->target_mac, &buf[18], 6);
    memcpy(&out->target_ip, &buf[24], 4);
    out->target_ip = ntohl(out->target_ip);

    return SP_OK;
}

sp_err_t sp_arp_resolve(sp_raw_socket_t *sock, const char *iface,
                        uint32_t target_ip, uint8_t mac[6],
                        sp_arp_cache_t *cache, int timeout_ms)
{
    if (!sock || !mac) return SP_ERR_INVAL;
    (void)iface;

    if (cache) {
        sp_err_t err = sp_arp_cache_lookup(cache, target_ip, mac);
        if (err == SP_OK) return SP_OK;
    }

    uint8_t zero_mac[6] = {0};
    uint8_t arp_pkt[28];
    size_t arp_len = 0;
    sp_err_t err = sp_arp_build_request(arp_pkt, &arp_len, zero_mac, 0, target_ip);
    if (err != SP_OK) return err;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(target_ip);

    err = sp_raw_socket_send(sock, arp_pkt, arp_len, (struct sockaddr *)&dst, sizeof(dst));
    if (err != SP_OK) return err;

    uint8_t recv_buf[256];
    size_t received = 0;
    err = sp_raw_socket_recv(sock, recv_buf, sizeof(recv_buf), &received, timeout_ms);
    if (err != SP_OK) return err;

    sp_arp_packet_t arp_reply;
    err = sp_arp_parse(recv_buf, received, &arp_reply);
    if (err != SP_OK) return err;

    if (arp_reply.opcode == SP_ARP_OP_REPLY && arp_reply.sender_ip == target_ip) {
        memcpy(mac, arp_reply.sender_mac, 6);
        if (cache) sp_arp_cache_add(cache, target_ip, mac);
        return SP_OK;
    }

    return SP_ERR_NOTFOUND;
}

sp_err_t sp_arp_discover_local(sp_raw_socket_t *sock, const char *iface,
                               uint32_t local_ip, uint32_t netmask,
                               sp_arp_cache_t *cache, int timeout_ms)
{
    if (!sock || !cache) return SP_ERR_INVAL;
    (void)iface;

    uint32_t network = local_ip & netmask;
    uint32_t broadcast = network | ~netmask;

    uint8_t zero_mac[6] = {0};
    for (uint32_t ip = network + 1; ip < broadcast; ip++) {
        uint8_t arp_pkt[28];
        size_t arp_len = 0;
        sp_err_t err = sp_arp_build_request(arp_pkt, &arp_len, zero_mac, local_ip, ip);
        if (err != SP_OK) continue;

        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(ip);
        sp_raw_socket_send(sock, arp_pkt, arp_len, (struct sockaddr *)&dst, sizeof(dst));
    }

    int remaining_ms = timeout_ms;
    while (remaining_ms > 0) {
        uint8_t recv_buf[256];
        size_t received = 0;
        sp_err_t err = sp_raw_socket_recv(sock, recv_buf, sizeof(recv_buf),
                                          &received, remaining_ms > 100 ? 100 : remaining_ms);
        if (err == SP_OK && received >= 28) {
            sp_arp_packet_t pkt;
            if (sp_arp_parse(recv_buf, received, &pkt) == SP_OK &&
                pkt.opcode == SP_ARP_OP_REPLY) {
                sp_arp_cache_add(cache, pkt.sender_ip, pkt.sender_mac);
            }
        }
        remaining_ms -= 100;
    }

    return SP_OK;
}
