#ifndef SPIDERMAP_ARP_H
#define SPIDERMAP_ARP_H

#include "types.h"
#include "raw_socket.h"
#include <pthread.h>

#define SP_ARP_HW_ETHER   1
#define SP_ARP_PROTO_IPV4 0x0800
#define SP_ARP_OP_REQUEST  1
#define SP_ARP_OP_REPLY    2

#define SP_ARP_CACHE_SIZE 1024

typedef struct {
    uint16_t hw_type;
    uint16_t proto_type;
    uint8_t  hw_len;
    uint8_t  proto_len;
    uint16_t opcode;
    uint8_t  sender_mac[6];
    uint32_t sender_ip;
    uint8_t  target_mac[6];
    uint32_t target_ip;
} sp_arp_packet_t;

typedef struct {
    uint32_t ip;
    uint8_t  mac[6];
    int64_t  timestamp;
    bool     valid;
} sp_arp_entry_t;

typedef struct {
    sp_arp_entry_t entries[SP_ARP_CACHE_SIZE];
    size_t         count;
    pthread_mutex_t lock;
} sp_arp_cache_t;

sp_err_t sp_arp_cache_init(sp_arp_cache_t *cache);
void     sp_arp_cache_destroy(sp_arp_cache_t *cache);
sp_err_t sp_arp_cache_add(sp_arp_cache_t *cache, uint32_t ip, const uint8_t mac[6]);
sp_err_t sp_arp_cache_lookup(const sp_arp_cache_t *cache, uint32_t ip, uint8_t mac[6]);
sp_err_t sp_arp_cache_remove(sp_arp_cache_t *cache, uint32_t ip);
void     sp_arp_cache_flush(sp_arp_cache_t *cache);

sp_err_t sp_arp_build_request(uint8_t *buf, size_t *out_len,
                              const uint8_t sender_mac[6], uint32_t sender_ip,
                              uint32_t target_ip);
sp_err_t sp_arp_build_reply(uint8_t *buf, size_t *out_len,
                            const uint8_t sender_mac[6], uint32_t sender_ip,
                            const uint8_t target_mac[6], uint32_t target_ip);
sp_err_t sp_arp_parse(const uint8_t *buf, size_t len, sp_arp_packet_t *out);

sp_err_t sp_arp_resolve(sp_raw_socket_t *sock, const char *iface,
                        uint32_t target_ip, uint8_t mac[6],
                        sp_arp_cache_t *cache, int timeout_ms);
sp_err_t sp_arp_discover_local(sp_raw_socket_t *sock, const char *iface,
                               uint32_t local_ip, uint32_t netmask,
                               sp_arp_cache_t *cache, int timeout_ms);

#endif
