#ifndef SPIDERMAP_INTERFACE_H
#define SPIDERMAP_INTERFACE_H

#include "types.h"
#include <netinet/in.h>

#define SP_IFACE_NAME_MAX 64
#define SP_IFACE_MAX      64

typedef struct {
    char     name[SP_IFACE_NAME_MAX];
    uint32_t ip_addr;
    uint32_t netmask;
    uint32_t broadcast;
    uint8_t  mac[6];
    bool     has_mac;
    uint16_t mtu;
    bool     is_up;
    bool     is_loopback;
    bool     is_ipv6;
    struct in6_addr ip6_addr;
    uint8_t  ip6_prefix;
} sp_interface_t;

typedef struct {
    sp_interface_t ifaces[SP_IFACE_MAX];
    size_t         count;
} sp_interface_list_t;

sp_err_t sp_interface_enumerate(sp_interface_list_t *list);
sp_err_t sp_interface_get_by_name(const char *name, sp_interface_t *iface);
sp_err_t sp_interface_get_by_ip(uint32_t ip, sp_interface_t *iface);
sp_err_t sp_interface_get_default(sp_interface_t *iface);
sp_err_t sp_interface_get_gateway(uint32_t *gateway);
sp_err_t sp_interface_get_mac(const char *name, uint8_t mac[6]);
sp_err_t sp_interface_get_mtu(const char *name, uint16_t *mtu);
sp_err_t sp_interface_get_ip(const char *name, uint32_t *ip);

#endif
