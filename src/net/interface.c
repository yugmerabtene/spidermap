#include "spidermap/interface.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <ifaddrs.h>

sp_err_t sp_interface_enumerate(sp_interface_list_t *list)
{
    if (!list) return SP_ERR_INVAL;
    memset(list, 0, sizeof(*list));

    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) < 0) return SP_ERR_NET;

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        freeifaddrs(ifaddr);
        return SP_ERR_SOCKET;
    }

    for (struct ifaddrs *ifa = ifaddr; ifa && list->count < SP_IFACE_MAX; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;

        sp_interface_t *iface = NULL;
        for (size_t i = 0; i < list->count; i++) {
            if (strcmp(list->ifaces[i].name, ifa->ifa_name) == 0) {
                iface = &list->ifaces[i];
                break;
            }
        }
        if (!iface) {
            iface = &list->ifaces[list->count++];
            memset(iface, 0, sizeof(*iface));
            strncpy(iface->name, ifa->ifa_name, SP_IFACE_NAME_MAX - 1);
        }

        if (ifa->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            iface->ip_addr = ntohl(sin->sin_addr.s_addr);

            if (ifa->ifa_netmask) {
                struct sockaddr_in *nm = (struct sockaddr_in *)ifa->ifa_netmask;
                iface->netmask = ntohl(nm->sin_addr.s_addr);
            }
            if (ifa->ifa_broadaddr && ifa->ifa_broadaddr->sa_family == AF_INET) {
                struct sockaddr_in *br = (struct sockaddr_in *)ifa->ifa_broadaddr;
                iface->broadcast = ntohl(br->sin_addr.s_addr);
            }

            struct ifreq ifr;
            memset(&ifr, 0, sizeof(ifr));
            strncpy(ifr.ifr_name, ifa->ifa_name, IFNAMSIZ - 1);
            if (ioctl(sock, SIOCGIFFLAGS, &ifr) >= 0) {
                iface->is_up = (ifr.ifr_flags & IFF_UP) != 0;
                iface->is_loopback = (ifr.ifr_flags & IFF_LOOPBACK) != 0;
            }
            if (ioctl(sock, SIOCGIFMTU, &ifr) >= 0) {
                iface->mtu = (uint16_t)ifr.ifr_mtu;
            }
#ifdef SIOCGIFHWADDR
            if (ioctl(sock, SIOCGIFHWADDR, &ifr) >= 0) {
                memcpy(iface->mac, ifr.ifr_hwaddr.sa_data, 6);
                iface->has_mac = true;
            }
#endif
        } else if (ifa->ifa_addr->sa_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            memcpy(&iface->ip6_addr, &sin6->sin6_addr, sizeof(struct in6_addr));
            iface->is_ipv6 = true;
            if (ifa->ifa_netmask) {
                struct sockaddr_in6 *nm6 = (struct sockaddr_in6 *)ifa->ifa_netmask;
                uint8_t prefix = 0;
                for (int i = 0; i < 16; i++) {
                    uint8_t b = nm6->sin6_addr.s6_addr[i];
                    while (b) { prefix += (b & 1); b >>= 1; }
                }
                iface->ip6_prefix = prefix;
            }
        }
    }

    close(sock);
    freeifaddrs(ifaddr);
    return SP_OK;
}

sp_err_t sp_interface_get_by_name(const char *name, sp_interface_t *iface)
{
    if (!name || !iface) return SP_ERR_INVAL;

    sp_interface_list_t list;
    sp_err_t err = sp_interface_enumerate(&list);
    if (err != SP_OK) return err;

    for (size_t i = 0; i < list.count; i++) {
        if (strcmp(list.ifaces[i].name, name) == 0) {
            *iface = list.ifaces[i];
            return SP_OK;
        }
    }
    return SP_ERR_NOTFOUND;
}

sp_err_t sp_interface_get_by_ip(uint32_t ip, sp_interface_t *iface)
{
    if (!iface) return SP_ERR_INVAL;

    sp_interface_list_t list;
    sp_err_t err = sp_interface_enumerate(&list);
    if (err != SP_OK) return err;

    for (size_t i = 0; i < list.count; i++) {
        if (list.ifaces[i].ip_addr == ip) {
            *iface = list.ifaces[i];
            return SP_OK;
        }
    }
    return SP_ERR_NOTFOUND;
}

sp_err_t sp_interface_get_default(sp_interface_t *iface)
{
    if (!iface) return SP_ERR_INVAL;

    FILE *fp = fopen("/proc/net/route", "r");
    if (!fp) return SP_ERR_IO;

    char line[256];
    if (!fgets(line, sizeof(line), fp)) { fclose(fp); return SP_ERR_IO; }

    while (fgets(line, sizeof(line), fp)) {
        char ifname[64];
        unsigned long dest, gw, flags;
        if (sscanf(line, "%63s %lx %lx %lx", ifname, &dest, &gw, &flags) < 4)
            continue;
        if (dest == 0 && (flags & 0x2)) {
            fclose(fp);
            return sp_interface_get_by_name(ifname, iface);
        }
    }
    fclose(fp);

    sp_interface_list_t list;
    sp_err_t err = sp_interface_enumerate(&list);
    if (err != SP_OK) return err;

    for (size_t i = 0; i < list.count; i++) {
        if (!list.ifaces[i].is_loopback && list.ifaces[i].is_up && list.ifaces[i].ip_addr != 0) {
            *iface = list.ifaces[i];
            return SP_OK;
        }
    }
    return SP_ERR_NOTFOUND;
}

sp_err_t sp_interface_get_gateway(uint32_t *gateway)
{
    if (!gateway) return SP_ERR_INVAL;

    FILE *fp = fopen("/proc/net/route", "r");
    if (!fp) return SP_ERR_IO;

    char line[256];
    if (!fgets(line, sizeof(line), fp)) { fclose(fp); return SP_ERR_IO; }

    while (fgets(line, sizeof(line), fp)) {
        char ifname[64];
        unsigned long dest, gw, flags;
        if (sscanf(line, "%63s %lx %lx %lx", ifname, &dest, &gw, &flags) < 4)
            continue;
        if (dest == 0 && (flags & 0x2)) {
            *gateway = (uint32_t)gw;
            fclose(fp);
            return SP_OK;
        }
    }
    fclose(fp);
    return SP_ERR_NOTFOUND;
}

sp_err_t sp_interface_get_mac(const char *name, uint8_t mac[6])
{
    if (!name || !mac) return SP_ERR_INVAL;
    sp_interface_t iface;
    sp_err_t err = sp_interface_get_by_name(name, &iface);
    if (err != SP_OK) return err;
    memcpy(mac, iface.mac, 6);
    return SP_OK;
}

sp_err_t sp_interface_get_mtu(const char *name, uint16_t *mtu)
{
    if (!name || !mtu) return SP_ERR_INVAL;
    sp_interface_t iface;
    sp_err_t err = sp_interface_get_by_name(name, &iface);
    if (err != SP_OK) return err;
    *mtu = iface.mtu;
    return SP_OK;
}

sp_err_t sp_interface_get_ip(const char *name, uint32_t *ip)
{
    if (!name || !ip) return SP_ERR_INVAL;
    sp_interface_t iface;
    sp_err_t err = sp_interface_get_by_name(name, &iface);
    if (err != SP_OK) return err;
    *ip = iface.ip_addr;
    return SP_OK;
}
