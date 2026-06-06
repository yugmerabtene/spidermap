#include "spidermap/raw_socket.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <fcntl.h>

sp_err_t sp_raw_socket_create(sp_raw_socket_t *rs, int family, int protocol)
{
    if (!rs) return SP_ERR_INVAL;
    memset(rs, 0, sizeof(*rs));
    rs->fd = -1;
    rs->family = family;
    rs->protocol = protocol;

    int raw_proto;
    switch (protocol) {
    case IPPROTO_TCP:  raw_proto = IPPROTO_TCP;  break;
    case IPPROTO_UDP:  raw_proto = IPPROTO_UDP;  break;
    case IPPROTO_ICMP: raw_proto = IPPROTO_ICMP; break;
    case 132:          raw_proto = 132;           break;
    default:           raw_proto = protocol;       break;
    }

    rs->fd = socket(family, SOCK_RAW, raw_proto);
    if (rs->fd < 0) {
        if (errno == EPERM || errno == EACCES) return SP_ERR_PERM;
        if (errno == EAGAIN) return SP_ERR_AGAIN;
        return SP_ERR_SOCKET;
    }
    return SP_OK;
}

sp_err_t sp_raw_socket_close(sp_raw_socket_t *rs)
{
    if (!rs) return SP_ERR_INVAL;
    if (rs->fd >= 0) {
        close(rs->fd);
        rs->fd = -1;
    }
    return SP_OK;
}

sp_err_t sp_raw_socket_set_hdrincl(sp_raw_socket_t *rs)
{
    if (!rs || rs->fd < 0) return SP_ERR_INVAL;
    int opt = 1;
    if (setsockopt(rs->fd, IPPROTO_IP, IP_HDRINCL, &opt, sizeof(opt)) < 0)
        return SP_ERR_SOCKET;
    return SP_OK;
}

sp_err_t sp_raw_socket_set_reuseaddr(sp_raw_socket_t *rs)
{
    if (!rs || rs->fd < 0) return SP_ERR_INVAL;
    int opt = 1;
    if (setsockopt(rs->fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0)
        return SP_ERR_SOCKET;
    return SP_OK;
}

sp_err_t sp_raw_socket_set_broadcast(sp_raw_socket_t *rs)
{
    if (!rs || rs->fd < 0) return SP_ERR_INVAL;
    int opt = 1;
    if (setsockopt(rs->fd, SOL_SOCKET, SO_BROADCAST, &opt, sizeof(opt)) < 0)
        return SP_ERR_SOCKET;
    return SP_OK;
}

sp_err_t sp_raw_socket_bind_iface(sp_raw_socket_t *rs, const char *iface)
{
    if (!rs || rs->fd < 0 || !iface) return SP_ERR_INVAL;
    if (strlen(iface) >= sizeof(rs->iface)) return SP_ERR_OVERFLOW;

#ifdef SO_BINDTODEVICE
    if (setsockopt(rs->fd, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)strlen(iface)) < 0)
        return SP_ERR_BIND;
#elif defined(SO_BINDTOIFINDEX)
    unsigned int ifidx = if_nametoindex(iface);
    if (ifidx == 0) return SP_ERR_NOTFOUND;
    if (setsockopt(rs->fd, SOL_SOCKET, SO_BINDTOIFINDEX, &ifidx, sizeof(ifidx)) < 0)
        return SP_ERR_BIND;
#else
    (void)iface;
    return SP_ERR_INVAL;
#endif
    strncpy(rs->iface, iface, sizeof(rs->iface) - 1);
    return SP_OK;
}

sp_err_t sp_raw_socket_set_nonblocking(sp_raw_socket_t *rs)
{
    if (!rs || rs->fd < 0) return SP_ERR_INVAL;
    int flags = fcntl(rs->fd, F_GETFL, 0);
    if (flags < 0) return SP_ERR_SOCKET;
    if (fcntl(rs->fd, F_SETFL, flags | O_NONBLOCK) < 0) return SP_ERR_SOCKET;
    rs->nonblocking = true;
    return SP_OK;
}

sp_err_t sp_raw_socket_set_recvbuf(sp_raw_socket_t *rs, size_t size)
{
    if (!rs || rs->fd < 0) return SP_ERR_INVAL;
    int val = (int)size;
    if (setsockopt(rs->fd, SOL_SOCKET, SO_RCVBUF, &val, sizeof(val)) < 0)
        return SP_ERR_SOCKET;
    return SP_OK;
}

sp_err_t sp_raw_socket_set_sndbuf(sp_raw_socket_t *rs, size_t size)
{
    if (!rs || rs->fd < 0) return SP_ERR_INVAL;
    int val = (int)size;
    if (setsockopt(rs->fd, SOL_SOCKET, SO_SNDBUF, &val, sizeof(val)) < 0)
        return SP_ERR_SOCKET;
    return SP_OK;
}

sp_err_t sp_raw_socket_send(sp_raw_socket_t *rs, const void *packet, size_t len,
                            const struct sockaddr *dst, socklen_t dstlen)
{
    if (!rs || rs->fd < 0 || !packet || !dst) return SP_ERR_INVAL;

    ssize_t sent = sendto(rs->fd, packet, len, 0, dst, dstlen);
    if (sent < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return SP_ERR_AGAIN;
        if (errno == ENOBUFS) return SP_ERR_BUSY;
        return SP_ERR_IO;
    }
    return SP_OK;
}

sp_err_t sp_raw_socket_recv(sp_raw_socket_t *rs, void *buf, size_t buflen,
                            size_t *received, int timeout_ms)
{
    if (!rs || rs->fd < 0 || !buf || !received) return SP_ERR_INVAL;
    *received = 0;

    if (timeout_ms > 0) {
        struct pollfd pfd;
        pfd.fd = rs->fd;
        pfd.events = POLLIN;
        int ret = poll(&pfd, 1, timeout_ms);
        if (ret == 0) return SP_ERR_TIMEOUT;
        if (ret < 0) return SP_ERR_IO;
    }

    ssize_t n = recvfrom(rs->fd, buf, buflen, 0, NULL, NULL);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return SP_ERR_AGAIN;
        return SP_ERR_IO;
    }
    *received = (size_t)n;
    return SP_OK;
}

int sp_raw_socket_fd(const sp_raw_socket_t *rs)
{
    return rs ? rs->fd : -1;
}
