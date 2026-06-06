#ifndef SPIDERMAP_RAW_SOCKET_H
#define SPIDERMAP_RAW_SOCKET_H

#include "types.h"

typedef struct {
    int fd;
    int family;
    int protocol;
    bool nonblocking;
    char iface[64];
} sp_raw_socket_t;

sp_err_t sp_raw_socket_create(sp_raw_socket_t *rs, int family, int protocol);
sp_err_t sp_raw_socket_close(sp_raw_socket_t *rs);
sp_err_t sp_raw_socket_set_hdrincl(sp_raw_socket_t *rs);
sp_err_t sp_raw_socket_set_reuseaddr(sp_raw_socket_t *rs);
sp_err_t sp_raw_socket_set_broadcast(sp_raw_socket_t *rs);
sp_err_t sp_raw_socket_bind_iface(sp_raw_socket_t *rs, const char *iface);
sp_err_t sp_raw_socket_set_nonblocking(sp_raw_socket_t *rs);
sp_err_t sp_raw_socket_set_recvbuf(sp_raw_socket_t *rs, size_t size);
sp_err_t sp_raw_socket_set_sndbuf(sp_raw_socket_t *rs, size_t size);
sp_err_t sp_raw_socket_send(sp_raw_socket_t *rs, const void *packet, size_t len,
                            const struct sockaddr *dst, socklen_t dstlen);
sp_err_t sp_raw_socket_recv(sp_raw_socket_t *rs, void *buf, size_t buflen,
                            size_t *received, int timeout_ms);
int      sp_raw_socket_fd(const sp_raw_socket_t *rs);

#endif
