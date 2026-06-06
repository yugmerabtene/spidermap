#include "spidermap/capture.h"
#include "spidermap/packet.h"

#include <string.h>
#include <time.h>
#include <poll.h>
#include <arpa/inet.h>
#include <unistd.h>

static int64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
}

sp_err_t sp_capture_init(sp_capture_t *cap, sp_raw_socket_t *sock, int timeout_ms)
{
    if (!cap || !sock) return SP_ERR_INVAL;
    memset(cap, 0, sizeof(*cap));
    cap->socket = sock;
    cap->timeout_ms = timeout_ms;
    cap->running = true;
    return SP_OK;
}

sp_err_t sp_capture_close(sp_capture_t *cap)
{
    if (!cap) return SP_ERR_INVAL;
    cap->running = false;
    return SP_OK;
}

sp_err_t sp_capture_set_filter(sp_capture_t *cap, const sp_capture_filter_t *filter)
{
    if (!cap || !filter) return SP_ERR_INVAL;
    cap->filter = *filter;
    return SP_OK;
}

bool sp_capture_match_filter(const sp_capture_t *cap, const uint8_t *data, size_t len)
{
    if (!cap || !data || len < SP_IP_HEADER_SIZE) return false;

    sp_ip_header_t ip;
    if (sp_parse_ip_header(data, len, &ip) != SP_OK) return false;

    if (cap->filter.filter_src && ip.src_ip != cap->filter.src_ip) return false;
    if (cap->filter.filter_dst && ip.dst_ip != cap->filter.dst_ip) return false;

    if (cap->filter.filter_proto) {
        uint8_t expected = 0;
        switch (cap->filter.proto) {
        case SP_PROTO_TCP:  expected = SP_IP_PROTO_TCP;  break;
        case SP_PROTO_UDP:  expected = SP_IP_PROTO_UDP;  break;
        case SP_PROTO_ICMP: expected = SP_IP_PROTO_ICMP; break;
        case SP_PROTO_SCTP: expected = 132;               break;
        default: break;
        }
        if (ip.protocol != expected) return false;
    }

    if (cap->filter.filter_port) {
        uint8_t ihl = ip.version_ihl & 0x0F;
        size_t hdr_len = (size_t)(ihl * 4);
        if ((ip.protocol == SP_IP_PROTO_TCP || ip.protocol == SP_IP_PROTO_UDP) &&
            len >= hdr_len + 4) {
            uint16_t dst_port, src_port;
            memcpy(&dst_port, &data[hdr_len + 2], 2);
            dst_port = ntohs(dst_port);
            memcpy(&src_port, &data[hdr_len], 2);
            src_port = ntohs(src_port);
            if (dst_port != cap->filter.port && src_port != cap->filter.port)
                return false;
        }
    }

    return true;
}

sp_err_t sp_capture_recv(sp_capture_t *cap, sp_captured_packet_t *pkt)
{
    if (!cap || !pkt || !cap->socket) return SP_ERR_INVAL;

    size_t received = 0;
    sp_err_t err = sp_raw_socket_recv(cap->socket, pkt->data, SP_CAPTURE_BUF_SIZE,
                                      &received, cap->timeout_ms);
    if (err != SP_OK) return err;

    if (!sp_capture_match_filter(cap, pkt->data, received))
        return SP_ERR_AGAIN;

    pkt->len = received;
    pkt->timestamp_us = now_us();
    return SP_OK;
}

sp_err_t sp_capture_recv_batch(sp_capture_t *cap, size_t max_packets, size_t *received)
{
    if (!cap || !received || !cap->socket) return SP_ERR_INVAL;
    *received = 0;

    if (max_packets > SP_CAPTURE_MAX_BATCH) max_packets = SP_CAPTURE_MAX_BATCH;

    int fd = sp_raw_socket_fd(cap->socket);
    if (fd < 0) return SP_ERR_SOCKET;

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;

    int ret = poll(&pfd, 1, cap->timeout_ms);
    if (ret == 0) return SP_ERR_TIMEOUT;
    if (ret < 0) return SP_ERR_IO;

    while (*received < max_packets) {
        sp_captured_packet_t *pkt = &cap->packets[*received];
        ssize_t n = recvfrom(fd, pkt->data, SP_CAPTURE_BUF_SIZE, MSG_DONTWAIT, NULL, NULL);
        if (n <= 0) break;

        if (sp_capture_match_filter(cap, pkt->data, (size_t)n)) {
            pkt->len = (size_t)n;
            pkt->timestamp_us = now_us();
            (*received)++;
        }
    }

    cap->count = *received;
    return (*received > 0) ? SP_OK : SP_ERR_AGAIN;
}
