#ifndef SPIDERMAP_CAPTURE_H
#define SPIDERMAP_CAPTURE_H

#include "types.h"
#include "raw_socket.h"

#define SP_CAPTURE_MAX_BATCH 256
#define SP_CAPTURE_BUF_SIZE  65536

typedef struct {
    uint8_t  data[SP_CAPTURE_BUF_SIZE];
    size_t   len;
    int64_t  timestamp_us;
} sp_captured_packet_t;

typedef struct {
    sp_proto_t proto;
    uint16_t   port;
    uint32_t   src_ip;
    uint32_t   dst_ip;
    bool       filter_proto;
    bool       filter_port;
    bool       filter_src;
    bool       filter_dst;
} sp_capture_filter_t;

typedef struct {
    sp_raw_socket_t     *socket;
    sp_capture_filter_t  filter;
    int                  timeout_ms;
    sp_captured_packet_t packets[SP_CAPTURE_MAX_BATCH];
    size_t               count;
    bool                 running;
} sp_capture_t;

sp_err_t sp_capture_init(sp_capture_t *cap, sp_raw_socket_t *sock, int timeout_ms);
sp_err_t sp_capture_close(sp_capture_t *cap);
sp_err_t sp_capture_set_filter(sp_capture_t *cap, const sp_capture_filter_t *filter);
sp_err_t sp_capture_recv(sp_capture_t *cap, sp_captured_packet_t *pkt);
sp_err_t sp_capture_recv_batch(sp_capture_t *cap, size_t max_packets, size_t *received);
bool     sp_capture_match_filter(const sp_capture_t *cap, const uint8_t *data, size_t len);

#endif
