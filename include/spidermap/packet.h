#ifndef SPIDERMAP_PACKET_H
#define SPIDERMAP_PACKET_H

#include "types.h"

#define SP_PACKET_MAX_SIZE 65536
#define SP_IP_HEADER_SIZE  20
#define SP_TCP_HEADER_SIZE 20
#define SP_UDP_HEADER_SIZE 8
#define SP_ICMP_HEADER_SIZE 8
#define SP_SCTP_HEADER_SIZE 12
#define SP_ETH_HEADER_SIZE 14

#define SP_IP_PROTO_ICMP 1
#define SP_IP_PROTO_TCP  6
#define SP_IP_PROTO_UDP  17
#define SP_IP_PROTO_SCTP 132

#define SP_SCTP_INIT     0x01
#define SP_SCTP_ABORT    0x06
#define SP_SCTP_COOKIE   0x0a

typedef struct {
    uint32_t src_port;
    uint32_t dst_port;
    uint32_t vtag;
    uint32_t checksum;
} sp_sctp_header_t;

typedef struct {
    uint8_t  *data;
    size_t    len;
    size_t    capacity;
} sp_packet_buf_t;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_offset;
    uint8_t  flags;
    uint16_t window;
    uint16_t urg_ptr;
    uint16_t checksum;
} sp_tcp_build_t;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} sp_udp_build_t;

typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t id;
    uint16_t seq;
} sp_icmp_build_t;

typedef struct {
    uint8_t  version;
    uint8_t  ihl;
    uint8_t  tos;
    uint16_t total_length;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;
    uint32_t src_ip;
    uint32_t dst_ip;
} sp_ip_build_t;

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
} sp_arp_build_t;

typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint8_t  body[4];
} sp_icmp_timestamp_t;

sp_err_t sp_packet_buf_init(sp_packet_buf_t *buf, size_t capacity);
void     sp_packet_buf_free(sp_packet_buf_t *buf);
sp_err_t sp_packet_buf_reset(sp_packet_buf_t *buf);

uint16_t sp_checksum(const void *data, size_t len);
uint16_t sp_pseudo_checksum(const void *data, size_t len,
                            uint32_t src_ip, uint32_t dst_ip,
                            uint8_t protocol);

sp_err_t sp_build_ip_header(uint8_t *buf, const sp_ip_build_t *ip);
sp_err_t sp_build_tcp_header(uint8_t *buf, const sp_tcp_build_t *tcp,
                             uint32_t src_ip, uint32_t dst_ip);
sp_err_t sp_build_udp_header(uint8_t *buf, const sp_udp_build_t *udp,
                             uint32_t src_ip, uint32_t dst_ip);
sp_err_t sp_build_icmp_header(uint8_t *buf, const sp_icmp_build_t *icmp);
sp_err_t sp_build_icmp_timestamp(uint8_t *buf, uint16_t id, uint16_t seq,
                                 uint32_t originate, uint32_t receive, uint32_t transmit);
sp_err_t sp_build_icmp_netmask(uint8_t *buf, uint16_t id, uint16_t seq, uint32_t mask);
sp_err_t sp_build_sctp_header(uint8_t *buf, const sp_sctp_header_t *sctp);
sp_err_t sp_build_arp(uint8_t *buf, const sp_arp_build_t *arp);

sp_err_t sp_build_tcp_packet(uint8_t *buf, size_t *out_len,
                             const sp_ip_build_t *ip, const sp_tcp_build_t *tcp,
                             const uint8_t *payload, size_t payload_len);
sp_err_t sp_build_udp_packet(uint8_t *buf, size_t *out_len,
                             const sp_ip_build_t *ip, const sp_udp_build_t *udp,
                             const uint8_t *payload, size_t payload_len);
sp_err_t sp_build_icmp_packet(uint8_t *buf, size_t *out_len,
                              const sp_ip_build_t *ip, const sp_icmp_build_t *icmp,
                              const uint8_t *payload, size_t payload_len);

sp_err_t sp_parse_ip_header(const uint8_t *buf, size_t len, sp_ip_header_t *out);
sp_err_t sp_parse_tcp_header(const uint8_t *buf, size_t len, sp_tcp_header_t *out);
sp_err_t sp_parse_udp_header(const uint8_t *buf, size_t len, sp_udp_header_t *out);
sp_err_t sp_parse_icmp_header(const uint8_t *buf, size_t len, sp_icmp_header_t *out);

#endif
