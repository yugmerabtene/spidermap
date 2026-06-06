#ifndef SPIDERMAP_TYPES_H
#define SPIDERMAP_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <netinet/in.h>

#define SP_VERSION_MAJOR 1
#define SP_VERSION_MINOR 0
#define SP_VERSION_PATCH 0
#define SP_VERSION_STRING "1.0.0"

#define SP_MAX_TARGETS      (1 << 24)
#define SP_MAX_PORTS        65536
#define SP_MAX_HOSTS_GROUP  4096
#define SP_MAX_PROBES       256
#define SP_MAX_PLUGINS      64
#define SP_MAX_PATH         4096
#define SP_MAX_HOSTNAME     256
#define SP_MAX_BANNER       8192
#define SP_MAX_SERVICE_NAME 128
#define SP_MAX_OS_NAME      256
#define SP_MAX_PLUGIN_NAME  128
#define SP_RING_BUFFER_SIZE (1 << 16)
#define SP_POOL_BLOCK_SIZE  4096
#define SP_HASH_SEED        0x5A94E3B1

typedef enum {
    SP_OK = 0,
    SP_ERR_NOMEM = -1,
    SP_ERR_INVAL = -2,
    SP_ERR_IO = -3,
    SP_ERR_NET = -4,
    SP_ERR_TIMEOUT = -5,
    SP_ERR_PERM = -6,
    SP_ERR_BUSY = -7,
    SP_ERR_NOTFOUND = -8,
    SP_ERR_EXISTS = -9,
    SP_ERR_OVERFLOW = -10,
    SP_ERR_PLUGIN = -11,
    SP_ERR_CONFIG = -12,
    SP_ERR_TARGET = -13,
    SP_ERR_SCAN = -14,
    SP_ERR_PUSH = -15,
    SP_ERR_CRYPTO = -16,
    SP_ERR_DNS = -17,
    SP_ERR_SOCKET = -18,
    SP_ERR_BIND = -19,
    SP_ERR_CONNECT = -20,
    SP_ERR_EOF = -21,
    SP_ERR_AGAIN = -22,
    SP_ERR_UNKNOWN = -99
} sp_err_t;

typedef enum {
    SP_PORT_UNKNOWN = 0,
    SP_PORT_OPEN = 1,
    SP_PORT_CLOSED = 2,
    SP_PORT_FILTERED = 3,
    SP_PORT_UNFILTERED = 4,
    SP_PORT_OPEN_FILTERED = 5,
    SP_PORT_CLOSED_FILTERED = 6,
    SP_PORT_TESTING = 7
} sp_port_state_t;

typedef enum {
    SP_HOST_UNKNOWN = 0,
    SP_HOST_UP = 1,
    SP_HOST_DOWN = 2,
    SP_HOST_SKIPPED = 3
} sp_host_state_t;

typedef enum {
    SP_SCAN_SYN = 0,
    SP_SCAN_CONNECT,
    SP_SCAN_ACK,
    SP_SCAN_WINDOW,
    SP_SCAN_FIN,
    SP_SCAN_NULL,
    SP_SCAN_XMAS,
    SP_SCAN_UDP,
    SP_SCAN_SCTP_INIT,
    SP_SCAN_SCTP_COOKIE,
    SP_SCAN_ICMP_ECHO,
    SP_SCAN_ICMP_TIMESTAMP,
    SP_SCAN_ICMP_NETMASK,
    SP_SCAN_ARP,
    SP_SCAN_IDLE,
    SP_SCAN_IP_PROTO,
    SP_SCAN_MAIMON,
    SP_SCAN_TYPE_COUNT
} sp_scan_type_t;

typedef enum {
    SP_PROTO_TCP = 0,
    SP_PROTO_UDP = 1,
    SP_PROTO_SCTP = 2,
    SP_PROTO_ICMP = 3,
    SP_PROTO_IP = 4,
    SP_PROTO_ARP = 5,
    SP_PROTO_COUNT
} sp_proto_t;

typedef enum {
    SP_OUT_JSON = 0,
    SP_OUT_XML,
    SP_OUT_CSV,
    SP_OUT_TEXT,
    SP_OUT_NDJSON,
    SP_OUT_SQLITE,
    SP_OUT_DOT,
    SP_OUT_COUNT
} sp_output_format_t;

typedef enum {
    SP_PUSH_NONE = 0,
    SP_PUSH_WEBSOCKET,
    SP_PUSH_HTTP,
    SP_PUSH_TCP,
    SP_PUSH_WEBHOOK,
    SP_PUSH_COUNT
} sp_push_type_t;

typedef enum {
    SP_TIMING_PARANOID = 0,
    SP_TIMING_SNEAKY = 1,
    SP_TIMING_POLITE = 2,
    SP_TIMING_NORMAL = 3,
    SP_TIMING_AGGRESSIVE = 4,
    SP_TIMING_INSANE = 5
} sp_timing_level_t;

typedef enum {
    SP_MODE_FAST = 0,
    SP_MODE_DEEP,
    SP_MODE_ADAPT,
    SP_MODE_COUNT
} sp_scan_mode_t;

typedef struct {
    uint32_t addr;
    uint8_t  prefix;
} sp_ipv4_range_t;

typedef struct {
    union {
        struct sockaddr_in  v4;
        struct sockaddr_in6 v6;
        struct sockaddr_storage ss;
    } sa;
    sa_family_t family;
} sp_addr_t;

typedef struct {
    sp_addr_t addr;
    uint16_t  port;
    sp_proto_t proto;
} sp_target_endpoint_t;

typedef struct {
    uint16_t     port;
    sp_proto_t   proto;
    sp_port_state_t state;
    char         service[SP_MAX_SERVICE_NAME];
    char         product[SP_MAX_SERVICE_NAME];
    char         version[SP_MAX_SERVICE_NAME];
    char         extra[SP_MAX_BANNER];
    char         banner[SP_MAX_BANNER];
    float        confidence;
    int          reason;
    uint32_t     ttl;
} sp_port_result_t;

typedef struct {
    sp_addr_t       addr;
    char            hostname[SP_MAX_HOSTNAME];
    sp_host_state_t state;
    bool            is_up;
    uint8_t         mac[6];
    bool            has_mac;
    char            os_name[SP_MAX_OS_NAME];
    char            os_vendor[SP_MAX_OS_NAME];
    float           os_accuracy;
    int             distance;
    uint32_t        uptime;
    sp_port_result_t *ports;
    size_t          port_count;
    size_t          port_capacity;
    int64_t         scan_time_us;
} sp_host_result_t;

typedef struct {
    sp_host_result_t *hosts;
    size_t           host_count;
    size_t           host_capacity;
    int64_t          start_time;
    int64_t          end_time;
    uint64_t         packets_sent;
    uint64_t         packets_received;
    uint64_t         bytes_sent;
    uint64_t         bytes_received;
    double           avg_pps;
    sp_scan_type_t   scan_type;
    sp_scan_mode_t   scan_mode;
    char             scanner_version[32];
    char             command_line[SP_MAX_PATH];
} sp_scan_result_t;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  flags;
    uint16_t window;
    uint16_t urg;
    uint32_t checksum;
} sp_tcp_header_t;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint32_t checksum;
} sp_udp_header_t;

typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
} sp_icmp_header_t;

typedef struct {
    uint8_t  version_ihl;
    uint8_t  tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} sp_ip_header_t;

#define SP_TCP_FIN  0x01
#define SP_TCP_SYN  0x02
#define SP_TCP_RST  0x04
#define SP_TCP_PSH  0x08
#define SP_TCP_ACK  0x10
#define SP_TCP_URG  0x20
#define SP_TCP_ECE  0x40
#define SP_TCP_CWR  0x80

#define SP_ICMP_ECHO_REPLY    0
#define SP_ICMP_DEST_UNREACH  3
#define SP_ICMP_ECHO_REQUEST  8
#define SP_ICMP_TIMESTAMP_REQ 13
#define SP_ICMP_TIMESTAMP_REP 14
#define SP_ICMP_NETMASK_REQ   17
#define SP_ICMP_NETMASK_REP   18

typedef void (*sp_result_callback_t)(const sp_host_result_t *host, void *userdata);
typedef void (*sp_port_callback_t)(const sp_port_result_t *port, const sp_addr_t *host, void *userdata);
typedef void (*sp_progress_callback_t)(double progress, uint64_t scanned, uint64_t total, void *userdata);
typedef void (*sp_log_callback_t)(int level, const char *msg, void *userdata);

typedef struct sp_target sp_target_t;

typedef struct sp_ctx sp_ctx_t;

static inline const char *sp_port_state_str(sp_port_state_t s) {
    switch (s) {
        case SP_PORT_OPEN:           return "open";
        case SP_PORT_CLOSED:         return "closed";
        case SP_PORT_FILTERED:       return "filtered";
        case SP_PORT_UNFILTERED:     return "unfiltered";
        case SP_PORT_OPEN_FILTERED:  return "open|filtered";
        case SP_PORT_CLOSED_FILTERED:return "closed|filtered";
        case SP_PORT_TESTING:        return "testing";
        default:                     return "unknown";
    }
}

static inline const char *sp_host_state_str(sp_host_state_t s) {
    switch (s) {
        case SP_HOST_UP:      return "up";
        case SP_HOST_DOWN:    return "down";
        case SP_HOST_SKIPPED: return "skipped";
        default:              return "unknown";
    }
}

static inline const char *sp_scan_type_str(sp_scan_type_t t) {
    switch (t) {
        case SP_SCAN_SYN:          return "SYN";
        case SP_SCAN_CONNECT:      return "Connect";
        case SP_SCAN_ACK:          return "ACK";
        case SP_SCAN_WINDOW:       return "Window";
        case SP_SCAN_FIN:          return "FIN";
        case SP_SCAN_NULL:         return "NULL";
        case SP_SCAN_XMAS:         return "XMAS";
        case SP_SCAN_UDP:          return "UDP";
        case SP_SCAN_SCTP_INIT:    return "SCTP INIT";
        case SP_SCAN_SCTP_COOKIE:  return "SCTP COOKIE-ECHO";
        case SP_SCAN_ICMP_ECHO:    return "ICMP Echo";
        case SP_SCAN_ICMP_TIMESTAMP:return "ICMP Timestamp";
        case SP_SCAN_ICMP_NETMASK: return "ICMP Netmask";
        case SP_SCAN_ARP:          return "ARP";
        case SP_SCAN_IDLE:         return "Idle";
        case SP_SCAN_IP_PROTO:     return "IP Protocol";
        case SP_SCAN_MAIMON:       return "Maimon";
        default:                   return "Unknown";
    }
}

static inline const char *sp_proto_str(sp_proto_t p) {
    switch (p) {
        case SP_PROTO_TCP:  return "tcp";
        case SP_PROTO_UDP:  return "udp";
        case SP_PROTO_SCTP: return "sctp";
        case SP_PROTO_ICMP: return "icmp";
        case SP_PROTO_IP:   return "ip";
        case SP_PROTO_ARP:  return "arp";
        default:            return "unknown";
    }
}

static inline const char *sp_err_str(sp_err_t e) {
    switch (e) {
        case SP_OK:          return "success";
        case SP_ERR_NOMEM:   return "out of memory";
        case SP_ERR_INVAL:   return "invalid argument";
        case SP_ERR_IO:      return "I/O error";
        case SP_ERR_NET:     return "network error";
        case SP_ERR_TIMEOUT: return "timeout";
        case SP_ERR_PERM:    return "permission denied";
        case SP_ERR_BUSY:    return "resource busy";
        case SP_ERR_NOTFOUND:return "not found";
        case SP_ERR_EXISTS:  return "already exists";
        case SP_ERR_OVERFLOW:return "buffer overflow";
        case SP_ERR_PLUGIN:  return "plugin error";
        case SP_ERR_CONFIG:  return "configuration error";
        case SP_ERR_TARGET:  return "target error";
        case SP_ERR_SCAN:    return "scan error";
        case SP_ERR_PUSH:    return "push error";
        case SP_ERR_CRYPTO:  return "crypto error";
        case SP_ERR_DNS:     return "DNS error";
        case SP_ERR_SOCKET:  return "socket error";
        case SP_ERR_BIND:    return "bind error";
        case SP_ERR_CONNECT: return "connect error";
        case SP_ERR_EOF:     return "end of file";
        case SP_ERR_AGAIN:   return "try again";
        default:             return "unknown error";
    }
}

#endif
