#ifndef SPIDERMAP_INTERNAL_H
#define SPIDERMAP_INTERNAL_H

#include "spidermap/types.h"
#include "spidermap/config.h"
#include "spidermap/log.h"
#include "spidermap/raw_socket.h"
#include "spidermap/pool.h"
#include "spidermap/ring_buffer.h"
#include "spidermap/hash.h"

#include <pthread.h>
#include <stdatomic.h>

#define SP_TARGET_MAX_PORTS 65536
#define SP_INFLIGHT_MAX     8192
#define SP_ZOMBIE_IPID_WINDOW 16

struct sp_target {
    sp_addr_t     addr;
    char          hostname[SP_MAX_HOSTNAME];
    uint16_t     *ports;
    size_t        port_count;
    sp_proto_t    proto;
    sp_host_state_t state;
    bool          is_up;
    uint8_t       mac[6];
    bool          has_mac;
    uint32_t      ttl;
    int           distance;
    sp_port_result_t *results;
    size_t        result_count;
    size_t        result_capacity;
};

typedef struct {
    uint32_t dst_ip;
    uint16_t dst_port;
    uint16_t src_port;
    uint32_t seq;
    int64_t  send_time_us;
    int64_t  timeout_us;
    uint8_t  retransmits;
    uint8_t  flags;
    bool     active;
} sp_probe_t;

typedef struct {
    sp_probe_t  probes[SP_INFLIGHT_MAX];
    size_t      count;
    uint32_t    next_id;
    pthread_mutex_t lock;
} sp_probe_table_t;

typedef struct {
    sp_raw_socket_t raw_send;
    sp_raw_socket_t raw_recv;
    sp_probe_table_t inflight;
    uint32_t    seq_base;
    int64_t     rtt_us;
    int64_t     timeout_us;
    uint32_t    max_retries;
    uint32_t    open_count;
    uint32_t    closed_count;
    uint32_t    filtered_count;
} sp_syn_state_t;

typedef struct {
    int64_t     connect_timeout_us;
    uint32_t    max_retries;
    uint32_t    open_count;
    uint32_t    closed_count;
    uint32_t    filtered_count;
} sp_connect_state_t;

typedef struct {
    sp_raw_socket_t raw_send;
    sp_raw_socket_t raw_recv;
    uint32_t    seq_base;
    int64_t     timeout_us;
    uint32_t    unfiltered_count;
    uint32_t    filtered_count;
} sp_ack_state_t;

typedef struct {
    sp_raw_socket_t raw_send;
    sp_raw_socket_t raw_recv;
    uint32_t    seq_base;
    int64_t     timeout_us;
    uint8_t     scan_flags;
    uint32_t    open_filtered_count;
    uint32_t    closed_count;
} sp_stealth_state_t;

typedef struct {
    int         udp_fd;
    sp_raw_socket_t raw_recv;
    int64_t     timeout_us;
    uint32_t    max_retries;
    uint32_t    open_count;
    uint32_t    closed_count;
    uint32_t    filtered_count;
    uint32_t    icmp_backoff_ms;
    int64_t     last_icmp_time_us;
    uint8_t     probe_payload[64];
    size_t      probe_payload_len;
} sp_udp_state_t;

typedef struct {
    sp_raw_socket_t raw_send;
    sp_raw_socket_t raw_recv;
    uint32_t    initiate_tag;
    int64_t     timeout_us;
    uint32_t    open_count;
    uint32_t    closed_count;
} sp_sctp_state_t;

typedef struct {
    sp_raw_socket_t raw_send;
    sp_raw_socket_t raw_recv;
    uint32_t    zombie_ip;
    uint16_t    zombie_base_id;
    uint16_t    zombie_last_id;
    int16_t     zombie_ipid_increment;
    uint16_t    src_port;
    int64_t     timeout_us;
    uint32_t    open_count;
    uint32_t    closed_count;
    uint32_t    filtered_count;
    bool        zombie_valid;
} sp_idle_state_t;

typedef struct {
    sp_raw_socket_t raw_send;
    sp_raw_socket_t raw_recv;
    uint16_t    icmp_id;
    int64_t     timeout_us;
    uint32_t    echo_count;
    uint32_t    timestamp_count;
    uint32_t    netmask_count;
} sp_icmp_state_t;

typedef struct {
    sp_raw_socket_t raw_send;
    sp_raw_socket_t raw_recv;
    int         tcp_fd;
    int         udp_fd;
    int64_t     timeout_us;
    bool        use_arp;
    bool        use_icmp;
    bool        use_tcp;
    bool        use_udp;
    uint32_t    hosts_up;
    uint32_t    hosts_down;
} sp_discover_state_t;

struct sp_ctx {
    sp_config_t          config;
    sp_logger_t          logger;
    sp_scan_result_t     results;
    sp_result_callback_t result_cb;
    void                *result_cb_ud;
    sp_port_callback_t   port_cb;
    void                *port_cb_ud;
    sp_progress_callback_t progress_cb;
    void                *progress_cb_ud;
    atomic_bool          running;
    atomic_bool          stop_requested;
    pthread_mutex_t      lock;
    void                *scan_state;
    sp_target_t        **targets;
    size_t               target_count;
    size_t               target_capacity;
};

int64_t  sp_now_us(void);
void     sp_sleep_us(int64_t us);
uint16_t sp_internet_checksum(const void *data, size_t len);
sp_err_t sp_target_add_result(sp_target_t *target, const sp_port_result_t *result);
sp_err_t sp_target_add_port(sp_target_t *target, uint16_t port);
void     sp_target_destroy_impl(sp_target_t *target);
sp_target_t *sp_target_create_impl(void);

#endif
