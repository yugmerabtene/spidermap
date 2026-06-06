#ifndef SPIDERMAP_TCP_STACK_H
#define SPIDERMAP_TCP_STACK_H

#include "types.h"
#include "raw_socket.h"
#include <pthread.h>

#define SP_TCP_STATE_CLOSED      0
#define SP_TCP_STATE_LISTEN      1
#define SP_TCP_STATE_SYN_SENT    2
#define SP_TCP_STATE_SYN_RECV    3
#define SP_TCP_STATE_ESTABLISHED 4
#define SP_TCP_STATE_FIN_WAIT1   5
#define SP_TCP_STATE_FIN_WAIT2   6
#define SP_TCP_STATE_CLOSE_WAIT  7
#define SP_TCP_STATE_CLOSING     8
#define SP_TCP_STATE_LAST_ACK    9
#define SP_TCP_STATE_TIME_WAIT   10

#define SP_TCP_CONN_MAX       65536
#define SP_TCP_BANNER_MAX     8192
#define SP_TCP_RECV_BUF_SIZE  65536

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  state;
    uint8_t  recv_buf[SP_TCP_BANNER_MAX];
    size_t   recv_len;
    int64_t  created_at;
    int64_t  last_activity;
    bool     active;
} sp_tcp_connection_t;

typedef struct {
    sp_raw_socket_t   *sock;
    uint32_t           local_ip;
    uint16_t           local_port_start;
    uint16_t           local_port_end;
    uint16_t           next_port;
    sp_tcp_connection_t connections[SP_TCP_CONN_MAX];
    size_t              conn_count;
    pthread_mutex_t     lock;
    bool                running;
} sp_tcp_stack_t;

typedef void (*sp_tcp_data_cb_t)(const sp_tcp_connection_t *conn,
                                 const uint8_t *data, size_t len,
                                 void *userdata);

sp_err_t sp_tcp_stack_init(sp_tcp_stack_t *stack, sp_raw_socket_t *sock,
                           uint32_t local_ip);
sp_err_t sp_tcp_stack_close(sp_tcp_stack_t *stack);
sp_err_t sp_tcp_connect(sp_tcp_stack_t *stack, uint32_t dst_ip, uint16_t dst_port,
                        size_t *conn_id);
sp_err_t sp_tcp_send_syn(sp_tcp_stack_t *stack, size_t conn_id);
sp_err_t sp_tcp_send_ack(sp_tcp_stack_t *stack, size_t conn_id);
sp_err_t sp_tcp_send_fin(sp_tcp_stack_t *stack, size_t conn_id);
sp_err_t sp_tcp_send_rst(sp_tcp_stack_t *stack, size_t conn_id);
sp_err_t sp_tcp_send_data(sp_tcp_stack_t *stack, size_t conn_id,
                          const uint8_t *data, size_t len);
sp_err_t sp_tcp_process_packet(sp_tcp_stack_t *stack, const uint8_t *pkt, size_t len);
sp_err_t sp_tcp_get_banner(sp_tcp_stack_t *stack, size_t conn_id,
                           char *banner, size_t banner_size);
const sp_tcp_connection_t *sp_tcp_get_connection(const sp_tcp_stack_t *stack, size_t conn_id);
sp_err_t sp_tcp_close_connection(sp_tcp_stack_t *stack, size_t conn_id);
void     sp_tcp_stack_set_data_callback(sp_tcp_stack_t *stack, sp_tcp_data_cb_t cb, void *ud);

#endif
