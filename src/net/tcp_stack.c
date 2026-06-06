#include "spidermap/tcp_stack.h"
#include "spidermap/packet.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <pthread.h>

static int64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)ts.tv_nsec / 1000LL;
}

static uint32_t tcp_next_seq(void)
{
    static uint32_t seq = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    seq = seq ^ (uint32_t)(ts.tv_nsec ^ (ts.tv_sec << 16));
    return seq;
}

sp_err_t sp_tcp_stack_init(sp_tcp_stack_t *stack, sp_raw_socket_t *sock, uint32_t local_ip)
{
    if (!stack || !sock) return SP_ERR_INVAL;
    memset(stack, 0, sizeof(*stack));
    stack->sock = sock;
    stack->local_ip = local_ip;
    stack->local_port_start = 40000;
    stack->local_port_end = 60000;
    stack->next_port = stack->local_port_start;
    stack->running = true;
    pthread_mutex_init(&stack->lock, NULL);
    return SP_OK;
}

sp_err_t sp_tcp_stack_close(sp_tcp_stack_t *stack)
{
    if (!stack) return SP_ERR_INVAL;
    stack->running = false;
    pthread_mutex_lock(&stack->lock);
    for (size_t i = 0; i < SP_TCP_CONN_MAX; i++) {
        stack->connections[i].active = false;
        stack->connections[i].state = SP_TCP_STATE_CLOSED;
    }
    stack->conn_count = 0;
    pthread_mutex_unlock(&stack->lock);
    pthread_mutex_destroy(&stack->lock);
    return SP_OK;
}

sp_err_t sp_tcp_connect(sp_tcp_stack_t *stack, uint32_t dst_ip, uint16_t dst_port, size_t *conn_id)
{
    if (!stack || !conn_id) return SP_ERR_INVAL;

    pthread_mutex_lock(&stack->lock);

    size_t slot = SP_TCP_CONN_MAX;
    for (size_t i = 0; i < SP_TCP_CONN_MAX; i++) {
        if (!stack->connections[i].active) { slot = i; break; }
    }
    if (slot == SP_TCP_CONN_MAX) {
        pthread_mutex_unlock(&stack->lock);
        return SP_ERR_NOMEM;
    }

    sp_tcp_connection_t *conn = &stack->connections[slot];
    memset(conn, 0, sizeof(*conn));
    conn->src_ip = stack->local_ip;
    conn->dst_ip = dst_ip;
    conn->src_port = stack->next_port++;
    if (stack->next_port >= stack->local_port_end)
        stack->next_port = stack->local_port_start;
    conn->dst_port = dst_port;
    conn->seq = tcp_next_seq();
    conn->ack = 0;
    conn->state = SP_TCP_STATE_SYN_SENT;
    conn->created_at = now_us();
    conn->last_activity = conn->created_at;
    conn->active = true;
    conn->recv_len = 0;
    stack->conn_count++;

    *conn_id = slot;
    pthread_mutex_unlock(&stack->lock);
    return sp_tcp_send_syn(stack, slot);
}

static sp_err_t tcp_send_raw(sp_tcp_stack_t *stack, sp_tcp_connection_t *conn, uint8_t flags)
{
    uint8_t pkt[SP_PACKET_MAX_SIZE];
    size_t pkt_len = 0;

    sp_ip_build_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.version = 4; ip.ihl = 5; ip.ttl = 64;
    ip.src_ip = conn->src_ip; ip.dst_ip = conn->dst_ip;

    sp_tcp_build_t tcp;
    memset(&tcp, 0, sizeof(tcp));
    tcp.src_port = conn->src_port; tcp.dst_port = conn->dst_port;
    tcp.seq = conn->seq; tcp.ack = conn->ack;
    tcp.flags = flags; tcp.window = 65535;

    sp_err_t err = sp_build_tcp_packet(pkt, &pkt_len, &ip, &tcp, NULL, 0);
    if (err != SP_OK) return err;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(conn->dst_ip);

    return sp_raw_socket_send(stack->sock, pkt, pkt_len, (struct sockaddr *)&dst, sizeof(dst));
}

sp_err_t sp_tcp_send_syn(sp_tcp_stack_t *stack, size_t conn_id)
{
    if (!stack || conn_id >= SP_TCP_CONN_MAX) return SP_ERR_INVAL;
    sp_tcp_connection_t *conn = &stack->connections[conn_id];
    if (!conn->active) return SP_ERR_INVAL;
    return tcp_send_raw(stack, conn, SP_TCP_SYN);
}

sp_err_t sp_tcp_send_ack(sp_tcp_stack_t *stack, size_t conn_id)
{
    if (!stack || conn_id >= SP_TCP_CONN_MAX) return SP_ERR_INVAL;
    sp_tcp_connection_t *conn = &stack->connections[conn_id];
    if (!conn->active) return SP_ERR_INVAL;
    return tcp_send_raw(stack, conn, SP_TCP_ACK);
}

sp_err_t sp_tcp_send_fin(sp_tcp_stack_t *stack, size_t conn_id)
{
    if (!stack || conn_id >= SP_TCP_CONN_MAX) return SP_ERR_INVAL;
    sp_tcp_connection_t *conn = &stack->connections[conn_id];
    if (!conn->active) return SP_ERR_INVAL;
    conn->state = SP_TCP_STATE_FIN_WAIT1;
    return tcp_send_raw(stack, conn, SP_TCP_FIN | SP_TCP_ACK);
}

sp_err_t sp_tcp_send_rst(sp_tcp_stack_t *stack, size_t conn_id)
{
    if (!stack || conn_id >= SP_TCP_CONN_MAX) return SP_ERR_INVAL;
    sp_tcp_connection_t *conn = &stack->connections[conn_id];
    if (!conn->active) return SP_ERR_INVAL;
    sp_err_t err = tcp_send_raw(stack, conn, SP_TCP_RST | SP_TCP_ACK);
    conn->state = SP_TCP_STATE_CLOSED;
    conn->active = false;
    return err;
}

sp_err_t sp_tcp_send_data(sp_tcp_stack_t *stack, size_t conn_id,
                          const uint8_t *data, size_t len)
{
    if (!stack || conn_id >= SP_TCP_CONN_MAX || !data) return SP_ERR_INVAL;
    sp_tcp_connection_t *conn = &stack->connections[conn_id];
    if (!conn->active || conn->state != SP_TCP_STATE_ESTABLISHED) return SP_ERR_INVAL;

    uint8_t pkt[SP_PACKET_MAX_SIZE];
    size_t pkt_len = 0;

    sp_ip_build_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.version = 4; ip.ihl = 5; ip.ttl = 64;
    ip.src_ip = conn->src_ip; ip.dst_ip = conn->dst_ip;

    sp_tcp_build_t tcp;
    memset(&tcp, 0, sizeof(tcp));
    tcp.src_port = conn->src_port; tcp.dst_port = conn->dst_port;
    tcp.seq = conn->seq; tcp.ack = conn->ack;
    tcp.flags = SP_TCP_ACK | SP_TCP_PSH; tcp.window = 65535;

    sp_err_t err = sp_build_tcp_packet(pkt, &pkt_len, &ip, &tcp, data, len);
    if (err != SP_OK) return err;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(conn->dst_ip);

    err = sp_raw_socket_send(stack->sock, pkt, pkt_len, (struct sockaddr *)&dst, sizeof(dst));
    if (err == SP_OK) conn->seq += (uint32_t)len;
    return err;
}

sp_err_t sp_tcp_process_packet(sp_tcp_stack_t *stack, const uint8_t *pkt, size_t len)
{
    if (!stack || !pkt) return SP_ERR_INVAL;

    sp_ip_header_t ip;
    sp_err_t err = sp_parse_ip_header(pkt, len, &ip);
    if (err != SP_OK) return err;
    if (ip.protocol != SP_IP_PROTO_TCP) return SP_ERR_INVAL;

    uint8_t ihl = ip.version_ihl & 0x0F;
    size_t ip_hdr_len = (size_t)(ihl * 4);
    if (len < ip_hdr_len + SP_TCP_HEADER_SIZE) return SP_ERR_INVAL;

    sp_tcp_header_t tcp;
    err = sp_parse_tcp_header(&pkt[ip_hdr_len], len - ip_hdr_len, &tcp);
    if (err != SP_OK) return err;

    pthread_mutex_lock(&stack->lock);

    sp_tcp_connection_t *conn = NULL;
    for (size_t i = 0; i < SP_TCP_CONN_MAX; i++) {
        sp_tcp_connection_t *c = &stack->connections[i];
        if (c->active && c->src_ip == ip.dst_ip && c->dst_ip == ip.src_ip &&
            c->src_port == tcp.dst_port && c->dst_port == tcp.src_port) {
            conn = c;
            break;
        }
    }

    if (!conn) { pthread_mutex_unlock(&stack->lock); return SP_ERR_NOTFOUND; }

    conn->last_activity = now_us();

    if (tcp.flags & SP_TCP_RST) {
        conn->state = SP_TCP_STATE_CLOSED;
        conn->active = false;
        stack->conn_count--;
        pthread_mutex_unlock(&stack->lock);
        return SP_OK;
    }

    switch (conn->state) {
    case SP_TCP_STATE_SYN_SENT:
        if ((tcp.flags & (SP_TCP_SYN | SP_TCP_ACK)) == (SP_TCP_SYN | SP_TCP_ACK)) {
            conn->ack = tcp.seq + 1;
            conn->seq = conn->seq + 1;
            conn->state = SP_TCP_STATE_ESTABLISHED;
            size_t idx = (size_t)(conn - stack->connections);
            pthread_mutex_unlock(&stack->lock);
            sp_tcp_send_ack(stack, idx);
            return SP_OK;
        }
        break;

    case SP_TCP_STATE_ESTABLISHED:
        if (tcp.flags & SP_TCP_FIN) {
            conn->ack = tcp.seq + 1;
            conn->state = SP_TCP_STATE_CLOSE_WAIT;
            size_t idx = (size_t)(conn - stack->connections);
            pthread_mutex_unlock(&stack->lock);
            sp_tcp_send_ack(stack, idx);
            return SP_OK;
        }
        {
            size_t tcp_data_off = (size_t)((pkt[ip_hdr_len + 12] >> 4) & 0x0F) * 4;
            size_t payload_len = len - ip_hdr_len - tcp_data_off;
            if (payload_len > 0 && tcp_data_off >= SP_TCP_HEADER_SIZE) {
                size_t space = SP_TCP_BANNER_MAX - conn->recv_len;
                size_t copy = payload_len < space ? payload_len : space;
                memcpy(&conn->recv_buf[conn->recv_len], &pkt[ip_hdr_len + tcp_data_off], copy);
                conn->recv_len += copy;
                conn->ack += (uint32_t)payload_len;
                size_t idx = (size_t)(conn - stack->connections);
                pthread_mutex_unlock(&stack->lock);
                sp_tcp_send_ack(stack, idx);
                return SP_OK;
            }
        }
        break;

    case SP_TCP_STATE_FIN_WAIT1:
        if ((tcp.flags & (SP_TCP_FIN | SP_TCP_ACK)) == (SP_TCP_FIN | SP_TCP_ACK)) {
            conn->ack = tcp.seq + 1;
            conn->state = SP_TCP_STATE_TIME_WAIT;
            conn->active = false;
            stack->conn_count--;
        } else if (tcp.flags & SP_TCP_ACK) {
            conn->state = SP_TCP_STATE_FIN_WAIT2;
        }
        break;

    case SP_TCP_STATE_FIN_WAIT2:
        if (tcp.flags & SP_TCP_FIN) {
            conn->ack = tcp.seq + 1;
            conn->state = SP_TCP_STATE_TIME_WAIT;
            conn->active = false;
            stack->conn_count--;
            size_t idx = (size_t)(conn - stack->connections);
            pthread_mutex_unlock(&stack->lock);
            sp_tcp_send_ack(stack, idx);
            return SP_OK;
        }
        break;

    case SP_TCP_STATE_LAST_ACK:
        if (tcp.flags & SP_TCP_ACK) {
            conn->state = SP_TCP_STATE_CLOSED;
            conn->active = false;
            stack->conn_count--;
        }
        break;

    default:
        break;
    }

    pthread_mutex_unlock(&stack->lock);
    return SP_OK;
}

sp_err_t sp_tcp_get_banner(sp_tcp_stack_t *stack, size_t conn_id,
                           char *banner, size_t banner_size)
{
    if (!stack || conn_id >= SP_TCP_CONN_MAX || !banner) return SP_ERR_INVAL;
    sp_tcp_connection_t *conn = &stack->connections[conn_id];
    if (!conn->active && conn->recv_len == 0) return SP_ERR_NOTFOUND;
    size_t copy = conn->recv_len;
    if (copy >= banner_size) copy = banner_size - 1;
    memcpy(banner, conn->recv_buf, copy);
    banner[copy] = '\0';
    return SP_OK;
}

const sp_tcp_connection_t *sp_tcp_get_connection(const sp_tcp_stack_t *stack, size_t conn_id)
{
    if (!stack || conn_id >= SP_TCP_CONN_MAX) return NULL;
    const sp_tcp_connection_t *conn = &stack->connections[conn_id];
    return conn->active ? conn : NULL;
}

sp_err_t sp_tcp_close_connection(sp_tcp_stack_t *stack, size_t conn_id)
{
    if (!stack || conn_id >= SP_TCP_CONN_MAX) return SP_ERR_INVAL;
    sp_tcp_connection_t *conn = &stack->connections[conn_id];
    if (!conn->active) return SP_ERR_INVAL;

    if (conn->state == SP_TCP_STATE_ESTABLISHED) {
        sp_err_t err = sp_tcp_send_fin(stack, conn_id);
        if (err != SP_OK) {
            pthread_mutex_lock(&stack->lock);
            conn->state = SP_TCP_STATE_CLOSED;
            conn->active = false;
            stack->conn_count--;
            pthread_mutex_unlock(&stack->lock);
        }
        return err;
    }
    return sp_tcp_send_rst(stack, conn_id);
}

void sp_tcp_stack_set_data_callback(sp_tcp_stack_t *stack, sp_tcp_data_cb_t cb, void *ud)
{
    (void)stack; (void)cb; (void)ud;
}
