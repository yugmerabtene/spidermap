#include "spidermap/packet.h"

#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

sp_err_t sp_packet_buf_init(sp_packet_buf_t *buf, size_t capacity)
{
    if (!buf || capacity == 0) return SP_ERR_INVAL;
    buf->data = (uint8_t *)malloc(capacity);
    if (!buf->data) return SP_ERR_NOMEM;
    buf->len = 0;
    buf->capacity = capacity;
    return SP_OK;
}

void sp_packet_buf_free(sp_packet_buf_t *buf)
{
    if (buf && buf->data) {
        free(buf->data);
        buf->data = NULL;
        buf->len = 0;
        buf->capacity = 0;
    }
}

sp_err_t sp_packet_buf_reset(sp_packet_buf_t *buf)
{
    if (!buf) return SP_ERR_INVAL;
    buf->len = 0;
    return SP_OK;
}

uint16_t sp_checksum(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += (uint32_t)p[0] << 8;
    }
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return (uint16_t)~sum;
}

uint16_t sp_pseudo_checksum(const void *data, size_t len,
                            uint32_t src_ip, uint32_t dst_ip,
                            uint8_t protocol)
{
    uint32_t sum = 0;
    sum += (src_ip >> 16) & 0xFFFF;
    sum += src_ip & 0xFFFF;
    sum += (dst_ip >> 16) & 0xFFFF;
    sum += dst_ip & 0xFFFF;
    sum += (uint32_t)protocol << 8;
    sum += (uint16_t)len;

    const uint8_t *p = (const uint8_t *)data;
    size_t remaining = len;
    while (remaining > 1) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        remaining -= 2;
    }
    if (remaining == 1) {
        sum += (uint32_t)p[0] << 8;
    }
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return (uint16_t)~sum;
}

sp_err_t sp_build_ip_header(uint8_t *buf, const sp_ip_build_t *ip)
{
    if (!buf || !ip) return SP_ERR_INVAL;

    memset(buf, 0, SP_IP_HEADER_SIZE);

    uint8_t version = ip->version ? ip->version : 4;
    uint8_t ihl = ip->ihl ? ip->ihl : 5;
    buf[0] = (uint8_t)((version << 4) | ihl);
    buf[1] = ip->tos;

    uint16_t total_len = ip->total_length ? ip->total_length : (uint16_t)(ihl * 4);
    uint16_t tl_net = htons(total_len);
    memcpy(&buf[2], &tl_net, 2);

    uint16_t id_net = htons(ip->id);
    memcpy(&buf[4], &id_net, 2);

    uint16_t ff_net = htons(ip->flags_frag);
    memcpy(&buf[6], &ff_net, 2);

    buf[8] = ip->ttl;
    buf[9] = ip->protocol;

    memset(&buf[10], 0, 2);

    uint32_t src_net = htonl(ip->src_ip);
    memcpy(&buf[12], &src_net, 4);
    uint32_t dst_net = htonl(ip->dst_ip);
    memcpy(&buf[16], &dst_net, 4);

    uint16_t cksum = sp_checksum(buf, SP_IP_HEADER_SIZE);
    uint16_t cksum_net = htons(cksum);
    memcpy(&buf[10], &cksum_net, 2);

    return SP_OK;
}

sp_err_t sp_build_tcp_header(uint8_t *buf, const sp_tcp_build_t *tcp,
                             uint32_t src_ip, uint32_t dst_ip)
{
    if (!buf || !tcp) return SP_ERR_INVAL;

    memset(buf, 0, SP_TCP_HEADER_SIZE);

    uint16_t sp_net = htons(tcp->src_port);
    memcpy(&buf[0], &sp_net, 2);
    uint16_t dp_net = htons(tcp->dst_port);
    memcpy(&buf[2], &dp_net, 2);

    uint32_t seq_net = htonl(tcp->seq);
    memcpy(&buf[4], &seq_net, 4);
    uint32_t ack_net = htonl(tcp->ack);
    memcpy(&buf[8], &ack_net, 4);

    uint8_t offset = tcp->data_offset ? tcp->data_offset : 5;
    buf[12] = (uint8_t)((offset << 4) | 0);
    buf[13] = tcp->flags;

    uint16_t win_net = htons(tcp->window ? tcp->window : 1024);
    memcpy(&buf[14], &win_net, 2);

    memset(&buf[16], 0, 2);

    uint16_t urg_net = htons(tcp->urg_ptr);
    memcpy(&buf[18], &urg_net, 2);

    uint16_t cksum = sp_pseudo_checksum(buf, SP_TCP_HEADER_SIZE, src_ip, dst_ip, SP_IP_PROTO_TCP);
    uint16_t cksum_net = htons(cksum);
    memcpy(&buf[16], &cksum_net, 2);

    return SP_OK;
}

sp_err_t sp_build_udp_header(uint8_t *buf, const sp_udp_build_t *udp,
                             uint32_t src_ip, uint32_t dst_ip)
{
    if (!buf || !udp) return SP_ERR_INVAL;

    memset(buf, 0, SP_UDP_HEADER_SIZE);

    uint16_t sp_net = htons(udp->src_port);
    memcpy(&buf[0], &sp_net, 2);
    uint16_t dp_net = htons(udp->dst_port);
    memcpy(&buf[2], &dp_net, 2);

    uint16_t len = udp->length ? udp->length : SP_UDP_HEADER_SIZE;
    uint16_t len_net = htons(len);
    memcpy(&buf[4], &len_net, 2);

    if (udp->checksum != 0) {
        uint16_t cksum_net = htons(udp->checksum);
        memcpy(&buf[6], &cksum_net, 2);
    } else {
        uint16_t cksum = sp_pseudo_checksum(buf, SP_UDP_HEADER_SIZE, src_ip, dst_ip, SP_IP_PROTO_UDP);
        uint16_t cksum_net = htons(cksum);
        memcpy(&buf[6], &cksum_net, 2);
    }

    return SP_OK;
}

sp_err_t sp_build_icmp_header(uint8_t *buf, const sp_icmp_build_t *icmp)
{
    if (!buf || !icmp) return SP_ERR_INVAL;

    memset(buf, 0, SP_ICMP_HEADER_SIZE);

    buf[0] = icmp->type;
    buf[1] = icmp->code;
    memset(&buf[2], 0, 2);

    uint16_t id_net = htons(icmp->id);
    memcpy(&buf[4], &id_net, 2);
    uint16_t seq_net = htons(icmp->seq);
    memcpy(&buf[6], &seq_net, 2);

    uint16_t cksum = sp_checksum(buf, SP_ICMP_HEADER_SIZE);
    uint16_t cksum_net = htons(cksum);
    memcpy(&buf[2], &cksum_net, 2);

    return SP_OK;
}

sp_err_t sp_build_icmp_timestamp(uint8_t *buf, uint16_t id, uint16_t seq,
                                 uint32_t originate, uint32_t receive, uint32_t transmit)
{
    if (!buf) return SP_ERR_INVAL;

    memset(buf, 0, 20);
    buf[0] = SP_ICMP_TIMESTAMP_REQ;
    buf[1] = 0;
    memset(&buf[2], 0, 2);

    uint16_t id_net = htons(id);
    memcpy(&buf[4], &id_net, 2);
    uint16_t seq_net = htons(seq);
    memcpy(&buf[6], &seq_net, 2);

    uint32_t orig_net = htonl(originate);
    memcpy(&buf[8], &orig_net, 4);
    uint32_t recv_net = htonl(receive);
    memcpy(&buf[12], &recv_net, 4);
    uint32_t trans_net = htonl(transmit);
    memcpy(&buf[16], &trans_net, 4);

    uint16_t cksum = sp_checksum(buf, 20);
    uint16_t cksum_net = htons(cksum);
    memcpy(&buf[2], &cksum_net, 2);

    return SP_OK;
}

sp_err_t sp_build_icmp_netmask(uint8_t *buf, uint16_t id, uint16_t seq, uint32_t mask)
{
    if (!buf) return SP_ERR_INVAL;

    memset(buf, 0, 12);
    buf[0] = SP_ICMP_NETMASK_REQ;
    buf[1] = 0;
    memset(&buf[2], 0, 2);

    uint16_t id_net = htons(id);
    memcpy(&buf[4], &id_net, 2);
    uint16_t seq_net = htons(seq);
    memcpy(&buf[6], &seq_net, 2);

    uint32_t mask_net = htonl(mask);
    memcpy(&buf[8], &mask_net, 4);

    uint16_t cksum = sp_checksum(buf, 12);
    uint16_t cksum_net = htons(cksum);
    memcpy(&buf[2], &cksum_net, 2);

    return SP_OK;
}

sp_err_t sp_build_sctp_header(uint8_t *buf, const sp_sctp_header_t *sctp)
{
    if (!buf || !sctp) return SP_ERR_INVAL;

    memset(buf, 0, SP_SCTP_HEADER_SIZE);

    uint16_t sp_net = htons((uint16_t)sctp->src_port);
    memcpy(&buf[0], &sp_net, 2);
    uint16_t dp_net = htons((uint16_t)sctp->dst_port);
    memcpy(&buf[2], &dp_net, 2);

    uint32_t vt_net = htonl(sctp->vtag);
    memcpy(&buf[4], &vt_net, 4);

    memset(&buf[8], 0, 4);

    uint32_t cksum = sp_checksum(buf, SP_SCTP_HEADER_SIZE);
    uint16_t ck16 = (uint16_t)cksum;
    uint16_t ck_net = htons(ck16);
    memcpy(&buf[8], &ck_net, 2);

    return SP_OK;
}

sp_err_t sp_build_arp(uint8_t *buf, const sp_arp_build_t *arp)
{
    if (!buf || !arp) return SP_ERR_INVAL;

    memset(buf, 0, 28);

    uint16_t hw_net = htons(arp->hw_type);
    memcpy(&buf[0], &hw_net, 2);
    uint16_t proto_net = htons(arp->proto_type);
    memcpy(&buf[2], &proto_net, 2);

    buf[4] = arp->hw_len;
    buf[5] = arp->proto_len;

    uint16_t op_net = htons(arp->opcode);
    memcpy(&buf[6], &op_net, 2);

    memcpy(&buf[8], arp->sender_mac, 6);
    uint32_t sip_net = htonl(arp->sender_ip);
    memcpy(&buf[14], &sip_net, 4);
    memcpy(&buf[18], arp->target_mac, 6);
    uint32_t tip_net = htonl(arp->target_ip);
    memcpy(&buf[24], &tip_net, 4);

    return SP_OK;
}

sp_err_t sp_build_tcp_packet(uint8_t *buf, size_t *out_len,
                             const sp_ip_build_t *ip, const sp_tcp_build_t *tcp,
                             const uint8_t *payload, size_t payload_len)
{
    if (!buf || !out_len || !ip || !tcp) return SP_ERR_INVAL;

    uint8_t ihl = ip->ihl ? ip->ihl : 5;
    size_t ip_hdr_len = (size_t)(ihl * 4);
    size_t total = ip_hdr_len + SP_TCP_HEADER_SIZE + payload_len;

    sp_ip_build_t ip_copy = *ip;
    ip_copy.total_length = (uint16_t)total;
    ip_copy.protocol = SP_IP_PROTO_TCP;

    sp_err_t err = sp_build_ip_header(buf, &ip_copy);
    if (err != SP_OK) return err;

    uint8_t tcp_buf[SP_TCP_HEADER_SIZE];
    err = sp_build_tcp_header(tcp_buf, tcp, ip->src_ip, ip->dst_ip);
    if (err != SP_OK) return err;
    memcpy(&buf[ip_hdr_len], tcp_buf, SP_TCP_HEADER_SIZE);

    if (payload && payload_len > 0)
        memcpy(&buf[ip_hdr_len + SP_TCP_HEADER_SIZE], payload, payload_len);

    *out_len = total;
    return SP_OK;
}

sp_err_t sp_build_udp_packet(uint8_t *buf, size_t *out_len,
                             const sp_ip_build_t *ip, const sp_udp_build_t *udp,
                             const uint8_t *payload, size_t payload_len)
{
    if (!buf || !out_len || !ip || !udp) return SP_ERR_INVAL;

    uint8_t ihl = ip->ihl ? ip->ihl : 5;
    size_t ip_hdr_len = (size_t)(ihl * 4);
    size_t udp_total = SP_UDP_HEADER_SIZE + payload_len;
    size_t total = ip_hdr_len + udp_total;

    sp_ip_build_t ip_copy = *ip;
    ip_copy.total_length = (uint16_t)total;
    ip_copy.protocol = SP_IP_PROTO_UDP;

    sp_err_t err = sp_build_ip_header(buf, &ip_copy);
    if (err != SP_OK) return err;

    sp_udp_build_t udp_copy = *udp;
    udp_copy.length = (uint16_t)udp_total;

    uint8_t udp_buf[SP_UDP_HEADER_SIZE];
    err = sp_build_udp_header(udp_buf, &udp_copy, ip->src_ip, ip->dst_ip);
    if (err != SP_OK) return err;
    memcpy(&buf[ip_hdr_len], udp_buf, SP_UDP_HEADER_SIZE);

    if (payload && payload_len > 0)
        memcpy(&buf[ip_hdr_len + SP_UDP_HEADER_SIZE], payload, payload_len);

    *out_len = total;
    return SP_OK;
}

sp_err_t sp_build_icmp_packet(uint8_t *buf, size_t *out_len,
                              const sp_ip_build_t *ip, const sp_icmp_build_t *icmp,
                              const uint8_t *payload, size_t payload_len)
{
    if (!buf || !out_len || !ip || !icmp) return SP_ERR_INVAL;

    uint8_t ihl = ip->ihl ? ip->ihl : 5;
    size_t ip_hdr_len = (size_t)(ihl * 4);
    size_t total = ip_hdr_len + SP_ICMP_HEADER_SIZE + payload_len;

    sp_ip_build_t ip_copy = *ip;
    ip_copy.total_length = (uint16_t)total;
    ip_copy.protocol = SP_IP_PROTO_ICMP;

    sp_err_t err = sp_build_ip_header(buf, &ip_copy);
    if (err != SP_OK) return err;

    uint8_t icmp_buf[SP_ICMP_HEADER_SIZE];
    err = sp_build_icmp_header(icmp_buf, icmp);
    if (err != SP_OK) return err;
    memcpy(&buf[ip_hdr_len], icmp_buf, SP_ICMP_HEADER_SIZE);

    if (payload && payload_len > 0)
        memcpy(&buf[ip_hdr_len + SP_ICMP_HEADER_SIZE], payload, payload_len);

    *out_len = total;
    return SP_OK;
}

sp_err_t sp_parse_ip_header(const uint8_t *buf, size_t len, sp_ip_header_t *out)
{
    if (!buf || !out || len < SP_IP_HEADER_SIZE) return SP_ERR_INVAL;

    out->version_ihl = buf[0];
    uint8_t ihl = out->version_ihl & 0x0F;
    size_t hdr_len = (size_t)(ihl * 4);
    if (len < hdr_len || hdr_len < SP_IP_HEADER_SIZE) return SP_ERR_INVAL;

    out->tos = buf[1];
    memcpy(&out->total_length, &buf[2], 2);
    out->total_length = ntohs(out->total_length);
    memcpy(&out->identification, &buf[4], 2);
    out->identification = ntohs(out->identification);
    memcpy(&out->flags_fragment, &buf[6], 2);
    out->flags_fragment = ntohs(out->flags_fragment);
    out->ttl = buf[8];
    out->protocol = buf[9];
    memcpy(&out->checksum, &buf[10], 2);
    out->checksum = ntohs(out->checksum);
    memcpy(&out->src_ip, &buf[12], 4);
    out->src_ip = ntohl(out->src_ip);
    memcpy(&out->dst_ip, &buf[16], 4);
    out->dst_ip = ntohl(out->dst_ip);

    return SP_OK;
}

sp_err_t sp_parse_tcp_header(const uint8_t *buf, size_t len, sp_tcp_header_t *out)
{
    if (!buf || !out || len < SP_TCP_HEADER_SIZE) return SP_ERR_INVAL;

    memcpy(&out->src_port, &buf[0], 2);
    out->src_port = ntohs(out->src_port);
    memcpy(&out->dst_port, &buf[2], 2);
    out->dst_port = ntohs(out->dst_port);
    memcpy(&out->seq, &buf[4], 4);
    out->seq = ntohl(out->seq);
    memcpy(&out->ack, &buf[8], 4);
    out->ack = ntohl(out->ack);
    out->flags = buf[13];
    memcpy(&out->window, &buf[14], 2);
    out->window = ntohs(out->window);
    memcpy(&out->checksum, &buf[16], 2);
    out->checksum = ntohs(out->checksum);
    memcpy(&out->urg, &buf[18], 2);
    out->urg = ntohs(out->urg);

    return SP_OK;
}

sp_err_t sp_parse_udp_header(const uint8_t *buf, size_t len, sp_udp_header_t *out)
{
    if (!buf || !out || len < SP_UDP_HEADER_SIZE) return SP_ERR_INVAL;

    memcpy(&out->src_port, &buf[0], 2);
    out->src_port = ntohs(out->src_port);
    memcpy(&out->dst_port, &buf[2], 2);
    out->dst_port = ntohs(out->dst_port);
    memcpy(&out->length, &buf[4], 2);
    out->length = ntohs(out->length);
    memcpy(&out->checksum, &buf[6], 2);
    out->checksum = ntohs(out->checksum);

    return SP_OK;
}

sp_err_t sp_parse_icmp_header(const uint8_t *buf, size_t len, sp_icmp_header_t *out)
{
    if (!buf || !out || len < SP_ICMP_HEADER_SIZE) return SP_ERR_INVAL;

    out->type = buf[0];
    out->code = buf[1];
    memcpy(&out->checksum, &buf[2], 2);
    out->checksum = ntohs(out->checksum);
    memcpy(&out->id, &buf[4], 2);
    out->id = ntohs(out->id);
    memcpy(&out->seq, &buf[6], 2);
    out->seq = ntohs(out->seq);

    return SP_OK;
}
