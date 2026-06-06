#include "spidermap/packet.h"
#include "spidermap/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

static int tests_run = 0;
static int tests_passed = 0;
static int tests_failed = 0;

#define TEST_ASSERT(cond, msg) do { \
    tests_run++; \
    if (!(cond)) { \
        printf("  FAIL: %s (line %d)\n", msg, __LINE__); \
        tests_failed++; \
    } else { \
        tests_passed++; \
    } \
} while (0)

static void test_checksum_basic(void)
{
    printf("[test_checksum_basic]\n");

    uint8_t data1[] = {0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00,
                       0x40, 0x06, 0x00, 0x00, 0xac, 0x10, 0x0a, 0x63,
                       0xac, 0x10, 0x0a, 0x0c};
    uint16_t cksum = sp_checksum(data1, sizeof(data1));
    TEST_ASSERT(cksum != 0, "checksum of IP header should be non-zero");

    uint8_t data2[20];
    memcpy(data2, data1, 20);
    uint8_t cksum_hi = (uint8_t)(cksum >> 8);
    uint8_t cksum_lo = (uint8_t)(cksum & 0xFF);
    data2[10] = cksum_hi;
    data2[11] = cksum_lo;
    uint16_t verify = sp_checksum(data2, sizeof(data2));
    TEST_ASSERT(verify == 0, "checksum should verify to zero over complete header");

    uint8_t zeros[20];
    memset(zeros, 0, sizeof(zeros));
    uint16_t cksum_zero = sp_checksum(zeros, sizeof(zeros));
    TEST_ASSERT(cksum_zero == 0xFFFF, "checksum of all zeros should be 0xFFFF");

    uint8_t ones[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    uint16_t cksum_ones = sp_checksum(ones, sizeof(ones));
    TEST_ASSERT(cksum_ones == 0x0000, "checksum of all ones should be 0x0000");

    uint8_t odd[3] = {0x01, 0x02, 0x03};
    uint16_t cksum_odd = sp_checksum(odd, sizeof(odd));
    TEST_ASSERT(cksum_odd != 0, "checksum of odd-length data should be non-zero");
}

static void test_pseudo_checksum(void)
{
    printf("[test_pseudo_checksum]\n");

    uint8_t tcp_data[20];
    memset(tcp_data, 0, sizeof(tcp_data));
    uint16_t sp_net = htons(12345);
    memcpy(&tcp_data[0], &sp_net, 2);
    uint16_t dp_net = htons(80);
    memcpy(&tcp_data[2], &dp_net, 2);

    uint32_t src = 0xC0A80001;
    uint32_t dst = 0xC0A80002;

    uint16_t cksum = sp_pseudo_checksum(tcp_data, sizeof(tcp_data), src, dst, 6);
    TEST_ASSERT(cksum != 0, "pseudo checksum should be non-zero");

    uint16_t cksum2 = sp_pseudo_checksum(tcp_data, sizeof(tcp_data), src, dst, 17);
    TEST_ASSERT(cksum != cksum2, "different protocols should yield different checksums");
}

static void test_build_ip_header(void)
{
    printf("[test_build_ip_header]\n");

    uint8_t buf[20];
    sp_ip_build_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.version = 4;
    ip.ihl = 5;
    ip.tos = 0;
    ip.total_length = 40;
    ip.id = 0x1234;
    ip.ttl = 64;
    ip.protocol = 6;
    ip.src_ip = 0xC0A80001;
    ip.dst_ip = 0xC0A80002;

    sp_err_t err = sp_build_ip_header(buf, &ip);
    TEST_ASSERT(err == SP_OK, "build IP header should succeed");

    TEST_ASSERT((buf[0] >> 4) == 4, "IP version should be 4");
    TEST_ASSERT((buf[0] & 0x0F) == 5, "IHL should be 5");
    TEST_ASSERT(buf[8] == 64, "TTL should be 64");
    TEST_ASSERT(buf[9] == 6, "Protocol should be TCP (6)");

    uint16_t total_len;
    memcpy(&total_len, &buf[2], 2);
    total_len = ntohs(total_len);
    TEST_ASSERT(total_len == 40, "Total length should be 40");

    uint32_t src_ip;
    memcpy(&src_ip, &buf[12], 4);
    src_ip = ntohl(src_ip);
    TEST_ASSERT(src_ip == 0xC0A80001, "Source IP should match");

    uint32_t dst_ip;
    memcpy(&dst_ip, &buf[16], 4);
    dst_ip = ntohl(dst_ip);
    TEST_ASSERT(dst_ip == 0xC0A80002, "Dest IP should match");

    uint16_t stored_cksum;
    memcpy(&stored_cksum, &buf[10], 2);
    stored_cksum = ntohs(stored_cksum);
    TEST_ASSERT(stored_cksum != 0, "Checksum should be non-zero");

    uint8_t verify_buf[20];
    memcpy(verify_buf, buf, 20);
    memset(&verify_buf[10], 0, 2);
    uint16_t computed = sp_checksum(verify_buf, 20);
    TEST_ASSERT(computed == stored_cksum, "Checksum should verify correctly");
}

static void test_build_tcp_header(void)
{
    printf("[test_build_tcp_header]\n");

    uint8_t buf[20];
    sp_tcp_build_t tcp;
    memset(&tcp, 0, sizeof(tcp));
    tcp.src_port = 12345;
    tcp.dst_port = 80;
    tcp.seq = 1000;
    tcp.ack = 0;
    tcp.flags = SP_TCP_SYN;
    tcp.window = 65535;

    uint32_t src = 0xC0A80001;
    uint32_t dst = 0xC0A80002;

    sp_err_t err = sp_build_tcp_header(buf, &tcp, src, dst);
    TEST_ASSERT(err == SP_OK, "build TCP header should succeed");

    uint16_t sp_val;
    memcpy(&sp_val, &buf[0], 2);
    sp_val = ntohs(sp_val);
    TEST_ASSERT(sp_val == 12345, "Source port should be 12345");

    uint16_t dp_val;
    memcpy(&dp_val, &buf[2], 2);
    dp_val = ntohs(dp_val);
    TEST_ASSERT(dp_val == 80, "Dest port should be 80");

    uint32_t seq_val;
    memcpy(&seq_val, &buf[4], 4);
    seq_val = ntohl(seq_val);
    TEST_ASSERT(seq_val == 1000, "Seq should be 1000");

    TEST_ASSERT(buf[13] == SP_TCP_SYN, "Flags should be SYN");

    uint16_t win_val;
    memcpy(&win_val, &buf[14], 2);
    win_val = ntohs(win_val);
    TEST_ASSERT(win_val == 65535, "Window should be 65535");
}

static void test_build_udp_header(void)
{
    printf("[test_build_udp_header]\n");

    uint8_t buf[8];
    sp_udp_build_t udp;
    memset(&udp, 0, sizeof(udp));
    udp.src_port = 5000;
    udp.dst_port = 53;
    udp.length = 20;

    uint32_t src = 0xC0A80001;
    uint32_t dst = 0x08080808;

    sp_err_t err = sp_build_udp_header(buf, &udp, src, dst);
    TEST_ASSERT(err == SP_OK, "build UDP header should succeed");

    uint16_t sp_val;
    memcpy(&sp_val, &buf[0], 2);
    sp_val = ntohs(sp_val);
    TEST_ASSERT(sp_val == 5000, "Source port should be 5000");

    uint16_t dp_val;
    memcpy(&dp_val, &buf[2], 2);
    dp_val = ntohs(dp_val);
    TEST_ASSERT(dp_val == 53, "Dest port should be 53");

    uint16_t len_val;
    memcpy(&len_val, &buf[4], 2);
    len_val = ntohs(len_val);
    TEST_ASSERT(len_val == 20, "Length should be 20");
}

static void test_build_icmp_header(void)
{
    printf("[test_build_icmp_header]\n");

    uint8_t buf[8];
    sp_icmp_build_t icmp;
    memset(&icmp, 0, sizeof(icmp));
    icmp.type = SP_ICMP_ECHO_REQUEST;
    icmp.code = 0;
    icmp.id = 0x1234;
    icmp.seq = 1;

    sp_err_t err = sp_build_icmp_header(buf, &icmp);
    TEST_ASSERT(err == SP_OK, "build ICMP header should succeed");

    TEST_ASSERT(buf[0] == SP_ICMP_ECHO_REQUEST, "Type should be echo request (8)");
    TEST_ASSERT(buf[1] == 0, "Code should be 0");

    uint16_t id_val;
    memcpy(&id_val, &buf[4], 2);
    id_val = ntohs(id_val);
    TEST_ASSERT(id_val == 0x1234, "ID should be 0x1234");

    uint16_t seq_val;
    memcpy(&seq_val, &buf[6], 2);
    seq_val = ntohs(seq_val);
    TEST_ASSERT(seq_val == 1, "Seq should be 1");

    uint16_t stored_cksum;
    memcpy(&stored_cksum, &buf[2], 2);
    stored_cksum = ntohs(stored_cksum);
    TEST_ASSERT(stored_cksum != 0, "Checksum should be non-zero");
}

static void test_build_icmp_timestamp(void)
{
    printf("[test_build_icmp_timestamp]\n");

    uint8_t buf[20];
    sp_err_t err = sp_build_icmp_timestamp(buf, 0xABCD, 42, 100, 0, 0);
    TEST_ASSERT(err == SP_OK, "build ICMP timestamp should succeed");
    TEST_ASSERT(buf[0] == SP_ICMP_TIMESTAMP_REQ, "Type should be timestamp request (13)");

    uint16_t id_val;
    memcpy(&id_val, &buf[4], 2);
    id_val = ntohs(id_val);
    TEST_ASSERT(id_val == 0xABCD, "ID should be 0xABCD");
}

static void test_build_icmp_netmask(void)
{
    printf("[test_build_icmp_netmask]\n");

    uint8_t buf[12];
    sp_err_t err = sp_build_icmp_netmask(buf, 0x5678, 7, 0xFFFFFF00);
    TEST_ASSERT(err == SP_OK, "build ICMP netmask should succeed");
    TEST_ASSERT(buf[0] == SP_ICMP_NETMASK_REQ, "Type should be netmask request (17)");

    uint32_t mask_val;
    memcpy(&mask_val, &buf[8], 4);
    mask_val = ntohl(mask_val);
    TEST_ASSERT(mask_val == 0xFFFFFF00, "Mask should be 0xFFFFFF00");
}

static void test_build_sctp_header(void)
{
    printf("[test_build_sctp_header]\n");

    uint8_t buf[12];
    sp_sctp_header_t sctp;
    memset(&sctp, 0, sizeof(sctp));
    sctp.src_port = 3000;
    sctp.dst_port = 3001;
    sctp.vtag = 0xDEADBEEF;

    sp_err_t err = sp_build_sctp_header(buf, &sctp);
    TEST_ASSERT(err == SP_OK, "build SCTP header should succeed");

    uint16_t sp_val;
    memcpy(&sp_val, &buf[0], 2);
    sp_val = ntohs(sp_val);
    TEST_ASSERT(sp_val == 3000, "Source port should be 3000");

    uint16_t dp_val;
    memcpy(&dp_val, &buf[2], 2);
    dp_val = ntohs(dp_val);
    TEST_ASSERT(dp_val == 3001, "Dest port should be 3001");

    uint32_t vt_val;
    memcpy(&vt_val, &buf[4], 4);
    vt_val = ntohl(vt_val);
    TEST_ASSERT(vt_val == 0xDEADBEEF, "VTag should be 0xDEADBEEF");
}

static void test_build_arp(void)
{
    printf("[test_build_arp]\n");

    uint8_t buf[28];
    sp_arp_build_t arp;
    memset(&arp, 0, sizeof(arp));
    arp.hw_type = 1;
    arp.proto_type = 0x0800;
    arp.hw_len = 6;
    arp.proto_len = 4;
    arp.opcode = 1;
    uint8_t smac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    memcpy(arp.sender_mac, smac, 6);
    arp.sender_ip = 0xC0A80001;
    arp.target_ip = 0xC0A80002;

    sp_err_t err = sp_build_arp(buf, &arp);
    TEST_ASSERT(err == SP_OK, "build ARP should succeed");

    uint16_t hw_type;
    memcpy(&hw_type, &buf[0], 2);
    hw_type = ntohs(hw_type);
    TEST_ASSERT(hw_type == 1, "HW type should be 1 (Ethernet)");

    uint16_t proto_type;
    memcpy(&proto_type, &buf[2], 2);
    proto_type = ntohs(proto_type);
    TEST_ASSERT(proto_type == 0x0800, "Proto type should be 0x0800 (IPv4)");

    TEST_ASSERT(buf[4] == 6, "HW len should be 6");
    TEST_ASSERT(buf[5] == 4, "Proto len should be 4");

    TEST_ASSERT(memcmp(&buf[8], smac, 6) == 0, "Sender MAC should match");
}

static void test_build_tcp_packet(void)
{
    printf("[test_build_tcp_packet]\n");

    uint8_t buf[256];
    size_t pkt_len = 0;

    sp_ip_build_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.version = 4;
    ip.ihl = 5;
    ip.ttl = 64;
    ip.src_ip = 0xC0A80001;
    ip.dst_ip = 0xC0A80002;

    sp_tcp_build_t tcp;
    memset(&tcp, 0, sizeof(tcp));
    tcp.src_port = 54321;
    tcp.dst_port = 443;
    tcp.seq = 5000;
    tcp.flags = SP_TCP_SYN;
    tcp.window = 32768;

    sp_err_t err = sp_build_tcp_packet(buf, &pkt_len, &ip, &tcp, NULL, 0);
    TEST_ASSERT(err == SP_OK, "build TCP packet should succeed");
    TEST_ASSERT(pkt_len == 40, "Packet length should be 40 (20 IP + 20 TCP)");

    TEST_ASSERT((buf[0] >> 4) == 4, "IP version should be 4");
    TEST_ASSERT(buf[9] == SP_IP_PROTO_TCP, "IP protocol should be TCP");

    uint16_t total_len;
    memcpy(&total_len, &buf[2], 2);
    total_len = ntohs(total_len);
    TEST_ASSERT(total_len == 40, "IP total length should be 40");
}

static void test_build_udp_packet(void)
{
    printf("[test_build_udp_packet]\n");

    uint8_t buf[256];
    size_t pkt_len = 0;
    uint8_t payload[] = "hello";

    sp_ip_build_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.version = 4;
    ip.ihl = 5;
    ip.ttl = 64;
    ip.src_ip = 0xC0A80001;
    ip.dst_ip = 0x08080808;

    sp_udp_build_t udp;
    memset(&udp, 0, sizeof(udp));
    udp.src_port = 12345;
    udp.dst_port = 53;

    sp_err_t err = sp_build_udp_packet(buf, &pkt_len, &ip, &udp, payload, sizeof(payload));
    TEST_ASSERT(err == SP_OK, "build UDP packet should succeed");
    TEST_ASSERT(pkt_len == 20 + 8 + sizeof(payload), "Packet length should be IP+UDP+payload");
    TEST_ASSERT(buf[9] == SP_IP_PROTO_UDP, "IP protocol should be UDP");
}

static void test_build_icmp_packet(void)
{
    printf("[test_build_icmp_packet]\n");

    uint8_t buf[256];
    size_t pkt_len = 0;

    sp_ip_build_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.version = 4;
    ip.ihl = 5;
    ip.ttl = 64;
    ip.src_ip = 0xC0A80001;
    ip.dst_ip = 0xC0A80002;

    sp_icmp_build_t icmp;
    memset(&icmp, 0, sizeof(icmp));
    icmp.type = SP_ICMP_ECHO_REQUEST;
    icmp.code = 0;
    icmp.id = 1;
    icmp.seq = 1;

    sp_err_t err = sp_build_icmp_packet(buf, &pkt_len, &ip, &icmp, NULL, 0);
    TEST_ASSERT(err == SP_OK, "build ICMP packet should succeed");
    TEST_ASSERT(pkt_len == 28, "Packet length should be 28 (20 IP + 8 ICMP)");
    TEST_ASSERT(buf[9] == SP_IP_PROTO_ICMP, "IP protocol should be ICMP");
}

static void test_parse_ip_header(void)
{
    printf("[test_parse_ip_header]\n");

    uint8_t buf[20];
    sp_ip_build_t build;
    memset(&build, 0, sizeof(build));
    build.version = 4;
    build.ihl = 5;
    build.tos = 0x10;
    build.total_length = 60;
    build.id = 0xBEEF;
    build.ttl = 128;
    build.protocol = 17;
    build.src_ip = 0x0A000001;
    build.dst_ip = 0x0A000002;

    sp_build_ip_header(buf, &build);

    sp_ip_header_t parsed;
    sp_err_t err = sp_parse_ip_header(buf, sizeof(buf), &parsed);
    TEST_ASSERT(err == SP_OK, "parse IP header should succeed");
    TEST_ASSERT((parsed.version_ihl >> 4) == 4, "Parsed version should be 4");
    TEST_ASSERT(parsed.tos == 0x10, "Parsed TOS should be 0x10");
    TEST_ASSERT(parsed.total_length == 60, "Parsed total length should be 60");
    TEST_ASSERT(parsed.identification == 0xBEEF, "Parsed ID should be 0xBEEF");
    TEST_ASSERT(parsed.ttl == 128, "Parsed TTL should be 128");
    TEST_ASSERT(parsed.protocol == 17, "Parsed protocol should be 17");
    TEST_ASSERT(parsed.src_ip == 0x0A000001, "Parsed src IP should match");
    TEST_ASSERT(parsed.dst_ip == 0x0A000002, "Parsed dst IP should match");
}

static void test_parse_tcp_header(void)
{
    printf("[test_parse_tcp_header]\n");

    uint8_t buf[20];
    sp_tcp_build_t build;
    memset(&build, 0, sizeof(build));
    build.src_port = 9999;
    build.dst_port = 8080;
    build.seq = 42;
    build.ack = 100;
    build.flags = SP_TCP_SYN | SP_TCP_ACK;
    build.window = 4096;

    sp_build_tcp_header(buf, &build, 0x01020304, 0x05060708);

    sp_tcp_header_t parsed;
    sp_err_t err = sp_parse_tcp_header(buf, sizeof(buf), &parsed);
    TEST_ASSERT(err == SP_OK, "parse TCP header should succeed");
    TEST_ASSERT(parsed.src_port == 9999, "Parsed src port should be 9999");
    TEST_ASSERT(parsed.dst_port == 8080, "Parsed dst port should be 8080");
    TEST_ASSERT(parsed.seq == 42, "Parsed seq should be 42");
    TEST_ASSERT(parsed.ack == 100, "Parsed ack should be 100");
    TEST_ASSERT(parsed.flags == (SP_TCP_SYN | SP_TCP_ACK), "Parsed flags should be SYN|ACK");
    TEST_ASSERT(parsed.window == 4096, "Parsed window should be 4096");
}

static void test_parse_udp_header(void)
{
    printf("[test_parse_udp_header]\n");

    uint8_t buf[8];
    sp_udp_build_t build;
    memset(&build, 0, sizeof(build));
    build.src_port = 7777;
    build.dst_port = 53;
    build.length = 40;

    sp_build_udp_header(buf, &build, 0x01020304, 0x05060708);

    sp_udp_header_t parsed;
    sp_err_t err = sp_parse_udp_header(buf, sizeof(buf), &parsed);
    TEST_ASSERT(err == SP_OK, "parse UDP header should succeed");
    TEST_ASSERT(parsed.src_port == 7777, "Parsed src port should be 7777");
    TEST_ASSERT(parsed.dst_port == 53, "Parsed dst port should be 53");
    TEST_ASSERT(parsed.length == 40, "Parsed length should be 40");
}

static void test_parse_icmp_header(void)
{
    printf("[test_parse_icmp_header]\n");

    uint8_t buf[8];
    sp_icmp_build_t build;
    memset(&build, 0, sizeof(build));
    build.type = SP_ICMP_ECHO_REQUEST;
    build.code = 0;
    build.id = 0x4321;
    build.seq = 99;

    sp_build_icmp_header(buf, &build);

    sp_icmp_header_t parsed;
    sp_err_t err = sp_parse_icmp_header(buf, sizeof(buf), &parsed);
    TEST_ASSERT(err == SP_OK, "parse ICMP header should succeed");
    TEST_ASSERT(parsed.type == SP_ICMP_ECHO_REQUEST, "Parsed type should be echo request");
    TEST_ASSERT(parsed.code == 0, "Parsed code should be 0");
    TEST_ASSERT(parsed.id == 0x4321, "Parsed ID should be 0x4321");
    TEST_ASSERT(parsed.seq == 99, "Parsed seq should be 99");
}

static void test_packet_buf(void)
{
    printf("[test_packet_buf]\n");

    sp_packet_buf_t buf;
    sp_err_t err = sp_packet_buf_init(&buf, 1024);
    TEST_ASSERT(err == SP_OK, "packet buf init should succeed");
    TEST_ASSERT(buf.data != NULL, "packet buf data should not be NULL");
    TEST_ASSERT(buf.capacity == 1024, "capacity should be 1024");
    TEST_ASSERT(buf.len == 0, "initial len should be 0");

    err = sp_packet_buf_reset(&buf);
    TEST_ASSERT(err == SP_OK, "packet buf reset should succeed");
    TEST_ASSERT(buf.len == 0, "len after reset should be 0");

    sp_packet_buf_free(&buf);
    TEST_ASSERT(buf.data == NULL, "data should be NULL after free");

    err = sp_packet_buf_init(NULL, 100);
    TEST_ASSERT(err == SP_ERR_INVAL, "null buf should return INVAL");
}

static void test_null_safety(void)
{
    printf("[test_null_safety]\n");

    TEST_ASSERT(sp_build_ip_header(NULL, NULL) == SP_ERR_INVAL, "null ip build");
    TEST_ASSERT(sp_build_tcp_header(NULL, NULL, 0, 0) == SP_ERR_INVAL, "null tcp build");
    TEST_ASSERT(sp_build_udp_header(NULL, NULL, 0, 0) == SP_ERR_INVAL, "null udp build");
    TEST_ASSERT(sp_build_icmp_header(NULL, NULL) == SP_ERR_INVAL, "null icmp build");
    TEST_ASSERT(sp_build_sctp_header(NULL, NULL) == SP_ERR_INVAL, "null sctp build");
    TEST_ASSERT(sp_build_arp(NULL, NULL) == SP_ERR_INVAL, "null arp build");

    TEST_ASSERT(sp_parse_ip_header(NULL, 0, NULL) == SP_ERR_INVAL, "null parse ip");
    TEST_ASSERT(sp_parse_tcp_header(NULL, 0, NULL) == SP_ERR_INVAL, "null parse tcp");
    TEST_ASSERT(sp_parse_udp_header(NULL, 0, NULL) == SP_ERR_INVAL, "null parse udp");
    TEST_ASSERT(sp_parse_icmp_header(NULL, 0, NULL) == SP_ERR_INVAL, "null parse icmp");

    uint8_t small[4];
    sp_ip_header_t ip_out;
    TEST_ASSERT(sp_parse_ip_header(small, 4, &ip_out) == SP_ERR_INVAL, "too small ip parse");
    sp_tcp_header_t tcp_out;
    TEST_ASSERT(sp_parse_tcp_header(small, 4, &tcp_out) == SP_ERR_INVAL, "too small tcp parse");
}

static void test_roundtrip_tcp_packet(void)
{
    printf("[test_roundtrip_tcp_packet]\n");

    uint8_t pkt[256];
    size_t pkt_len = 0;

    sp_ip_build_t ip;
    memset(&ip, 0, sizeof(ip));
    ip.version = 4;
    ip.ihl = 5;
    ip.ttl = 64;
    ip.src_ip = 0xC0A80101;
    ip.dst_ip = 0xC0A80102;

    sp_tcp_build_t tcp;
    memset(&tcp, 0, sizeof(tcp));
    tcp.src_port = 44444;
    tcp.dst_port = 22;
    tcp.seq = 0x12345678;
    tcp.ack = 0x87654321;
    tcp.flags = SP_TCP_ACK | SP_TCP_PSH;
    tcp.window = 16384;

    uint8_t payload[] = "GET / HTTP/1.0\r\n\r\n";
    sp_err_t err = sp_build_tcp_packet(pkt, &pkt_len, &ip, &tcp, payload, sizeof(payload));
    TEST_ASSERT(err == SP_OK, "build roundtrip TCP packet should succeed");

    sp_ip_header_t parsed_ip;
    err = sp_parse_ip_header(pkt, pkt_len, &parsed_ip);
    TEST_ASSERT(err == SP_OK, "parse roundtrip IP should succeed");
    TEST_ASSERT(parsed_ip.src_ip == 0xC0A80101, "roundtrip src IP should match");
    TEST_ASSERT(parsed_ip.dst_ip == 0xC0A80102, "roundtrip dst IP should match");
    TEST_ASSERT(parsed_ip.protocol == SP_IP_PROTO_TCP, "roundtrip protocol should be TCP");

    uint8_t ihl = parsed_ip.version_ihl & 0x0F;
    sp_tcp_header_t parsed_tcp;
    err = sp_parse_tcp_header(&pkt[ihl * 4], pkt_len - (size_t)(ihl * 4), &parsed_tcp);
    TEST_ASSERT(err == SP_OK, "parse roundtrip TCP should succeed");
    TEST_ASSERT(parsed_tcp.src_port == 44444, "roundtrip src port should match");
    TEST_ASSERT(parsed_tcp.dst_port == 22, "roundtrip dst port should match");
    TEST_ASSERT(parsed_tcp.seq == 0x12345678, "roundtrip seq should match");
    TEST_ASSERT(parsed_tcp.ack == 0x87654321, "roundtrip ack should match");
    TEST_ASSERT(parsed_tcp.flags == (SP_TCP_ACK | SP_TCP_PSH), "roundtrip flags should match");
}

int main(void)
{
    printf("=== SpiderMap Packet Unit Tests ===\n\n");

    test_checksum_basic();
    test_pseudo_checksum();
    test_build_ip_header();
    test_build_tcp_header();
    test_build_udp_header();
    test_build_icmp_header();
    test_build_icmp_timestamp();
    test_build_icmp_netmask();
    test_build_sctp_header();
    test_build_arp();
    test_build_tcp_packet();
    test_build_udp_packet();
    test_build_icmp_packet();
    test_parse_ip_header();
    test_parse_tcp_header();
    test_parse_udp_header();
    test_parse_icmp_header();
    test_packet_buf();
    test_null_safety();
    test_roundtrip_tcp_packet();

    printf("\n=== Results: %d/%d passed, %d failed ===\n",
           tests_passed, tests_run, tests_failed);

    return tests_failed > 0 ? 1 : 0;
}
